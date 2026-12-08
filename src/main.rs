mod audit;
mod lock;
mod out;
mod php;
mod version;

use audit::{AuditResult, Auditor, Cache, Fetcher, GitHub, IgnoreList, Package, Verdict};
use clap::{Args, Parser, Subcommand};
use out::Out;
use php::{index, json_pretty};
use serde_json::Value;
use std::io::IsTerminal;
use std::path::{MAIN_SEPARATOR, Path};
use std::process::ExitCode;

const REPO_OWNER: &str = "jeffersongoncalves";
const REPO_NAME: &str = "secure-lock-rust";

/// Audit Composer, npm, pnpm, bun and yarn dependencies for known vulnerabilities and safe updates
#[derive(Parser)]
#[command(name = "secure-lock", version, args_conflicts_with_subcommands = true)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
    #[command(flatten)]
    audit: AuditArgs,
}

#[derive(Subcommand)]
enum Command {
    /// Audit Composer, npm, pnpm, bun and yarn dependencies for known vulnerabilities and safe updates (default)
    Audit(Box<AuditArgs>),
    /// Update the secure-lock CLI to the latest version
    SelfUpdate {
        /// Only check for updates without installing
        #[arg(long)]
        check: bool,
    },
}

#[derive(Args)]
struct AuditArgs {
    /// Project directory (defaults to the current working directory)
    #[arg(long)]
    dir: Option<String>,
    /// Explicit path to composer.lock
    #[arg(long)]
    composer: Option<String>,
    /// Explicit path to package-lock.json
    #[arg(long)]
    npm: Option<String>,
    /// Explicit path to pnpm-lock.yaml
    #[arg(long)]
    pnpm: Option<String>,
    /// Explicit path to bun.lock
    #[arg(long)]
    bun: Option<String>,
    /// Explicit path to yarn.lock
    #[arg(long)]
    yarn: Option<String>,
    /// Show only packages that are at risk
    #[arg(long)]
    only_vuln: bool,
    /// Print upgrade commands that leave every vulnerable range
    #[arg(long)]
    fix: bool,
    /// Ignore development dependencies
    #[arg(long)]
    no_dev: bool,
    /// Advisory id (GHSA or CVE) to suppress; repeatable
    #[arg(long)]
    ignore: Vec<String>,
    /// Path to a secure-lock.json config (auto-detected otherwise)
    #[arg(long)]
    config: Option<String>,
    /// Exit non-zero when an advisory lookup fails
    #[arg(long)]
    fail_on_unverified: bool,
    /// Disable the Packagist advisory fallback for Composer
    #[arg(long)]
    no_packagist: bool,
    /// Disable the npm audit advisory fallback for JS
    #[arg(long)]
    no_npm_audit: bool,
    /// Structured JSON output (for CI)
    #[arg(long)]
    json: bool,
    /// SARIF 2.1.0 output (for GitHub code scanning)
    #[arg(long)]
    sarif: bool,
    /// GitHub token (or the GITHUB_TOKEN env var)
    #[arg(long)]
    github_token: Option<String>,
    /// HTTP cache TTL in seconds (0 disables caching)
    #[arg(long, default_value = "3600")]
    cache_ttl: String,
}

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(e) => {
            let _ = e.print();
            // Like Symfony Console: usage errors exit 1, help/version exit 0.
            return ExitCode::from(u8::from(e.use_stderr()));
        }
    };
    let out = Out::new();
    let code = match cli.command {
        Some(Command::SelfUpdate { check }) => u8::from(!self_update(&out, check)),
        Some(Command::Audit(args)) => audit(&out, &args),
        None => audit(&out, &cli.audit),
    };
    ExitCode::from(code)
}

fn set(v: &Option<String>) -> Option<&str> {
    v.as_deref().filter(|s| !s.is_empty())
}

/// PHP's `(int)` cast: leading integer, or 0.
fn php_int(s: &str) -> i64 {
    let s = s.trim_start();
    let end = s
        .char_indices()
        .find(|&(i, c)| !(c.is_ascii_digit() || (i == 0 && (c == '-' || c == '+'))))
        .map_or(s.len(), |(i, _)| i);
    s[..end].parse().unwrap_or(0)
}

fn audit(out: &Out, args: &AuditArgs) -> u8 {
    let machine = args.json || args.sarif;

    let input = read_packages(args).and_then(|p| Ok((p, build_ignore_list(args)?)));
    let (mut packages, ignore) = match input {
        Ok(v) => v,
        Err(e) => {
            report_input_error(out, &e, machine);
            return 2;
        }
    };
    if packages.is_empty() {
        report_input_error(
            out,
            "No lockfile found. Looked for composer.lock, pnpm-lock.yaml, bun.lock, yarn.lock and package-lock.json.",
            machine,
        );
        return 2;
    }
    if args.no_dev {
        packages.retain(|p| !p.is_dev);
    }

    let token = set(&args.github_token)
        .map(String::from)
        .or_else(|| std::env::var("GITHUB_TOKEN").ok().filter(|t| !t.is_empty()));
    let auditor = Auditor {
        fetcher: Fetcher::new(Cache::new(
            std::env::temp_dir().join("secure-lock-cache"),
            php_int(&args.cache_ttl),
        )),
        github: GitHub::new(token),
        packagist: !args.no_packagist,
        npm: !args.no_npm_audit,
    };

    if !machine {
        progress(0, packages.len(), "", false);
    }
    let mut results = auditor.run(&mut packages, &ignore);
    if !machine {
        let last = packages
            .last()
            .map_or(String::new(), |p| format!("{}:{}", p.manager(), p.name));
        progress(packages.len(), packages.len(), &last, true);
        out.newline(2);
    }

    if args.sarif {
        audit::sort_by_risk(&mut results);
        println!(
            "{}",
            json_pretty(&audit::sarif(&results, env!("CARGO_PKG_VERSION")), false)
        );
    } else if args.json {
        render_json(args, &results);
    } else {
        render_table(out, args, &results);
        render_summary(out, &results);
        if args.fix {
            render_fixes(out, &results);
        }
    }

    let fails = results
        .iter()
        .any(|r| r.verdict.fails_ci() || (args.fail_on_unverified && r.unverified));
    u8::from(fails)
}

/// ` 3/12 [=======>--------------------] npm:lodash` on stderr, like Symfony's bar.
fn progress(step: usize, max: usize, message: &str, redraw: bool) {
    const WIDTH: usize = 28;
    let complete = (step * WIDTH).checked_div(max).unwrap_or(0);
    let bar = if complete < WIDTH {
        format!(
            "{}>{}",
            "=".repeat(complete),
            "-".repeat(WIDTH - complete - 1)
        )
    } else {
        "=".repeat(WIDTH)
    };
    let current = format!("{step:>width$}", width = max.to_string().len());
    let line = format!(" {current}/{max} [{bar}] {message}");
    if redraw {
        let tty = std::io::stderr().is_terminal();
        eprint!("{}{line}", if tty { "\r\x1b[2K" } else { "\n" });
    } else {
        eprint!("{line}");
    }
}

fn read_packages(args: &AuditArgs) -> Result<Vec<Package>, String> {
    let mut packages = Vec::new();
    // --composer wins over the project directory's composer.lock.
    let composer = match set(&args.composer) {
        Some(path) => Some(existing(path)?),
        None => lock_in_base_dir(args, "composer.lock"),
    };
    if let Some(path) = composer {
        packages.extend(lock::read_composer(&path)?);
    }
    for (manager, path) in resolve_js_locks(args)? {
        packages.extend(match manager {
            "npm" => lock::read_npm(&path)?,
            "pnpm" => lock::read_pnpm(&path)?,
            "bun" => lock::read_bun(&path)?,
            _ => lock::read_yarn(&path)?,
        });
    }
    Ok(packages)
}

fn existing(path: &str) -> Result<String, String> {
    if Path::new(path).is_file() {
        Ok(path.to_string())
    } else {
        Err(format!("Lockfile not found: {path}"))
    }
}

/// Explicit --npm/--pnpm/--bun/--yarn win (each read); otherwise one JS
/// lockfile is auto-detected: pnpm > bun > yarn > npm.
fn resolve_js_locks(args: &AuditArgs) -> Result<Vec<(&'static str, String)>, String> {
    let mut explicit = Vec::new();
    for (manager, flag) in [
        ("npm", &args.npm),
        ("pnpm", &args.pnpm),
        ("bun", &args.bun),
        ("yarn", &args.yarn),
    ] {
        if let Some(path) = set(flag) {
            explicit.push((manager, existing(path)?));
        }
    }
    if !explicit.is_empty() {
        return Ok(explicit);
    }
    for (manager, file) in [
        ("pnpm", "pnpm-lock.yaml"),
        ("bun", "bun.lock"),
        ("yarn", "yarn.lock"),
        ("npm", "package-lock.json"),
        ("npm", "npm-shrinkwrap.json"),
    ] {
        if let Some(path) = lock_in_base_dir(args, file) {
            return Ok(vec![(manager, path)]);
        }
    }
    Ok(vec![])
}

fn lock_in_base_dir(args: &AuditArgs, file: &str) -> Option<String> {
    let base = match set(&args.dir) {
        Some(dir) => dir.to_string(),
        None => std::env::current_dir()
            .map(|d| d.display().to_string())
            .unwrap_or_default(),
    };
    let path = format!(
        "{}{MAIN_SEPARATOR}{file}",
        base.trim_end_matches(['/', '\\'])
    );
    Path::new(&path).is_file().then_some(path)
}

/// --ignore flags plus `ignore` from secure-lock.json (--config or auto-detected).
fn build_ignore_list(args: &AuditArgs) -> Result<IgnoreList, String> {
    let mut entries: Vec<Value> = args
        .ignore
        .iter()
        .filter(|v| !v.is_empty())
        .map(|v| Value::String(v.clone()))
        .collect();
    let config = match set(&args.config) {
        Some(path) if Path::new(path).is_file() => Some(path.to_string()),
        Some(path) => return Err(format!("Config not found: {path}")),
        None => lock_in_base_dir(args, "secure-lock.json"),
    };
    if let Some(path) = config {
        let data = std::fs::read_to_string(&path)
            .ok()
            .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
            .filter(php::is_array)
            .ok_or_else(|| format!("Invalid JSON in config: {path}"))?;
        match index(&data, "ignore") {
            Some(Value::Array(a)) => entries.extend(a.iter().cloned()),
            Some(Value::Object(o)) => entries.extend(o.values().cloned()),
            Some(v) => entries.push(v.clone()),
            None => {}
        }
    }
    Ok(IgnoreList::from_entries(&entries, &audit::today()))
}

fn at_risk(results: &[AuditResult], only_vuln: bool) -> Vec<&AuditResult> {
    results
        .iter()
        .filter(|r| !only_vuln || !matches!(r.verdict, Verdict::Ok | Verdict::Update))
        .collect()
}

fn render_table(out: &Out, args: &AuditArgs, results: &[AuditResult]) {
    let mut sorted = results.to_vec();
    audit::sort_by_risk(&mut sorted);
    let shown = at_risk(&sorted, args.only_vuln);
    if shown.is_empty() {
        out.info("Nothing to display.");
        return;
    }
    let rows: Vec<Vec<(String, &str)>> = shown
        .iter()
        .map(|r| {
            let (badge, color) = r.verdict.badge();
            let p = &r.package;
            vec![
                (badge.to_string(), color),
                (p.manager().to_string(), ""),
                (p.name.clone(), ""),
                (p.current.clone(), ""),
                (p.latest.clone().unwrap_or_else(|| "-".into()), ""),
                (observation(r), ""),
            ]
        })
        .collect();
    out.table(
        &["STATUS", "ECO", "PACKAGE", "CURRENT", "LATEST", "NOTE"],
        &rows,
    );
}

/// `HIGH CVE-2022-31042 (+2)`, or whether an update exists.
fn observation(r: &AuditResult) -> String {
    let Some(top) = r.top() else {
        return if r.package.has_update() {
            "update available".into()
        } else {
            "-".into()
        };
    };
    let mut text = format!(
        "{} {}",
        top.severity.value().to_uppercase(),
        top.identifier()
    );
    let extra = r.relevant().len() - 1;
    if extra > 0 {
        text.push_str(&format!(" (+{extra})"));
    }
    text
}

fn render_summary(out: &Out, results: &[AuditResult]) {
    let count = |v: Verdict| results.iter().filter(|r| r.verdict == v).count();
    let parts = [
        (Verdict::Vuln, "31", "vulnerable now"),
        (Verdict::RiskyUpdate, "35", "risky update"),
        (Verdict::Unknown, "33", "unverified"),
        (Verdict::SafeUpdate, "32", "safe update"),
        (Verdict::Update, "36", "update available"),
        (Verdict::Ok, "90", "up to date"),
    ];
    debug_assert_eq!(parts.len(), Verdict::ALL.len());
    let line: Vec<String> = parts
        .iter()
        .map(|(v, code, label)| out.paint(code, &format!("{} {label}", count(*v))))
        .collect();
    out.newline(1);
    out.print(&format!("  {}", line.join("  ·  ")));
    out.newline(1);
    let unknown = count(Verdict::Unknown);
    if unknown > 0 {
        out.warn(&format!(
            "{unknown} package(s) could not be verified (advisory lookup failed). Set a GITHUB_TOKEN to raise the rate limit and re-run."
        ));
    }
}

fn render_json(args: &AuditArgs, results: &[AuditResult]) {
    let mut sorted = results.to_vec();
    audit::sort_by_risk(&mut sorted);
    let payload: Vec<Value> = at_risk(&sorted, args.only_vuln)
        .into_iter()
        .map(|r| {
            let mut row = r.to_json();
            if args.fix {
                row.insert(
                    "fix".into(),
                    audit::suggest_fix(r).map_or(Value::Null, |f| f.to_json()),
                );
            }
            Value::Object(row)
        })
        .collect();
    println!("{}", json_pretty(&Value::Array(payload), false));
}

fn render_fixes(out: &Out, results: &[AuditResult]) {
    let mut sorted = results.to_vec();
    audit::sort_by_risk(&mut sorted);
    let commands: Vec<String> = sorted
        .iter()
        .filter_map(audit::suggest_fix)
        .map(|f| f.command)
        .collect();
    out.newline(1);
    if commands.is_empty() {
        out.info("No automatic fix available.");
        return;
    }
    out.print(&format!("  {}", out.paint("33;1", "Suggested fixes:")));
    out.newline(1);
    for command in commands {
        out.print(&format!("  {}", out.paint("32", &command)));
    }
    out.newline(1);
}

fn report_input_error(out: &Out, message: &str, machine: bool) {
    if machine {
        let v = serde_json::json!({ "error": message });
        println!("{}", json_pretty(&v, true));
    } else {
        out.error(message);
    }
}

fn self_update(out: &Out, check: bool) -> bool {
    let current = env!("CARGO_PKG_VERSION");
    out.info(&format!("Current version: {current}"));

    let releases = match self_update::backends::github::Update::configure()
        .repo_owner(REPO_OWNER)
        .repo_name(REPO_NAME)
        .bin_name("secure-lock")
        .current_version(current)
        .build()
        .and_then(|u| u.get_latest_release())
    {
        Ok(r) => r,
        Err(e) => {
            out.error(&format!("Failed to fetch latest release from GitHub: {e}"));
            return false;
        }
    };
    let Some(release) = releases.latest() else {
        out.error("Invalid release data from GitHub.");
        return false;
    };
    let latest = release.version().trim_start_matches('v').to_string();

    if !self_update::version::bump_is_greater(current, &latest).unwrap_or(false) {
        out.info("You are already using the latest version.");
        return true;
    }
    out.info(&format!("A new version is available: {latest}"));
    if check {
        return true;
    }

    let target = self_update::get_target();
    let ext = if cfg!(windows) { "zip" } else { "tar.gz" };
    let asset_name = format!("{REPO_NAME}-{latest}-{target}.{ext}");
    let Some(asset) = release.assets().iter().find(|a| a.name() == asset_name) else {
        out.error(&format!(
            "Release asset {asset_name} not found in the latest release."
        ));
        return false;
    };

    let result = (|| -> Result<(), String> {
        let tmp = std::env::temp_dir().join(format!("secure_lock_{}", std::process::id()));
        std::fs::create_dir_all(&tmp).map_err(|e| e.to_string())?;
        let archive = tmp.join(&asset_name);
        let mut file = std::fs::File::create(&archive).map_err(|e| e.to_string())?;
        self_update::Download::from_url(asset.download_url())
            .request_header("Accept", "application/octet-stream")
            .download_to(&mut file)
            .map_err(|e| format!("Failed to download the update: {e}"))?;
        drop(file);
        let bin = format!("secure-lock{}", std::env::consts::EXE_SUFFIX);
        let replaced = self_update::Extract::from_source(&archive)
            .extract_file(&tmp, &bin)
            .map_err(|e| format!("Failed to extract the update: {e}"))
            .and_then(|()| {
                self_replace::self_replace(tmp.join(&bin))
                    .map_err(|e| format!("Failed to replace the binary: {e}"))
            });
        let _ = std::fs::remove_dir_all(&tmp);
        replaced
    })();

    if let Err(e) = result {
        out.error(&e);
        return false;
    }
    out.info(&format!("Successfully updated to {latest}."));
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn casts_cache_ttl_like_php() {
        assert_eq!(php_int("3600"), 3600);
        assert_eq!(php_int("0"), 0);
        assert_eq!(php_int("10s"), 10);
        assert_eq!(php_int("abc"), 0);
    }
}
