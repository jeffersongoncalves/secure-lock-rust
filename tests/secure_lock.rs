use mockito::{Matcher, Mock, Server, ServerGuard};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::Command;

/// A fresh project directory per call (a counter: clocks are too coarse).
fn project() -> PathBuf {
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "secure-lock-rust-test-{}-{}",
        std::process::id(),
        N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn put(dir: &Path, name: &str, body: &str) -> String {
    let path = dir.join(name);
    std::fs::write(&path, body).unwrap();
    path.display().to_string()
}

fn run(server: &ServerGuard, dir: &Path, args: &[&str]) -> (i32, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_secure-lock"))
        .args(args)
        .arg("--cache-ttl=0")
        .current_dir(dir)
        .env("SECURE_LOCK_BASE_URL", server.url())
        .env("NO_COLOR", "1")
        .env_remove("GITHUB_TOKEN")
        .output()
        .unwrap();
    (
        out.status.code().unwrap(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
    )
}

fn get(server: &mut ServerGuard, path: &str, status: usize, body: &str) -> Mock {
    server
        .mock("GET", path)
        .match_query(Matcher::Any)
        .with_status(status)
        .with_header("content-type", "application/json")
        .with_body(body)
        .create()
}

fn rate_limited(server: &mut ServerGuard) -> Mock {
    server
        .mock("GET", "/advisories")
        .match_query(Matcher::Any)
        .with_status(403)
        .with_header("X-RateLimit-Remaining", "0")
        .create()
}

fn composer_lock(dir: &Path, name: &str, version: &str) -> String {
    put(
        dir,
        "composer.lock",
        &json!({"packages": [{"name": name, "version": version}], "packages-dev": []}).to_string(),
    )
}

fn guzzle_safe_update(server: &mut ServerGuard) {
    get(
        server,
        "/p2/guzzlehttp/guzzle.json",
        200,
        r#"{"packages":{"guzzlehttp/guzzle":[{"version":"7.10.0"},{"version":"6.5.0"}]}}"#,
    );
    get(
        server,
        "/advisories",
        200,
        &json!([{
            "ghsa_id": "GHSA-1234", "cve_id": "CVE-2022-31042", "summary": "Cookie leak",
            "severity": "high", "html_url": "https://github.com/advisories/GHSA-1234",
            "vulnerabilities": [{
                "package": {"ecosystem": "composer", "name": "guzzlehttp/guzzle"},
                "vulnerable_version_range": "< 6.5.8",
                "first_patched_version": {"identifier": "6.5.8"},
            }],
        }])
        .to_string(),
    );
}

fn acme_no_fix(server: &mut ServerGuard) {
    get(
        server,
        "/p2/acme/lib.json",
        200,
        r#"{"packages":{"acme/lib":[{"version":"1.0.0"}]}}"#,
    );
    get(
        server,
        "/advisories",
        200,
        &json!([{
            "ghsa_id": "GHSA-vuln", "cve_id": null, "summary": "No fix", "severity": "critical",
            "html_url": "https://github.com/advisories/GHSA-vuln",
            "vulnerabilities": [{
                "package": {"ecosystem": "composer", "name": "acme/lib"},
                "vulnerable_version_range": "<= 1.0.0", "first_patched_version": null,
            }],
        }])
        .to_string(),
    );
}

#[test]
fn safe_update_in_json_exits_0() {
    let mut server = Server::new();
    guzzle_safe_update(&mut server);
    let dir = project();
    let lock = composer_lock(&dir, "guzzlehttp/guzzle", "6.5.0");

    let (code, out) = run(&server, &dir, &["audit", "--composer", &lock, "--json"]);
    assert_eq!(code, 0, "{out}");
    let rows: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(rows[0]["verdict"], "SAFE_UPDATE");
    assert_eq!(rows[0]["ecosystem"], "composer");
    assert_eq!(rows[0]["latest"], "7.10.0");
    assert_eq!(rows[0]["has_update"], true);
    assert_eq!(rows[0]["vulnerabilities_now"][0]["cve"], "CVE-2022-31042");
    assert!(
        out.starts_with("[\n    {\n        \"ecosystem\": \"composer\","),
        "{out}"
    );
    assert!(
        out.contains("\"link\": \"https://github.com/advisories/GHSA-1234\""),
        "{out}"
    );
}

#[test]
fn vulnerable_without_fix_exits_1() {
    let mut server = Server::new();
    acme_no_fix(&mut server);
    let dir = project();
    let lock = composer_lock(&dir, "acme/lib", "1.0.0");

    let (code, out) = run(&server, &dir, &["--composer", &lock]);
    assert_eq!(code, 1, "{out}");
    assert!(
        out.contains("| ● VULN | composer | acme/lib | 1.0.0   | 1.0.0  | CRITICAL GHSA-vuln |"),
        "{out}"
    );
    assert!(out.contains("  1 vulnerable now  ·  0 risky update  ·  0 unverified  ·  0 safe update  ·  0 update available  ·  0 up to date"), "{out}");
    // The progress bar goes to stderr, like Symfony's.
    assert!(out.starts_with("\n\n+--------+"), "{out}");
}

#[test]
fn ignore_turns_vuln_into_ok() {
    let mut server = Server::new();
    acme_no_fix(&mut server);
    let dir = project();
    let lock = composer_lock(&dir, "acme/lib", "1.0.0");

    let (code, out) = run(&server, &dir, &["--composer", &lock, "--ignore=ghsa-vuln"]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("● OK"), "{out}");

    // The same through an auto-detected secure-lock.json; expired entries re-surface.
    put(
        &dir,
        "secure-lock.json",
        r#"{"ignore":[{"id":"GHSA-vuln","expires":"2999-12-31"}]}"#,
    );
    assert_eq!(run(&server, &dir, &["--composer", &lock]).0, 0);
    put(
        &dir,
        "secure-lock.json",
        r#"{"ignore":[{"id":"GHSA-vuln","expires":"2000-01-01"}]}"#,
    );
    assert_eq!(run(&server, &dir, &["--composer", &lock]).0, 1);
    put(&dir, "secure-lock.json", "{nope");
    let (code, out) = run(&server, &dir, &["--composer", &lock]);
    assert_eq!(code, 2);
    assert!(out.contains("ERROR  Invalid JSON in config:"), "{out}");
}

#[test]
fn pnpm_lockfile_reports_the_pnpm_manager() {
    let mut server = Server::new();
    get(
        &mut server,
        "/lodash",
        200,
        r#"{"dist-tags":{"latest":"4.17.21"}}"#,
    );
    get(&mut server, "/advisories", 200, "[]");
    let dir = project();
    put(
        &dir,
        "pnpm-lock.yaml",
        "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      lodash:\n        specifier: ^4.17.21\n        version: 4.17.21\npackages:\n  lodash@4.17.21:\n    resolution: {integrity: sha512-x}\n",
    );

    // Auto-detected in the project directory.
    let (code, out) = run(&server, &dir, &["--json"]);
    assert_eq!(code, 0, "{out}");
    let rows: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(rows[0]["manager"], "pnpm");
    assert_eq!(rows[0]["ecosystem"], "npm");
    assert_eq!(rows[0]["verdict"], "OK");
}

#[test]
fn fix_prints_the_upgrade_command() {
    let mut server = Server::new();
    guzzle_safe_update(&mut server);
    let dir = project();
    let lock = composer_lock(&dir, "guzzlehttp/guzzle", "6.5.0");

    let (code, out) = run(&server, &dir, &["--composer", &lock, "--fix"]);
    assert_eq!(code, 0, "{out}");
    assert!(
        out.contains("  Suggested fixes:\n\n  composer require guzzlehttp/guzzle:^6.5.8\n"),
        "{out}"
    );

    let (_, out) = run(&server, &dir, &["--composer", &lock, "--fix", "--json"]);
    let rows: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(
        rows[0]["fix"],
        json!({"target": "6.5.8", "command": "composer require guzzlehttp/guzzle:^6.5.8", "transitive": false})
    );
}

#[test]
fn rate_limited_lookup_is_unknown_never_ok() {
    let mut server = Server::new();
    get(
        &mut server,
        "/p2/acme/lib.json",
        200,
        r#"{"packages":{"acme/lib":[{"version":"1.0.0"}]}}"#,
    );
    rate_limited(&mut server);
    let dir = project();
    let lock = composer_lock(&dir, "acme/lib", "1.0.0");

    let (code, out) = run(&server, &dir, &["--composer", &lock, "--no-packagist"]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("● UNKNOWN"), "{out}");
    assert!(
        out.contains("WARN  1 package(s) could not be verified"),
        "{out}"
    );

    let (code, _) = run(
        &server,
        &dir,
        &[
            "--composer",
            &lock,
            "--no-packagist",
            "--fail-on-unverified",
        ],
    );
    assert_eq!(code, 1);
}

#[test]
fn packagist_fallback_recovers_a_rate_limited_lookup() {
    let mut server = Server::new();
    get(
        &mut server,
        "/p2/guzzlehttp/guzzle.json",
        200,
        r#"{"packages":{"guzzlehttp/guzzle":[{"version":"7.10.0"},{"version":"6.5.0"}]}}"#,
    );
    rate_limited(&mut server);
    let packagist = server
        .mock("GET", "/api/security-advisories/")
        .match_query(Matcher::UrlEncoded("packages[]".into(), "guzzlehttp/guzzle".into()))
        .with_body(r#"{"advisories":{"guzzlehttp/guzzle":[{"advisoryId":"PKSA-x","title":"leak","cve":"CVE-1","affectedVersions":"<6.5.8","severity":"high"}]}}"#)
        .create();
    let dir = project();
    let lock = composer_lock(&dir, "guzzlehttp/guzzle", "6.5.0");

    let (code, out) = run(&server, &dir, &["--composer", &lock, "--json"]);
    packagist.assert();
    assert_eq!(code, 0, "{out}");
    let rows: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(rows[0]["verdict"], "SAFE_UPDATE");
    assert_eq!(rows[0]["unverified"], false);
    assert_eq!(rows[0]["vulnerabilities_now"][0]["id"], "PKSA-x");
}

#[test]
fn npm_audit_fallback_recovers_a_rate_limited_lookup() {
    let mut server = Server::new();
    rate_limited(&mut server);
    get(
        &mut server,
        "/lodash",
        200,
        r#"{"dist-tags":{"latest":"4.18.1"}}"#,
    );
    let bulk = server
        .mock("POST", "/-/npm/v1/security/advisories/bulk")
        .match_body(Matcher::Json(json!({"lodash": ["4.17.4", "4.18.1"]})))
        .with_body(r#"{"lodash":[{"id":1,"url":"https://github.com/advisories/GHSA-x","title":"Prototype Pollution","severity":"high","vulnerable_versions":"<4.17.12","cves":["CVE-2019-10744"]}]}"#)
        .create();
    let dir = project();
    put(
        &dir,
        "package-lock.json",
        r#"{"lockfileVersion":3,"packages":{"":{"dependencies":{"lodash":"^4"}},"node_modules/lodash":{"version":"4.17.4"}}}"#,
    );

    let (code, out) = run(&server, &dir, &["--json", "--fix"]);
    bulk.assert();
    assert_eq!(code, 0, "{out}");
    let rows: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(rows[0]["verdict"], "SAFE_UPDATE");
    assert_eq!(rows[0]["manager"], "npm");
    assert_eq!(rows[0]["fix"]["command"], "npm install lodash@4.18.1");
}

#[test]
fn sarif_output() {
    let mut server = Server::new();
    guzzle_safe_update(&mut server);
    let dir = project();
    let lock = composer_lock(&dir, "guzzlehttp/guzzle", "6.5.0");

    let (code, out) = run(&server, &dir, &["--composer", &lock, "--sarif"]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("\"version\": \"2.1.0\""), "{out}");
    let sarif: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(sarif["runs"][0]["results"][0]["ruleId"], "CVE-2022-31042");
    assert_eq!(sarif["runs"][0]["results"][0]["level"], "error");
}

#[test]
fn input_errors_exit_2() {
    let server = Server::new();
    let dir = project();

    let (code, out) = run(&server, &dir, &[]);
    assert_eq!(code, 2);
    assert!(out.contains("ERROR  No lockfile found. Looked for composer.lock, pnpm-lock.yaml, bun.lock, yarn.lock and package-lock.json."), "{out}");

    let missing = dir.join("nope").join("composer.lock").display().to_string();
    let (code, out) = run(&server, &dir, &["--composer", &missing, "--json"]);
    assert_eq!(code, 2);
    let err: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(err["error"], format!("Lockfile not found: {missing}"));
    assert!(
        out.starts_with("{\n    \"error\": \"Lockfile not found: "),
        "{out}"
    );

    put(&dir, "bun.lockb", "\0binary");
    let (code, out) = run(
        &server,
        &dir,
        &["--bun", &dir.join("bun.lockb").display().to_string()],
    );
    assert_eq!(code, 2);
    assert!(out.contains("Binary bun.lockb is not supported"), "{out}");
}

#[test]
fn only_vuln_and_no_dev() {
    let mut server = Server::new();
    get(
        &mut server,
        "/p2/acme/clean.json",
        200,
        r#"{"packages":{"acme/clean":[{"version":"1.0.0"}]}}"#,
    );
    get(
        &mut server,
        "/p2/acme/dev.json",
        200,
        r#"{"packages":{"acme/dev":[{"version":"2.0.0"}]}}"#,
    );
    get(&mut server, "/advisories", 200, "[]");
    let dir = project();
    put(
        &dir,
        "composer.lock",
        r#"{"packages":[{"name":"acme/clean","version":"1.0.0"}],"packages-dev":[{"name":"acme/dev","version":"1.0.0"}]}"#,
    );

    let (code, out) = run(&server, &dir, &["--only-vuln"]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("INFO  Nothing to display."), "{out}");

    let (_, out) = run(&server, &dir, &["--json", "--no-dev"]);
    let rows: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(rows.as_array().unwrap().len(), 1);
    assert_eq!(rows[0]["name"], "acme/clean");

    let (_, out) = run(&server, &dir, &[]);
    assert!(
        out.contains("| ● UPDATE | composer | acme/dev   | 1.0.0   | 2.0.0  | update available |"),
        "{out}"
    );
}
