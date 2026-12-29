![secure-lock-rust](banners/secure-lock-rust.png)

# secure-lock-rust

`secure-lock` audits a project's dependencies and answers three questions for every package:

1. **Is there a newer version?** (registry lookup)
2. **Is the installed version vulnerable?** (advisory database lookup)
3. **Is the available update actually safe?** Does the target version really leave the vulnerable range, instead of merely being newer?

It covers **Composer** (`composer.lock`) and the JavaScript managers that share the npm ecosystem: **npm** (`package-lock.json` v1/v2/v3 and `npm-shrinkwrap.json`), **pnpm** (`pnpm-lock.yaml` lockfileVersion 5/6/9), **bun** (`bun.lock` text lockfile) and **yarn** (`yarn.lock` classic v1 and berry v2+). The `ECO` column shows the manager a package came from; advisories and the registry are resolved against the shared npm ecosystem.

It replaces [secure-lock-cli](https://github.com/jeffersongoncalves/secure-lock-cli), the PHP version: same command, same options, same output and exit codes, no runtime to install.

## Install

**Scoop**

```console
scoop bucket add secure-lock-rust https://github.com/jeffersongoncalves/secure-lock-rust
scoop install secure-lock-rust
```

**winget**

```console
winget install JeffersonGoncalves.SecureLockRust
```

**Cargo**

```console
cargo install jeffersongoncalves-secure-lock-rust
```

**Download**: grab the archive for your machine from [Releases](https://github.com/jeffersongoncalves/secure-lock-rust/releases) (`x86_64-pc-windows-msvc` for most PCs, `aarch64-pc-windows-msvc` for ARM) and put `secure-lock.exe` in a folder on your `PATH`. Linux (static musl) and macOS builds are there too.

Coming from secure-lock-cli? Run `composer global remove jeffersongoncalves/secure-lock-cli` first so the two `secure-lock` commands don't clash.

## Usage

```bash
secure-lock                      # audit the current project (default command, same as `secure-lock audit`)
secure-lock --only-vuln          # only show packages at risk
secure-lock --no-dev             # ignore dev dependencies
secure-lock --json > audit.json  # structured output for CI
secure-lock --dir=/path/to/proj  # audit a specific directory
secure-lock --fix                # also print upgrade commands
```

The JavaScript lockfile is auto-detected in the project directory by priority (`pnpm` > `bun` > `yarn` > `npm`); pass `--pnpm`/`--bun`/`--yarn`/`--npm` to target one explicitly.

### Options

```
--dir=                Project directory (defaults to the current directory)
--composer=           Explicit path to composer.lock
--npm=                Explicit path to package-lock.json
--pnpm=               Explicit path to pnpm-lock.yaml
--bun=                Explicit path to bun.lock
--yarn=               Explicit path to yarn.lock
--only-vuln           Show only packages at risk
--fix                 Print upgrade commands that leave every vulnerable range
--no-dev              Ignore development dependencies
--ignore=             Advisory id (GHSA or CVE) to suppress; repeatable
--config=             Path to a secure-lock.json (auto-detected otherwise)
--fail-on-unverified  Exit non-zero when an advisory lookup fails
--no-packagist        Disable the Packagist advisory fallback for Composer
--no-npm-audit        Disable the npm audit advisory fallback for JS
--json                Structured JSON output (for CI)
--sarif               SARIF 2.1.0 output (for GitHub code scanning)
--github-token=       GitHub token (or the GITHUB_TOKEN env var)
--cache-ttl=3600      HTTP cache TTL in seconds (0 disables caching)
```

## Verdicts

For each package the tool compares the advisories that hit the **current** version against those still hitting the **latest** version:

| Verdict | Badge | Meaning |
|---------|-------|---------|
| `VULN` | `● VULN` (red) | vulnerable now, no published fix |
| `RISKY_UPDATE` | `● RISKY` (magenta) | an update exists but stays exposed |
| `UNKNOWN` | `● UNKNOWN` (yellow) | advisory lookup failed, status not verified |
| `SAFE_UPDATE` | `● SAFE` (green) | the update **fixes** the vulnerability |
| `UPDATE` | `● UPDATE` (cyan) | newer version, no known vulnerability |
| `OK` | `● OK` (gray) | up to date and clean |

The table is sorted by risk (`VULN` > `RISKY` > `UNKNOWN` > `SAFE` > `UPDATE` > `OK`) and the `NOTE` column shows the highest-severity advisory as `SEVERITY CVE-XXXX (+N)` (the CVE when present, otherwise the GHSA id).

> **`UNKNOWN` matters.** When an advisory lookup fails (most often the GitHub rate limit without a token), the package is reported as `UNKNOWN`, never as `OK`. Set a `GITHUB_TOKEN` to lift the limit, and add `--fail-on-unverified` to make CI fail when anything could not be checked.

## Fixing

`--fix` also prints, per manager, the upgrade command for each currently-vulnerable package. The target is the **smallest** version greater than the installed one that escapes *every* vulnerable range (from the advisories' patched versions and the latest release), so the bump is minimal and verified.

A direct dependency gets a plain `add`/`require`/`install`. A transitive one gets the manager's override mechanism instead: `overrides` (npm/bun), `pnpm.overrides` (pnpm) or `resolutions` (yarn) in `package.json`. Composer always uses `composer require`, which pins transitive packages too. Packages with no escaping version (`VULN`) are skipped. In `--json` mode each package gains a `fix` object (`{target, command, transitive}`) or `null`.

## Suppressing advisories

Pass one or more `--ignore` flags, or commit a `secure-lock.json` to the project root (auto-detected, or point at it with `--config`):

```jsonc
{
  "ignore": [
    "CVE-2022-31091",
    { "id": "GHSA-xxxx-yyyy-zzzz", "expires": "2026-12-31" }
  ]
}
```

An ignored advisory no longer counts toward the verdict. Entries with an `expires` date (UTC) stop suppressing once that date has passed, so a deferred risk re-surfaces.

## GitHub code scanning (SARIF)

```yaml
name: secure-lock
on: [push, pull_request]
permissions:
  security-events: write
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v6
      - run: curl -fsSL https://github.com/jeffersongoncalves/secure-lock-rust/releases/latest/download/secure-lock-rust-$(curl -fsSL https://api.github.com/repos/jeffersongoncalves/secure-lock-rust/releases/latest | jq -r .tag_name)-x86_64-unknown-linux-musl.tar.gz | tar -xz secure-lock
      - run: ./secure-lock --no-dev --sarif > results.sarif
        env:
          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
        continue-on-error: true
      - uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: results.sarif
```

## Exit codes

| Code | |
|------|--|
| 0 | no critical risk |
| 1 | a `VULN` or `RISKY_UPDATE` was found (or `--fail-on-unverified` and a lookup failed), or a usage error |
| 2 | input error (lockfile not found, invalid JSON/YAML, invalid config) |

## How it works

- **Registry**: Composer `repo.packagist.org/p2/{name}.json`, highest stable version (pre-releases `alpha|beta|rc|dev|next|canary|nightly` skipped); npm `registry.npmjs.org/{name}` (`/` encoded as `%2F`), `dist-tags.latest`.
- **Advisories**: the GitHub Advisory Database, `GET /advisories?affects={name}&ecosystem={eco}`. `affects` gets **only the package name**; prefixing the ecosystem returns `200` with a silently empty list.
- **Redundant fallbacks**: when a GitHub lookup fails, the **Packagist Security Advisories** API (Composer) or the **npm audit** bulk endpoint (npm/pnpm/bun/yarn) is asked instead, batched. Disable with `--no-packagist` / `--no-npm-audit`.
- **Semver**: a port of composer/semver and PHP's `version_compare`, checked case by case against the PHP version. GHSA ranges use a comma for logical AND (`>= 7.0.0, < 7.4.5`).
- **Concurrency**: registry and advisory lookups run 15 at a time.
- **Cache**: responses are cached in `<temp>/secure-lock-cache` (shared with the PHP version) for `--cache-ttl` seconds. Failed lookups are never cached.

Colours are on in a terminal; `NO_COLOR=1` turns them off. The progress bar goes to stderr.

## Keep it up to date

```bash
secure-lock self-update          # download the latest release and replace the binary
secure-lock self-update --check  # only check
```

If you installed with Scoop, winget or Cargo, update through them instead so they keep track of the version.

## Development

```console
cargo test
cargo clippy --all-targets -- -D warnings
cargo build --release      # target/release/secure-lock(.exe)
```

Tests point every service at a local mock through `SECURE_LOCK_BASE_URL`.

Releases: bump `version` in `Cargo.toml`, commit, then push a tag with the same version (`git tag 0.2.0 && git push origin 0.2.0`). The workflow builds every target, publishes the release with all archives, and updates the Scoop manifest.

## License

MIT. See [LICENSE.md](LICENSE.md).
