//! The audit: registry + advisory lookups (cached, pooled), the Packagist and
//! npm audit fallbacks, the verdict table, --fix targets, SARIF and the
//! advisory ignore list.

use crate::php::{index, is_array, string, to_text, values};
use crate::version::{self, php_trim};
use serde_json::{Map, Value, json};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

// ---------------------------------------------------------------- model

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ecosystem {
    Composer,
    Npm,
}

impl Ecosystem {
    pub fn value(self) -> &'static str {
        match self {
            Ecosystem::Composer => "composer",
            Ecosystem::Npm => "npm",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Critical,
    High,
    Moderate,
    Low,
    Unknown,
}

impl Severity {
    /// The raw advisory severity; "medium" is "moderate", anything else unknown.
    pub fn from_github(value: Option<&str>) -> Self {
        match php_trim(value.unwrap_or("")).to_lowercase().as_str() {
            "critical" => Severity::Critical,
            "high" => Severity::High,
            "moderate" | "medium" => Severity::Moderate,
            "low" => Severity::Low,
            _ => Severity::Unknown,
        }
    }

    pub fn value(self) -> &'static str {
        match self {
            Severity::Critical => "critical",
            Severity::High => "high",
            Severity::Moderate => "moderate",
            Severity::Low => "low",
            Severity::Unknown => "unknown",
        }
    }

    pub fn rank(self) -> u8 {
        match self {
            Severity::Critical => 4,
            Severity::High => 3,
            Severity::Moderate => 2,
            Severity::Low => 1,
            Severity::Unknown => 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Vuln,
    RiskyUpdate,
    Unknown,
    SafeUpdate,
    Update,
    Ok,
}

impl Verdict {
    pub const ALL: [Verdict; 6] = [
        Verdict::Vuln,
        Verdict::RiskyUpdate,
        Verdict::Unknown,
        Verdict::SafeUpdate,
        Verdict::Update,
        Verdict::Ok,
    ];

    pub fn value(self) -> &'static str {
        match self {
            Verdict::Vuln => "VULN",
            Verdict::RiskyUpdate => "RISKY_UPDATE",
            Verdict::Unknown => "UNKNOWN",
            Verdict::SafeUpdate => "SAFE_UPDATE",
            Verdict::Update => "UPDATE",
            Verdict::Ok => "OK",
        }
    }

    /// Badge text and its ANSI colour.
    pub fn badge(self) -> (&'static str, &'static str) {
        match self {
            Verdict::Vuln => ("● VULN", "31"),
            Verdict::RiskyUpdate => ("● RISKY", "35"),
            Verdict::Unknown => ("● UNKNOWN", "33"),
            Verdict::SafeUpdate => ("● SAFE", "32"),
            Verdict::Update => ("● UPDATE", "36"),
            Verdict::Ok => ("● OK", "90"),
        }
    }

    /// Higher is more urgent (rendered first).
    pub fn risk_order(self) -> u8 {
        match self {
            Verdict::Vuln => 6,
            Verdict::RiskyUpdate => 5,
            Verdict::Unknown => 4,
            Verdict::SafeUpdate => 3,
            Verdict::Update => 2,
            Verdict::Ok => 1,
        }
    }

    pub fn fails_ci(self) -> bool {
        matches!(self, Verdict::Vuln | Verdict::RiskyUpdate)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Advisory {
    pub id: String,
    pub title: String,
    pub severity: Severity,
    pub ranges: Vec<String>,
    pub patched: Vec<String>,
    pub cve: Option<String>,
    pub link: Option<String>,
}

impl Advisory {
    /// True when `version` satisfies any vulnerable range.
    pub fn affects(&self, version: &str) -> bool {
        self.ranges.iter().any(|r| version::satisfies(version, r))
    }

    /// The CVE when there is one, else the GHSA (or source) id.
    pub fn identifier(&self) -> &str {
        self.cve.as_deref().unwrap_or(&self.id)
    }

    pub fn to_json(&self) -> Value {
        json!({
            "id": self.id,
            "cve": self.cve,
            "severity": self.severity.value(),
            "title": self.title,
            "ranges": self.ranges,
            "patched": self.patched,
            "link": self.link,
        })
    }
}

#[derive(Debug, Clone)]
pub struct Package {
    pub name: String,
    pub current: String,
    pub ecosystem: Ecosystem,
    pub is_dev: bool,
    pub source: String,
    pub is_direct: bool,
    pub latest: Option<String>,
    pub advisories: Vec<Advisory>,
    pub advisories_failed: bool,
}

impl Package {
    pub fn new(
        name: &str,
        current: &str,
        ecosystem: Ecosystem,
        is_dev: bool,
        source: &str,
        is_direct: bool,
    ) -> Self {
        Self {
            name: name.into(),
            current: current.into(),
            ecosystem,
            is_dev,
            source: source.into(),
            is_direct,
            latest: None,
            advisories: vec![],
            advisories_failed: false,
        }
    }

    /// The package manager label shown in the ECO column.
    pub fn manager(&self) -> &str {
        &self.source
    }

    pub fn has_update(&self) -> bool {
        self.latest
            .as_deref()
            .is_some_and(|l| version::greater_than(l, &self.current))
    }

    fn affected_by(&self, version: &str) -> Vec<Advisory> {
        self.advisories
            .iter()
            .filter(|a| a.affects(version))
            .cloned()
            .collect()
    }
}

#[derive(Debug, Clone)]
pub struct AuditResult {
    pub package: Package,
    pub verdict: Verdict,
    pub now: Vec<Advisory>,
    pub in_latest: Vec<Advisory>,
    pub unverified: bool,
}

impl AuditResult {
    pub fn relevant(&self) -> &[Advisory] {
        if self.now.is_empty() {
            &self.in_latest
        } else {
            &self.now
        }
    }

    /// The highest-severity relevant advisory (first one on a tie).
    pub fn top(&self) -> Option<&Advisory> {
        let mut best: Option<&Advisory> = None;
        for a in self.relevant() {
            if best.is_none_or(|b| a.severity.rank() > b.severity.rank()) {
                best = Some(a);
            }
        }
        best
    }

    pub fn to_json(&self) -> Map<String, Value> {
        let p = &self.package;
        let mut row = Map::new();
        row.insert("ecosystem".into(), p.ecosystem.value().into());
        row.insert("manager".into(), p.manager().into());
        row.insert("name".into(), p.name.clone().into());
        row.insert("current".into(), p.current.clone().into());
        row.insert("latest".into(), p.latest.clone().into());
        row.insert("dev".into(), p.is_dev.into());
        row.insert("verdict".into(), self.verdict.value().into());
        row.insert("unverified".into(), self.unverified.into());
        row.insert("has_update".into(), p.has_update().into());
        row.insert(
            "vulnerabilities_now".into(),
            self.now.iter().map(Advisory::to_json).collect(),
        );
        row.insert(
            "vulnerabilities_in_latest".into(),
            self.in_latest.iter().map(Advisory::to_json).collect(),
        );
        row
    }
}

/// Sorted by risk, then by name (stable).
pub fn sort_by_risk(results: &mut [AuditResult]) {
    results.sort_by(|a, b| {
        b.verdict
            .risk_order()
            .cmp(&a.verdict.risk_order())
            .then_with(|| a.package.name.as_bytes().cmp(b.package.name.as_bytes()))
    });
}

// ---------------------------------------------------------------- HTTP

/// `{failed, data, reason}`: a failed lookup is never mistaken for "clean".
#[derive(Debug, Clone, PartialEq)]
pub struct Outcome {
    pub failed: bool,
    pub data: Value,
    pub reason: Option<String>,
}

impl Outcome {
    fn failure(reason: impl Into<String>) -> Self {
        Self {
            failed: true,
            data: Value::Null,
            reason: Some(reason.into()),
        }
    }
}

/// File cache shared with the PHP version: `<tmp>/secure-lock-cache/sl_<md5>.json`.
pub struct Cache {
    dir: PathBuf,
    ttl: i64,
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

impl Cache {
    pub fn new(dir: PathBuf, ttl: i64) -> Self {
        Self { dir, ttl }
    }

    fn path(&self, key: &str) -> PathBuf {
        self.dir.join(format!("sl_{:x}.json", md5::compute(key)))
    }

    pub fn peek(&self, key: &str) -> Option<Outcome> {
        if self.ttl <= 0 {
            return None;
        }
        let path = self.path(key);
        let payload: Value = serde_json::from_str(&std::fs::read_to_string(&path).ok()?).ok()?;
        let expires = index(&payload, "expires")?.as_f64()? as i64;
        if now() >= expires {
            let _ = std::fs::remove_file(&path);
            return None;
        }
        let value = payload.get("value")?;
        Some(Outcome {
            failed: value
                .get("failed")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            data: value.get("data").cloned().unwrap_or(Value::Null),
            reason: value
                .get("reason")
                .and_then(Value::as_str)
                .map(String::from),
        })
    }

    pub fn store(&self, key: &str, outcome: &Outcome) {
        if self.ttl <= 0 {
            return;
        }
        let _ = std::fs::create_dir_all(&self.dir);
        let payload = json!({
            "expires": now() + self.ttl,
            "value": {"failed": outcome.failed, "data": outcome.data, "reason": outcome.reason},
        });
        let _ = std::fs::write(self.path(key), payload.to_string());
    }
}

pub type Headers = Vec<(&'static str, String)>;

/// Real hosts, or one local mock for every service (tests).
fn base(default: &str) -> String {
    std::env::var("SECURE_LOCK_BASE_URL")
        .ok()
        .filter(|v| !v.is_empty())
        .map_or(default.to_string(), |v| v.trim_end_matches('/').to_string())
}

pub struct Fetcher {
    cache: Cache,
    agent: ureq::Agent,
}

const CONCURRENCY: usize = 15;
const TIMEOUT: Duration = Duration::from_secs(15);

impl Fetcher {
    pub fn new(cache: Cache) -> Self {
        let agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .timeout_global(Some(TIMEOUT))
            .build()
            .into();
        Self { cache, agent }
    }

    fn send(&self, url: &str, headers: &Headers, body: Option<&str>) -> Outcome {
        let response = match body {
            Some(body) => {
                let mut req = self.agent.post(url);
                for (k, v) in headers {
                    req = req.header(*k, v);
                }
                req.send(body)
            }
            None => {
                let mut req = self.agent.get(url);
                for (k, v) in headers {
                    req = req.header(*k, v);
                }
                req.call()
            }
        };
        let mut response = match response {
            Ok(r) => r,
            Err(e) => return Outcome::failure(e.to_string()),
        };
        let status = response.status().as_u16();
        // Rate limit: GitHub answers 403/429 with no remaining quota.
        let remaining = response
            .headers()
            .get("X-RateLimit-Remaining")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        if matches!(status, 403 | 429) && remaining.as_deref() == Some("0") {
            return Outcome::failure("rate limit exceeded");
        }
        if !(200..300).contains(&status) {
            return Outcome::failure(format!("HTTP {status}"));
        }
        let text = match response
            .body_mut()
            .with_config()
            .limit(512 * 1024 * 1024)
            .read_to_string()
        {
            Ok(t) => t,
            Err(e) => return Outcome::failure(e.to_string()),
        };
        let data = match serde_json::from_str::<Value>(&text) {
            Ok(v) if is_array(&v) => v,
            _ => Value::Array(vec![]),
        };
        Outcome {
            failed: false,
            data,
            reason: None,
        }
    }

    /// Two attempts 200ms apart, like Laravel's `retry(2, 200)`.
    fn send_retry(&self, url: &str, headers: &Headers, body: Option<&str>) -> Outcome {
        let first = self.send(url, headers, body);
        if !first.failed {
            return first;
        }
        std::thread::sleep(Duration::from_millis(200));
        self.send(url, headers, body)
    }

    fn remember(&self, key: &str, outcome: &Outcome) {
        // Never cache a failure: retry it on the next run.
        if !outcome.failed {
            self.cache.store(key, outcome);
        }
    }

    pub fn fetch(&self, url: &str, headers: &Headers) -> Outcome {
        if let Some(hit) = self.cache.peek(url) {
            return hit;
        }
        let outcome = self.send_retry(url, headers, None);
        self.remember(url, &outcome);
        outcome
    }

    pub fn post(&self, url: &str, body: &Value, headers: &Headers) -> Outcome {
        let body = body.to_string();
        let key = format!("POST {url} {:x}", md5::compute(&body));
        if let Some(hit) = self.cache.peek(&key) {
            return hit;
        }
        let outcome = self.send_retry(url, headers, Some(&body));
        self.remember(&key, &outcome);
        outcome
    }

    /// Cached entries first, then the misses concurrently (15 at a time).
    pub fn many(&self, requests: &[(String, Headers)]) -> Vec<Outcome> {
        let mut outcomes: Vec<Option<Outcome>> = requests
            .iter()
            .map(|(url, _)| self.cache.peek(url))
            .collect();
        let misses: Vec<usize> = (0..requests.len())
            .filter(|&i| outcomes[i].is_none())
            .collect();
        for chunk in misses.chunks(CONCURRENCY) {
            let fetched: Vec<(usize, Outcome)> = std::thread::scope(|s| {
                let handles: Vec<_> = chunk
                    .iter()
                    .map(|&i| {
                        let (url, headers) = &requests[i];
                        (i, s.spawn(move || self.send(url, headers, None)))
                    })
                    .collect();
                handles
                    .into_iter()
                    .map(|(i, h)| {
                        (
                            i,
                            h.join().unwrap_or_else(|_| Outcome::failure("No response")),
                        )
                    })
                    .collect()
            });
            for (i, outcome) in fetched {
                self.remember(&requests[i].0, &outcome);
                outcomes[i] = Some(outcome);
            }
        }
        outcomes
            .into_iter()
            .map(Option::unwrap_or_default)
            .collect()
    }
}

impl Default for Outcome {
    fn default() -> Self {
        Outcome::failure("No response")
    }
}

/// PHP's urlencode (form style: space is '+').
fn urlencode(s: &str) -> String {
    encode(s, true)
}

/// PHP's rawurlencode (RFC 3986).
fn rawurlencode(s: &str) -> String {
    encode(s, false)
}

fn encode(s: &str, form: bool) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' => out.push(b as char),
            b'~' if !form => out.push('~'),
            b' ' if form => out.push('+'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

// ---------------------------------------------------------------- registry

pub fn registry_url(p: &Package) -> String {
    match p.ecosystem {
        Ecosystem::Composer => format!("{}/p2/{}.json", base("https://repo.packagist.org"), p.name),
        Ecosystem::Npm => format!(
            "{}/{}",
            base("https://registry.npmjs.org"),
            p.name.replace('/', "%2F")
        ),
    }
}

/// Latest stable version: Packagist skips pre-releases, npm uses dist-tags.latest.
pub fn extract_latest(p: &Package, outcome: &Outcome) -> Option<String> {
    if outcome.failed || !is_array(&outcome.data) {
        return None;
    }
    match p.ecosystem {
        Ecosystem::Composer => {
            static PRERELEASE: std::sync::LazyLock<regex_lite::Regex> =
                std::sync::LazyLock::new(|| {
                    regex_lite::Regex::new(r"(?i)(alpha|beta|rc|dev|next|canary|nightly)").unwrap()
                });
            let versions = index(&outcome.data, "packages").and_then(|v| index(v, &p.name))?;
            if !is_array(versions) {
                return None;
            }
            let mut best: Option<String> = None;
            for entry in values(versions) {
                let Some(v) = index(entry, "version").and_then(Value::as_str) else {
                    continue;
                };
                if PRERELEASE.is_match(v) {
                    continue;
                }
                let normalized = version::normalize(v);
                if best
                    .as_deref()
                    .is_none_or(|b| version::greater_than(&normalized, b))
                {
                    best = Some(normalized);
                }
            }
            best
        }
        Ecosystem::Npm => index(&outcome.data, "dist-tags")
            .and_then(|t| string(t, "latest"))
            .map(version::normalize),
    }
}

// ---------------------------------------------------------------- advisories

pub struct AdvisoryResult {
    pub advisories: Vec<Advisory>,
    pub failed: bool,
}

const PER_PAGE: usize = 100;
const MAX_PAGES: u32 = 10;

pub struct GitHub {
    token: Option<String>,
}

impl GitHub {
    pub fn new(token: Option<String>) -> Self {
        Self { token }
    }

    /// `affects` takes ONLY the package name: "composer:vendor/pkg" returns
    /// 200 with an empty list. The ecosystem has its own parameter.
    pub fn url(&self, name: &str, eco: Ecosystem, page: u32) -> String {
        format!(
            "{}/advisories?affects={}&ecosystem={}&per_page={PER_PAGE}&page={page}",
            base("https://api.github.com"),
            urlencode(name),
            eco.value()
        )
    }

    pub fn headers(&self) -> Headers {
        let mut h: Headers = vec![("Accept", "application/vnd.github+json".into())];
        if let Some(t) = self.token.as_deref().filter(|t| !t.is_empty()) {
            h.push(("Authorization", format!("Bearer {t}")));
        }
        h
    }

    /// Continue from an already-fetched first page; paginate only when full.
    pub fn collect(
        &self,
        fetcher: &Fetcher,
        name: &str,
        eco: Ecosystem,
        first: &Outcome,
    ) -> AdvisoryResult {
        if first.failed {
            return AdvisoryResult {
                advisories: vec![],
                failed: true,
            };
        }
        let mut advisories = parse_github_page(&first.data, name, eco);
        if values(&first.data).len() >= PER_PAGE {
            for page in 2..=MAX_PAGES {
                let outcome = fetcher.fetch(&self.url(name, eco, page), &self.headers());
                if outcome.failed {
                    return AdvisoryResult {
                        advisories,
                        failed: true,
                    };
                }
                advisories.extend(parse_github_page(&outcome.data, name, eco));
                if values(&outcome.data).len() < PER_PAGE {
                    break;
                }
            }
        }
        AdvisoryResult {
            advisories,
            failed: false,
        }
    }
}

fn unique(items: Vec<String>) -> Vec<String> {
    let mut seen = HashSet::new();
    items
        .into_iter()
        .filter(|i| seen.insert(i.clone()))
        .collect()
}

fn opt_string(v: &Value, key: &str) -> Option<String> {
    index(v, key).and_then(Value::as_str).map(String::from)
}

pub fn parse_github_page(data: &Value, name: &str, eco: Ecosystem) -> Vec<Advisory> {
    let mut out = Vec::new();
    for entry in values(data) {
        if !is_array(entry) {
            continue;
        }
        let mut ranges = Vec::new();
        let mut patched = Vec::new();
        for vuln in index(entry, "vulnerabilities")
            .map(values)
            .unwrap_or_default()
        {
            if !is_array(vuln) {
                continue;
            }
            let Some(pkg) = index(vuln, "package").filter(|p| is_array(p)) else {
                continue;
            };
            if index(pkg, "name").and_then(Value::as_str) != Some(name) {
                continue;
            }
            if let Some(e) = index(pkg, "ecosystem").and_then(Value::as_str)
                && e.to_lowercase() != eco.value()
            {
                continue;
            }
            if let Some(range) = string(vuln, "vulnerable_version_range") {
                ranges.push(range.to_string());
            }
            let first = index(vuln, "first_patched_version");
            let first = match first {
                Some(v) if is_array(v) => index(v, "identifier"),
                other => other,
            };
            if let Some(p) = first.and_then(Value::as_str).filter(|s| !s.is_empty()) {
                patched.push(p.to_string());
            }
        }
        // No range hit this package: the advisory is not relevant.
        if ranges.is_empty() {
            continue;
        }
        out.push(Advisory {
            id: opt_string(entry, "ghsa_id").unwrap_or_default(),
            title: opt_string(entry, "summary").unwrap_or_default(),
            severity: Severity::from_github(index(entry, "severity").and_then(Value::as_str)),
            ranges: unique(ranges),
            patched: unique(patched),
            cve: opt_string(entry, "cve_id"),
            link: opt_string(entry, "html_url"),
        });
    }
    out
}

const BATCH: usize = 80;

/// Packagist Security Advisories: fallback for Composer packages.
pub fn packagist_advisories(
    fetcher: &Fetcher,
    names: &[String],
) -> HashMap<String, AdvisoryResult> {
    let names = unique(names.to_vec());
    let mut results = HashMap::new();
    for batch in names.chunks(BATCH) {
        let query: Vec<String> = batch
            .iter()
            .map(|n| format!("packages[]={}", rawurlencode(n)))
            .collect();
        let outcome = fetcher.fetch(
            &format!(
                "{}/api/security-advisories/?{}",
                base("https://packagist.org"),
                query.join("&")
            ),
            &vec![("Accept", "application/json".into())],
        );
        for name in batch {
            let result = if outcome.failed {
                AdvisoryResult {
                    advisories: vec![],
                    failed: true,
                }
            } else {
                let entries = index(&outcome.data, "advisories").and_then(|a| index(a, name));
                AdvisoryResult {
                    advisories: entries.map(parse_packagist).unwrap_or_default(),
                    failed: false,
                }
            };
            results.insert(name.clone(), result);
        }
    }
    results
}

fn parse_packagist(entries: &Value) -> Vec<Advisory> {
    let mut out = Vec::new();
    for entry in values(entries) {
        if !is_array(entry) {
            continue;
        }
        let Some(affected) = string(entry, "affectedVersions") else {
            continue;
        };
        // "|" means OR: each alternative is its own range.
        let ranges: Vec<String> = affected
            .split('|')
            .map(|r| php_trim(r).to_string())
            .filter(|r| !r.is_empty() && r != "0")
            .collect();
        if ranges.is_empty() {
            continue;
        }
        out.push(Advisory {
            id: opt_string(entry, "advisoryId").unwrap_or_default(),
            title: opt_string(entry, "title").unwrap_or_default(),
            severity: Severity::from_github(index(entry, "severity").and_then(Value::as_str)),
            ranges,
            patched: vec![],
            cve: string(entry, "cve").map(String::from),
            link: opt_string(entry, "link"),
        });
    }
    out
}

/// npm audit bulk endpoint: fallback for npm/pnpm/bun/yarn packages. Posts the
/// installed and the latest version so both verdicts can be recomputed.
pub fn npm_advisories(fetcher: &Fetcher, packages: &[&Package]) -> HashMap<String, AdvisoryResult> {
    let endpoint = format!(
        "{}/-/npm/v1/security/advisories/bulk",
        base("https://registry.npmjs.org")
    );
    let mut results = HashMap::new();
    for batch in packages.chunks(BATCH) {
        let mut body = Map::new();
        for p in batch {
            let versions = [Some(p.current.as_str()), p.latest.as_deref()];
            for v in versions.into_iter().flatten().filter(|v| !v.is_empty()) {
                // Every installed version of a name is posted, so one copy
                // cannot hide an advisory that hits another.
                let list = body
                    .entry(p.name.clone())
                    .or_insert_with(|| Value::Array(vec![]));
                if let Value::Array(list) = list
                    && !list.iter().any(|x| x == v)
                {
                    list.push(v.into());
                }
            }
        }
        if body.is_empty() {
            continue;
        }
        let outcome = fetcher.post(
            &endpoint,
            &Value::Object(body),
            &vec![
                ("Accept", "application/json".into()),
                ("Content-Type", "application/json".into()),
            ],
        );
        for p in batch {
            let result = if outcome.failed {
                AdvisoryResult {
                    advisories: vec![],
                    failed: true,
                }
            } else {
                AdvisoryResult {
                    advisories: index(&outcome.data, &p.name)
                        .map(parse_npm)
                        .unwrap_or_default(),
                    failed: false,
                }
            };
            results.insert(p.name.clone(), result);
        }
    }
    results
}

fn parse_npm(entries: &Value) -> Vec<Advisory> {
    let mut out = Vec::new();
    for entry in values(entries) {
        if !is_array(entry) {
            continue;
        }
        let Some(range) = string(entry, "vulnerable_versions") else {
            continue;
        };
        let cve = index(entry, "cves")
            .filter(|c| c.is_array())
            .and_then(|c| string(c, "0"))
            .map(String::from);
        let url = opt_string(entry, "url");
        let ghsa = url
            .as_deref()
            .and_then(|u| u.find("GHSA-").map(|i| u[i..].to_string()));
        out.push(Advisory {
            id: ghsa.unwrap_or_else(|| format!("NPM-{}", to_text(index(entry, "id")))),
            title: opt_string(entry, "title").unwrap_or_default(),
            severity: Severity::from_github(index(entry, "severity").and_then(Value::as_str)),
            ranges: vec![range.to_string()],
            patched: vec![],
            cve,
            link: url,
        });
    }
    out
}

// ---------------------------------------------------------------- auditor

pub struct Auditor {
    pub fetcher: Fetcher,
    pub github: GitHub,
    pub packagist: bool,
    pub npm: bool,
}

impl Auditor {
    pub fn run(&self, packages: &mut [Package], ignore: &IgnoreList) -> Vec<AuditResult> {
        self.enrich(packages);
        if self.packagist {
            let names: Vec<String> = packages
                .iter()
                .filter(|p| p.advisories_failed && p.ecosystem == Ecosystem::Composer)
                .map(|p| p.name.clone())
                .collect();
            if !names.is_empty() {
                let recovered = packagist_advisories(&self.fetcher, &names);
                apply(packages, &recovered);
            }
        }
        if self.npm {
            let failed: Vec<&Package> = packages
                .iter()
                .filter(|p| p.advisories_failed && p.ecosystem == Ecosystem::Npm)
                .collect();
            if !failed.is_empty() {
                let recovered = npm_advisories(&self.fetcher, &failed);
                apply(packages, &recovered);
            }
        }
        packages
            .iter_mut()
            .map(|p| {
                p.advisories.retain(|a| !ignore.matches(a));
                classify(p)
            })
            .collect()
    }

    /// One concurrent wave: every package's registry + first advisory page.
    fn enrich(&self, packages: &mut [Package]) {
        let mut requests = Vec::with_capacity(packages.len() * 2);
        for p in packages.iter() {
            requests.push((registry_url(p), vec![("Accept", "application/json".into())]));
            requests.push((
                self.github.url(&p.name, p.ecosystem, 1),
                self.github.headers(),
            ));
        }
        let outcomes = self.fetcher.many(&requests);
        for (i, p) in packages.iter_mut().enumerate() {
            p.latest = extract_latest(p, &outcomes[2 * i]);
            let lookup =
                self.github
                    .collect(&self.fetcher, &p.name, p.ecosystem, &outcomes[2 * i + 1]);
            p.advisories = lookup.advisories;
            p.advisories_failed = lookup.failed;
        }
    }
}

fn apply(packages: &mut [Package], recovered: &HashMap<String, AdvisoryResult>) {
    for p in packages.iter_mut() {
        if let Some(r) = recovered.get(&p.name)
            && !r.failed
            && p.advisories_failed
        {
            p.advisories = r.advisories.clone();
            p.advisories_failed = false;
        }
    }
}

/// The classification table. A failed lookup is UNKNOWN, never OK/SAFE.
pub fn classify(p: &Package) -> AuditResult {
    if p.advisories_failed {
        return AuditResult {
            package: p.clone(),
            verdict: Verdict::Unknown,
            now: vec![],
            in_latest: vec![],
            unverified: true,
        };
    }
    let now = p.affected_by(&p.current);
    let in_latest = p.latest.as_deref().map_or(vec![], |l| p.affected_by(l));
    let has_update = p.has_update();
    let verdict = match (now.is_empty(), has_update, in_latest.is_empty()) {
        (false, false, _) => Verdict::Vuln,
        (false, true, true) => Verdict::SafeUpdate,
        (true, false, _) => Verdict::Ok,
        (true, true, true) => Verdict::Update,
        (_, true, false) => Verdict::RiskyUpdate,
    };
    AuditResult {
        package: p.clone(),
        verdict,
        now,
        in_latest,
        unverified: false,
    }
}

// ---------------------------------------------------------------- fixer

pub struct Fix {
    pub target: String,
    pub command: String,
    pub transitive: bool,
}

impl Fix {
    pub fn to_json(&self) -> Value {
        json!({"target": self.target, "command": self.command, "transitive": self.transitive})
    }
}

/// The smallest version above the installed one that escapes every current
/// advisory (candidates: patched versions + latest), with its install command.
pub fn suggest_fix(r: &AuditResult) -> Option<Fix> {
    if r.now.is_empty() {
        return None;
    }
    let p = &r.package;
    let mut candidates: Vec<String> = r
        .now
        .iter()
        .flat_map(|a| a.patched.iter().map(|v| version::normalize(v)))
        .collect();
    if let Some(l) = &p.latest {
        candidates.push(l.clone());
    }
    let mut candidates = unique(candidates);
    candidates.sort_by(|a, b| version::compare(a, b).cmp(&0));
    let target = candidates
        .into_iter()
        .find(|c| version::compare(c, &p.current) > 0 && !r.now.iter().any(|a| a.affects(c)))?;
    let command = fix_command(p, &target);
    Some(Fix {
        target,
        command,
        transitive: !p.is_direct,
    })
}

fn fix_command(p: &Package, target: &str) -> String {
    let name = &p.name;
    if p.ecosystem == Ecosystem::Composer {
        return format!("composer require {name}:^{target}");
    }
    if p.is_direct {
        return match p.manager() {
            "npm" => format!("npm install {name}@{target}"),
            "pnpm" => format!("pnpm add {name}@{target}"),
            "bun" => format!("bun add {name}@{target}"),
            "yarn" => format!("yarn add {name}@{target}"),
            _ => format!("# upgrade {name} to {target}"),
        };
    }
    match p.manager() {
        "npm" => format!(
            "# transitive: add \"overrides\": {{ \"{name}\": \"{target}\" }} to package.json, then run: npm install"
        ),
        "pnpm" => format!(
            "# transitive: add \"pnpm\": {{ \"overrides\": {{ \"{name}\": \"{target}\" }} }} to package.json, then run: pnpm install"
        ),
        "bun" => format!(
            "# transitive: add \"overrides\": {{ \"{name}\": \"{target}\" }} to package.json, then run: bun install"
        ),
        "yarn" => format!(
            "# transitive: add \"resolutions\": {{ \"{name}\": \"{target}\" }} to package.json, then run: yarn install"
        ),
        _ => format!("# upgrade {name} to {target}"),
    }
}

// ---------------------------------------------------------------- SARIF

const INFO_URI: &str = "https://github.com/jeffersongoncalves/secure-lock-rust";

fn lockfile(manager: &str) -> &str {
    match manager {
        "composer" => "composer.lock",
        "npm" => "package-lock.json",
        "pnpm" => "pnpm-lock.yaml",
        "bun" => "bun.lock",
        "yarn" => "yarn.lock",
        other => other,
    }
}

/// SARIF 2.1.0 for GitHub code scanning: a rule per advisory, a result per hit.
pub fn sarif(results: &[AuditResult], version: &str) -> Value {
    let mut rules: Vec<Value> = Vec::new();
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for r in results {
        for a in &r.now {
            let rule_id = a.identifier().to_string();
            let rank = a.severity.rank();
            if seen.insert(rule_id.clone()) {
                rules.push(json!({
                    "id": rule_id,
                    "name": "VulnerableDependency",
                    "shortDescription": {"text": if a.title.is_empty() { &rule_id } else { &a.title }},
                    "helpUri": a.link.as_deref().unwrap_or(INFO_URI),
                    "properties": {
                        "security-severity": match rank { 4 => "9.0", 3 => "7.0", 2 => "5.0", 1 => "2.0", _ => "0.0" },
                        "tags": ["security", "dependency"],
                    },
                }));
            }
            let p = &r.package;
            let patched = if a.patched.is_empty() {
                "none".to_string()
            } else {
                a.patched.join(", ")
            };
            let message = format!(
                "{} {} ({}) is affected by {} [{}]: {}. Patched in: {}.",
                p.manager(),
                p.name,
                p.current,
                rule_id,
                a.severity.value().to_uppercase(),
                if a.title.is_empty() {
                    &rule_id
                } else {
                    &a.title
                },
                patched
            );
            out.push(json!({
                "ruleId": rule_id,
                "level": match rank { 4 | 3 => "error", 2 => "warning", _ => "note" },
                "message": {"text": message},
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": lockfile(p.manager())},
                        "region": {"startLine": 1},
                    },
                }],
                "partialFingerprints": {
                    "secureLock/v1": format!("{:x}", md5::compute(format!("{}:{}:{}", p.manager(), p.name, rule_id))),
                },
            }));
        }
    }
    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "secure-lock",
                "informationUri": INFO_URI,
                "version": version,
                "rules": rules,
            }},
            "results": out,
        }],
    })
}

// ---------------------------------------------------------------- ignore list

/// Suppressed advisory ids (GHSA or CVE, any case). Entries past their
/// `expires` date (Y-m-d) re-surface.
#[derive(Default)]
pub struct IgnoreList {
    ids: HashSet<String>,
}

impl IgnoreList {
    pub fn from_entries(entries: &[Value], today: &str) -> Self {
        let mut ids = HashSet::new();
        for entry in entries {
            let (id, expires) = match entry {
                Value::String(s) => (Some(s.as_str()), None),
                v if is_array(v) => (
                    index(v, "id").and_then(Value::as_str),
                    index(v, "expires").and_then(Value::as_str),
                ),
                _ => (None, None),
            };
            let Some(id) = id.filter(|i| !i.is_empty()) else {
                continue;
            };
            if expires.is_some_and(|e| !e.is_empty() && e < today) {
                continue;
            }
            ids.insert(php_trim(id).to_uppercase());
        }
        Self { ids }
    }

    pub fn matches(&self, a: &Advisory) -> bool {
        self.ids.contains(&a.id.to_uppercase())
            || a.cve
                .as_ref()
                .is_some_and(|c| self.ids.contains(&c.to_uppercase()))
    }
}

/// Today as Y-m-d (UTC, the old CLI's timezone).
pub fn today() -> String {
    let days = now().div_euclid(86_400);
    // civil_from_days (Howard Hinnant)
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn adv(id: &str, sev: Severity, ranges: &[&str], patched: &[&str]) -> Advisory {
        Advisory {
            id: id.into(),
            title: "x".into(),
            severity: sev,
            ranges: ranges.iter().map(|s| s.to_string()).collect(),
            patched: patched.iter().map(|s| s.to_string()).collect(),
            cve: None,
            link: None,
        }
    }

    fn pkg(name: &str, current: &str, latest: &str, advisories: Vec<Advisory>) -> Package {
        let mut p = Package::new(name, current, Ecosystem::Composer, false, "composer", true);
        p.latest = Some(latest.into());
        p.advisories = advisories;
        p
    }

    #[test]
    fn classification_table() {
        let guzzle = || {
            let mut a = adv("GHSA-xxxx", Severity::High, &["< 6.5.8"], &["6.5.8"]);
            a.cve = Some("CVE-2022-31042".into());
            a
        };
        let r = classify(&pkg("guzzlehttp/guzzle", "6.5.0", "7.10.0", vec![guzzle()]));
        assert_eq!(r.verdict, Verdict::SafeUpdate);
        assert_eq!(r.now.len(), 1);
        assert!(r.in_latest.is_empty());
        assert_eq!(
            classify(&pkg(
                "guzzlehttp/guzzle",
                "7.10.0",
                "7.10.0",
                vec![guzzle()]
            ))
            .verdict,
            Verdict::Ok
        );
        let crit = |r: &str, p: &[&str]| adv("GHSA-y", Severity::Critical, &[r], p);
        assert_eq!(
            classify(&pkg(
                "acme/lib",
                "1.0.0",
                "1.0.0",
                vec![crit("<= 1.0.0", &[])]
            ))
            .verdict,
            Verdict::Vuln
        );
        assert_eq!(
            classify(&pkg(
                "acme/lib",
                "1.0.0",
                "1.5.0",
                vec![crit("< 2.0.0", &["2.0.0"])]
            ))
            .verdict,
            Verdict::RiskyUpdate
        );
        assert_eq!(
            classify(&pkg("acme/lib", "1.0.0", "1.5.0", vec![])).verdict,
            Verdict::Update
        );
        let mut failed = pkg("acme/lib", "1.0.0", "1.0.0", vec![]);
        failed.advisories_failed = true;
        let r = classify(&failed);
        assert_eq!(r.verdict, Verdict::Unknown);
        assert!(r.unverified);
    }

    #[test]
    fn fix_targets_and_commands() {
        let r = classify(&pkg(
            "guzzlehttp/guzzle",
            "6.5.0",
            "7.10.0",
            vec![adv("GHSA-a", Severity::High, &["< 6.5.8"], &["6.5.8"])],
        ));
        let f = suggest_fix(&r).unwrap();
        assert_eq!(f.target, "6.5.8");
        assert_eq!(f.command, "composer require guzzlehttp/guzzle:^6.5.8");

        let npm = |source: &str, direct: bool| {
            let mut p = Package::new("marked", "1.0.0", Ecosystem::Npm, false, source, direct);
            p.latest = Some("4.0.0".into());
            p.advisories = vec![adv("GHSA-b", Severity::High, &["< 4.0.0"], &["4.0.0"])];
            suggest_fix(&classify(&p)).unwrap()
        };
        let f = npm("pnpm", true);
        assert_eq!(f.target, "4.0.0");
        assert_eq!(f.command, "pnpm add marked@4.0.0");
        assert!(!f.transitive);
        let f = npm("pnpm", false);
        assert!(f.transitive);
        assert!(
            f.command
                .contains("\"pnpm\": { \"overrides\": { \"marked\": \"4.0.0\" } }")
        );
        assert!(f.command.contains("pnpm install"));
        assert!(
            npm("yarn", false)
                .command
                .contains("\"resolutions\": { \"marked\": \"4.0.0\" }")
        );

        let mut t = pkg(
            "acme/lib",
            "1.0.0",
            "2.0.0",
            vec![adv("GHSA-c", Severity::High, &["< 2.0.0"], &["2.0.0"])],
        );
        t.is_direct = false;
        let f = suggest_fix(&classify(&t)).unwrap();
        assert_eq!(f.command, "composer require acme/lib:^2.0.0");
        assert!(f.transitive);

        let none = pkg(
            "acme/lib",
            "1.0.0",
            "1.5.0",
            vec![adv("GHSA-c", Severity::Critical, &["< 2.0.0"], &[])],
        );
        assert!(suggest_fix(&classify(&none)).is_none());
        assert!(suggest_fix(&classify(&pkg("acme/lib", "1.0.0", "2.0.0", vec![]))).is_none());
    }

    #[test]
    fn sarif_rules_and_results() {
        let mut a = adv("GHSA-1234", Severity::Critical, &["< 6.5.8"], &["6.5.8"]);
        a.title = "Cookie leak".into();
        a.cve = Some("CVE-2022-31042".into());
        a.link = Some("https://example.test".into());
        let p = Package::new(
            "guzzlehttp/guzzle",
            "6.5.0",
            Ecosystem::Composer,
            false,
            "composer",
            true,
        );
        let r = AuditResult {
            package: p.clone(),
            verdict: Verdict::SafeUpdate,
            now: vec![a],
            in_latest: vec![],
            unverified: false,
        };
        let s = sarif(&[r], "1.3.0");
        assert_eq!(s["version"], "2.1.0");
        assert_eq!(s["runs"][0]["tool"]["driver"]["name"], "secure-lock");
        assert_eq!(s["runs"][0]["tool"]["driver"]["version"], "1.3.0");
        let rule = &s["runs"][0]["tool"]["driver"]["rules"][0];
        let res = &s["runs"][0]["results"][0];
        assert_eq!(rule["id"], "CVE-2022-31042");
        assert_eq!(rule["properties"]["security-severity"], "9.0");
        assert_eq!(res["ruleId"], "CVE-2022-31042");
        assert_eq!(res["level"], "error");
        assert_eq!(
            res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "composer.lock"
        );
        assert_eq!(
            res["message"]["text"],
            "composer guzzlehttp/guzzle (6.5.0) is affected by CVE-2022-31042 [CRITICAL]: Cookie leak. Patched in: 6.5.8."
        );
        assert_eq!(
            res["partialFingerprints"]["secureLock/v1"],
            format!(
                "{:x}",
                md5::compute("composer:guzzlehttp/guzzle:CVE-2022-31042")
            )
        );

        let ok = AuditResult {
            package: p,
            verdict: Verdict::Ok,
            now: vec![],
            in_latest: vec![],
            unverified: false,
        };
        let s = sarif(&[ok], "1.3.0");
        assert_eq!(s["runs"][0]["results"], json!([]));
        assert_eq!(s["runs"][0]["tool"]["driver"]["rules"], json!([]));
    }

    #[test]
    fn ignore_list() {
        let a = |id: &str, cve: Option<&str>| {
            let mut x = adv(id, Severity::High, &["< 1.0.0"], &[]);
            x.cve = cve.map(String::from);
            x
        };
        let list =
            IgnoreList::from_entries(&[json!("ghsa-aaaa"), json!("CVE-2022-1")], "2026-01-01");
        assert!(list.matches(&a("GHSA-AAAA", None)));
        assert!(list.matches(&a("GHSA-bbbb", Some("cve-2022-1"))));
        assert!(!list.matches(&a("GHSA-cccc", Some("CVE-9999-9"))));
        let list = IgnoreList::from_entries(
            &[
                json!({"id": "GHSA-active", "expires": "2026-12-31"}),
                json!({"id": "GHSA-expired", "expires": "2025-01-01"}),
            ],
            "2026-06-01",
        );
        assert!(list.matches(&a("GHSA-active", None)));
        assert!(!list.matches(&a("GHSA-expired", None)));
        assert!(!IgnoreList::default().matches(&a("GHSA-x", None)));
    }

    #[test]
    fn parses_github_advisories_for_this_package_only() {
        let data = json!([{
            "ghsa_id": "GHSA-1234", "cve_id": "CVE-2022-31042", "summary": "Cookie leak",
            "severity": "high", "html_url": "https://github.com/advisories/GHSA-1234",
            "vulnerabilities": [
                {"package": {"ecosystem": "composer", "name": "guzzlehttp/guzzle"}, "vulnerable_version_range": "< 6.5.8", "first_patched_version": {"identifier": "6.5.8"}},
                {"package": {"ecosystem": "composer", "name": "other/pkg"}, "vulnerable_version_range": "< 99.0.0", "first_patched_version": "99.0.0"},
            ],
        }]);
        let a = parse_github_page(&data, "guzzlehttp/guzzle", Ecosystem::Composer);
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].id, "GHSA-1234");
        assert_eq!(a[0].cve.as_deref(), Some("CVE-2022-31042"));
        assert_eq!(a[0].severity, Severity::High);
        assert_eq!(a[0].ranges, vec!["< 6.5.8"]);
        assert_eq!(a[0].patched, vec!["6.5.8"]);
        assert!(a[0].affects("6.5.0"));
        assert!(!a[0].affects("7.10.0"));
        // A wrong ecosystem is not this package.
        assert!(parse_github_page(&data, "guzzlehttp/guzzle", Ecosystem::Npm).is_empty());
    }

    #[test]
    fn packagist_or_ranges_and_npm_ids() {
        let a = parse_packagist(&json!([{
            "advisoryId": "PKSA-abc", "title": "leak", "cve": "CVE-2022-31042",
            "affectedVersions": ">=6.0.0,<6.5.8|>=7.0.0,<7.4.5", "link": "https://example.test", "severity": "high",
        }]));
        assert_eq!(a[0].ranges, vec![">=6.0.0,<6.5.8", ">=7.0.0,<7.4.5"]);
        assert!(a[0].affects("6.5.0"));
        assert!(a[0].affects("7.4.0"));
        assert!(!a[0].affects("7.4.5"));

        let n = parse_npm(&json!([
            {"id": 1065, "url": "https://github.com/advisories/GHSA-jf85-cpcp-j695", "title": "Prototype Pollution", "severity": "high", "vulnerable_versions": "<4.17.12", "cves": ["CVE-2019-10744"]},
            {"id": 7, "title": "x", "severity": "low", "vulnerable_versions": "<1.0.0", "cves": []},
        ]));
        assert_eq!(n[0].id, "GHSA-jf85-cpcp-j695");
        assert_eq!(n[0].cve.as_deref(), Some("CVE-2019-10744"));
        assert!(n[0].affects("4.17.4"));
        assert!(!n[0].affects("4.18.1"));
        assert_eq!(n[1].id, "NPM-7");
        assert_eq!(n[1].cve, None);
    }

    #[test]
    fn composer_latest_skips_prereleases() {
        let p = Package::new(
            "guzzlehttp/guzzle",
            "1.0.0",
            Ecosystem::Composer,
            false,
            "composer",
            true,
        );
        let outcome = Outcome {
            failed: false,
            data: json!({"packages": {"guzzlehttp/guzzle": [
                {"version": "7.10.0"}, {"version": "8.0.0-beta1"}, {"version": "7.9.0-RC1"}, {"version": "v6.5.0"}, {"version": "dev-main"},
            ]}}),
            reason: None,
        };
        assert_eq!(extract_latest(&p, &outcome).as_deref(), Some("7.10.0"));
        let n = Package::new("@babel/core", "1.0.0", Ecosystem::Npm, false, "npm", true);
        assert!(registry_url(&n).ends_with("/@babel%2Fcore"));
    }

    #[test]
    fn caches_successes_only() {
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "secure-lock-rust-cache-{}-{}",
            std::process::id(),
            N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let cache = Cache::new(dir.clone(), 3600);
        let ok = Outcome {
            failed: false,
            data: json!({"value": 1}),
            reason: None,
        };
        cache.store("https://ok.test/x", &ok);
        assert_eq!(cache.peek("https://ok.test/x"), Some(ok));
        let fetcher = Fetcher::new(Cache::new(dir.clone(), 3600));
        fetcher.remember("https://fail.test/x", &Outcome::failure("HTTP 500"));
        assert_eq!(Cache::new(dir, 3600).peek("https://fail.test/x"), None);
        assert_eq!(
            Cache::new(PathBuf::from("."), 0).peek("https://ok.test/x"),
            None
        );
    }

    #[test]
    fn url_encoding_like_php() {
        assert_eq!(urlencode("guzzlehttp/guzzle"), "guzzlehttp%2Fguzzle");
        assert_eq!(urlencode("@a b~"), "%40a+b%7E");
        assert_eq!(rawurlencode("a/b c~"), "a%2Fb%20c~");
        assert_eq!(today().len(), 10);
    }
}
