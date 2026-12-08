//! Versions and ranges exactly as the PHP version saw them: PHP's
//! `version_compare` plus a port of composer/semver's `VersionParser`
//! (normalize + parseConstraints) and constraint matching. GitHub Advisory
//! ranges use a comma for logical AND.

use regex_lite::Regex;
use std::cmp::Ordering;
use std::sync::LazyLock;

const MODIFIER: &str =
    r"[._-]?(?:(stable|beta|b|RC|alpha|a|patch|pl|p)((?:[.-]?\d+)*)?)?([.-]?dev)?";

fn re(pattern: &str) -> Regex {
    Regex::new(pattern).expect("valid regex")
}

static CLASSICAL: LazyLock<Regex> = LazyLock::new(|| {
    re(&format!(
        r"(?i)^v?(\d{{1,5}})(\.\d+)?(\.\d+)?(\.\d+)?{MODIFIER}$"
    ))
});
static DATE: LazyLock<Regex> = LazyLock::new(|| {
    re(&format!(
        r"(?i)^v?(\d{{4}}(?:[.:-]?\d{{2}}){{1,6}}(?:[.:-]?\d{{1,3}}){{0,2}}){MODIFIER}$"
    ))
});
static VERSION: &str = r"v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:\.(\d+))?(?:[._-]?(?:(stable|beta|b|RC|alpha|a|patch|pl|p)((?:[.-]?\d+)*)?)?([.-]?dev)?|\.([xX*][.-]?dev))(?:\+[^\s]+)?";
static TILDE: LazyLock<Regex> = LazyLock::new(|| re(&format!(r"(?i)^~>?{VERSION}$")));
static CARET: LazyLock<Regex> = LazyLock::new(|| re(&format!(r"(?i)^\^{VERSION}$")));
static XRANGE: LazyLock<Regex> =
    LazyLock::new(|| re(r"^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:\.[xX*])+$"));
static HYPHEN: LazyLock<Regex> =
    LazyLock::new(|| re(&format!(r"(?i)^({VERSION}) +- +({VERSION})$")));
static MODIFIER_SUFFIX: LazyLock<Regex> = LazyLock::new(|| re(&format!(r"(?i)-{MODIFIER}$")));

/// Strip a leading "v"/"V" and build metadata ("+...").
pub fn normalize(version: &str) -> String {
    let v = php_trim(version).trim_start_matches(['v', 'V']);
    v.split('+').next().unwrap_or("").to_string()
}

/// -1, 0 or 1, like composer's Comparator on the normalized strings.
pub fn compare(a: &str, b: &str) -> i32 {
    let (a, b) = (normalize(a), normalize(b));
    if branch_compare(&b, &a, "==", true) {
        0
    } else if branch_compare(&a, &b, "<", true) {
        -1
    } else {
        1
    }
}

pub fn greater_than(a: &str, b: &str) -> bool {
    compare(a, b) > 0
}

/// Does `version` fall inside `range` ("< 6.5.8", ">= 7.0.0, < 7.4.5")?
/// Anything that does not parse is "not inside", as in the PHP version.
pub fn satisfies(version: &str, range: &str) -> bool {
    let constraint = normalize_constraint(range);
    if constraint.is_empty() {
        return false;
    }
    let Ok(provider) = normalize_full(&normalize(version)) else {
        return false;
    };
    match parse_constraints(&constraint) {
        Ok(groups) => groups
            .iter()
            .any(|and| and.iter().all(|c| c.matches(&provider))),
        Err(()) => false,
    }
}

/// GHSA range to composer constraint: comma = AND (space), operators glued.
pub fn normalize_constraint(range: &str) -> String {
    static GLUE: LazyLock<Regex> = LazyLock::new(|| re(r"(>=|<=|!=|>|<|=)\s+"));
    static WS: LazyLock<Regex> = LazyLock::new(|| re(r"\s+"));
    let range = php_trim(range);
    if range.is_empty() {
        return String::new();
    }
    let range = range.replace(',', " ");
    let range = GLUE.replace_all(&range, "${1}");
    let range = WS.replace_all(&range, " ");
    php_trim(&range).to_string()
}

/// PHP's trim() character set.
pub fn php_trim(s: &str) -> &str {
    s.trim_matches([' ', '\t', '\n', '\r', '\0', '\x0B'])
}

// ---------------------------------------------------------------- PHP version_compare

fn canonicalize(v: &str) -> String {
    let b = v.as_bytes();
    let mut q: Vec<u8> = Vec::with_capacity(b.len() * 2);
    let Some(&first) = b.first() else {
        return String::new();
    };
    q.push(first);
    let mut lp = first;
    let isdig = |c: u8| c.is_ascii_digit();
    let isndig = |c: u8| !c.is_ascii_digit() && c != b'.';
    for &p in &b[1..] {
        let last = *q.last().unwrap_or(&0);
        if matches!(p, b'-' | b'_' | b'+') {
            if last != b'.' {
                q.push(b'.');
            }
        } else if (isndig(lp) && isdig(p)) || (isdig(lp) && isndig(p)) {
            if last != b'.' {
                q.push(b'.');
            }
            q.push(p);
        } else if !p.is_ascii_alphanumeric() {
            if last != b'.' {
                q.push(b'.');
            }
        } else {
            q.push(p);
        }
        lp = p;
    }
    String::from_utf8_lossy(&q).into_owned()
}

fn special_form(form: &str) -> i32 {
    const FORMS: [(&str, i32); 10] = [
        ("dev", 0),
        ("alpha", 1),
        ("a", 1),
        ("beta", 2),
        ("b", 2),
        ("RC", 3),
        ("rc", 3),
        ("#", 4),
        ("pl", 5),
        ("p", 5),
    ];
    FORMS
        .iter()
        .find(|(name, _)| form.starts_with(name))
        .map_or(-1, |&(_, order)| order)
}

fn strtol(s: &str) -> i64 {
    let digits: String = s.chars().take_while(char::is_ascii_digit).collect();
    if digits.is_empty() {
        0
    } else {
        digits.parse().unwrap_or(i64::MAX)
    }
}

fn starts_digit(s: &str) -> bool {
    s.as_bytes().first().is_some_and(u8::is_ascii_digit)
}

/// PHP's `version_compare($a, $b)`: -1, 0 or 1.
pub fn php_version_compare(a: &str, b: &str) -> i32 {
    if a.is_empty() || b.is_empty() {
        return match (a.is_empty(), b.is_empty()) {
            (true, true) => 0,
            (false, _) => 1,
            _ => -1,
        };
    }
    let v1 = if a.starts_with('#') {
        a.to_string()
    } else {
        canonicalize(a)
    };
    let v2 = if b.starts_with('#') {
        b.to_string()
    } else {
        canonicalize(b)
    };
    let p1: Vec<&str> = v1.split('.').collect();
    let p2: Vec<&str> = v2.split('.').collect();
    for (x, y) in p1.iter().zip(&p2) {
        let c = match (starts_digit(x), starts_digit(y)) {
            (true, true) => strtol(x).cmp(&strtol(y)) as i32,
            (false, false) => (special_form(x) - special_form(y)).signum(),
            (true, false) => (special_form("#N#") - special_form(y)).signum(),
            (false, true) => (special_form(x) - special_form("#N#")).signum(),
        };
        if c != 0 {
            return c;
        }
    }
    let n = p1.len().min(p2.len());
    match p1.len().cmp(&p2.len()) {
        Ordering::Greater if starts_digit(p1[n]) => 1,
        Ordering::Greater => php_version_compare(&p1[n..].join("."), "#N#"),
        Ordering::Less if starts_digit(p2[n]) => -1,
        Ordering::Less => php_version_compare("#N#", &p2[n..].join(".")),
        Ordering::Equal => 0,
    }
}

fn php_version_compare_op(a: &str, b: &str, op: &str) -> bool {
    let c = php_version_compare(a, b);
    match op {
        "<" => c < 0,
        "<=" => c <= 0,
        ">" => c > 0,
        ">=" => c >= 0,
        "!=" => c != 0,
        _ => c == 0,
    }
}

/// composer's Constraint::versionCompare (dev- branches never compare).
fn branch_compare(a: &str, b: &str, op: &str, compare_branches: bool) -> bool {
    let (ab, bb) = (a.starts_with("dev-"), b.starts_with("dev-"));
    if op == "!=" && (ab || bb) {
        return a != b;
    }
    if ab && bb {
        return op == "==" && a == b;
    }
    if !compare_branches && (ab || bb) {
        return false;
    }
    php_version_compare_op(a, b, op)
}

// ---------------------------------------------------------------- composer VersionParser

fn group(c: &regex_lite::Captures, i: usize) -> String {
    c.get(i).map_or(String::new(), |m| m.as_str().to_string())
}

fn expand_stability(s: &str) -> String {
    match s.to_lowercase().as_str() {
        "a" => "alpha".into(),
        "b" => "beta".into(),
        "p" | "pl" => "patch".into(),
        "rc" => "RC".into(),
        other => other.into(),
    }
}

/// composer's VersionParser::normalize.
fn normalize_full(version: &str) -> Result<String, ()> {
    static ALIAS: LazyLock<Regex> = LazyLock::new(|| re(r"^([^,\s]+) +as +([^,\s]+)$"));
    static FLAG: LazyLock<Regex> = LazyLock::new(|| re(r"(?i)@(?:stable|RC|beta|alpha|dev)$"));
    static BUILD: LazyLock<Regex> = LazyLock::new(|| re(r"^([^,\s+]+)\+[^\s]+$"));
    static DEV: LazyLock<Regex> = LazyLock::new(|| re(r"(?i)^(.*?)[.-]?dev$"));

    let mut version = php_trim(version).to_string();
    if let Some(c) = ALIAS.captures(&version) {
        version = group(&c, 1);
    }
    if let Some(m) = FLAG.find(&version) {
        version.truncate(m.start());
    }
    if matches!(version.as_str(), "master" | "trunk" | "default") {
        version = format!("dev-{version}");
    }
    if version
        .get(..4)
        .is_some_and(|p| p.eq_ignore_ascii_case("dev-"))
    {
        return Ok(format!("dev-{}", &version[4..]));
    }
    if let Some(c) = BUILD.captures(&version) {
        version = group(&c, 1);
    }

    let matched = if let Some(c) = CLASSICAL.captures(&version) {
        let part = |i| {
            let g = group(&c, i);
            if g.is_empty() { ".0".to_string() } else { g }
        };
        Some((
            format!("{}{}{}{}", group(&c, 1), part(2), part(3), part(4)),
            c,
            5,
        ))
    } else if let Some(c) = DATE.captures(&version) {
        let v: String = group(&c, 1)
            .chars()
            .map(|ch| if ch.is_ascii_digit() { ch } else { '.' })
            .collect();
        Some((v, c, 2))
    } else {
        None
    };
    if let Some((mut v, c, index)) = matched {
        let stability = group(&c, index);
        if !stability.is_empty() {
            if stability == "stable" {
                return Ok(v);
            }
            let suffix = group(&c, index + 1);
            v.push('-');
            v.push_str(&expand_stability(&stability));
            v.push_str(suffix.trim_start_matches(['.', '-']));
        }
        if !group(&c, index + 2).is_empty() {
            v.push_str("-dev");
        }
        return Ok(v);
    }

    if let Some(c) = DEV.captures(&version)
        && let Some(normalized) = normalize_branch(&group(&c, 1))
    {
        return Ok(normalized);
    }
    Err(())
}

/// Numeric branches (`2.1.x`) only; anything else would become `dev-<name>`,
/// which a `-dev` suffixed version must not.
fn normalize_branch(name: &str) -> Option<String> {
    static BRANCH: LazyLock<Regex> = LazyLock::new(|| {
        re(r"(?i)^v?(\d+)(\.(?:\d+|[xX*]))?(\.(?:\d+|[xX*]))?(\.(?:\d+|[xX*]))?$")
    });
    let c = BRANCH.captures(php_trim(name))?;
    let mut v = String::new();
    for i in 1..5 {
        match c.get(i) {
            Some(m) => v.push_str(&m.as_str().replace(['*', 'X'], "x")),
            None => v.push_str(".x"),
        }
    }
    Some(format!("{}-dev", v.replace('x', "9999999")))
}

#[derive(Debug, Clone, PartialEq)]
enum Constraint {
    All,
    Op(&'static str, String),
}

impl Constraint {
    fn op(op: &str, version: String) -> Self {
        let op = match op {
            "" | "=" | "==" => "==",
            "<>" | "!=" => "!=",
            "<" => "<",
            "<=" => "<=",
            ">" => ">",
            _ => ">=",
        };
        Constraint::Op(op, version)
    }

    /// matchSpecific against the provider `== version`.
    fn matches(&self, provider: &str) -> bool {
        match self {
            Constraint::All => true,
            Constraint::Op("==", v) => branch_compare(v, provider, "==", false),
            Constraint::Op(op, v) => branch_compare(provider, v, op, false),
        }
    }
}

/// OR groups of AND constraints.
fn parse_constraints(constraints: &str) -> Result<Vec<Vec<Constraint>>, ()> {
    static OR: LazyLock<Regex> = LazyLock::new(|| re(r"\s*\|\|?\s*"));
    OR.split(php_trim(constraints))
        .map(|or| {
            let mut all = Vec::new();
            for and in split_and(or) {
                all.extend(parse_constraint(and)?);
            }
            Ok(all)
        })
        .collect()
}

/// preg_split('{(?<!^|as|[=>< ,]) *(?<!-)[, ](?!-) *(?!,|as|$)}'): split on a
/// space/comma that is not glued to an operator, a hyphen range or an alias.
fn split_and(s: &str) -> Vec<&str> {
    let b = s.as_bytes();
    let mut parts = Vec::new();
    let mut start = 0;
    let mut i = 1;
    while i < b.len() {
        let before_ok = !b"=>< ,".contains(&b[i - 1]) && !s[..i].ends_with("as");
        if before_ok {
            // ` *` then `[, ]` whose previous char is not '-'
            let mut j = i;
            while j < b.len() && b[j] == b' ' {
                j += 1;
            }
            let mut found = None;
            // try the greedy run first, backtracking to shorter space runs
            let mut k = j;
            loop {
                if k < b.len() && (b[k] == b' ' || b[k] == b',') && b[k - 1] != b'-' {
                    let sep_end = k + 1;
                    if b.get(sep_end) != Some(&b'-') {
                        let mut e = sep_end;
                        while e < b.len() && b[e] == b' ' {
                            e += 1;
                        }
                        // ` *(?!,|as|$)` with backtracking over the spaces
                        let mut f = e;
                        loop {
                            let rest = &s[f..];
                            if !(rest.is_empty() || rest.starts_with(',') || rest.starts_with("as"))
                            {
                                found = Some(f);
                                break;
                            }
                            if f == sep_end {
                                break;
                            }
                            f -= 1;
                        }
                    }
                }
                if found.is_some() || k == i {
                    break;
                }
                k -= 1;
            }
            if let Some(end) = found {
                parts.push(&s[start..i]);
                start = end;
                i = end.max(i + 1);
                continue;
            }
        }
        i += 1;
    }
    parts.push(&s[start..]);
    parts
}

fn manipulate(m: &[String; 5], position: usize, increment: i64) -> Option<String> {
    let mut m = m.clone();
    let mut position = position;
    for i in (1..=4).rev() {
        if i > position {
            m[i] = "0".into();
        } else if i == position && increment != 0 {
            let n = strtol(&m[i]) + increment;
            if n < 0 {
                m[i] = "0".into();
                position -= 1;
                if i == 1 {
                    return None;
                }
            } else {
                m[i] = n.to_string();
            }
        }
    }
    Some(format!("{}.{}.{}.{}", m[1], m[2], m[3], m[4]))
}

fn parse_constraint(constraint: &str) -> Result<Vec<Constraint>, ()> {
    static ALIAS: LazyLock<Regex> = LazyLock::new(|| re(r"^([^,\s]+) +as +([^,\s]+)$"));
    static FLAG: LazyLock<Regex> =
        LazyLock::new(|| re(r"(?i)^([^,\s]*?)@(stable|RC|beta|alpha|dev)$"));
    static REF: LazyLock<Regex> =
        LazyLock::new(|| re(r"(?i)^(dev-[^,\s@]+?|[^,\s@]+?\.x-dev)#.+$"));
    static ANY: LazyLock<Regex> = LazyLock::new(|| re(r"(?i)^(v)?[xX*](\.[xX*])*$"));
    static BASIC: LazyLock<Regex> = LazyLock::new(|| re(r"^(<>|!=|>=?|<=?|==?)?\s*(.*)"));

    let mut constraint = constraint.to_string();
    let mut stability_modifier = None;
    if let Some(c) = ALIAS.captures(&constraint) {
        constraint = group(&c, 1);
    }
    if let Some(c) = FLAG.captures(&constraint) {
        let base = group(&c, 1);
        let flag = group(&c, 2);
        constraint = if base.is_empty() { "*".into() } else { base };
        if flag != "stable" {
            stability_modifier = Some(flag);
        }
    }
    if let Some(c) = REF.captures(&constraint) {
        constraint = group(&c, 1);
    }
    if let Some(c) = ANY.captures(&constraint) {
        if !group(&c, 1).is_empty() || !group(&c, 2).is_empty() {
            return Ok(vec![Constraint::op(">=", "0.0.0.0-dev".into())]);
        }
        return Ok(vec![Constraint::All]);
    }
    let parts = |c: &regex_lite::Captures, offset: usize| -> [String; 5] {
        [
            String::new(),
            group(c, offset + 1),
            group(c, offset + 2),
            group(c, offset + 3),
            group(c, offset + 4),
        ]
    };

    if let Some(c) = TILDE.captures(&constraint) {
        if constraint.starts_with("~>") {
            return Err(());
        }
        let m = parts(&c, 0);
        let mut position = if !m[4].is_empty() {
            4
        } else if !m[3].is_empty() {
            3
        } else if !m[2].is_empty() {
            2
        } else {
            1
        };
        if !group(&c, 8).is_empty() {
            position += 1;
        }
        let suffix =
            if group(&c, 5).is_empty() && group(&c, 7).is_empty() && group(&c, 8).is_empty() {
                "-dev"
            } else {
                ""
            };
        let low = normalize_full(&format!("{}{suffix}", &constraint[1..]))?;
        let high = manipulate(&m, (position - 1).max(1), 1).ok_or(())?;
        return Ok(vec![
            Constraint::op(">=", low),
            Constraint::op("<", format!("{high}-dev")),
        ]);
    }

    if let Some(c) = CARET.captures(&constraint) {
        let m = parts(&c, 0);
        let position = if m[1] != "0" || m[2].is_empty() {
            1
        } else if m[2] != "0" || m[3].is_empty() {
            2
        } else {
            3
        };
        let suffix =
            if group(&c, 5).is_empty() && group(&c, 7).is_empty() && group(&c, 8).is_empty() {
                "-dev"
            } else {
                ""
            };
        let low = normalize_full(&format!("{}{suffix}", &constraint[1..]))?;
        let high = manipulate(&m, position, 1).ok_or(())?;
        return Ok(vec![
            Constraint::op(">=", low),
            Constraint::op("<", format!("{high}-dev")),
        ]);
    }

    if let Some(c) = XRANGE.captures(&constraint) {
        let m = parts(&c, 0);
        let position = if !m[3].is_empty() {
            3
        } else if !m[2].is_empty() {
            2
        } else {
            1
        };
        let low = format!("{}-dev", manipulate(&m, position, 0).ok_or(())?);
        let high = format!("{}-dev", manipulate(&m, position, 1).ok_or(())?);
        if low == "0.0.0.0-dev" {
            return Ok(vec![Constraint::op("<", high)]);
        }
        return Ok(vec![Constraint::op(">=", low), Constraint::op("<", high)]);
    }

    if let Some(c) = HYPHEN.captures(&constraint) {
        // groups: 1 = from, 2..9 = from parts; 10 = to, 11..18 = to parts
        let empty = |i: usize| {
            let g = group(&c, i);
            g.is_empty()
        };
        let low_suffix = if empty(6) && empty(8) && empty(9) {
            "-dev"
        } else {
            ""
        };
        let low = normalize_full(&group(&c, 1))?;
        let to = group(&c, 10);
        let upper = if (!empty(12) && !empty(13)) || !empty(15) || !empty(17) || !empty(18) {
            Constraint::op("<=", normalize_full(&to)?)
        } else {
            normalize_full(&to)?;
            let m = [
                String::new(),
                group(&c, 11),
                group(&c, 12),
                group(&c, 13),
                group(&c, 14),
            ];
            let high = manipulate(&m, if empty(12) { 1 } else { 2 }, 1).ok_or(())?;
            Constraint::op("<", format!("{high}-dev"))
        };
        return Ok(vec![
            Constraint::op(">=", format!("{low}{low_suffix}")),
            upper,
        ]);
    }

    if let Some(c) = BASIC.captures(&constraint) {
        let raw = group(&c, 2);
        let op = group(&c, 1);
        let version = match normalize_full(&raw) {
            Ok(v) => Some(v),
            Err(()) => {
                let dev_like = raw.len() >= 4
                    && raw.ends_with("-dev")
                    && raw
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-./".contains(&b));
                if dev_like {
                    normalize_full(&format!("dev-{}", &raw[..raw.len() - 4])).ok()
                } else {
                    None
                }
            }
        };
        if let Some(mut version) = version {
            let eff = if op.is_empty() { "=" } else { op.as_str() };
            if eff != "=="
                && eff != "="
                && stability_modifier.is_some()
                && parse_stability(&version) == "stable"
            {
                version.push('-');
                version.push_str(stability_modifier.as_deref().unwrap_or(""));
            } else if (eff == "<" || eff == ">=")
                && !MODIFIER_SUFFIX.is_match(&raw)
                && !raw.starts_with("dev-")
            {
                version.push_str("-dev");
            }
            return Ok(vec![Constraint::op(&op, version)]);
        }
    }
    Err(())
}

fn parse_stability(version: &str) -> &'static str {
    static HASH: LazyLock<Regex> = LazyLock::new(|| re(r"#.+$"));
    static STAB: LazyLock<Regex> = LazyLock::new(|| re(&format!(r"(?i){MODIFIER}(?:\+.*)?$")));
    let version = HASH.replace(version, "").into_owned();
    if version.starts_with("dev-") || version.ends_with("-dev") {
        return "dev";
    }
    let lower = version.to_lowercase();
    let Some(c) = STAB.captures(&lower) else {
        return "stable";
    };
    if !group(&c, 3).is_empty() {
        return "dev";
    }
    match group(&c, 1).as_str() {
        "beta" | "b" => "beta",
        "alpha" | "a" => "alpha",
        "rc" => "RC",
        _ => "stable",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_leading_v_and_build_metadata() {
        assert_eq!(normalize("v6.5.0"), "6.5.0");
        assert_eq!(normalize("1.2.3+build.7"), "1.2.3");
        assert_eq!(normalize("7.10.5"), "7.10.5");
    }

    #[test]
    fn satisfies_simple_upper_bound_ranges() {
        assert!(satisfies("6.5.0", "< 6.5.8"));
        assert!(!satisfies("7.10.5", "< 6.5.8"));
    }

    #[test]
    fn comma_means_logical_and() {
        assert!(satisfies("7.4.0", ">= 7.0.0, < 7.4.5"));
        assert!(!satisfies("7.4.5", ">= 7.0.0, < 7.4.5"));
        assert!(!satisfies("6.9.0", ">= 7.0.0, < 7.4.5"));
    }

    #[test]
    fn compares_versions() {
        assert_eq!(compare("7.10.0", "6.5.0"), 1);
        assert_eq!(compare("6.5.0", "7.10.0"), -1);
        assert_eq!(compare("1.0.0", "1.0.0"), 0);
        assert!(greater_than("2.0.0", "1.9.9"));
    }

    #[test]
    fn php_version_compare_semantics() {
        assert_eq!(php_version_compare("1.0.0", "1.0"), 1);
        assert_eq!(php_version_compare("1.0-dev", "1.0"), -1);
        assert_eq!(php_version_compare("1.0.0-beta1", "1.0.0-alpha2"), 1);
        assert_eq!(php_version_compare("1.0.0RC1", "1.0.0"), -1);
        assert_eq!(php_version_compare("1.0pl1", "1.0"), 1);
        assert_eq!(php_version_compare("6.5.0.0", "6.5.8.0-dev"), -1);
    }

    #[test]
    fn npm_and_composer_range_dialects() {
        assert!(satisfies("4.17.4", "<4.17.12"));
        assert!(!satisfies("4.18.1", "<4.17.12"));
        assert!(satisfies("6.5.0", ">=6.0.0,<6.5.8"));
        assert!(satisfies("2.0.1", ">=1.0.0 <1.2.3 || >=2.0.0 <2.0.5"));
        assert!(!satisfies("1.5.0", ">=1.0.0 <1.2.3 || >=2.0.0 <2.0.5"));
        assert!(satisfies("1.0.0", "<= 1.0.0"));
        assert!(satisfies("1.5.0", "1.0.0 - 2.0.0"));
        assert!(satisfies("1.2.9", "~1.2"));
        assert!(!satisfies("2.0.0", "^1.2"));
        assert!(satisfies("3.0.0", "*"));
        assert!(satisfies("1.0.0", "= 1.0.0"));
        // composer: ">= X" means ">= X-dev", so pre-releases of X are inside
        assert!(satisfies("1.0.0-beta1", ">= 1.0.0"));
        assert!(!satisfies("2.0.0-beta1", ">= 1.0.0, < 2.0.0"));
        assert!(!satisfies("not-a-version", "< 2.0.0"));
    }
}
