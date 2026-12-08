//! Installed packages out of composer.lock, package-lock.json /
//! npm-shrinkwrap.json (v1/v2/v3), pnpm-lock.yaml (5/6/9), bun.lock and
//! yarn.lock (classic and berry).

use crate::audit::{Ecosystem, Package};
use crate::php::{index, is_array, is_int_key, keys, string, values, yaml_to_value};
use crate::version::{normalize, php_trim};
use regex_lite::Regex;
use serde_json::Value;
use std::collections::HashSet;
use std::path::Path;
use std::sync::LazyLock;

type Result<T> = std::result::Result<T, String>;

fn package(name: &str, version: &str, dev: bool, source: &str, direct: bool) -> Package {
    Package::new(
        name,
        &normalize(version),
        if source == "composer" {
            Ecosystem::Composer
        } else {
            Ecosystem::Npm
        },
        dev,
        source,
        direct,
    )
}

fn read(path: &str) -> Result<String> {
    if !Path::new(path).is_file() {
        return Err(format!("Lockfile not found: {path}"));
    }
    let bytes = std::fs::read(path).map_err(|_| format!("Could not read lockfile: {path}"))?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

fn decode(path: &str) -> Result<Value> {
    let raw = read(path)?;
    match serde_json::from_str::<Value>(&raw) {
        Ok(v) if is_array(&v) => Ok(v),
        _ => Err(format!("Invalid JSON in lockfile: {path}")),
    }
}

fn yaml(raw: &str) -> std::result::Result<Value, ()> {
    let docs = yaml_rust2::YamlLoader::load_from_str(raw).map_err(|_| ())?;
    Ok(docs.first().map_or(Value::Null, yaml_to_value))
}

pub fn read_composer(path: &str) -> Result<Vec<Package>> {
    let data = decode(path)?;
    let mut packages = Vec::new();
    for (group, dev) in [("packages", false), ("packages-dev", true)] {
        for entry in index(&data, group).map(values).unwrap_or_default() {
            if let (Some(name), Some(version)) = (string(entry, "name"), string(entry, "version")) {
                packages.push(package(name, version, dev, "composer", true));
            }
        }
    }
    Ok(packages)
}

pub fn read_npm(path: &str) -> Result<Vec<Package>> {
    let data = decode(path)?;
    if let Some(map) = index(&data, "packages").filter(|v| is_array(v)) {
        return Ok(read_npm_packages_map(map));
    }
    if let Some(deps) = index(&data, "dependencies").filter(|v| is_array(v)) {
        let mut packages = Vec::new();
        let mut seen = HashSet::new();
        collect_npm_v1(deps, &mut packages, &mut seen, true);
        return Ok(packages);
    }
    Ok(vec![])
}

fn entries(v: &Value) -> Vec<(String, &Value)> {
    match v {
        Value::Object(o) => o.iter().map(|(k, v)| (k.clone(), v)).collect(),
        Value::Array(a) => a
            .iter()
            .enumerate()
            .map(|(i, v)| (i.to_string(), v))
            .collect(),
        _ => vec![],
    }
}

fn read_npm_packages_map(map: &Value) -> Vec<Package> {
    let mut direct = HashSet::new();
    if let Some(root) = index(map, "").filter(|v| is_array(v)) {
        for group in [
            "dependencies",
            "devDependencies",
            "optionalDependencies",
            "peerDependencies",
        ] {
            direct.extend(index(root, group).map(keys).unwrap_or_default());
        }
    }
    let mut packages = Vec::new();
    for (key, entry) in entries(map) {
        if key.is_empty() || is_int_key(&key) || !is_array(entry) {
            continue;
        }
        let Some(pos) = key.rfind("node_modules/") else {
            continue;
        };
        let name = &key[pos + "node_modules/".len()..];
        let Some(version) = string(entry, "version") else {
            continue;
        };
        if name.is_empty() {
            continue;
        }
        let dev = index(entry, "dev") == Some(&Value::Bool(true));
        packages.push(package(name, version, dev, "npm", direct.contains(name)));
    }
    packages
}

fn collect_npm_v1(
    deps: &Value,
    packages: &mut Vec<Package>,
    seen: &mut HashSet<String>,
    direct: bool,
) {
    for (name, entry) in entries(deps) {
        if is_int_key(&name) || !is_array(entry) {
            continue;
        }
        if let Some(version) = string(entry, "version")
            && seen.insert(name.clone())
        {
            let dev = index(entry, "dev") == Some(&Value::Bool(true));
            packages.push(package(&name, version, dev, "npm", direct));
        }
        if let Some(nested) = index(entry, "dependencies").filter(|v| is_array(v)) {
            collect_npm_v1(nested, packages, seen, false);
        }
    }
}

/// [dev, prod] direct dependency names.
fn direct_deps<'a>(
    scopes: impl IntoIterator<Item = &'a Value>,
    dev_groups: &[&str],
) -> (HashSet<String>, HashSet<String>) {
    let (mut dev, mut prod) = (HashSet::new(), HashSet::new());
    for scope in scopes {
        if !is_array(scope) {
            continue;
        }
        prod.extend(index(scope, "dependencies").map(keys).unwrap_or_default());
        for group in dev_groups {
            dev.extend(index(scope, group).map(keys).unwrap_or_default());
        }
    }
    (dev, prod)
}

pub fn read_pnpm(path: &str) -> Result<Vec<Package>> {
    if !Path::new(path).is_file() {
        return Err(format!("Lockfile not found: {path}"));
    }
    let raw = std::fs::read(path).map_err(|_| format!("Invalid YAML in lockfile: {path}"))?;
    let data = yaml(&String::from_utf8_lossy(&raw))
        .map_err(|()| format!("Invalid YAML in lockfile: {path}"))?;
    if !is_array(&data) {
        return Err(format!("Invalid pnpm lockfile: {path}"));
    }
    let lock_version = crate::php::to_text(index(&data, "lockfileVersion"));
    let is_v5 = lock_version.starts_with('5');

    let scopes: Vec<&Value> = match index(&data, "importers").filter(|v| is_array(v)) {
        Some(importers) => values(importers),
        None => vec![&data],
    };
    let (dev_direct, prod_direct) = direct_deps(scopes, &["devDependencies"]);

    let mut packages = Vec::new();
    for (key, meta) in index(&data, "packages").map(entries).unwrap_or_default() {
        if is_int_key(&key) {
            continue;
        }
        let (name, version) = parse_pnpm_key(&key, is_v5);
        if name.is_empty() || version.is_empty() {
            continue;
        }
        let dev = match meta {
            Value::Object(o) if o.contains_key("dev") => o["dev"] == Value::Bool(true),
            _ => dev_direct.contains(&name) && !prod_direct.contains(&name),
        };
        let direct = dev_direct.contains(&name) || prod_direct.contains(&name);
        packages.push(package(&name, &version, dev, "pnpm", direct));
    }
    Ok(packages)
}

fn parse_pnpm_key(key: &str, is_v5: bool) -> (String, String) {
    let key = key.trim_start_matches('/');
    let key = key.split('(').next().unwrap_or("");
    if is_v5 {
        return match key.rfind('/') {
            Some(i) => (key[..i].into(), key[i + 1..].into()),
            None => (String::new(), String::new()),
        };
    }
    parse_name_at_version(key)
}

fn parse_name_at_version(value: &str) -> (String, String) {
    let value = value.trim_start_matches('/');
    match value.rfind('@') {
        None | Some(0) => (String::new(), String::new()),
        Some(i) => (value[..i].into(), value[i + 1..].into()),
    }
}

pub fn read_bun(path: &str) -> Result<Vec<Package>> {
    let raw = read(path)?;
    if raw.starts_with('\0') || !raw.contains('{') {
        return Err("Binary bun.lockb is not supported. Generate a text lockfile with `bun install --save-text-lockfile` (produces bun.lock).".into());
    }
    let data = match serde_json::from_str::<Value>(&strip_jsonc(&raw)) {
        Ok(v) if is_array(&v) => v,
        _ => return Err(format!("Invalid JSON in lockfile: {path}")),
    };
    let workspaces = index(&data, "workspaces").map(values).unwrap_or_default();
    let (dev_direct, prod_direct) =
        direct_deps(workspaces, &["devDependencies", "optionalDependencies"]);

    static VERSIONISH: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^v?\d").unwrap());
    let mut packages = Vec::new();
    for entry in index(&data, "packages").map(values).unwrap_or_default() {
        let resolution = match entry {
            Value::String(s) => Some(s.as_str()),
            v if is_array(v) => index(v, "0").and_then(Value::as_str),
            _ => None,
        };
        let Some(resolution) = resolution else {
            continue;
        };
        let (name, version) = parse_name_at_version(resolution);
        if name.is_empty() || version.is_empty() || !VERSIONISH.is_match(&version) {
            continue;
        }
        let dev = dev_direct.contains(&name) && !prod_direct.contains(&name);
        let direct = dev_direct.contains(&name) || prod_direct.contains(&name);
        packages.push(package(&name, &version, dev, "bun", direct));
    }
    Ok(packages)
}

/// bun.lock is JSONC: drop full-line `//` comments and trailing commas.
fn strip_jsonc(raw: &str) -> String {
    static COMMENT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?m)^\s*//.*$").unwrap());
    static TRAILING: LazyLock<Regex> = LazyLock::new(|| Regex::new(r",(\s*[}\]])").unwrap());
    let raw = COMMENT.replace_all(raw, "");
    TRAILING.replace_all(&raw, "${1}").into_owned()
}

pub fn read_yarn(path: &str) -> Result<Vec<Package>> {
    let raw = read(path)?;
    let (dev_direct, prod_direct) = yarn_direct_deps(path);
    let entries = if raw.contains("__metadata") {
        parse_yarn_berry(&raw, path)?
    } else {
        parse_yarn_classic(&raw)
    };
    let mut seen = HashSet::new();
    let mut packages = Vec::new();
    for (name, version) in entries {
        if name.is_empty() || version.is_empty() || !seen.insert(name.clone()) {
            continue;
        }
        let dev = dev_direct.contains(&name) && !prod_direct.contains(&name);
        let direct = dev_direct.contains(&name) || prod_direct.contains(&name);
        packages.push(package(&name, &version, dev, "yarn", direct));
    }
    Ok(packages)
}

fn parse_yarn_classic(raw: &str) -> Vec<(String, String)> {
    static VERSION: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#"^\s+version\s+"?([^"\s]+)"?"#).unwrap());
    let mut entries = Vec::new();
    let mut names: Vec<String> = Vec::new();
    for line in raw.split("\r\n").flat_map(|l| l.split(['\n', '\r'])) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let trimmed = line.trim_end_matches([' ', '\t', '\n', '\r', '\0', '\x0B']);
        if !line.starts_with(' ') && trimmed.ends_with(':') {
            names = trimmed
                .trim_end_matches(':')
                .split(',')
                .map(|d| descriptor_name(php_trim(d)))
                .filter(|n| !n.is_empty())
                .collect();
            continue;
        }
        if let Some(c) = VERSION.captures(line)
            && !names.is_empty()
        {
            for name in names.drain(..) {
                entries.push((name, c[1].to_string()));
            }
        }
    }
    entries
}

fn parse_yarn_berry(raw: &str, path: &str) -> Result<Vec<(String, String)>> {
    let data = yaml(raw).map_err(|()| format!("Invalid YAML in lockfile: {path}"))?;
    let mut entries = Vec::new();
    for (key, meta) in self::entries(&data) {
        if key == "__metadata" || is_int_key(&key) || !is_array(meta) {
            continue;
        }
        let Some(version) = string(meta, "version") else {
            continue;
        };
        let name = descriptor_name(php_trim(key.split(',').next().unwrap_or("")));
        if !name.is_empty() {
            entries.push((name, version.to_string()));
        }
    }
    Ok(entries)
}

/// lodash@^4.17.21 → lodash, @babel/core@npm:^7 → @babel/core.
fn descriptor_name(descriptor: &str) -> String {
    let d = descriptor.trim_matches(['"', '\'', ' ']);
    match d.rfind('@') {
        None | Some(0) => d.to_string(),
        Some(i) => d[..i].to_string(),
    }
}

fn yarn_direct_deps(lock_path: &str) -> (HashSet<String>, HashSet<String>) {
    let manifest = Path::new(lock_path)
        .parent()
        .unwrap_or(Path::new("."))
        .join("package.json");
    let data = std::fs::read_to_string(&manifest)
        .ok()
        .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
        .filter(is_array);
    match data {
        Some(data) => direct_deps([&data], &["devDependencies", "optionalDependencies"]),
        None => (HashSet::new(), HashSet::new()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn tmp(name: &str, body: &str) -> String {
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "secure-lock-rust-unit-{}-{}",
            std::process::id(),
            N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(name);
        std::fs::write(&path, body).unwrap();
        path.display().to_string()
    }

    fn by_name(packages: Vec<Package>) -> HashMap<String, Package> {
        packages.into_iter().map(|p| (p.name.clone(), p)).collect()
    }

    #[test]
    fn composer_packages_and_dev_packages() {
        let path = tmp(
            "composer.lock",
            r#"{"packages":[{"name":"guzzlehttp/guzzle","version":"v7.10.0"},{"name":"monolog/monolog","version":"3.5.0"}],"packages-dev":[{"name":"phpunit/phpunit","version":"11.0.0"}]}"#,
        );
        let p = read_composer(&path).unwrap();
        assert_eq!(p.len(), 3);
        assert_eq!(p[0].name, "guzzlehttp/guzzle");
        assert_eq!(p[0].current, "7.10.0");
        assert_eq!(p[0].ecosystem, Ecosystem::Composer);
        assert!(!p[0].is_dev);
        assert_eq!(p[2].name, "phpunit/phpunit");
        assert!(p[2].is_dev);
    }

    #[test]
    fn npm_v3_packages_map() {
        let path = tmp(
            "package-lock.json",
            r#"{"lockfileVersion":3,"packages":{"":{"name":"root","dependencies":{"lodash":"^4"}},"node_modules/lodash":{"version":"4.17.21"},"node_modules/@babel/core":{"version":"7.24.0","dev":true},"node_modules/a/node_modules/b":{"version":"1.0.0"}}}"#,
        );
        let p = read_npm(&path).unwrap();
        assert_eq!(p.len(), 3);
        let m = by_name(p);
        assert_eq!(m["lodash"].current, "4.17.21");
        assert!(m["lodash"].is_direct);
        assert!(m["@babel/core"].is_dev);
        assert_eq!(m["@babel/core"].ecosystem, Ecosystem::Npm);
        assert!(!m["@babel/core"].is_direct);
        assert_eq!(m["b"].current, "1.0.0");
        assert!(!m["b"].is_direct);
    }

    #[test]
    fn npm_v1_dependencies_tree() {
        let path = tmp(
            "package-lock.json",
            r#"{"lockfileVersion":1,"dependencies":{"lodash":{"version":"4.17.21"},"eslint":{"version":"8.0.0","dev":true,"dependencies":{"chalk":{"version":"4.1.2","dev":true}}}}}"#,
        );
        let m = by_name(read_npm(&path).unwrap());
        assert_eq!(m.len(), 3);
        assert_eq!(m["lodash"].current, "4.17.21");
        assert!(m["eslint"].is_dev);
        assert_eq!(m["chalk"].current, "4.1.2");
        assert!(!m["chalk"].is_direct);
    }

    #[test]
    fn missing_and_invalid_lockfiles() {
        assert!(read_composer("does-not-exist.lock").is_err());
        let path = tmp("broken.lock", "{not json");
        assert_eq!(
            read_composer(&path).unwrap_err(),
            format!("Invalid JSON in lockfile: {path}")
        );
    }

    #[test]
    fn pnpm_v9() {
        let yaml = "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      lodash:\n        specifier: ^4.17.21\n        version: 4.17.21\n    devDependencies:\n      eslint:\n        specifier: ^8\n        version: 8.0.0\npackages:\n  lodash@4.17.21:\n    resolution: {integrity: sha512-x}\n  '@babel/core@7.24.0':\n    resolution: {integrity: sha512-y}\n  eslint@8.0.0:\n    resolution: {integrity: sha512-z}\n";
        let p = read_pnpm(&tmp("pnpm-lock.yaml", yaml)).unwrap();
        assert_eq!(p.len(), 3);
        let m = by_name(p);
        assert_eq!(m["lodash"].current, "4.17.21");
        assert_eq!(m["lodash"].manager(), "pnpm");
        assert!(!m["lodash"].is_dev);
        assert_eq!(m["@babel/core"].current, "7.24.0");
        assert!(m["eslint"].is_dev);
    }

    #[test]
    fn pnpm_v6() {
        let yaml = "lockfileVersion: '6.0'\ndependencies:\n  lodash:\n    specifier: ^4\n    version: 4.17.21\ndevDependencies:\n  eslint:\n    specifier: ^8\n    version: 8.0.0\npackages:\n  /lodash@4.17.21:\n    dev: false\n  /eslint@8.0.0:\n    dev: true\n  /@babel/core@7.24.0(supports-color@8.1.1):\n    dev: true\n";
        let m = by_name(read_pnpm(&tmp("pnpm-lock.yaml", yaml)).unwrap());
        assert_eq!(m.len(), 3);
        assert!(!m["lodash"].is_dev);
        assert!(m["eslint"].is_dev);
        assert_eq!(m["@babel/core"].current, "7.24.0");
        assert!(m["@babel/core"].is_dev);
    }

    #[test]
    fn pnpm_v5() {
        let yaml = "lockfileVersion: 5.4\ndependencies:\n  lodash: 4.17.21\npackages:\n  /lodash/4.17.21:\n    dev: false\n  /@babel/core/7.24.0:\n    dev: true\n";
        let m = by_name(read_pnpm(&tmp("pnpm-lock.yaml", yaml)).unwrap());
        assert_eq!(m.len(), 2);
        assert_eq!(m["lodash"].current, "4.17.21");
        assert_eq!(m["@babel/core"].current, "7.24.0");
        assert!(m["@babel/core"].is_dev);
    }

    #[test]
    fn bun_text_lockfile() {
        let jsonc = "{\n  \"lockfileVersion\": 1,\n  // bun text lockfile\n  \"workspaces\": {\n    \"\": {\n      \"name\": \"demo\",\n      \"dependencies\": { \"lodash\": \"^4.17.21\" },\n      \"devDependencies\": { \"eslint\": \"^8.0.0\" },\n    },\n  },\n  \"packages\": {\n    \"lodash\": [\"lodash@4.17.21\", \"\", {}, \"sha512-x\"],\n    \"@babel/core\": [\"@babel/core@7.24.0\", \"\", {}, \"sha512-y\"],\n    \"eslint\": [\"eslint@8.0.0\", \"\", {}, \"sha512-z\"],\n  },\n}\n";
        let p = read_bun(&tmp("bun.lock", jsonc)).unwrap();
        assert_eq!(p.len(), 3);
        let m = by_name(p);
        assert_eq!(m["lodash"].current, "4.17.21");
        assert_eq!(m["lodash"].manager(), "bun");
        assert!(!m["lodash"].is_dev);
        assert_eq!(m["@babel/core"].current, "7.24.0");
        assert!(m["eslint"].is_dev);
    }

    #[test]
    fn rejects_binary_bun_lockb() {
        let err = read_bun(&tmp("bun.lockb", "\0\u{1}binary garbage")).unwrap_err();
        assert!(err.contains("Binary bun.lockb is not supported"), "{err}");
    }

    #[test]
    fn yarn_classic_with_package_json() {
        let lock = "# THIS IS AN AUTOGENERATED FILE. DO NOT EDIT THIS FILE DIRECTLY.\n\nlodash@^4.17.21:\n  version \"4.17.21\"\n  resolved \"https://registry.yarnpkg.com/lodash/-/lodash-4.17.21.tgz\"\n  integrity sha512-x\n\n\"@babel/core@^7.0.0\", \"@babel/core@^7.24.0\":\n  version \"7.24.0\"\n  integrity sha512-y\n\neslint@^8.0.0:\n  version \"8.0.0\"\n  integrity sha512-z\n";
        let path = tmp("yarn.lock", lock);
        std::fs::write(
            Path::new(&path).parent().unwrap().join("package.json"),
            r#"{"dependencies":{"lodash":"^4.17.21","@babel/core":"^7.24.0"},"devDependencies":{"eslint":"^8.0.0"}}"#,
        )
        .unwrap();
        let p = read_yarn(&path).unwrap();
        assert_eq!(p.len(), 3);
        let m = by_name(p);
        assert_eq!(m["lodash"].current, "4.17.21");
        assert_eq!(m["lodash"].manager(), "yarn");
        assert!(!m["lodash"].is_dev);
        assert_eq!(m["@babel/core"].current, "7.24.0");
        assert!(m["eslint"].is_dev);
    }

    #[test]
    fn yarn_berry() {
        let lock = "# This file is generated by running \"yarn install\"\n__metadata:\n  version: 8\n  cacheKey: 10\n\n\"lodash@npm:^4.17.21\":\n  version: 4.17.21\n  resolution: \"lodash@npm:4.17.21\"\n\n\"@babel/core@npm:^7.0.0, @babel/core@npm:^7.24.0\":\n  version: 7.24.0\n  resolution: \"@babel/core@npm:7.24.0\"\n";
        let p = read_yarn(&tmp("yarn.lock", lock)).unwrap();
        assert_eq!(p.len(), 2);
        let m = by_name(p);
        assert_eq!(m["lodash"].current, "4.17.21");
        assert_eq!(m["lodash"].manager(), "yarn");
        assert_eq!(m["@babel/core"].current, "7.24.0");
    }
}
