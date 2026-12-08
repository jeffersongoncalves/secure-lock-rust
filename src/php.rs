//! Reading decoded JSON/YAML the way PHP arrays behaved in the old CLI, and
//! printing JSON like `json_encode(..., JSON_PRETTY_PRINT)`.

use serde_json::Value;

/// `is_array($v)`: a JSON object or list.
pub fn is_array(v: &Value) -> bool {
    v.is_object() || v.is_array()
}

/// `foreach ($v as $item)`; scalars iterate nothing.
pub fn values(v: &Value) -> Vec<&Value> {
    match v {
        Value::Array(a) => a.iter().collect(),
        Value::Object(o) => o.values().collect(),
        _ => vec![],
    }
}

/// `$v[$key] ?? null` (lists are indexed by their position).
pub fn index<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    let found = match v {
        Value::Object(o) => o.get(key),
        Value::Array(a) => key.parse::<usize>().ok().and_then(|i| a.get(i)),
        _ => None,
    };
    found.filter(|x| !x.is_null())
}

/// `$v[$key]` when it is a non-empty string.
pub fn string<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    index(v, key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
}

/// `array_keys((array) $v)` as strings.
pub fn keys(v: &Value) -> Vec<String> {
    match v {
        Value::Object(o) => o.keys().cloned().collect(),
        Value::Array(a) => (0..a.len()).map(|i| i.to_string()).collect(),
        Value::Null => vec![],
        _ => vec!["0".into()],
    }
}

/// PHP turns decimal-integer string keys into ints, which `is_string($key)` rejects.
pub fn is_int_key(key: &str) -> bool {
    let digits = key.strip_prefix('-').unwrap_or(key);
    !digits.is_empty()
        && digits.bytes().all(|b| b.is_ascii_digit())
        && (digits == "0" || !digits.starts_with('0'))
        && key != "-0"
        && key.parse::<i64>().is_ok()
}

/// `(string) $v` for the scalars an advisory id can be.
pub fn to_text(v: Option<&Value>) -> String {
    match v {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::Bool(true)) => "1".into(),
        _ => String::new(),
    }
}

/// `json_encode($v, JSON_PRETTY_PRINT [| JSON_UNESCAPED_SLASHES])`.
pub fn json_pretty(v: &Value, escape_slashes: bool) -> String {
    let mut buf = Vec::new();
    let formatter = serde_json::ser::PrettyFormatter::with_indent(b"    ");
    let mut ser = serde_json::Serializer::with_formatter(&mut buf, formatter);
    serde::Serialize::serialize(v, &mut ser).expect("serializable");
    let s = String::from_utf8(buf).expect("utf-8");
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if c == '/' && escape_slashes {
            out.push_str("\\/");
        } else if c.is_ascii() {
            out.push(c);
        } else {
            let mut units = [0u16; 2];
            for u in c.encode_utf16(&mut units) {
                out.push_str(&format!("\\u{u:04x}"));
            }
        }
    }
    out
}

/// YAML documents as JSON values (first document; none is null).
pub fn yaml_to_value(y: &yaml_rust2::Yaml) -> Value {
    use yaml_rust2::Yaml;
    match y {
        Yaml::Real(s) => s
            .parse::<f64>()
            .ok()
            .and_then(serde_json::Number::from_f64)
            .map_or(Value::String(s.clone()), Value::Number),
        Yaml::Integer(i) => Value::from(*i),
        Yaml::String(s) => Value::String(s.clone()),
        Yaml::Boolean(b) => Value::Bool(*b),
        Yaml::Array(a) => Value::Array(a.iter().map(yaml_to_value).collect()),
        Yaml::Hash(h) => Value::Object(
            h.iter()
                .map(|(k, v)| (yaml_key(k), yaml_to_value(v)))
                .collect(),
        ),
        _ => Value::Null,
    }
}

fn yaml_key(k: &yaml_rust2::Yaml) -> String {
    use yaml_rust2::Yaml;
    match k {
        Yaml::Real(s) | Yaml::String(s) => s.clone(),
        Yaml::Integer(i) => i.to_string(),
        Yaml::Boolean(true) => "1".into(),
        _ => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn json_like_php() {
        let v = json!({"error": "a/b é", "list": [], "n": null});
        assert_eq!(
            json_pretty(&v, true),
            "{\n    \"error\": \"a\\/b \\u00e9\",\n    \"list\": [],\n    \"n\": null\n}"
        );
        assert_eq!(json_pretty(&json!("a/b"), false), "\"a/b\"");
    }

    #[test]
    fn int_keys() {
        assert!(is_int_key("123"));
        assert!(is_int_key("0"));
        assert!(!is_int_key("0123"));
        assert!(!is_int_key("lodash"));
        assert!(!is_int_key("-0"));
    }
}
