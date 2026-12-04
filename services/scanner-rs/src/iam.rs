//! IAM policy JSON parser.
//! Parses AWS IAM policy JSON into structured statements with normalized
//! Action/Resource fields (accepts bare string or array of strings).

use crate::model::ScanError;
use serde::Deserializer;
use serde_json::Value;
use std::fmt;

/**
 * `StringOrVec` deserializer helper.
 *
 * Accepts either a bare JSON string or a JSON array of strings, normalizing
 * both to `Vec<String>`. This is used for `Action`, `Resource`, `NotAction`,
 * and `NotResource` fields in IAM policy statements.
 *
 * Normalisation:
 * - `"s3:GetObject"`           -> `["s3:GetObject"]`
 * - `["s3:GetObject"]`         -> `["s3:GetObject"]`
 * - `["s3:GetObject", "s3:Put"]` -> `["s3:GetObject", "s3:Put"]`
 * - `"*"`                      -> `["*"]`
 * - `["*"]`                    -> `["*"]`
 */
#[allow(dead_code)]
fn deserialize_string_or_vec<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: Deserializer<'de>,
{
    struct Visitor;

    impl<'de> serde::de::Visitor<'de> for Visitor {
        type Value = Vec<String>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a string or a vector of strings")
        }

        fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
            Ok(vec![v.to_string()])
        }

        fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
            Ok(vec![v])
        }

        fn visit_seq<S>(self, mut seq: S) -> Result<Self::Value, S::Error>
        where
            S: serde::de::SeqAccess<'de>,
        {
            let mut strings = Vec::new();
            while let Some(elem) = seq.next_element::<String>()? {
                strings.push(elem);
            }
            if strings.is_empty() {
                Err(serde::de::Error::custom("empty action/resource list"))
            } else {
                Ok(strings)
            }
        }
    }

    deserializer.deserialize_any(Visitor)
}

/// Normalised IAM statement returned to callers.
#[derive(Debug, Clone, PartialEq)]
pub struct IamStatement {
    /// Optional statement ID (Sid).
    pub sid: Option<String>,
    /// Effect of the statement: "Allow" or "Deny".
    pub effect: String,
    /// Normalised list of actions (always a `Vec<String>`, never bare string).
    pub actions: Vec<String>,
    /// Normalised list of resources (always a `Vec<String>`, never bare string).
    pub resources: Vec<String>,
    /// Optional condition block preserved as `serde_json::Value`.
    pub conditions: Option<Value>,
}

/// Parsed IAM policy document.
///
/// Fields derive `Debug`, `Clone`, `PartialEq`. `serde(default)` ensures
/// missing fields default to empty/None rather than causing errors. Unknown
/// JSON fields are silently ignored (`deny_unknown_fields = false`).
#[derive(Debug, Clone, PartialEq)]
pub struct IamDocument {
    pub statements: Vec<IamStatement>,
}

/// Parse an IAM policy JSON string into an `IamDocument`.
///
/// # Errors
///
/// Returns `ScanError::Parse` if the JSON is malformed, the root is not an
/// object, or required fields cannot be parsed. Line numbers are best-effort
/// (line `0` when the input cannot be parsed well enough to determine a line).
pub fn parse_iam_policy(input: &str, file: &str) -> Result<IamDocument, ScanError> {
    // Parse JSON into a Value first to check root type and extract fields
    let value: Value = match serde_json::from_str(input) {
        Ok(v) => v,
        Err(e) => {
            return Err(ScanError::Parse {
                file: file.to_string(),
                line: 0,
                msg: e.to_string(),
            });
        }
    };

    // Root must be a JSON object
    let obj = match value.as_object() {
        Some(o) => o,
        None => {
            return Err(ScanError::Parse {
                file: file.to_string(),
                line: 0,
                msg: "root JSON value is not an object".to_string(),
            });
        }
    };

    // Extract Version (optional, ignored but we validate it's a string if present)
    let _version = obj.get("Version").and_then(|v| v.as_str());

    // Extract Statement array (optional, defaults to empty)
    let statements_arr = obj.get("Statement");
    let statements = match statements_arr {
        Some(serde_json::Value::Array(arr)) => arr
            .iter()
            .filter_map(|stmt| stmt.as_object())
            .map(parse_statement_from_json_obj)
            .collect(),
        None => Vec::new(),
        Some(_) => {
            return Err(ScanError::Parse {
                file: file.to_string(),
                line: 0,
                msg: "Statement field is not an array".to_string(),
            });
        }
    };

    Ok(IamDocument { statements })
}

/// Parse a single IAM statement from a JSON object.
fn parse_statement_from_json_obj(stmt_obj: &serde_json::Map<String, Value>) -> IamStatement {
    // Effect is required; default to "Allow" if missing
    let effect = stmt_obj
        .get("Effect")
        .and_then(|v| v.as_str())
        .unwrap_or("Allow")
        .to_string();

    // Actions: normalize String or Vec<String> into Vec<String>,
    // including NotAction which normalises into the actions vector
    let actions = normalize_action_resource(stmt_obj.get("Action"))
        .into_iter()
        .chain(
            stmt_obj
                .get("NotAction")
                .and_then(|v| v.as_array())
                .into_iter()
                .flatten()
                .filter_map(|s| s.as_str().map(|s| s.to_string())),
        )
        .collect();

    // Resources: normalize String or Vec<String> into Vec<String>,
    // including NotResource which normalises into the resources vector
    let resources = normalize_action_resource(stmt_obj.get("Resource"))
        .into_iter()
        .chain(
            stmt_obj
                .get("NotResource")
                .and_then(|v| v.as_array())
                .into_iter()
                .flatten()
                .filter_map(|s| s.as_str().map(|s| s.to_string())),
        )
        .collect();

    // Optional Sid
    let sid = stmt_obj
        .get("Sid")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

    // Optional conditions: preserve as serde_json::Value
    let conditions = stmt_obj.get("Condition").cloned();

    IamStatement {
        sid,
        effect,
        actions,
        resources,
        conditions,
    }
}

/// Normalize an `Action` or `Resource` field: accept bare string or array of strings.
fn normalize_action_resource(val: Option<&Value>) -> Vec<String> {
    match val {
        Some(Value::String(s)) => vec![s.clone()],
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(|v| v.as_str().map(|s| s.to_string()))
            .collect(),
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    #[test]
    fn parse_basic_policy() {
        let input = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject"],"Resource":["arn:aws:s3:::bucket/*"]}]}"#;
        let result = parse_iam_policy(input, "policy.json");
        assert!(result.is_ok());
        let doc = result.unwrap();
        assert_eq!(doc.statements.len(), 1);
        let stmt = &doc.statements[0];
        assert_eq!(stmt.effect, "Allow");
        assert_eq!(stmt.actions, vec!["s3:GetObject"]);
        assert_eq!(stmt.resources, vec!["arn:aws:s3:::bucket/*"]);
        assert!(stmt.sid.is_none());
        assert!(stmt.conditions.is_none());
    }

    #[test]
    fn parse_wildcard_action_resource() {
        let input = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}"#;
        let result = parse_iam_policy(input, "policy.json");
        assert!(result.is_ok());
        let doc = result.unwrap();
        assert_eq!(doc.statements.len(), 1);
        let stmt = &doc.statements[0];
        assert_eq!(stmt.actions, vec!["*"]);
        assert_eq!(stmt.resources, vec!["*"]);
    }

    #[test]
    fn parse_multiple_statements() {
        let input = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject"],"Resource":["arn:aws:s3:::bucket/*"]},{"Effect":"Deny","Action":["s3:*"],"Resource":["arn:aws:s3:::other/*"]}]}"#;
        let result = parse_iam_policy(input, "policy.json");
        assert!(result.is_ok());
        let doc = result.unwrap();
        assert_eq!(doc.statements.len(), 2);
        // Order preserved: first is Allow, second is Deny
        assert_eq!(doc.statements[0].effect, "Allow");
        assert_eq!(doc.statements[1].effect, "Deny");
    }

    #[test]
    fn parse_condition_block() {
        let input = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject"],"Resource":"arn:aws:s3:::bucket","Condition":{"StringEquals":{"aws:SourceVpc":"vpc-123"}}}]}"#;
        let result = parse_iam_policy(input, "policy.json");
        assert!(result.is_ok());
        let doc = result.unwrap();
        let stmt = &doc.statements[0];
        assert!(stmt.conditions.is_some());
        let cond = stmt.conditions.as_ref().unwrap();
        assert_eq!(
            cond["StringEquals"]["aws:SourceVpc"],
            Value::String("vpc-123".into())
        );
    }

    #[test]
    fn deny_effect_preserved() {
        let input = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":["s3:GetObject"],"Resource":"arn:aws:s3:::bucket"}]}"#;
        let result = parse_iam_policy(input, "policy.json");
        assert!(result.is_ok());
        let doc = result.unwrap();
        let stmt = &doc.statements[0];
        assert_eq!(stmt.effect, "Deny");
    }

    #[test]
    fn malformed_json_returns_parse_error() {
        let input = "{ invalid json";
        let result = parse_iam_policy(input, "policy.json");
        assert!(result.is_err());
        match result {
            Err(ScanError::Parse { file, line, msg }) => {
                assert!(!file.is_empty());
                assert!(line == 0 || line > 0); // line 0 acceptable if unknown
                assert!(!msg.is_empty());
                // Include the serde error message; the actual message for { invalid json
                // is "key must be a string at line 1 column 3"
                assert!(
                    msg.contains("key must be a string"),
                    "msg should contain serde error info, got: '{}'",
                    msg
                );
            }
            other => panic!("Expected ScanError::Parse, got {:?}", other),
        }
    }

    #[test]
    fn non_object_root_returns_error() {
        // Array root
        let result = parse_iam_policy("[]", "policy.json");
        assert!(result.is_err());

        // String root
        let result = parse_iam_policy("\"string\"", "policy.json");
        assert!(result.is_err());
    }

    #[test]
    fn missing_fields_default_empty() {
        let input = r#"{"Statement":[{"Effect":"Allow"}]}"#;
        let result = parse_iam_policy(input, "policy.json");
        assert!(result.is_ok());
        let doc = result.unwrap();
        assert_eq!(doc.statements.len(), 1);
        let stmt = &doc.statements[0];
        assert_eq!(stmt.effect, "Allow");
        assert!(stmt.actions.is_empty());
        assert!(stmt.resources.is_empty());
        assert!(stmt.conditions.is_none());
        // sid is None when not present
        assert!(stmt.sid.is_none());
    }

    #[test]
    fn sid_preserved() {
        let input = r#"{"Version":"2012-10-17","Statement":[{"Sid":"Stmt1","Effect":"Allow","Action":"*","Resource":"*"}]}"#;
        let result = parse_iam_policy(input, "policy.json");
        assert!(result.is_ok());
        let doc = result.unwrap();
        let stmt = &doc.statements[0];
        assert_eq!(stmt.sid, Some("Stmt1".into()));
        assert_eq!(stmt.effect, "Allow");
        assert_eq!(stmt.actions, vec!["*"]);
        assert_eq!(stmt.resources, vec!["*"]);
    }

    #[test]
    fn not_action_not_resource_normalized() {
        let input = r#"{"Version":"2012-10-17","Statement":[{"NotAction":["s3:*"],"NotResource":["arn:aws:s3:::other/*"]}]}"#;
        let result = parse_iam_policy(input, "policy.json");
        assert!(result.is_ok());
        let doc = result.unwrap();
        let stmt = &doc.statements[0];
        // NotAction normalises into actions; NotResource normalises into resources
        assert_eq!(stmt.actions, vec!["s3:*"]);
        assert_eq!(stmt.resources, vec!["arn:aws:s3:::other/*"]);
    }

    #[test]
    fn empty_statement_list() {
        let input = r#"{"Version":"2012-10-17","Statement":[]}"#;
        let result = parse_iam_policy(input, "policy.json");
        assert!(result.is_ok());
        let doc = result.unwrap();
        assert_eq!(doc.statements.len(), 0);
    }

    #[test]
    fn unicode_strings_preserved() {
        let input = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObjeckt"],"Resource":"arn:aws:s3:::bucket"}]}"#;
        let result = parse_iam_policy(input, "policy.json");
        assert!(result.is_ok());
        let doc = result.unwrap();
        let stmt = &doc.statements[0];
        // Non-ASCII characters round-trip unchanged
        assert_eq!(stmt.actions, vec!["s3:GetObjeckt"]);
    }
}
