//! HCL subset parser for Terraform files.
//!
//! Hand-rolled recursive-descent parser — no `hcl-rs` dependency. Supports the
//! subset of HCL that appears in Terraform configuration:
//!
//! - `resource "type" "name" { ... }`, `data "type" "name" { ... }` and
//!   `variable "name" { ... }` blocks. Other top-level constructs (comments
//!   aside) are skipped without failing the parse.
//! - Attributes: `key = value`, and nested (possibly labeled) blocks of the
//!   form `key "label" ... { ... }`.
//! - Values: double-quoted strings, heredocs (`<<TAG` / `<<-TAG`), numbers,
//!   booleans, lists (`[...]`), objects/maps (`{...}`), and any other
//!   expression captured verbatim as [`AttributeValue::Opaque`].
//! - Strings containing `${...}` or `%{...}` interpolations are captured as
//!   [`AttributeValue::Opaque`] verbatim; no interpolation is performed.
//! - `#`, `//` and `/* */` comments, and blank lines, are skipped.
//!
//! The parser never panics on arbitrary input: malformed input yields
//! [`ScanError::Parse`] carrying the 1-based line number at which the error
//! was detected, and pathological nesting depth is rejected instead of
//! recursing further.

use std::collections::HashMap;

use crate::model::{FileLocation, ResourceAddress, ScanError};

/// Maximum nesting depth (lists, maps, blocks) the parser will recurse into
/// before reporting an error. Guards against stack overflow on adversarial
/// input.
const MAX_DEPTH: u32 = 128;

// ---------------------------------------------------------------------------
// `AttributeValue` — the typed value representation.
// ---------------------------------------------------------------------------

/// A parsed attribute value.
#[derive(Debug, Clone, PartialEq)]
pub enum AttributeValue {
    /// Plain double-quoted string without interpolation.
    String(String),
    /// Numeric literal.
    Number(f64),
    /// `true` / `false` literal.
    Bool(bool),
    /// `[...]` list of values.
    List(Vec<AttributeValue>),
    /// `{...}` object/map with `key = value` entries.
    Map(HashMap<String, AttributeValue>),
    /// Interpolated (`${...}` / `%{...}`) strings and unrecognized
    /// expressions, captured verbatim.
    Opaque(String),
}

// ---------------------------------------------------------------------------
// `HclDocument` / `ResourceBlock` — top-level parse result types.
// ---------------------------------------------------------------------------

/// The result of parsing one HCL document.
#[derive(Debug, Clone)]
pub struct HclDocument {
    /// All `resource`, `data` and `variable` blocks, sorted by address.
    pub resources: Vec<ResourceBlock>,
}

/// One `resource` / `data` / `variable` block.
#[derive(Debug, Clone)]
pub struct ResourceBlock {
    /// Address such as `aws_s3_bucket.b`, `data.aws_ami.x` or `variable.region`.
    pub address: ResourceAddress,
    /// Type such as `aws_s3_bucket`, `data.aws_ami` or `variable.region`.
    pub resource_type: String,
    /// Attributes and nested blocks of the resource.
    pub attributes: HashMap<String, AttributeValue>,
    /// 1-based location of the block header.
    pub location: FileLocation,
}

// ---------------------------------------------------------------------------
// Index-based parser state.
// Tracks the input string, byte position (always on a char boundary), and the
// 1-based line number of the current position.
// ---------------------------------------------------------------------------

struct Parser<'input> {
    input: &'input str,
    pos: usize,
    line: u32,
    file: String,
}

impl<'input> Parser<'input> {
    fn new(input: &'input str, file: &str) -> Self {
        Self {
            input,
            pos: 0,
            line: 1,
            file: file.to_string(),
        }
    }

    /// Build a [`ScanError::Parse`] for an explicit line number.
    fn err_at(&self, line: u32, msg: impl Into<String>) -> ScanError {
        ScanError::Parse {
            file: self.file.clone(),
            line,
            msg: msg.into(),
        }
    }

    /// Build a [`ScanError::Parse`] for the parser's current line.
    fn err_here(&self, msg: impl Into<String>) -> ScanError {
        self.err_at(self.line, msg)
    }

    fn at_end(&self) -> bool {
        self.pos >= self.input.len()
    }

    fn peek(&self) -> Option<char> {
        self.input[self.pos..].chars().next()
    }

    fn peek2(&self) -> Option<char> {
        self.input[self.pos..].chars().nth(1)
    }

    /// Consume and return the next char, tracking line numbers.
    fn bump(&mut self) -> Option<char> {
        let ch = self.peek()?;
        self.pos += ch.len_utf8();
        if ch == '\n' {
            self.line += 1;
        }
        Some(ch)
    }

    /// Consume `expected` if it is next; report whether it was consumed.
    fn eat(&mut self, expected: char) -> bool {
        if self.peek() == Some(expected) {
            self.bump();
            true
        } else {
            false
        }
    }

    /// Consume chars while `pred` holds, returning them.
    fn take_while(&mut self, pred: impl Fn(char) -> bool) -> String {
        let mut result = String::new();
        while let Some(ch) = self.peek() {
            if !pred(ch) {
                break;
            }
            result.push(ch);
            self.bump();
        }
        result
    }

    /// Skip whitespace, line comments (`#`, `//`) and block comments (`/* */`).
    /// An unterminated block comment consumes the rest of the input.
    fn skip_trivia(&mut self) {
        loop {
            match self.peek() {
                Some(' ') | Some('\t') | Some('\r') | Some('\n') => {
                    self.bump();
                }
                Some('#') => self.skip_line_comment(),
                Some('/') => match self.peek2() {
                    Some('/') => self.skip_line_comment(),
                    Some('*') => self.skip_block_comment(),
                    _ => return,
                },
                _ => return,
            }
        }
    }

    /// Skip to (not past) the next newline.
    fn skip_to_eol(&mut self) {
        while let Some(ch) = self.peek() {
            if ch == '\n' || ch == '\r' {
                break;
            }
            self.bump();
        }
    }

    /// Skip a `#` or `//` comment up to (not past) the next newline.
    fn skip_line_comment(&mut self) {
        self.skip_to_eol();
    }

    /// Skip a `/* */` comment; an unterminated one consumes the rest of input.
    fn skip_block_comment(&mut self) {
        self.bump(); // '/'
        self.bump(); // '*'
        while let Some(ch) = self.bump() {
            if ch == '*' && self.eat('/') {
                return;
            }
        }
    }

    /// Read a double-quoted string whose opening `"` is the next char.
    /// Returns the raw text between the quotes (escape sequences left as
    /// written). Errors on newlines inside the literal and on unterminated
    /// strings.
    fn read_quoted_raw(&mut self) -> Result<String, ScanError> {
        let open_line = self.line;
        if !self.eat('"') {
            return Err(self.err_here("expected '\"'"));
        }
        let mut raw = String::new();
        loop {
            match self.bump() {
                None | Some('\n') => {
                    return Err(self.err_at(open_line, "unterminated string literal"));
                }
                Some('"') => return Ok(raw),
                Some('\\') => match self.peek() {
                    None => return Err(self.err_at(open_line, "unterminated string literal")),
                    Some(escaped) => {
                        raw.push('\\');
                        raw.push(escaped);
                        self.bump();
                    }
                },
                Some(ch) => raw.push(ch),
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Character classification helpers.
// ---------------------------------------------------------------------------

/// Characters that can appear in a bare HCL identifier.
fn is_ident_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_' || c == '-'
}

/// Characters that can appear in identifiers and dotted references
/// (e.g. `var.bucket_name`).
fn is_id_char(c: char) -> bool {
    is_ident_char(c) || c == '.' || c == '/'
}

/// Characters that can appear in a bare attribute key.
fn is_key_char(c: char) -> bool {
    !c.is_whitespace() && !matches!(c, '=' | '{' | '}' | '[' | ']' | ',' | ':' | '"' | '#' | '<')
}

// ---------------------------------------------------------------------------
// Value parsing
// ---------------------------------------------------------------------------

/// Turn raw text captured between quotes into an attribute value: strings
/// containing `${` or `%{` interpolations become [`AttributeValue::Opaque`],
/// everything else becomes a [`AttributeValue::String`] with escapes resolved.
fn attribute_from_raw(raw: String) -> AttributeValue {
    if raw.contains("${") || raw.contains("%{") {
        AttributeValue::Opaque(raw)
    } else {
        AttributeValue::String(unescape(&raw))
    }
}

/// Resolve `\n`, `\t`, `\r`, `\\` and `\"` escapes; unknown escapes are kept
/// verbatim.
fn unescape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('n') => out.push('\n'),
            Some('t') => out.push('\t'),
            Some('r') => out.push('\r'),
            Some('\\') => out.push('\\'),
            Some('"') => out.push('"'),
            Some(other) => {
                out.push('\\');
                out.push(other);
            }
            None => out.push('\\'),
        }
    }
    out
}

/// Parse one value at the current position.
fn parse_value(p: &mut Parser<'_>, depth: u32) -> Result<AttributeValue, ScanError> {
    if depth > MAX_DEPTH {
        return Err(p.err_here("value nesting too deep"));
    }
    p.skip_trivia();
    let Some(ch) = p.peek() else {
        return Err(p.err_here("unexpected end of input, expected a value"));
    };
    match ch {
        '"' => parse_quoted_string(p),
        '<' if p.peek2() == Some('<') => parse_heredoc(p),
        '[' => parse_list(p, depth),
        '{' => parse_map(p, depth),
        '}' | ']' | ',' | '=' => Err(p.err_here(format!("expected a value, found '{ch}'"))),
        c if c.is_ascii_digit() || (c == '-' && p.peek2().is_some_and(|n| n.is_ascii_digit())) => {
            parse_number(p)
        }
        c if c.is_alphanumeric() || c == '_' || c == '.' => parse_ident_or_expression(p),
        _ => parse_expression(p),
    }
}

/// Parse a double-quoted string (opening `"` is next).
fn parse_quoted_string(p: &mut Parser<'_>) -> Result<AttributeValue, ScanError> {
    let raw = p.read_quoted_raw()?;
    Ok(attribute_from_raw(raw))
}

/// Parse a heredoc (`<<TAG` / `<<-TAG` terminated by a line containing only
/// `TAG`).
fn parse_heredoc(p: &mut Parser<'_>) -> Result<AttributeValue, ScanError> {
    let open_line = p.line;
    p.bump(); // '<'
    p.bump(); // '<'
    p.eat('-'); // optional indented-heredoc marker
    let marker = p.take_while(is_id_char);
    if marker.is_empty() {
        return Err(p.err_here("expected heredoc tag after '<<'"));
    }
    p.skip_to_eol();
    p.eat('\r');
    p.eat('\n');

    let mut content = String::new();
    loop {
        if p.at_end() {
            return Err(p.err_at(
                open_line,
                format!("unterminated heredoc (missing '{marker}')"),
            ));
        }
        let line_start = p.pos;
        p.skip_to_eol();
        let line_text = &p.input[line_start..p.pos];
        p.eat('\r');
        p.eat('\n');
        if line_text.trim() == marker {
            break;
        }
        content.push_str(line_text);
        content.push('\n');
    }
    Ok(attribute_from_raw(content))
}

/// Parse a numeric literal (`-?digits(.digits)?([eE][+-]?digits)?`).
fn parse_number(p: &mut Parser<'_>) -> Result<AttributeValue, ScanError> {
    let start = p.pos;
    p.eat('-');
    p.take_while(|c| c.is_ascii_digit());
    if p.eat('.') {
        p.take_while(|c| c.is_ascii_digit());
    }
    if matches!(p.peek(), Some('e') | Some('E')) {
        p.bump();
        p.eat('+');
        p.eat('-');
        p.take_while(|c| c.is_ascii_digit());
    }
    let text = &p.input[start..p.pos];
    text.parse::<f64>()
        .map(AttributeValue::Number)
        .map_err(|_| {
            let line = p.line;
            let msg = format!("invalid number '{text}'");
            p.err_at(line, msg)
        })
}

/// Parse a `[...]` list. Items may be separated by commas and/or newlines.
fn parse_list(p: &mut Parser<'_>, depth: u32) -> Result<AttributeValue, ScanError> {
    p.bump(); // consume '['
    let mut items = Vec::new();
    loop {
        p.skip_trivia();
        match p.peek() {
            None => return Err(p.err_here("unexpected end of input inside list")),
            Some(']') => {
                p.bump();
                return Ok(AttributeValue::List(items));
            }
            Some(',') => return Err(p.err_here("unexpected ',' in list")),
            Some(_) => {}
        }
        items.push(parse_value(p, depth + 1)?);
        p.skip_trivia();
        match p.peek() {
            Some(',') => {
                p.bump();
            }
            Some(']') => {
                p.bump();
                return Ok(AttributeValue::List(items));
            }
            None => {
                return Err(p.err_here("unexpected end of input inside list, expected ']'"));
            }
            Some(_) => {} // next item (newline separated)
        }
    }
}

/// Parse a `{...}` object/map. Entries may be separated by commas and/or
/// newlines; entry keys may be bare or quoted, followed by `=` (or `:`).
fn parse_map(p: &mut Parser<'_>, depth: u32) -> Result<AttributeValue, ScanError> {
    p.bump(); // consume '{'
    let mut entries = HashMap::new();
    loop {
        p.skip_trivia();
        match p.peek() {
            None => return Err(p.err_here("unexpected end of input inside map")),
            Some('}') => {
                p.bump();
                return Ok(AttributeValue::Map(entries));
            }
            Some(',') => return Err(p.err_here("unexpected ',' in map")),
            Some(_) => {}
        }
        let key = parse_key(p)?;
        p.skip_trivia();
        match p.peek() {
            Some('=') | Some(':') => {
                p.bump();
            }
            _ => {
                let msg = format!("expected '=' after map key '{key}'");
                return Err(p.err_here(msg));
            }
        }
        let value = parse_value(p, depth + 1)?;
        entries.insert(key, value);
        p.skip_trivia();
        match p.peek() {
            Some(',') => {
                p.bump();
            }
            Some('}') => {
                p.bump();
                return Ok(AttributeValue::Map(entries));
            }
            None => {
                return Err(p.err_here("unexpected end of input inside map, expected '}'"));
            }
            Some(_) => {} // next entry (newline separated)
        }
    }
}

/// Parse `true` / `false` as a bool, or capture the rest of the line as an
/// opaque expression (e.g. `var.bucket_name`, `concat(var.a, var.b)`).
fn parse_ident_or_expression(p: &mut Parser<'_>) -> Result<AttributeValue, ScanError> {
    let start = p.pos;
    let ident = p.take_while(is_id_char);
    match ident.as_str() {
        "true" => Ok(AttributeValue::Bool(true)),
        "false" => Ok(AttributeValue::Bool(false)),
        _ => Ok(AttributeValue::Opaque(capture_rest_of_line(p, start))),
    }
}

/// Capture everything from `start` to the end of the line as an opaque
/// expression.
fn parse_expression(p: &mut Parser<'_>) -> Result<AttributeValue, ScanError> {
    let start = p.pos;
    let text = capture_rest_of_line(p, start);
    if text.is_empty() {
        return Err(p.err_here("expected a value"));
    }
    Ok(AttributeValue::Opaque(text))
}

/// Consume up to (not past) the end of the line and return the trimmed text
/// from byte offset `start`.
fn capture_rest_of_line(p: &mut Parser<'_>, start: usize) -> String {
    p.skip_to_eol();
    p.input[start..p.pos].trim_end().to_string()
}

// ---------------------------------------------------------------------------
// Key and block parsing
// ---------------------------------------------------------------------------

/// Parse an attribute key: a quoted string or a bare identifier.
fn parse_key(p: &mut Parser<'_>) -> Result<String, ScanError> {
    if p.peek() == Some('"') {
        p.read_quoted_raw()
    } else {
        let key = p.take_while(is_key_char);
        if key.is_empty() {
            return Err(p.err_here("expected an attribute key"));
        }
        Ok(key)
    }
}

/// Consume the `{` that opens a block body.
fn expect_open_brace(p: &mut Parser<'_>) -> Result<(), ScanError> {
    if p.peek() != Some('{') {
        return Err(p.err_here("expected '{' to open block body"));
    }
    p.bump();
    Ok(())
}

/// Parse the header of a `resource` / `data` / `variable` block (the keyword
/// has already been consumed) and return `(resource_type, address)`.
fn parse_block_header(p: &mut Parser<'_>, keyword: &str) -> Result<(String, String), ScanError> {
    p.skip_trivia();
    match keyword {
        "variable" => {
            let name = p.expect_quoted("variable name")?;
            p.skip_trivia();
            expect_open_brace(p)?;
            Ok((format!("variable.{name}"), format!("variable.{name}")))
        }
        "data" => {
            let type_name = p.expect_quoted("data source type")?;
            p.skip_trivia();
            let name = p.expect_quoted("data source name")?;
            p.skip_trivia();
            expect_open_brace(p)?;
            Ok((
                format!("data.{type_name}"),
                format!("data.{type_name}.{name}"),
            ))
        }
        _ => {
            let type_name = p.expect_quoted("resource type")?;
            p.skip_trivia();
            let name = p.expect_quoted("resource name")?;
            p.skip_trivia();
            expect_open_brace(p)?;
            let address = format!("{type_name}.{name}");
            Ok((type_name, address))
        }
    }
}

/// Consume a quoted label, used by [`parse_block_header`].
impl Parser<'_> {
    fn expect_quoted(&mut self, what: &str) -> Result<String, ScanError> {
        if self.peek() != Some('"') {
            let msg = format!("expected quoted {what}");
            return Err(self.err_here(msg));
        }
        self.read_quoted_raw()
    }
}

/// Parse the body of a block: `key = value` attributes and nested (possibly
/// labeled) blocks, up to and including the closing `}`.
fn parse_block_body(
    p: &mut Parser<'_>,
    depth: u32,
) -> Result<HashMap<String, AttributeValue>, ScanError> {
    if depth > MAX_DEPTH {
        return Err(p.err_here("block nesting too deep"));
    }
    let mut attributes = HashMap::new();
    loop {
        p.skip_trivia();
        match p.peek() {
            None => {
                return Err(p.err_here("unexpected end of input: missing '}' to close block"));
            }
            Some('}') => {
                p.bump();
                return Ok(attributes);
            }
            Some(_) => {}
        }
        let key = parse_key(p)?;
        p.skip_trivia();
        match p.peek() {
            Some('=') => {
                p.bump();
                let value = parse_value(p, depth)?;
                attributes.insert(key, value);
            }
            Some('"') | Some('{') => {
                // Nested block: `name "label" ... { ... }` (labels discarded).
                while p.peek() == Some('"') {
                    p.read_quoted_raw()?;
                    p.skip_trivia();
                }
                expect_open_brace(p)?;
                let nested = parse_block_body(p, depth + 1)?;
                attributes.insert(key, AttributeValue::Map(nested));
            }
            _ => {
                let msg = format!("expected '=', '{{' or a quoted label after key '{key}'");
                return Err(p.err_here(msg));
            }
        }
    }
}

/// Skip an unrecognized top-level construct: either a (possibly labeled)
/// balanced `{...}` block, or the rest of the current line. Strings, heredocs
/// and comments inside the block are skipped so their braces cannot unbalance
/// the count. Unterminated constructs are tolerated: scanning continues (or
/// stops at end of input) rather than failing the file.
fn skip_unknown_construct(p: &mut Parser<'_>) {
    loop {
        match p.peek() {
            Some(' ') | Some('\t') => {
                p.bump();
            }
            Some('"') => {
                if p.read_quoted_raw().is_err() {
                    return;
                }
            }
            _ => break,
        }
    }
    if p.peek() != Some('{') {
        p.skip_to_eol();
        return;
    }
    p.bump(); // consume '{'
    let mut depth: u32 = 1;
    while depth > 0 {
        match p.peek() {
            None => return, // tolerate unterminated unknown block
            Some('{') => {
                p.bump();
                depth += 1;
            }
            Some('}') => {
                p.bump();
                depth -= 1;
            }
            Some('"') => {
                let _ = p.read_quoted_raw();
            }
            Some('<') if p.peek2() == Some('<') => {
                let _ = parse_heredoc(p);
            }
            Some('#') => p.skip_line_comment(),
            Some('/') => match p.peek2() {
                Some('/') => p.skip_line_comment(),
                Some('*') => p.skip_block_comment(),
                _ => {
                    p.bump();
                }
            },
            _ => {
                p.bump();
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Top-level parser
// ---------------------------------------------------------------------------

/// Parse HCL input and return an [`HclDocument`] with all recognized
/// `resource`, `data` and `variable` blocks, sorted by address.
///
/// # Errors
///
/// Returns [`ScanError::Parse`] (with `file` and the 1-based `line`) on
/// malformed input. The parser never panics on arbitrary input.
pub fn parse_hcl(input: &str, file: &str) -> Result<HclDocument, ScanError> {
    let mut p = Parser::new(input, file);
    let mut resources = Vec::new();

    loop {
        p.skip_trivia();
        if p.at_end() {
            break;
        }
        let start_line = p.line;
        let keyword = p.take_while(is_ident_char);

        if keyword.is_empty() {
            // Unrecognized character at top level: skip the line to make
            // progress.
            p.skip_to_eol();
            continue;
        }

        match keyword.as_str() {
            "resource" | "data" | "variable" => {
                let (resource_type, address) = parse_block_header(&mut p, keyword.as_str())?;
                let attributes = parse_block_body(&mut p, 0)?;
                resources.push(ResourceBlock {
                    address: ResourceAddress::from(address),
                    resource_type,
                    attributes,
                    location: FileLocation {
                        file: file.to_string(),
                        line: start_line,
                    },
                });
            }
            _ => skip_unknown_construct(&mut p),
        }
    }

    resources.sort_by(|a, b| a.address.as_ref().cmp(b.address.as_ref()));

    Ok(HclDocument { resources })
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    // Test 1: parse_simple_resource_block
    #[test]
    fn parse_simple_resource_block() {
        let input = r#"resource "aws_s3_bucket" "b" {
  bucket = "test"
  acl    = "private"
}"#;

        let result = parse_hcl(input, "main.tf");
        assert!(
            result.is_ok(),
            "parse_hcl should succeed, got: {:?}",
            result.err()
        );
        let doc = result.unwrap();
        assert_eq!(doc.resources.len(), 1, "expected exactly 1 ResourceBlock");

        let block = &doc.resources[0];
        assert_eq!(block.address, ResourceAddress::from("aws_s3_bucket.b"));
        assert_eq!(block.resource_type, "aws_s3_bucket");
        assert_eq!(
            block.attributes["bucket"],
            AttributeValue::String("test".to_string())
        );
        assert_eq!(
            block.attributes["acl"],
            AttributeValue::String("private".to_string())
        );
        assert_eq!(block.location.file, "main.tf");
        assert_eq!(block.location.line, 1);
    }

    // Test 2: parse_nested_attributes
    #[test]
    fn parse_nested_attributes() {
        let input = r#"resource "aws_s3_bucket" "b" {
  server_side_encryption_configuration {
    rule {
      apply_server_side_encryption_by_default {
        sse_algorithm = "AES256"
      }
    }
  }
  tags = ["a", "b"]
}"#;

        let result = parse_hcl(input, "main.tf");
        assert!(
            result.is_ok(),
            "parse_hcl should succeed, got: {:?}",
            result.err()
        );
        let doc = result.unwrap();
        assert_eq!(doc.resources.len(), 1);

        let block = &doc.resources[0];
        assert_eq!(
            block.attributes["tags"],
            AttributeValue::List(vec![
                AttributeValue::String("a".to_string()),
                AttributeValue::String("b".to_string()),
            ]),
            "lists should be preserved as AttributeValue::List"
        );

        let nn = &block.attributes["server_side_encryption_configuration"];
        assert!(
            matches!(nn, AttributeValue::Map(_)),
            "expected Map, got {:?}",
            nn
        );
        if let AttributeValue::Map(inner) = nn {
            let rule_val = &inner["rule"];
            assert!(
                matches!(rule_val, AttributeValue::Map(_)),
                "expected nested Map for rule, got {:?}",
                rule_val
            );
            if let AttributeValue::Map(rule_inner) = rule_val {
                let default_val = &rule_inner["apply_server_side_encryption_by_default"];
                assert!(
                    matches!(default_val, AttributeValue::Map(_)),
                    "expected Map for default, got {:?}",
                    default_val
                );
                if let AttributeValue::Map(default_inner) = default_val {
                    assert_eq!(
                        default_inner["sse_algorithm"],
                        AttributeValue::String("AES256".to_string()),
                        "leaf attribute should be a String inside the deepest Map"
                    );
                }
            }
        } else {
            panic!("expected AttributeValue::Map at server_side_encryption_configuration");
        }
    }

    // Test 3: parse_data_and_variable_blocks
    #[test]
    fn parse_data_and_variable_blocks() {
        let input = r#"data "aws_ami" "x" {
  most_recent = true
}

variable "region" {
  default = "us-east-1"
}"#;

        let result = parse_hcl(input, "variables.tf");
        assert!(result.is_ok());
        let doc = result.unwrap();
        assert_eq!(
            doc.resources.len(),
            2,
            "expected 2 ResourceBlocks (data + variable)"
        );

        let types: Vec<&str> = doc
            .resources
            .iter()
            .map(|r| r.resource_type.as_str())
            .collect();
        assert!(
            types.contains(&"data.aws_ami"),
            "expected resource type data.aws_ami, got: {:?}",
            types
        );
        assert!(
            types.contains(&"variable.region"),
            "expected resource type variable.region, got: {:?}",
            types
        );
        let addresses: Vec<&str> = doc.resources.iter().map(|r| r.address.as_ref()).collect();
        assert!(
            addresses.contains(&"data.aws_ami.x"),
            "expected address data.aws_ami.x"
        );
        assert!(
            addresses.contains(&"variable.region"),
            "expected address variable.region"
        );
    }

    // Test 4: expressions_tolerated_as_opaque
    #[test]
    fn expressions_tolerated_as_opaque() {
        // Interpolated strings and bare expressions are captured verbatim as
        // `Opaque` inside resource blocks; assignments outside resource
        // blocks are skipped without failing the parse.
        let input = r#"resource "aws_s3_bucket" "b" {
  bucket = var.bucket_name
  arn    = "arn:aws:s3:::${var.bucket}"
}

# Assignments below are outside any resource block.
bucket = var.bucket_name
arn = "arn:aws:s3:::${var.bucket""#;

        let result = parse_hcl(input, "test.tf");
        assert!(
            result.is_ok(),
            "parse_hcl should succeed, got: {:?}",
            result.err()
        );
        let doc = result.unwrap();
        assert_eq!(
            doc.resources.len(),
            1,
            "assignments outside resource blocks are skipped"
        );

        let block = &doc.resources[0];
        assert_eq!(
            block.attributes["bucket"],
            AttributeValue::Opaque("var.bucket_name".to_string()),
            "bare expression should be captured verbatim as Opaque"
        );
        assert_eq!(
            block.attributes["arn"],
            AttributeValue::Opaque("arn:aws:s3:::${var.bucket}".to_string()),
            "interpolated string should be captured verbatim as Opaque"
        );
    }

    // Test 5: malformed_input_returns_parse_error
    #[test]
    fn malformed_input_returns_parse_error() {
        let input = r#"resource "aws_s3_bucket" "b" {
  bucket =}"#;

        let result = parse_hcl(input, "main.tf");
        assert!(result.is_err(), "malformed input should return Err");
        match result {
            Err(ScanError::Parse { file, line, msg }) => {
                assert_eq!(file, "main.tf", "error should carry the file name");
                assert_eq!(line, 2, "error should be on line 2");
                assert!(!msg.is_empty(), "error should carry a message");
            }
            other => panic!("expected ScanError::Parse, got {:?}", other),
        }
    }

    // Test 6: proptest_arbitrary_tf_never_panics
    proptest! {
        #![proptest_config(proptest::test_runner::Config::with_cases(1000))]

        #[test]
        fn proptest_arbitrary_tf_never_panics(s in ".*") {
            let _ = parse_hcl(&s, "test.tf");
        }
    }

    // Test 7: proptest_unicode_and_control_chars
    proptest! {
        #![proptest_config(proptest::test_runner::Config::with_cases(1000))]

        #[test]
        fn proptest_unicode_and_control_chars(s in "\\PC*") {
            let _ = parse_hcl(&s, "test.tf");
        }
    }

    // Test 8: multiple_resources_sorted_by_address
    #[test]
    fn multiple_resources_sorted_by_address() {
        let input = r#"resource "aws_instance" "a" {
  ami = "ami-123"
}

resource "aws_s3_bucket" "z" {
  bucket = "my-bucket"
}"#;

        let result = parse_hcl(input, "multi.tf");
        assert!(result.is_ok());
        let doc = result.unwrap();
        assert_eq!(doc.resources.len(), 2);

        let addresses: Vec<&str> = doc.resources.iter().map(|r| r.address.as_ref()).collect();
        assert_eq!(
            addresses,
            vec!["aws_instance.a", "aws_s3_bucket.z"],
            "resources should be sorted by address string"
        );
    }

    // Test 9: attribute_value_equality
    #[test]
    fn attribute_value_equality() {
        let mut map1 = HashMap::new();
        map1.insert("foo".to_string(), AttributeValue::String("bar".to_string()));
        map1.insert("n".to_string(), AttributeValue::Number(42.0));

        let mut map2 = HashMap::new();
        map2.insert("foo".to_string(), AttributeValue::String("bar".to_string()));
        map2.insert("n".to_string(), AttributeValue::Number(42.0));

        let val1 = AttributeValue::Map(map1);
        let val2 = AttributeValue::Map(map2);

        assert_eq!(
            val1, val2,
            "equal nested Maps should be equal via PartialEq"
        );
    }

    // Test 10: empty_file_returns_empty_document
    #[test]
    fn empty_file_returns_empty_document() {
        let result = parse_hcl("", "empty.tf");
        assert!(result.is_ok());
        let doc = result.unwrap();
        assert!(
            doc.resources.is_empty(),
            "empty input should produce empty resources vec"
        );
    }

    // Test 11: comments_and_blank_lines_skipped
    #[test]
    fn comments_and_blank_lines_skipped() {
        let input = r#"# This is a comment

resource "aws_s3_bucket" "b" {
  bucket = "test"
}"#;

        let result = parse_hcl(input, "comments.tf");
        assert!(result.is_ok());
        let doc = result.unwrap();
        assert_eq!(doc.resources.len(), 1);

        let block = &doc.resources[0];
        assert_eq!(block.address, ResourceAddress::from("aws_s3_bucket.b"));
        assert_eq!(block.resource_type, "aws_s3_bucket");
        assert_eq!(
            block.attributes["bucket"],
            AttributeValue::String("test".to_string())
        );
        // After a comment line (line 1), the resource is on line 3
        // (line 1: comment, line 2: blank, line 3: resource)
        assert_eq!(
            block.location.line, 3,
            "resource should be on line 3 after a comment and blank line"
        );
    }
}
