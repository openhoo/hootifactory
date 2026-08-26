//! A deliberately small parser for the Erlang term config that lives in a Hex
//! release tarball's `metadata.config`. The file is a flat sequence of
//! `{Key, Value}.` terms, e.g.:
//!
//! ```text
//! {<<"name">>,<<"package1">>}.
//! {<<"version">>,<<"1.0.0">>}.
//! {<<"licenses">>,[<<"MIT">>,<<"Apache-2.0">>]}.
//! {<<"requirements">>,[[{<<"name">>,<<"poison">>},{<<"requirement">>,<<"~> 1.0">>}]]}.
//! ```
//!
//! We model exactly the value shapes Hex emits for the keys we surface:
//! binaries (`<<"...">>`), lists of binaries, booleans, and (for
//! `requirements`) a list of proplists. Anything we cannot model is ignored —
//! the raw tarball remains the source of truth.
//!
//! Port of `packages/registry-hex/src/hex-metadata-config.ts`. One documented
//! deviation: the TS `parseBinary` escape branch forgets to advance the cursor
//! past `\X`, so any backslash inside a binary livelocks the TS parser (its own
//! test suite hangs on the escaped-quote vector). This port consumes both
//! characters — the behavior every test vector in the TS suite defines.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// A single dependency requirement, mirroring Hex's `requirements` proplist.
/// Only `requirement` is mandatory; `optional` (defaults false) and `app`
/// (the OTP application name, defaults to the dep name) are carried so the
/// repository resource and HTTP-API release can emit the real Dependency
/// shape rather than forcing every dep to `optional:false`/`app:<dep>`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedHexRequirement {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub optional: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app: Option<String>,
    pub requirement: String,
}

/// `ParsedHexMetadataConfig`: the keys we surface from a `metadata.config`.
/// Absent keys serialize omitted (parity with TS `undefined` fields).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedHexMetadataConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_tools: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub licenses: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requirements: Option<BTreeMap<String, ParsedHexRequirement>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

/// A char-cursor tokenizer over the term config text. Chars (not bytes) keep
/// the TS string-indexing semantics for non-ASCII payloads.
struct Cursor {
    chars: Vec<char>,
    pos: usize,
}

impl Cursor {
    fn new(text: &str) -> Self {
        Self { chars: text.chars().collect(), pos: 0 }
    }

    fn len(&self) -> usize {
        self.chars.len()
    }

    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    fn starts_with(&self, pat: &str) -> bool {
        pat.chars().enumerate().all(|(i, p)| self.chars.get(self.pos + i) == Some(&p))
    }

    /// Skip whitespace (`,` counts as whitespace, mirroring the TS tokenizer)
    /// and Erlang `%` line comments.
    fn skip_ws(&mut self) {
        while self.pos < self.len() {
            let ch = self.chars[self.pos];
            if ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' || ch == ',' {
                self.pos += 1;
                continue;
            }
            if ch == '%' {
                while self.pos < self.len() && self.chars[self.pos] != '\n' {
                    self.pos += 1;
                }
                continue;
            }
            break;
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
enum Term {
    Str(String),
    Bool(bool),
    List(Vec<Term>),
    Proplist(BTreeMap<String, Term>),
}

/// Maximum nesting depth for parsed terms. `metadata.config` is
/// attacker-supplied (it rides inside the publish tarball), and the parser is
/// recursive-descent, so a deeply nested list/tuple could otherwise overflow
/// the call stack and surface as a 500 instead of a clean 400. Real Hex
/// configs nest at most a few levels (`requirements` → proplist → value), so
/// 64 is far above any legitimate input.
const MAX_TERM_DEPTH: usize = 64;

/// Erlang binary escapes emitted by term formatting (`~p`). Escapes not listed
/// here fall through to their literal escaped character so unmodeled input can
/// never crash the parser.
fn binary_escape(ch: char) -> char {
    match ch {
        'b' => '\u{8}',  // backspace
        'd' => '\u{7f}', // delete
        'e' => '\u{1b}', // escape
        'f' => '\u{c}',  // form feed
        'n' => '\n',
        'r' => '\r',
        's' => ' ',
        't' => '\t',
        'v' => '\u{b}', // vertical tab
        other => other,
    }
}

/// Parse a single Erlang binary literal `<<"...">>` at the cursor, or `None`.
fn parse_binary(c: &mut Cursor) -> Option<String> {
    if !c.starts_with("<<\"") {
        return None;
    }
    c.pos += 3;
    let mut out = String::new();
    while c.pos < c.len() {
        let ch = c.chars[c.pos];
        if ch == '\\' {
            let next = c.chars.get(c.pos + 1).copied();
            let Some(next) = next else { break };
            out.push(binary_escape(next));
            c.pos += 2;
            continue;
        }
        if ch == '"' {
            break;
        }
        out.push(ch);
        c.pos += 1;
    }
    // Consume closing `">>`.
    if !c.starts_with("\">>") {
        return None;
    }
    c.pos += 3;
    Some(out)
}

/// True when `ch` is a structural delimiter (or end-of-input) bounding an atom.
fn is_atom_end(ch: Option<char>) -> bool {
    matches!(
        ch,
        None | Some(',')
            | Some(']')
            | Some('}')
            | Some('.')
            | Some(' ')
            | Some('\t')
            | Some('\r')
            | Some('\n')
    )
}

/// Skip a bracketed structure that is too deeply nested to parse, tracking the
/// open/close bracket balance non-recursively so a deeply nested input can
/// never overflow the stack. Stops at end-of-input if the structure is
/// unbalanced.
fn skip_nested(c: &mut Cursor, open: char, close: char) {
    let mut depth = 0usize;
    while c.pos < c.len() {
        let ch = c.chars[c.pos];
        c.pos += 1;
        if ch == open {
            depth += 1;
        } else if ch == close {
            depth -= 1;
            if depth == 0 {
                return;
            }
        }
    }
}

/// Skip an unmodeled token up to the next structural delimiter.
fn skip_token(c: &mut Cursor) {
    while c.pos < c.len() {
        let ch = c.chars[c.pos];
        if ch == ',' || ch == ']' || ch == '}' || ch == '.' {
            break;
        }
        c.pos += 1;
    }
}

/// Parse any term (binary, boolean atom, list, tuple) at the cursor. Returns
/// `None` on a shape we don't model.
fn parse_term(c: &mut Cursor, depth: usize) -> Option<Term> {
    c.skip_ws();
    let ch = c.peek()?;
    if ch == '<' {
        return parse_binary(c).map(Term::Str);
    }
    // Guard the recursive cases against stack overflow on hostile input. We
    // must still consume the opening bracket/brace and skip past the over-deep
    // structure so the outer loop keeps making forward progress.
    if ch == '[' {
        if depth >= MAX_TERM_DEPTH {
            skip_nested(c, '[', ']');
            return None;
        }
        return parse_list(c, depth + 1);
    }
    if ch == '{' {
        if depth >= MAX_TERM_DEPTH {
            skip_nested(c, '{', '}');
            return None;
        }
        return parse_tuple(c, depth + 1);
    }
    // The `true`/`false` boolean atoms are the only atoms we surface (Hex's
    // `optional` requirement flag uses them); recognize them before falling
    // through.
    if c.starts_with("true") && is_atom_end(c.chars.get(c.pos + 4).copied()) {
        c.pos += 4;
        return Some(Term::Bool(true));
    }
    if c.starts_with("false") && is_atom_end(c.chars.get(c.pos + 5).copied()) {
        c.pos += 5;
        return Some(Term::Bool(false));
    }
    // Atoms/numbers/etc. we don't surface: skip the token so the outer loop
    // can recover.
    skip_token(c);
    None
}

fn parse_list(c: &mut Cursor, depth: usize) -> Option<Term> {
    if c.peek() != Some('[') {
        return None;
    }
    c.pos += 1;
    let mut items = Vec::new();
    loop {
        c.skip_ws();
        if c.peek() == Some(']') {
            c.pos += 1;
            return Some(Term::List(items));
        }
        c.peek()?;
        let before = c.pos;
        if let Some(term) = parse_term(c, depth) {
            items.push(term);
        }
        // `parse_term` can stall on a stray delimiter (e.g. `}`/`.` inside a
        // list); force forward progress so a malformed term config cannot spin
        // forever.
        if c.pos == before {
            c.pos += 1;
        }
    }
}

/// Parse a tuple `{Key, Value, ...}` into a single-pair proplist. Only the
/// first `{Key, Value}` pair is recorded; any further tuple elements are
/// consumed (for forward progress) but discarded. This single-pair shape is
/// what [`merge_proplist`] relies on when collapsing a proplist literal into
/// one map.
fn parse_tuple(c: &mut Cursor, depth: usize) -> Option<Term> {
    if c.peek() != Some('{') {
        return None;
    }
    c.pos += 1;
    let key = parse_term(c, depth);
    c.skip_ws();
    let value = parse_term(c, depth);
    // Skip any remaining tuple elements up to the closing brace. Guarantee
    // forward progress: `parse_term` returns without advancing on a stray
    // `]`/`.`, which would otherwise hang on malformed input like `{a,b,]`.
    while c.pos < c.len() && c.peek() != Some('}') {
        let before = c.pos;
        let _ = parse_term(c, depth);
        c.skip_ws();
        if c.pos == before {
            c.pos += 1;
        }
    }
    if c.peek() == Some('}') {
        c.pos += 1;
    }
    let mut map = BTreeMap::new();
    if let (Some(Term::Str(key)), Some(value)) = (key, value) {
        map.insert(key, value);
    }
    Some(Term::Proplist(map))
}

fn as_string(term: Option<&Term>) -> Option<String> {
    match term {
        Some(Term::Str(s)) => Some(s.clone()),
        _ => None,
    }
}

fn as_string_list(term: Option<&Term>) -> Option<Vec<String>> {
    let Term::List(items) = term? else { return None };
    let out: Vec<String> = items.iter().filter_map(|t| as_string(Some(t))).collect();
    (!out.is_empty()).then_some(out)
}

/// Merge a proplist value into a single map. The parser emits each
/// `{Key, Value}` tuple as its own single-pair proplist, so a proplist literal
/// `[{<<"name">>,...},{<<"requirement">>,...}]` arrives as an *array* of those
/// single-pair objects (or, defensively, a lone object). This collapses either
/// shape into one keyed map.
fn merge_proplist(term: Term) -> BTreeMap<String, Term> {
    let mut out = BTreeMap::new();
    let items: Vec<Term> = match term {
        Term::List(items) => items,
        single => vec![single],
    };
    for item in items {
        if let Term::Proplist(props) = item {
            for (k, v) in props {
                out.insert(k, v);
            }
        }
    }
    out
}

/// Map Hex's `requirements` (a list of proplists with `name`/`requirement`
/// plus the optional `optional`/`app` keys) to a flat map keyed by dependency
/// name. `app` and `optional` are carried through so callers can emit the real
/// Hex Dependency shape instead of hardcoding `optional:false`/`app:<name>`.
fn as_requirements(term: Option<&Term>) -> Option<BTreeMap<String, ParsedHexRequirement>> {
    let Term::List(items) = term? else { return None };
    let mut out = BTreeMap::new();
    for item in items {
        let props = merge_proplist(item.clone());
        let name = as_string(props.get("name"));
        let requirement = as_string(props.get("requirement"));
        if let (Some(name), Some(requirement)) = (name, requirement) {
            let mut req = ParsedHexRequirement { requirement, ..Default::default() };
            if let Some(Term::Bool(optional)) = props.get("optional") {
                req.optional = Some(*optional);
            }
            if let Some(app) = as_string(props.get("app")) {
                req.app = Some(app);
            }
            out.insert(name, req);
        }
    }
    (!out.is_empty()).then_some(out)
}

/// Parse the top-level `{Key, Value}.` terms of a Hex `metadata.config`.
pub fn parse_hex_metadata_config(text: &str) -> ParsedHexMetadataConfig {
    let mut c = Cursor::new(text);
    let mut top: BTreeMap<String, Term> = BTreeMap::new();
    while c.pos < c.len() {
        c.skip_ws();
        if c.peek().is_none() {
            break;
        }
        if c.peek() != Some('{') {
            // Not a top-level tuple — skip to the next statement terminator
            // and retry.
            while c.pos < c.len() && c.peek() != Some('.') {
                c.pos += 1;
            }
            c.pos += 1;
            continue;
        }
        if let Some(tuple) = parse_tuple(&mut c, 0)
            && let Term::Proplist(props) = tuple
        {
            for (k, v) in props {
                top.insert(k, v);
            }
        }
        // Consume the trailing `.` statement terminator.
        c.skip_ws();
        if c.peek() == Some('.') {
            c.pos += 1;
        }
    }

    let requirements = as_requirements(top.get("requirements"));
    ParsedHexMetadataConfig {
        name: as_string(top.get("name")),
        version: as_string(top.get("version")),
        app: as_string(top.get("app")),
        description: as_string(top.get("description")),
        licenses: as_string_list(top.get("licenses")),
        build_tools: as_string_list(top.get("build_tools")),
        requirements,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_well_known_scalar_list_and_requirements_keys() {
        let text = [
            "{<<\"name\">>,<<\"demo\">>}.",
            "{<<\"app\">>,<<\"demo\">>}.",
            "{<<\"version\">>,<<\"1.2.3\">>}.",
            "{<<\"description\">>,<<\"a demo package\">>}.",
            "{<<\"licenses\">>,[<<\"MIT\">>,<<\"Apache-2.0\">>]}.",
            "{<<\"build_tools\">>,[<<\"mix\">>,<<\"rebar3\">>]}.",
            "{<<\"requirements\">>,[[{<<\"name\">>,<<\"poison\">>},{<<\"app\">>,<<\"poison\">>},{<<\"requirement\">>,<<\"~> 1.0\">>},{<<\"optional\">>,false}],[{<<\"name\">>,<<\"jason\">>},{<<\"requirement\">>,<<\">= 1.0.0\">>}]]}.",
        ]
        .join("\n");
        let parsed = parse_hex_metadata_config(&text);
        assert_eq!(parsed.name.as_deref(), Some("demo"));
        assert_eq!(parsed.app.as_deref(), Some("demo"));
        assert_eq!(parsed.version.as_deref(), Some("1.2.3"));
        assert_eq!(parsed.description.as_deref(), Some("a demo package"));
        assert_eq!(
            parsed.licenses.as_deref(),
            Some(vec!["MIT".to_string(), "Apache-2.0".to_string()]).as_deref()
        );
        assert_eq!(
            parsed.build_tools.as_deref(),
            Some(vec!["mix".to_string(), "rebar3".to_string()]).as_deref()
        );
        let reqs = parsed.requirements.expect("requirements parsed");
        assert_eq!(
            reqs.get("poison").unwrap(),
            &ParsedHexRequirement {
                requirement: "~> 1.0".into(),
                optional: Some(false),
                app: Some("poison".into()),
            }
        );
        assert_eq!(
            reqs.get("jason").unwrap(),
            &ParsedHexRequirement { requirement: ">= 1.0.0".into(), optional: None, app: None }
        );
    }

    #[test]
    fn ignores_unknown_keys_and_oddly_shaped_values() {
        let text = [
            "{<<\"name\">>,<<\"demo\">>}.",
            "{<<\"version\">>,<<\"1.0.0\">>}.",
            "{<<\"app\">>,<<\"demo\">>}.",
            "{<<\"elixir\">>,<<\"~> 1.14\">>}.",
            "{<<\"maintainers\">>,[<<\"Alice\">>]}.",
            "{<<\"files\">>,[<<\"lib\">>,<<\"mix.exs\">>]}.",
            "{<<\"some_atom_value\">>,undefined}.",
        ]
        .join("\n");
        let parsed = parse_hex_metadata_config(&text);
        assert_eq!(parsed.name.as_deref(), Some("demo"));
        assert_eq!(parsed.version.as_deref(), Some("1.0.0"));
        assert_eq!(parsed.app.as_deref(), Some("demo"));
        assert_eq!(parsed.description, None);
        assert_eq!(parsed.licenses, None);
        assert_eq!(parsed.build_tools, None);
        assert_eq!(parsed.requirements, None);
    }

    #[test]
    fn handles_escaped_quotes_inside_a_binary() {
        // TS regression: the original parser livelocked here; this port must
        // recover the quoted word and continue parsing.
        let text =
            "{<<\"description\">>,<<\"a \\\"quoted\\\" word\">>}.\n{<<\"name\">>,<<\"demo\">>}.";
        let parsed = parse_hex_metadata_config(text);
        assert_eq!(parsed.description.as_deref(), Some("a \"quoted\" word"));
        assert_eq!(parsed.name.as_deref(), Some("demo"));
    }

    #[test]
    fn decodes_erlang_escape_sequences_inside_a_binary() {
        let text = "{<<\"description\">>,<<\"line1\\nline2\\ttab\\r\">>}.";
        let parsed = parse_hex_metadata_config(text);
        assert_eq!(parsed.description.as_deref(), Some("line1\nline2\ttab\r"));
    }

    #[test]
    fn returns_empty_for_unrelated_text() {
        assert_eq!(parse_hex_metadata_config("garbage without terms"), Default::default());
        assert_eq!(parse_hex_metadata_config(""), Default::default());
    }

    #[test]
    fn drops_requirements_entries_lacking_name_or_requirement() {
        let text = "{<<\"requirements\">>,[[{<<\"app\">>,<<\"x\">>}],[{<<\"name\">>,<<\"ok\">>},{<<\"requirement\">>,<<\"1.0\">>}]]}.";
        let reqs = parse_hex_metadata_config(text).requirements.unwrap();
        assert_eq!(
            reqs,
            BTreeMap::from([(
                "ok".to_string(),
                ParsedHexRequirement { requirement: "1.0".into(), ..Default::default() }
            )])
        );
    }

    #[test]
    fn extracts_optional_and_app_from_requirement_proplist() {
        let text = "{<<\"requirements\">>,[[{<<\"name\">>,<<\"poison\">>},{<<\"app\">>,<<\"poison_app\">>},{<<\"requirement\">>,<<\"~> 1.0\">>},{<<\"optional\">>,true}]]}.";
        let reqs = parse_hex_metadata_config(text).requirements.unwrap();
        assert_eq!(
            reqs.get("poison").unwrap(),
            &ParsedHexRequirement {
                requirement: "~> 1.0".into(),
                optional: Some(true),
                app: Some("poison_app".into()),
            }
        );
    }

    #[test]
    fn does_not_stack_overflow_on_deeply_nested_input() {
        // Attacker-supplied `metadata.config`: pathologically nested values
        // must neither overflow the stack nor hang the parser, and a
        // well-formed term after over-deep input is still recovered.
        let deep_list =
            format!("{{<<\"licenses\">>,{}{}}}.", "[".repeat(50_000), "]".repeat(50_000));
        let deep_tuple = format!("{{<<\"x\">>,{}{}}}.", "{".repeat(50_000), "}".repeat(50_000));
        for text in [&deep_list, &deep_tuple] {
            let _ = parse_hex_metadata_config(text);
        }
        let recovered = format!("{deep_list}\n{{<<\"name\">>,<<\"demo\">>}}.");
        assert_eq!(parse_hex_metadata_config(&recovered).name.as_deref(), Some("demo"));
    }

    #[test]
    fn terminates_on_malformed_input_without_hanging() {
        for text in [
            "{<<\"licenses\">>,[}]}.",
            "{<<\"licenses\">>,[.]}.",
            "{<<\"name\">>,<<\"demo\">>,]}.",
            "{<<\"requirements\">>,[[}]]}.\n{<<\"name\">>,<<\"demo\">>}.",
            "[[[[",
            "{{{{",
        ] {
            let _ = parse_hex_metadata_config(text);
        }
        let recovered = "{<<\"licenses\">>,[}]}.\n{<<\"name\">>,<<\"demo\">>}.";
        assert_eq!(parse_hex_metadata_config(recovered).name.as_deref(), Some("demo"));
    }

    #[test]
    fn serializes_with_ts_field_names_omitting_absent_keys() {
        let parsed = parse_hex_metadata_config("{<<\"name\">>,<<\"demo\">>}.");
        assert_eq!(serde_json::to_value(&parsed).unwrap(), json!({ "name": "demo" }));
    }
}
