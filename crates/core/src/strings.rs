//! Small string-normalization helpers shared across crates.
//!
//! Port of `packages/core/src/strings.ts`: plain linear scans rather than
//! anchored regexes, which the TS source avoids for ReDoS reasons.

/// Trim every leading and trailing occurrence of `ch` (a single character),
/// leaving interior runs intact.
pub fn trim_char(value: &str, ch: char) -> &str {
    let mut start = 0usize;
    for (i, c) in value.char_indices() {
        if c == ch {
            start = i + c.len_utf8();
        } else {
            break;
        }
    }
    let mut end = value.len();
    if start >= end {
        return "";
    }
    for (i, c) in value.char_indices().rev() {
        if c == ch {
            end = i;
        } else {
            break;
        }
    }
    if start > end {
        return "";
    }
    &value[start..end]
}

/// Strip trailing slashes from an optional URL/path, preserving the input's
/// nullishness so callers can keep their `unwrap_or(fallback)` idiom (`None`
/// and `""` flow straight through).
pub fn strip_trailing_slashes(value: Option<&str>) -> Option<&str> {
    let value = value?;
    let mut end = value.len();
    while end > 0 && value.as_bytes()[end - 1] == b'/' {
        end -= 1;
    }
    Some(&value[..end])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trims_leading_and_trailing_occurrences_of_the_char() {
        assert_eq!(trim_char("//a/b//", '/'), "a/b");
        assert_eq!(trim_char("--a-b--", '-'), "a-b");
    }

    #[test]
    fn leaves_interior_runs_of_the_char_intact() {
        assert_eq!(trim_char("/a//b/", '/'), "a//b");
    }

    #[test]
    fn handles_empty_all_char_and_no_match_inputs() {
        assert_eq!(trim_char("", '/'), "");
        assert_eq!(trim_char("///", '/'), "");
        assert_eq!(trim_char("abc", '/'), "abc");
    }

    #[test]
    fn strips_trailing_slashes_only() {
        assert_eq!(strip_trailing_slashes(Some("https://x/")), Some("https://x"));
        assert_eq!(strip_trailing_slashes(Some("https://x///")), Some("https://x"));
    }

    #[test]
    fn keeps_leading_and_interior_slashes() {
        assert_eq!(strip_trailing_slashes(Some("//a/b")), Some("//a/b"));
    }

    #[test]
    fn preserves_nullish_and_empty_input_for_fallback_callers() {
        assert_eq!(strip_trailing_slashes(None), None);
        assert_eq!(strip_trailing_slashes(Some("")), Some(""));
    }
}
