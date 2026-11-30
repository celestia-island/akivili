//! Shared contract-syntax primitives for the akivili family.
//!
//! Every plugin manifest, scene document, and agent doc leans on the same
//! handful of syntactic rules — what a plugin id looks like, what counts as a
//! SemVer, how a dotted node kind is spelled, which keys an i18n map may
//! carry. Before this crate those rules were written out once per consumer
//! (the registry alone had the kebab rule twice and the id rule in two
//! modules), and a fix in one copy silently left the others behind. This
//! crate is the **single home**: pure functions over `&str`, no dependencies,
//! no I/O, so every consumer — the Rust registry, the loader, and any
//! downstream host such as a scene renderer — can depend on it without
//! pulling in anything else.
//!
//! # What lives here
//!
//! | Function | Rule | Used by |
//! | --- | --- | --- |
//! | [`is_plugin_id`] | `^[a-z0-9][a-z0-9-]*$` | manifest `id`, mesh targets |
//! | [`is_semver`] | semver.org `MAJOR.MINOR.PATCH[-pre][+build]` | manifest `version`, dependency specs |
//! | [`is_kebab`] | `[a-z0-9-]+` (non-empty) | domains, ops, worlds, topics |
//! | [`is_kind_syntax`] | `^[a-z0-9-]+(\.[a-z0-9-]+)+$` (≥ 2 non-empty segments) | dotted node / resource kinds |
//! | [`is_locale_tag`] | BCP-47 canonical shape: `lang[-Script][-REGION][-…]` | `*_i18n` map keys |
//!
//! # What does not
//!
//! Vocabulary membership (is *this* capability in the closed set?), schema
//! versions, and anything that needs the filesystem stay with the consumer:
//! those are *semantics*, not syntax, and this crate only answers "is the
//! spelling well-formed".

/// Checks the `^[a-z0-9][a-z0-9-]*$` plugin-id syntax.
///
/// Must start with a lowercase letter or digit; the rest may also contain
/// `-`. Empty strings and a leading `-` are rejected. The same shape is used
/// for mesh targets.
pub fn is_plugin_id(id: &str) -> bool {
    let mut chars = id.chars();
    match chars.next() {
        Some(c) if c.is_ascii_lowercase() || c.is_ascii_digit() => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// Checks a SemVer string: `MAJOR.MINOR.PATCH` with optional `-prerelease`
/// and `+build` metadata, per semver.org (numeric core identifiers without
/// leading zeros; alphanumeric prerelease/build dot-segments; only
/// purely-numeric prerelease segments forbid leading zeros).
pub fn is_semver(version: &str) -> bool {
    let (core_pre, build) = match version.split_once('+') {
        Some((head, tail)) => (head, Some(tail)),
        None => (version, None),
    };
    let (core, pre) = match core_pre.split_once('-') {
        Some((head, tail)) => (head, Some(tail)),
        None => (core_pre, None),
    };
    let mut core_count = 0usize;
    for segment in core.split('.') {
        core_count += 1;
        if !is_numeric_identifier(segment) {
            return false;
        }
    }
    if core_count != 3 {
        return false;
    }
    if let Some(pre) = pre {
        let valid_seg = |seg: &str| {
            !seg.is_empty()
                && seg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && (seg.bytes().any(|b| !b.is_ascii_digit()) || is_numeric_identifier(seg))
        };
        if !pre.split('.').all(valid_seg) {
            return false;
        }
    }
    if let Some(build) = build {
        let valid_seg = |seg: &str| {
            !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        };
        if !build.split('.').all(valid_seg) {
            return false;
        }
    }
    true
}

/// A numeric SemVer identifier: non-empty digits, no leading zeros (`0`
/// itself is fine). Public because the family also uses it outside SemVer
/// proper (dotted two-digit contract versions).
pub fn is_numeric_identifier(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) && (s.len() == 1 || !s.starts_with('0'))
}

/// `[a-z0-9-]+` (non-empty; used for domains, ops, worlds, topics).
///
/// Unlike [`is_plugin_id`] this does **not** require the first character to
/// be alphanumeric: a leading `-` is accepted here.
pub fn is_kebab(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Checks the `^[a-z0-9-]+(\.[a-z0-9-]+)+$` dotted-kind syntax without a
/// regex engine: at least two non-empty `[a-z0-9-]` segments joined by `.`,
/// so no leading dot, no trailing dot, no `..`.
pub fn is_kind_syntax(kind: &str) -> bool {
    let mut segment_len = 0usize;
    let mut segment_count = 0usize;
    for ch in kind.chars() {
        match ch {
            '.' => {
                if segment_len == 0 {
                    return false; // empty segment (leading dot or "..")
                }
                segment_count += 1;
                segment_len = 0;
            }
            c if c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' => segment_len += 1,
            _ => return false,
        }
    }
    segment_count >= 1 && segment_len > 0 // at least 2 segments, none empty
}

/// Checks a BCP-47 language tag in its **canonical** casing — the shape every
/// `*_i18n` map in the family keys on (`en`, `zh-Hans`, `zh-Hant`, `pt-BR`).
///
/// The grammar accepted is deliberately small and enumerable:
///
/// - `language`: 2 or 3 ASCII **lowercase** letters (`en`, `zh`, `ja`);
/// - an optional `Script`: exactly 4 letters in **Title** case (`Hans`,
///   `Hant`, `Latn`);
/// - an optional `REGION`: exactly 2 ASCII **uppercase** letters (`BR`, `CN`)
///   or exactly 3 digits (`419`);
/// - zero or more *variants*, each 5–8 ASCII alphanumerics or exactly 4
///   starting with a digit (`arevela`, `1996`, `2025`), separated by single
///   hyphens.
///
/// Casing is part of the rule on purpose: `zh-hans` and `EN` are *the same
/// tag* to a case-insensitive matcher but a different *map key*, which is
/// exactly how a translation silently stops being found. A validator that
/// accepted both spellings would let that drift through review. Nothing else
/// is accepted: empty segments (`en-`, `en--US`), the `*` wildcard, whitespace,
/// underscores, extension singletons (`en-x-…`, `en-u-…` — none appear in the
/// corpus; add them when a real key needs one) and grandfathered irregular
/// forms are all rejected.
pub fn is_locale_tag(tag: &str) -> bool {
    let mut segments = tag.split('-');
    let Some(language) = segments.next() else {
        return false;
    };
    let is_lower_alpha = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_lowercase());
    if !(is_lower_alpha(language) && (2..=3).contains(&language.len())) {
        return false;
    }

    let mut rest: Vec<&str> = segments.collect();
    // An empty segment anywhere (`en-`, `en--US`, a trailing `-`) is never a tag.
    if rest.iter().any(|s| s.is_empty()) {
        return false;
    }

    // Optional script: 4 letters, Title case. A 4-letter segment right after
    // the language is judged *as a script*, so `zh-hans` is refused for casing
    // instead of falling through to the variant tail.
    if let Some(first) = rest.first()
        && first.len() == 4
        && first.bytes().all(|b| b.is_ascii_alphabetic())
    {
        let bytes = first.as_bytes();
        if !(bytes[0].is_ascii_uppercase() && bytes[1..].iter().all(|b| b.is_ascii_lowercase())) {
            return false;
        }
        rest.remove(0);
    }

    // Optional region: 2 uppercase letters or 3 digits. `us` (lowercase) is
    // neither a region nor a variant, so a wrongly-cased region is refused.
    if let Some(first) = rest.first()
        && ((first.len() == 2 && first.bytes().all(|b| b.is_ascii_uppercase()))
            || (first.len() == 3 && first.bytes().all(|b| b.is_ascii_digit())))
    {
        rest.remove(0);
    }

    // Variants only: 5–8 ASCII alphanumerics, or exactly 4 starting with a
    // digit. Extension singletons and their subtags are not accepted.
    rest.iter().all(|s| {
        let bytes = s.as_bytes();
        let alnum = bytes.iter().all(|b| b.is_ascii_alphanumeric());
        (alnum && (5..=8).contains(&bytes.len()))
            || (alnum && bytes.len() == 4 && bytes[0].is_ascii_digit())
    })
}

pub mod registry;
pub use registry::{ExtraKeyVerdict, Lane, SECTIONS, SectionSpec, judge_extra_key, section};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plugin_id_starts_alnum_then_lower_digits_or_hyphen() {
        for good in ["a", "0", "excel", "kanban-2", "a-b-c", "x-"] {
            assert!(is_plugin_id(good), "{good:?} must be a valid id");
        }
        for bad in [
            "",
            "-a",
            "Excel",
            "with_underscore",
            "with.dot",
            "with space",
            "中文",
        ] {
            assert!(!is_plugin_id(bad), "{bad:?} must be rejected");
        }
    }

    #[test]
    fn plugin_id_rejects_uppercase_even_when_otherwise_well_formed() {
        // The one-character difference from `is_kebab`: the first char.
        assert!(is_kebab("-lead"));
        assert!(!is_plugin_id("-lead"));
        assert!(is_plugin_id("lead-"));
    }

    #[test]
    fn semver_accepts_the_official_shapes() {
        for good in [
            "0.1.0",
            "1.2.3",
            "0.0.0",
            "1.0.0-alpha",
            "1.0.0-alpha.1",
            "1.0.0-0.3.7",
            "1.0.0-x.7.z.92",
            "1.0.0+20130313144700",
            "1.0.0-beta+exp.sha.5114f85",
            "10.20.30",
        ] {
            assert!(is_semver(good), "{good:?} must be SemVer");
        }
    }

    #[test]
    fn semver_rejects_leading_zeros_in_core_and_numeric_prerelease() {
        // semver.org items 9, 10: numeric identifiers must not have leading zeros.
        for bad in ["01.2.3", "1.02.3", "1.2.03", "1.0.0-01", "1.0.0-00.1"] {
            assert!(!is_semver(bad), "{bad:?} must be rejected (leading zero)");
        }
        // But a purely alphanumeric prerelease segment may start with a digit.
        assert!(is_semver("1.0.0-0a"));
        assert!(is_semver("1.0.0-1.0"));
    }

    #[test]
    fn semver_requires_exactly_three_core_segments() {
        for bad in ["1", "1.2", "1.2.3.4", "", "1.2.x", "v1.2.3"] {
            assert!(!is_semver(bad), "{bad:?} must be rejected (core shape)");
        }
    }

    #[test]
    fn semver_build_and_prerelease_segments_may_not_be_empty_or_bare() {
        for bad in [
            "1.0.0-",
            "1.0.0+",
            "1.0.0-a.",
            "1.0.0+.b",
            "1.0.0-a..b",
            "1.0.0-a b",
            "1.0.0+build metadata",
        ] {
            assert!(!is_semver(bad), "{bad:?} must be rejected");
        }
        assert!(is_semver("1.0.0-a+b"));
        assert!(is_semver("1.0.0+a-b.c"));
    }

    #[test]
    fn semver_only_the_first_plus_splits_build() {
        // `+` inside build is not a second separator; it is an illegal character there.
        assert!(!is_semver("1.0.0+a+b"));
        // The first `-` starts the prerelease; later hyphens are plain characters.
        assert!(is_semver("1.0.0-rc-1"));
    }

    #[test]
    fn kebab_is_non_empty_lower_digits_or_hyphen() {
        for good in [
            "a",
            "-",
            "a-b",
            "0-9",
            "some.topic".split('.').next().unwrap(),
        ] {
            assert!(is_kebab(good), "{good:?} must be kebab");
        }
        for bad in ["", "A", "a_b", "a.b", "a b"] {
            assert!(!is_kebab(bad), "{bad:?} must be rejected");
        }
    }

    #[test]
    fn kind_syntax_needs_two_non_empty_segments() {
        for good in ["a.b", "scene.node", "a-b.c-d", "x.y.z", "1.2"] {
            assert!(is_kind_syntax(good), "{good:?} must be a kind");
        }
        for bad in [
            "", "plain", ".lead", "trail.", "a..b", "a.", ".a.b", "A.b", "a.B", "a b.c", "a_b.c",
        ] {
            assert!(!is_kind_syntax(bad), "{bad:?} must be rejected");
        }
    }

    #[test]
    fn kind_syntax_accepts_a_hyphen_inside_segments() {
        assert!(is_kind_syntax("webgl-interactive.cubes-board"));
        assert!(is_kind_syntax("-.x"));
        assert!(is_kind_syntax("x.-"));
    }

    #[test]
    fn locale_tag_accepts_the_family_corpus() {
        // Every key that appears across the official plugin manifests.
        for good in [
            "en",
            "zh-Hans",
            "zh-Hant",
            "ja",
            "ko",
            "de",
            "fr",
            "es",
            "pt",
            "ru",
            "ar",
            "pt-BR",
            "zh-Hans-CN",
            "en-US",
            "es-419",
            "sr-Latn-RS",
            "hy-Latn-IT-arevela",
            "de-CH-1996",
            "sl-rozaj-biske",
            "zh-2025",
            "es-4190",
        ] {
            assert!(is_locale_tag(good), "{good:?} must be a locale tag");
        }
    }

    #[test]
    fn locale_tag_rejects_non_canonical_casing() {
        // Same tag to a case-insensitive matcher, different map key: refuse.
        for bad in [
            "EN", "en-us", "zh-hans", "ZH-Hans", "zh-HANS", "pt-br", "En",
        ] {
            assert!(!is_locale_tag(bad), "{bad:?} must be rejected (casing)");
        }
    }

    #[test]
    fn locale_tag_rejects_malformed_shapes() {
        for bad in [
            "",
            "e",
            "engl",
            "en-",
            "-en",
            "en--US",
            "zh-",
            "zh-Hans-",
            "en_US",
            "en US",
            "*",
            "en-*",
            "123",
            "e1",
            "en-x-twain",
            "en-u-ca-gregory",
            "en-abcdefghi",
            "zh-Hans-abcdefghi",
        ] {
            assert!(!is_locale_tag(bad), "{bad:?} must be rejected");
        }
    }

    #[test]
    fn locale_tag_script_is_exactly_four_letters_in_title_case() {
        assert!(is_locale_tag("zh-Hans"));
        // 3 letters: neither a script nor a region nor a variant.
        assert!(!is_locale_tag("zh-Han"));
        // 5 letters is not a script; it lands in the tail as a variant — the
        // grammar judges shape, not whether a variant is registered.
        assert!(is_locale_tag("zh-Hansa"));
        // A 4-letter segment right after the language is a script *candidate*
        // and is judged as one: all-lower `hans` is refused for casing and does
        // NOT fall through to the variant tail.
        assert!(!is_locale_tag("zh-hans-CN"));
        assert!(!is_locale_tag("zh-hans"));
        // A 4-digit segment is neither a script (not letters) nor a region
        // (not 3 digits); it lands in the tail as a variant.
        assert!(is_locale_tag("zh-2025"));
    }

    #[test]
    fn locale_tag_region_is_two_upper_or_three_digits() {
        assert!(is_locale_tag("pt-BR"));
        assert!(is_locale_tag("es-419"));
        // 3 characters fit neither a region nor a variant.
        assert!(!is_locale_tag("pt-BR1"));
        assert!(!is_locale_tag("es-41"));
        // 4 digits are not a region but are a digit-led variant.
        assert!(is_locale_tag("es-4190"));
        // A second region after the first is not a variant.
        assert!(!is_locale_tag("en-US-BR"));
    }

    #[test]
    fn locale_tag_variants_follow_the_bcp47_shape() {
        // 5–8 alphanumerics, or exactly 4 starting with a digit.
        assert!(is_locale_tag("en-abcde"));
        assert!(is_locale_tag("en-abcdefgh"));
        assert!(is_locale_tag("en-1996"));
        assert!(!is_locale_tag("en-abcdefghi")); // 9
        assert!(!is_locale_tag("en-abcd")); // 4, digit-less
        assert!(!is_locale_tag("en-abc")); // 3
        // Extension singletons and their subtags are deliberately not accepted.
        assert!(!is_locale_tag("en-x-twain"));
        assert!(!is_locale_tag("en-u-ca-gregory"));
        assert!(!is_locale_tag("en-x"));
    }
}
