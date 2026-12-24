// SPDX-License-Identifier: Apache-2.0

//! The Public Suffix List as Debian installs it, read as publicsuffix.org's
//! algorithm reads it -- and its internationalised rules held to the
//! Punycode the list itself writes beside them, and to names whose ASCII
//! form is known.

use std::sync::LazyLock;

use atomos_dhcp::name::DomainName;
use atomos_dhcp::suffixes::{self, Error, SuffixList};
use proptest::prelude::{prop_assert, proptest};

/// Debian's list, as `publicsuffix` installs it on the build machine
/// (`ci/host-setup.sh`) and on an image.
static DEBIAN_TEXT: LazyLock<String> = LazyLock::new(|| {
    std::fs::read_to_string(suffixes::DEBIAN).unwrap_or_else(|error| {
        panic!(
            "{}: {} (ci/host-setup.sh installs Debian's publicsuffix)",
            suffixes::DEBIAN,
            atomos_error::said(&error)
        )
    })
});

/// Debian's list, read.
static DEBIAN_LIST: LazyLock<SuffixList> = LazyLock::new(|| {
    suffixes::read(&DEBIAN_TEXT)
        .unwrap_or_else(|error| panic!("Debian's list: {}", atomos_error::said(&error)))
});

/// `text` as a name.
fn listed_name(text: &str) -> DomainName {
    text.parse()
        .unwrap_or_else(|error| panic!("{text}: {}", atomos_error::said(&error)))
}

/// The rules of Debian's list, as its text writes them.
fn written_rules() -> Vec<&'static str> {
    DEBIAN_TEXT
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .filter(|rule| !rule.starts_with("//"))
        .collect()
}

#[test]
fn debian_s_list_is_read_whole() {
    let rules = written_rules();
    assert!(rules.len() > 5000, "{} rules", rules.len());
    // Every rule held, each its own: the internationalised ones encoded to
    // a name of their own each.
    assert_eq!(DEBIAN_LIST.len(), rules.len());
    assert!(!DEBIAN_LIST.is_empty());
}

#[test]
fn public_suffixes_of_both_sections_are_refused_and_registrable_names_are_not() {
    // The ICANN section and the private one.
    for public in ["com", "co.uk", "github.io", "box", "jp"] {
        assert!(
            DEBIAN_LIST.is_public_suffix(&listed_name(public)),
            "{public}"
        );
    }
    for registrable in [
        "example.com",
        "example.co.uk",
        "atomos.github.io",
        "fritz.box",
        "kawasaki.jp",
        "lan",
        "home",
        "internal",
    ] {
        assert!(
            !DEBIAN_LIST.is_public_suffix(&listed_name(registrable)),
            "{registrable}"
        );
    }
}

#[test]
fn a_wildcard_names_every_child_but_its_exceptions_and_its_top_level_domain_is_public() {
    let rules = written_rules();
    for rule in ["*.ck", "!www.ck", "*.kawasaki.jp", "!city.kawasaki.jp"] {
        assert!(rules.contains(&rule), "{rule} is in Debian's list");
    }
    assert!(DEBIAN_LIST.is_public_suffix(&listed_name("anything.ck")));
    assert!(!DEBIAN_LIST.is_public_suffix(&listed_name("www.ck")));
    assert!(!DEBIAN_LIST.is_public_suffix(&listed_name("deeper.anything.ck")));
    assert!(DEBIAN_LIST.is_public_suffix(&listed_name("anything.kawasaki.jp")));
    assert!(!DEBIAN_LIST.is_public_suffix(&listed_name("city.kawasaki.jp")));
    // `ck` itself, which only `*.ck` names: the implicit rule `*` holds
    // for a top-level domain the list knows.
    assert!(DEBIAN_LIST.is_public_suffix(&listed_name("ck")));
}

#[test]
fn every_ascii_rule_is_a_public_suffix_and_a_name_under_it_only_by_a_wildcard() {
    let rules = written_rules();
    let wildcards: Vec<&str> = rules
        .iter()
        .filter_map(|rule| rule.strip_prefix("*."))
        .collect();
    let mut held = 0;
    for rule in rules
        .iter()
        .filter(|rule| rule.is_ascii() && !rule.starts_with('*') && !rule.starts_with('!'))
    {
        assert!(DEBIAN_LIST.is_public_suffix(&listed_name(rule)), "{rule}");
        let under = listed_name(&format!("atomosprobe.{rule}"));
        assert_eq!(
            DEBIAN_LIST.is_public_suffix(&under),
            wildcards.contains(rule),
            "{under}"
        );
        held += 1;
    }
    assert!(held > 5000, "{held} rules");
}

#[test]
fn every_internationalised_rule_is_held_as_the_punycode_the_list_annotates_it_with() {
    // The list writes, above some of its internationalised rules, the rule
    // in its ASCII form: `// xn--fiqs8s ("Zhongguo/China", ...)` over the
    // two Chinese characters of China, `// xn--4dbgdty6c.xn--4dbrk0ce.` over
    // Israel's academic suffix in Hebrew. Each such form is a public suffix
    // of the list as read -- the encoder and the list agree.
    let lines: Vec<&str> = DEBIAN_TEXT.lines().collect();
    let mut annotated = 0;
    for pair in lines.windows(2) {
        let (Some(comment), Some(rule)) = (
            pair[0].strip_prefix("// xn--"),
            pair[1].split_whitespace().next(),
        ) else {
            continue;
        };
        if rule.starts_with("//") {
            continue;
        }
        let form = format!(
            "xn--{}",
            comment
                .split_whitespace()
                .next()
                .unwrap_or_default()
                .trim_end_matches('.')
        );
        assert!(
            DEBIAN_LIST.is_public_suffix(&listed_name(&form)),
            "{rule}, annotated {form}"
        );
        let alone = suffixes::read(rule)
            .unwrap_or_else(|error| panic!("{rule}: {}", atomos_error::said(&error)));
        assert!(
            alone.is_public_suffix(&listed_name(&form)),
            "{rule} alone as {form}"
        );
        annotated += 1;
    }
    assert!(annotated >= 30, "{annotated} annotated rules");
}

#[test]
fn known_internationalised_names_are_encoded_as_rfc_3492_encodes_them() {
    let list = suffixes::read(
        "b\u{fc}cher\nm\u{fc}nchen.de\n\u{440}\u{444}\n\u{4e2d}\u{56fd}\n\u{516c}\u{53f8}.cn\n",
    )
    .expect("read");
    for form in [
        "xn--bcher-kva",
        "xn--mnchen-3ya.de",
        "xn--p1ai",
        "xn--fiqs8s",
        "xn--55qx5d.cn",
    ] {
        assert!(list.is_public_suffix(&listed_name(form)), "{form}");
    }
    assert_eq!(list.len(), 5);
}

#[test]
fn comments_empty_lines_and_words_after_a_rule_are_no_rules() {
    let list = suffixes::read(
        "// ===BEGIN ICANN DOMAINS===\n\n   \nexample.test  // a comment after it\n// end\n",
    )
    .expect("read");
    assert_eq!(list.len(), 1);
    assert!(list.is_public_suffix(&listed_name("example.test")));
    // `test`, the top-level domain the rule ends in, is one by the
    // implicit rule `*`; a top-level domain no rule ends in is none.
    assert!(list.is_public_suffix(&listed_name("test")));
    assert!(!list.is_public_suffix(&listed_name("other")));
    assert!(!list.is_public_suffix(&listed_name("www.example.test")));
    // Upper case in a rule is DNS's lower case.
    let list = suffixes::read("Example.TEST\n").expect("read");
    assert!(list.is_public_suffix(&listed_name("example.test")));
}

#[test]
fn a_rule_that_names_no_domain_is_refused_with_its_line() {
    for (text, line, rule) in [
        ("com\na..b\n", 2, "a..b"),
        ("a.*.b\n", 1, "a.*.b"),
        ("\n\n*\n", 3, "*"),
        ("!\n", 1, "!"),
        ("under_score.test\n", 1, "under_score.test"),
    ] {
        let error = suffixes::read(text).expect_err(text);
        assert_eq!(
            error,
            Error::Rule {
                line,
                rule: rule.to_owned()
            }
        );
        assert_eq!(
            error.to_string(),
            format!("line {line}: {rule:?} is no rule of a domain's labels")
        );
    }
    // A label whose Punycode overflows the encoder's counts: no rule.
    let long = format!("{}\u{10ffff}", "a".repeat(5000));
    assert!(matches!(
        suffixes::read(&long),
        Err(Error::Rule { line: 1, .. })
    ));
}

#[test]
fn a_list_without_a_rule_is_refused() {
    for text in ["", "// only a comment\n\n"] {
        let error = suffixes::read(text).expect_err(text);
        assert_eq!(error, Error::Empty);
        assert_eq!(error.to_string(), "no rule");
    }
    assert!(SuffixList::default().is_empty());
    assert_eq!(SuffixList::default().len(), 0);
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn a_label_no_rule_ends_in_is_never_a_public_suffix(label in "[a-z][a-z0-9]{0,20}") {
        let name = listed_name(&label);
        let listed = written_rules()
            .iter()
            .any(|rule| rule.rsplit('.').next() == Some(label.as_str()));
        prop_assert!(listed || !DEBIAN_LIST.is_public_suffix(&name), "{label}");
        let registered = listed_name(&format!("{label}.example.com"));
        prop_assert!(!DEBIAN_LIST.is_public_suffix(&registered), "{registered}");
    }
}
