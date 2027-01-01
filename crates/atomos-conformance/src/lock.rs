// SPDX-License-Identifier: Apache-2.0

//! R22.61, the screen lock that cannot be switched off (decision 0340, the
//! owner, 2026-12-24): on a machine with a desktop session no page, key,
//! configuration or settings write turns the lock off.
//!
//! The lock's delay is held by construction: the settings daemon's
//! `idle::LockDelay` is made only within one to fifteen minutes, GNOME's
//! "never" read as the longest. What a type cannot hold is GNOME's two
//! keys that switch the lock off outright --
//! `org.gnome.desktop.screensaver lock-enabled` and
//! `org.gnome.desktop.lockdown disable-lock-screen` -- which the desktop's
//! schemas still carry. [`RULE`]: no string of any crate's code outside its
//! tests names either key, and no text file under a crate's `data/` -- a
//! schema, an override, a dconf profile -- says either, so that nothing of
//! atomos reads, writes or defaults them. Tests may: a claim that the lock
//! holds whatever the keys say writes them.
//!
//! A key is named where it stands as a word of its own: the characters
//! beside it are no letter, digit or hyphen. A Rust file the rule cannot
//! read is a finding (fail closed); a file under `data/` that is no UTF-8
//! is no text -- an icon, a picture -- and is passed. What it cannot see,
//! said: a key's name put together from pieces at run time, which review
//! holds.

use crate::helpers::{Kind, production_lexemes};
use crate::syntax::{is_production, within_crate};
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

/// The rulebook's rule, its id the book's own number (decision 0279).
const ID: &str = "R22.61";

/// The crates, whose code and data the rule reads.
const PLACES: &[&str] = &["crates/"];

/// This file, whose cases write what the rule finds.
const OWN_SOURCE: &str = "crates/atomos-conformance/src/lock.rs";

/// GNOME's keys that switch the screen lock off.
const SWITCHES: [&str; 2] = ["lock-enabled", "disable-lock-screen"];

/// What a finding says, after the key it names.
const INSTEAD: &str = "a key that switches the screen lock off, which no part of atomos reads, \
                       writes or defaults: the lock cannot be switched off, only its delay is \
                       chosen, through the settings daemon's idle::LockDelay (decision 0340)";

/// Whether `character` continues a key's name.
const fn continues(character: char) -> bool {
    character.is_ascii_alphanumeric() || character == '-'
}

/// The first of [`SWITCHES`] that `text` names as a word of its own.
fn named(text: &str) -> Option<&'static str> {
    SWITCHES.into_iter().find(|key| {
        text.match_indices(key).any(|(start, _)| {
            let before = text[..start].chars().next_back();
            let after = text[start + key.len()..].chars().next();
            !before.is_some_and(continues) && !after.is_some_and(continues)
        })
    })
}

/// A finding at `line` and `column` of `path` that it names `key`.
fn finding(path: &str, line: usize, column: usize, key: &str) -> Finding {
    Finding {
        path: path.to_owned(),
        line,
        column,
        rule: ID,
        message: format!("names {key}, {INSTEAD}"),
    }
}

/// Every string of the crates' code and every line of their data that
/// names a key switching the lock off.
fn check(tree: &Tree) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (path, bytes) in tree.under(PLACES) {
        if path == OWN_SOURCE {
            continue;
        }
        if is_production(path) {
            match production_lexemes(path, bytes, ID) {
                Err(unread) => findings.push(unread),
                Ok(lexemes) => {
                    findings.extend(lexemes.iter().filter_map(|lexeme| match &lexeme.kind {
                        Kind::Text(text) => {
                            named(text).map(|key| finding(path, lexeme.line, lexeme.column, key))
                        }
                        _ => None,
                    }));
                }
            }
        } else if within_crate(path).starts_with("data/")
            && let Ok(text) = std::str::from_utf8(bytes)
        {
            findings.extend(text.lines().enumerate().filter_map(|(number, line)| {
                named(line).map(|key| finding(path, number + 1, 0, key))
            }));
        }
    }
    findings
}

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "nothing of atomos reads, writes or defaults a key that switches the screen lock off",
    verifies: &[],
    // Security (decision 0279): that no key switches the lock off is the
    // property itself (decision 0340); its delay is a construction,
    // atomos-settingsd's LockDelay.
    class: Class::Security,
    set: Set::Lint,
    // A file's findings rest on that file alone: its strings outside its
    // own tests, or its lines under `data/`.
    reach: Reach::File {
        kinds: &[],
        context: &[],
    },
    places: PLACES,
    reads: Reads::Tokens,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "a settings daemon that reads lock-enabled",
            files: &[(
                "crates/atomos-settingsd/src/idle.rs",
                "fn f(s: &Settings) -> bool { s.boolean(\"lock-enabled\") }",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-settingsd/src/idle.rs",
                line: 1,
                says: "names lock-enabled, a key that switches the screen lock off",
            }]),
        },
        Breaker {
            name: "the lockdown key in a macro's string",
            files: &[(
                "crates/atomos-shell/src/lock.rs",
                "fn f() { g!(\"org.gnome.desktop.lockdown disable-lock-screen\"); }",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-shell/src/lock.rs",
                line: 1,
                says: "names disable-lock-screen, a key that switches the screen lock off",
            }]),
        },
        Breaker {
            name: "a schema's override that sets it off",
            files: &[(
                "crates/atomos-alpha/data/00-atomos.gschema.override",
                "[org.gnome.desktop.screensaver]\nlock-enabled=false\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/data/00-atomos.gschema.override",
                line: 2,
                says: "names lock-enabled, a key that switches the screen lock off",
            }]),
        },
        Breaker {
            name: "a build script's dconf text",
            files: &[(
                "crates/atomos-alpha/build.rs",
                "const DB: &str = \"[org/gnome/desktop/lockdown]\\ndisable-lock-screen=true\\n\";",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/build.rs",
                line: 1,
                says: "names disable-lock-screen, a key that switches the screen lock off",
            }]),
        },
        Breaker {
            name: "a source the lexer refuses",
            files: &[("crates/atomos-alpha/src/lib.rs", "fn f() { \"open }")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/src/lib.rs",
                line: 0,
                says: "is no Rust the rule can read",
            }]),
        },
    ]),
    passers: Cases::of(&[Case {
        name: "the keys in comments and tests, longer names, and data that names neither",
        files: &[
            (
                "crates/atomos-alpha/src/lib.rs",
                "//! GNOME's `lock-enabled` is read by nothing.\n\
                 /// Not `disable-lock-screen` either.\n\
                 const A: &str = \"scroll-lock-enabled\";\n\
                 const B: &str = \"lock-enabled-at-boot\";\n\
                 const C: &str = \"idle-delay\";\n\
                 #[cfg(test)]\nmod tests { const K: &str = \"lock-enabled\"; }\n",
            ),
            (
                "crates/atomos-alpha/tests/lock.rs",
                "fn f() { set(\"org.gnome.desktop.screensaver\", \"lock-enabled\", false); }",
            ),
            (
                "crates/atomos-alpha/data/style.css",
                ".lock { color: red; }\n",
            ),
        ],
        links: &[],
    }]),
};

#[cfg(test)]
mod tests {
    use super::{RULE, named};
    use crate::{Finding, Tree};

    /// Verifies: decision 0340 (R22.61). Technique: boundary of a word
    /// (the characters beside a key). Oracle: the keys' names as GNOME's
    /// schemas spell them.
    #[test]
    fn a_key_is_named_only_as_a_word_of_its_own() {
        assert_eq!(named("lock-enabled"), Some("lock-enabled"));
        assert_eq!(named("x lock-enabled=false"), Some("lock-enabled"));
        assert_eq!(
            named("lockdown/disable-lock-screen"),
            Some("disable-lock-screen")
        );
        assert_eq!(named("scroll-lock-enabled"), None);
        assert_eq!(named("lock-enabled2"), None);
        assert_eq!(named("lock-enabled-x"), None);
        assert_eq!(named("lock-enabled-x lock-enabled"), Some("lock-enabled"));
        assert_eq!(named("idle-delay"), None);
    }

    /// Verifies: decision 0340 (R22.61). Technique: partition (code, data
    /// as text, data that is no text). Oracle: the rule's text -- where and
    /// why.
    #[test]
    fn what_it_finds_says_where_and_why() {
        let said = |tree: &Tree| {
            (RULE.check)(tree)
                .iter()
                .map(Finding::to_string)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            said(&RULE.breakers.all()[0].tree()),
            [
                "crates/atomos-settingsd/src/idle.rs:1:40: names lock-enabled, a key that \
                 switches the screen lock off, which no part of atomos reads, writes or \
                 defaults: the lock cannot be switched off, only its delay is chosen, through \
                 the settings daemon's idle::LockDelay (decision 0340) (R22.61)"
            ]
        );
        let found = (RULE.check)(&RULE.breakers.all()[2].tree());
        assert_eq!(
            found
                .iter()
                .map(|finding| (finding.line, finding.column))
                .collect::<Vec<_>>(),
            [(2, 0)]
        );
        let mut tree = Tree::new();
        tree.insert("crates/atomos-alpha/data/icon.png", vec![0xff, 0xfe]);
        tree.insert(
            "crates/atomos-conformance/src/lock.rs",
            b"const K: &str = \"lock-enabled\";".to_vec(),
        );
        assert_eq!(said(&tree), Vec::<String>::new());
    }
}
