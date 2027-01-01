// SPDX-License-Identifier: Apache-2.0

//! §12e: the page of every module that confines a daemon it enables -- that
//! calls `systemd::harden` -- and of the journal, the kernel's settings, the
//! firewall and the kiosk, which are Debian itself as atomos cuts it, says
//! how it is cut to atomos: a section `## Cut to atomos`, with a link to a
//! source that was read, a link to the measurement under
//! `docs/measurements/`, and the day of the last check, `**Checked:**
//! YYYY-MM-DD`, a day of the calendar.
//!
//! A page is due again when its last check is more than half a year old
//! ([`RECHECK_DAYS`]); that is the clock's to say, which a rule never reads,
//! so the rule holds everything else and [`checked`] gives each page's day
//! to the CI's upstream watch, whose date item opens before it lapses
//! (decision 0412 point 3). A module without a page is the module pages'
//! rule's to say.

use std::collections::BTreeSet;

use pulldown_cmark::HeadingLevel;

use super::{missing, module, read};
use crate::day::Day;
use crate::syntax;
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

/// The rule's id (decision 0279).
const ID: &str = "C-DOCS-7";

/// The modules' sources.
const SOURCES: &str = "crates/atomos-modules/src/";

/// The modules' pages.
const PAGES: &str = "docs/modules/";

/// Where the rule reads: the modules' sources and their pages.
pub const PLACES: [&str; 2] = [SOURCES, PAGES];

/// The modules whose page says how what they run is cut to atomos beside
/// those that call `systemd::harden`: Debian itself, as atomos cuts it.
const CUT_TO_ATOMOS: &[&str] = &["firewall", "hardening", "journal", "kiosk"];

/// How many days a check lasts before the page is due again: half a year.
pub const RECHECK_DAYS: i64 = 183;

/// The heading of the section.
const SECTION: &str = "Cut to atomos";

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "the page of every module that confines a daemon, and of Debian's own, says how it is cut \
            to atomos: its sources, its measurement and the day it was checked",
    verifies: &["C-TAILORING-2"],
    // The pages matched to the modules in scope.
    class: Class::Positive,
    set: Set::Docs,
    reach: Reach::Tree,
    places: &[SOURCES, PAGES],
    reads: Reads::Rust,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "a page without the section",
            files: &[
                (
                    "crates/atomos-modules/src/journal.rs",
                    "pub const ID: ModuleId = ModuleId::new(\"journal\");\n",
                ),
                (
                    "docs/modules/journal.md",
                    "# journal\n\n## Summary\n\nA source: [x](https://x).\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "docs/modules/journal.md",
                line: 0,
                says: "has no \"## Cut to atomos\" section",
            }]),
        },
        Breaker {
            name: "a section without a source, a measurement or a day, of a module that hardens",
            files: &[
                (
                    "crates/atomos-modules/src/ssh.rs",
                    "pub const ID: ModuleId = ModuleId::new(\"ssh\");\nfn f() { systemd::harden(image, &X); }\n",
                ),
                (
                    "docs/modules/ssh.md",
                    "## Cut to atomos\n\nRead [the manual](../manual.md), `(https://x)`.\n\n\
                     **Checked:** 2026-02-30\n\n## See also\n\n[x](https://x) \
                     [m](../measurements/0001-x.md) **Checked:** 2026-10-17\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "docs/modules/ssh.md",
                    line: 0,
                    says: "says how it is cut to atomos and names no source",
                },
                Expected {
                    path: "docs/modules/ssh.md",
                    line: 0,
                    says: "says how it is cut to atomos and links no measurement",
                },
                Expected {
                    path: "docs/modules/ssh.md",
                    line: 0,
                    says: "says how it is cut to atomos and not when it was checked",
                },
            ]),
        },
        Breaker {
            name: "the modules and their pages moved",
            files: &[],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-modules/src/",
                    line: 0,
                    says: "is not there, and the cut-to-atomos check reads it",
                },
                Expected {
                    path: "docs/modules/",
                    line: 0,
                    says: "is not there, and the cut-to-atomos check reads it",
                },
            ]),
        },
        Breaker {
            name: "a module that is no Rust",
            files: &[
                ("crates/atomos-modules/src/ssh.rs", "fn f( {"),
                ("docs/modules/README.md", "# Modules\n"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-modules/src/ssh.rs",
                line: 0,
                says: "is no Rust the rule can read",
            }]),
        },
    ]),
    passers: Cases::of(&[Case {
        name: "a page cut to atomos, a module that does not harden, and one without its page",
        files: &[
            (
                "crates/atomos-modules/src/kiosk.rs",
                "pub const ID: ModuleId = ModuleId::new(\"kiosk\");\n",
            ),
            (
                "crates/atomos-modules/src/locale.rs",
                "pub const ID: ModuleId = ModuleId::new(\"locale\");\n",
            ),
            (
                "crates/atomos-modules/src/lib.rs",
                "//! systemd::harden(x)\n",
            ),
            (
                "crates/atomos-modules/src/ssh.rs",
                "pub const ID: ModuleId = ModuleId::new(\"ssh\");\nfn f() { systemd::harden(image, &X); }\n",
            ),
            (
                "docs/modules/kiosk.md",
                "## Summary\n\n## Cut to atomos\n\nRead [the guide](https://example.org/guide), \
                 measured in [0001](../measurements/0001-kiosk.md).\n\n### Checked\n\n\
                 **Checked:** 2025-01-01, then **Checked:** 2026-10-17\n",
            ),
            ("docs/modules/locale.md", "## Summary\n"),
        ],
        links: &[],
    }]),
};

/// A page in scope, as the rule reads it: what it lacks, and the day it was
/// last checked, as written, where it says one.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Cut {
    /// The page.
    page: String,
    /// What the rule finds on it.
    findings: Vec<Finding>,
    /// The day of its last check, and that day as the page writes it.
    checked: Option<(Day, String)>,
}

/// Whether `destination` is a measurement's page: `../measurements/` and
/// four digits and a hyphen.
fn is_measurement(destination: &str) -> bool {
    destination
        .strip_prefix("../measurements/")
        .and_then(|name| name.get(..5))
        .is_some_and(|start| {
            start.as_bytes()[..4].iter().all(u8::is_ascii_digit) && start.ends_with('-')
        })
}

/// The day the last `**Checked:** YYYY-MM-DD` of `text` names, as written.
fn last_checked(text: &str) -> Option<&str> {
    text.match_indices("**Checked:** ")
        .filter_map(|(at, marker)| text.get(at + marker.len()..at + marker.len() + 10))
        .filter(|day| {
            day.bytes().enumerate().all(|(at, byte)| {
                if at == 4 || at == 7 {
                    byte == b'-'
                } else {
                    byte.is_ascii_digit()
                }
            })
        })
        .last()
}

/// Every page in scope, read; or the findings that the rule had nothing to
/// read.
fn cuts(tree: &Tree) -> Result<Vec<Cut>, Vec<Finding>> {
    let mut absent = Vec::new();
    let sources: Vec<(&str, &[u8])> = tree
        .under(&[SOURCES])
        .filter(|(path, _)| syntax::is_rust(path))
        .collect();
    if sources.is_empty() {
        absent.push(missing(SOURCES, "the cut-to-atomos check", ID));
    }
    if tree.under(&[PAGES]).next().is_none() {
        absent.push(missing(PAGES, "the cut-to-atomos check", ID));
    }
    if !absent.is_empty() {
        return Err(absent);
    }
    let mut scope: BTreeSet<String> = CUT_TO_ATOMOS.iter().map(|id| (*id).to_owned()).collect();
    let mut refused = Vec::new();
    for (path, bytes) in sources {
        match module(path, bytes, ID) {
            Ok(module) if module.hardens => scope.extend(module.id.map(|(id, _)| id)),
            Ok(_) => {}
            Err(finding) => refused.push(finding),
        }
    }
    if !refused.is_empty() {
        return Err(refused);
    }
    Ok(scope
        .into_iter()
        .filter_map(|id| {
            let page = format!("{PAGES}{id}.md");
            let text = String::from_utf8_lossy(tree.file(&page)?).into_owned();
            Some(cut(page, &text))
        })
        .collect())
}

/// The page `page` of `text`, read.
fn cut(page: String, text: &str) -> Cut {
    let read = read(text);
    let finding = |message: &str| Finding {
        path: page.clone(),
        line: 0,
        column: 0,
        rule: ID,
        message: message.to_owned(),
    };
    // Each section: from its heading to the next heading of its level.
    let seconds: Vec<(usize, bool)> = read
        .headings
        .iter()
        .filter(|heading| heading.level == HeadingLevel::H2)
        .map(|heading| (heading.start, heading.text == SECTION))
        .chain(std::iter::once((text.len(), false)))
        .collect();
    let sections: Vec<std::ops::Range<usize>> = seconds
        .windows(2)
        .filter(|pair| pair[0].1)
        .map(|pair| pair[0].0..pair[1].0)
        .collect();
    if sections.is_empty() {
        return Cut {
            findings: vec![finding("has no \"## Cut to atomos\" section")],
            page,
            checked: None,
        };
    }
    let within = |at: usize| sections.iter().any(|section| section.contains(&at));
    let links: Vec<&str> = read
        .links
        .iter()
        .filter(|link| within(link.span.start))
        .map(|link| link.destination.as_str())
        .collect();
    let mut findings = Vec::new();
    if !links
        .iter()
        .any(|link| link.starts_with("http://") || link.starts_with("https://"))
    {
        findings.push(finding("says how it is cut to atomos and names no source"));
    }
    if !links.iter().any(|link| is_measurement(link)) {
        findings.push(finding(
            "says how it is cut to atomos and links no measurement",
        ));
    }
    let checked = sections
        .iter()
        .filter_map(|section| last_checked(&text[section.clone()]))
        .next_back()
        .and_then(|written| Some((Day::written(written)?, written.to_owned())));
    if checked.is_none() {
        findings.push(finding(
            "says how it is cut to atomos and not when it was checked",
        ));
    }
    Cut {
        page,
        findings,
        checked,
    }
}

/// The rule's check.
fn check(tree: &Tree) -> Vec<Finding> {
    cuts(tree).map_or_else(
        |absent| absent,
        |cuts| cuts.into_iter().flat_map(|cut| cut.findings).collect(),
    )
}

/// A page in scope whose section says the day of its last check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checked {
    /// The page.
    pub page: String,
    /// The day of its last check.
    pub checked: Day,
}

impl Checked {
    /// The first day the check has lapsed: more than [`RECHECK_DAYS`] days
    /// (half a year) after it.
    #[must_use]
    pub fn lapses(&self) -> Day {
        self.checked.plus(RECHECK_DAYS + 1)
    }
}

/// Every page in scope of §12e whose section says a day of the calendar --
/// whatever else the rule finds on it -- with that day.
///
/// # Errors
///
/// The rule's findings where the tree holds nothing it can read -- no
/// module's source or page, or a source that is no Rust: no page's day is
/// known, which is never read as no page due.
pub fn checked(tree: &Tree) -> Result<Vec<Checked>, Vec<Finding>> {
    Ok(cuts(tree)?
        .into_iter()
        .filter_map(|cut| {
            let (checked, _) = cut.checked?;
            Some(Checked {
                page: cut.page,
                checked,
            })
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::{Checked, RECHECK_DAYS, RULE, checked, is_measurement, last_checked};
    use crate::day::Day;

    #[test]
    fn every_breaker_is_found_for_what_it_breaks() {
        // One breaker per kind of finding; the oracle is the shell's
        // check's wording.
        let found: Vec<Vec<String>> = RULE
            .breakers
            .all()
            .iter()
            .map(|case| {
                (RULE.check)(&case.tree())
                    .iter()
                    .map(|finding| format!("{}:{} {}", finding.path, finding.line, finding.message))
                    .collect()
            })
            .collect();
        let reads = "is not there, and the cut-to-atomos check reads it: a check with nothing to read \
                     holds nothing";
        assert_eq!(
            found,
            [
                vec!["docs/modules/journal.md:0 has no \"## Cut to atomos\" section".to_owned()],
                vec![
                    "docs/modules/ssh.md:0 says how it is cut to atomos and names no source".to_owned(),
                    "docs/modules/ssh.md:0 says how it is cut to atomos and links no measurement"
                        .to_owned(),
                    "docs/modules/ssh.md:0 says how it is cut to atomos and not when it was checked"
                        .to_owned(),
                ],
                vec![
                    format!("crates/atomos-modules/src/:0 {reads}"),
                    format!("docs/modules/:0 {reads}"),
                ],
                vec![
                    "crates/atomos-modules/src/ssh.rs:0 is no Rust the rule can read (line 1, column \
                     7: cannot parse string into token stream; the compiler refuses it too)"
                        .to_owned()
                ],
            ]
        );
    }

    #[test]
    fn a_page_says_the_day_of_its_last_check_which_lapses_after_half_a_year() {
        // Boundary: 183 days is within the half year, the 184th past it;
        // the oracle is the legacy check's count.
        let tree = RULE.passers.all()[0].tree();
        let day = |text: &str| Day::written(text).expect("a day");
        let kiosk = Checked {
            page: "docs/modules/kiosk.md".to_owned(),
            checked: day("2026-10-17"),
        };
        assert_eq!(checked(&tree), Ok(vec![kiosk.clone()]));
        assert_eq!(kiosk.lapses(), day("2027-04-19"));
        assert_eq!(kiosk.lapses().days_since(kiosk.checked), RECHECK_DAYS + 1);
        // A page without a source says its day all the same, as the legacy
        // check counted it; one without a day of the calendar does not; a
        // tree with nothing to read is no tree of no page due.
        let mut sourceless = tree.clone();
        sourceless.insert(
            "docs/modules/kiosk.md",
            "## Cut to atomos\n\n**Checked:** 2026-10-17\n",
        );
        assert_eq!(checked(&sourceless), Ok(vec![kiosk]));
        assert_eq!(checked(&RULE.breakers.all()[1].tree()), Ok(Vec::new()));
        assert!(checked(&RULE.breakers.all()[2].tree()).is_err());
        assert!(checked(&RULE.breakers.all()[3].tree()).is_err());
    }

    #[test]
    fn a_measurement_and_a_day_are_read_as_written() {
        assert!(is_measurement("../measurements/0123-a.md"));
        assert!(!is_measurement("../measurements/012-a.md"));
        assert!(!is_measurement("../measurements/01234-a.md"));
        assert!(!is_measurement("../measurements/012"));
        assert!(!is_measurement("measurements/0123-a.md"));
        assert_eq!(last_checked("**Checked:** 2026-10-17"), Some("2026-10-17"));
        assert_eq!(last_checked("**Checked:** 2026-10-170"), Some("2026-10-17"));
        assert_eq!(last_checked("**Checked:** 2026-10-1"), None);
        assert_eq!(last_checked("**Checked:** 2026/10/17"), None);
        assert_eq!(
            last_checked("**Checked:** 2026-10-17 **Checked:** 2026-13-01"),
            Some("2026-13-01"),
            "the last, which is then no day of the calendar"
        );
    }
}
