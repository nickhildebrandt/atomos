// SPDX-License-Identifier: Apache-2.0

//! The rules of the documents (§8, §6a, §12e, §12g, Q-355): what the brain's
//! pages, the warnings' catalogue and the standards' tables hold, each read
//! as what it is -- a page as `CommonMark` reads it, by `pulldown-cmark`, with
//! the extensions GitHub renders; a Rust file as the compiler reads it, by
//! `syn` -- in place of the expressions over lines the shell's and Python's
//! checks wrote.
//!
//! What every rule of them shares is here: a page read once into its
//! headings, links, references no line defines and reference definitions,
//! each with its line; GitHub's anchor of a heading; a module's source read
//! for its identifier and its hardening; and the civil day the age of a page
//! is counted in, which a rule never reads from the clock -- the driver hands
//! it [`due_again`].

mod catalogue;
mod cut;
mod links;
mod modules;
mod standards;

use std::collections::BTreeSet;

use pulldown_cmark::{BrokenLink, CowStr, Event, HeadingLevel, LinkType, Options, Parser, Tag};
use unicode_normalization::UnicodeNormalization;

use crate::syntax;
use crate::{Finding, Rule};

pub use cut::due_again;

/// §8: every internal link, anchor, reference and reference definition of
/// every page resolves.
pub(crate) const LINKS: Rule = links::RULE;

/// §6a: every entry of the warnings' catalogue has its page, listed, and is
/// raised; every page is an entry's.
pub(crate) const CATALOGUE: Rule = catalogue::RULE;

/// Q-355: the API Standard's table of rules has its form.
pub(crate) const API_STANDARD: Rule = standards::API;

/// §12g: the database standards' tables of rules have their form.
pub(crate) const DATABASE_STANDARDS: Rule = standards::DATABASE;

/// §8: every module has its page, with the nine sections, linked from the
/// index.
pub(crate) const MODULE_PAGES: Rule = modules::RULE;

/// §12e: every module page in scope says how it is cut to atomos.
pub(crate) const CUT_TO_ATOMOS: Rule = cut::RULE;

/// A civil day of the Gregorian calendar, in UTC: what the age of a page is
/// counted in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[expect(
    clippy::struct_field_names,
    reason = "a day's year, month and day, as the calendar names them"
)]
pub struct Day {
    /// Its year.
    year: i32,
    /// Its month, from one.
    month: u32,
    /// Its day of the month, from one.
    day: u32,
}

impl Day {
    /// The day `day` of `month` of `year`, where the calendar has one.
    #[must_use]
    pub fn new(year: i32, month: u32, day: u32) -> Option<Self> {
        let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
        let length = match month {
            1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
            4 | 6 | 9 | 11 => 30,
            2 if leap => 29,
            2 => 28,
            _ => return None,
        };
        (1..=length)
            .contains(&day)
            .then_some(Self { year, month, day })
    }

    /// The day `days` after 1970-01-01, before it where negative: Howard
    /// Hinnant's `civil_from_days`.
    #[must_use]
    pub fn from_unix_days(days: i64) -> Self {
        let shifted = days.saturating_add(719_468);
        let era = shifted.div_euclid(146_097);
        let of_era = shifted.rem_euclid(146_097);
        let year_of_era = (of_era - of_era / 1460 + of_era / 36_524 - of_era / 146_096) / 365;
        let of_year = of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
        let month_from_march = (5 * of_year + 2) / 153;
        let day = of_year - (153 * month_from_march + 2) / 5 + 1;
        let month = if month_from_march < 10 {
            month_from_march + 3
        } else {
            month_from_march - 9
        };
        let year = year_of_era + era * 400 + i64::from(month <= 2);
        Self {
            year: i32::try_from(year).unwrap_or(if year < 0 { i32::MIN } else { i32::MAX }),
            month: u32::try_from(month).unwrap_or(1),
            day: u32::try_from(day).unwrap_or(1),
        }
    }

    /// The days from 1970-01-01 to it: Howard Hinnant's `days_from_civil`.
    #[must_use]
    pub fn unix_days(self) -> i64 {
        let year = i64::from(self.year) - i64::from(self.month <= 2);
        let era = year.div_euclid(400);
        let year_of_era = year.rem_euclid(400);
        let month = i64::from(self.month);
        let month_from_march = if month > 2 { month - 3 } else { month + 9 };
        let of_year = (153 * month_from_march + 2) / 5 + i64::from(self.day) - 1;
        let of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + of_year;
        era * 146_097 + of_era - 719_468
    }

    /// The day a text `YYYY-MM-DD` names, where it is one of the calendar.
    fn read(text: &str) -> Option<Self> {
        let digits = |range: std::ops::Range<usize>| {
            text.get(range)
                .filter(|part| part.bytes().all(|byte| byte.is_ascii_digit()))?
                .parse::<u32>()
                .ok()
        };
        if text.len() != 10 || text.as_bytes()[4] != b'-' || text.as_bytes()[7] != b'-' {
            return None;
        }
        let year = i32::try_from(digits(0..4)?).ok()?;
        Self::new(year, digits(5..7)?, digits(8..10)?)
    }
}

/// A heading of a page: its level, its text as a reader sees it, and where
/// it starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Heading {
    /// Its level, one to six.
    pub(crate) level: HeadingLevel,
    /// Its text: the words, inline code's included, without the markup.
    pub(crate) text: String,
    /// Its first byte.
    pub(crate) start: usize,
}

/// A link of a page, or an image: where it goes, how it is written, and the
/// bytes it spans.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Link {
    /// Its destination, as `CommonMark` reads it.
    pub(crate) destination: String,
    /// How it is written: inline, by a reference, as an autolink.
    pub(crate) kind: LinkType,
    /// The bytes it spans, from its `[` to its end.
    pub(crate) span: std::ops::Range<usize>,
}

/// A page read as `CommonMark` reads it: its headings, its links, the
/// references no line defines and its reference definitions, with the
/// starts of its lines to tell each one's line.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Page {
    /// Its headings, in order.
    pub(crate) headings: Vec<Heading>,
    /// Its links and images, in order -- those a reference makes too.
    pub(crate) links: Vec<Link>,
    /// Each full or collapsed reference, `[text][label]` or `[label][]`, no
    /// definition answers: its label as written, and the byte its last
    /// bracket is at.
    pub(crate) undefined: Vec<(String, usize)>,
    /// Each reference definition `CommonMark` takes -- the first of a label's
    /// -- by its destination and its first byte, in the order of the page.
    pub(crate) definitions: Vec<(String, usize)>,
    /// The first byte of each line.
    starts: Vec<usize>,
}

impl Page {
    /// The line, from one, of the byte at `offset`.
    pub(crate) fn line(&self, offset: usize) -> usize {
        self.starts.partition_point(|start| *start <= offset)
    }

    /// Whether the page has a heading of level two that says `text`.
    pub(crate) fn has_section(&self, text: &str) -> bool {
        self.headings
            .iter()
            .any(|heading| heading.level == HeadingLevel::H2 && heading.text == text)
    }

    /// Whether some link of the page goes to the file `file`, with an anchor
    /// or none.
    pub(crate) fn links_to(&self, file: &str) -> bool {
        self.links.iter().any(|link| {
            link.destination
                .split_once('#')
                .map_or(link.destination.as_str(), |(part, _)| part)
                == file
        })
    }
}

/// The extensions of `CommonMark` GitHub renders a page with, which change
/// what a link, a definition or a heading is: tables split a row at its
/// pipes before its links are read, a footnote's definition is no
/// reference definition.
fn options() -> Options {
    Options::ENABLE_TABLES
        | Options::ENABLE_FOOTNOTES
        | Options::ENABLE_STRIKETHROUGH
        | Options::ENABLE_TASKLISTS
}

/// The page `text`, read.
pub(crate) fn read(text: &str) -> Page {
    let mut undefined = BTreeSet::new();
    let mut note = |broken: BrokenLink<'_>| {
        if matches!(broken.link_type, LinkType::Reference | LinkType::Collapsed) {
            undefined.insert((
                broken.span.end.saturating_sub(1),
                broken.reference.to_string(),
            ));
        }
        None::<(CowStr<'_>, CowStr<'_>)>
    };
    let parser = Parser::new_with_broken_link_callback(text, options(), Some(&mut note));
    let mut definitions: Vec<(String, usize)> = parser
        .reference_definitions()
        .iter()
        .map(|(_, definition)| (definition.dest.to_string(), definition.span.start))
        .collect();
    definitions.sort_by_key(|(_, start)| *start);
    let mut headings = Vec::new();
    let mut links = Vec::new();
    let mut open: Option<Heading> = None;
    for (event, span) in parser.into_offset_iter() {
        match event {
            Event::Start(Tag::Heading { level, .. }) => {
                open = Some(Heading {
                    level,
                    text: String::new(),
                    start: span.start,
                });
            }
            Event::End(pulldown_cmark::TagEnd::Heading(_)) => headings.extend(open.take()),
            Event::Text(words) | Event::Code(words) => {
                if let Some(heading) = open.as_mut() {
                    heading.text.push_str(&words);
                }
            }
            Event::Start(
                Tag::Link {
                    link_type,
                    dest_url,
                    ..
                }
                | Tag::Image {
                    link_type,
                    dest_url,
                    ..
                },
            ) => links.push(Link {
                destination: dest_url.to_string(),
                kind: link_type,
                span,
            }),
            _ => {}
        }
    }
    let starts = std::iter::once(0)
        .chain(
            text.bytes()
                .enumerate()
                .filter(|(_, byte)| *byte == b'\n')
                .map(|(at, _)| at + 1),
        )
        .collect();
    Page {
        headings,
        links,
        undefined: undefined
            .into_iter()
            .map(|(at, label)| (label, at))
            .collect(),
        definitions,
        starts,
    }
}

/// GitHub's anchor of a heading that says `text`, as the shell's checker
/// made it: its compatibility decomposition lowercased, every character but
/// a word's, white space and hyphens dropped, the ends trimmed, and each
/// white space -- not each run of it -- a hyphen, so that a heading with an
/// em dash between two spaces is anchored with two hyphens, as GitHub does.
pub(crate) fn anchor(text: &str) -> String {
    let kept: String = text
        .nfkd()
        .collect::<String>()
        .to_lowercase()
        .chars()
        .filter(|character| {
            character.is_alphanumeric()
                || *character == '_'
                || *character == '-'
                || character.is_whitespace()
        })
        .collect();
    kept.trim()
        .chars()
        .map(|character| {
            if character.is_whitespace() {
                '-'
            } else {
                character
            }
        })
        .collect()
}

/// What a module's source says to the rules of its page: its identifier,
/// with its line, and whether it confines a daemon it enables -- a call of
/// `systemd::harden`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Module {
    /// Its `pub const ID: ModuleId = ModuleId::new("...")`, and the line it
    /// is declared on.
    pub(crate) id: Option<(String, usize)>,
    /// Whether it calls `systemd::harden`, anywhere -- inside a macro's
    /// tokens too.
    pub(crate) hardens: bool,
}

/// The module source at `path`, read for `rule`: what it says to the rules
/// of its page, or the finding that it is no Rust the rule can read.
pub(crate) fn module(path: &str, bytes: &[u8], rule: &'static str) -> Result<Module, Finding> {
    let file = syntax::read(path, bytes, rule)?;
    let id = file.items.iter().find_map(|item| match item {
        syn::Item::Const(constant)
            if constant.ident == "ID" && matches!(constant.vis, syn::Visibility::Public(_)) =>
        {
            // `ModuleId::new("ssh")`: the one way a module's identity is
            // written (atomos-modulekit's `ModuleId`).
            let syn::Expr::Call(call) = constant.expr.as_ref() else {
                return None;
            };
            let syn::Expr::Path(called) = call.func.as_ref() else {
                return None;
            };
            let named: Vec<String> = called
                .path
                .segments
                .iter()
                .map(|segment| segment.ident.to_string())
                .collect();
            if !named.ends_with(&["ModuleId".to_owned(), "new".to_owned()]) {
                return None;
            }
            match call.args.first() {
                Some(syn::Expr::Lit(syn::ExprLit {
                    lit: syn::Lit::Str(text),
                    ..
                })) => Some((text.value(), syntax::place(constant.ident.span()).0)),
                _ => None,
            }
        }
        _ => None,
    });
    // The tokens again, which the syntax tree keeps no copy of: a call
    // inside a macro's is a call all the same, and a comment none.
    let (_, tokens) = syntax::lexed(path, bytes, rule)?;
    Ok(Module {
        id,
        hardens: calls_harden(tokens),
    })
}

/// Whether `tokens` hold `systemd::harden(`, at any depth.
fn calls_harden(tokens: proc_macro2::TokenStream) -> bool {
    let tokens: Vec<proc_macro2::TokenTree> = tokens.into_iter().collect();
    tokens.iter().enumerate().any(|(at, token)| match token {
        proc_macro2::TokenTree::Group(group) => calls_harden(group.stream()),
        proc_macro2::TokenTree::Ident(ident) if ident == "systemd" => {
            let said: Vec<String> = tokens
                .iter()
                .skip(at + 1)
                .take(4)
                .map(ToString::to_string)
                .collect();
            said.len() == 4
                && said[..3] == [":", ":", "harden"]
                && matches!(&tokens[at + 4], proc_macro2::TokenTree::Group(group)
                    if group.delimiter() == proc_macro2::Delimiter::Parenthesis)
        }
        _ => false,
    })
}

/// The finding that `place`, which `reader` reads, is not in the tree: a
/// check with nothing to read holds nothing (D8).
pub(crate) fn missing(place: &str, reader: &str, rule: &'static str) -> Finding {
    Finding {
        path: place.to_owned(),
        line: 0,
        column: 0,
        rule,
        message: format!(
            "is not there, and {reader} reads it: a check with nothing to read holds nothing"
        ),
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use pulldown_cmark::{HeadingLevel, LinkType};

    use super::{Day, anchor, module, read};
    use crate::{Set, Tree, check, of, places};

    #[test]
    fn a_heading_is_anchored_as_github_anchors_it() {
        // Partition by what the anchor drops and keeps; the oracle is the
        // shell's checker's slug.
        assert_eq!(anchor("The atomos API Standard"), "the-atomos-api-standard");
        assert_eq!(anchor("\u{a7}8 Documentation"), "8-documentation");
        assert_eq!(
            anchor("W11 \u{2014} the command line"),
            "w11--the-command-line"
        );
        assert_eq!(anchor("  Spaced  out  "), "spaced--out");
        assert_eq!(anchor("a_b-c (d)"), "a_b-c-d");
        assert_eq!(
            anchor("Caf\u{e9}"),
            "cafe",
            "decomposed, the accent dropped"
        );
        assert_eq!(anchor("\u{fb01}ne"), "fine", "a ligature decomposed");
    }

    #[test]
    fn a_page_is_read_into_its_headings_links_and_references() {
        let page = read(
            "# Title `code` *em*\n\nSee [a][page], [b][nowhere], [c][] and [d].\n\n\
             [page]: target.md\n[page]: second.md\n\n## Section\n\n[e\nf](g.md \"t\") \
             ![i](j.png) <https://example.org>\n\n```\n# not a heading [x][y]\n```\n\n\
             Setext\n------\n",
        );
        let headings: Vec<(HeadingLevel, &str)> = page
            .headings
            .iter()
            .map(|heading| (heading.level, heading.text.as_str()))
            .collect();
        assert_eq!(
            headings,
            [
                (HeadingLevel::H1, "Title code em"),
                (HeadingLevel::H2, "Section"),
                (HeadingLevel::H2, "Setext"),
            ]
        );
        let links: Vec<(&str, LinkType, usize)> = page
            .links
            .iter()
            .map(|link| {
                (
                    link.destination.as_str(),
                    link.kind,
                    page.line(link.span.end - 1),
                )
            })
            .collect();
        assert_eq!(
            links,
            [
                ("target.md", LinkType::Reference, 3),
                ("g.md", LinkType::Inline, 11),
                ("j.png", LinkType::Inline, 11),
                ("https://example.org", LinkType::Autolink, 11),
            ]
        );
        let undefined: Vec<(&str, usize)> = page
            .undefined
            .iter()
            .map(|(label, at)| (label.as_str(), page.line(*at)))
            .collect();
        assert_eq!(
            undefined,
            [("nowhere", 3), ("c", 3)],
            "never the shortcut [d]"
        );
        let definitions: Vec<(&str, usize)> = page
            .definitions
            .iter()
            .map(|(destination, at)| (destination.as_str(), page.line(*at)))
            .collect();
        assert_eq!(definitions, [("target.md", 5)], "the first of a label's");
        assert!(page.has_section("Section") && !page.has_section("Title code em"));
        assert!(page.links_to("g.md") && !page.links_to("target"));
        assert_eq!((page.line(0), page.line(1)), (1, 1));
    }

    #[test]
    fn a_link_with_an_anchor_links_to_its_file() {
        assert!(read("[a](b.md#c)\n").links_to("b.md"));
        assert!(!read("[a](b.mdx)\n").links_to("b.md"));
    }

    #[test]
    fn a_module_s_identifier_and_hardening_are_read_from_its_tokens() {
        let read =
            |text: &str| module("crates/atomos-modules/src/a.rs", text.as_bytes(), "\u{a7}0");
        let hardened = read(
            "\u{feff}//! systemd::harden(x)\npub const ID: ModuleId = ModuleId::new(\"ssh\");\n\
             fn f() { m!(crate::systemd::harden(image, &X)); }\n",
        )
        .expect("Rust");
        assert_eq!(hardened.id, Some(("ssh".to_owned(), 2)));
        assert!(hardened.hardens);
        let plain = read(
            "const ID: &str = \"no\";\npub const ID: u8 = 1;\npub const ID: ModuleId = ModuleId::new(NAME);\n\
             pub const ID: ModuleId = other(\"no\"); pub const ID: ModuleId = (make)(\"no\");\n\
             pub const ID: ModuleId = ModuleId::new(\"time\");\n\
             fn f() { systemd::harden; systemd::harden[0]; systemd::hardened(x); systemd::h; }\n\
             fn g() { systemd }\n",
        )
        .expect("Rust");
        assert_eq!(
            plain.id,
            Some(("time".to_owned(), 5)),
            "the first public one written as a module's identity is"
        );
        assert!(!plain.hardens);
        assert_eq!(read("fn f() {}").expect("Rust").id, None);
        let refused = read("fn (").expect_err("no Rust");
        assert!(refused.message.starts_with("is no Rust the rule can read"));
    }

    #[test]
    fn a_day_is_a_day_of_the_calendar() {
        // Boundaries of the months and of the leap years.
        assert!(Day::new(2024, 2, 29).is_some());
        assert!(Day::new(2000, 2, 29).is_some());
        assert!(Day::new(1900, 2, 29).is_none());
        assert!(Day::new(2026, 2, 29).is_none());
        assert!(Day::new(2026, 2, 28).is_some());
        assert!(Day::new(2026, 4, 31).is_none() && Day::new(2026, 4, 30).is_some());
        assert!(Day::new(2026, 12, 31).is_some() && Day::new(2026, 12, 32).is_none());
        assert!(Day::new(2026, 13, 1).is_none() && Day::new(2026, 0, 1).is_none());
        assert!(Day::new(2026, 1, 0).is_none());
        assert_eq!(Day::read("2026-10-17"), Day::new(2026, 10, 17));
        for wrong in [
            "2026-02-30",
            "2026-1-170",
            "2026/10/17",
            "2026-10-1x",
            "+026-10-17",
            "2026-10-17 ",
        ] {
            assert_eq!(Day::read(wrong), None, "{wrong}");
        }
    }

    #[test]
    fn days_are_counted_from_the_epoch_of_unix() {
        assert_eq!(Day::from_unix_days(0), Day::new(1970, 1, 1).expect("a day"));
        assert_eq!(
            Day::from_unix_days(20_809),
            Day::new(2026, 12, 22).expect("a day")
        );
        assert_eq!(
            Day::from_unix_days(-1),
            Day::new(1969, 12, 31).expect("a day")
        );
        assert_eq!(
            Day::from_unix_days(11_016),
            Day::new(2000, 2, 29).expect("a day")
        );
        // Past what a year of i32 holds: the bound, not a wrap.
        assert_eq!(Day::from_unix_days(i64::MAX).year, i32::MAX);
        assert_eq!(Day::from_unix_days(i64::MIN).year, i32::MIN);
    }

    proptest! {
        #[test]
        fn any_page_or_source_is_read_without_a_panic(
            text in ".{0,400}",
            bytes in proptest::collection::vec(any::<u8>(), 0..200),
        ) {
            // The invariant: every rule of the documents finds or passes,
            // and names a file of the tree or a place it reads.
            let mut tree = Tree::new();
            let paths = [
                "a.md",
                "docs/modules/ssh.md",
                "docs/modules/README.md",
                "docs/api/standard.md",
                "docs/database/design.md",
                "docs/database/access.md",
                "docs/warnings/README.md",
                "crates/atomos-modules/src/ssh.rs",
                "crates/atomos-config/src/warnings.rs",
            ];
            for path in paths {
                tree.insert(path, text.as_bytes());
            }
            tree.insert("docs/database/review.md", bytes);
            let docs = of(Set::Docs);
            for finding in check(&docs, &tree) {
                prop_assert!(
                    tree.file(&finding.path).is_some() || places(&docs).contains(&finding.path.as_str()),
                    "{finding}"
                );
            }
        }

        #[test]
        fn a_day_counted_and_read_back_is_itself(days in -3_000_000_i64..3_000_000) {
            // The invariant: the two of Hinnant's functions are inverses.
            let day = Day::from_unix_days(days);
            prop_assert_eq!(day.unix_days(), days);
            prop_assert_eq!(Day::new(day.year, day.month, day.day), Some(day));
            prop_assert!(Day::from_unix_days(days + 1) > day);
        }
    }
}
