// SPDX-License-Identifier: MIT OR Apache-2.0

//! The writer's own reading of links and places, and the sections every
//! page has.

use super::{
    At, MANUAL, MARK, Place, REPOSITORY, Target, address, catalogue, checks, href, linked, page,
    retired, target,
};
use crate::runtime::entries::{ENTRIES, POOL_HEALTH, TEMPERATURE_HIGH};
use crate::runtime::rows::THRESHOLDS;
use crate::{Category, Entry, Example, Explanation, Kind, Known, Severity, Written};

/// A held finding with every section, its example among them, and a link of
/// every kind.
static HELD: Entry = Entry {
    id: "some-finding",
    category: Category::Security,
    kind: Kind::Held,
    known: Known::Configuration,
    subject: Some("pool"),
    title: "A pool is somewhere",
    impact: Some(Severity::High),
    explanation: Explanation::Written(&Written {
        says: "It says [`pool-room`](runtime/pool-room.md) and [`other`](other.md).",
        matters: "As [decision 0100](../decisions/0100-no-implicit-choices.md) says, \
                  [acknowledged](README.md#acknowledging-a-finding).",
        example: Some(&Example {
            shows: "A pool somewhere.",
            listing: "docs/listings/refused/somewhere/gw.atomos.yaml",
            said: "? failed\nerror[finding-not-acknowledged]: [..]\n",
        }),
        remedy: "Take it [away](https://example.org/away#here).",
    }),
    message_id: None,
};

/// The headings a page has, in order.
fn headings(page: &str) -> Vec<&str> {
    page.lines()
        .filter(|line| line.starts_with("## "))
        .collect()
}

/// Verifies: REQ-OBSERVE-394. Technique: partition. Oracle: specification
/// -- every page says what a finding says, why it matters, an example where
/// one is and what to do, in that order.
#[test]
fn a_written_page_has_its_sections_in_order_and_its_example_as_a_run() {
    let page = page(&HELD, Place::Repository);
    assert!(page.starts_with(MARK), "{page}");
    assert!(
        page.contains("\n# `some-finding`\n\n**A pool is somewhere.**\n"),
        "{page}"
    );
    assert_eq!(
        headings(&page),
        [
            "## What it says",
            "## Why it matters",
            "## Example",
            "## What to do"
        ]
    );
    assert!(
        page.contains(
            "```\n$ atomos validate docs/listings/refused/somewhere/gw.atomos.yaml\n? \
             failed\nerror[finding-not-acknowledged]: [..]\n```\n"
        ),
        "{page}"
    );
    for fact in [
        "| Identifier | `some-finding` |",
        "| About | security |",
        "| Subject | pool: a finding for each, which an acknowledgement names |",
        "| Own impact | high, before the machine's exposure",
        "| Known from | the configuration: `validate` and `build` raise it alike |",
    ] {
        assert!(page.contains(fact), "{fact}: {page}");
    }
    // Without an example, the other three alone.
    let bare = Entry {
        explanation: Explanation::Written(&Written {
            says: "Says.",
            matters: "Matters.",
            example: None,
            remedy: "Mend.",
        }),
        ..HELD
    };
    assert_eq!(
        headings(&page_of(&bare)),
        ["## What it says", "## Why it matters", "## What to do"]
    );
}

/// The page of `entry` in the repository.
fn page_of(entry: &Entry) -> String {
    page(entry, Place::Repository)
}

/// Verifies: REQ-OBSERVE-394. Technique: exhaustive -- a held finding of
/// every place a finding is first known from. Oracle: specification -- the
/// command that stops at it, and where it is known from.
#[test]
fn a_held_page_says_who_stops_at_it_by_where_it_is_known() {
    for (known, stops, from) in [
        (
            Known::Configuration,
            "`validate` and `build` stop at it until the configuration",
            "the configuration: `validate` and `build` raise it alike",
        ),
        (
            Known::Tree,
            "`build` stops at it until the configuration",
            "the tree the build assembles: `build` raises it, `validate` cannot",
        ),
        (
            Known::Image,
            "the software-advisory step holds the image back until the machine's file",
            "the finished image held to the advisory feeds: the software-advisory step raises \
             it, never `validate` or `build`",
        ),
        (
            Known::Hardware,
            "`atomos install` writes nothing until the machine's file",
            "the machine's hardware: the installer and `atomos doctor` raise it, never a build",
        ),
    ] {
        let page = page_of(&Entry {
            known,
            explanation: Explanation::Written(&Written {
                says: "Says.",
                matters: "Matters.",
                example: None,
                remedy: "Mend.",
            }),
            ..HELD
        });
        assert!(page.contains(stops), "{known:?}: {page}");
        assert!(
            page.contains(&format!("| Known from | {from} |")),
            "{known:?}: {page}"
        );
    }
}

/// Verifies: REQ-OBSERVE-394. Technique: exhaustive. Oracle: specification
/// -- a check's page says what it says and why from its check, how it is
/// judged, its vectors as its example and every remedy it gives.
#[test]
fn a_check_s_page_says_each_problem_verdict_s_remedy_and_every_vector() {
    for entry in ENTRIES {
        let check = entry.check().expect("a check");
        let page = page_of(entry);
        assert_eq!(
            headings(&page),
            [
                "## What it says",
                "## Why it matters",
                "## How it is judged",
                "## Example",
                "## What to do"
            ],
            "{}",
            entry.id
        );
        assert!(page.contains(check.explanation), "{}", entry.id);
        for remedy in check.rule.remedies() {
            assert!(
                page.contains(remedy.action.text)
                    && remedy
                        .action
                        .run
                        .is_none_or(|command| page.contains(command)),
                "{}: {remedy:?}",
                entry.id
            );
        }
        assert!(page.contains(check.unreadable.text), "{}", entry.id);
        let rows = page
            .lines()
            .filter(|line| line.starts_with("| ") && line.ends_with(" |"))
            .count();
        assert!(rows >= check.rule.vectors().len(), "{}", entry.id);
        // A check's page is one directory down: what a finding is, the
        // page beside the catalogue's, is reached two up.
        assert!(page.contains("](../../findings.md#four-kinds)"), "{page}");
        // Its remedies are a list, each after its verdict and what was
        // read, the last what to do where nothing could be.
        assert!(
            page.contains(&format!("\n- **unknown:** {}", check.unreadable.text)),
            "{page}"
        );
        // A check is never acknowledged, so its subject is named by none.
        assert!(!page.contains("acknowledgement names"), "{page}");
    }
    let index = checks(Place::Repository);
    for row in THRESHOLDS {
        assert!(
            index.contains(&format!("| `{}` |", row.name)),
            "{}",
            row.name
        );
    }
    assert!(
        index.contains("[pool-room](pool-room.md); `atomos-modules`: the storage module's"),
        "{index}"
    );
    // A word read empty is said so, and a sensor without a mark is absent.
    assert!(page_of(&POOL_HEALTH).contains("| an empty word | unknown |"));
    assert!(page_of(&TEMPERATURE_HIGH).contains("| absent |"));
}

/// Every kind of link an entry's text writes, in every place a page is
/// read in and from every kind of page, and the address it reaches there:
/// the web's and the mirror's written out, as a reader sees them.
const LINKS: &[(&str, Place, At, &str)] = &[
    (
        "README.md#severity",
        Place::Repository,
        At::Finding,
        "../findings.md#severity",
    ),
    (
        "README.md#severity",
        Place::Repository,
        At::Check,
        "../../findings.md#severity",
    ),
    (
        "README.md#raised-no-more",
        Place::Repository,
        At::Finding,
        "README.md#raised-no-more",
    ),
    ("README.md", Place::Repository, At::Check, "../README.md"),
    ("README.md", Place::Manual, At::Finding, "../warnings.md"),
    (
        "README.md#severity",
        Place::Manual,
        At::Chapter,
        "#severity",
    ),
    (
        "runtime/README.md#the-table-of-thresholds",
        Place::Repository,
        At::Finding,
        "runtime/README.md#the-table-of-thresholds",
    ),
    (
        "runtime/README.md#the-table-of-thresholds",
        Place::Repository,
        At::Check,
        "README.md#the-table-of-thresholds",
    ),
    (
        "runtime/README.md#the-table-of-thresholds",
        Place::Manual,
        At::Check,
        "../warnings.md#the-table-of-thresholds",
    ),
    (
        "pool-room.md",
        Place::Repository,
        At::Finding,
        "runtime/pool-room.md",
    ),
    (
        "runtime/pool-room.md",
        Place::Repository,
        At::Check,
        "pool-room.md",
    ),
    ("other.md", Place::Repository, At::Check, "../other.md"),
    ("other.md", Place::Repository, At::Finding, "other.md"),
    (
        "runtime/pool-room.md",
        Place::Manual,
        At::Finding,
        "pool-room.md",
    ),
    ("other.md", Place::Manual, At::Chapter, "warnings/other.md"),
    (
        "../decisions/x.md",
        Place::Repository,
        At::Finding,
        "../decisions/x.md",
    ),
    (
        "../decisions/x.md",
        Place::Repository,
        At::Check,
        "../../decisions/x.md",
    ),
    (
        "../decisions/x.md",
        Place::Manual,
        At::Finding,
        "https://github.com/nickhildebrandt/atomos/blob/main/docs/decisions/x.md",
    ),
    // Past `docs/`: the repository's root, and the manual's own pages
    // reached as the manual has them.
    (
        "../../CONTRIBUTING.md#x",
        Place::Repository,
        At::Finding,
        "../../CONTRIBUTING.md#x",
    ),
    (
        "../../CONTRIBUTING.md#x",
        Place::Manual,
        At::Finding,
        "https://github.com/nickhildebrandt/atomos/blob/main/CONTRIBUTING.md#x",
    ),
    (
        "../../manual/src/concepts/workloads.md#a",
        Place::Manual,
        At::Finding,
        "../../concepts/workloads.md#a",
    ),
    (
        "../../manual/src/concepts/workloads.md",
        Place::Manual,
        At::Chapter,
        "../concepts/workloads.md",
    ),
];

/// Verifies: REQ-OBSERVE-394. Technique: combinatorial -- every kind of
/// link in every place it is read in, from a finding's page, a check's and
/// the manual's chapter. Oracle: specification -- where each place keeps
/// each page.
#[test]
fn a_link_reaches_its_page_from_wherever_its_page_is_read() {
    for &(written, place, at, reached) in LINKS {
        assert_eq!(
            href(target(written), place, at).as_deref(),
            Some(reached),
            "{written} in {place:?} at {at:?}"
        );
    }
    // A web address, a section of the page itself and what names no page
    // are left as they are.
    for away in [
        "https://example.org/a.md",
        "#here",
        "a/b.md",
        "UPPER.md",
        ".md",
    ] {
        assert_eq!(target(away), Target::Away, "{away}");
        assert_eq!(
            linked(&format!("[a]({away})"), Place::Manual, At::Finding),
            format!("[a]({away})")
        );
    }
    // A link without its closing bracket ends the text as it is.
    assert_eq!(
        linked("[a](README.md", Place::Manual, At::Finding),
        "[a](README.md"
    );
    // Every link of a text, the text between them untouched.
    assert_eq!(
        linked(
            "See [a](other.md) and [b](../x.md#y), then `c`.",
            Place::Manual,
            At::Finding
        ),
        format!("See [a](other.md) and [b]({REPOSITORY}docs/x.md#y), then `c`.")
    );
}

/// Verifies: REQ-OBSERVE-395. Technique: partition. Oracle: specification
/// -- where a page is on the web, which a finding said names.
#[test]
fn a_page_is_reached_by_its_address() {
    assert_eq!(
        address("pool-room"),
        "https://atomos.ts13.de/manual/reference/warnings/pool-room.html"
    );
    assert!(address("x").starts_with(MANUAL));
    assert_eq!(
        super::index_address(),
        "https://atomos.ts13.de/manual/reference/warnings.html"
    );
}

/// Verifies: REQ-OBSERVE-396. Technique: partition. Oracle: specification
/// -- an identifier no longer raised keeps a page that says so and why.
#[test]
fn an_identifier_no_longer_raised_keeps_a_page_that_says_why() {
    let page = retired(
        "large-boot-image",
        "no boot image is large",
        Place::Repository,
    );
    assert!(page.starts_with(MARK));
    assert!(
        page.contains("# `large-boot-image`\n\n**No longer raised.**\n"),
        "{page}"
    );
    assert!(page.contains("\nNo boot image is large\n"), "{page}");
    assert_eq!(
        headings(&page),
        ["## Why it is no longer raised", "## What to do"]
    );
    assert!(!retired("x", "", Place::Manual).starts_with(MARK));
}

/// Verifies: REQ-OBSERVE-394. Technique: partition. Oracle: specification
/// -- the index lists every finding and check by its facts, linked to its
/// page as the place keeps it, and every identifier no longer raised.
#[test]
fn the_index_lists_every_entry_and_every_identifier_no_longer_raised() {
    let repository = catalogue(&[&HELD], &[("gone-away", "it went")], Place::Repository);
    assert!(
        repository.contains(
            "| [`some-finding`](some-finding.md) | security | A pool is somewhere | held until \
             acknowledged | pool | high |"
        ),
        "{repository}"
    );
    assert!(
        repository.contains("| [`pool-room`](runtime/pool-room.md) | reliability |"),
        "{repository}"
    );
    assert!(repository.contains("| [`gone-away`](gone-away.md) | It went |"));
    // The repository's index is written whole: its mark, its title, the
    // page that says what a finding is, then the tables.
    let whole = super::index(&[&HELD], &[("gone-away", "it went")]);
    assert!(whole.starts_with(MARK), "{whole}");
    assert!(whole.contains("\n# The catalogue of findings\n"), "{whole}");
    assert!(whole.contains("[findings](../findings.md)"), "{whole}");
    assert!(whole.ends_with(&repository), "{whole}");
    let manual = catalogue(&[&HELD], &[], Place::Manual);
    assert!(
        manual.contains("[`some-finding`](warnings/some-finding.md)"),
        "{manual}"
    );
    assert!(manual.contains("[`pool-room`](warnings/pool-room.md)"));
    // The manual's chapter holds the checks' part under a heading of its
    // own, and no mark.
    let part = checks(Place::Manual);
    assert!(part.starts_with("## The runtime catalogue\n"), "{part}");
    assert!(
        part.contains("[pool-room](warnings/pool-room.md)"),
        "{part}"
    );
    assert!(page(&HELD, Place::Manual).starts_with("# `some-finding`"));
}

/// Verifies: REQ-OBSERVE-394. Technique: partition. Oracle: specification
/// -- a table's cell holds a pipe as text, and a sentence opens with a
/// capital whatever its first letter.
#[test]
fn a_cell_escapes_its_pipes_and_a_sentence_opens_with_a_capital() {
    assert_eq!(super::cell("a | b"), "a \\| b");
    assert_eq!(super::capitalised("\u{e9}t\u{e9}"), "\u{c9}t\u{e9}");
    assert_eq!(super::capitalised(""), "");
}

/// Verifies: REQ-OBSERVE-394. Technique: partition -- a message the journal
/// logs with atomos's text, and systemd's own. Oracle: specification -- the
/// one writer writes a page of every entry, a message's from what the
/// journal's catalogue says of it.
#[test]
fn a_message_s_page_says_what_it_means_and_systemd_s_names_journalctl() {
    static LOGGED: crate::journal::Logged = crate::journal::Logged {
        explanation: "Something happened.",
        remedy: "Look at it.",
        finding: None,
    };
    let message = |explanation| Entry {
        id: "something-happened",
        category: Category::Build,
        kind: Kind::Information,
        known: Known::Operation,
        subject: None,
        title: "Something happened",
        impact: None,
        explanation,
        message_id: None,
    };
    let logged = page(&message(Explanation::Logged(&LOGGED)), Place::Repository);
    assert_eq!(headings(&logged), ["## What it means", "## What to do"]);
    assert!(
        logged.contains("Something happened.") && logged.contains("Look at it."),
        "{logged}"
    );
    let foreign = page(&message(Explanation::Foreign), Place::Repository);
    assert!(foreign.contains("`journalctl -x`"), "{foreign}");
}
