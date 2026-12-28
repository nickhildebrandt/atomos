// SPDX-License-Identifier: Apache-2.0

//! A tier's view on the wire, read back (REQ-STATUS-16): the views of the
//! page tests' statuses read as statuses that write them again exactly,
//! and every view that contradicts itself or tells what its tier does not
//! see refused, never a panic.

mod common;

use atomos_json::{Value as Json, json};
use atomos_status::wire::{self, Unread};

/// The result of the page tests' golden JSON `name`: a tier's view as the
/// agent answers it.
fn view(name: &str) -> Json {
    let path = format!(
        "{}/tests/golden/pages/{name}.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = std::fs::read_to_string(&path).expect("the golden view");
    let mut envelope: Json = atomos_json::from_str(&text).expect("JSON");
    envelope["result"].take()
}

/// `view` read back.
fn read(view: Json) -> Result<atomos_status::Status, Unread> {
    wire::read(view, common::entries)
}

/// Verifies: REQ-STATUS-16. Technique: scenario -- a laptop's and a
/// server's views to anyone, a server's to root, a laptop's without the
/// agent. Oracle: the page tests' goldens.
#[test]
fn every_view_of_the_page_tests_reads_back_as_itself() {
    for name in [
        "laptop-anyone",
        "laptop-without-the-agent",
        "server-anyone",
        "server-root",
    ] {
        let view = view(name);
        let status = read(view.clone())
            .unwrap_or_else(|unread| panic!("{name}: {}", atomos_error::said(&unread)));
        assert_eq!(wire::view(&status).expect("written"), view, "{name}");
    }
}

/// Verifies: REQ-STATUS-16, REQ-STATUS-5. Technique: partition -- one
/// contradiction of each kind, each made of a view that reads. Oracle:
/// specification (a view is read only as its tier is told it).
#[test]
fn a_view_that_contradicts_itself_or_tells_a_withheld_value_is_refused() {
    let server = view("server-anyone");
    let withheld = server["items"]
        .as_array()
        .expect("items")
        .iter()
        .position(|item| item.get("value_for").is_some())
        .expect("an item withheld from anyone");
    let changed = |change: &dyn Fn(&mut Json)| {
        let mut view = server.clone();
        change(&mut view);
        read(view)
    };
    // A moment in another spelling than a view writes.
    let moment = changed(&|view| {
        let at = view["read_at"]
            .as_str()
            .expect("a moment")
            .replace('Z', "+00:00");
        view["read_at"] = json!(at);
    });
    assert!(matches!(moment, Err(Unread::Moment(_))), "{moment:?}");
    // A value told of an item its tier does not see.
    let told = changed(&|view| {
        view["items"][withheld]["facts"] = json!([]);
    });
    assert!(matches!(told, Err(Unread::Contradicted(_))), "{told:?}");
    // What is withheld counted as far as a count goes, past what its
    // summary counts: refused as such, never an overflow.
    let counted = changed(&|view| {
        view["items"][0]["dependents_withheld"] = json!(u64::MAX);
        view["items"][0]["details_withheld"] = json!(u64::MAX);
    });
    assert!(matches!(counted, Err(Unread::Summary)), "{counted:?}");
    // A member no view has.
    let member = changed(&|view| {
        view["weather"] = json!("fine");
    });
    assert!(matches!(member, Err(Unread::Shape(_))), "{member:?}");
    // An item of no row.
    let row = changed(&|view| {
        view["items"][0]["id"] = json!("weather");
    });
    assert!(matches!(row, Err(Unread::Item(_))), "{row:?}");
    // A summary its items do not make.
    let summary = changed(&|view| {
        view["summary"]["faults"] = json!(0);
    });
    assert!(matches!(summary, Err(Unread::Summary)), "{summary:?}");
}

/// A view read back, or why it was not.
type Read = Result<atomos_status::Status, Unread>;

/// A case: what is changed, what is read of it, and whether that is the
/// refusal it is to be.
type Case = (&'static str, Read, fn(&Read) -> bool);

/// What `change` makes of the golden view `name`, read back.
fn changed(name: &str, change: impl FnOnce(&mut Json)) -> Read {
    let mut view = view(name);
    change(&mut view);
    read(view)
}

/// A refusal of a word of no kind.
fn of_no_kind(unread: &Read) -> bool {
    matches!(unread, Err(Unread::Word { .. }))
}

/// A refusal of a view that contradicts itself.
fn contradicted(unread: &Read) -> bool {
    matches!(unread, Err(Unread::Contradicted(_)))
}

/// Each case refused as it is to be, and said.
fn refused(cases: &[Case]) {
    for (what, unread, refused) in cases {
        assert!(refused(unread), "{what}: {unread:?}");
        if let Err(unread) = unread {
            assert!(!atomos_error::said(unread).is_empty(), "{what}");
        }
    }
}

/// Verifies: REQ-STATUS-16. Technique: partition -- each part of a view's
/// envelope and items that cannot be read: a word of no kind, a moment
/// where none can be, a row's tier not kept, an entry of no catalogue, an
/// item not what its row says. Oracle: specification (a view is read only
/// as its tier is told it, never a panic).
#[test]
fn each_part_of_a_view_that_cannot_be_read_is_refused_and_named() {
    refused(&[
        (
            "a way of answering of no kind",
            changed("server-root", |view| {
                view["via"]["answered"] = json!("by post");
            }),
            of_no_kind,
        ),
        (
            "an agent that answered and fell silent",
            changed("server-root", |view| {
                view["agent"]["silent_since"] = view["read_at"].clone();
            }),
            |unread| matches!(unread, Err(Unread::Moment(_))),
        ),
        (
            "a tier of no kind",
            changed("server-root", |view| {
                view["tier"] = json!("everyone");
            }),
            of_no_kind,
        ),
        (
            "a withheld item of no row",
            changed("server-anyone", |view| {
                view["items"][1]["id"] = json!("weather");
            }),
            |unread| matches!(unread, Err(Unread::Item(_))),
        ),
        (
            "an item told to a tier below its row's",
            changed("server-anyone", |view| {
                view["items"][1]
                    .as_object_mut()
                    .expect("an item")
                    .remove("value_for");
            }),
            contradicted,
        ),
        (
            "a verdict of no kind",
            changed("server-root", |view| {
                view["items"][0]["verdict"] = json!("splendid");
            }),
            of_no_kind,
        ),
        (
            "an entry of no catalogue",
            changed("server-root", |view| {
                view["items"][5]["entry"] = json!("no-such-entry");
            }),
            |unread| matches!(unread, Err(Unread::Entry(_))),
        ),
        (
            "a dependent of no row",
            changed("server-root", |view| {
                view["items"][0]["dependents"] = json!(["weather"]);
            }),
            |unread| matches!(unread, Err(Unread::Item(_))),
        ),
        (
            "an item that is not what its row says",
            changed("server-root", |view| {
                view["items"][0]["title"] = json!("Something");
            }),
            contradicted,
        ),
        (
            "a judged item not said when it was read",
            changed("server-root", |view| {
                view["items"][0]
                    .as_object_mut()
                    .expect("an item")
                    .remove("read_at");
            }),
            contradicted,
        ),
        (
            "a reading both judged and unknown",
            changed("server-root", |view| {
                view["items"][0]["unknown"] = json!({"cause": "agent"});
            }),
            contradicted,
        ),
    ]);
}

/// Verifies: REQ-STATUS-16. Technique: partition -- each cause of an
/// unknown that contradicts what it gives. Oracle: specification (a cause
/// names a moment and a reason where it has one, and only then).
#[test]
fn an_unknown_whose_cause_contradicts_what_it_gives_is_refused() {
    let unknown = |cause: Json| {
        changed("server-root", |view| {
            view["items"][18]["unknown"] = cause;
        })
    };
    refused(&[
        (
            "a withheld item unknown for a cause other than the agent's absence",
            changed("server-anyone", |view| {
                view["items"][1]["verdict"] = json!("unknown");
                view["items"][1]["unknown"] = json!({"cause": "stale"});
            }),
            contradicted,
        ),
        (
            "a stale reading of no moment",
            unknown(json!({"cause": "stale"})),
            contradicted,
        ),
        (
            "an undated reading with a moment",
            unknown(json!({"cause": "undated", "at": "2026-12-26T14:01:55Z"})),
            contradicted,
        ),
        (
            "the agent's absence with a reason",
            unknown(json!({"cause": "agent", "why": "gone"})),
            contradicted,
        ),
        (
            "an unreadable source with no reason",
            unknown(json!({"cause": "unreadable"})),
            contradicted,
        ),
        (
            "a cause of no kind",
            unknown(json!({"cause": "lost"})),
            of_no_kind,
        ),
    ]);
}

/// Verifies: REQ-STATUS-16. Technique: partition -- a fact's or a
/// detail's value not of its kind, and a kind of none. Oracle:
/// specification (each kind's value as the view writes it).
#[test]
fn a_fact_whose_value_is_not_of_its_kind_is_refused() {
    let fact = |kind: &str, value: Json| {
        changed("server-root", |view| {
            view["items"][0]["facts"] = json!([{"term": "role", "kind": kind, "value": value}]);
        })
    };
    refused(&[
        (
            "a count that is no number",
            fact("count", json!("many")),
            of_no_kind,
        ),
        (
            "a ratio of one part",
            fact("ratio", json!({"part": 1})),
            of_no_kind,
        ),
        (
            "a duration of more nanoseconds than a second has",
            fact(
                "duration",
                json!({"seconds": 1, "nanoseconds": 1_000_000_000}),
            ),
            of_no_kind,
        ),
        (
            "a finding of no kind",
            fact("finding", json!("nothing")),
            of_no_kind,
        ),
        ("a fact of no kind", fact("colour", json!(1)), of_no_kind),
        (
            "a detail of no kind",
            changed("server-root", |view| {
                view["items"][0]["details"] =
                    json!([{"term": "colour", "kind": "colour", "value": 1}]);
            }),
            of_no_kind,
        ),
    ]);
}

/// Verifies: REQ-STATUS-16, REQ-STATUS-5. Technique: scenario -- a view to
/// anyone read back and written to root. Oracle: specification (an item
/// read back withheld says its verdict alone, to any tier).
#[test]
fn an_item_read_back_withheld_says_its_verdict_alone_to_any_tier() {
    let mut status = read(view("server-anyone")).expect("it reads");
    status.tier = atomos_status::Tier::Root;
    let written = wire::view(&status).expect("written");
    let place = &written["items"][1];
    assert_eq!(place["id"], "machine.place");
    assert_eq!(place["verdict"], "fine");
    assert_eq!(place.get("facts"), None, "{place}");
    assert_eq!(place.get("value_for"), None, "{place}");
}
