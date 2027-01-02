// SPDX-License-Identifier: Apache-2.0

//! atomos-feeds started on what it keeps with no room left
//! (`atomos_testkit::full_place`, startsonfullplace): each place it keeps
//! laid while there is room, filled to its last block and its last name,
//! and the program started on it and asked one thing it holds -- its rows
//! of the kit's table, `KEPT`, which the kit's own target holds whole.

use std::path::Path;
use std::process::ExitCode;

use atomos_cryptography::tls::revocation::{Checked, Unchecked};
use atomos_journal::Recording;
use atomos_testkit::full_place::{self, NOWHERE, Row, nothing_erred, now};
use atomos_testkit::namespaces::Test;

fn main() -> ExitCode {
    full_place::run(ROWS, TESTS)
}

/// Verifies: REQ-FILE-13. Technique: scenario. Oracle: specification --
/// atomos-feeds started on its place with no block and no name left answers
/// what was laid there. Its rows of `atomos_testkit::full_place::KEPT`.
const ROWS: &[Row] = &[Row {
    name: "atomos_feeds_keeps_its_fresh_feeds_on_a_full_place",
    laid: feeds_laid,
    served: feeds_served,
}];

/// That the rows here are the table's for atomos-feeds.
const TESTS: &[Test] = &[Test {
    name: "its_rows_are_the_table_s",
    body: its_rows_are_the_table_s,
}];

/// The rows here are those the table names for atomos-feeds, each once.
fn its_rows_are_the_table_s() {
    full_place::held_by("atomos-feeds", ROWS);
}

// The feeds' fetcher: its start (`program::run`, `atomos-feeds fetch`) reads
// each feed's count of runs that reached nothing and what is known of its
// version (`kept::known`), and leaves a feed asked within its interval as
// kept; what its names resolve to it writes again only where it changed,
// its failure said. A publisher asked and its version kept is a later act.

/// What a test's client checks a peer's certificate by: no source of
/// the machine's, since nothing here reaches a peer.
fn test_authority() -> Checked {
    Checked::Not(Unchecked::TestAuthority)
}

/// How many networks the Drop list holds.
const DROPPED: usize = 1;

/// The fetch its timer starts, the machine's context with its places in
/// `place` and a directory beside it.
fn feeds_fetched(place: &Path, said: &mut Recording) -> u8 {
    use atomos_feeds::feed::Feed;
    use atomos_feeds::program::{Context, run};
    let beside = tempfile::tempdir().expect("a directory beside");
    let settings = beside.path().join("feeds");
    let written = atomos_feeds::settings::Settings {
        feeds: vec![Feed::Drop],
        blocked: vec![Feed::Drop],
        countries: Vec::new(),
        needed: Vec::new(),
        passed: Vec::new(),
        collection: None,
    }
    .written()
    .unwrap_or_else(|why| panic!("{}", atomos_error::said(&why)));
    std::fs::write(&settings, written).expect("the settings");
    // Every place and every peer a test's own: nothing of the machine's is
    // reached, whatever the run asks.
    let context = Context {
        settings,
        directory: place.to_owned(),
        requests: beside.path().to_owned(),
        credentials: None,
        transaction: beside.path().join("transaction"),
        metrics: beside.path().join("metrics"),
        floor: beside.path().join("floor"),
        control: beside.path().join("control"),
        forgetting: Box::new(|_| panic!("a start on a full place forgot no connection")),
        client: atomos_https::Client::new(atomos_http_agent::policy::FEEDS, test_authority())
            .reaching(NOWHERE),
        url: Box::new(|_, _, _| vec![NOWHERE.to_owned()]),
        resolving: Box::new(|name| panic!("a start on a full place resolved {name}")),
        ..Context::of_the_machine(test_authority())
    };
    let invocation = atomos_testkit::command_line::started(
        &atomos_feeds::command_line::COMMAND_LINE,
        &["fetch"],
    )
    .unwrap_or_else(|why| panic!("{why}"));
    run(
        &invocation,
        &context,
        (&mut &b""[..], &mut std::io::sink()),
        said,
    )
}

fn feeds_laid(place: &Path) {
    use atomos_feeds::feed::Feed;
    use atomos_feeds::kept::{self, Kept, Version};
    use atomos_feeds::networks::{self, Network};
    let listed = Network::new(std::net::Ipv4Addr::new(192, 0, 2, 0), 24).expect("a network");
    let version = Version {
        zone: None,
        published: None,
        list: Some(networks::written(
            &atomos_feeds::program::about(Feed::Drop),
            &[listed],
        )),
        kept: Kept {
            fetched: now(),
            since: now(),
            entries: DROPPED,
            tag: None,
            modified: None,
            until: None,
            ends: Vec::new(),
        },
    };
    kept::keep(place, Feed::Drop, &version, None).expect("the version kept");
    // A run with room lays what its names resolve to, as it writes it.
    let mut said = Recording::default();
    assert_eq!(feeds_fetched(place, &mut said), 0, "{said:?}");
}

fn feeds_served(place: &Path) {
    use atomos_feeds::feed::Feed;
    let mut said = Recording::default();
    let status = feeds_fetched(place, &mut said);
    nothing_erred(&said).unwrap_or_else(|erred| panic!("said at the error level: {erred:?}"));
    assert_eq!(status, 0, "{said:?}");
    let left = format!("atomos-feeds: drop: {DROPPED} entries, asked ");
    assert!(
        said.entries
            .iter()
            .any(|entry| entry.text.starts_with(&left)),
        "{said:?}"
    );
    let kept = atomos_feeds::kept::known(place, Feed::Drop)
        .expect("readable")
        .expect("kept");
    assert!(kept.fresh(Feed::Drop, now()));
}
