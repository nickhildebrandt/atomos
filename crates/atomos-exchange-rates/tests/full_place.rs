// SPDX-License-Identifier: Apache-2.0

//! atomos-exchange-rates started on what it keeps with no room left
//! (`atomos_testkit::full_place`, startsonfullplace): each place it keeps
//! laid while there is room, filled to its last block and its last name,
//! and the program started on it and asked one thing it holds -- its rows
//! of the kit's table, `KEPT`, which the kit's own target holds whole.

use std::path::Path;
use std::process::ExitCode;

use atomos_testkit::full_place::{self, Row};
use atomos_testkit::namespaces::Test;

fn main() -> ExitCode {
    full_place::run(ROWS, TESTS)
}

/// Verifies: REQ-FILE-13. Technique: scenario. Oracle: specification --
/// atomos-exchange-rates started on its place with no block and no name left answers
/// what was laid there. Its rows of `atomos_testkit::full_place::KEPT`.
const ROWS: &[Row] = &[Row {
    name: "atomos_exchange_rates_answers_from_a_full_cache",
    laid: rates_laid,
    served: rates_served,
}];

/// That the rows here are the table's for atomos-exchange-rates.
const TESTS: &[Test] = &[Test {
    name: "its_rows_are_the_table_s",
    body: its_rows_are_the_table_s,
}];

/// The rows here are those the table names for atomos-exchange-rates, each once.
fn its_rows_are_the_table_s() {
    full_place::held_by("atomos-exchange-rates", ROWS);
}

// The exchange rates: each connection's answerer (`program::answer`, the
// answerer's run as `main` runs it) reads the day's rates the cache holds
// and writes nothing; the fetch, a timer's act, is what keeps them.

/// The day's reference rates, as the ECB publishes them.
fn rates_document() -> String {
    use atomos_exchange_rates::rates::{EUROFXREF, GESMES};
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<gesmes:Envelope xmlns:gesmes=\"{GESMES}\" \
         xmlns=\"{EUROFXREF}\">\n<gesmes:subject>Reference rates</gesmes:subject>\n<Cube>\n\
         <Cube time='2026-12-31'>\n<Cube currency='USD' rate='1.0421'/>\n</Cube>\n</Cube>\n\
         </gesmes:Envelope>"
    )
}

fn rates_laid(place: &Path) {
    atomos_exchange_rates::cache::Cache::new(place.to_owned())
        .keep(rates_document().as_bytes())
        .expect("the day's rates kept");
}

fn rates_served(place: &Path) {
    use std::io::{Read as _, Write as _};
    let (ours, mut theirs) =
        std::os::unix::net::UnixStream::pair().expect("a connection's two ends");
    theirs
        .write_all(b"{\"method\":\"de.ts13.atomos.ExchangeRates.Rates\"}\0")
        .expect("the call sent");
    theirs
        .shutdown(std::net::Shutdown::Write)
        .expect("the caller's end");
    let mut said = atomos_journal::Recording::default();
    let now: jiff::Timestamp = "2027-01-01T12:00:00Z".parse().expect("a moment");
    let status = atomos_exchange_rates::program::answer(
        Some(place.to_owned()),
        Ok(std::os::fd::OwnedFd::from(ours)),
        &|| now,
        &mut said,
    );
    let mut reply = String::new();
    theirs.read_to_string(&mut reply).expect("the reply");
    assert_eq!(status, 0, "{said:?}");
    assert!(said.entries.is_empty(), "{said:?}");
    assert!(
        reply.contains("\"2026-12-31\"") && reply.contains("\"USD\""),
        "not the rates held: {reply}"
    );
}
