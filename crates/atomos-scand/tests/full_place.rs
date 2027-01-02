// SPDX-License-Identifier: Apache-2.0

//! atomos-scand started on what it keeps with no room left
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
/// atomos-scand started on its place with no block and no name left answers
/// what was laid there. Its rows of `atomos_testkit::full_place::KEPT`.
const ROWS: &[Row] = &[Row {
    name: "atomos_scand_knows_a_confirmed_scanner_on_a_full_place",
    laid: scanner_laid,
    served: scanner_served,
}];

/// That the rows here are the table's for atomos-scand.
const TESTS: &[Test] = &[Test {
    name: "its_rows_are_the_table_s",
    body: its_rows_are_the_table_s,
}];

/// The rows here are those the table names for atomos-scand, each once.
fn its_rows_are_the_table_s() {
    full_place::held_by("atomos-scand", ROWS);
}

// atomos-scand's keys of the scanners a person confirmed: its start
// (`Service::new`, as `main` makes it) reads them as a scanner is listed
// or asked (`Store::keys`), and writes them only as a person confirms a
// key, a later act.

/// The UUID of the scanner confirmed, as its TXT record names it.
const UUID: &str = "00000000-0000-1000-8000-00191200f011";

/// The scanner confirmed, by the id the service names it by.
fn scanner() -> String {
    format!("uuid:{UUID}")
}

fn scanner_key() -> atomos_cryptography::tls::Fingerprint {
    atomos_cryptography::tls::Fingerprint::of(b"a scanner's public key")
}

fn scanner_laid(place: &Path) {
    atomos_scand::keys::Store::at(&place.join("keys"))
        .confirm(&scanner(), scanner_key())
        .expect("a scanner confirmed");
}

fn scanner_served(place: &Path) {
    let service = atomos_scand::service::Service::new(
        Found,
        atomos_scand::keys::Store::at(&place.join("keys")),
        Box::new(Unsaid),
    );
    let listed = service.list();
    let scanners = listed
        .parameters
        .get("scanners")
        .and_then(atomos_json::Value::as_array)
        .expect("the scanners listed");
    let confirmed: Vec<_> = scanners
        .iter()
        .map(|found| (found.get("id").cloned(), found.get("keyConfirmed").cloned()))
        .collect();
    assert_eq!(
        confirmed,
        [(
            Some(atomos_json::Value::from(scanner())),
            Some(atomos_json::Value::from(true))
        )],
        "{scanners:?}"
    );
}

/// The network, as a browse finds it: the scanner confirmed, secure, at a
/// port of the loopback nothing listens on -- listed, never reached.
struct Found;

impl atomos_scand::service::Discovery for Found {
    fn found(&self) -> Result<Vec<atomos_mdns::browse::Instance>, atomos_mdns::browse::Unasked> {
        use std::str::FromStr as _;

        use atomos_dns::name::Name;

        let service = Name::from_str("_uscans._tcp.local").expect("a service");
        Ok(vec![atomos_mdns::browse::Instance {
            name: Name::below(b"Full Scanner", &service).expect("a name"),
            instance: "Full Scanner".to_owned(),
            service,
            host: Name::from_str("scanner.local").expect("a host"),
            port: 1,
            addresses: vec![std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)],
            text: atomos_mdns::text::read(&[
                format!("UUID={UUID}").into_bytes(),
                b"ty=Full Scanner".to_vec(),
                b"rs=eSCL".to_vec(),
            ])
            .expect("a TXT record"),
        }])
    }

    // The row's scanner is this machine's own.
    fn admits(&self, address: std::net::IpAddr) -> bool {
        address.is_loopback()
    }
}

/// The service's journal: a start that said anything at the error level
/// -- the keys not read -- fails the row.
struct Unsaid;

impl atomos_journal::Journal for Unsaid {
    fn record(&mut self, entry: &atomos_journal::entry::Entry<'_>) {
        assert!(
            entry.priority > atomos_journal::Priority::Error,
            "said at a start on a full place: {}",
            entry.message
        );
    }
}
