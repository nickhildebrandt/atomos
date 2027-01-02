// SPDX-License-Identifier: Apache-2.0

//! atomos-secret-service started on what it keeps with no room left
//! (`atomos_testkit::full_place`, startsonfullplace): each place it keeps
//! laid while there is room, filled to its last block and its last name,
//! and the program started on it and asked one thing it holds -- its rows
//! of the kit's table, `KEPT`, which the kit's own target holds whole.

use std::path::Path;
use std::process::ExitCode;

use atomos_testkit::full_place::{self, Row, now};
use atomos_testkit::namespaces::Test;

fn main() -> ExitCode {
    full_place::run(ROWS, TESTS)
}

/// Verifies: REQ-FILE-13. Technique: scenario. Oracle: specification --
/// atomos-secret-service started on its place with no block and no name left answers
/// what was laid there. Its rows of `atomos_testkit::full_place::KEPT`.
const ROWS: &[Row] = &[
    Row {
        name: "atomos_secret_service_serves_its_secrets_from_a_full_home",
        laid: secrets_laid,
        served: secrets_served,
    },
    Row {
        name: "atomos_secret_service_sweeps_a_stopped_start_s_copies_on_a_full_home",
        laid: stopped_copies_laid,
        served: stopped_copies_swept,
    },
];

/// That the rows here are the table's for atomos-secret-service.
const TESTS: &[Test] = &[Test {
    name: "its_rows_are_the_table_s",
    body: its_rows_are_the_table_s,
}];

/// The rows here are those the table names for atomos-secret-service, each once.
fn its_rows_are_the_table_s() {
    full_place::held_by("atomos-secret-service", ROWS);
}

// The Secret Service: its start (`program::serve`) opens its place
// (`program::opened`) -- its directory made the person's alone where it
// is not there, its key found (`unlock::kept`) and its store opened
// (`Store::open`) -- before it answers a client; its bus and socket are in
// the runtime directory, in memory.

/// The secret kept while the home had room, and its attribute.
const SECRET: &[u8] = b"kept-before-the-home-filled";

fn secrets_laid(place: &Path) {
    use atomos_secret_service::store::{self, Collection, Item, LOGIN, Sealed};

    // The place is the person's alone, as the kit makes every place and the
    // provider's first start finds its own.
    let now = now();
    let (_, kept, mut laid) = atomos_secret_service::program::opened(place, now)
        .unwrap_or_else(|why| panic!("{}", atomos_error::said(&why)));
    let key = kept.key();
    let login: &mut Collection = laid
        .collections
        .get_mut(LOGIN)
        .expect("the login collection");
    login.items.insert(
        1,
        Item {
            label: "full".to_owned(),
            attributes: [("purpose".to_owned(), "full".to_owned())].into(),
            secret: Sealed::new(key, SECRET).expect("sealed"),
            content_type: "text/plain".to_owned(),
            created: now,
            modified: now,
        },
    );
    login.next = 2;
    store::keep(&laid.bytes(), place, key).expect("the store kept");
}

fn secrets_served(place: &Path) {
    use atomos_secret_service::store::LOGIN;
    let (_, kept, store) = atomos_secret_service::program::opened(place, now())
        .unwrap_or_else(|why| panic!("its start on a full home: {}", atomos_error::said(&why)));
    let key = kept.key();
    let item = store
        .collections
        .get(LOGIN)
        .and_then(|login| login.items.get(&1))
        .expect("the secret kept before");
    let opened = item.secret.opened(key).expect("opened by its key");
    assert!(opened.expose_secret() == SECRET, "another secret");
}

/// The copy of a key a start a crash stopped left beside the key, under
/// the key's staging prefix (`unlock::STAGING`), and the copy of a store a
/// writer cut off left under the one replacement's
/// (`replacement::STAGING_PREFIX`).
const STOPPED: [&str; 2] = [".key-stopped", ".replacing-stopped"];

/// What the secrets' row lays, and beside it what two stopped writers
/// left: another key's bytes where a key was being written, and bytes of
/// no store's where a store was.
fn stopped_copies_laid(place: &Path) {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    secrets_laid(place);
    let copies: [(&str, &[u8]); 2] = [
        (STOPPED[0], &[0x5a; atomos_secret::KEY]),
        (STOPPED[1], b"cut"),
    ];
    for (name, bytes) in copies {
        // The person's alone, as its writer made it.
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(place.join(name))
            .and_then(|mut copy| copy.write_all(bytes))
            .expect("a stopped start's copy");
    }
}

/// The start on a full home with a stopped start's copies beside the key:
/// its sweep of the key's copy -- a name taken away and the directory
/// synced, which a full place answers (measurement 0595) -- does not end
/// it, the key found is the one laid, never the copy, and the store read is
/// the one kept, never the store's copy. The sweep gives back a page and a
/// name before the store is opened, so a write after it would pass here:
/// that the start writes nothing with nothing to sweep is the first row's.
fn stopped_copies_swept(place: &Path) {
    secrets_served(place);
    assert!(
        !place.join(STOPPED[0]).exists(),
        "the stopped start's copy of a key was not taken away"
    );
}
