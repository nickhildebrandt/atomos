// SPDX-License-Identifier: Apache-2.0

//! atomos-login started on what it keeps with no room left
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
/// atomos-login started on its place with no block and no name left answers
/// what was laid there. Its rows of `atomos_testkit::full_place::KEPT`.
const ROWS: &[Row] = &[Row {
    name: "atomos_login_opens_a_person_s_record_on_a_full_place",
    laid: record_laid,
    served: record_served,
}];

/// That the rows here are the table's for atomos-login.
const TESTS: &[Test] = &[Test {
    name: "its_rows_are_the_table_s",
    body: its_rows_are_the_table_s,
}];

/// The rows here are those the table names for atomos-login, each once.
fn its_rows_are_the_table_s() {
    full_place::held_by("atomos-login", ROWS);
}

// The persons' records: the login service's start (`program::daemon`)
// names their place (`Keys::new`) and reads nothing of it; a person's
// login opens their record (`Keys::opened`) -- the naming key and the
// record read, the directory made only where it is not there. It writes
// only at a first login, a record set aside or one sealed anew, each a
// later act, whose failure lets the person in with their store shut. The
// TPM that seals them is the machine's: here a stand-in whose seal is its
// own text.

/// The person.
const PERSON: u32 = 1000;

/// Their password.
const PASSWORD: &str = "kept-before-the-place-filled";

/// The store key the person's first login made, which a later one opens.
static STORE_KEY: std::sync::Mutex<Option<[u8; atomos_secret::KEY]>> = std::sync::Mutex::new(None);

/// A stand-in of the machine's TPM, of no state: what it seals is its
/// text -- the key's bytes in decimal --, opened by the person's password
/// alone.
struct Sealing;

/// `key`'s bytes, written as the stand-in keeps them.
fn written(key: &atomos_secret::Key) -> String {
    key.expose_secret()
        .iter()
        .map(u8::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

/// The key `text` holds, written by [`written`]; none where it holds none.
fn read(text: &str) -> Option<atomos_secret::Key> {
    let bytes: Vec<u8> = text
        .trim_end()
        .split(',')
        .map(str::parse)
        .collect::<Result<_, _>>()
        .ok()?;
    let key: [u8; atomos_secret::KEY] = bytes.try_into().ok()?;
    Some(atomos_secret::SecretBox::new(Box::new(key)))
}

impl atomos_login::store_key::Sealer for Sealing {
    fn seal(
        &self,
        secret: &atomos_secret::Key,
        _password: &atomos_secret::SecretString,
    ) -> Result<String, atomos_tpm::Error> {
        Ok(format!("sealed {}\n", written(secret)))
    }

    fn open(
        &self,
        kept: &str,
        password: &atomos_secret::SecretString,
    ) -> Result<atomos_secret::Key, atomos_tpm::Error> {
        if password.expose_secret() != PASSWORD {
            return Err(atomos_cryptography::tpm::Error::Unauthorised("TPM2_Unseal").into());
        }
        kept.strip_prefix("sealed ")
            .and_then(read)
            .ok_or_else(|| atomos_tpm::Error::NotAPersonsKey("no stand-in's seal".to_owned()))
    }

    fn names(&self, naming: &atomos_secret::Key) -> Result<String, atomos_tpm::Error> {
        Ok(format!("names {}\n", written(naming)))
    }

    fn naming(&self, names: &str) -> Result<atomos_secret::Key, atomos_tpm::Error> {
        names
            .strip_prefix("names ")
            .and_then(read)
            .ok_or_else(|| atomos_tpm::Error::NotAPersonsKey("no stand-in's names".to_owned()))
    }

    fn lockout(&self) -> Result<atomos_cryptography::tpm::Lockout, atomos_tpm::Error> {
        Ok(atomos_cryptography::tpm::Lockout {
            counter: 0,
            max_tries: 32,
            // A TPM that forgives nothing: none of the row's logins fails.
            interval: std::time::Duration::MAX,
            authorization_set: true,
            orderly: true,
        })
    }
}

/// The person's account name.
const ACCOUNT: &str = "ada";

/// The persons' records' anchor as the machine's TPM holds it, across the
/// laying and the start on the full place: the counter as it was last
/// begun or raised, never begun before.
static ANCHOR: std::sync::Mutex<Option<atomos_ledger::anchor::Reading>> =
    std::sync::Mutex::new(None);

/// The machine's TPM as the records' anchor: [`ANCHOR`].
struct Tpm;

impl atomos_tpm::anchor::Holder for Tpm {
    fn read(&mut self) -> Result<atomos_ledger::anchor::Reading, atomos_tpm::Error> {
        Ok(ANCHOR
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .unwrap_or(atomos_ledger::anchor::Reading::Undefined))
    }

    fn asked(
        &mut self,
        asked: atomos_ledger::anchor::Asked,
    ) -> Result<(), atomos_tpm::anchor::Unanchored> {
        use atomos_ledger::anchor::{Asked, Reading};
        let mut held = ANCHOR
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match asked {
            Asked::Nothing => {}
            Asked::Begin => *held = Some(Reading::Begun(1)),
            Asked::Raise(count) => *held = Some(Reading::Counted(count)),
        }
        Ok(())
    }
}

/// The daemon's keys of the persons' records in `place`, its tries at the
/// TPM kept in `attempts`, off the full place as the machine keeps them.
fn keys(place: &Path, attempts: &Path) -> atomos_login::store_key::Keys {
    use atomos_login::offline::{OFFLINE, Offline};
    atomos_login::store_key::Keys::new(
        place.to_owned(),
        Offline::open(&attempts.join(OFFLINE), now()).0,
        Box::new(Sealing),
        atomos_login::store_key::Anchored {
            key: Ok(atomos_secret::SecretBox::new(Box::new(
                [0x6b; atomos_secret::KEY],
            ))),
            anchor: Box::new(Tpm),
        },
    )
}

fn record_laid(place: &Path) {
    use atomos_login::store_key::Opened;
    let attempts = tempfile::tempdir().expect("the daemon's place of attempts");
    let keys = keys(place, attempts.path());
    let made = keys
        .opened(
            PERSON,
            ACCOUNT,
            &atomos_secret::SecretString::from(PASSWORD),
            now(),
        )
        .expect("a first login's record");
    let Opened::Key(key) = made else {
        panic!("a first login made {made:?}")
    };
    *STORE_KEY
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(*key.expose_secret());
}

fn record_served(place: &Path) {
    use atomos_login::store_key::Opened;
    let attempts = tempfile::tempdir().expect("the daemon's place of attempts");
    let keys = keys(place, attempts.path());
    let opened = keys
        .opened(
            PERSON,
            ACCOUNT,
            &atomos_secret::SecretString::from(PASSWORD),
            now(),
        )
        .unwrap_or_else(|why| panic!("their record on a full place: {}", atomos_error::said(&why)));
    let Opened::Key(key) = opened else {
        panic!("opened as {opened:?}, not by the record laid")
    };
    let laid = *STORE_KEY
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    assert!(laid == Some(*key.expose_secret()), "another store key");
}
