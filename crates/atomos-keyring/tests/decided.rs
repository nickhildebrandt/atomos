// SPDX-License-Identifier: Apache-2.0

//! The start's word on a device vault not there (decision 0033 as amended
//! 2026-12-27, D-20261225-0413-3), held to what it answers over the real
//! socket the start's two units ask at, and to what systemd is told of the
//! keyring's status: who asks is the test itself, in whichever unit the test
//! tells the keyring the kernel says it is in.

mod made;
mod standing;
#[path = "common/told.rs"]
mod told;

use std::os::unix::net::{UnixDatagram, UnixListener};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};

use atomos_journal::Recording;
use atomos_journal::notify::Systemd;
use atomos_keyring::credentials::Table;
use atomos_keyring::decided::{self, Decider};
use atomos_keyring::device_vault::{self, Kept, Place, Refusal, Status};
use atomos_keyring::issue::Issued;
use atomos_vault::Vault;

use crate::made::kept_open;
use crate::standing::{a_vault, directory, processes, socket_in};
use crate::told::told;

/// What places a device vault open from the start: never asked to.
fn never_placed() -> decided::Placing {
    decided::Placing {
        vault: Arc::new(a_vault()),
        table: Table::default(),
        issued: Arc::new(RwLock::new(Issued::default())),
        unissued: Vec::new(),
        pooled: |_| true,
    }
}

/// The start's socket of a device vault not there, served as the keyring
/// serves it: what a test of it asks and reads.
struct Deciding {
    /// Where the start's units ask.
    socket: PathBuf,
    /// The device vault's file, not there yet.
    file: PathBuf,
    /// Where systemd is told the keyring's status.
    told: UnixDatagram,
    /// The device vault.
    kept: Arc<Mutex<Kept>>,
    /// The keyring's status as it stands.
    status: Arc<Mutex<Status>>,
}

/// The start's socket served for a device vault of `vault`, the file
/// `<name>-vault` in `at` (opened as `open`), the one asking said to be in
/// `unit`, the vault holding three entries ([`Deciding`]).
fn deciding(
    (at, open): (&Path, &std::fs::File),
    vault: &Vault,
    name: &str,
    unit: &str,
) -> Deciding {
    let file = at.join(format!("{name}-{}", device_vault::FILE));
    let kept = kept_open(
        Place::File(file.clone()),
        vault.device_vault_key().expect("a key"),
        vault,
        None,
    )
    .expect("open");
    let socket = socket_in(open, name);
    let listener = UnixListener::bind(&socket).expect("bound");
    let notify = socket_in(open, &format!("{name}-told"));
    let told = UnixDatagram::bind(&notify).expect("a notify socket");
    told.set_nonblocking(true).expect("told without waiting");
    let kept = Arc::new(Mutex::new(kept));
    let status = Arc::new(Mutex::new(Status::new(
        kept.lock().expect("kept").status(3),
    )));
    let decider = Decider {
        status: Arc::clone(&status),
        kept: Arc::clone(&kept),
        processes: processes(&at.join(format!("{name}-processes")), Some(unit)),
        entries: 3,
        systemd: Systemd {
            socket: Some(notify.display().to_string()),
            watchdog: None,
        },
        placing: never_placed(),
    };
    std::thread::spawn(move || {
        decided::serve(&listener, &decider, &mut Recording::default());
    });
    Deciding {
        socket,
        file,
        told,
        kept,
        status,
    }
}

/// Verifies: D-20261225-0413-3, REQ-VAULT-342, REQ-VAULT-343, REQ-VAULT-345.
/// Technique: decision table over who speaks at the start's socket (the
/// unit that reads the pool's record, the gate, another) and what (`make`,
/// `lost`, `kept`, another word), over a device vault whose file is not
/// there. Oracle: the coordinator's rulings of 2026-12-29 -- the record's
/// unit alone says `make` and `lost`, admitted by the unit the kernel names
/// its process in and never by a word it sends; the gate alone asks
/// `kept`; a loss only on the record's word, silence not known -- and
/// systemd is told the keyring's status anew, as `vault:device_vault_kept`
/// reads it, once either is so, and not where nothing changed.
#[test]
fn the_start_says_by_its_two_units_whether_a_device_vault_is_made_lost_or_not_known() {
    let temporary = directory("start-said");
    let at = temporary.path();
    let open = std::fs::File::open(at).expect("the directory opened");
    let vault = a_vault();
    let serving = |name: &str, unit: &str| {
        let deciding = deciding((at, &open), &vault, name, unit);
        (deciding.socket, deciding.file, deciding.told, deciding.kept)
    };
    let ask = |socket: &Path, question: &str| {
        decided::ask(socket, question).expect("the keyring answered")
    };

    // The record's unit, its record planning it: made; asked again --
    // the start cut after it, before its record -- kept, nothing made.
    let (socket, file, status, _) = serving("record", decided::RECORD_UNIT);
    assert_eq!(ask(&socket, decided::MAKE), Ok("made".to_owned()));
    assert!(file.exists());
    let made = std::fs::read(&file).expect("made");
    assert_eq!(
        told(&status),
        ["STATUS=The vault is open, 3 entries, and 0 kept on this machine"]
    );
    assert_eq!(ask(&socket, decided::MAKE), Ok("kept".to_owned()));
    assert_eq!(ask(&socket, decided::LOST), Ok("kept".to_owned()));
    assert_eq!(std::fs::read(&file).expect("as it was"), made);
    // Asking what is the gate's: refused, as any word but its own -- each
    // within the word's length the keyring reads, and one longer refused.
    let gate = "atomos-device-vault-record.service may not say";
    for (question, why) in [
        (decided::KEPT, gate),
        ("forget", gate),
        ("give", gate),
        ("mmmmmmmmmmmmmmmm", "more than the 16 bytes"),
    ] {
        let refused = ask(&socket, question).expect_err("refused");
        assert!(refused.why.contains(why), "{}", refused.why);
    }
    assert!(told(&status).is_empty(), "nothing changed, nothing told");

    // The record's unit, its record holding it made: lost, and the gate
    // finds it so.
    let (socket, file, status, kept) = serving("lost", decided::RECORD_UNIT);
    assert_eq!(ask(&socket, decided::LOST), Ok("lost".to_owned()));
    assert!(!file.exists());
    assert_eq!(
        kept.lock().expect("the device vault").decide(),
        Err((Refusal::Lost { path: file.clone() }, true))
    );
    assert_eq!(
        told(&status),
        [
            "STATUS=The vault is open, 3 entries; the device vault is refused at this start \
             [keyring-device-vault-lost], and what takes from it is held"
        ]
    );

    // The gate, nobody having said anything: not known, never lost, and
    // the record's word after it changes nothing.
    let (socket, file, status, _) = serving("gate", decided::KEPT_UNIT);
    for question in [decided::MAKE, decided::LOST] {
        let refused = ask(&socket, question).expect_err("the gate makes nothing");
        assert!(refused.why.contains("may not say"), "{}", refused.why);
    }
    let not_known = ask(&socket, decided::KEPT).expect_err("not known");
    assert_eq!(
        not_known.why,
        Refusal::NotKnown { path: file.clone() }.to_string()
    );
    assert!(!file.exists());
    assert!(ask(&socket, decided::KEPT).is_err());
    assert_eq!(
        told(&status),
        [
            "STATUS=The vault is open, 3 entries; the device vault is refused at this start \
             [keyring-device-vault-not-known], and what takes from it is held"
        ]
    );

    // Another unit: refused, whatever it says.
    let (socket, file, _, kept) = serving("other", "sshd-keygen.service");
    for question in [decided::MAKE, decided::LOST, decided::KEPT] {
        assert!(ask(&socket, question).is_err());
    }
    assert!(!file.exists());
    assert!(kept.lock().expect("the device vault").is_undecided());
}

/// Verifies: REQ-NET-19. Technique: scenario -- NetworkManager's agent
/// spoke before the start's word made the device vault, as on a machine
/// whose pool is imported after NetworkManager took the keyring (the
/// pairwise variants v4, v5, v8 and v13, release tier, 2026-12-30).
/// Oracle: decision 0032 -- the keyring says NetworkManager took it, which
/// `vault:known_to_networkmanager` reads -- and decision 0033 as amended
/// 2026-12-27, the device vault's word, which `vault:device_vault_kept`
/// reads: systemd told both, the agent's after the vault's.
#[test]
fn the_start_s_word_keeps_what_networkmanager_s_agent_said_in_the_status() {
    let temporary = directory("start-agent");
    let at = temporary.path();
    let open = std::fs::File::open(at).expect("the directory opened");
    let deciding = deciding((at, &open), &a_vault(), "agent", decided::RECORD_UNIT);
    let asked = "NetworkManager asks it for its networks' secrets";
    let whole = deciding
        .status
        .lock()
        .expect("the status")
        .agent_says(asked);
    assert_eq!(
        whole,
        format!(
            "The vault is open, 3 entries; the device vault is not there, and this start says \
             whether it is made; {asked}"
        )
    );
    let answered = decided::ask(&deciding.socket, decided::MAKE).expect("the keyring answered");
    assert_eq!(answered, Ok("made".to_owned()));
    assert!(deciding.file.exists());
    assert_eq!(
        told(&deciding.told),
        [format!(
            "STATUS=The vault is open, 3 entries, and 0 kept on this machine; {asked}"
        )]
    );
    assert_eq!(deciding.kept.lock().expect("the device vault").len(), 0);
}
