// SPDX-License-Identifier: Apache-2.0

//! What the keyring gives the units systemd starts (Q-128): an entry of the
//! vault, as a credential.
//!
//! A unit says `LoadCredential=<credential>:/run/atomos-keyring/give`, and when
//! it starts, systemd connects here and reads the credential into that unit's
//! own credential directory -- in memory, never on a disk, and the unit's
//! alone. Which unit is asking, systemd says in the name it gives its end of
//! the connection: `<random>/unit/<unit>/<credential>`. It connects from the
//! process it starts the unit with, before that becomes the unit's program:
//! as root, and already in the unit's control group. A name is believed only
//! where the kernel says the same of the process on the other end -- root,
//! and in the unit of the system's manager it names, read by the process's
//! pidfd and the process still there after (`atomos-peer`, decision 0216)
//! -- because anybody could give their end any name.
//! The table says which entry each unit's credential is; anything else is
//! given nothing. A pool's key is no entry: it is derived from the vault for
//! the pool the table names, each time it is asked for (Q-131).
//!
//! The name systemd gives its end is read and written here alone
//! (C-FORMATS-1): by [`Asked::read`], a pure function, fuzzed as
//! `read_credential_request`, and [`Asked::written`].

use std::cell::RefCell;
use std::io::Write as _;
use std::os::linux::net::SocketAddrExt as _;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::Duration;

use atomos_cryptography::tls::Uninterrupted;
use atomos_journal::entry::Entry;
use atomos_journal::message::keyring::{KEYRING_CREDENTIAL_GIVEN, KEYRING_CREDENTIAL_NOT_GIVEN};
use atomos_journal::{Journal, Priority};
use atomos_secret::Buffer;
use atomos_vault::Vault;

use crate::credentials::Table;
use crate::device_vault::Kept;

/// Where systemd asks.
pub const SOCKET: &str = "/run/atomos-keyring/give";

/// How long a credential may take to be read before the connection is let
/// go: systemd reads at once.
const PATIENCE: Duration = Duration::from_secs(10);

/// What is given, and to whom.
#[derive(Debug)]
pub struct Giver {
    /// Which unit's credential is which entry.
    pub table: Table,
    /// The vault the image carries.
    pub vault: Arc<Vault>,
    /// The device vault.
    pub kept: Arc<Mutex<Kept>>,
    /// What the keyring issued: the internal CA's intermediate, where the
    /// table gives it -- when it started, and again where the watch issued
    /// another.
    pub issued: Arc<RwLock<crate::issue::Issued>>,
    /// The user systemd sets a unit's credentials up as: [`ROOT`] -- or,
    /// where a test is the one asking, the test's.
    pub user: u32,
    /// Where the kernel's processes are read, the unit a process is in
    /// among them: [`crate::PROCESSES`] -- or, where a test is the one
    /// asking, a directory of the test's own that says the unit it stands
    /// for.
    pub processes: PathBuf,
}

/// Root's user id: what systemd's process for a unit runs as until it is the
/// unit's program, whatever user the unit then is.
pub const ROOT: u32 = 0;

/// Answers whoever connects to `listener` for as long as it is there, each
/// in turn: the credential, or nothing -- each write waiting no longer than
/// `PATIENCE`, which no signal ends sooner.
///
/// What it gives is said in `journal` as an audit record, and what it
/// refuses as a warning; a connection that could not be accepted is waited
/// out and said as [`atomos_serving::accepting`] has it.
pub fn serve(listener: &UnixListener, giver: &Giver, journal: &mut dyn Journal) {
    let journal = RefCell::new(journal);
    #[expect(
        clippy::disallowed_methods,
        reason = "a failed accept's backoff (atomos_serving::accepting): the descriptor or the \
                  memory it wanted comes back when something is closed, which no event says"
    )]
    serve_from(
        listener
            .incoming()
            .map(|stream| stream.map(|stream| Uninterrupted::new(stream, PATIENCE))),
        |mut stream| match give(&mut stream, giver) {
            Ok(said) => journal
                .borrow_mut()
                .record(&Entry::new(Priority::Info, &KEYRING_CREDENTIAL_GIVEN, &said).audited()),
            // Closed with nothing written: the unit's credential is empty,
            // never somebody else's.
            Err(why) => journal.borrow_mut().say(
                Priority::Warning,
                &KEYRING_CREDENTIAL_NOT_GIVEN,
                format_args!("a credential was not given: {}", atomos_error::said(&why)),
            ),
        },
        std::thread::sleep,
        &journal,
    );
}

/// [`serve`]: each of `connections` answered by `answer`, and one that could
/// not be accepted waited out by `pause` and said in `journal`.
fn serve_from<S>(
    connections: impl IntoIterator<Item = Result<S, std::io::Error>>,
    answer: impl FnMut(S),
    pause: impl FnMut(std::time::Duration),
    journal: &RefCell<&mut dyn Journal>,
) {
    atomos_serving::accepting::serve(
        connections,
        SOCKET,
        answer,
        pause,
        |priority, message, line| journal.borrow_mut().say(priority, message, line),
    );
}

/// What systemd asks for, in the name it gives its end of the connection
/// (systemd.exec(5), `LoadCredential=` with a socket):
/// `<random>/unit/<unit>/<credential>` -- the unit it starts, and the
/// credential that unit loads. Read by [`Asked::read`], written by
/// [`Asked::written`]. The name is the asker's to choose: what it names is
/// believed only where the kernel says the same of the asker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Asked<'a> {
    /// What stands before the first `/unit/`: systemd's random part.
    pub random: &'a str,
    /// The unit: neither empty nor holding a `/`.
    pub unit: &'a str,
    /// The credential: neither empty nor holding a `/`.
    pub credential: &'a str,
}

/// Why the name of systemd's end of the connection is no [`Asked`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Malformed {
    /// The name is no UTF-8 text.
    #[error("the name is no text")]
    NotText,
    /// No `/unit/` is in it.
    #[error("the name holds no `/unit/`")]
    NoUnit,
    /// What follows the first `/unit/` is not a unit, a `/` and a
    /// credential, neither of them empty nor holding a `/`.
    #[error("the name says no unit and credential after `/unit/`")]
    Unsaid,
}

impl<'a> Asked<'a> {
    /// The unit and the credential the name `name` asks for: what stands
    /// between its first `/unit/` and the next `/`, and every byte after
    /// that. A pure function, the one reader of the name: what reads is
    /// written back by [`Asked::written`] as the very bytes.
    ///
    /// # Errors
    ///
    /// [`Malformed::NotText`] where `name` is no UTF-8, [`Malformed::NoUnit`]
    /// where it holds no `/unit/`, and [`Malformed::Unsaid`] where the unit
    /// or the credential is empty or the credential holds a `/`, in that
    /// order.
    pub fn read(name: &'a [u8]) -> Result<Self, Malformed> {
        let name = std::str::from_utf8(name).map_err(|_| Malformed::NotText)?;
        let (random, rest) = name.split_once("/unit/").ok_or(Malformed::NoUnit)?;
        let (unit, credential) = rest.split_once('/').ok_or(Malformed::Unsaid)?;
        if unit.is_empty() || credential.is_empty() || credential.contains('/') {
            return Err(Malformed::Unsaid);
        }
        Ok(Self {
            random,
            unit,
            credential,
        })
    }

    /// The name as systemd writes it: the random part, `/unit/`, the unit,
    /// `/` and the credential. What [`Asked::read`] read is written as the
    /// name it was read from; a random part that holds `/unit/`, or ends in
    /// `/unit`, which none read does, would read back as another.
    #[must_use]
    pub fn written(&self) -> String {
        format!("{}/unit/{}/{}", self.random, self.unit, self.credential)
    }
}

/// Why a unit was not given its credential.
#[derive(Debug, thiserror::Error)]
enum Error {
    /// Who asked was refused before anything else was asked of it: not
    /// named, or gone, or its group not read.
    #[error(transparent)]
    Untold(#[from] atomos_peer::Refusal),
    /// Asked as another user than systemd's.
    #[error(
        "process {pid} of user {user} asked, and systemd sets a unit's credentials up as user \
         {expected}"
    )]
    Stranger {
        /// The process, as numbered while it was judged.
        pid: u32,
        /// Its user.
        user: u32,
        /// systemd's.
        expected: u32,
    },
    /// Where systemd asked from could not be told.
    #[error("where systemd asked from could not be told: {why}")]
    Unaddressed {
        /// What the system said.
        why: std::io::Error,
    },
    /// systemd's end of the connection names nothing.
    #[error("systemd's end of the connection names no unit and credential")]
    Unnamed,
    /// Asked for another unit's credential than its own.
    #[error(
        "process {pid} asked for {unit}'s credential {credential}, and is in {}",
        within.as_deref().unwrap_or("no unit of the system's manager")
    )]
    Elsewhere {
        /// The process, as numbered while it was judged.
        pid: u32,
        /// The unit it named.
        unit: String,
        /// The credential.
        credential: String,
        /// The unit it is in.
        within: Option<String>,
    },
    /// A credential no entry is for.
    #[error("{unit} asked for its credential {credential}, which no entry is for")]
    Ungiven {
        /// The unit.
        unit: String,
        /// The credential.
        credential: String,
    },
    /// The internal CA's, which was not issued.
    #[error(
        "{unit}'s credential {credential} is the internal CA's {entry}, which was not issued: the \
         journal said why when the keyring started"
    )]
    Unissued {
        /// The unit.
        unit: String,
        /// The credential.
        credential: String,
        /// The CA's entry.
        entry: String,
    },
    /// Its entry is the device vault's, which is not open at this start.
    #[error("{unit}'s credential {credential}: {}", atomos_error::said(why))]
    Shut {
        /// The unit.
        unit: String,
        /// The credential.
        credential: String,
        /// Why the device vault is not open.
        why: crate::device_vault::Failure,
    },
    /// The entry could not be had.
    #[error("{unit}'s credential {credential}: {why}")]
    Unopened {
        /// The unit.
        unit: String,
        /// The credential.
        credential: String,
        /// What the vault said.
        why: atomos_vault::Error,
    },
    /// The unit did not take it.
    #[error("{unit}'s credential {credential} was not taken: {why}")]
    Untaken {
        /// The unit.
        unit: String,
        /// The credential.
        credential: String,
        /// What the system said.
        why: std::io::Error,
    },
}

/// Gives the unit on the other end of `stream` its credential, and says so:
/// the process that asked judged first -- the system unit it runs in, by
/// its pidfd ([`atomos_peer::Caller::system_unit`]) --, then answered.
fn give(stream: &mut Uninterrupted<UnixStream>, giver: &Giver) -> Result<String, Error> {
    let judged = atomos_peer::Caller::of(stream.get_ref())?.system_unit(&giver.processes)?;
    handed(stream, giver, &judged)
}

/// [`give`] to a caller `judged`: systemd's user, in the unit its end of
/// the connection names.
fn handed(
    stream: &mut Uninterrupted<UnixStream>,
    giver: &Giver,
    judged: &atomos_peer::Judged<Option<atomos_peer::unit::Placement>>,
) -> Result<String, Error> {
    let user = judged.user().uid();
    if user != giver.user {
        return Err(Error::Stranger {
            pid: judged.pid(),
            user,
            expected: giver.user,
        });
    }
    let address = stream
        .get_ref()
        .peer_addr()
        .map_err(|why| Error::Unaddressed { why })?;
    let Asked {
        unit, credential, ..
    } = address
        .as_abstract_name()
        .and_then(|name| Asked::read(name).ok())
        .ok_or(Error::Unnamed)?;
    // The name is the asker's to choose; the unit it is in is not.
    let within = judged
        .verdict()
        .as_ref()
        .map(|placement| placement.unit.clone());
    if within.as_deref() != Some(unit) {
        return Err(Error::Elsewhere {
            pid: judged.pid(),
            unit: unit.to_owned(),
            credential: credential.to_owned(),
            within,
        });
    }
    let entry = giver
        .table
        .given(unit, credential)
        .ok_or_else(|| Error::Ungiven {
            unit: unit.to_owned(),
            credential: credential.to_owned(),
        })?;
    let issued = giver
        .issued
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .get(entry)
        .map(|issued| Buffer::from(issued.expose_secret()));
    let secret = if let Some(issued) = issued {
        issued
    } else if crate::issue::issues(entry) {
        return Err(Error::Unissued {
            unit: unit.to_owned(),
            credential: credential.to_owned(),
            entry: entry.to_owned(),
        });
    } else {
        let kept = giver.kept.lock().unwrap_or_else(PoisonError::into_inner);
        // An entry a unit keeps, where the device vault is not open: refused
        // as the device vault is (D-20261225-0413-3), never looked for in
        // the vault the image carries.
        if let Some(why) = kept.shut()
            && giver.table.kept_entry(entry)
            && !giver.vault.holds(entry)
        {
            return Err(Error::Shut {
                unit: unit.to_owned(),
                credential: credential.to_owned(),
                why,
            });
        }
        // A pool's key derived for the pool the table names, as it is asked
        // for; a kept entry from the device vault; any other the vault's.
        if let Some(pool) = entry.strip_prefix(crate::credentials::POOL_KEY) {
            giver
                .vault
                .pool_key(pool)
                .map(|key| Buffer::from(&key.expose_secret()[..]))
        } else if kept.holds(entry) {
            kept.get(entry)
        } else {
            giver.vault.get(entry)
        }
        .map_err(|why| Error::Unopened {
            unit: unit.to_owned(),
            credential: credential.to_owned(),
            why,
        })?
    };
    stream
        .write_all(secret.expose_secret())
        .map_err(|why| Error::Untaken {
            unit: unit.to_owned(),
            credential: credential.to_owned(),
            why,
        })?;
    Ok(format!("{unit} was given its credential {credential}"))
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::path::Path;

    use atomos_journal::message::journal::{ACCEPTING_AGAIN, CONNECTION_NOT_ACCEPTED};
    use atomos_journal::{Journal, Recording};
    use atomos_testkit::golden;

    use super::{Asked, Malformed, serve_from};

    #[test]
    fn a_connection_not_accepted_is_waited_out_and_the_next_answered() {
        // Out of descriptors twice, then a connection, then once more: each
        // failure waited out, twice as long as the one before, a run begun
        // again after the connection between -- and the connection answered.
        let connections = vec![
            Err(std::io::Error::from_raw_os_error(24)),
            Err(std::io::Error::from_raw_os_error(24)),
            Ok("asked"),
            Err(std::io::Error::from_raw_os_error(24)),
        ];
        let (mut answered, mut paused) = (Vec::new(), Vec::new());
        let mut said = Recording::default();
        serve_from(
            connections,
            |stream| answered.push(stream),
            |pause: std::time::Duration| paused.push(pause.as_millis()),
            &RefCell::new(&mut said as &mut dyn Journal),
        );
        assert_eq!(answered, ["asked"]);
        assert_eq!(paused, [10, 20, 10]);
        // Each failure of a run said at its first and second, the run's end
        // when the connection came, each by its message.
        assert_eq!(
            said.said(),
            [
                CONNECTION_NOT_ACCEPTED.name,
                CONNECTION_NOT_ACCEPTED.name,
                ACCEPTING_AGAIN.name,
                CONNECTION_NOT_ACCEPTED.name
            ]
        );
    }

    /// Technique: equivalence partitioning -- a name systemd gives, one of
    /// an instance's unit and a dotted credential, an empty random part, and
    /// a `/unit/` in the unit's place after the first. Oracle:
    /// specification (systemd.exec(5)) -- the unit stands between the first
    /// `/unit/` and the next `/`, the credential after it.
    #[test]
    fn the_unit_and_credential_are_read_from_systemd_s_name() {
        for (name, random, unit, credential) in [
            (
                "a3f1c2d4e5f60718/unit/ssh.service/ssh_host_ed25519_key",
                "a3f1c2d4e5f60718",
                "ssh.service",
                "ssh_host_ed25519_key",
            ),
            (
                "00000000000000ff/unit/wg@office.service/wireguard.key",
                "00000000000000ff",
                "wg@office.service",
                "wireguard.key",
            ),
            ("/unit/u/c", "", "u", "c"),
            ("a/unit/unit/c", "a", "unit", "c"),
        ] {
            let asked = Asked {
                random,
                unit,
                credential,
            };
            assert_eq!(Asked::read(name.as_bytes()), Ok(asked), "{name}");
            assert_eq!(asked.written(), name);
        }
    }

    /// Technique: equivalence partitioning -- no credential, an empty
    /// unit, an empty credential, a credential holding a `/`, a second
    /// `/unit/` that leaves the credential a path, no `/unit/`, and no
    /// UTF-8. Oracle: specification -- the text is looked at first,
    /// `/unit/` second, the unit and credential third.
    #[test]
    fn a_name_that_says_no_unit_and_credential_is_refused() {
        for (name, refused) in [
            (&b"a3f1/unit/ssh.service"[..], Malformed::Unsaid),
            (&b"a3f1/unit//key"[..], Malformed::Unsaid),
            (&b"a3f1/unit/ssh.service/"[..], Malformed::Unsaid),
            (&b"a3f1/unit/ssh.service/a/b"[..], Malformed::Unsaid),
            (&b"a/unit/u/unit/c"[..], Malformed::Unsaid),
            (&b"a3f1/service/ssh.service/key"[..], Malformed::NoUnit),
            (&b""[..], Malformed::NoUnit),
            (&b"\xff/unit/ssh.service/key"[..], Malformed::NotText),
        ] {
            assert_eq!(Asked::read(name), Err(refused), "{name:?}");
        }
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// The name is the asker's to choose: whatever it is, it is read as a
        /// unit and a credential or not at all, and what is read is in it --
        /// written back as the very name it was read from.
        #[test]
        fn any_name_is_read_or_refused(name in proptest::collection::vec(proptest::num::u8::ANY, 0..120)) {
            if let Ok(asked) = Asked::read(&name) {
                proptest::prop_assert!(!asked.unit.is_empty() && !asked.credential.is_empty());
                proptest::prop_assert!(!asked.unit.contains('/') && !asked.credential.contains('/'));
                proptest::prop_assert_eq!(asked.written().into_bytes(), name.clone());
            }
        }

        /// A name systemd makes is read back as the unit and credential in
        /// it; and every proper prefix of it is refused, or reads as the
        /// name whose writing it is -- a credential cut short reads as a
        /// shorter credential, which the table gives nothing unless it
        /// names it.
        #[test]
        fn systemd_s_name_is_read_back(
            random in "[0-9a-f]{16}",
            unit in "[a-zA-Z0-9@._-]{1,40}",
            credential in "[a-zA-Z0-9._-]{1,40}",
        ) {
            let asked = Asked { random: &random, unit: &unit, credential: &credential };
            let name = asked.written();
            proptest::prop_assert_eq!(&name, &format!("{random}/unit/{unit}/{credential}"));
            proptest::prop_assert_eq!(Asked::read(name.as_bytes()), Ok(asked));
            for end in 0..name.len() {
                let cut = &name.as_bytes()[..end];
                if let Ok(read) = Asked::read(cut) {
                    proptest::prop_assert_eq!(read.written().into_bytes(), cut.to_vec());
                    proptest::prop_assert_eq!((read.random, read.unit), (asked.random, asked.unit));
                }
            }
        }
    }

    /// The seeds of the fuzz target `read_credential_request`, each held to
    /// its file of the corpus; `ATOMOS_BLESS=1` writes them again.
    /// Technique: golden -- the corpus's files. Oracle: the writer -- the
    /// SSH host key's name, the early key's, an instance's unit with a
    /// dotted credential, and a name cut short within its unit.
    #[test]
    fn the_credential_request_s_seeds_are_what_its_writer_writes() {
        let ssh = Asked {
            random: "a3f1c2d4e5f60718",
            unit: "ssh.service",
            credential: "ssh_host_ed25519_key",
        }
        .written();
        let seeds = [
            ("ssh-host-key", ssh.clone()),
            (
                "early-key",
                Asked {
                    random: "000000000000002a",
                    unit: crate::early::KEY_UNIT,
                    credential: crate::early::KEY,
                }
                .written(),
            ),
            (
                "instance",
                Asked {
                    random: "00000000000000ff",
                    unit: "wg@office.service",
                    credential: "wireguard.key",
                }
                .written(),
            ),
            ("cut-in-the-unit", ssh[..24].to_owned()),
        ];
        let corpus =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus/read_credential_request");
        for (file, seed) in &seeds {
            golden::held(corpus.join(file), seed);
        }
    }
}
