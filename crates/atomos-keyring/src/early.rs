// SPDX-License-Identifier: Apache-2.0

//! The early key (Q-399): what opens the datasets of the first pool that
//! are needed before the vault is -- the runtime vault's and the journal's
//! -- on a machine whose pool is encrypted.
//!
//! `atomos-keyring early <way> <file>` is a unit of its own,
//! `atomos-early-unlock.service`, and runs before the local filesystems are
//! mounted: it takes the passphrase the way the vault is opened -- asked of
//! a person, or the credential the hypervisor hands over -- opens with it
//! the early key the pool keeps sealed ([`atomos_vault::EarlyKey`]), and
//! then answers on a socket of its own for a while:
//!
//! - **systemd**, for the unit that loads the key into the two datasets,
//!   `atomos-early-key.service`, which says
//!   `LoadCredential=key:/run/atomos-early/give`: the early key, as a
//!   credential, in that unit's memory alone;
//! - **the keyring**, once it starts to open the vault: the passphrase a
//!   person typed, so that they type it once ([`fetch`]). Where the
//!   hypervisor hands it over, the keyring takes it from there itself.
//!
//! Each is given once, to the unit the kernel says is on the other end --
//! never to what it says it is -- and the process ends when both have been,
//! or once [`PATIENCE`] has passed: a passphrase held for nobody is held for
//! no longer than that.

use std::io::{Read as _, Write as _};
use std::os::linux::net::SocketAddrExt as _;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::time::{Duration, Instant};

use atomos_journal::Priority;
use atomos_vault::EarlyKey;
use secrecy::{ExposeSecret as _, SecretBox};
use zeroize::Zeroizing;

use crate::say;

/// Where the early key and the passphrase are given: the early unit's
/// runtime directory, which only root may enter.
pub const SOCKET: &str = "/run/atomos-early/give";

/// The unit that loads the early key into the datasets.
pub const KEY_UNIT: &str = "atomos-early-key.service";

/// The credential it is given the key as.
pub const KEY: &str = "key";

/// The unit that opens the vault, which is given the passphrase.
pub const KEYRING_UNIT: &str = "atomos-keyring.service";

/// How long the passphrase is held for the keyring once the early key is
/// open: the keyring starts once the machine's basic services have, which is
/// seconds; five minutes leave a slow machine its room, and a keyring that
/// comes later asks the person again.
pub const PATIENCE: Duration = Duration::from_mins(5);

/// How long one connection may take to be read: whoever asks reads at once.
const READ_AT_ONCE: Duration = Duration::from_secs(10);

/// The early key sealed in `sealed`, opened with the passphrases `next`
/// gives, one after another, until one opens it: the key, and the
/// passphrase that did.
///
/// A passphrase that does not open it is said and the next one asked for,
/// as the vault's is (decision 0031); `next` giving none is the end of
/// asking.
///
/// # Errors
///
/// [`Unopened::Withdrawn`] where `next` gave up, [`Unopened::Asking`] where
/// it failed, and [`Unopened::Sealed`] for a sealed key that no passphrase
/// could open: one that is damaged, or asks for a derivation nobody should
/// accept.
pub fn opened<F>(sealed: &str, mut next: F) -> Result<(EarlyKey, SecretBox<str>), Unopened>
where
    F: FnMut() -> std::io::Result<Option<SecretBox<str>>>,
{
    loop {
        let passphrase = next()
            .map_err(Unopened::Asking)?
            .ok_or(Unopened::Withdrawn)?;
        match EarlyKey::open(sealed.trim_end_matches('\n'), &passphrase) {
            Ok(key) => return Ok((key, passphrase)),
            Err(atomos_vault::Error::Passphrase) => say!(
                Priority::Warning,
                "that passphrase does not open this machine's early key; asked again"
            ),
            Err(other) => return Err(Unopened::Sealed(other)),
        }
    }
}

/// Why the early key did not open.
#[derive(Debug, thiserror::Error)]
pub enum Unopened {
    /// Asking for the passphrase failed.
    #[error("the passphrase could not be asked for")]
    Asking(#[source] std::io::Error),
    /// Asking was given up: nobody will type it.
    #[error("asking for the passphrase was given up, and nothing opens the early key without it")]
    Withdrawn,
    /// What the pool keeps is no early key that opens.
    #[error("the early key the pool keeps cannot be opened")]
    Sealed(#[source] atomos_vault::Error),
}

/// What the early unit holds, and gives each once.
#[derive(Debug)]
pub struct Giving {
    /// The early key, for [`KEY_UNIT`].
    pub key: Option<EarlyKey>,
    /// The passphrase, for [`KEYRING_UNIT`] -- none where the keyring takes
    /// it from the hypervisor itself.
    pub passphrase: Option<SecretBox<str>>,
    /// The user systemd and the keyring ask as: root -- or, where a test is
    /// the one asking, the test's.
    pub user: u32,
    /// The unit a process is in, by its process id: [`crate::peer::unit_of`]
    /// -- or, where a test is the one asking, the unit it stands for.
    pub unit_of: fn(u32) -> Option<String>,
}

impl Giving {
    /// Whether everything it held has been given.
    #[must_use]
    pub fn is_done(&self) -> bool {
        self.key.is_none() && self.passphrase.is_none()
    }
}

/// Answers whoever connects to `listener` until everything `giving` holds
/// has been given, or until `until` -- whichever comes first: what was not
/// given by then is said, and wiped with `giving`.
///
/// # Errors
///
/// What the listener said where it could not be waited on.
pub fn serve(listener: &UnixListener, mut giving: Giving, until: Instant) -> std::io::Result<()> {
    while !giving.is_done() {
        let Some(left) = until
            .checked_duration_since(Instant::now())
            .filter(|left| !left.is_zero())
        else {
            say!(
                Priority::Warning,
                "{} was not asked for within {} seconds, and is given to nobody now",
                if giving.key.is_some() {
                    "the early key"
                } else {
                    "the passphrase"
                },
                PATIENCE.as_secs()
            );
            return Ok(());
        };
        // The wait for the next connection ends at the deadline: the
        // kernel's receive timeout bounds accept(2) as it bounds a read.
        rustix::net::sockopt::set_socket_timeout(
            listener,
            rustix::net::sockopt::Timeout::Recv,
            Some(left),
        )?;
        match listener.accept() {
            Ok((mut stream, _)) => match give(&mut stream, &mut giving) {
                Ok(said) => say!(Priority::Info, "{said}"),
                // Closed with nothing written: nothing given, never
                // somebody else's.
                Err(why) => say!(Priority::Warning, "nothing was given: {why}"),
            },
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::Interrupted
                ) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

/// Why something was not given.
#[derive(Debug, thiserror::Error)]
enum Refused {
    /// Who asked could not be told.
    #[error(transparent)]
    Untold(#[from] crate::peer::Untold),
    /// Asked as another user.
    #[error("process {pid} asked as user {user}, and only {expected} is given anything")]
    Stranger {
        /// The process.
        pid: u32,
        /// Its user.
        user: u32,
        /// Who is.
        expected: u32,
    },
    /// The name its end has names another unit, or what is not held.
    #[error("process {pid} in {within} asked for {asked:?}, which is not that unit's to have")]
    Elsewhere {
        /// The process.
        pid: u32,
        /// The unit it is in.
        within: String,
        /// What its end's name asked for.
        asked: String,
    },
    /// Asked by a process in no unit this gives anything.
    #[error(
        "process {pid} in {} asked, and only {KEY_UNIT} and {KEYRING_UNIT} are given anything",
        within.as_deref().unwrap_or("no unit the kernel names")
    )]
    Nobody {
        /// The process.
        pid: u32,
        /// The unit it is in.
        within: Option<String>,
    },
    /// Its share was given already, or was never held.
    #[error("{unit} asked again, and what is its was given once already, or is not held")]
    Given {
        /// The unit.
        unit: String,
    },
    /// It did not take it.
    #[error("{unit} did not take what it asked for: {why}")]
    Untaken {
        /// The unit.
        unit: String,
        /// What the system said.
        why: std::io::Error,
    },
}

/// Gives the unit on the other end of `stream` its share, and says so.
///
/// systemd names its end for the unit and the credential it asks for
/// ([`crate::give::asked`]), and the name must be what the kernel says; the
/// keyring names none, and is known by the kernel's word alone.
fn give(stream: &mut UnixStream, giving: &mut Giving) -> Result<String, Refused> {
    let peer = crate::peer::of(stream)?;
    let pid = peer.process;
    if peer.user != giving.user {
        return Err(Refused::Stranger {
            pid,
            user: peer.user,
            expected: giving.user,
        });
    }
    let within = (giving.unit_of)(pid);
    let named = stream.peer_addr().ok().and_then(|address| {
        address
            .as_abstract_name()
            .map(|name| String::from_utf8_lossy(name).into_owned())
    });
    let unit = match (within.as_deref(), named.as_deref()) {
        (Some(unit @ KEY_UNIT), Some(name))
            if crate::give::asked(name.as_bytes()) == Some((KEY_UNIT, KEY)) =>
        {
            unit
        }
        (Some(unit @ KEYRING_UNIT), None) => unit,
        (Some(unit @ (KEY_UNIT | KEYRING_UNIT)), asked) => {
            return Err(Refused::Elsewhere {
                pid,
                within: unit.to_owned(),
                asked: asked.unwrap_or("its share without naming it").to_owned(),
            });
        }
        (within, _) => {
            return Err(Refused::Nobody {
                pid,
                within: within.map(str::to_owned),
            });
        }
    };
    // Taken only once it is: a unit gone before it was written costs it
    // nothing, and is given it when systemd asks again.
    let held: Option<&[u8]> = if unit == KEY_UNIT {
        giving.key.as_ref().map(|key| key.bytes().as_slice())
    } else {
        giving
            .passphrase
            .as_ref()
            .map(|passphrase| passphrase.expose_secret().as_bytes())
    };
    let held = held.ok_or_else(|| Refused::Given {
        unit: unit.to_owned(),
    })?;
    stream.write_all(held).map_err(|why| Refused::Untaken {
        unit: unit.to_owned(),
        why,
    })?;
    Ok(if unit == KEY_UNIT {
        giving.key = None;
        format!("{unit} was given the early key")
    } else {
        giving.passphrase = None;
        format!("{unit} was given the passphrase the early key was opened with")
    })
}

/// The passphrase the early unit at `socket` holds for the keyring, where
/// there is one: none where nothing answers there -- no early key on this
/// machine, or its patience ran out -- or where it gives nothing.
#[must_use]
pub fn fetch(socket: &Path) -> Option<SecretBox<str>> {
    let mut stream = UnixStream::connect(socket).ok()?;
    stream.set_read_timeout(Some(READ_AT_ONCE)).ok()?;
    let mut read = Zeroizing::new(Vec::new());
    stream.read_to_end(&mut read).ok()?;
    let text = std::str::from_utf8(&read).ok()?;
    (!text.is_empty()).then(|| SecretBox::from(Box::from(text)))
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use secrecy::{ExposeSecret as _, SecretBox};

    use super::{Unopened, opened};

    fn phrase(text: &str) -> SecretBox<str> {
        SecretBox::new(text.into())
    }

    fn sealed(passphrase: &str) -> (atomos_vault::EarlyKey, String) {
        let key = atomos_vault::EarlyKey::create().expect("a key");
        let sealed = key
            .sealed(&phrase(passphrase), atomos_vault::Cost::FLOOR)
            .expect("sealed");
        (key, sealed)
    }

    #[test]
    fn the_early_key_opens_with_the_first_passphrase_that_opens_it() {
        let (key, sealed) = sealed("right");
        let asked = RefCell::new(vec!["right", "wrong", "also wrong"]);
        let (opened, passphrase) = opened(&format!("{sealed}\n"), || {
            Ok(asked.borrow_mut().pop().map(phrase))
        })
        .expect("opened");
        assert_eq!(opened.bytes(), key.bytes());
        assert_eq!(passphrase.expose_secret(), "right");
        assert!(asked.borrow().is_empty(), "asked until it opened");
    }

    #[test]
    fn asking_given_up_or_failed_and_a_damaged_key_open_nothing() {
        let (_, sealed) = sealed("right");
        assert!(matches!(
            opened(&sealed, || Ok(None)),
            Err(Unopened::Withdrawn)
        ));
        assert!(matches!(
            opened(&sealed, || Err(std::io::Error::other("no agent"))),
            Err(Unopened::Asking(_))
        ));
        assert!(matches!(
            opened("-", || Ok(Some(phrase("right")))),
            Err(Unopened::Sealed(atomos_vault::Error::Damaged { .. }))
        ));
        // Said as what each is.
        assert!(
            Unopened::Sealed(atomos_vault::Error::Passphrase)
                .to_string()
                .contains("cannot be opened")
        );
    }
}
