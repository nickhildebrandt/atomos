// SPDX-License-Identifier: Apache-2.0

//! The early unit, `atomos-keyring early <way>` (Q-399; roadmap M4.60): it
//! opens the vault before the local filesystems -- where the TPM opens it,
//! the one unit that opens the seal, before any pool is read --, derives
//! the early key of the first pool's encrypted datasets where there are
//! any, and gives that key, and the vault's unlock key to the keyring, each
//! once, on its socket.

use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use atomos_journal::message::keyring::{
    KEYRING_EARLY_KEY_FAILED, KEYRING_EARLY_KEY_NOT_OPENED, KEYRING_SEAL_LACKING,
    KEYRING_UNLOCK_KEY_NOT_HELD, KEYRING_VAULT_OPENED_BY_TPM,
};
use atomos_journal::notify::Supervisor;
use atomos_journal::{Journal, Priority};
use atomos_keyring::state::{self, Held};
use atomos_keyring::{PROCESSES, VAULT, early, give, sealed, wrapped};
use atomos_secret::SecretBox;
use atomos_vault::Vault;

use super::{
    Failure, FromTheTpm, Wrapped, ask, asked, from_the_wraps, hypervisor,
    on_this_device_by_passphrase, said_opened,
};

/// The early unit as systemd starts it, opening the vault `way` -- and
/// deriving the early key where `with_early_key` --: the hypervisor's
/// credential where systemd put it, and the socket the units it gives to
/// connect to, answered by [`early::serve`]; a person asked `question`,
/// where the way asks one. What it does is said in `journal`.
pub(super) fn early_at_boot(
    (way, with_early_key): (&str, bool),
    question: Option<&str>,
    systemd: &mut dyn Supervisor,
    journal: &mut dyn Journal,
) -> ExitCode {
    let credentials = atomos_secret::credential::directory();
    early_unlocked(
        (way, with_early_key, Path::new(VAULT)),
        (&sealed::on_this_machine, &wrapped::on_this_machine),
        systemd,
        (credentials.as_deref(), question),
        (Path::new(early::SOCKET), &early::serve),
        journal,
    )
}

/// The early unit (Q-399): opens the vault carried at `carried` the way
/// `way` names -- the device's key `tpm` opens, or the one the
/// hypervisor's credential in `credentials` or a person asked reaches in
/// the wraps `wrapped` reads -- derives the early key from the device's key
/// that opened it where `with_early_key`, gives it, and that key to the
/// keyring, each once at `socket`, answered by `serving` -- which ends once
/// the keyring took the unlock key, or is stopped by systemd where the
/// keyring's unit ended without it; or says why not -- the alarm where the key did not open
/// (Q-499) -- and ends without giving it: what waits for it does not start,
/// and nothing else stops. With the status declared its success where the
/// machine's measured state changed, and failed for every other cause. What
/// it does is said in `journal`.
pub(super) fn early_unlocked(
    (way, with_early_key, carried): (&str, bool, &Path),
    (tpm, wrapped): (FromTheTpm<'_>, Wrapped<'_>),
    systemd: &mut dyn Supervisor,
    (credentials, question): (Option<&Path>, Option<&str>),
    (socket, serving): (&Path, Serving<'_>),
    journal: &mut dyn Journal,
) -> ExitCode {
    let given = match early_giving(
        (way, with_early_key, carried),
        (credentials, tpm, wrapped),
        || asked(Path::new(ask::QUESTIONS), question),
        journal,
    ) {
        Ok(giving) => early_given(giving, (socket, serving), systemd, journal),
        Err(failure) => match failure.cause() {
            Some(cause) => {
                // The alarm where the early key's datasets stay shut; where
                // there is no early key, the keyring says it of the vault,
                // and this unit names the cause alone.
                if with_early_key {
                    journal.say(
                        Priority::Critical,
                        &KEYRING_EARLY_KEY_NOT_OPENED,
                        state::alarm(Held::EarlyKey, &cause),
                    );
                } else {
                    journal.say(
                        Priority::Warning,
                        &KEYRING_UNLOCK_KEY_NOT_HELD,
                        format_args!(
                            "the vault's unlock key was not opened for the keyring: {cause}"
                        ),
                    );
                }
                return if cause.is_measured_state_changed() {
                    // Said ready before it ends: a unit of `Type=notify`
                    // whose process ends before that fails for the protocol
                    // whatever its status, and this status is declared its
                    // success -- no unit fails for the machine's measured
                    // state (Q-499), seen under QEMU where the TPM's early
                    // unit runs on a machine without an early key too.
                    systemd.tell(
                        "READY=1\nSTATUS=The vault stays shut: this machine's measured state \
                         changed",
                    );
                    ExitCode::from(state::MEASURED_STATE_CHANGED)
                } else {
                    ExitCode::FAILURE
                };
            }
            None => Err(failure),
        },
    };
    match given {
        Ok(()) => ExitCode::SUCCESS,
        Err(failure) => {
            journal.say(
                Priority::Critical,
                &KEYRING_EARLY_KEY_FAILED,
                atomos_error::said(&failure),
            );
            ExitCode::FAILURE
        }
    }
}

/// What the early unit gives: the early key -- where `with_early_key` --
/// derived from the device's own key that opened the vault carried at
/// `carried` (D-20261224-0120) -- the one `tpm` opens from the vault's seal,
/// by this unit itself, before any pool is read; or the one a passphrase
/// reaches in the wraps `wrapped` reads, the hypervisor's credential in
/// `credentials` or what `next` asks a person for -- and that key, which
/// the keyring is given, so that the start opens the vault once: where the
/// TPM opens it, by this unit alone -- the keyring never opens the seal
/// itself (REQ-VAULT-117), and on a machine with a pool the moment is over
/// by the time it starts (roadmap M4.60) --, and on the other ways the start
/// derives the passphrase once. The same early key at every start, and at the
/// first, where the pool is new (Q-370): nothing of it is kept.
pub(super) fn early_giving(
    (way, with_early_key, carried): (&str, bool, &Path),
    (credentials, tpm, wrapped): (Option<&Path>, FromTheTpm<'_>, Wrapped<'_>),
    next: impl FnMut() -> Result<Option<SecretBox<str>>, std::io::Error>,
    journal: &mut dyn Journal,
) -> Result<early::Giving, Failure> {
    let written = || std::fs::read_to_string(carried).map_err(Failure::Unreadable);
    let vault = match way {
        // Opened by the TPM here, by this unit itself, before any pool is
        // read (roadmap M4.60).
        "tpm" => {
            let opened = from_the_tpm(tpm, journal)?;
            Vault::open_on_device(&written()?, &opened.master, opened.unlock)
                .map_err(early::Unopened::Vault)?
        }
        // Handed over once, and never asked again: a credential that does
        // not open it leaves the key shut (Q-499).
        "hypervisor" => {
            let passphrase = hypervisor::passphrase(credentials)?;
            let kept = from_the_wraps(wrapped, journal);
            on_this_device_by_passphrase(&written()?, &passphrase, &kept, journal)
                .map_err(early::Unopened::Vault)?
        }
        "passphrase" => {
            let kept = from_the_wraps(wrapped, journal);
            let (vault, at) = early::opened(&written()?, &kept, next, journal)?;
            said_opened(&vault, kept.places.get(at), journal).map_err(early::Unopened::Vault)?;
            vault
        }
        other => return Err(Failure::Way(other.to_owned())),
    };
    let key = if with_early_key {
        Some(vault.early_key().map_err(early::Unopened::Vault)?)
    } else {
        None
    };
    // Held for the keyring, whose unit is shown this unit's socket on every
    // way.
    Ok(early::Giving {
        key,
        unlock: Some(vault.into_unlock_key()),
        user: give::ROOT,
        processes: PathBuf::from(PROCESSES),
    })
}

/// How the early unit answers on its socket: [`early::serve`], or a test's
/// stand-in for it.
pub(super) type Serving<'a> =
    &'a dyn Fn(&UnixListener, early::Giving, &mut dyn Journal) -> Result<(), std::io::Error>;

/// Gives what `giving` holds on a socket at `socket`, said ready once it
/// is there, by `serving`.
pub(super) fn early_given(
    giving: early::Giving,
    (socket, serving): (&Path, Serving<'_>),
    systemd: &mut dyn Supervisor,
    journal: &mut dyn Journal,
) -> Result<(), Failure> {
    let listener =
        UnixListener::bind(socket).map_err(|error| Failure::Socket(socket.to_owned(), error))?;
    systemd.tell(if giving.key.is_some() {
        "READY=1\nSTATUS=The early key is open, and given to the unit that loads it"
    } else {
        "READY=1\nSTATUS=The vault's unlock key is open, and held for the keyring"
    });
    serving(&listener, giving, journal).map_err(Failure::Giving)
}

/// The unlock key `tpm` opens from the vault's seal, each place of the
/// boot set that keeps no seal said at the warning level in `journal` --
/// nothing else opens a vault the TPM opens (Q-484).
fn from_the_tpm(tpm: FromTheTpm<'_>, journal: &mut dyn Journal) -> Result<sealed::Opened, Failure> {
    let opened = tpm().map_err(Failure::Unsealed)?;
    for (place, lack) in &opened.lacking {
        journal.say(
            Priority::Warning,
            &KEYRING_SEAL_LACKING,
            format_args!(
                "{} lacks the vault's seal, which the boot set keeps on each of its ESPs: {lack}",
                place.display()
            ),
        );
    }
    journal.say(
        Priority::Info,
        &KEYRING_VAULT_OPENED_BY_TPM,
        format_args!(
            "the vault's unlock key is opened by the TPM from {}",
            opened.from.display()
        ),
    );
    Ok(opened)
}

#[cfg(test)]
mod tests {
    use std::io::Read as _;
    use std::path::{Path, PathBuf};
    use std::process::ExitCode;

    use atomos_journal::message::keyring::{
        KEYRING_DEVICE_KEY, KEYRING_DEVICE_KEY_FROM_WRAPS, KEYRING_DEVICE_KEY_WRAP_LACKING,
        KEYRING_EARLY_GIVEN, KEYRING_EARLY_KEY_FAILED, KEYRING_EARLY_KEY_NOT_OPENED,
        KEYRING_EARLY_REFUSED, KEYRING_SEAL_LACKING, KEYRING_UNLOCK_KEY_NOT_HELD,
        KEYRING_VAULT_OPENED_BY_TPM,
    };
    use atomos_journal::notify::{Systemd, Told};
    use atomos_journal::{Priority, Recording};
    use atomos_keyring::early;
    use atomos_testkit::timeout::Timeout;
    use atomos_vault::{UnlockKey, Vault};

    use super::{early_at_boot, early_given, early_unlocked};
    use crate::tests::{
        by_passphrase_installed, bytes, directory, installed, tpm_measured_elsewhere, tpm_opening,
        vault_and_credential, written_with,
    };
    use crate::{Failure, FromTheTpm};

    #[test]
    fn the_early_unit_gives_what_it_opened_and_fails_where_the_key_does_not_open() {
        let mut heard = Recording::default();
        let at = directory();
        let (written, unlock, vault, credentials) = vault_and_credential(at.path(), "right");
        let (opened, none) = (
            tpm_opening(Some(installed(&written, &unlock))),
            tpm_opening(None),
        );
        let wrapped = || by_passphrase_installed(&written, &unlock, 7).1;
        // Derived and offered: the early key and the unlock key, both held
        // for their units by the serving, a stand-in here that takes them.
        let socket = at.path().join("give");
        let offered = std::cell::Cell::new(0_usize);
        let stand_in: super::Serving<'_> = &|_, giving, _| {
            assert!(giving.key.is_some() && giving.unlock.is_some());
            offered.set(offered.get() + 1);
            Ok(())
        };
        assert_eq!(
            early_unlocked(
                ("hypervisor", true, &vault),
                (&none, &wrapped),
                &mut Systemd::default(),
                (Some(&credentials), None),
                (&socket, stand_in),
                &mut heard
            ),
            ExitCode::SUCCESS
        );
        // The TPM's, opened by the unit itself; and none opened, said,
        // and failed.
        let socket = at.path().join("give-tpm");
        assert_eq!(
            early_unlocked(
                ("tpm", true, &vault),
                (&opened, &wrapped),
                &mut Systemd::default(),
                (None, None),
                (&socket, stand_in),
                &mut heard
            ),
            ExitCode::SUCCESS
        );
        assert_eq!(
            early_unlocked(
                ("tpm", true, &vault),
                (&none, &wrapped),
                &mut Systemd::default(),
                (None, None),
                (&at.path().join("give-unread"), stand_in),
                &mut heard
            ),
            ExitCode::FAILURE
        );
        // Shut by the machine's measured state alone: the status declared
        // the unit's success (Q-499), and nothing is given.
        let measured = tpm_measured_elsewhere();
        let socket = at.path().join("give-measured");
        let told = Told::default();
        assert_eq!(
            early_unlocked(
                ("tpm", true, &vault),
                (&measured, &wrapped),
                &mut told.clone(),
                (None, None),
                (&socket, stand_in),
                &mut heard
            ),
            ExitCode::from(atomos_keyring::state::MEASURED_STATE_CHANGED)
        );
        assert!(!socket.exists());
        // Said ready before it ends, or systemd fails it for the protocol.
        assert_eq!(told.states(), [MEASURED_READY]);
        // Offered twice: by the hypervisor's way and the TPM's.
        assert_eq!(offered.get(), 2);
        // Said, in turn: the device's key reached by the wraps, the TPM's
        // opening of the unlock key, and each failure critical.
        assert_eq!(
            heard.said(),
            [
                KEYRING_DEVICE_KEY_WRAP_LACKING.name,
                KEYRING_DEVICE_KEY_FROM_WRAPS.name,
                KEYRING_DEVICE_KEY.name,
                KEYRING_SEAL_LACKING.name,
                KEYRING_VAULT_OPENED_BY_TPM.name,
                KEYRING_EARLY_KEY_NOT_OPENED.name,
                KEYRING_EARLY_KEY_NOT_OPENED.name
            ],
            "{heard:?}"
        );
    }

    /// Verifies: Q-399. Technique: equivalence partitioning -- a way the
    /// early unit does not know, as a test hands it and as systemd starts
    /// it. Oracle: said critical and failed each time, before any socket is
    /// made or anything offered.
    #[test]
    fn the_early_unit_says_a_way_it_does_not_know_and_fails() {
        let mut heard = Recording::default();
        let at = directory();
        let (written, unlock, vault, credentials) = vault_and_credential(at.path(), "right");
        let opened = tpm_opening(Some(installed(&written, &unlock)));
        let wrapped = || by_passphrase_installed(&written, &unlock, 7).1;
        let stand_in: super::Serving<'_> = &|_, _, _| panic!("offered");
        let socket = at.path().join("give-pin");
        assert_eq!(
            early_unlocked(
                ("pin", true, &vault),
                (&opened, &wrapped),
                &mut Systemd::default(),
                (Some(&credentials), None),
                (&socket, stand_in),
                &mut heard
            ),
            ExitCode::FAILURE
        );
        assert!(!socket.exists());
        assert_eq!(
            early_at_boot(("pin", true), None, &mut Systemd::default(), &mut heard),
            ExitCode::FAILURE
        );
        assert_eq!(
            heard.said(),
            [KEYRING_EARLY_KEY_FAILED.name, KEYRING_EARLY_KEY_FAILED.name],
            "{heard:?}"
        );
        assert!(
            heard
                .of(&KEYRING_EARLY_KEY_FAILED)
                .iter()
                .all(|entry| entry.priority == Priority::Critical)
        );
    }

    /// Verifies: Q-399, REQ-VAULT-353. Technique: state transition -- the
    /// passphrase's early unit whose unit names no layout. Oracle: nobody
    /// is asked, so the early key stays shut, said, the unit fails, and
    /// nothing is offered to anyone.
    #[test]
    fn the_passphrase_s_early_unit_naming_no_layout_asks_nobody_and_fails() {
        let mut heard = Recording::default();
        let at = directory();
        let (written, unlock, vault, _) = vault_and_credential(at.path(), "right");
        let none = tpm_opening(None);
        let wrapped = || by_passphrase_installed(&written, &unlock, 7).1;
        let stand_in: super::Serving<'_> = &|_, _, _| panic!("offered");
        assert_eq!(
            early_unlocked(
                ("passphrase", true, &vault),
                (&none, &wrapped),
                &mut Systemd::default(),
                (None, None),
                (&at.path().join("give-asked"), stand_in),
                &mut heard
            ),
            ExitCode::FAILURE
        );
        assert_eq!(
            heard.said(),
            [
                KEYRING_DEVICE_KEY_WRAP_LACKING.name,
                KEYRING_EARLY_KEY_NOT_OPENED.name
            ],
            "{heard:?}"
        );
    }

    /// What the early unit says ready with, and ends declaring its
    /// success, where the machine's measured state keeps the vault shut.
    const MEASURED_READY: &str =
        "READY=1\nSTATUS=The vault stays shut: this machine's measured state changed";

    /// Verifies: REQ-VAULT-117, Q-499. Technique: equivalence partitioning
    /// over the causes the TPM's early unit ends for, without an early key.
    /// Oracle: roadmap M4.60 -- where no dataset is the early key's, the
    /// early unit ends as it does with one, its status the same, but names
    /// the cause alone, at the warning level, as the unlock key not held for
    /// the keyring: no early key's datasets stay shut, and the keyring says
    /// the vault's alarm itself.
    #[test]
    fn the_early_unit_without_an_early_key_names_the_cause_alone_and_ends_as_with_one() {
        let mut heard = Recording::default();
        let at = directory();
        let (written, unlock, vault, _) = vault_and_credential(at.path(), "right");
        let wrapped = || by_passphrase_installed(&written, &unlock, 7).1;
        let (none, measured) = (tpm_opening(None), tpm_measured_elsewhere());
        let stand_in: super::Serving<'_> =
            &|_, _, _| panic!("nothing is offered where the vault did not open");
        // Without an early key, the same ends -- but the cause is said as
        // the unlock key not held for the keyring, which says the vault's
        // alarm itself: no early key's datasets stay shut.
        let alone: [(FromTheTpm<'_>, ExitCode); 2] = [
            (&none, ExitCode::FAILURE),
            (
                &measured,
                ExitCode::from(atomos_keyring::state::MEASURED_STATE_CHANGED),
            ),
        ];
        for (tpm, ends) in alone {
            let told = Told::default();
            assert_eq!(
                early_unlocked(
                    ("tpm", false, &vault),
                    (tpm, &wrapped),
                    &mut told.clone(),
                    (None, None),
                    (&at.path().join("give-alone"), stand_in),
                    &mut heard
                ),
                ends
            );
            // Ready before it ends where its status is declared success.
            assert_eq!(
                told.states().is_empty(),
                ends == ExitCode::FAILURE,
                "{:?}",
                told.states()
            );
        }
        assert!(heard.of(&KEYRING_UNLOCK_KEY_NOT_HELD).iter().all(|entry| {
            entry.priority == Priority::Warning
                && entry
                    .text
                    .starts_with("the vault's unlock key was not opened for the keyring: ")
        }));
        assert_eq!(
            heard.said(),
            [
                KEYRING_UNLOCK_KEY_NOT_HELD.name,
                KEYRING_UNLOCK_KEY_NOT_HELD.name
            ]
        );
        // Opened, it holds the unlock key alone for the keyring, and says
        // so as it is ready.
        let opened = tpm_opening(Some(installed(&written, &unlock)));
        let told = Told::default();
        let held: super::Serving<'_> = &|_, giving, _| {
            assert!(giving.key.is_none() && giving.unlock.is_some());
            Ok(())
        };
        assert_eq!(
            early_unlocked(
                ("tpm", false, &vault),
                (&opened, &wrapped),
                &mut told.clone(),
                (None, None),
                (&at.path().join("give-held"), held),
                &mut Recording::default()
            ),
            ExitCode::SUCCESS
        );
        assert_eq!(
            told.states(),
            ["READY=1\nSTATUS=The vault's unlock key is open, and held for the keyring"]
        );
    }

    /// What the early unit's socket at `socket` gives systemd's end for
    /// the unit that loads the key, the credential `name`: its end named
    /// as systemd names it.
    fn credential_from(socket: &Path, name: &str) -> Vec<u8> {
        let end = atomos_syscall::net::socket(
            atomos_syscall::net::AddressFamily::UNIX,
            atomos_syscall::net::SocketType::STREAM,
            None,
        )
        .expect("a socket");
        atomos_syscall::net::bind(
            &end,
            &atomos_syscall::net::SocketAddrUnix::new_abstract_name(
                format!(
                    "{:016x}/unit/{}/{name}",
                    std::process::id(),
                    early::KEY_UNIT
                )
                .as_bytes(),
            )
            .expect("a name"),
        )
        .expect("bound");
        atomos_syscall::net::connect(
            &end,
            &atomos_syscall::net::SocketAddrUnix::new(socket).expect("a path"),
        )
        .expect("connected");
        let mut given = Vec::new();
        std::os::unix::net::UnixStream::from(end)
            .read_to_end(&mut given)
            .expect("read");
        given
    }

    #[test]
    fn the_early_unit_gives_the_key_and_the_unlock_key_once_each_and_ends() {
        let at = directory();
        let socket = at.path().join("give");
        let (written, unlock) = written_with("right");
        let key = Vault::open_with(&written, UnlockKey::unsealed(&bytes(&unlock)).expect("32"))
            .and_then(|vault| vault.early_key())
            .expect("derived");
        let expected = key.expose_secret().to_vec();
        // The processes as the kernel shows them: this one, the asker, in
        // the unit each step stands it in.
        let processes = at.path().join("proc");
        let asking_as = |unit: &str| {
            atomos_testkit::peers::placed(
                &processes,
                std::process::id(),
                &format!("/system.slice/{unit}"),
            );
        };
        let giving = early::Giving {
            key: Some(key),
            unlock: Some(UnlockKey::unsealed(&bytes(&unlock)).expect("32 bytes")),
            user: atomos_syscall::process::getuid().as_raw(),
            processes: processes.clone(),
        };
        // Asked once the unit says it is ready, as systemd waits for it: its
        // socket's file is there from bind(2), and a connection before
        // listen(2) is refused (the flakes3 block, 2026-12-21).
        let notify = at.path().join("notify");
        let told = std::os::unix::net::UnixDatagram::bind(&notify).expect("a notify socket");
        let served = {
            let socket = socket.clone();
            let notify = notify.to_str().expect("a path of text").to_owned();
            std::thread::spawn(move || {
                let mut systemd = Systemd {
                    socket: Some(notify),
                    watchdog: None,
                };
                let mut heard = Recording::default();
                let given = early_given(giving, (&socket, &early::serve), &mut systemd, &mut heard);
                (given, heard)
            })
        };
        let mut said = [0_u8; 256];
        let read = atomos_cryptography::tls::Uninterrupted::new(&told, Timeout::Answer.duration())
            .received(|socket| socket.recv(&mut said))
            .expect("told it is ready");
        assert!(
            said[..read].starts_with(b"READY=1\n"),
            "{}",
            String::from_utf8_lossy(&said[..read])
        );
        // systemd, for the unit that loads it, its end named as it names it:
        // the key.
        asking_as(early::KEY_UNIT);
        let credential = |name: &str| credential_from(&socket, name);
        assert_eq!(credential(early::KEY), expected);
        // Once, and nothing of another name.
        assert_eq!(credential(early::KEY), Vec::<u8>::new());
        assert_eq!(credential("unlock"), Vec::<u8>::new());
        // The keyring, which names no end: the unlock key, which opens the
        // vault with nothing derived.
        asking_as(early::KEYRING_UNIT);
        let handed = early::fetch(&socket).expect("the unlock key");
        assert_eq!(bytes(&handed), bytes(&unlock));
        assert!(Vault::open_with(&written, handed).is_ok());
        // Both given, it ends: each given said as an audit record, each
        // asker given nothing as a warning.
        let (given, said) = served.join().expect("served");
        given.expect("given");
        assert!(early::fetch(&socket).is_none());
        assert_eq!(
            said.said(),
            [
                KEYRING_EARLY_GIVEN.name,
                KEYRING_EARLY_REFUSED.name,
                KEYRING_EARLY_REFUSED.name,
                KEYRING_EARLY_GIVEN.name
            ],
            "{said:?}"
        );
        for given in said.of(&KEYRING_EARLY_GIVEN) {
            assert!(given.audit && given.priority == Priority::Info, "{given:?}");
        }
        for refused in said.of(&KEYRING_EARLY_REFUSED) {
            assert!(!refused.audit && refused.priority == Priority::Warning);
        }
        // And where its socket cannot be made, it says so.
        let giving = early::Giving {
            key: None,
            unlock: None,
            user: 0,
            processes: PathBuf::from("/nonexistent"),
        };
        assert!(matches!(
            early_given(
                giving,
                (&at.path().join("absent/give"), &early::serve),
                &mut Systemd::default(),
                &mut Recording::default()
            ),
            Err(Failure::Socket(..))
        ));
    }
}
