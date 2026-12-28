// SPDX-License-Identifier: Apache-2.0

//! The keyring held once the vault opened or did not ([`hold`]): ready, its
//! NetworkManager agent on a thread of its own, and its sign of life to
//! systemd's watchdog, told at every beat ([`beating`]) once what its
//! sockets answer from could be taken ([`Answering`]).

use std::convert::Infallible;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use atomos_event_loop::{EventLoop, TimeoutAction, Timer};
use atomos_journal::notify::{ALIVE, Supervisor, Systemd, Watch};
use atomos_keyring::device_vault::{Kept, Status};
use atomos_keyring::networkmanager::Secrets;

use crate::Failure;

/// What the threads that answer on the keyring's sockets answer from, each
/// taken while one answers: what is kept on this machine, and what was
/// issued.
pub(crate) struct Answering {
    pub(crate) kept: Arc<Mutex<Kept>>,
    pub(crate) issued: Arc<RwLock<atomos_keyring::issue::Issued>>,
}

/// Holds the secrets -- the open vault, or the cause it did not open --
/// until systemd stops the keyring: says it is ready, its status `open`,
/// then answers NetworkManager for the secrets the table at `table` names
/// beside its profiles for as long as the bus at `bus` is there -- or,
/// where there is no table, nobody. The readiness comes first and waits
/// for nothing of the agent's: where the TPM opens the vault the keyring
/// is ready before `sysinit.target`, and the system bus comes after it
/// (decision 0032 as amended 2026-12-28). An agent that ended is warned of
/// once, with what answers NetworkManager again: the machine started anew,
/// whose keyring opens the vault as at every boot. What gives and keeps
/// answers on. `open` is the keyring's status as it stands: the start's
/// word on its device vault changes it ([`atomos_keyring::decided`]). The
/// agent answers on a thread of its own, what it says said in the
/// process's journal; this one tells systemd the keyring is alive at every
/// beat of its watchdog ([`beating`]), once what the sockets answer from --
/// `answering`, where the vault opened -- could be taken.
pub(crate) fn hold(
    secrets: &Secrets,
    open: &Arc<Mutex<Status>>,
    (table, bus): (&Path, &str),
    answering: Option<&Answering>,
    systemd: &mut Systemd,
) -> Result<Infallible, Failure> {
    // Told while the status is held, as every change of it is: the start's
    // word never told before it and then covered.
    {
        let standing = open.lock().unwrap_or_else(PoisonError::into_inner);
        systemd.tell(&format!("READY=1\nSTATUS={}", standing.whole()));
    }
    let table = match std::fs::read_to_string(table) {
        Ok(text) => atomos_keyring::secrets::read(&text)?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            atomos_keyring::secrets::Table::new()
        }
        Err(error) => return Err(Failure::Table(error)),
    };
    if let Secrets::Open(vault) = secrets
        && let Some(missing) = table
            .values()
            .find(|secret| vault.get(&secret.entry).is_err())
    {
        return Err(Failure::NotHeld(missing.entry.clone()));
    }
    if !table.is_empty() {
        // On a thread of its own, which tells systemd its status and says
        // what it says in the process's journal: its wait on the bus is no
        // beat's.
        let (secrets, bus, open, mut told) = (
            secrets.clone(),
            bus.to_owned(),
            Arc::clone(open),
            systemd.clone(),
        );
        std::thread::spawn(move || {
            atomos_keyring::networkmanager::agent(
                Some(&bus),
                secrets,
                table,
                &open,
                &mut told,
                &mut atomos_journal::Process,
            );
        });
    }
    beating(answering, systemd, None)?;
    // Nothing watches it: held for as long as it runs.
    loop {
        std::thread::park();
    }
}

/// Tells `supervisor` the keyring is alive at every half of its watchdog's
/// time ([`Watch::beat`], D-20261224-1434-20) -- for ever, or for a test's
/// `beats` -- each once what its sockets answer from could be taken
/// ([`Answering`]), where the vault opened: a thread that hangs while it
/// holds it, in the middle of an answer, stops the beat, and systemd takes
/// the keyring for hung, as its failure is declared. Each beat is a timer
/// of the one event loop that marks it due, told between the loop's turns,
/// as the early unit's beat is. Where nothing watches, it tells nothing and
/// returns at once.
///
/// # Errors
///
/// [`Failure::Beat`], where the loop or its timer cannot be had or waited
/// on.
pub(crate) fn beating(
    answering: Option<&Answering>,
    supervisor: &mut dyn Supervisor,
    beats: Option<usize>,
) -> Result<(), Failure> {
    let Some(every) = Watch::of(&*supervisor, std::time::Instant::now())
        .beat()
        .filter(|beat| !beat.is_zero())
    else {
        return Ok(());
    };
    let mut event_loop = EventLoop::<Due>::new().map_err(Failure::Beat)?;
    event_loop
        .handle()
        .insert_source(Timer::from_duration(every), move |_, due: &mut Due| {
            due.0 = true;
            TimeoutAction::ToDuration(every)
        })
        .map_err(Failure::Beat)?;
    let stopping = event_loop.stop();
    let mut told = 0;
    event_loop
        .run(&mut Due(false), |due| {
            if std::mem::take(&mut due.0) {
                // A thread that ended in the middle of an answer left it
                // poisoned, which is no hang: taken all the same.
                if let Some(answering) = answering {
                    drop(answering.kept.lock());
                    drop(answering.issued.read());
                }
                supervisor.tell(ALIVE);
                told += 1;
                if beats.is_some_and(|beats| told >= beats) {
                    stopping.stop();
                }
            }
            None
        })
        .map_err(Failure::Beat)
}

/// Whether a beat is due: marked by the loop's timer, told between its
/// turns.
struct Due(bool);

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use atomos_cryptography::password::Cost;
    use atomos_keyring::device_vault::Place;
    use atomos_secret::SecretBox;
    use atomos_vault::Vault;

    use super::{Answering, Failure, beating};

    /// Requirement: D-20261224-1434-20 item 1, the coordinator's ruling 3
    /// on servicehangs' review -- the keyring, watched as every service of
    /// atomos's own, tells systemd it is alive at every beat, each once what
    /// its sockets answer from could be taken: an answer that hangs while it
    /// holds it stops the beat. Technique: a watchdog of two milliseconds,
    /// three beats. Oracle: `sd_watchdog_enabled(3)` -- told every half of
    /// the watchdog's time, no sooner.
    #[test]
    fn the_keyring_is_alive_at_every_beat_once_what_it_answers_from_is_free() {
        use atomos_journal::notify::{ALIVE, Told};
        let beat = std::time::Duration::from_millis(1);
        let vault = Vault::create(&SecretBox::new("right".into()), Cost::FLOOR).expect("a vault");
        let kept = atomos_keyring::device_vault::Kept::open(
            Place::Memory,
            vault.device_vault_key().expect("a key"),
            &vault,
            None,
        )
        .expect("a device vault");
        let answering = Answering {
            kept: std::sync::Arc::new(Mutex::new(kept)),
            issued: std::sync::Arc::default(),
        };
        let mut told = Told::watched(beat * 2);
        let started = std::time::Instant::now();
        beating(Some(&answering), &mut told, Some(3)).expect("beats");
        // The third told no sooner than three beats after the start.
        assert!(started.elapsed() >= beat * 3);
        assert_eq!(told.states(), [ALIVE; 3]);
        // Where the vault did not open, nothing to take: beaten all the same.
        let mut shut = Told::watched(beat * 2);
        beating(None, &mut shut, Some(1)).expect("beats");
        assert_eq!(shut.states(), [ALIVE]);
        // Unwatched: nothing told, and nothing waited for.
        let mut unwatched = Told::default();
        beating(Some(&answering), &mut unwatched, None).expect("nothing to beat");
        assert_eq!(unwatched.states(), Vec::<String>::new());
        // A loop the kernel would not make, said as what ends the keyring.
        assert_eq!(
            Failure::Beat(atomos_event_loop::Error::Kernel {
                call: "epoll_create1(2)",
                errno: atomos_syscall_process::Errno::MFILE,
            })
            .to_string(),
            "the keyring's sign of life to systemd's watchdog cannot be timed"
        );
    }
}
