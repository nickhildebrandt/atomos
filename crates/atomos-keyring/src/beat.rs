// SPDX-License-Identifier: Apache-2.0

//! The keyring's sign of life to systemd's watchdog: told at every beat
//! ([`beating`]) once what its sockets answer from could be taken
//! ([`Answering`]).

use std::sync::{Arc, Mutex, RwLock};

use atomos_journal::notify::{Heartbeat, Supervisor};
use atomos_keyring::device_vault::Kept;

use crate::Failure;

/// What the threads that answer on the keyring's sockets answer from, each
/// taken while one answers: what is kept on this machine, and what was
/// issued.
pub(crate) struct Answering {
    pub(crate) kept: Arc<Mutex<Kept>>,
    pub(crate) issued: Arc<RwLock<atomos_keyring::issue::Issued>>,
}

/// Tells `supervisor` the keyring is alive at every beat of its watchdog
/// ([`Heartbeat`], D-20261224-1434-20) -- for ever, or for a test's
/// `beats` -- each once what its sockets answer from could be taken
/// ([`Answering`]), where the vault opened: a thread that hangs while it
/// holds it, in the middle of an answer, stops the beat, and systemd takes
/// the keyring for hung, as its failure is declared. Each beat is a timer's
/// expiry of the clock `Instant` reads, waited for as any event. Where
/// nothing watches, it tells nothing and returns at once.
///
/// # Errors
///
/// [`Failure::Beat`], where the kernel makes no timer or it cannot be read.
pub(crate) fn beating(
    answering: Option<&Answering>,
    supervisor: &mut dyn Supervisor,
    beats: Option<usize>,
) -> Result<(), Failure> {
    let Some(every) = Heartbeat::of(supervisor, std::time::Instant::now()).every() else {
        return Ok(());
    };
    let timer = atomos_syscall::time::timerfd_create(
        atomos_syscall::time::TimerfdClockId::Monotonic,
        atomos_syscall::time::TimerfdFlags::empty(),
    )
    .map_err(Failure::Beat)?;
    let every = atomos_syscall::time::Timespec::from(every);
    atomos_syscall::time::timerfd_settime(
        &timer,
        atomos_syscall::time::TimerfdTimerFlags::empty(),
        &atomos_syscall::time::Itimerspec {
            it_interval: every,
            it_value: every,
        },
    )
    .map_err(Failure::Beat)?;
    let mut expired = [0_u8; 8];
    let mut told = 0;
    while beats.is_none_or(|beats| told < beats) {
        atomos_syscall::io::retry_on_intr(|| atomos_syscall::io::read(&timer, &mut expired))
            .map_err(Failure::Beat)?;
        // A thread that ended in the middle of an answer left it poisoned,
        // which is no hang: taken all the same.
        if let Some(answering) = answering {
            drop(answering.kept.lock());
            drop(answering.issued.read());
        }
        supervisor.tell("WATCHDOG=1");
        told += 1;
    }
    Ok(())
}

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
    /// holds it stops the beat. Technique: a watchdog of two shortest beats,
    /// three beats. Oracle: `sd_watchdog_enabled(3)` -- told every half of
    /// the watchdog's time, no sooner.
    #[test]
    fn the_keyring_is_alive_at_every_beat_once_what_it_answers_from_is_free() {
        use atomos_journal::notify::{SHORTEST_BEAT, Told};
        let vault = Vault::create(&SecretBox::new("right".into()), Cost::FLOOR).expect("a vault");
        let (kept, _) = atomos_keyring::device_vault::Kept::open(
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
        let mut told = Told::watched(SHORTEST_BEAT * 2);
        let started = std::time::Instant::now();
        beating(Some(&answering), &mut told, Some(3)).expect("beats");
        // The third told no sooner than three beats after the start.
        assert!(started.elapsed() >= SHORTEST_BEAT * 3);
        assert_eq!(told.states(), ["WATCHDOG=1"; 3]);
        // Where the vault did not open, nothing to take: beaten all the same.
        let mut shut = Told::watched(SHORTEST_BEAT * 2);
        beating(None, &mut shut, Some(1)).expect("beats");
        assert_eq!(shut.states(), ["WATCHDOG=1"]);
        // Unwatched: nothing told, and nothing waited for.
        let mut unwatched = Told::default();
        beating(Some(&answering), &mut unwatched, None).expect("nothing to beat");
        assert_eq!(unwatched.states(), Vec::<String>::new());
        // A timer the kernel would not make, said as what ends the keyring.
        assert_eq!(
            Failure::Beat(atomos_syscall_process::Errno::MFILE).to_string(),
            "the keyring's sign of life to systemd's watchdog cannot be timed"
        );
    }
}
