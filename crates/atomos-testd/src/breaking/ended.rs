// SPDX-License-Identifier: Apache-2.0

//! How a claim that a service is steady (`unit-steady`) is broken: each
//! run of the service ended a moment after it starts, which its
//! `Restart=on-failure` starts again and its manager counts -- by a
//! drop-in the build lays in the test image beside the daemon
//! ([`ENDED_AFTER`]), copied over the service, no shell -- and mended by
//! the copy taken away, the service started again as its file says it, and
//! the restarts the copy made forgotten.

use std::path::{Path, PathBuf};

use atomos_error::said;

use crate::held;

/// The drop-in the build writes into the test image's layer beside the
/// daemon's unit (atomos-test-image's `layer::ENDED_AFTER`): each run
/// ended three seconds after it starts (`RuntimeMaxSec=`, a run's result
/// `timeout`, which `Restart=on-failure` starts again, systemd.service(5)),
/// and a program slow to stop killed a second after it is told to. The
/// first restart comes within the breaking run's look of five seconds
/// whatever the program does, and its starts stay below the start limit,
/// five within ten seconds.
pub(super) const ENDED_AFTER: &str = "/usr/lib/atomos/ended-after.conf";

/// The copy's name: the name of every breaker's drop-in, which no image
/// carries and the hardening check excepts (atomos-config's
/// `BROKEN_DROP_IN`).
const DROP_IN: &str = "atomos-broken.conf";

/// A service whose every run is ended a moment after it starts: the copy
/// laid over it, to be taken away.
#[derive(Debug)]
pub(super) struct Ended {
    /// The copy of [`ENDED_AFTER`] over the service.
    drop_in: PathBuf,
    /// The service.
    unit: String,
}

/// The service `unit`'s every run ended a moment after it starts: the
/// drop-in at `from` copied over it where `units` says the manager reads
/// drop-ins at run time, the manager told to read it, and the unit
/// restarted over it. Where the manager does not do so, the copy is taken
/// away again and what that came to said beside why.
pub(super) fn ended(unit: String, units: held::Units<'_>, from: &str) -> Result<Ended, String> {
    let directory = Path::new(units.runtime).join(format!("{unit}.d"));
    let drop_in = directory.join(DROP_IN);
    std::fs::create_dir_all(&directory)
        .and_then(|()| std::fs::copy(from, &drop_in))
        .map_err(|error| format!("copying {from} to {}: {}", drop_in.display(), said(&error)))?;
    let laid = [&["daemon-reload"][..], &["restart", "--", unit.as_str()]]
        .iter()
        .try_for_each(|arguments| super::managed(units.systemctl, arguments));
    let ended = Ended { drop_in, unit };
    let Err(why) = laid else {
        return Ok(ended);
    };
    let mended = ended.mend(units).map_or_else(
        |why| format!("and mending what it did: {why}"),
        |()| "what it did is mended".to_owned(),
    );
    Err(format!("{why}; {mended}"))
}

impl Ended {
    /// Put it back where `units` says: the copy taken away -- one already
    /// gone is taken away --, the manager told to read the units without
    /// it, the service started again as its file says it, and the
    /// manager's count of its restarts forgotten, which the copy's ends
    /// made and the service did not. Each is done whatever the one before
    /// it came to, so that a step that fails leaves no service ended over
    /// and over for the claims asked after it; why each that failed did.
    pub(super) fn mend(self, units: held::Units<'_>) -> Result<(), String> {
        let removed = match std::fs::remove_file(&self.drop_in) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => Some(format!(
                "{} could not be taken away: {}",
                self.drop_in.display(),
                said(&error)
            )),
            _ => None,
        };
        let why: Vec<String> = removed
            .into_iter()
            .chain(
                [
                    &["daemon-reload"][..],
                    &["restart", "--", self.unit.as_str()],
                    &["reset-failed", "--", self.unit.as_str()],
                ]
                .iter()
                .filter_map(|arguments| super::managed(units.systemctl, arguments).err()),
            )
            .collect();
        if why.is_empty() {
            Ok(())
        } else {
            Err(why.join("; "))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::super::tests::by_its_kind;
    use super::super::{ByItsKind, Outcome, applied};
    use super::{ENDED_AFTER, ended};
    use crate::held;

    /// Verifies: REQ-SERVICES-35. Technique: scenario, fault-injection. Oracle: specification.
    /// `unit-steady` is broken by a copy of the test image's drop-in, no
    /// shell, that ends each run of the service a moment after it starts --
    /// its manager starts it again by its `Restart=` and counts it --, the
    /// service restarted over it; mended by the copy taken away, the
    /// service restarted and its manager's count forgotten, each step taken
    /// whatever the one before came to; a manager that will not restart it
    /// leaves nothing laid (docs/boot/testd.md, "How each claim is
    /// broken"). A stand-in `systemctl` keeps its calls; one that fails, a
    /// drop-in not there and a directory that cannot be made are injected.
    #[test]
    fn a_service_s_runs_are_ended_a_moment_after_they_start_and_put_back_as_its_file_says() {
        assert_eq!(ENDED_AFTER, atomos_test_image::layer::ENDED_AFTER);
        assert_eq!(
            by_its_kind("unit-steady", &["greeter.service"]),
            Ok((
                ByItsKind::Ended("greeter.service".to_owned()),
                Outcome::Otherwise
            ))
        );
        let manager = held::tests::StandIn::reading("");
        let units = manager.units();
        let source = Path::new(units.runtime).join("ended-after.conf");
        let ended_after =
            atomos_test_image::layer::ended_after_drop_in().expect("the ended-after drop-in");
        std::fs::write(&source, &ended_after).expect("written");
        let from = source.to_str().expect("a path in UTF-8");
        let drop_in = Path::new(units.runtime).join("greeter.service.d/atomos-broken.conf");
        let broken = ended("greeter.service".to_owned(), units, from).expect("broken");
        assert_eq!(
            std::fs::read_to_string(&drop_in).expect("laid"),
            ended_after
        );
        assert_eq!(
            manager.calls(),
            ["daemon-reload", "restart -- greeter.service"]
        );
        broken.mend(units).expect("mended");
        assert!(!drop_in.exists(), "taken away");
        assert_eq!(
            manager.calls()[2..],
            [
                "daemon-reload",
                "restart -- greeter.service",
                "reset-failed -- greeter.service"
            ]
        );
        // A manager that will not: nothing left laid, every step of the
        // mend tried and said.
        let refusing = held::Units {
            systemctl: "false",
            ..units
        };
        let why = ended("greeter.service".to_owned(), refusing, from).expect_err("not broken");
        assert_eq!(
            why,
            "failed; the command: false daemon-reload; and mending what it did: failed; the \
             command: false daemon-reload; failed; the command: false restart -- greeter.service; \
             failed; the command: false reset-failed -- greeter.service"
        );
        assert!(!drop_in.exists(), "nothing left laid");
        // A drop-in already gone is taken away; one that cannot be is said,
        // and the service started again all the same.
        let gone = ended("greeter.service".to_owned(), units, from).expect("broken");
        std::fs::remove_file(&drop_in).expect("gone");
        gone.mend(units).expect("mended");
        let stuck = ended("greeter.service".to_owned(), units, from).expect("broken");
        std::fs::remove_file(&drop_in).expect("gone");
        std::fs::create_dir(&drop_in).expect("a directory where the copy was");
        let calls = manager.calls().len();
        let why = stuck.mend(units).expect_err("not taken away");
        assert!(
            why.starts_with(&format!("{} could not be taken away: ", drop_in.display())),
            "{why}"
        );
        assert_eq!(manager.calls().len(), calls + 3);
        // A copy that cannot be made: nothing asked of the manager.
        let nowhere = held::Units {
            runtime: "/nonexistent-atomos/system",
            ..units
        };
        let why = ended("greeter.service".to_owned(), nowhere, from).expect_err("not laid");
        assert!(
            why.starts_with(&format!(
                "copying {from} to /nonexistent-atomos/system/greeter.service.d/atomos-broken.conf: "
            )),
            "{why}"
        );
        // The machine's own drop-in, where the test's host has none: said.
        let why = applied(ByItsKind::Ended("greeter.service".to_owned()), units)
            .expect_err("no test image here");
        assert!(
            why.starts_with("copying /usr/lib/atomos/ended-after.conf to "),
            "{why}"
        );
    }
}
