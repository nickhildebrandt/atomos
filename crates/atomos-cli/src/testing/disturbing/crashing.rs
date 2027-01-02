// SPDX-License-Identifier: Apache-2.0

//! Every service of the machine's own crashed (roadmap M0.78): its daemon
//! told `crash` (docs/boot/testd.md), and what it said of the services it
//! killed read ([`atomos_test_world::crash`]).

use std::time::Duration;

use anyhow::Error;
use atomos_test_world::crash::{self, Crashed};

use super::super::qemu::Asked;

/// How long the daemon is given to say which services it killed: a write
/// to each group's `cgroup.kill`, and its line.
const CRASHING: Duration = Duration::from_mins(1);

/// Every service of `image`'s own crashed by its daemon (`crash`,
/// docs/boot/testd.md), and every claim asked again after: which were
/// crashed, as the summary says it.
///
/// # Errors
///
/// Its daemon said why it could not, or said nothing in time.
pub(super) fn crashed(image: &mut dyn Asked) -> Result<String, Error> {
    let line = image.told(crash::VERB, CRASHING, &crash::answers)?;
    let Crashed { units } = Crashed::read(&line)
        .ok_or_else(|| {
            anyhow::anyhow!("its services could not be crashed: its daemon said {line:?}")
        })?
        .map_err(|why| anyhow::anyhow!("its services could not be crashed: {why}"))?;
    image.tell("ask")?;
    Ok(match units.as_slice() {
        [] => "no service of its own ran".to_owned(),
        [one] => format!("1 service crashed, {one}"),
        many => format!("{} services crashed, {}", many.len(), many.join(", ")),
    })
}

#[cfg(test)]
mod tests {
    use super::super::{Disturbance, LeftOut, World};
    use crate::testing::tests::scripted::Scripted;

    /// Verifies: REQ-TEST-889, Q-266, roadmap M0.78. Technique:
    /// partition -- services killed, none, one, and a refusal -- the
    /// daemon's line stood in for. Oracle: specification (docs/boot/testd.md,
    /// `crash`): the units it killed said, and its refusal the run's error.
    #[test]
    fn a_crash_says_the_services_it_killed_and_a_refusal_is_an_error() {
        let mut image = Scripted::saying(&[
            "[ 9.1] TESTD crashed NetworkManager.service atomos-keyring.service\n",
        ]);
        assert_eq!(
            super::crashed(&mut image).expect("crashed"),
            "2 services crashed, NetworkManager.service, atomos-keyring.service"
        );
        assert_eq!(image.done, ["crash", "ask"]);
        let mut one = Scripted::saying(&["TESTD crashed k3s.service\n"]);
        assert_eq!(
            super::crashed(&mut one).expect("crashed"),
            "1 service crashed, k3s.service"
        );
        let mut none = Scripted::saying(&["TESTD crashed\n"]);
        assert_eq!(
            super::crashed(&mut none).expect("crashed"),
            "no service of its own ran"
        );
        let mut refused =
            Scripted::saying(&["TESTD crashed failed\t/sys/fs/cgroup/base.slice: denied\n"]);
        let why = super::crashed(&mut refused).expect_err("refused");
        assert_eq!(
            atomos_error::said(why.as_ref()),
            "its services could not be crashed: /sys/fs/cgroup/base.slice: denied"
        );
        let mut unread = Scripted::saying(&["TESTD crashed  k3s.service\n"]);
        let why = super::crashed(&mut unread).expect_err("unread");
        assert_eq!(
            atomos_error::said(why.as_ref()),
            "its services could not be crashed: its daemon said \"TESTD crashed  k3s.service\""
        );
        let mut silent = Scripted::saying(&[]);
        assert!(super::crashed(&mut silent).is_err());
    }

    /// Verifies: REQ-TEST-889, roadmap M0.78. Technique: partition over
    /// the world, a long run or none, and a coverage run or none. Oracle:
    /// specification: every service crashed applies to every machine, which
    /// a test's step does on any, and a run does it of itself only where it
    /// lives the long run, after its hours and before the machine is started
    /// again; never in a coverage run, whose services' coverage a crash
    /// takes with them.
    #[test]
    fn services_crash_in_the_long_run_and_as_a_step_and_in_no_other_run() {
        let long_run = World {
            long_run: true,
            ..World::default()
        };
        assert_eq!(Disturbance::named("crash"), Some(Disturbance::Crash));
        assert_eq!(Disturbance::Crash.left_out_by(), LeftOut::Crash);
        for world in [World::default(), long_run] {
            assert!(Disturbance::Crash.applies(world));
            assert!(Disturbance::Disk.of_this_run(world));
        }
        assert!(!Disturbance::Crash.of_this_run(World::default()));
        assert!(Disturbance::Crash.of_this_run(long_run));
        assert_eq!(
            Disturbance::chosen(&[], World::default()),
            [
                Disturbance::Cables,
                Disturbance::Disk,
                Disturbance::Reset,
                Disturbance::Reboot
            ]
        );
        assert_eq!(
            Disturbance::chosen(&[], long_run),
            [
                Disturbance::Time,
                Disturbance::Cables,
                Disturbance::Disk,
                Disturbance::Crash,
                Disturbance::Reset,
                Disturbance::Reboot
            ]
        );
        assert_eq!(
            Disturbance::chosen(&[LeftOut::Crash], long_run),
            [
                Disturbance::Time,
                Disturbance::Cables,
                Disturbance::Disk,
                Disturbance::Reset,
                Disturbance::Reboot
            ]
        );
        assert!(!Disturbance::Crash.restarts());
        let chosen = Disturbance::chosen(&[], long_run);
        let (done, left) = Disturbance::measurable(chosen.clone(), true);
        assert_eq!(
            left,
            [Disturbance::Crash, Disturbance::Reset, Disturbance::Reboot]
        );
        assert_eq!(
            done,
            [Disturbance::Time, Disturbance::Cables, Disturbance::Disk]
        );
        assert_eq!(
            Disturbance::measurable(chosen.clone(), false),
            (chosen, Vec::new())
        );
    }
}
