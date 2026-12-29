// SPDX-License-Identifier: Apache-2.0

//! How the stop of a unit whose program is the first process of a PID
//! namespace of its own (`PrivatePIDs=yes`) ended, read at both of its
//! possible ends (roadmap M24.79). Where systemd took the program for its
//! own child, the stop is what the unit asks for -- its `KillSignal=`,
//! which the program may take and say it took -- and systemd records how
//! the program ended. Where Debian's systemd 257 read the program's number
//! before the executor that forked it had ended, it supervises the program
//! as none of its children ("Supervising process N which is not our
//! child"): it never learns how the program ended -- `ExecMainCode=` and
//! `ExecMainStatus=` stay 0 -- and at a stop it sends `SIGKILL` right after
//! `SIGTERM` to a program alone in its unit, which then says nothing. Which
//! way a start goes is a race; both are the product's right, and each end
//! is checked whole: a sentence said, or a kill proven by systemd's line
//! naming the `SIGKILL` and the process gone -- never an end that is
//! neither, nor one that is both.

use super::booted::tail;

/// What systemd 257 says of a unit's program it supervises as none of its
/// children, after `<unit>: Supervising process N `.
pub(crate) const NOT_OUR_CHILD: &str = "which is not our child";

/// How the stop of such a unit ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Ended {
    /// The program took the stop and said what it says at one.
    Said,
    /// systemd killed the program by `SIGKILL`, and it is gone.
    Killed,
}

/// What was read of one stop of a unit whose program is the first process
/// of a PID namespace of its own.
#[derive(Debug, Clone, Copy)]
pub(crate) struct UnitStop<'a> {
    /// The unit, `<name>.service`.
    pub(crate) unit: &'a str,
    /// Its program's name as the kernel keeps it (`comm`), which systemd
    /// names in its kill.
    pub(crate) program: &'a str,
    /// What the journal or the console said of the unit's run, from its
    /// start to the stop's end: systemd's lines of it and the program's.
    pub(crate) lines: &'a str,
    /// `ExecMainCode=` and `ExecMainStatus=` as `systemctl show` said them
    /// after the stop, where they were asked.
    pub(crate) exit: Option<(&'a str, &'a str)>,
    /// Whether the program's process was gone after the stop, as `/proc`
    /// said, where it was asked; where not, systemd's own line of the
    /// unit's end after the kill says it.
    pub(crate) gone: Option<bool>,
}

impl<'a> UnitStop<'a> {
    /// The stop of `unit`, its program `program`, read from `lines` alone:
    /// neither its exit nor its process asked.
    pub(crate) fn of(unit: &'a str, program: &'a str, lines: &'a str) -> Self {
        Self {
            unit,
            program,
            lines,
            exit: None,
            gone: None,
        }
    }

    /// How the stop ended: [`Ended::Said`] where the program said `said` --
    /// the sentence it says at a stop, where it says one -- and systemd
    /// recorded, where it was asked, a clean exit (`CLD_EXITED`, 1, status
    /// 0) or nothing beside its [`NOT_OUR_CHILD`] line; [`Ended::Killed`]
    /// where systemd named the program's `SIGKILL` and the process is gone,
    /// or where systemd recorded the program killed by `SIGKILL`
    /// (`CLD_KILLED`, 2, status 9) -- a unit whose `KillSignal=` is
    /// `SIGKILL` -- and its exit, where it was asked, is that or nothing
    /// beside its [`NOT_OUR_CHILD`] line.
    ///
    /// # Panics
    ///
    /// Where the stop ended neither way, or both, or the exit systemd
    /// recorded is not one of the end's, naming what was read.
    pub(crate) fn ended(&self, said: Option<&str>) -> Ended {
        let took = said.is_some_and(|sentence| self.lines.contains(sentence));
        let named = self.kill_named();
        let recorded = self.exit == Some(("2", "9"));
        let lost = self.exit == Some(("0", "0")) && self.not_its_child();
        let read = || {
            format!(
                "{} (said: {took}, kill named: {}, exit: {:?}, gone: {:?}, not its child: {}):\n{}",
                self.unit,
                named.is_some(),
                self.exit,
                self.gone,
                self.not_its_child(),
                tail(self.lines)
            )
        };
        match (took, named.is_some() || recorded) {
            (true, false) => {
                assert!(
                    self.exit.is_none() || self.exit == Some(("1", "0")) || lost,
                    "the stop was said, and systemd recorded another exit of {}",
                    read()
                );
                Ended::Said
            }
            (false, true) => {
                assert!(
                    self.exit.is_none() || recorded || lost,
                    "the program was killed, and systemd recorded another exit of {}",
                    read()
                );
                let gone = self
                    .gone
                    .unwrap_or_else(|| named.is_some_and(|at| self.ended_after(at)));
                assert!(
                    gone,
                    "the program killed at the stop is not gone: {}",
                    read()
                );
                Ended::Killed
            }
            (false, false) => panic!("the stop was neither said nor a kill: {}", read()),
            (true, true) => panic!("the stop was both said and a kill: {}", read()),
        }
    }

    /// Where among [`UnitStop::lines`] systemd names the `SIGKILL` it sent the
    /// unit's program: `<unit>: Killing process N (<program>) with signal
    /// SIGKILL.`
    fn kill_named(&self) -> Option<usize> {
        let prefix = format!("{}: Killing process ", self.unit);
        let named = format!(" ({}) with signal SIGKILL", self.program);
        self.lines
            .lines()
            .position(|line| line.contains(&prefix) && line.contains(&named))
    }

    /// Whether systemd said it supervises the unit's program as none of its
    /// children.
    fn not_its_child(&self) -> bool {
        let prefix = format!("{}: Supervising process ", self.unit);
        self.lines
            .lines()
            .any(|line| line.contains(&prefix) && line.contains(NOT_OUR_CHILD))
    }

    /// Whether the program is gone, by what systemd said after the line at
    /// `at`: the unit ended -- deactivated, or failed with the result it
    /// gives a program it killed -- and, where systemd then says the
    /// program remains running after the unit stopped (a process killed in
    /// the kernel, which ends the call it is in first), the machine's final
    /// `SIGKILL` of every process left after that; never that a process
    /// outlived the unit's final `SIGKILL`.
    fn ended_after(&self, at: usize) -> bool {
        let unit = self.unit;
        let after: Vec<&str> = self.lines.lines().skip(at + 1).collect();
        let ends = [
            format!("{unit}: Deactivated successfully"),
            format!("{unit}: Failed with result 'signal'"),
        ];
        let Some(end) = after
            .iter()
            .position(|line| ends.iter().any(|one| line.contains(one.as_str())))
        else {
            return false;
        };
        let remains = format!("{unit}: Unit process ");
        let running = format!("({}) remains running after unit stopped", self.program);
        let outlived = after[end..]
            .iter()
            .position(|line| line.contains(&remains) && line.contains(&running));
        let last_kill = after.iter().rposition(|line| line.contains(FINAL_KILL));
        let lasted = format!("{unit}: Processes still around after final SIGKILL");
        !self.lines.contains(&lasted)
            && outlived.is_none_or(|from| last_kill.is_some_and(|kill| kill > end + from))
    }
}

/// What systemd says as it stops the machine, after every unit, once it
/// sends `SIGKILL` to each process still left.
const FINAL_KILL: &str = "systemd-shutdown[1]: Sending SIGKILL to remaining processes";

#[cfg(test)]
mod tests {
    use super::{Ended, UnitStop};

    /// A stop of `atomos-pool-create-data.service`, its program
    /// `atomos-pools`, read from `lines`, `exit` and `gone`.
    fn stop<'a>(
        lines: &'a str,
        exit: Option<(&'a str, &'a str)>,
        gone: Option<bool>,
    ) -> UnitStop<'a> {
        UnitStop {
            exit,
            gone,
            ..UnitStop::of("atomos-pool-create-data.service", "atomos-pools", lines)
        }
    }

    const SAID: &str = "[pool-create-stopped] nothing is written";
    const ALIEN: &str = "atomos-pool-create-data.service: Supervising process 444 which is not \
                         our child. We'll most likely not notice when it exits.";
    const KILLED: &str =
        "atomos-pool-create-data.service: Killing process 444 (atomos-pools) with signal SIGKILL.";
    const DEACTIVATED: &str = "atomos-pool-create-data.service: Deactivated successfully.";

    /// What the creating unit's program says where the stop of a shutdown
    /// waited for its creation.
    const WAITED: &str = "the stop asked while it was created waited for it";

    /// The kill end of a shutdown while the pool is created, as systemd 257
    /// took it, QA's capture of the line R3 (stack1-reds/r3succ,
    /// `r3-shutdown-1-serial.log.gz`): the creation's lines and systemd's
    /// of its unit, to the reboot. The process, killed inside
    /// `zpool_create()`, outlives its unit until the machine's final kill.
    const KILLED_AT_A_SHUTDOWN: &str = "\
[    7.615715] atomos-pools[441]: [pool-creating] creating the pool data on /dev/vda6
[    7.632815] systemd[1]: atomos-pool-create-data.service: Supervising process 441 which is not our child. We'll most likely not notice when it exits.
[    8.262799] systemd[1]: atomos-pool-create-data.service: Killing process 441 (atomos-pools) with signal SIGKILL.
[    8.267950] systemd[1]: atomos-pool-create-data.service: Killing process 441 (atomos-pools) with signal SIGKILL.
[    8.273167] systemd[1]: atomos-pool-create-data.service: Deactivated successfully.
[    8.276536] systemd[1]: atomos-pool-create-data.service: Unit process 441 (atomos-pools) remains running after unit stopped.
[    8.304556] systemd[1]: Stopped atomos-pool-create-data.service - Create the pool data at the machine's first start.
[    9.184053] systemd-shutdown[1]: Sending SIGKILL to remaining processes...
";

    /// The waited end of the same, QA's capture of the line S
    /// (stack1-reds/r3succ, `shutdown-1-serial-WRONGDIR.log.gz`).
    const WAITED_AT_A_SHUTDOWN: &str = "\
[    6.083696] atomos-pools[439]: [pool-creating] creating the pool data on /dev/vda6
[    8.817091] atomos-pools[439]: [pool-created-after-stop] the pool data is created and its GUID kept: the stop asked while it was created waited for it
[    8.828396] systemd[1]: atomos-pool-create-data.service: Deactivated successfully.
[    8.833693] systemd[1]: Stopped atomos-pool-create-data.service - Create the pool data at the machine's first start.
[    9.538308] systemd-shutdown[1]: Sending SIGKILL to remaining processes...
";

    #[test]
    fn both_ends_a_shutdown_took_of_a_pool_s_creation_are_read_as_they_ended() {
        assert_eq!(
            stop(KILLED_AT_A_SHUTDOWN, None, None).ended(Some(WAITED)),
            Ended::Killed
        );
        assert_eq!(
            stop(WAITED_AT_A_SHUTDOWN, None, None).ended(Some(WAITED)),
            Ended::Said
        );
    }

    #[test]
    #[should_panic(expected = "is not gone")]
    fn a_process_that_outlived_its_unit_with_no_final_kill_after_is_not_gone() {
        let (before, _) = KILLED_AT_A_SHUTDOWN
            .split_once("[    9.184053]")
            .expect("the final kill");
        stop(before, None, None).ended(Some(WAITED));
    }

    #[test]
    fn a_stop_said_is_said_and_a_kill_named_and_ended_is_a_kill() {
        let said = format!("{SAID}\n{DEACTIVATED}\n");
        assert_eq!(stop(&said, None, None).ended(Some(SAID)), Ended::Said);
        assert_eq!(
            stop(&said, Some(("1", "0")), None).ended(Some(SAID)),
            Ended::Said
        );
        let killed = format!("{ALIEN}\n{KILLED}\n{DEACTIVATED}\n");
        assert_eq!(stop(&killed, None, None).ended(Some(SAID)), Ended::Killed);
        assert_eq!(
            stop(&killed, Some(("0", "0")), Some(true)).ended(None),
            Ended::Killed
        );
        // systemd's own record of a child it killed by `SIGKILL`, which it
        // names no kill of where that is the unit's `KillSignal=`.
        assert_eq!(
            stop(DEACTIVATED, Some(("2", "9")), Some(true)).ended(None),
            Ended::Killed
        );
    }

    #[test]
    #[should_panic(expected = "neither said nor a kill")]
    fn a_stop_neither_said_nor_killed_is_refused() {
        stop(DEACTIVATED, None, None).ended(Some(SAID));
    }

    #[test]
    #[should_panic(expected = "both said and a kill")]
    fn a_stop_both_said_and_killed_is_refused() {
        stop(&format!("{SAID}\n{KILLED}\n{DEACTIVATED}"), None, None).ended(Some(SAID));
    }

    #[test]
    #[should_panic(expected = "is not gone")]
    fn a_kill_whose_unit_never_ended_is_refused() {
        stop(&format!("{KILLED}\n"), None, None).ended(None);
    }

    #[test]
    #[should_panic(expected = "is not gone")]
    fn a_kill_whose_process_stays_is_refused() {
        stop(
            &format!("{ALIEN}\n{KILLED}\n{DEACTIVATED}"),
            None,
            Some(false),
        )
        .ended(None);
    }

    #[test]
    #[should_panic(expected = "another exit")]
    fn an_exit_lost_without_systemd_saying_so_is_refused() {
        stop(
            &format!("{KILLED}\n{DEACTIVATED}"),
            Some(("0", "0")),
            Some(true),
        )
        .ended(None);
    }

    #[test]
    #[should_panic(expected = "another exit")]
    fn a_stop_said_whose_exit_failed_is_refused() {
        stop(SAID, Some(("1", "1")), None).ended(Some(SAID));
    }
}
