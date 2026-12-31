// SPDX-License-Identifier: Apache-2.0

//! A disk of a machine that fails its writes as hardware fails them, from
//! outside the machine (Q-499, roadmap M19.71): QEMU's `blkdebug` put
//! beneath the disk and taken out again over the machine's QMP, by
//! atomos-qemu's one act of it ([`monitor::writes_failing`]).

use atomos_qemu::monitor;

use super::Machine;

impl Machine {
    /// Make the writes of its disk `index` -- in the order its disks were
    /// given, a disk of the raw format whose writes are kept -- fail as
    /// `failing` says, from outside the machine, or end that:
    /// [`monitor::writes_failing`].
    ///
    /// # Errors
    ///
    /// When QEMU cannot be asked or refuses, or the share or the failing
    /// sectors asked are none.
    pub fn writes_failing(
        &self,
        index: usize,
        failing: Option<monitor::Failing>,
    ) -> Result<(), monitor::Error> {
        monitor::writes_failing(self.launched.monitor(), index, failing)
    }
}

#[cfg(test)]
mod tests {
    use super::super::monitors::tests::qmp;
    use super::super::tests::ended_before_its_line;

    /// Verifies: Q-499 -- a machine's disk given back whole reaches its
    /// QMP. Technique: one case per method. Oracle: QEMU 10.0's QMP
    /// commands `blockdev-reopen` of the disk's format onto its file and
    /// `blockdev-del` of the failing disk, as a stand-in of QMP hears them.
    #[test]
    fn a_machine_s_disk_given_back_is_told_to_its_qmp_as_qemu_takes_it() {
        let workspace =
            atomos_testkit::shallow::directory("failing").expect("a directory of the test's own");
        let (_, commands, answering) = qmp(workspace.path(), 2);
        let machine = ended_before_its_line(workspace.path(), "");
        machine.writes_failing(1, None).expect("given back");
        drop(machine.monitor().expect("a connection of the test's own"));
        answering.join().expect("the stand-in of QMP");
        let told: Vec<String> = commands.try_iter().collect();
        assert_eq!(
            told,
            [
                r#"{"execute":"qmp_capabilities"}"#,
                r#"{"execute":"blockdev-reopen","arguments":{"options":[{"driver":"raw","node-name":"disk1-format","file":"disk1-file"}]}}"#,
                r#"{"execute":"blockdev-del","arguments":{"node-name":"disk1-failing"}}"#,
                r#"{"execute":"qmp_capabilities"}"#,
            ]
        );
    }
}
