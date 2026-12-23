// SPDX-License-Identifier: Apache-2.0

//! What a machine started by `atomos test` needs of the machine that runs
//! the command, as the requirements of a test machine judge it
//! ([`atomos_engine::host`]): KVM, and the files `qemu.rs` starts or
//! reads -- QEMU, swtpm and what manufactures a TPM, and the firmware with
//! the variables it starts from -- each with the Debian package that
//! installs it. The command says what is missing before it builds anything,
//! and `atomos doctor` judges its test role by the same.

use std::path::Path;

use atomos_qemu::machine::{QEMU, QEMU_PACKAGE};
use atomos_qemu::tpm::{SWTPM, SWTPM_LOCALCA, SWTPM_SETUP};
use atomos_qemu::{SECURE_FIRMWARE, VARIABLES};

use super::qemu::{Clock, LongRun};

/// The files a machine started here needs, each with the Debian package
/// that installs it: QEMU, swtpm -- every machine's TPM (decision 0063) --
/// and what manufactures it, and the firmware with the variables it starts
/// from.
const NEEDED: [(&str, &str); 6] = [
    (QEMU, QEMU_PACKAGE),
    (SWTPM, "swtpm"),
    (SWTPM_SETUP, "swtpm-tools"),
    (SWTPM_LOCALCA, "swtpm-tools"),
    (SECURE_FIRMWARE, "ovmf"),
    (VARIABLES, "ovmf"),
];

/// Of `needed`, each file not there, with the package that installs it.
fn absent(needed: &[(&str, &str)]) -> Vec<(String, String)> {
    needed
        .iter()
        .filter(|(file, _)| !Path::new(file).is_file())
        .map(|(file, package)| ((*file).to_owned(), (*package).to_owned()))
        .collect()
}

/// What this machine is as a test machine, as the requirements `test.kvm`
/// and `test.firmware` judge it ([`atomos_engine::host`]): how KVM opened,
/// and each file of [`NEEDED`] not there, with its package.
pub(crate) fn host() -> (atomos_engine::host::Kvm, Vec<(String, String)>) {
    (atomos_engine::host::kvm(Path::new("/")), absent(&NEEDED))
}

/// What is missing for a machine to be started here, in one sentence each,
/// by the requirement's id: the requirements of a test machine the one
/// table holds ([`atomos_engine::host`]) judged short, a clock
/// `ATOMOS_TEST_CLOCK` names that atomos does not know, and a long run
/// `ATOMOS_TEST_LONG_RUN` says nothing atomos knows of; nothing when
/// everything is there. KVM is not needed on QEMU's own clock.
pub(crate) fn missing() -> Vec<String> {
    missing_on(Clock::chosen(), LongRun::chosen())
}

/// What is missing for a machine to be started here on the clock `chosen`,
/// or, where it names none atomos knows, why -- said first, after why the
/// long run `long_run` is none atomos knows, where it is not -- and what is
/// missing on the real clock, which a run then keeps.
fn missing_on(
    chosen: Result<Clock, String>,
    long_run: Result<Option<LongRun>, String>,
) -> Vec<String> {
    let mut missing: Vec<String> = long_run.err().into_iter().collect();
    let clock = chosen.unwrap_or_else(|why| {
        missing.push(why);
        Clock::Real
    });
    let (kvm, firmware) = host();
    let found = atomos_engine::host::Found {
        kvm: (clock == Clock::Real).then_some(kvm),
        firmware: Some(firmware),
        ..atomos_engine::host::Found::default()
    };
    missing.extend(short_of(&found));
    missing
}

/// The requirements of a test machine `found` falls short of, each said
/// with its id and what to do.
fn short_of(found: &atomos_engine::host::Found) -> Vec<String> {
    atomos_engine::host::role(atomos_engine::host::Role::Test, found)
        .into_iter()
        .filter_map(|(requirement, outcome)| match outcome {
            atomos_engine::host::Outcome::Short { found } => {
                Some(atomos_engine::host::said(requirement, &found))
            }
            _ => None,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    #[test]
    fn what_a_machine_needs_and_is_not_there_is_said_with_its_package() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let there = temporary.path().join("qemu");
        std::fs::write(&there, b"").expect("written");
        let gone = temporary.path().join("swtpm");
        let directory = temporary.path().display().to_string();
        let (there, gone) = (there.display().to_string(), gone.display().to_string());
        assert_eq!(
            super::absent(&[
                (&there, atomos_qemu::machine::QEMU_PACKAGE),
                (&gone, "swtpm"),
                // A directory is no program.
                (&directory, "ovmf"),
            ]),
            [(gone, "swtpm".to_owned()), (directory, "ovmf".to_owned()),]
        );
        // QEMU, swtpm and what manufactures a TPM, and the firmware with
        // its variables: each said.
        assert_eq!(
            super::NEEDED,
            [
                (
                    atomos_qemu::machine::QEMU,
                    atomos_qemu::machine::QEMU_PACKAGE
                ),
                (atomos_qemu::tpm::SWTPM, "swtpm"),
                (atomos_qemu::tpm::SWTPM_SETUP, "swtpm-tools"),
                (atomos_qemu::tpm::SWTPM_LOCALCA, "swtpm-tools"),
                (atomos_qemu::SECURE_FIRMWARE, "ovmf"),
                (atomos_qemu::VARIABLES, "ovmf")
            ]
        );
    }

    /// Requirement: `atomos test` refuses a machine short of a test
    /// machine's requirements by the table's ids, and only those short
    /// (M15.54 B3). Technique: partition -- KVM refused, the firmware
    /// missing, both held, KVM not asked (QEMU's own clock). Oracle: the
    /// requirements table's ids and remedies.
    #[test]
    fn a_test_machine_short_of_a_requirement_is_refused_by_its_id() {
        let refused = atomos_engine::host::Kvm {
            refused: Some("Permission denied (os error 13)".to_owned()),
            virtual_machine: false,
            in_the_group: false,
        };
        let short = super::short_of(&atomos_engine::host::Found {
            kvm: Some(refused),
            firmware: Some(vec![("/usr/bin/swtpm".to_owned(), "swtpm".to_owned())]),
            ..atomos_engine::host::Found::default()
        });
        assert_eq!(short.len(), 2, "{short:?}");
        assert!(
            short[0].starts_with("test.kvm: /dev/kvm cannot be opened (Permission denied"),
            "{short:?}"
        );
        assert!(short[0].ends_with("ATOMOS_TEST_CLOCK=virtual"), "{short:?}");
        assert!(
            short[1].starts_with(
                "test.firmware: /usr/bin/swtpm is not there: Debian's swtpm installs it -- "
            ),
            "{short:?}"
        );
        let held = atomos_engine::host::Found {
            kvm: Some(atomos_engine::host::Kvm {
                refused: None,
                virtual_machine: false,
                in_the_group: true,
            }),
            firmware: Some(Vec::new()),
            ..atomos_engine::host::Found::default()
        };
        assert_eq!(super::short_of(&held), Vec::<String>::new());
        let on_its_own_clock = atomos_engine::host::Found { kvm: None, ..held };
        assert_eq!(super::short_of(&on_its_own_clock), Vec::<String>::new());
    }

    /// Requirement: a clock `ATOMOS_TEST_CLOCK` names that atomos does not
    /// know is said first of what is missing, and the machine is judged as
    /// on the real clock, KVM asked. Technique: partition -- an unknown
    /// clock against the real one on the same machine. Oracle: the real
    /// clock's own judgement, whatever this machine holds.
    #[test]
    fn a_clock_atomos_does_not_know_is_said_first_and_the_real_one_judged() {
        let why = "ATOMOS_TEST_CLOCK says \"sundial\": it is `real` or `virtual`";
        let missing = super::missing_on(Err(why.to_owned()), Ok(None));
        assert_eq!(missing.first().map(String::as_str), Some(why));
        assert_eq!(
            missing[1..],
            super::missing_on(Ok(super::Clock::Real), Ok(None)),
            "judged as on the real clock"
        );
    }

    /// Requirement: a long run `ATOMOS_TEST_LONG_RUN` says nothing atomos
    /// knows of is said first of what is missing, before anything is
    /// built (the coordinator's ruling of 2026-12-31 on the eight-hour
    /// router). Technique: partition -- a long run refused, beside a
    /// refused clock and a known one. Oracle: the refusals' order, and
    /// the rest judged as without it.
    #[test]
    fn a_long_run_atomos_does_not_know_is_said_first() {
        let long = "ATOMOS_TEST_LONG_RUN says \"8h\": it is how many hours the long run lives";
        let clock = "ATOMOS_TEST_CLOCK says \"sundial\": it is `real` or `virtual`";
        let both = super::missing_on(Err(clock.to_owned()), Err(long.to_owned()));
        assert_eq!(both[..2], [long.to_owned(), clock.to_owned()]);
        let known = super::missing_on(Ok(super::Clock::Real), Err(long.to_owned()));
        assert_eq!(known.first().map(String::as_str), Some(long));
        assert_eq!(
            known[1..],
            super::missing_on(
                Ok(super::Clock::Real),
                Ok(Some(super::LongRun { hours: 8 }))
            ),
        );
    }

    /// Verifies: REQ-TEST-3. Technique: partition. Oracle: relation (what
    /// is missing here, against what is absent of the needed files).
    /// What is missing for a machine here: each needed file that is not
    /// there, said by its path, and nothing but the firmware's and KVM's
    /// requirements and a clock that is none atomos knows.
    #[test]
    fn what_is_missing_here_is_each_needed_file_absent_and_nothing_else() {
        let missing = super::missing();
        for (path, _) in super::absent(&super::NEEDED) {
            assert!(
                missing
                    .iter()
                    .any(|said| said.contains(&format!("{path} is not there"))),
                "{path} not said: {missing:?}"
            );
        }
        for said in &missing {
            assert!(
                said.starts_with("test.firmware: ")
                    || said.starts_with("test.kvm: ")
                    || super::Clock::chosen().is_err_and(|why| &why == said),
                "{said}"
            );
        }
    }
}
