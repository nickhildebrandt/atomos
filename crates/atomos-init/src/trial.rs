// SPDX-License-Identifier: Apache-2.0

//! What PID 1 says of the ESP the trial of a start that failed reads, and
//! of each partition carrying the GUID the firmware names that it does not
//! read; and the failure a start stops with at two slots the root hash
//! verifies, the slots' carriers named apart from any other (REQ-BOOT-268;
//! decision 0067, amended 2026-12-31). Pure: it reads nothing, and only
//! says what [`crate::machine_id`]'s search for the slot saw.

use std::path::{Path, PathBuf};

use atomos_init::esp;
use atomos_uefi_variables::Variable;

use crate::machine_id::{Error, PATIENCE};

/// The ESP whose names the trial of a start that failed reads, by what the
/// search for the slot saw of the partitions carrying the GUID the firmware
/// names ([`esp::Seen::for_the_trial`]), and what is said of it: the ESP
/// read, or why none is, naming each carrier left unread. None is read
/// before the search spent its patience: a GUID found on a disk is no
/// answer to which disk the machine started from (decision 0067, amended
/// 2026-12-31).
pub(crate) fn trial_esp(seen: &esp::Seen<PathBuf>) -> (Option<&Path>, String) {
    use esp::Unread;
    let carry = |carriers: &[PathBuf]| {
        if carriers.len() == 1 {
            ("carries", "is")
        } else {
            ("carry", "are")
        }
    };
    match seen.for_the_trial() {
        Ok(own) => (Some(own), read_for_the_trial(seen, own)),
        Err(Unread::Unlooked) => (
            None,
            "atomos-init: the start stopped before any disk was looked at for the system's slot, \
             so which disk the machine started from is not known: no ESP is read, and the version \
             is taken to have a try left\n"
                .to_owned(),
        ),
        Err(Unread::Looking([])) => (
            None,
            format!(
                "atomos-init: the search for the system's slot stopped before its {} s were spent, \
                 so which disk the machine started from is not known: no disk showed the GUID of \
                 its ESP yet, none is read, and the version is taken to have a try left\n",
                PATIENCE.as_secs()
            ),
        ),
        Err(Unread::Looking(carriers)) => {
            let (carry, are) = carry(carriers);
            (
                None,
                format!(
                    "atomos-init: the search for the system's slot stopped before its {} s were \
                     spent, so which disk the machine started from is not known: {} {carry} the \
                     GUID of its ESP and {are} not read, the machine's own disk perhaps still to \
                     show itself, and the version is taken to have a try left\n",
                    PATIENCE.as_secs(),
                    listed(carriers)
                ),
            )
        }
        Err(Unread::NoneShown) => (
            None,
            format!(
                "atomos-init: no disk shows a partition with the GUID the firmware names ({}) \
                 within {} s, so the versions on the ESP are not read\n",
                Variable::LOADER_DEVICE_PART_UUID,
                PATIENCE.as_secs()
            ),
        ),
        Err(Unread::Twice(held)) => (
            None,
            format!(
                "atomos-init: two slots the root hash verifies lie on disks carrying the GUID of \
                 the ESP the machine started from ({}), and neither was taken for the \
                 machine's: no ESP is read, and the version is taken to have a try left{}\n",
                listed(&held.slots),
                beside_the_slots(&held.others)
            ),
        ),
        Err(Unread::Several(carriers)) => (
            None,
            format!(
                "atomos-init: {} carry the GUID of the ESP the machine started from, and no slot \
                 was verified at this start to tell which disk it is: none is read\n",
                listed(carriers)
            ),
        ),
        Err(Unread::NotOnTheStartedDisk([])) => (
            None,
            "atomos-init: the disk of the slot verified at this start carries no partition with \
             the GUID the firmware names, so no ESP is read\n"
                .to_owned(),
        ),
        Err(Unread::NotOnTheStartedDisk(others)) => {
            let (carry, are) = carry(others);
            (
                None,
                format!(
                    "atomos-init: the disk of the slot verified at this start carries no partition \
                     with the GUID the firmware names, so no ESP is read: {} {carry} it on another \
                     disk and {are} not read\n",
                    listed(others)
                ),
            )
        }
    }
}

/// The devices of `carriers`, as `/dev` names them, joined by "and".
fn listed(carriers: &[PathBuf]) -> String {
    carriers
        .iter()
        .map(|carrier| carrier.display().to_string())
        .collect::<Vec<_>>()
        .join(" and ")
}

/// What a start stopped at two slots the root hash verifies says, after the
/// slots' carriers, of `others`, the carriers on disks holding neither slot:
/// each named apart, as never read -- a stick made to pass for the disk is
/// no cause of the two slots; nothing where there is none.
fn beside_the_slots(others: &[PathBuf]) -> String {
    match others {
        [] => String::new(),
        [alone] => format!(
            "; {} carries the GUID too, on a disk holding neither slot, and is never read",
            alone.display()
        ),
        several => format!(
            "; {} carry the GUID too, on disks holding neither slot, and are never read",
            listed(several)
        ),
    }
}

/// The failure a start stops with at two slots the root hash verifies on
/// disks carrying the GUID, by `held`, the carriers that look showed: the
/// slots' carriers named as theirs, any other apart.
pub(crate) fn stopped_at_two_slots(held: &esp::TwoSlots<PathBuf>) -> Error {
    Error::TwoSlots {
        slots: listed(&held.slots),
        beside: beside_the_slots(&held.others),
    }
}

/// What PID 1 says of `own`, the ESP [`trial_esp`] reads for the trial, by
/// what the search for the slot saw, `seen`.
fn read_for_the_trial(seen: &esp::Seen<PathBuf>, own: &Path) -> String {
    if matches!(seen, esp::Seen::Verified(_)) {
        format!(
            "atomos-init: the versions on {}, the ESP on the disk of the slot verified at \
             this start, are read for the trial\n",
            own.display()
        )
    } else {
        format!(
            "atomos-init: no slot was verified within {} s; {} alone carries the GUID of \
             the ESP the machine started from, and its versions are read for the trial\n",
            PATIENCE.as_secs(),
            own.display()
        )
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use atomos_init::esp;

    use super::{stopped_at_two_slots, trial_esp};

    /// Verifies: REQ-BOOT-268. Technique: equivalence partitioning of the
    /// trial of a failed start: with a slot verified at this start, and
    /// without one -- before the search for it spent its patience, after,
    /// and before any look. Oracle: the requirement, by which a carrier is
    /// read only where which disk the machine started from is known, and
    /// the line said of one not read names it (decision 0067 as amended
    /// 2026-12-31).
    #[test]
    fn a_failed_start_s_trial_reads_the_verified_slot_s_esp_and_names_any_it_does_not_read() {
        let device = |name: &str| PathBuf::from(format!("/dev/{name}"));
        // The ESP read, as its device, and what is said, of what `seen` is.
        let asked = |seen: &esp::Seen<PathBuf>| {
            let (own, said) = trial_esp(seen);
            (own.map(Path::to_owned), said)
        };
        // A slot verified: its disk's ESP read, the stick's never.
        let verified = esp::Seen::Verified(esp::Carried {
            own: Some(device("nvme0n1p1")),
            others: vec![device("sdb1")],
        });
        let (own, said) = asked(&verified);
        assert_eq!(own, Some(device("nvme0n1p1")));
        assert!(
            said.contains("/dev/nvme0n1p1") && !said.contains("sdb1"),
            "{said}"
        );
        // A slot verified on a disk carrying no ESP: the stick named, unread.
        let elsewhere = esp::Seen::Verified(esp::Carried {
            own: None,
            others: vec![device("sdb1")],
        });
        let (own, said) = asked(&elsewhere);
        assert_eq!(own, None);
        assert!(
            said.contains("/dev/sdb1") && said.contains("not read"),
            "{said}"
        );
        let (own, said) = asked(&esp::Seen::Verified(esp::Carried {
            own: None,
            others: vec![],
        }));
        assert_eq!(own, None);
        assert!(said.ends_with("so no ESP is read\n"), "{said}");
        // No slot verified, the search stopped before its patience was
        // spent: the lone stick it saw is named and not read.
        let (own, said) = asked(&esp::Seen::Looking(vec![device("sdb1")]));
        assert_eq!(own, None);
        assert!(
            said.contains("/dev/sdb1 carries the GUID of its ESP and is not read"),
            "{said}"
        );
        // Two such: both named, in the plural.
        let (own, said) = asked(&esp::Seen::Looking(vec![
            device("sdb1"),
            device("mmcblk0p1"),
        ]));
        assert_eq!(own, None);
        assert!(
            said.contains(
                "/dev/sdb1 and /dev/mmcblk0p1 carry the GUID of its ESP and are not read"
            ),
            "{said}"
        );
        let (own, said) = asked(&esp::Seen::Looking(vec![]));
        assert_eq!(own, None);
        assert!(said.contains("none is read"), "{said}");
        // No slot verified, the patience spent: the one carrier read, of
        // two none, each named.
        let (own, said) = asked(&esp::Seen::Spent(vec![device("sda1")]));
        assert_eq!(own, Some(device("sda1")));
        assert!(said.contains("/dev/sda1 alone carries"), "{said}");
        let (own, said) = asked(&esp::Seen::Spent(vec![device("nvme0n1p1"), device("sda1")]));
        assert_eq!(own, None);
        assert!(
            said.contains("/dev/nvme0n1p1 and /dev/sda1 carry the GUID")
                && said.contains("none is read"),
            "{said}"
        );
        let (own, said) = asked(&esp::Seen::Spent(vec![]));
        assert_eq!(own, None);
        assert!(said.contains("no disk shows"), "{said}");
        // No look at all.
        let (own, said) = asked(&esp::Seen::Unlooked);
        assert_eq!(own, None);
        assert!(said.contains("before any disk was looked at"), "{said}");
    }

    /// Verifies: REQ-BOOT-268. Technique: equivalence partitioning of where
    /// the two slots a start stopped at lie -- both on one disk with a stick
    /// beside, one on each of two disks. Oracle: the requirement, by which
    /// a start stopped before the patience was spent reads none, and the
    /// rule a carrier is named as one of the slots' only where its disk
    /// holds one (bootedesp's interdiff reviews 1 and 2).
    #[test]
    fn a_start_stopped_at_two_slots_names_their_carriers_and_a_stick_apart() {
        let device = |name: &str| PathBuf::from(format!("/dev/{name}"));
        // Both slots on sda, the stick sdb beside it; a slot on each of two.
        let one_disk = esp::TwoSlots {
            slots: vec![device("sda1")],
            others: vec![device("sdb1")],
        };
        let two_disks = esp::TwoSlots {
            slots: vec![device("sda1"), device("nvme0n1p1")],
            others: Vec::new(),
        };
        // None read, and the cause said -- two good slots, never a slot
        // unverified nor a disk still to come.
        for held in [&one_disk, &two_disks] {
            let seen = esp::Seen::Twice(held.clone());
            let (own, said) = trial_esp(&seen);
            assert_eq!(own, None);
            assert!(
                said.contains("two slots the root hash verifies")
                    && said.contains("no ESP is read")
                    && !said.contains("no slot was verified")
                    && !said.contains("still to show itself"),
                "{said}"
            );
        }
        // The stick is named apart, never among the slots' carriers.
        let stick = "; /dev/sdb1 carries the GUID too, on a disk holding neither slot, and is \
                     never read";
        let seen = esp::Seen::Twice(one_disk.clone());
        let (_, said) = trial_esp(&seen);
        assert!(
            said.contains("started from (/dev/sda1), and neither") && said.contains(stick),
            "{said}"
        );
        let seen = esp::Seen::Twice(two_disks.clone());
        let (_, said) = trial_esp(&seen);
        assert!(
            said.contains("started from (/dev/sda1 and /dev/nvme0n1p1), and neither")
                && !said.contains("the GUID too"),
            "{said}"
        );
        // The failure the start stops with says two slots, never two disks
        // where one disk holds both, and the stick apart.
        let twice = stopped_at_two_slots(&one_disk).to_string();
        assert!(
            twice.contains("two slots")
                && twice.contains("started from (/dev/sda1) --")
                && !twice.contains("two disks")
                && twice.ends_with(stick),
            "{twice}"
        );
        let twice = stopped_at_two_slots(&two_disks).to_string();
        assert!(
            twice.contains("(/dev/sda1 and /dev/nvme0n1p1)") && !twice.contains("the GUID too"),
            "{twice}"
        );
        let several = esp::TwoSlots {
            slots: vec![device("sda1")],
            others: vec![device("sdb1"), device("mmcblk0p1")],
        };
        let twice = stopped_at_two_slots(&several).to_string();
        assert!(
            twice.ends_with(
                "; /dev/sdb1 and /dev/mmcblk0p1 carry the GUID too, on disks holding neither \
                 slot, and are never read"
            ),
            "{twice}"
        );
    }
}
