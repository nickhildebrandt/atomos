// SPDX-License-Identifier: Apache-2.0

//! The layers' two slices (decision 0152), written as the unit module writes
//! every unit: `base.slice`, whose floor of memory `atomos-init` lays over
//! it at every start, and `workload.slice`, whose bounds of memory and of
//! tasks `atomos-init` lays over it too; the base ahead of the workload on a
//! busy processor. The drop-ins `atomos-init` lays are this module's text as
//! well, which the image carries with their numbers left out: the machine's
//! memory says them, and `atomos-init` fills them in
//! (`atomos_init::layers`), writing no unit's text of its own.

use atomos_config::layers::{
    BASE, BASE_CPU, BASE_MEMORY_TEXT, WORKLOAD, WORKLOAD_CPU, WORKLOAD_MEMORY_TEXT,
};
use atomos_modulekit::module::Error;
use atomos_modulekit::rootfs::Rootfs;
use atomos_unit_file::written::{Part, Unit};

use super::{Carried, DIRECTORY};
use crate::systemfile::SystemFile;

/// The base's slice: its floor is laid over it at every start.
fn base() -> Unit {
    let mut about = Part::new("Unit");
    about
        .directive(
            "Description",
            "The base every layer above stands on: storage, network, keys, the agent",
        )
        .comment("Its floor of memory (MemoryMin=) is this machine's, laid over it by")
        .comment("atomos-init at every start: base.slice.d/50-atomos-memory.conf in /run.");
    let mut slice = Part::new("Slice");
    slice
        .comment("Ten times the workload's share of a busy processor: a base service")
        .comment("kept all of its pace beside a workload that took every processor, and")
        .comment("a third of it at equal shares (measurement 0140).")
        .directive("CPUWeight", BASE_CPU.to_string());
    let mut unit = Unit::new();
    unit.push(about).push(slice);
    unit
}

/// The workload's slice: its bounds of memory and of tasks are laid over it
/// at every start.
fn workload() -> Unit {
    let mut about = Part::new("Unit");
    about
        .directive("Description", "Everything above the base, bounded below it")
        .comment("Its bounds of memory (MemoryHigh=, MemoryMax=, MemorySwapMax=) and")
        .comment("of tasks (TasksMax=) are this machine's, laid over it by atomos-init")
        .comment("at every start: workload.slice.d/50-atomos-memory.conf in /run.");
    let mut slice = Part::new("Slice");
    slice.directive("CPUWeight", WORKLOAD_CPU.to_string());
    let mut unit = Unit::new();
    unit.push(about).push(slice);
    unit
}

/// The base's drop-in, its floor left for `atomos-init` to fill in.
const BASE_MEMORY: Carried<'static> = Carried {
    path: BASE_MEMORY_TEXT,
    because: &[
        "Laid over the base's slice by atomos-init at this start, its number",
        "this machine's: an eighth of its memory, within the floor's least and",
        "its most (decision 0152).",
    ],
    success_restarts: false,
    failure_restarts: false,
    runs_at_most: None,
    bounds: &["MemoryMin"],
};

/// The workload's drop-in, its bounds left for `atomos-init` to fill in.
const WORKLOAD_MEMORY: Carried<'static> = Carried {
    path: WORKLOAD_MEMORY_TEXT,
    because: &[
        "Laid over the workload's slice by atomos-init at this start, its",
        "numbers this machine's: its memory less the base's floor and the room",
        "kept, stopped there and throttled a twentieth below it, and an eighth",
        "of it swapped at the most, and as many tasks as processes of a fork",
        "bomb half of its throttle holds (decision 0152).",
    ],
    success_restarts: false,
    failure_restarts: false,
    runs_at_most: None,
    bounds: &["MemoryHigh", "MemoryMax", "MemorySwapMax", "TasksMax"],
};

/// Where each of the two slices is written, and the text of each one's
/// drop-in.
#[must_use]
pub fn paths() -> [String; 4] {
    let [base, workload] = [BASE, WORKLOAD].map(|slice| format!("{DIRECTORY}/{slice}"));
    [
        base,
        workload,
        BASE_MEMORY_TEXT.to_owned(),
        WORKLOAD_MEMORY_TEXT.to_owned(),
    ]
}

/// Write the two slices into `rootfs`, and the text of the drop-ins
/// `atomos-init` lays over them.
///
/// # Errors
///
/// Where either could not be written, or its text could not say it as it
/// is.
pub fn install(rootfs: &mut Rootfs) -> Result<(), Error> {
    let [base_path, workload_path, ..] = paths();
    for (path, unit, because) in [
        (
            base_path,
            base(),
            "the base's slice, which keeps its floor (0152)",
        ),
        (
            workload_path,
            workload(),
            "the workload's slice, bounded (0152)",
        ),
    ] {
        let contents = super::text_or_refusal(&unit, because)?;
        super::write_unit(
            rootfs,
            &SystemFile {
                path,
                contents,
                because: because.to_owned(),
            },
        )?;
    }
    // Through the one writer of a drop-in atomos-init lays over a unit.
    super::carried(rootfs, &BASE_MEMORY)?;
    super::carried(rootfs, &WORKLOAD_MEMORY)
}

#[cfg(test)]
mod tests {
    use atomos_unit_file::written::Unit;

    use super::{BASE_CPU, BASE_MEMORY, WORKLOAD_CPU, WORKLOAD_MEMORY, base, workload};

    /// The text of the slice `unit`.
    fn said(unit: &Unit) -> String {
        unit.text().expect("a slice says itself")
    }

    #[test]
    fn the_base_is_ahead_on_the_processors_and_neither_slice_holds_a_number_of_tasks() {
        assert!(said(&workload()).ends_with(&format!("\nCPUWeight={WORKLOAD_CPU}\n")));
        assert!(said(&base()).ends_with(&format!("\nCPUWeight={BASE_CPU}\n")));
        for slice in [said(&workload()), said(&base())] {
            assert!(
                !slice.lines().any(|line| line.starts_with("TasksMax")),
                "{slice}"
            );
        }
    }

    #[test]
    fn the_drop_ins_leave_the_machine_s_numbers_out() {
        // The floor the base's, the bounds the workload's, each a setting
        // the unit module writes with no value for atomos-init to give it.
        assert_eq!(BASE_MEMORY.bounds, ["MemoryMin"]);
        assert_eq!(
            WORKLOAD_MEMORY.bounds,
            ["MemoryHigh", "MemoryMax", "MemorySwapMax", "TasksMax"]
        );
    }
}
