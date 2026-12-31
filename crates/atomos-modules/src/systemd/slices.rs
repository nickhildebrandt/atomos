// SPDX-License-Identifier: Apache-2.0

//! The layers' two slices (decision 0152), written as the unit module writes
//! every unit: `base.slice`, whose floor of memory `atomos-layers-generator`
//! lays over it at every start, and `workload.slice`, whose bounds of memory
//! and of tasks the generator lays over it too; the base ahead of the
//! workload on a busy processor, and the service manager's scope,
//! `init.scope`, beside the base there, by a drop-in over it. The drop-ins
//! the generator lays are this module's text as well, which the image
//! carries with their numbers left out: the machine's memory says them, and
//! the generator fills them in (`atomos_layer_memory`), writing no
//! unit's text of its own.

use atomos_config::layers::{BASE_CPU, MANAGER, MANAGER_CPU, WORKLOAD_CPU};
use atomos_layer_memory::{
    BASE, BASE_MEMORY_TEXT, OWN_MEMORY_TEXT, WORKLOAD, WORKLOAD_MEMORY_TEXT,
};
use atomos_modulekit::module::Error;
use atomos_modulekit::rootfs::Rootfs;
use atomos_unit_file::written::{Part, Unit};

use super::{Carried, DIRECTORY};
use crate::systemfile::{self, SystemFile};

/// The base's slice: its floor is laid over it at every start.
fn base() -> Unit {
    let mut about = Part::new("Unit");
    about
        .directive(
            "Description",
            "The base every layer above stands on: storage, network, keys, the agent",
        )
        .comment("Its floor of memory (MemoryMin=) is this machine's, laid over it by")
        .comment("atomos-layers-generator at every start: base.slice.d/50-atomos-memory.conf")
        .comment("in /run/systemd/generator.");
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
        .comment("of tasks (TasksMax=) are this machine's, laid over it by")
        .comment("atomos-layers-generator at every start:")
        .comment("workload.slice.d/50-atomos-memory.conf in /run/systemd/generator.");
    let mut slice = Part::new("Slice");
    slice.directive("CPUWeight", WORKLOAD_CPU.to_string());
    let mut unit = Unit::new();
    unit.push(about).push(slice);
    unit
}

/// The service manager's drop-in: PID 1's share of a busy processor, the
/// base's.
fn manager() -> Unit {
    let mut unit = Unit::new();
    unit.opening("Every unit's start goes through PID 1, and a fork bomb above leaves it");
    unit.opening("every orphan to reap: at systemd's default share, beside the");
    unit.opening("workload's, the base's starts waited for PID 1 (measurement 0491).");
    let mut scope = Part::new("Scope");
    scope.directive("CPUWeight", MANAGER_CPU.to_string());
    unit.push(scope);
    unit
}

/// The base's drop-in, its floor left for `atomos-layers-generator` to fill
/// in.
const BASE_MEMORY: Carried<'static> = Carried {
    path: BASE_MEMORY_TEXT,
    because: &[
        "Laid over the base's slice by atomos-layers-generator at every start,",
        "its number this machine's: an eighth of its memory, within the floor's",
        "least and its most (decision 0152).",
    ],
    success_restarts: false,
    failure_restarts: false,
    runs_at_most: None,
    bounds: &["MemoryMin"],
};

/// The workload's drop-in, its bounds left for `atomos-layers-generator` to
/// fill in.
const WORKLOAD_MEMORY: Carried<'static> = Carried {
    path: WORKLOAD_MEMORY_TEXT,
    because: &[
        "Laid over the workload's slice by atomos-layers-generator at every",
        "start, its numbers this machine's: its memory less the greater of what",
        "the base's floor, the room and the other slices keep and what the",
        "machine holds of its own, and less its swap, stopped there and",
        "throttled a twentieth below it, and an eighth of it swapped at the",
        "most, and as many tasks as processes of a fork bomb half of its",
        "throttle holds (decision 0152).",
    ],
    success_restarts: false,
    failure_restarts: false,
    runs_at_most: None,
    bounds: &["MemoryHigh", "MemoryMax", "MemorySwapMax", "TasksMax"],
};

/// Where each of the two slices is written, the service manager's drop-in,
/// the text of each slice's drop-in, and what the machine holds of its own.
#[must_use]
pub fn paths() -> [String; 6] {
    let [base, workload] = [BASE, WORKLOAD].map(|slice| format!("{DIRECTORY}/{slice}"));
    [
        base,
        workload,
        format!("{DIRECTORY}/{MANAGER}.d/50-atomos-cpu.conf"),
        BASE_MEMORY_TEXT.to_owned(),
        WORKLOAD_MEMORY_TEXT.to_owned(),
        OWN_MEMORY_TEXT.to_owned(),
    ]
}

/// Write the two slices into `rootfs`, the service manager's drop-in, the
/// text of the drop-ins `atomos-layers-generator` lays over the slices, and
/// `own`, what the machine holds of its own as the image carries it
/// (`atomos_layer_memory::Own::text`), which the generator reckons the
/// workload's bound by.
///
/// # Errors
///
/// Where any could not be written, or its text could not say it as it
/// is.
pub fn install(rootfs: &mut Rootfs, own: &str) -> Result<(), Error> {
    let [base_path, workload_path, manager_path, ..] = paths();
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
        (
            manager_path,
            manager(),
            "the service manager's share of a busy processor, the base's (0152)",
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
    // Through the one writer of a drop-in the generator lays over a unit.
    super::carried(rootfs, &BASE_MEMORY)?;
    super::carried(rootfs, &WORKLOAD_MEMORY)?;
    systemfile::install(
        rootfs,
        &SystemFile {
            path: OWN_MEMORY_TEXT.to_owned(),
            contents: own.to_owned(),
            because: "what this image's own services, its system and its kernel hold of a \
                      machine's memory while it runs, by which the layers' generator bounds \
                      the workload (decision 0152 §5; measurements 0240 and 0458)"
                .to_owned(),
        },
    )
}

#[cfg(test)]
mod tests {
    use atomos_unit_file::written::Unit;

    use super::{
        BASE_CPU, BASE_MEMORY, MANAGER_CPU, WORKLOAD_CPU, WORKLOAD_MEMORY, base, manager, paths,
        workload,
    };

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

    /// Verifies: REQ-BOOT-227. Technique: partition. Oracle: specification.
    #[test]
    fn the_service_manager_stands_beside_the_base_on_the_processors() {
        // PID 1's scope, by a drop-in over the scope systemd makes: its
        // weight the base's, ten times the workload's.
        assert_eq!(MANAGER_CPU, BASE_CPU);
        assert!(said(&manager()).ends_with(&format!("\n[Scope]\nCPUWeight={BASE_CPU}\n")));
        let [_, _, laid, ..] = paths();
        assert_eq!(laid, "/etc/systemd/system/init.scope.d/50-atomos-cpu.conf");
    }

    #[test]
    fn the_drop_ins_leave_the_machine_s_numbers_out() {
        // The floor the base's, the bounds the workload's, each a setting
        // the unit module writes with no value for the generator to give it.
        assert_eq!(BASE_MEMORY.bounds, ["MemoryMin"]);
        assert_eq!(
            WORKLOAD_MEMORY.bounds,
            ["MemoryHigh", "MemoryMax", "MemorySwapMax", "TasksMax"]
        );
    }
}
