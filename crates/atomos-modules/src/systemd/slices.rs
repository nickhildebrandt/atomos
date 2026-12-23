// SPDX-License-Identifier: Apache-2.0

//! The layers' two slices (decision 0152), written as the unit module writes
//! every unit: `base.slice`, whose floor of memory `atomos-init` lays over
//! it at every start, and `workload.slice`, bounded in its processes, whose
//! bounds of memory `atomos-init` lays over it too; the base ahead of the
//! workload on a busy processor. The drop-ins `atomos-init` lays are this
//! module's text as well, which the image carries with their numbers left
//! out: the machine's memory says them, and `atomos-init` fills them in
//! (`atomos_init::layers`), writing no unit's text of its own.

use atomos_config::layers::{
    BASE, BASE_CPU, BASE_MEMORY_TEXT, WORKLOAD, WORKLOAD_CPU, WORKLOAD_MEMORY_TEXT,
};
use atomos_modulekit::module::Error;
use atomos_modulekit::rootfs::Rootfs;

use super::{Carried, DIRECTORY};
use crate::systemfile::SystemFile;

/// The share of the machine's processes and threads the workload may hold
/// together, of the most the kernel allows (`TasksMax=` as a percentage,
/// which systemd takes of the lesser of `kernel.pid_max` and
/// `kernel.threads-max`): what is left is the base's, and the agent's way in.
pub const WORKLOAD_TASKS: u8 = 80;

/// The base's slice: its floor is laid over it at every start.
fn base() -> String {
    format!(
        "[Unit]\n\
     Description=The base every layer above stands on: storage, network, keys, the agent\n\
     # Its floor of memory (MemoryMin=) is this machine's, laid over it by\n\
     # atomos-init at every start: base.slice.d/50-atomos-memory.conf in /run.\n\
     \n\
     [Slice]\n\
     # Ten times the workload's share of a busy processor: a base service\n\
     # kept all of its pace beside a workload that took every processor, and\n\
     # a third of it at equal shares (measurement 0140).\n\
     CPUWeight={BASE_CPU}\n"
    )
}

/// The workload's slice: its bounds of memory are laid over it at every
/// start.
fn workload() -> String {
    format!(
        "[Unit]\n\
         Description=Everything above the base, bounded below it\n\
         # Its bounds of memory (MemoryHigh=, MemoryMax=, MemorySwapMax=) are\n\
         # this machine's, laid over it by atomos-init at every start:\n\
         # workload.slice.d/50-atomos-memory.conf in /run.\n\
         \n\
         [Slice]\n\
         TasksMax={WORKLOAD_TASKS}%\n\
         CPUWeight={WORKLOAD_CPU}\n"
    )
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
    memory: &["MemoryMin"],
};

/// The workload's drop-in, its bounds left for `atomos-init` to fill in.
const WORKLOAD_MEMORY: Carried<'static> = Carried {
    path: WORKLOAD_MEMORY_TEXT,
    because: &[
        "Laid over the workload's slice by atomos-init at this start, its",
        "numbers this machine's: its memory less the base's floor and the room",
        "kept, stopped there and throttled a twentieth below it, and an eighth",
        "of it swapped at the most (decision 0152).",
    ],
    success_restarts: false,
    failure_restarts: false,
    runs_at_most: None,
    memory: &["MemoryHigh", "MemoryMax", "MemorySwapMax"],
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
/// Where either could not be written.
pub fn install(rootfs: &mut Rootfs) -> Result<(), Error> {
    let [base_path, workload_path, ..] = paths();
    for (path, contents, because) in [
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
    use super::{
        BASE_CPU, BASE_MEMORY, WORKLOAD_CPU, WORKLOAD_MEMORY, WORKLOAD_TASKS, base, workload,
    };

    #[test]
    fn the_workload_is_bounded_in_tasks_and_the_base_is_ahead_on_the_processors() {
        assert!(workload().contains(&format!("\nTasksMax={WORKLOAD_TASKS}%\n")));
        assert!(workload().ends_with(&format!("\nCPUWeight={WORKLOAD_CPU}\n")));
        assert!(base().ends_with(&format!("\nCPUWeight={BASE_CPU}\n")));
        assert!(!base().contains("TasksMax"));
    }

    #[test]
    fn the_drop_ins_leave_the_machine_s_numbers_out() {
        // The floor the base's, the bounds the workload's, each a setting
        // the unit module writes with no value for atomos-init to give it.
        assert_eq!(BASE_MEMORY.memory, ["MemoryMin"]);
        assert_eq!(
            WORKLOAD_MEMORY.memory,
            ["MemoryHigh", "MemoryMax", "MemorySwapMax"]
        );
    }
}
