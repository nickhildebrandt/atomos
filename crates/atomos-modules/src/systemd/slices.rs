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
    self, BASE, BASE_CPU, BASE_MEMORY_TEXT, WORKLOAD, WORKLOAD_CPU, WORKLOAD_MEMORY_TEXT,
};
use atomos_modulekit::module::Error;
use atomos_modulekit::rootfs::Rootfs;

use super::DIRECTORY;
use crate::systemfile::{self, SystemFile};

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
fn base_memory() -> &'static str {
    "# Laid over the base's slice by atomos-init at this start, its number\n\
     # this machine's: an eighth of its memory, within the floor's least and\n\
     # its most (decision 0152).\n\
     [Slice]\n\
     MemoryMin=\n"
}

/// The workload's drop-in, its bounds left for `atomos-init` to fill in.
fn workload_memory() -> &'static str {
    "# Laid over the workload's slice by atomos-init at this start, its\n\
     # numbers this machine's: its memory less the base's floor and the room\n\
     # kept, stopped there and throttled a twentieth below it, and an eighth\n\
     # of it swapped at the most (decision 0152).\n\
     [Slice]\n\
     MemoryHigh=\n\
     MemoryMax=\n\
     MemorySwapMax=\n"
}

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
    let [
        base_path,
        workload_path,
        base_memory_path,
        workload_memory_path,
    ] = paths();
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
        (
            base_memory_path,
            base_memory().to_owned(),
            "the base's floor, which atomos-init fills in (0152)",
        ),
        (
            workload_memory_path,
            workload_memory().to_owned(),
            "the workload's bounds, which atomos-init fills in (0152)",
        ),
    ] {
        systemfile::install(
            rootfs,
            &SystemFile {
                path,
                contents,
                because: because.to_owned(),
            },
        )?;
    }
    Ok(())
}

/// The line that places the service `name` the unit module writes in its
/// layer's slice.
pub(super) fn placing(name: &str) -> String {
    layers::placing(&format!("{name}.service"))
}

/// The drop-in, without its directory, that places a package's unit in its
/// layer's slice.
pub const PLACED: &str = "40-atomos-layer.conf";

/// Place a service a package ships, which a module runs as the package wrote
/// it -- neither written by atomos nor confined by [`super::harden`], each of
/// which says the slice itself -- in its layer's slice, in a drop-in of this
/// project's own.
///
/// # Errors
///
/// Where the drop-in could not be written.
pub fn place(rootfs: &mut Rootfs, unit: &str) -> Result<(), Error> {
    systemfile::install(
        rootfs,
        &SystemFile {
            path: format!("{DIRECTORY}/{unit}.d/{PLACED}"),
            contents: format!(
                "# The layer this service stands in (decision 0152): a package's unit,\n\
                 # run as the package wrote it, placed as every unit of atomos's is.\n\
                 [Service]\n{}\n",
                layers::placing(unit)
            ),
            because: format!("the layer {unit} stands in (0152)"),
        },
    )
}

#[cfg(test)]
mod tests {
    use super::{
        BASE_CPU, WORKLOAD_CPU, WORKLOAD_TASKS, base, base_memory, workload, workload_memory,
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
        // The floor the base's, the bounds the workload's, each a directive
        // with no value for atomos-init to give it.
        assert!(base_memory().ends_with("\n[Slice]\nMemoryMin=\n"));
        assert!(
            workload_memory().ends_with("\n[Slice]\nMemoryHigh=\nMemoryMax=\nMemorySwapMax=\n")
        );
    }
}
