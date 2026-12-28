// SPDX-License-Identifier: Apache-2.0

//! `grant-device`'s calls on the machine it runs in: the device node's
//! numbers, the process's control group, and the program loaded and
//! attached to that group through atomos-syscall's bpf(2), as runc's
//! `LoadAttachCgroupDeviceFilter` attaches it. Only root on a running
//! machine may load and attach a device program; what decides is
//! [`super`]'s.

use std::os::fd::AsFd as _;
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};

use atomos_syscall::bpf::{self, ATTACH_TYPE_CGROUP_DEVICE, PROG_TYPE_CGROUP_DEVICE, Program};
use atomos_syscall::fs::{major, minor};

use super::{ALLOWED, Kind, Rule};

/// Where the unified hierarchy is mounted.
const HIERARCHY: &str = "/sys/fs/cgroup";

/// `grant-device`: the device node granted to the control group of the
/// process, as `virt-handler` grants it ([module](super)), and what it
/// found and did said on its standard output.
#[expect(
    clippy::print_stdout,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
pub(crate) fn grant(arguments: &[String]) -> Result<(), String> {
    let asked = super::asked(arguments)?;
    let found = std::fs::metadata(asked.node).map_err(|why| format!("{}: {why}", asked.node))?;
    let granted = Rule {
        kind: Kind::of(
            asked.node,
            found.file_type().is_block_device(),
            found.file_type().is_char_device(),
        )?,
        major: Some(major(found.rdev())),
        minor: Some(minor(found.rdev())),
        access: super::EVERY,
    };
    let group = group(asked.pid)?;
    let rules: Vec<Rule> = ALLOWED.into_iter().chain([granted]).collect();
    let instructions = super::program(&rules)?;
    let done = attach(&group, &instructions)?;
    println!("granted {granted} to {group}: {done}");
    Ok(())
}

/// The control group the process `pid` is in, from `/proc/<pid>/cgroup`.
fn group(pid: u32) -> Result<String, String> {
    let file = format!("/proc/{pid}/cgroup");
    let cgroup = std::fs::read_to_string(&file).map_err(|why| format!("{file}: {why}"))?;
    super::group_of(&cgroup).map(str::to_owned)
}

/// The program of `instructions` loaded and attached to `group` in the
/// place of the one program there, as runc attaches it; what it found and
/// did, said.
fn attach(group: &str, instructions: &[u64]) -> Result<String, String> {
    let directory = format!("{HIERARCHY}{group}");
    let opened = std::fs::File::open(&directory).map_err(|why| format!("{directory}: {why}"))?;
    let asked = || {
        bpf::attached(opened.as_fd(), ATTACH_TYPE_CGROUP_DEVICE)
            .map_err(|why| format!("the device programs of {directory}: {why}"))
    };
    let there = asked()?;
    let one = super::the_one(&there)?;
    let replaced = Program::by_id(one)
        .map_err(|why| format!("the program {one}: {why}"))?
        .ok_or_else(|| format!("the program {one} was gone before it was asked"))?;
    let mut log = vec![0_u8; 1 << 16];
    let program = Program::load(
        &bpf::ProgramDefinition {
            kind: PROG_TYPE_CGROUP_DEVICE,
            name: "atomos_granted",
            attach: ATTACH_TYPE_CGROUP_DEVICE,
            license: c"Apache-2.0",
        },
        instructions,
        (&mut log, 1),
    )
    .map_err(|why| super::refused(why, &log))?;
    program
        .attach_in_place_of(opened.as_fd(), ATTACH_TYPE_CGROUP_DEVICE, &replaced)
        .map_err(|why| format!("attaching in the place of {one}: {why}"))?;
    let now = asked()?;
    Ok(format!("replaced the program {one}; now {now:?}"))
}
