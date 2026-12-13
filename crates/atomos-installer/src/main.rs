// SPDX-License-Identifier: Apache-2.0

//! The program that binds a machine to its hardware.
//!
//! An image describes a *system*. It does not describe which socket, which disk
//! or which machine — those are hardware, and hardware is assigned against the
//! machine in front of you (`Q-034`). This is the one place that assignment
//! happens, and `atomos-settings` is the file it writes.
//!
//! Three jobs that are not the same job, cut into steps in
//! [the installer](../../../docs/planning/the-installer.md): **install** binds
//! everything from nothing, **update** binds nothing and must stay that way,
//! and **reconfigure** binds some of it again, deliberately and never by
//! accident.
//!
//! It is its own crate rather than part of the settings it writes, because a
//! terminal interface in the same crate as a file format is a crate nobody can
//! test (§5, `Q-054`).
//!
//! **Everything it does, it proves.** §7: a binding is a claim about hardware,
//! and the installer confirms each one live — the network comes up and carries
//! traffic, the disks are the disks it thinks they are — before it says it is
//! done. A binding it cannot confirm it refuses rather than records.
//!
//! **And everything it does is possible without it.** The same work has to be
//! doable through `atomos` with a settings file and no terminal at all, so that
//! an agent can test all of it and a person can flash a stick from a script.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

fn main() -> std::process::ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if atomos_version::asked(&arguments) {
        atomos_output::answer(&format!(
            "{}\n",
            atomos_version::Identity::of(env!("CARGO_BIN_NAME"))
        ));
        return std::process::ExitCode::SUCCESS;
    }
    atomos_output::Output::new(false).error(
        "atomos-installer is not built yet. It will write the settings file a machine keeps",
    );
    std::process::ExitCode::FAILURE
}
