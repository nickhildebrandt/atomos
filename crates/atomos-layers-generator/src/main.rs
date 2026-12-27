// SPDX-License-Identifier: Apache-2.0

//! `atomos-layers-generator`: the base's floor of memory and the workload's
//! bounds on this machine, laid over the two slices at every start and
//! every reload, before systemd loads a unit ([`atomos_layers_generator`]).
//!
//! A systemd generator (`systemd.generator(7)`): systemd runs it with the
//! three directories it writes into, and it writes into the first,
//! `/run/systemd/generator`, which systemd reads with every unit's own. It
//! says what it laid into the kernel's log, as systemd's own generators do,
//! or why it laid nothing at the error level, and exits 1, which systemd
//! says too and goes on past: the slices start without their bounds.

#![forbid(unsafe_code)]

use std::path::Path;

use atomos_journal::Priority;
use atomos_journal::kernel_log;

fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if let Some(status) = atomos_version::answered(&arguments, env!("CARGO_BIN_NAME")) {
        std::process::exit(i32::from(status));
    }
    // systemd hands a generator its three directories: the one of a unit's
    // own priority, the early one and the late one.
    let [normal, _, _] = arguments.as_slice() else {
        say(
            Priority::Error,
            &format!(
                "it is systemd's generator, handed three directories, and was given \
                 {arguments:?}: the layers' memory is unbounded"
            ),
        );
        std::process::exit(1);
    };
    let laid = atomos_layers_generator::lay(
        Path::new("/"),
        Path::new(normal),
        atomos_syscall::system::total_memory(),
    );
    let (priority, said, code) = atomos_layers_generator::told(&laid);
    say(priority, &said);
    std::process::exit(code);
}

/// `message` written into the kernel's log at `priority`, where the
/// journal reads it as the generator's: on its standard error where the
/// kernel's log cannot be written to, which systemd reads
/// ([`kernel_log::said`]).
fn say(priority: Priority, message: &str) {
    // Said into the kernel's log or onto the standard error, which systemd
    // reads into the journal too: either way it is said, and nothing more
    // is asked of where.
    let _ = kernel_log::said(
        Path::new(kernel_log::DEVICE),
        env!("CARGO_BIN_NAME"),
        priority,
        message,
    );
}
