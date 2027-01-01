// SPDX-License-Identifier: Apache-2.0

//! `atomos-pod-ports`: the CNI plugin chained last for a cluster member's
//! pods, run by the runtime with no argument, its command and attachment in
//! its environment and its configuration on its standard input; it prints
//! its answer on its standard output and exits 0, or 1 with an error
//! object ([`atomos_pod_ports::plugin::answered`]).

#![forbid(unsafe_code)]

use std::path::Path;
use std::process::ExitCode;

use atomos_pod_ports::directory::Directory;
use atomos_pod_ports::environment::Environment;
use atomos_pod_ports::kernel::Netlink;

#[expect(
    clippy::print_stdout,
    reason = "a CNI plugin answers the runtime that runs it on its standard output, the protocol's own channel (CNI 1.1.0, section 2), never a person"
)]
fn main() -> ExitCode {
    let words: Vec<String> = std::env::args().skip(1).collect();
    if let Some(status) = atomos_version::answered(&words, env!("CARGO_BIN_NAME")) {
        return ExitCode::from(status);
    }
    let answer = atomos_pod_ports::plugin::answered(
        Environment::of_the_process(),
        atomos_pod_ports::plugin::standard_input(),
        Netlink::open,
        &Directory::at(Path::new(atomos_pod_ports_definition::DIRECTORY)),
    );
    print!("{}", answer.output);
    ExitCode::from(answer.status)
}
