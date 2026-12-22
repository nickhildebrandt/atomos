// SPDX-License-Identifier: Apache-2.0

//! `atomos-ingress`: the XDP ingress program's own, which its units start
//! as `load` and `unload`, `attach` and `detach` ([`atomos_ingress::program`]),
//! `clients` ([`atomos_ingress::clients`]), and `assess`
//! ([`atomos_ingress::assessment`]).

#![forbid(unsafe_code)]

use atomos_ingress::program::{self, Context};
use atomos_ingress::xdp::loader::Pinned;

#[expect(
    clippy::print_stdout,
    reason = "a program inside an image answers the unit that runs it on its standard streams -- its version -- never a person (CONTRIBUTING.md §6b)"
)]
fn main() -> std::process::ExitCode {
    // It ends when its work is done, often right after its last line:
    // journald learns a datagram's unit from its sender's /proc, which an
    // ended process no longer has, and a stream's as it is opened (decision
    // 0256).
    let _ = atomos_journal::keep_the_stream();
    // Which atomos made it, its one argument `--version` (decision 0068).
    let words: Vec<String> = std::env::args().skip(1).collect();
    if atomos_version::asked(&words) {
        println!("{}", atomos_version::Identity::of(env!("CARGO_BIN_NAME")));
        return std::process::ExitCode::SUCCESS;
    }
    let journal = &mut atomos_journal::Process;
    let context = Context::of_the_machine();
    let pinned = &mut Pinned::at(&context.pins);
    std::process::ExitCode::from(match words.split_first() {
        Some((first, rest)) if first == "assess" => atomos_ingress::assessment::run(
            rest,
            &context,
            (pinned, atomos_ingress::assessment::PATIENCE),
            journal,
        ),
        Some((first, rest)) if first == "clients" => {
            let supervisor = &mut atomos_journal::notify::Systemd::of_the_process();
            atomos_ingress::clients::serve(rest, &context, (pinned, supervisor), journal, None)
        }
        _ => program::run(&words, &context, pinned, journal),
    })
}
