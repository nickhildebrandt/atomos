// SPDX-License-Identifier: Apache-2.0

//! `atomos-disk-self-test short|extended`: the self-test of each disk
//! atomos holds whole, and of no other, which its timers run on their
//! schedule (roadmap M7.92); what it did said in the journal, and 1 where a
//! disk said its last self-test failed ([`atomos_disk_self_test`]).

#![forbid(unsafe_code)]

use atomos_disk_self_test::{self as self_test, Commands};

fn main() {
    // It ends when its work is done, often right after its last line:
    // journald learns a datagram's unit from its sender's /proc, which an
    // ended process no longer has, and a stream's as it is opened (decision
    // 0256).
    let _ = atomos_journal::keep_the_stream();
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if let Some(status) = atomos_version::answered(&arguments, env!("CARGO_BIN_NAME")) {
        std::process::exit(i32::from(status));
    }
    let places = atomos_pool_members::Places::this();
    let code = self_test::run(
        &arguments,
        &|| atomos_pool_members::held::found(&places),
        &mut |held| {
            self_test::opened(&places.dev, held).map(|disk| Box::new(disk) as Box<dyn Commands>)
        },
        &mut atomos_journal::Process,
    );
    std::process::exit(code);
}
