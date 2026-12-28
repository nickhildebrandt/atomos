// SPDX-License-Identifier: Apache-2.0

//! `atomos-disk-self-test short|extended`: the self-test of each disk
//! atomos holds whole, and of no other, which its timers run on their
//! schedule (roadmap M7.92); what it did said in the journal, and 1 where a
//! disk said its last self-test failed ([`atomos_disk_self_test`]).

#![forbid(unsafe_code)]

use atomos_disk_self_test::{self as self_test, Commands};
use atomos_journal::notify::{Systemd, last_words};

fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if let Some(status) = atomos_version::answered(&arguments, env!("CARGO_BIN_NAME")) {
        std::process::exit(i32::from(status));
    }
    let places = atomos_pool_members::Places::this();
    // Its whole work is its last words, as it ends right after: each line
    // goes by its stream, which keeps its unit (decision 0256 §1); its
    // journal alone hears the stop, which no service manager waits for.
    let code = last_words(&mut Systemd::default(), || {
        self_test::run(
            &arguments,
            &|| atomos_pool_members::held::found(&places),
            &mut |held| {
                self_test::opened(&places.dev, held).map(|disk| Box::new(disk) as Box<dyn Commands>)
            },
            &mut atomos_journal::Process,
        )
    });
    std::process::exit(code);
}
