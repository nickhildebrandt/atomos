// SPDX-License-Identifier: Apache-2.0

//! What reaches the keyring on the socket the atomos Network Manager asks
//! for a network's secret at (§7: every parser boundary; roadmap M21.25,
//! REQ-VAULT-138): a connection's bytes, its messages apart by NUL, each
//! read by `atomos_keyring::networks::read` -- what the one process that
//! holds the machine's vault open reads before it answers.
//!
//! What reads is a request for one network by a name of the plan's form,
//! or a call of the service interface; and the call written again reads as
//! the same request.
//!
//! Checksums: none.

use atomos_keyring::networks::{Request, read};
use atomos_network_plan::InterfaceName;
use atomos_varlink::message::{self, Message};

/// One run: each message of the input read.
fn exercise(data: &[u8]) {
    for piece in data.split(|byte| *byte == 0) {
        let Ok(request) = read(piece) else {
            continue;
        };
        let Ok(Message::Call(call)) = message::read(piece) else {
            panic!("a request read is a Varlink call");
        };
        assert!(!call.more && !call.oneway && !call.upgrade);
        if let Request::Secret(network) = &request {
            assert_eq!(
                InterfaceName::try_from(network.to_string()).as_ref(),
                Ok(network),
                "a network's name of the plan's form"
            );
        }
        assert_eq!(read(&call.json()).ok().as_ref(), Some(&request));
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
