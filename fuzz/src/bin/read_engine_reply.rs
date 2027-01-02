// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-NET-810. Technique: property. Oracle: invariant.
//!
//! What a link's engine answers the reconciler (roadmap M21.6; §7: every
//! parser boundary): a connection's bytes, its messages apart by NUL, each
//! a Varlink message, and each reply read by
//! `atomos_network_manager::hosting::reply::read` -- the one place a
//! compromised engine meets the privileged process.
//!
//! What reads holds to every bound the engine itself keeps: at most
//! `MOST_FACTS` facts; a neighbour's key of interface words and 1 to 255
//! octets in lower-case hexadecimal; its shown forms of 1 to 510 bytes and
//! no line; its texts of 0 to 255 bytes with no control character but a
//! tab or a line's end; its time to live 1 second at least; its
//! capabilities each once; and no more management addresses than a frame
//! holds. A line's fact is one the engine's own writer writes again into
//! what was read (`engine::sessions`, its bounds that writer's). A reply
//! refused is said, its reason of 1 to `LONGEST_REASON` bytes and no
//! control character.
//!
//! Checksums: none.

use std::collections::BTreeSet;

use atomos_network_manager::engine::lldp::MOST_MANAGEMENT_ADDRESSES;
use atomos_network_manager::engine::sessions;
use atomos_network_manager::hosting::reply::{
    Broken, LONGEST_REASON, LONGEST_SHOWN, MOST_FACTS, NeighbourKey, Told, read,
};
use atomos_varlink::message::{self, Message};

/// A key's bounds.
fn keyed(key: &NeighbourKey) {
    for identifier in [&key.chassis_identifier, &key.port_identifier] {
        assert!((2..=LONGEST_SHOWN).contains(&identifier.len()));
        assert_eq!(identifier.len() % 2, 0);
        assert!(
            identifier
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        );
    }
    assert!(!key.chassis_subtype.is_empty() && !key.port_subtype.is_empty());
}

/// One run: each message of the input read.
fn exercise(data: &[u8]) {
    for piece in data.split(|byte| *byte == 0) {
        let Ok(Message::Reply(reply)) = message::read(piece) else {
            continue;
        };
        let told = match read(&reply) {
            Ok(told) => told,
            Err(broken) => {
                if let Broken::Refused { reason } = &broken {
                    assert!((1..=LONGEST_REASON).contains(&reason.len()));
                    assert!(!reason.chars().any(char::is_control));
                }
                assert!(!broken.to_string().is_empty());
                continue;
            }
        };
        assert!(told.len() <= MOST_FACTS);
        for fact in &told {
            let neighbour = match fact {
                Told::Gone(key) => {
                    keyed(key);
                    continue;
                }
                Told::Present(neighbour) => neighbour,
                Told::Line(fact) => {
                    assert_eq!(sessions::read(&sessions::write(fact)).as_ref(), Ok(fact));
                    continue;
                }
            };
            keyed(&neighbour.key);
            for shown in [&neighbour.chassis, &neighbour.port]
                .into_iter()
                .chain(&neighbour.management_addresses)
            {
                assert!((1..=LONGEST_SHOWN).contains(&shown.len()));
                assert!(!shown.chars().any(char::is_control));
            }
            for text in [
                &neighbour.port_description,
                &neighbour.system_name,
                &neighbour.system_description,
            ]
            .into_iter()
            .flatten()
            {
                assert!(text.len() <= 255);
                assert!(text.chars().all(|character| {
                    !character.is_control() || matches!(character, '\t' | '\n' | '\r')
                }));
            }
            assert!(neighbour.time_to_live >= 1);
            if let Some(capabilities) = &neighbour.capabilities {
                let distinct: BTreeSet<&String> = capabilities.iter().collect();
                assert_eq!(distinct.len(), capabilities.len());
            }
            assert!(neighbour.management_addresses.len() <= MOST_MANAGEMENT_ADDRESSES);
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
