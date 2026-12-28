// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! A client's requests as the server reads them against its own tables: a
//! request read other than its table says is the server's fault, never the
//! client's, and ends the client with `implementation`.

#![cfg(test)]

use std::io::Read as _;
use std::os::unix::net::UnixStream;
use std::sync::Arc;

use wayland_backend::protocol::Argument;

use super::{ClientState, Next};
use crate::core::{DISPLAY_GET_REGISTRY, DISPLAY_SYNC, WL_REGISTRY_INTERFACE};
use crate::registry::Registry;
use crate::{ClientId, ObjectId};

/// The words a misread ends a client with.
const MISREAD: &str = "the compositor read a request other than its own table says";

/// A client of no display, and its peer's end.
fn client() -> (ClientState<()>, UnixStream) {
    let (theirs, ours) = UnixStream::pair().expect("a socket pair");
    let id = ClientId {
        index: 0,
        serial: 1,
    };
    (ClientState::new(theirs, id, Arc::new(())), ours)
}

/// An object of `client`'s at `protocol_id`, of `wl_registry`.
fn registry(client: &ClientState<()>, protocol_id: u32) -> ObjectId {
    ObjectId {
        protocol_id,
        serial: 1,
        client: client.id.clone(),
        interface: &WL_REGISTRY_INTERFACE,
    }
}

/// Whether the peer was told `words`, read to the connection's end.
fn told(client: ClientState<()>, mut peer: UnixStream, words: &str) -> bool {
    drop(client);
    let mut said = Vec::new();
    peer.read_to_end(&mut said).expect("read to its end");
    said.windows(words.len())
        .any(|window| window == words.as_bytes())
}

/// Verifies: R22.32. Technique: error guessing. Oracle: specification.
#[test]
fn a_display_request_read_without_its_new_id_or_of_no_opcode_of_its_own_ends_its_client() {
    for (opcode, made) in [
        (DISPLAY_SYNC, false),
        (DISPLAY_GET_REGISTRY, false),
        (9, true),
    ] {
        let (mut client, peer) = client();
        let mut globals = Registry::<()>::new();
        let created: Vec<ObjectId> = if made {
            vec![registry(&client, 2)]
        } else {
            Vec::new()
        };
        assert!(
            matches!(
                client.display_request(opcode, &created, &mut globals),
                Next::Ended
            ),
            "{opcode}"
        );
        assert!(told(client, peer, MISREAD), "{opcode}");
    }
}

/// Verifies: R22.32. Technique: error guessing. Oracle: specification.
#[test]
fn a_bind_read_without_its_four_arguments_ends_its_client() {
    let (mut client, peer) = client();
    let globals = Registry::<()>::new();
    let object = registry(&client, 2);
    let arguments = [Argument::Uint(1)].into_iter().collect();
    assert!(matches!(
        client.bind(&object, arguments, &globals),
        Next::Ended
    ));
    assert!(told(client, peer, MISREAD));
}
