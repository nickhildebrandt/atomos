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

use super::{ClientState, ERROR_BYTES, Misnamed, Next, Wrong, subject, told as told_of};
use crate::bounds::{EXHAUSTED, VERSIONS};
use crate::core::{DISPLAY_GET_REGISTRY, DISPLAY_SYNC, WL_REGISTRY_INTERFACE};
use crate::display::tests::IDS;
use crate::registry::{Registry, Unbindable};
use crate::wire::Malformed;
use crate::{ClientId, ObjectId};

/// The words a misread ends a client with, after the request.
const MISREAD: &str = "the compositor read it other than its own table says";

/// The most bytes an interface's name and the name of one of its requests
/// or events take together in any protocol the compositor serves -- 55 for
/// `wp_single_pixel_buffer_manager_v1` and `create_u32_rgba_buffer`, which
/// the tables' test of `atomos-wayland-protocols` holds every interface it
/// compiles to.
const NAMES_BYTES: usize = 55;

/// A client of no display, and its peer's end.
fn client() -> (ClientState<()>, UnixStream) {
    let (theirs, ours) = UnixStream::pair().expect("a socket pair");
    let id = ClientId {
        index: 0,
        serial: 1,
    };
    (
        ClientState::new(Arc::new(theirs), id, Arc::new(()), IDS),
        ours,
    )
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
    for (opcode, made, of) in [
        (DISPLAY_SYNC, false, "wl_display#1.sync"),
        (DISPLAY_GET_REGISTRY, false, "wl_display#1.get_registry"),
        (9, true, "wl_display#1"),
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
        let words = format!("{of}: {MISREAD}");
        assert!(told(client, peer, &words), "{opcode}");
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
    assert!(told(
        client,
        peer,
        &format!("wl_registry#2.bind: {MISREAD}")
    ));
}

/// Verifies: R22.32. Technique: boundary -- each of the server's
/// refusals said of the longest subject any request or event of a served
/// protocol has (an interface and a message of [`NAMES_BYTES`] together, a
/// ten-digit id), every number at its widest, the versions at
/// [`VERSIONS`]; a bind's of the registry's longest, an interface's name of
/// [`NAMES_BYTES`]; the connection's of the display. Oracle: specification
/// (libwayland sends at most 127 bytes of words, `wl_resource_post_error_vargs`;
/// addendum A32-4: every refusal within them, so that none is cut).
#[test]
fn every_refusal_of_the_server_s_stays_within_the_words_the_wire_carries() {
    let interface = "i".repeat(NAMES_BYTES / 2);
    let message = "m".repeat(NAMES_BYTES - NAMES_BYTES / 2);
    let longest = subject(Some(&interface), u32::MAX, Some(&message));
    let display = subject(Some("wl_display"), 1, None);
    let bind = subject(Some("wl_registry"), u32::MAX, Some("bind"));
    let named: &'static str = "n".repeat(NAMES_BYTES).leak();
    let widest = u32::MAX;
    let wrongs = [
        Wrong::NoObject,
        Wrong::NoRequest(u16::MAX),
        Wrong::Newer {
            since: VERSIONS,
            version: VERSIONS - 1,
        },
        Wrong::Misread,
        Wrong::OtherData,
        Wrong::BadArgument,
        Wrong::EventTooLong,
        Wrong::Unduplicated,
    ];
    let malformations = [
        Malformed::Short,
        Malformed::Unaligned,
        Malformed::DescriptorExpected,
        Malformed::Unterminated,
        Malformed::InnerNul,
        Malformed::Null,
        Malformed::TooLong,
    ];
    let unbindable = [
        Unbindable::Unknown { name: widest },
        Unbindable::Interface {
            name: widest,
            has: named,
        },
        Unbindable::NoVersion,
        Unbindable::Version {
            name: widest,
            has: VERSIONS,
            wanted: widest,
        },
    ];
    let mut said: Vec<String> = wrongs
        .iter()
        .map(|wrong| told_of(&longest, wrong))
        .collect();
    said.extend(
        malformations
            .iter()
            .map(|malformed| told_of(&longest, &malformed.said())),
    );
    said.extend(
        [
            Misnamed::Absent(widest),
            Misnamed::Other(widest),
            Misnamed::NewId(widest),
            Misnamed::PastBound(widest),
        ]
        .iter()
        .map(|misnamed| told_of(&longest, misnamed)),
    );
    said.extend(
        unbindable
            .iter()
            .map(|unbindable| told_of(&bind, &unbindable.to_string())),
    );
    said.push(told_of(&display, &Wrong::Truncated));
    said.push(told_of(&display, &EXHAUSTED));
    said.push(told_of(&display, &Wrong::ServerIds));
    for words in said {
        assert!(words.len() <= ERROR_BYTES, "{} bytes: {words}", words.len());
    }
}
