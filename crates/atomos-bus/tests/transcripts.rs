// SPDX-License-Identifier: Apache-2.0

//! The transcripts of real clients -- sd-bus, GDBus and libdbus, recorded
//! by `tests/clients.rs` -- replayed into a broker of no socket: what the
//! bus writes back is, byte for byte, what it wrote them. A change of the
//! broker that changes a byte a real client reads shows here, without the
//! programs.

mod common;

use common::transcript::{Transcript, golden};

/// Every transcript kept.
const KEPT: [&str; 5] = [
    "busctl-list-names",
    "busctl-request-name",
    "gdbus-get-id",
    "dbus-send-get-name-owner",
    "dbus-send-introspect",
];

#[test]
fn every_client_s_transcript_is_written_back_byte_for_byte() {
    for name in KEPT {
        let path = golden(name);
        let text = std::fs::read_to_string(&path).unwrap_or_else(|error| {
            panic!(
                "{} is not there: an oracle writes it with ATOMOS_BLESS=1: {}",
                path.display(),
                atomos_error::said(&error)
            )
        });
        let transcript = Transcript::read(&text);
        assert!(!transcript.client.is_empty(), "{name}");
        assert_eq!(
            atomos_hexadecimal::encode(transcript.replayed()),
            atomos_hexadecimal::encode(&transcript.bus),
            "{name}: {}",
            transcript.shows
        );
        // Read and written again, a transcript is its text.
        assert_eq!(transcript.write(), text, "{name}");
    }
}

#[test]
fn the_files_kept_are_the_transcripts_named() {
    let mut found: Vec<String> = std::fs::read_dir(golden("x").parent().expect("a directory"))
        .expect("the transcripts")
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .to_string_lossy()
                .trim_end_matches(".txt")
                .to_owned()
        })
        .collect();
    found.sort_unstable();
    let mut named = KEPT.map(str::to_owned).to_vec();
    named.sort_unstable();
    assert_eq!(found, named);
}
