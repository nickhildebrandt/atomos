// SPDX-License-Identifier: Apache-2.0

//! A source the played sound server lists described with bytes that are no
//! UTF-8: a virtual source of any program of the session that describes it
//! so, or the monitor of such a sink, which carries the sink's description.
//! `PipeWire` 1.4.2's `PulseAudio` server lists such a description as the
//! bytes it was given, in the lists of both directions (the norms round 26,
//! finding 1, measured).
//!
//! A test lays such sources out in [`Graph::unreadable`], and adds and takes
//! them away at run time by [`Sound::change`](super::server::Sound::change),
//! each change told to the client as an event. Each is listed after the
//! graph's inputs, its description its own after the byte [`BYTE`].

use super::server::{Graph, Written, described};

/// The byte each such description starts with: 0xff, which no UTF-8 string
/// holds.
pub const BYTE: u8 = 0xff;

/// The sources of `graph` described with bytes that are no UTF-8, written
/// after its inputs, their indices after theirs.
pub(super) fn listed(written: &mut Written, graph: &Graph) {
    for (index, node) in (graph.inputs.len()..).zip(&graph.unreadable) {
        let mut description = vec![BYTE];
        description.extend_from_slice(node.description.as_bytes());
        described(written, index, node, &description);
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::os::unix::net::UnixStream;

    use atomos_pulseaudio::{self as pulse, Device, Direction, Packet, Request};

    use super::BYTE;
    use crate::sound::server::tests::{next, replied};
    use crate::sound::server::{Graph, Node, Sound, devices_values};

    /// The sources the server `stream` is connected to lists, asked by the
    /// command tagged `tag`, as `atomos-pulseaudio` reads them.
    fn sources_read(stream: &mut UnixStream, tag: u32) -> Result<Vec<Device>, pulse::Error> {
        stream
            .write_all(&pulse::packet(&Request::Devices(Direction::Input), tag))
            .expect("asked");
        pulse::devices(&replied(stream, tag), Direction::Input)
    }

    #[test]
    fn a_source_described_with_no_utf_8_is_listed_and_taken_away_at_run_time() {
        // Requirement: the norms round 26, finding 1: the played server
        // lists a source a program described with a byte that is no UTF-8,
        // as PipeWire 1.4.2 was measured to, and a test takes it away again
        // while a client follows. Technique: the list's bytes; then state
        // transition over the protocol: the laptop's sources, one such
        // source added, taken away. Oracle: the bytes the description is
        // written as; `atomos-pulseaudio`'s reader, which refuses a string
        // that is no UTF-8; the laptop's own list, read back whole.
        let odd = Node::stereo("virtual.odd", "Odd Source", 100, "analog-input-mic");
        let mut graph = Graph {
            unreadable: vec![odd.clone()],
            ..Graph::laptop()
        };
        let values = devices_values(&mut graph, true);
        let mut description = vec![b't', BYTE];
        description.extend_from_slice(b"Odd Source\0");
        assert!(
            values
                .windows(description.len())
                .any(|window| window == description.as_slice()),
            "the byte, then the source's own description"
        );
        assert!(matches!(
            pulse::devices(&values, Direction::Input),
            Err(pulse::Error::String(_))
        ));
        assert_eq!(
            devices_values(&mut graph, false),
            devices_values(&mut Graph::laptop(), false),
            "no sink changed"
        );
        let directory =
            atomos_testkit::shallow::directory("sound-unreadable").expect("a directory");
        let place = directory.path().join("native");
        let sound = Sound::start(&place, Graph::laptop()).expect("the server");
        let mut stream = UnixStream::connect(&place).expect("the server");
        let before = sources_read(&mut stream, 0).expect("the laptop's sources");
        assert_eq!(before.len(), 2);
        sound.change(|graph| graph.unreadable.push(odd.clone()));
        assert_eq!(next(&mut stream), Packet::Event);
        assert!(matches!(
            sources_read(&mut stream, 1),
            Err(pulse::Error::String(_))
        ));
        sound.change(|graph| graph.unreadable.clear());
        assert_eq!(next(&mut stream), Packet::Event);
        assert_eq!(sources_read(&mut stream, 2).ok(), Some(before));
    }
}
