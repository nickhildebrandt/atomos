// SPDX-License-Identifier: Apache-2.0

//! A capture being written: frames in the order they crossed, each at its
//! moment, written whole as pcap (draft-ietf-opsawg-pcap) by
//! `atomos-packet`'s writer.
//!
//! The clock is the capture's own and starts at [`EPOCH`]: every frame is
//! [`STEP`] after the one before it unless a flow waits longer
//! ([`Capture::wait`]), so that a capture is the same bytes on every run
//! and a reader's timeouts see the waits a case asks for.

use atomos_packet::capture;

/// The moment the first frame of every capture crosses: 2026-01-01
/// 00:00:00 UTC, in seconds since 1970.
pub const EPOCH: u32 = 1_767_225_600;

/// The microseconds between two frames that follow each other.
pub const STEP: u64 = 1_000;

/// The most bytes of a frame a record keeps: every frame this crate
/// writes, whole (an IPv4 or IPv6 packet of 65,535 bytes and its
/// Ethernet header, tagged).
pub const SNAPSHOT: u32 = 262_144;

/// A frame of a capture and the microseconds after [`EPOCH`] it crossed
/// at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    /// Microseconds after [`EPOCH`].
    pub at: u64,
    /// The frame, from its Ethernet header on.
    pub bytes: Vec<u8>,
}

/// Frames in the order they crossed.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Capture {
    frames: Vec<Frame>,
    clock: u64,
}

impl Capture {
    /// A capture of no frame, its clock at [`EPOCH`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// `bytes` crossing now; the clock then moves on by [`STEP`].
    pub fn push(&mut self, bytes: Vec<u8>) {
        self.frames.push(Frame {
            at: self.clock,
            bytes,
        });
        self.clock = self.clock.saturating_add(STEP);
    }

    /// The clock moved on by `microseconds`: nothing crosses meanwhile.
    pub fn wait(&mut self, microseconds: u64) {
        self.clock = self.clock.saturating_add(microseconds);
    }

    /// The frames, in the order they crossed.
    #[must_use]
    pub fn frames(&self) -> &[Frame] {
        &self.frames
    }

    /// The frames of `other` after this capture's, each moved by this
    /// capture's clock, so that they cross after these.
    pub fn append(&mut self, other: Self) {
        let start = self.clock;
        for frame in other.frames {
            self.frames.push(Frame {
                at: start.saturating_add(frame.at),
                bytes: frame.bytes,
            });
        }
        self.clock = start.saturating_add(other.clock);
    }

    /// The capture in pcap's format: its header, Ethernet's link type and
    /// [`SNAPSHOT`], then a record for each frame, kept whole.
    ///
    /// # Errors
    ///
    /// [`capture::Oversized`], for a frame longer than [`SNAPSHOT`] or
    /// a moment past pcap's last second.
    pub fn written(&self) -> Result<Vec<u8>, capture::Oversized> {
        let mut out = capture::header(capture::ETHERNET, SNAPSHOT).to_vec();
        for frame in &self.frames {
            let length = u32::try_from(frame.bytes.len())
                .ok()
                .filter(|length| *length <= SNAPSHOT)
                .ok_or(capture::Oversized(frame.bytes.len()))?;
            let seconds = u32::try_from(frame.at / 1_000_000)
                .ok()
                .and_then(|seconds| EPOCH.checked_add(seconds))
                .ok_or(capture::Oversized(frame.bytes.len()))?;
            // Below a million, so it fits.
            let microseconds = u32::try_from(frame.at % 1_000_000).unwrap_or(0);
            out.extend(capture::record(
                (seconds, microseconds),
                &frame.bytes,
                length,
            )?);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    //! The capture's clock and its pcap form.

    use super::{Capture, EPOCH, SNAPSHOT, STEP};

    /// Verifies: REQ-IDS-33. Technique: example. Oracle: specification
    /// (draft-ietf-opsawg-pcap sections 4 and 5: the header's fields, a
    /// record's moment, its kept and original lengths).
    #[test]
    fn a_capture_is_written_as_pcap_with_each_frame_at_its_moment() {
        let mut capture = Capture::new();
        capture.push(vec![1, 2, 3]);
        capture.wait(2_000_000);
        capture.push(vec![4]);
        let written = capture.written().expect("written");
        let read = atomos_packet::capture::read(&written).expect("pcap");
        assert_eq!(read.link_type(), atomos_packet::capture::ETHERNET);
        assert_eq!(read.snapshot_length(), SNAPSHOT);
        let records: Vec<_> = read.records().collect();
        assert_eq!(records.len(), 2);
        assert_eq!((records[0].seconds, records[0].fraction), (EPOCH, 0));
        assert_eq!(records[0].kept, &[1, 2, 3]);
        assert_eq!(records[0].length, 3);
        // The second frame: one step after the first, and two seconds.
        assert_eq!(records[1].seconds, EPOCH + 2);
        assert_eq!(records[1].fraction, u32::try_from(STEP).expect("small"));
        assert_eq!(capture.frames()[1].at, STEP + 2_000_000);
    }

    /// Verifies: REQ-IDS-33. Technique: boundary. Oracle: specification
    /// (a record's length is 32 bits, the snapshot length bounds it).
    #[test]
    fn a_frame_longer_than_the_snapshot_length_is_refused() {
        let mut capture = Capture::new();
        capture.push(vec![0; usize::try_from(SNAPSHOT).expect("fits") + 1]);
        assert_eq!(
            capture.written(),
            Err(atomos_packet::capture::Oversized(
                usize::try_from(SNAPSHOT).expect("fits") + 1
            ))
        );
        let mut late = Capture::new();
        late.wait(u64::from(u32::MAX) * 1_000_000);
        late.push(vec![0]);
        assert_eq!(late.written(), Err(atomos_packet::capture::Oversized(1)));
    }

    /// Verifies: REQ-IDS-33. Technique: example. Oracle: invariant (an
    /// appended capture's frames keep their spacing, after the first's).
    #[test]
    fn an_appended_capture_follows_the_first_on_its_clock() {
        let mut first = Capture::new();
        first.push(vec![1]);
        let mut second = Capture::new();
        second.push(vec![2]);
        second.push(vec![3]);
        first.append(second);
        let moments: Vec<u64> = first.frames().iter().map(|frame| frame.at).collect();
        assert_eq!(moments, [0, STEP, 2 * STEP]);
        first.push(vec![4]);
        assert_eq!(first.frames()[3].at, 3 * STEP);
    }
}
