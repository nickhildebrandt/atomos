// SPDX-License-Identifier: Apache-2.0
//
// From quinn-proto 0.11.19 (src/connection/stats.rs), under the MIT licence
// or the Apache License 2.0; its notice is in this crate's ATTRIBUTION.md.
// Adopted and changed for atomos as decision 0382 records.

//! Connection statistics: the datagrams and bytes sent and received, the
//! frames of each type, and what was measured on the path -- the round-trip
//! time, the congestion window, losses and the MTU.

use crate::{Dir, Duration, frame::Frame};

/// Statistics about UDP datagrams transmitted or received on a connection
///
/// All QUIC packets are carried by UDP datagrams. Hence, these statistics cover all traffic on a connection.
#[derive(Debug, Clone, Copy, Default)]
pub struct UdpStats {
    /// The amount of UDP datagrams observed
    pub datagrams: u64,
    /// The total amount of bytes which have been transferred inside UDP datagrams
    pub bytes: u64,
    /// The amount of I/O operations executed
    ///
    /// Can be less than `datagrams` when GSO, GRO, and/or batched system calls are in use.
    pub ios: u64,
}

impl UdpStats {
    /// Counts `datagrams` datagrams of `bytes` bytes sent in one
    /// operation.
    pub(crate) fn on_sent(&mut self, datagrams: u64, bytes: usize) {
        self.datagrams += datagrams;
        self.bytes += bytes as u64;
        self.ios += 1;
    }
}

/// Number of frames transmitted or received of each frame type
#[derive(Debug, Clone, Copy, Default)]
pub struct FrameStats {
    /// `ACK` frames.
    pub acks: u64,
    /// `ACK_FREQUENCY` frames.
    pub ack_frequency: u64,
    /// `CRYPTO` frames.
    pub crypto: u64,
    /// `CONNECTION_CLOSE` frames.
    pub connection_close: u64,
    /// `DATA_BLOCKED` frames.
    pub data_blocked: u64,
    /// `DATAGRAM` frames.
    pub datagram: u64,
    /// `HANDSHAKE_DONE` frames, counted to the most a byte holds.
    pub handshake_done: u8,
    /// `IMMEDIATE_ACK` frames.
    pub immediate_ack: u64,
    /// `MAX_DATA` frames.
    pub max_data: u64,
    /// `MAX_STREAM_DATA` frames.
    pub max_stream_data: u64,
    /// `MAX_STREAMS` frames of bidirectional streams.
    pub max_streams_bidi: u64,
    /// `MAX_STREAMS` frames of unidirectional streams.
    pub max_streams_uni: u64,
    /// `NEW_CONNECTION_ID` frames.
    pub new_connection_id: u64,
    /// `NEW_TOKEN` frames.
    pub new_token: u64,
    /// `PATH_CHALLENGE` frames.
    pub path_challenge: u64,
    /// `PATH_RESPONSE` frames.
    pub path_response: u64,
    /// `PING` frames.
    pub ping: u64,
    /// `RESET_STREAM` frames.
    pub reset_stream: u64,
    /// `RETIRE_CONNECTION_ID` frames.
    pub retire_connection_id: u64,
    /// `STREAM_DATA_BLOCKED` frames.
    pub stream_data_blocked: u64,
    /// `STREAMS_BLOCKED` frames of bidirectional streams.
    pub streams_blocked_bidi: u64,
    /// `STREAMS_BLOCKED` frames of unidirectional streams.
    pub streams_blocked_uni: u64,
    /// `STOP_SENDING` frames.
    pub stop_sending: u64,
    /// `STREAM` frames.
    pub stream: u64,
}

impl FrameStats {
    /// Counts `frame` among those of its type.
    pub(crate) fn record(&mut self, frame: &Frame) {
        match frame {
            Frame::Padding => {}
            Frame::Ping => self.ping += 1,
            Frame::Ack(_) => self.acks += 1,
            Frame::ResetStream(_) => self.reset_stream += 1,
            Frame::StopSending(_) => self.stop_sending += 1,
            Frame::Crypto(_) => self.crypto += 1,
            Frame::Datagram(_) => self.datagram += 1,
            Frame::NewToken(_) => self.new_token += 1,
            Frame::MaxData(_) => self.max_data += 1,
            Frame::MaxStreamData { .. } => self.max_stream_data += 1,
            Frame::MaxStreams { dir, .. } => {
                if *dir == Dir::Bi {
                    self.max_streams_bidi += 1;
                } else {
                    self.max_streams_uni += 1;
                }
            }
            Frame::DataBlocked { .. } => self.data_blocked += 1,
            Frame::Stream(_) => self.stream += 1,
            Frame::StreamDataBlocked { .. } => self.stream_data_blocked += 1,
            Frame::StreamsBlocked { dir, .. } => {
                if *dir == Dir::Bi {
                    self.streams_blocked_bidi += 1;
                } else {
                    self.streams_blocked_uni += 1;
                }
            }
            Frame::NewConnectionId(_) => self.new_connection_id += 1,
            Frame::RetireConnectionId { .. } => self.retire_connection_id += 1,
            Frame::PathChallenge(_) => self.path_challenge += 1,
            Frame::PathResponse(_) => self.path_response += 1,
            Frame::Close(_) => self.connection_close += 1,
            Frame::AckFrequency(_) => self.ack_frequency += 1,
            Frame::ImmediateAck => self.immediate_ack += 1,
            Frame::HandshakeDone => self.handshake_done = self.handshake_done.saturating_add(1),
        }
    }
}

/// Statistics related to a transmission path
#[derive(Debug, Clone, Copy, Default)]
pub struct PathStats {
    /// Current best estimate of this connection's latency (round-trip-time)
    pub rtt: Duration,
    /// Minimum RTT seen on this path, ignoring ack delay
    pub min_rtt: Duration,
    /// Current congestion window of the connection
    pub cwnd: u64,
    /// Congestion events on the connection
    pub congestion_events: u64,
    /// The amount of packets lost on this path
    pub lost_packets: u64,
    /// The amount of bytes lost on this path
    pub lost_bytes: u64,
    /// The amount of packets sent on this path
    pub sent_packets: u64,
    /// The amount of PLPMTUD probe packets sent on this path (also counted by `sent_packets`)
    pub sent_plpmtud_probes: u64,
    /// The amount of PLPMTUD probe packets lost on this path (ignored by `lost_packets` and
    /// `lost_bytes`)
    pub lost_plpmtud_probes: u64,
    /// The number of times a black hole was detected in the path
    pub black_holes_detected: u64,
    /// Largest UDP payload size the path currently supports
    pub current_mtu: u16,
}

/// Connection statistics
#[derive(Debug, Clone, Copy, Default)]
pub struct ConnectionStats {
    /// Statistics about UDP datagrams transmitted on a connection
    pub udp_tx: UdpStats,
    /// Statistics about UDP datagrams received on a connection
    pub udp_rx: UdpStats,
    /// Statistics about frames transmitted on a connection
    pub frame_tx: FrameStats,
    /// Statistics about frames received on a connection
    pub frame_rx: FrameStats,
    /// Statistics related to the current transmission path
    pub path: PathStats,
}
