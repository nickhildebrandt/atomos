// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-microphones, the library the apps that record
//! sound -- the Camera and the Sound Recorder -- list and follow the
//! sound server's sources by (decision 0266). It is no program of its own:
//! its entries are said by the app that links it, which their
//! `SYSLOG_IDENTIFIER` names, alike in both.

use super::declaration::messages;

messages! {
    /// The sound server's sources could not be listed: the microphones
    /// cannot be chosen.
    MICROPHONES_NOT_LISTED = {
        id: "microphones-not-listed",
        message_id: 0x7004_bd04_8250_4a54_b1f4_5f07_a607_642b,
        kind: Operational,
        category: Reliability,
        title: "The microphones could not be listed",
        explanation: "The Camera and the Sound Recorder list the sound \
                      server's sources -- the microphones a person may record \
                      from -- through GStreamer's PulseAudio device provider, \
                      started on a worker thread as their preferences or their \
                      window need it. The provider could not start, for the \
                      reason the entry says: GStreamer did not start, the \
                      plugin is missing, or no sound server answered. The app \
                      says that no sound server answers, and records no sound \
                      until its microphones are started anew.",
        remedy: "See that the session's sound server runs (pipewire-pulse in \
                 the person's service manager), then open the app again. \
                 Where the entry names a missing plugin, update the image.",
        finding: None,
    };
}
