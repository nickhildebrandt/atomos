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
    /// A reading of the sound server's sources could not be read: the
    /// microphones read last are kept, and the server followed on.
    MICROPHONES_UNREADABLE = {
        id: "microphones-unreadable",
        message_id: 0x3e17_7c55_4ad3_4f85_b601_2d05_b95f_4ab2,
        kind: Operational,
        category: Reliability,
        title: "A sound device could not be read",
        explanation: "The Camera and the Sound Recorder read the sound \
                      server's defaults, sources and cards over the PulseAudio \
                      protocol, and read them again on each change the server \
                      says. A reading came whole, but a part of it could not \
                      be read, for the reason the entry says: most often a \
                      device of some program -- a virtual source, or an \
                      output, whose description its monitor carries -- \
                      described with bytes that are no UTF-8. The app keeps \
                      the microphones it read last and goes on following the \
                      server, reading it again on the next change: a \
                      recording can be made where one of them is a \
                      microphone, and where none is, the app says that a \
                      sound device cannot be read. It says this once, until \
                      a reading is read again.",
        remedy: "Find the device the entry speaks of -- a virtual device a \
                 sound tool or a conferencing program added, or a device \
                 whose driver describes it so -- and remove it, or have its \
                 program describe it in UTF-8. The microphones are listed \
                 again as soon as it has gone, without the app being opened \
                 again.",
        finding: None,
    };
}
