// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-sound-recorder, the Sound Recorder of the atomos
//! Desktop: its recordings, their playback, their list and the waveforms
//! the list shows of them, and the level its preferences measure. What
//! every app says alike -- its translations -- is [`super::desktop`]'s; the
//! microphones it shares with the Camera say [`super::microphones`]'s.

use super::Message;
use super::declaration::messages;

messages! {
    /// GStreamer could not start: nothing can be recorded, played or read.
    SOUND_RECORDER_GSTREAMER_NOT_STARTED = Message {
        id: 0x8af6_e372_11bd_4f92_8ef4_ca19_580c_6dc1,
        name: "sound-recorder-gstreamer-not-started",
        subject: "The Sound Recorder could not start GStreamer",
        explanation: "The Sound Recorder records, plays and measures its \
                      recordings with GStreamer, which it starts on a worker \
                      thread as its window opens. GStreamer could not start, \
                      for the reason the entry says: each recording, playback \
                      or reading of a file that needs it fails, and says so.",
        remedy: "GStreamer's registry is kept in the person's cache \
                 (~/.cache/gstreamer-1.0): where the entry names it, remove \
                 it and open the app again. Otherwise update the image, and \
                 report the entry where it stays.",
        finding: None,
    };

    /// A recording failed, or one that was kept could not be read.
    SOUND_RECORDER_RECORDING_FAILED = Message {
        id: 0xdec9_87c8_c8d9_45f1_8f02_40bb_6799_3e7b,
        name: "sound-recorder-recording-failed",
        subject: "A recording failed",
        explanation: "A recording could not be made, or ended in a failure: \
                      its file could not be made in the recordings' folder, a \
                      plugin of GStreamer was missing, the microphone or the \
                      encoder failed while it ran, or the file it kept could \
                      not be read to be listed. The entry says which; the \
                      person was told in a toast, and what was recorded before \
                      the failure is kept where anything was.",
        remedy: "See that the recordings' folder can be written and the disk \
                 has room, and that the microphone is connected. Where the \
                 entry names a missing plugin, update the image.",
        finding: None,
    };

    /// A recording's stream did not end within its bound once it was
    /// stopped.
    SOUND_RECORDER_STREAM_NOT_ENDED = Message {
        id: 0xf38b_38c4_f144_4b78_9ba0_6bec_5cef_83a8,
        name: "sound-recorder-stream-not-ended",
        subject: "A recording's stream did not end in time",
        explanation: "A recording that is stopped ends its stream, so that \
                      the encoder writes what it holds and the file its end. \
                      The stream did not end within five seconds, and the \
                      recording was finished without it: its file holds what \
                      was written by then, and may lack its last moments and \
                      the length a player shows.",
        remedy: "Play the recording to see what it holds. Where it happens \
                 again, report the entry, with the microphone, as a defect of \
                 atomos.",
        finding: None,
    };

    /// GStreamer warned while a recording ran; the recording goes on.
    SOUND_RECORDER_RECORDING_WARNED = Message {
        id: 0x655a_e983_6e30_4bbd_9c4f_ab14_e4c7_57c3,
        name: "sound-recorder-recording-warned",
        subject: "GStreamer warned while a recording ran",
        explanation: "An element of the recording's pipeline -- the \
                      microphone's source, the encoder, the file's writer -- \
                      posted a warning, which the entry says whole. The \
                      recording goes on; what the warning names may be heard \
                      in it, as a gap or a click.",
        remedy: "Nothing, where the recording sounds as it should. Otherwise \
                 report the entry, with the microphone, as a defect of \
                 atomos.",
        finding: None,
    };

    /// A recording could not be played.
    SOUND_RECORDER_PLAYBACK_FAILED = Message {
        id: 0x04fc_3e0f_9699_4c3b_bc7e_2782_62d8_f291,
        name: "sound-recorder-playback-failed",
        subject: "A recording could not be played",
        explanation: "The Sound Recorder could not play a recording, or its \
                      playback failed while it ran, for the reason the entry \
                      says: its file is gone or unreadable, no decoder takes \
                      its format, or the sound server refused the stream. The \
                      person was told in a toast.",
        remedy: "See that the file is still in the recordings' folder and that \
                 the session's sound server runs. Where the entry names a \
                 missing decoder, the recording is of a format the image does \
                 not play.",
        finding: None,
    };

    /// A recording's file could not be renamed, exported or deleted.
    SOUND_RECORDER_FILE_NOT_CHANGED = Message {
        id: 0xf229_a2ec_4c4c_4ac2_ac2c_6ff1_00ec_45b0,
        name: "sound-recorder-file-not-changed",
        subject: "A recording's file could not be renamed, exported or deleted",
        explanation: "A person renamed, exported or deleted a recording, and \
                      the file system refused it -- the entry says which, with \
                      the file and the cause -- and the recording stays as it \
                      was. Where the window was still open, the person was \
                      told in a toast; a deletion carried out as the window \
                      closed is said here alone.",
        remedy: "See that the recordings' folder, and the folder exported to, \
                 can be written and the disk has room; then do it again.",
        finding: None,
    };

    /// The recordings' folder could not be made, watched or listed.
    SOUND_RECORDER_RECORDINGS_NOT_LISTED = Message {
        id: 0xab4e_60c4_3813_45c1_944c_58bb_b355_0697,
        name: "sound-recorder-recordings-not-listed",
        subject: "The Sound Recorder could not list its recordings",
        explanation: "The Sound Recorder lists the recordings of its folder \
                      and watches it for files moved in and out. The folder \
                      could not be made, or could not be read, for the reason \
                      the entry says: the window shows the recordings listed \
                      by then, and none that came after.",
        remedy: "See that the recordings' folder can be read and written by \
                 the person, then open the app again.",
        finding: None,
    };

    /// The duration of a file in the recordings' folder was not found.
    SOUND_RECORDER_DURATION_NOT_FOUND = Message {
        id: 0x4b83_bae3_e2f2_4c59_a908_10ae_c7fc_a84a,
        name: "sound-recorder-duration-not-found",
        subject: "A recording's duration was not found",
        explanation: "The Sound Recorder reads each listed file's duration \
                      with GStreamer's discoverer. The file the entry names \
                      could not be read for it -- it is no recording, is \
                      damaged, or of a format the image does not decode -- and \
                      it is listed without a duration, as upstream lists it.",
        remedy: "Nothing, where the file is no recording. Otherwise play it to \
                 see whether it is damaged.",
        finding: None,
    };

    /// A waveform's cache could not be read, and the waveform is decoded
    /// anew.
    SOUND_RECORDER_WAVEFORM_CACHE_NOT_READ = Message {
        id: 0xb9aa_3da2_ec80_4e34_8c2d_3715_0c5e_6e4d,
        name: "sound-recorder-waveform-cache-not-read",
        subject: "A recording's waveform cache could not be read",
        explanation: "The Sound Recorder keeps each recording's waveform in \
                      a cache file of the person's cache folder \
                      (~/.cache/de.ts13.atomos.SoundRecorder), so that it need \
                      not decode the recording again. The cache file the entry \
                      names could not be read, or is damaged, and the waveform \
                      is decoded anew and written over it. A damaged cache is \
                      said once; one that stays unreadable once a window for \
                      each recording a person opens.",
        remedy: "Nothing, where it is said once. Where it is said again, see \
                 that the cache folder can be read and written by the \
                 person.",
        finding: None,
    };

    /// A recording's waveform could not be decoded: it is shown without.
    SOUND_RECORDER_WAVEFORM_NOT_DECODED = Message {
        id: 0x5ca6_56a8_e51a_4518_9620_9617_c009_8872,
        name: "sound-recorder-waveform-not-decoded",
        subject: "A recording's waveform could not be decoded",
        explanation: "Where its cache holds none, the Sound Recorder decodes a \
                      recording to measure its waveform. The recording the \
                      entry names could not be decoded, for the reason the \
                      entry says, and is listed and played without a \
                      waveform.",
        remedy: "Nothing, where the file is damaged or no recording. Where it \
                 plays and its waveform is still missing, report the entry \
                 as a defect of atomos.",
        finding: None,
    };

    /// A waveform's cache could not be written, moved or deleted.
    SOUND_RECORDER_WAVEFORM_CACHE_NOT_WRITTEN = Message {
        id: 0x4001_9a5f_2a73_403b_b0d1_b06f_d048_1452,
        name: "sound-recorder-waveform-cache-not-written",
        subject: "A recording's waveform cache could not be written, moved or deleted",
        explanation: "The Sound Recorder writes a recording's waveform to its \
                      cache file once it is decoded, moves the file as the \
                      recording is renamed, and deletes it with the recording. \
                      The entry says which could not be done, and why. A cache \
                      not written or not moved is decoded again the next time; \
                      one not deleted stays in the cache folder until a \
                      recording of its name replaces it.",
        remedy: "See that the person's cache folder can be written and the \
                 disk has room.",
        finding: None,
    };

    /// A microphone's level could not be measured in the preferences.
    SOUND_RECORDER_LEVEL_NOT_MEASURED = Message {
        id: 0x84c6_44f9_db9f_4c7c_bac7_afa0_31c0_6e63,
        name: "sound-recorder-level-not-measured",
        subject: "A microphone's level could not be measured",
        explanation: "While its preferences are shown, the Sound Recorder \
                      measures the chosen microphone's level, so that a person \
                      sees it hears them. The measurement could not start, or \
                      failed while it ran, for the reason the entry says, and \
                      the meter stays still; recording is not affected by it.",
        remedy: "See that the microphone is connected and the session's sound \
                 server runs, then open the preferences again.",
        finding: None,
    };
}
