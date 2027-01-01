// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-camera, the Camera of the atomos Desktop: its
//! window's states, the Camera portal it reaches the cameras by, the
//! cameras it lists and shows, the way their frames take, the QR codes it
//! reads, the pictures and videos it takes, and the clock it names them by
//! (decision 0331). What every app says alike
//! -- its translations, a setting not written -- is
//! [`super::desktop`]'s; the microphones it shares with the Sound Recorder
//! say [`super::microphones`]'s.

use super::declaration::messages;

messages! {
    /// The window came to another state: the page it shows follows from it.
    CAMERA_WINDOW_STATE = {
        id: "camera-window-state",
        message_id: 0x422b_f440_9bc3_4cd0_a2a0_5b21_a472_abd9,
        kind: Information,
        category: Build,
        title: "The Camera's window came to another state",
        explanation: "The Camera's window is in one state at a time -- \
                      asking, unserved, refused, absent, opening, viewing, \
                      counting, photographing, recording, finishing or failed \
                      -- and the page it shows follows from the state alone. The entry \
                      names the state the window came to, so that a reader of \
                      the journal knows what the window shows without looking \
                      at it.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The session bus has no Camera portal, and the window says so.
    CAMERA_PORTAL_ABSENT = {
        id: "camera-portal-absent",
        message_id: 0x76cf_1b60_52af_4aae_b707_c749_f25d_3aa1,
        kind: Operational,
        category: Reliability,
        title: "The session has no Camera portal, so the Camera shows no camera",
        explanation: "The Camera reaches the cameras only through the Camera \
                      portal (org.freedesktop.portal.Camera on the session \
                      bus), which asks the person and hands over the camera's \
                      stream. No connection owns the portal's name, and the bus \
                      can start none: the window says that the system has no \
                      camera portal, and asks the portal as soon as one comes \
                      on the bus. The entry says what the bus answered.",
        remedy: "An image that is to use cameras carries the desktop's portal: \
                 where it does not yet, nothing can be done in the session. \
                 Where it does, see why xdg-desktop-portal did not start in \
                 the person's service manager.",
        finding: None,
    };

    /// A Camera portal came on the session bus, and it is asked.
    CAMERA_PORTAL_APPEARED = {
        id: "camera-portal-appeared",
        message_id: 0xf5d5_1ce4_19c2_4ebe_ba20_46ca_77ff_8007,
        kind: Information,
        category: Build,
        title: "A Camera portal came on the session bus",
        explanation: "The Camera had found no Camera portal on the session bus \
                      (camera-portal-absent) and waited for one. A connection \
                      now owns the portal's name, and the Camera asks it for \
                      the camera: what the earlier entry said no longer holds.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The Camera portal could not be asked, or answered no reply of its
    /// interface.
    CAMERA_PORTAL_NOT_ASKED = {
        id: "camera-portal-not-asked",
        message_id: 0xabaa_dbf3_6db0_4ff4_b7d5_8737_af15_92bd,
        kind: Operational,
        category: Reliability,
        title: "The Camera portal could not be asked for the camera",
        explanation: "The Camera asks the Camera portal for the camera on the \
                      session bus. The call failed -- the portal refused it or \
                      did not answer, it answered with a reply its interface \
                      has not, or the program has no session bus at all -- and \
                      the window shows its failure page. The entry says which, \
                      with the bus's answer.",
        remedy: "Start the Camera again. Where it stays, read the entries of \
                 xdg-desktop-portal in the person's journal at the same time; \
                 a reply the interface has not is a defect of the portal.",
        finding: None,
    };

    /// The cameras could not be listed or followed, and the window shows
    /// its failure page.
    CAMERA_CAMERAS_NOT_LISTED = {
        id: "camera-cameras-not-listed",
        message_id: 0x77c1_7d73_b8fc_4e03_bd09_4a48_20ad_5c77,
        kind: Operational,
        category: Reliability,
        title: "The Camera could not list the cameras",
        explanation: "With the stream the Camera portal handed over, the Camera \
                      lists the cameras through GStreamer's PipeWire device \
                      provider and follows those plugged in and out on its \
                      bus. GStreamer could not start, the provider could not \
                      start, or its bus could not be watched -- the entry says \
                      which -- and the window shows its failure page.",
        remedy: "Start the Camera again. Where it stays, see that PipeWire runs \
                 in the session and that GStreamer's PipeWire plugin is \
                 installed; otherwise report the entry as a defect of atomos.",
        finding: None,
    };

    /// The camera shown could not be played, or its stream failed.
    CAMERA_FAILED = {
        id: "camera-failed",
        message_id: 0x4eba_e334_2358_4612_968e_3ea7_b049_9dd8,
        kind: Operational,
        category: Reliability,
        title: "A camera could not be shown, or its stream failed",
        explanation: "The Camera plays the chosen camera's stream into its \
                      viewfinder. The stream could not be built or started, or \
                      it failed while it ran -- the camera unplugged, its \
                      frames stopped, an element refused them -- for the \
                      reason the entry says. The window shows its failure page \
                      and offers to switch to another camera; a video being \
                      recorded was finished first.",
        remedy: "Plug the camera in again, or choose another. Where an element \
                 of GStreamer is named missing, the image lacks a plugin: \
                 update it. Otherwise report the entry as a defect of atomos.",
        finding: None,
    };

    /// The graphics processor's JPEG decoder failed before the first frame,
    /// and the processor decodes the camera instead.
    CAMERA_DECODER_REPLACED = {
        id: "camera-decoder-replaced",
        message_id: 0x3a31_b9c9_de85_462f_bf60_a32d_1d61_b6bf,
        kind: Operational,
        category: Reliability,
        title: "The graphics processor's JPEG decoder failed, so the processor decodes the camera",
        explanation: "A camera that sends JPEG frames is decoded by the \
                      graphics processor where the machine has its decoder. It \
                      failed before the first frame was shown -- not made, not \
                      linked, not started, or the stream failed in it -- for \
                      the reason the entry says, and the camera is played again \
                      with the processor's decoder, which costs more of the \
                      processor and of power. The Camera keeps to the \
                      processor's for this camera while it runs.",
        remedy: "Nothing, for the person. Where it happens on every start, the \
                 graphics driver's JPEG decoder refuses this camera's frames: \
                 report the entry, with the camera, to atomos.",
        finding: None,
    };

    /// The way the viewfinder's frames take, said as the first is shown.
    CAMERA_FRAME_PATH = {
        id: "camera-frame-path",
        message_id: 0x59a5_c8c1_1248_41da_80b9_52ea_09dd_d844,
        kind: Operational,
        category: Reliability,
        title: "The way the viewfinder's frames take",
        explanation: "As a camera's first frame is shown, the Camera says how \
                      its frames reach the screen: what the camera sends, who \
                      decodes and converts them, whether they stay in the \
                      graphics processor's memory (DMA-BUF) or are copied \
                      through system memory, and who draws the window, with \
                      the reason where a better way was not taken. It is said \
                      at notice where the processor does work a better \
                      graphics driver, camera or compositor would spare it, and \
                      as information otherwise.",
        remedy: "Nothing, where the entry is information. At notice, the entry \
                 names what costs the processor: a graphics driver that takes \
                 DMA-BUFs, or a camera that sends a format the graphics \
                 processor takes, spares it.",
        finding: None,
    };

    /// A frame could not be read for QR codes, from a reason of the
    /// Camera's own frames.
    CAMERA_FRAME_NOT_READ_FOR_CODES = {
        id: "camera-frame-not-read-for-codes",
        message_id: 0x1707_7f59_a6cc_499a_8efd_1526_d12a_0b96,
        kind: Operational,
        category: Reliability,
        title: "The Camera could not read its frames for QR codes",
        explanation: "In its mode that reads codes, the Camera hands the \
                      viewfinder's frames to its reader of QR codes. A frame \
                      was not read: it came without the caps of a video frame, \
                      it could not be mapped as its caps say, or the reader \
                      refused its size or layout -- the entry says which. Each \
                      such reason is said once while the camera's stream runs, \
                      never once a frame; while it lasts, codes may not be \
                      read.",
        remedy: "Choose the camera again, or another. Where it stays, report \
                 the entry, with the camera, as a defect of atomos.",
        finding: None,
    };

    /// A QR code was found and not shown: it could not be read, or its text
    /// does not convert.
    CAMERA_CODE_NOT_READ = {
        id: "camera-code-not-read",
        message_id: 0x80a1_524e_6aab_43ef_aee3_cc72_6f58_ebb5,
        kind: Operational,
        category: Reliability,
        title: "A QR code was found and could not be read",
        explanation: "In its mode that reads codes, the Camera found a QR code \
                      in a frame and did not show it: the code could not be \
                      read -- damaged, of a version or a kind the reader does \
                      not take -- or a run of its text is not of the character \
                      set the code designates for it. The entry says which. \
                      Each such reason is said once while the camera's stream \
                      runs, never once a frame.",
        remedy: "Nothing, where the code is damaged or foreign: hold it closer \
                 or straighter. Where a code that other readers read is never \
                 read, report the entry as a defect of atomos.",
        finding: None,
    };

    /// The shutter's sound could not be played as a picture was taken.
    CAMERA_SHUTTER_SOUND_NOT_PLAYED = {
        id: "camera-shutter-sound-not-played",
        message_id: 0xd15b_8a85_ab20_4dc4_b3a1_1ae0_129b_124c,
        kind: Operational,
        category: Reliability,
        title: "The Camera's shutter sound could not be played",
        explanation: "Where the person keeps it on, the Camera sounds its \
                      shutter as it takes a picture. The sound could not be \
                      played, for the reason the entry says; the picture is \
                      taken all the same.",
        remedy: "See that the session's sound server runs and has an output. \
                 Where it stays, report the entry as a defect of atomos.",
        finding: None,
    };

    /// The encoder a video is recorded by, said as the video starts.
    CAMERA_VIDEO_ENCODER_CHOSEN = {
        id: "camera-video-encoder-chosen",
        message_id: 0x14c7_373b_61ff_4ec5_bcd3_45aa_3b2e_e067,
        kind: Operational,
        category: Reliability,
        title: "The format and encoder a video is recorded with",
        explanation: "As a video starts, the Camera says its codec, its \
                      container and its sound, the encoder that makes it and \
                      whether the graphics processor or the processor runs it. \
                      It chooses a format the machine itself plays wherever it \
                      can encode one. It is said as information where the \
                      machine plays the video, and as a warning where no \
                      decoder of the machine's takes its codec: the video is \
                      recorded, and plays elsewhere only.",
        remedy: "Nothing, where the entry is information. Where it warns, the \
                 image lacks a decoder of the codec the entry names. Every \
                 image carries one for H.264: where the entry names H.264, \
                 report it as a defect of atomos.",
        finding: None,
    };

    /// A video's encoder failed before the first frame, and the next one
    /// records it instead.
    CAMERA_VIDEO_ENCODER_FAILED = {
        id: "camera-video-encoder-failed",
        message_id: 0x4e93_092a_659d_4875_a4d7_0a7e_a0bd_ef38,
        kind: Operational,
        category: Reliability,
        title: "A video's encoder failed, so the next one records it",
        explanation: "The Camera tries the encoders the machine has in order, \
                      the graphics processor's first. The one it chose failed \
                      before anything reached the video's file -- a graphics \
                      driver's encoder that refuses the camera's frames, say -- \
                      and the video is recorded by the next encoder instead. \
                      The entry names both and says why the first failed.",
        remedy: "Nothing, for the person: the video is recorded. Where it \
                 happens on every video, report the entry, with the graphics \
                 driver, to atomos.",
        finding: None,
    };

    /// The frames the camera sent over a stretch, and those taken of
    /// them.
    CAMERA_FRAMES_COUNTED = {
        id: "camera-frames-counted",
        message_id: 0x37ff_8ced_080e_43a8_9385_5452_1272_085b,
        kind: Information,
        category: Build,
        title: "The Camera counted the frames its camera sent",
        explanation: "As the person changes the mode, the Camera says how many \
                      frames the camera sent the viewfinder since it began \
                      streaming; as a video ends, how many frames the camera \
                      sent the video and how many of them reached its \
                      encoder. A frame sent that did not reach it was dropped \
                      on its way, the encoder busy with an earlier one. A reader of the journal \
                      -- the hardware harness's camera claims -- holds the \
                      counts against the frames the screen showed and the \
                      frames the video holds.",
        remedy: "Nothing, where every frame sent reached its end. Where a \
                 video's encoder was handed fewer frames than the camera sent, the machine \
                 is too slow for the encoder the journal names: report the \
                 entries, with that encoder, to atomos.",
        finding: None,
    };

    /// A picture could not be taken or a video not recorded.
    CAMERA_CAPTURE_FAILED = {
        id: "camera-capture-failed",
        message_id: 0x7793_d8c2_fdfa_40aa_997b_2a76_994b_8f04,
        kind: Operational,
        category: Reliability,
        title: "A picture could not be taken, or a video not recorded",
        explanation: "The Camera could not take a picture or record a video, \
                      and told the person in a toast. The entry says which, and \
                      why: its file could not be made in the person's Pictures \
                      or Videos folder, no encoder of video is on the machine, \
                      or the encoder or the file failed while it was \
                      written.",
        remedy: "See that the person's Pictures and Videos folders can be \
                 written and the disk has room. Where the entry names a missing \
                 encoder or an element of GStreamer, update the image.",
        finding: None,
    };

    /// The last capture or a code's link could not be opened in the app
    /// that opens it.
    CAMERA_NOT_HANDED_ON = {
        id: "camera-not-handed-on",
        message_id: 0xe3ca_42ea_5f8b_45bb_b3f8_076e_c642_b332,
        kind: Operational,
        category: Reliability,
        title: "The Camera could not open a capture or a link in another app",
        explanation: "The Camera hands the last capture of its gallery to the \
                      app that opens its type, and a link a QR code holds to \
                      the person's browser. The app could not be started or \
                      refused it, for the reason the entry says, and the \
                      Camera told the person in a toast.",
        remedy: "See that an app is installed for the type -- pictures, videos \
                 or web pages -- and that it starts on its own; then try \
                 again.",
        finding: None,
    };

    /// A code's secret the person chose to copy could not be copied to
    /// the clipboard, and nothing was copied.
    CAMERA_CODE_NOT_COPIED = {
        id: "camera-code-not-copied",
        message_id: 0x5b81_a4cd_375a_2057_06cd_fece_a65e_3e39,
        kind: Operational,
        category: Reliability,
        title: "The Camera could not copy a code's secret to the clipboard",
        explanation: "The person chose to copy what a QR code the Camera read \
                      holds -- a Wi-Fi network's password or another secret -- \
                      and the clipboard did not take it with the mark that \
                      keeps it out of the clipboard's history. Nothing was \
                      copied: an unmarked copy would be kept. The entry says \
                      what GTK answered; it holds no part of the code.",
        remedy: "Copy it again. Where it fails again, the compositor's \
                 entries of the same time say whether the clipboard was \
                 reachable.",
        finding: None,
    };

    /// The kernel refused the Camera its clock or a timer on it: the
    /// Camera does not open, or names its captures by a clock that may
    /// stay in a zone the machine left.
    CAMERA_KERNEL_CLOCK_REFUSED = {
        id: "camera-kernel-clock-refused",
        message_id: 0xcece_077f_df40_4765_b83f_fd7e_5a76_abad,
        kind: Operational,
        category: Reliability,
        title: "The kernel refused the Camera a clock or a timer",
        explanation: "The Camera names a picture's or a video's file by the \
                      time it was taken, read from the desktop's one system \
                      clock (decision 0331), which watches the kernel's wall \
                      clock by a timer to learn when the time is set. The \
                      kernel refused the timer or a reading of a clock, with \
                      the error the entry says. At the Camera's start it does \
                      not open; later, a capture may be named by a clock that \
                      no longer follows the machine's.",
        remedy: "Start the Camera again. Where it stays, the kernel refuses \
                 its timers to the session -- a limit of open files reached, \
                 say: report the entry as a defect of atomos.",
        finding: None,
    };

    /// The machine's time zone could not be read or watched: the Camera
    /// keeps the zone it has.
    CAMERA_ZONE_NOT_FOLLOWED = {
        id: "camera-zone-not-followed",
        message_id: 0x699b_86f3_4afd_4eff_8c5a_52ae_3d15_bd84,
        kind: Operational,
        category: Reliability,
        title: "The Camera could not follow the machine's time zone",
        explanation: "The Camera names a capture's file by its time in the \
                      machine's time zone, which it reads again whenever \
                      /etc/localtime changes. The zone could not be read after \
                      a change, or the file could not be watched -- the entry \
                      says which, with the cause. The Camera keeps the zone it \
                      had; a file not watched leaves every later change unseen \
                      until the Camera starts again.",
        remedy: "See that /etc/localtime names a zone of the system's time \
                 zone database; then start the Camera again.",
        finding: None,
    };
}

/// The words the Camera's window says its states by
/// ([`CAMERA_WINDOW_STATE`]): one definition, which the Camera's model
/// names its states by (`atomos_camera_model::capture::State::word`) and a
/// reader of the journal -- the hardware harness's camera claims -- reads
/// them by.
pub mod state {
    /// The Camera portal is asked for the cameras.
    pub const ASKING: &str = "asking";
    /// The session bus has no Camera portal.
    pub const UNSERVED: &str = "unserved";
    /// The person or the system refused the camera.
    pub const REFUSED: &str = "refused";
    /// No camera is connected.
    pub const ABSENT: &str = "absent";
    /// A camera is being opened.
    pub const OPENING: &str = "opening";
    /// The viewfinder shows the camera.
    pub const VIEWING: &str = "viewing";
    /// A countdown runs.
    pub const COUNTING: &str = "counting";
    /// A picture is being taken and written.
    pub const PHOTOGRAPHING: &str = "photographing";
    /// A video is being recorded.
    pub const RECORDING: &str = "recording";
    /// A video's end is being written.
    pub const FINISHING: &str = "finishing";
    /// The camera failed.
    pub const FAILED: &str = "failed";

    /// Every word, in the model's order of its states.
    pub const ALL: [&str; 11] = [
        ASKING,
        UNSERVED,
        REFUSED,
        ABSENT,
        OPENING,
        VIEWING,
        COUNTING,
        PHOTOGRAPHING,
        RECORDING,
        FINISHING,
        FAILED,
    ];
}

/// What [`CAMERA_WINDOW_STATE`] says as the window comes to the state
/// `word` ([`state`]).
const WINDOW_STATE: &str = "the window's state: ";

/// The text of [`CAMERA_WINDOW_STATE`] for the state `word`: `the
/// window's state: <word>`.
#[must_use]
pub fn said_window_state(word: &str) -> String {
    format!("{WINDOW_STATE}{word}")
}

/// The state's word a text of [`CAMERA_WINDOW_STATE`] says, one of
/// [`state::ALL`]; none for any other text.
#[must_use]
pub fn heard_window_state(text: &str) -> Option<&'static str> {
    let word = text.strip_prefix(WINDOW_STATE)?;
    state::ALL.into_iter().find(|known| *known == word)
}

/// What [`CAMERA_FRAMES_COUNTED`] counts: the frames the camera sent over
/// a stretch, and, of a video, those that reached its encoder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Counted {
    /// The frames the camera sent the viewfinder since it began
    /// streaming, said as the mode changes.
    Viewed {
        /// The frames sent.
        sent: u64,
    },
    /// The frames the camera sent a video while it recorded, and those
    /// handed on to its encoder -- taken, or withheld there until the
    /// sound begins --, said as the video ends: a frame between the two
    /// was dropped on its way.
    Recorded {
        /// The frames sent.
        sent: u64,
        /// The frames handed on to its encoder.
        taken: u64,
    },
}

/// What [`CAMERA_FRAMES_COUNTED`] says of the viewfinder before its count.
const VIEWED_BEFORE: &str = "frames: the camera sent the viewfinder ";

/// What [`CAMERA_FRAMES_COUNTED`] says of the viewfinder after its count.
const VIEWED_AFTER: &str = " since it began streaming";

/// What [`CAMERA_FRAMES_COUNTED`] says of a video before its count sent.
const RECORDED_BEFORE: &str = "frames: the camera sent the video ";

/// What [`CAMERA_FRAMES_COUNTED`] says of a video between its counts.
const RECORDED_BETWEEN: &str = ", its encoder was handed ";

/// The text of [`CAMERA_FRAMES_COUNTED`] for `counted`: `frames: the
/// camera sent the viewfinder <sent> since it began streaming`, or
/// `frames: the camera sent the video <sent>, its encoder was handed
/// <taken>`.
#[must_use]
pub fn said_frames(counted: Counted) -> String {
    match counted {
        Counted::Viewed { sent } => format!("{VIEWED_BEFORE}{sent}{VIEWED_AFTER}"),
        Counted::Recorded { sent, taken } => {
            format!("{RECORDED_BEFORE}{sent}{RECORDED_BETWEEN}{taken}")
        }
    }
}

/// The counts a text of [`CAMERA_FRAMES_COUNTED`] says, where it is one
/// [`said_frames`] writes; none for any other text.
#[must_use]
pub fn heard_frames(text: &str) -> Option<Counted> {
    let counted = if let Some(rest) = text.strip_prefix(VIEWED_BEFORE) {
        Counted::Viewed {
            sent: rest.strip_suffix(VIEWED_AFTER)?.parse().ok()?,
        }
    } else {
        let (sent, taken) = text
            .strip_prefix(RECORDED_BEFORE)?
            .split_once(RECORDED_BETWEEN)?;
        Counted::Recorded {
            sent: sent.parse().ok()?,
            taken: taken.parse().ok()?,
        }
    };
    Some(counted).filter(|counted| said_frames(*counted) == text)
}

/// What the Camera said of its window that a reader of its journal follows:
/// its state ([`CAMERA_WINDOW_STATE`]), the path of its first frame
/// ([`CAMERA_FRAME_PATH`]), the frames counted ([`CAMERA_FRAMES_COUNTED`]),
/// the portal absent ([`CAMERA_PORTAL_ABSENT`]), a failure
/// ([`CAMERA_FAILED`]), a capture that failed ([`CAMERA_CAPTURE_FAILED`])
/// and the video encoder chosen or failed ([`CAMERA_VIDEO_ENCODER_CHOSEN`],
/// [`CAMERA_VIDEO_ENCODER_FAILED`]). Read here, beside the messages, so that
/// the one place that says each stays the one place its constant is used
/// (C-WARNINGS-2): the hardware test harness judges its Camera claims by
/// them (decision 0263).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Heard {
    /// The window's state.
    WindowState,
    /// The path of a frame shown.
    FramePath,
    /// The frames the camera sent and those handed on.
    FramesCounted,
    /// The camera portal is not there.
    PortalAbsent,
    /// The camera could not be shown.
    Failed,
    /// A capture could not be made.
    CaptureFailed,
    /// The video encoder chosen.
    VideoEncoderChosen,
    /// A video encoder that failed.
    VideoEncoderFailed,
}

impl Heard {
    /// Its message.
    #[must_use]
    pub fn message(self) -> &'static atomos_catalogue::Entry {
        match self {
            Self::WindowState => &CAMERA_WINDOW_STATE,
            Self::FramePath => &CAMERA_FRAME_PATH,
            Self::FramesCounted => &CAMERA_FRAMES_COUNTED,
            Self::PortalAbsent => &CAMERA_PORTAL_ABSENT,
            Self::Failed => &CAMERA_FAILED,
            Self::CaptureFailed => &CAMERA_CAPTURE_FAILED,
            Self::VideoEncoderChosen => &CAMERA_VIDEO_ENCODER_CHOSEN,
            Self::VideoEncoderFailed => &CAMERA_VIDEO_ENCODER_FAILED,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Counted, heard_frames, heard_window_state, said_frames, said_window_state, state};

    /// Verifies: M22.33. Technique: partition. Oracle: specification.
    ///
    /// Every count said is heard as itself, the words as written; a text
    /// of another form, a count with a sign or a leading nought, is not.
    #[test]
    fn every_count_said_is_heard_as_itself_and_nothing_else_is() {
        for counted in [
            Counted::Viewed { sent: 0 },
            Counted::Viewed { sent: 300 },
            Counted::Recorded {
                sent: 600,
                taken: 598,
            },
            Counted::Recorded {
                sent: u64::MAX,
                taken: 0,
            },
        ] {
            assert_eq!(heard_frames(&said_frames(counted)), Some(counted));
        }
        assert_eq!(
            said_frames(Counted::Viewed { sent: 300 }),
            "frames: the camera sent the viewfinder 300 since it began streaming"
        );
        assert_eq!(
            said_frames(Counted::Recorded {
                sent: 600,
                taken: 598
            }),
            "frames: the camera sent the video 600, its encoder was handed 598"
        );
        for text in [
            "frames: the camera sent the viewfinder 300",
            "frames: the camera sent the viewfinder +300 since it began streaming",
            "frames: the camera sent the viewfinder 0300 since it began streaming",
            "frames: the camera sent the video 600",
            "frames: the camera sent the video 600, its encoder was handed -1",
            "frames: the camera sent the video x, its encoder was handed 1",
            "the window's state: viewing",
        ] {
            assert_eq!(heard_frames(text), None, "{text}");
        }
    }

    #[test]
    fn every_state_said_is_heard_as_its_word_and_nothing_else_is() {
        for word in state::ALL {
            assert_eq!(heard_window_state(&said_window_state(word)), Some(word));
        }
        assert_eq!(
            said_window_state(state::VIEWING),
            "the window's state: viewing"
        );
        assert_eq!(heard_window_state("the window's state: dreaming"), None);
        assert_eq!(heard_window_state("viewing"), None);
        assert_eq!(heard_window_state("the window's state: viewing "), None);
    }
}
