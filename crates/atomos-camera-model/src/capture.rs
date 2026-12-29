// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `snapshot`: `aperture/src/enums.rs`, `src/enums.rs`, `src/widgets/camera_controls.rs`,
//! `src/widgets/shutter_button.rs`; ported to Rust as one state machine of the window's
//! capture.
//!
//! The states of the window's capture and the commands each allows.
//!
//! New in the port: upstream spreads them over Aperture's
//! `ViewfinderState` (loading, ready, no cameras, error;
//! `aperture/src/enums.rs`), the viewfinder's `is_recording`
//! (`aperture/src/viewfinder.rs:89`) and the shutter's mode
//! (`src/enums.rs`, `ShutterMode`). Here one state says what the window
//! shows and which of its commands it takes, and [`after`] is the one
//! function that moves it.
//!
//! | State | picture | start | stop | switch | mode | count | cancel |
//! |---|---|---|---|---|---|---|---|
//! | asking | | | | | | | |
//! | unserved | | | | | yes | | |
//! | refused | | | | | | | |
//! | absent | | | | | yes | | |
//! | opening | | | | yes | yes | | |
//! | viewing | in picture mode | in video mode | | yes | yes | in picture and video mode | |
//! | counting | | | | | | | yes |
//! | photographing | | | | | | | |
//! | recording | | | yes | | | | |
//! | finishing | | | | | | | |
//! | failed | | | | yes | yes | | |
//!
//! The countdown (upstream's `countdown` setting, `src/widgets/window.rs`)
//! defers the shutter's command: [`Command::Count`] starts it from the
//! viewfinder, [`Command::Cancel`] -- the shutter pressed again -- ends it,
//! and [`Event::Elapsed`] returns to the viewfinder, where the window
//! gives the command it deferred. While it counts, nothing else is taken:
//! a camera switched or a mode changed under a countdown would take a
//! picture the person did not frame. In the code mode
//! ([`Mode::Code`]) the shutter takes nothing: codes are read from the
//! viewfinder as it shows.
//!
//! **F** (upstream issue #314): a recording whose window closes is ended
//! -- its end of stream sent and the file finished -- rather than left
//! broken. A recording whose own branch fails ends as written
//! ([`Event::Written`] from [`State::Recording`]), and the camera shows on;
//! a camera whose stream fails ([`Event::Failure`]) fails whatever it was
//! doing, the portal's and the provider's failures before any camera
//! showed among them.
//!
//! A bus without a Camera portal ([`Event::Unserved`]) is no failure but
//! a state of the system: the window waits in [`State::Unserved`] until a
//! portal comes on the bus ([`Event::Served`]), and asks it then, as a
//! camera plugged in later is shown (decision 0223, point 9).

use atomos_journal::message::camera::state;

/// What a capture takes: a picture or a video, or nothing while codes are
/// read (the schema's `capture-mode`, upstream's three).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum Mode {
    /// A picture, the default.
    #[default]
    Picture,
    /// A video.
    Video,
    /// No capture: the QR codes the viewfinder shows are read.
    Code,
}

impl Mode {
    /// Every mode.
    pub const ALL: [Self; 3] = [Self::Picture, Self::Video, Self::Code];

    /// Its nick in the settings' schema (upstream's `qr-detection` for
    /// the code mode).
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Picture => "picture",
            Self::Video => "video",
            Self::Code => "qr-detection",
        }
    }

    /// The mode the settings' nick `word` names; the picture mode, the
    /// schema's default, for any other.
    #[must_use]
    pub fn of(word: &str) -> Self {
        Self::ALL
            .into_iter()
            .find(|mode| mode.word() == word)
            .unwrap_or_default()
    }
}

/// What the capture is doing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum State {
    /// The Camera portal is asked for the cameras.
    #[default]
    Asking,
    /// The session bus has no Camera portal: no connection owns its name,
    /// and the bus can start none. The portal is asked once one comes.
    Unserved,
    /// The person or the system refused the camera: final, until the
    /// permission is changed in Settings and the Camera started again.
    Refused,
    /// No camera is connected.
    Absent,
    /// A camera is being opened: its pipeline starts.
    Opening,
    /// The viewfinder shows the camera.
    Viewing,
    /// A countdown runs, after which the shutter's command is given.
    Counting,
    /// A picture is being taken and written.
    Photographing,
    /// A video is being recorded.
    Recording,
    /// A video's end is being written.
    Finishing,
    /// The camera failed; another camera, or this one again, may open.
    Failed,
}

impl State {
    /// Every state, in the order of the table above.
    pub const ALL: [Self; 11] = [
        Self::Asking,
        Self::Unserved,
        Self::Refused,
        Self::Absent,
        Self::Opening,
        Self::Viewing,
        Self::Counting,
        Self::Photographing,
        Self::Recording,
        Self::Finishing,
        Self::Failed,
    ];

    /// Its word, one of its own: what the window says in the journal as it
    /// comes to the state, so that a reader -- a test of the whole machine
    /// and the hardware harness's camera claims among them -- knows which
    /// page it shows without looking at it. The words are the journal's
    /// catalogue's ([`atomos_journal::message::camera::state`]), defined
    /// once for the Camera and its readers.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Asking => state::ASKING,
            Self::Unserved => state::UNSERVED,
            Self::Refused => state::REFUSED,
            Self::Absent => state::ABSENT,
            Self::Opening => state::OPENING,
            Self::Viewing => state::VIEWING,
            Self::Counting => state::COUNTING,
            Self::Photographing => state::PHOTOGRAPHING,
            Self::Recording => state::RECORDING,
            Self::Finishing => state::FINISHING,
            Self::Failed => state::FAILED,
        }
    }

    /// What the window says in the journal as it comes to the state
    /// ([`atomos_journal::message::camera::CAMERA_WINDOW_STATE`]): `the
    /// window's state: <word>` ([`State::word`]). The page each state shows
    /// follows from it alone, so a reader of the journal knows the window's
    /// screen without looking at it -- the first screen of a camera
    /// answered or refused, absent or failed, which a test of the whole
    /// machine waits for by this entry before it looks.
    #[must_use]
    pub fn said(self) -> String {
        atomos_journal::message::camera::said_window_state(self.word())
    }
}

/// A command a person gives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Command {
    /// Takes a picture.
    TakePicture,
    /// Starts a video.
    StartRecording,
    /// Stops it.
    StopRecording,
    /// Opens the next camera.
    SwitchCamera,
    /// Changes between pictures, videos and codes.
    ChangeMode,
    /// Starts a countdown, after which the shutter's command is given.
    Count,
    /// Ends a countdown before it elapsed: nothing is taken.
    Cancel,
}

impl Command {
    /// Every command.
    pub const ALL: [Self; 7] = [
        Self::TakePicture,
        Self::StartRecording,
        Self::StopRecording,
        Self::SwitchCamera,
        Self::ChangeMode,
        Self::Count,
        Self::Cancel,
    ];
}

/// What happens to the capture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Event {
    /// The portal granted the camera, and `cameras` are connected.
    Granted {
        /// The cameras connected.
        cameras: usize,
    },
    /// The portal refused the camera.
    Denied,
    /// The session bus has no Camera portal to ask.
    Unserved,
    /// A Camera portal came on the session bus, which has had none.
    Served,
    /// A camera was connected or disconnected, the one shown, if any, still
    /// connected: this many are now.
    Cameras(usize),
    /// The camera shown was disconnected: this many others are connected.
    Lost {
        /// The cameras still connected.
        cameras: usize,
    },
    /// The camera's first frame arrived.
    Streaming,
    /// A person gave a command.
    Command(Command),
    /// The picture, or the video's end, is written.
    Written,
    /// The camera's pipeline failed.
    Failure,
    /// The countdown elapsed: the deferred command is given next.
    Elapsed,
}

/// The state `event` leads to from `state` in `mode`: `state` itself where
/// the event changes nothing.
#[must_use]
pub const fn after(state: State, mode: Mode, event: Event) -> State {
    match (state, event) {
        (
            State::Opening
            | State::Viewing
            | State::Counting
            | State::Photographing
            | State::Recording
            | State::Finishing
            | State::Failed,
            Event::Lost { cameras: 0 },
        )
        | (State::Asking, Event::Granted { cameras: 0 })
        | (
            State::Opening | State::Viewing | State::Counting | State::Failed | State::Absent,
            Event::Cameras(0),
        ) => State::Absent,
        (State::Asking, Event::Granted { .. })
        | (State::Absent | State::Failed, Event::Cameras(_))
        | (
            State::Opening
            | State::Viewing
            | State::Counting
            | State::Photographing
            | State::Recording
            | State::Finishing
            | State::Failed,
            Event::Lost { .. },
        )
        | (
            State::Viewing | State::Failed | State::Opening,
            Event::Command(Command::SwitchCamera),
        ) => State::Opening,
        (State::Asking, Event::Denied) => State::Refused,
        (State::Asking, Event::Unserved) => State::Unserved,
        (State::Unserved, Event::Served) => State::Asking,
        (State::Opening, Event::Streaming)
        | (State::Photographing | State::Recording | State::Finishing, Event::Written)
        | (State::Counting, Event::Command(Command::Cancel) | Event::Elapsed) => State::Viewing,
        (State::Viewing, Event::Command(Command::Count))
            if matches!(mode, Mode::Picture | Mode::Video) =>
        {
            State::Counting
        }
        (State::Viewing, Event::Command(Command::TakePicture)) if matches!(mode, Mode::Picture) => {
            State::Photographing
        }
        (State::Viewing, Event::Command(Command::StartRecording))
            if matches!(mode, Mode::Video) =>
        {
            State::Recording
        }
        (State::Recording, Event::Command(Command::StopRecording)) => State::Finishing,
        (
            State::Asking
            | State::Opening
            | State::Viewing
            | State::Counting
            | State::Photographing
            | State::Recording
            | State::Finishing,
            Event::Failure,
        ) => State::Failed,
        _ => state,
    }
}

/// Whether `state` takes `command` in `mode`: its control is sensitive.
/// A command is taken where it moves the state; [`Command::SwitchCamera`]
/// also while a camera opens, so that one that does not open can be left;
/// and [`Command::ChangeMode`], which moves none, where no capture runs
/// and a camera may show.
#[must_use]
pub fn allows(state: State, mode: Mode, command: Command) -> bool {
    match command {
        Command::ChangeMode | Command::SwitchCamera if state == State::Opening => true,
        Command::ChangeMode => matches!(
            state,
            State::Unserved | State::Absent | State::Viewing | State::Failed
        ),
        _ => after(state, mode, Event::Command(command)) != state,
    }
}
