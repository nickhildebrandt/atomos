// SPDX-License-Identifier: GPL-3.0-or-later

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
//! | State | picture | start | stop | switch | mode |
//! |---|---|---|---|---|---|
//! | asking | | | | | |
//! | refused | | | | | |
//! | absent | | | | | yes |
//! | opening | | | | yes | yes |
//! | viewing | in picture mode | in video mode | | yes | yes |
//! | photographing | | | | | |
//! | recording | | | yes | | |
//! | finishing | | | | | |
//! | failed | | | | yes | yes |
//!
//! **F** (upstream issue #314): a recording whose window closes is ended
//! -- its end of stream sent and the file finished -- rather than left
//! broken. A recording whose own branch fails ends as written
//! ([`Event::Written`] from [`State::Recording`]), and the camera shows on;
//! a camera whose stream fails ([`Event::Failure`]) fails whatever it was
//! doing, the portal's and the provider's failures before any camera
//! showed among them.

/// What a capture takes: a picture or a video (the schema's
/// `capture-mode`; upstream's third, code detection, is not ported).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum Mode {
    /// A picture, the default.
    #[default]
    Picture,
    /// A video.
    Video,
}

impl Mode {
    /// Both modes.
    pub const ALL: [Self; 2] = [Self::Picture, Self::Video];

    /// Its nick in the settings' schema.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Picture => "picture",
            Self::Video => "video",
        }
    }
}

/// What the capture is doing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum State {
    /// The Camera portal is asked for the cameras.
    #[default]
    Asking,
    /// The person or the system refused the camera: final, until the
    /// permission is changed in Settings and the Camera started again.
    Refused,
    /// No camera is connected.
    Absent,
    /// A camera is being opened: its pipeline starts.
    Opening,
    /// The viewfinder shows the camera.
    Viewing,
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
    pub const ALL: [Self; 9] = [
        Self::Asking,
        Self::Refused,
        Self::Absent,
        Self::Opening,
        Self::Viewing,
        Self::Photographing,
        Self::Recording,
        Self::Finishing,
        Self::Failed,
    ];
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
    /// Changes between pictures and videos.
    ChangeMode,
}

impl Command {
    /// Every command.
    pub const ALL: [Self; 5] = [
        Self::TakePicture,
        Self::StartRecording,
        Self::StopRecording,
        Self::SwitchCamera,
        Self::ChangeMode,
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
}

/// The state `event` leads to from `state` in `mode`: `state` itself where
/// the event changes nothing.
#[must_use]
pub const fn after(state: State, mode: Mode, event: Event) -> State {
    match (state, event) {
        (
            State::Opening
            | State::Viewing
            | State::Photographing
            | State::Recording
            | State::Finishing
            | State::Failed,
            Event::Lost { cameras: 0 },
        )
        | (State::Asking, Event::Granted { cameras: 0 })
        | (State::Opening | State::Viewing | State::Failed | State::Absent, Event::Cameras(0)) => {
            State::Absent
        }
        (State::Asking, Event::Granted { .. })
        | (State::Absent | State::Failed, Event::Cameras(_))
        | (
            State::Opening
            | State::Viewing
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
        (State::Opening, Event::Streaming)
        | (State::Photographing | State::Recording | State::Finishing, Event::Written) => {
            State::Viewing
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
        Command::ChangeMode => matches!(state, State::Absent | State::Viewing | State::Failed),
        _ => after(state, mode, Event::Command(command)) != state,
    }
}
