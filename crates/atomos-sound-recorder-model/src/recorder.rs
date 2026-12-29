// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `vocalis`: `src/recorderWidget.ts`; ported to Rust, a fourth state while the end of
//! stream is waited for.
//!
//! The recorder's states and the commands each allows (upstream's
//! `RecorderState` and the `recorder.*` actions' enabled states,
//! `src/recorderWidget.ts`).
//!
//! Upstream has three states and stops at once. Here stopping and
//! cancelling wait for the encoder's end of stream, so that the last audio
//! is written and the container is finished (FLAC's length, MP3's header),
//! and a fourth state, [`State::Finishing`], allows nothing while they do.
//!
//! | State | start | pause | resume | stop | cancel |
//! |---|---|---|---|---|---|
//! | idle | yes | | | | |
//! | recording | | yes | | yes | yes |
//! | paused | | | yes | yes | yes |
//! | finishing | | | | | |

/// What the recorder is doing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum State {
    /// Nothing: a recording may start.
    #[default]
    Idle,
    /// Recording.
    Recording,
    /// Recording, paused.
    Paused,
    /// Waiting for the end of the stream, to keep or delete the recording.
    Finishing,
}

/// A command of the recorder: one of its actions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Command {
    /// Starts a recording (`recorder.start`).
    Start,
    /// Pauses it (`recorder.pause`).
    Pause,
    /// Resumes it (`recorder.resume`).
    Resume,
    /// Stops it and keeps it (`recorder.stop`).
    Stop,
    /// Stops it and deletes it, unless the deletion is undone
    /// (`recorder.cancel`).
    Cancel,
}

impl Command {
    /// Every command, in the order of its actions' table.
    pub const ALL: [Self; 5] = [
        Self::Start,
        Self::Pause,
        Self::Resume,
        Self::Stop,
        Self::Cancel,
    ];

    /// The name of its action in the group `recorder`.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Start => "start",
            Self::Pause => "pause",
            Self::Resume => "resume",
            Self::Stop => "stop",
            Self::Cancel => "cancel",
        }
    }
}

impl State {
    /// The state `command` leads to from this one; nothing where this state
    /// does not allow it.
    #[must_use]
    pub const fn after(self, command: Command) -> Option<Self> {
        match (self, command) {
            (Self::Idle, Command::Start) | (Self::Paused, Command::Resume) => Some(Self::Recording),
            (Self::Recording, Command::Pause) => Some(Self::Paused),
            (Self::Recording | Self::Paused, Command::Stop | Command::Cancel) => {
                Some(Self::Finishing)
            }
            _ => None,
        }
    }

    /// Whether this state allows `command`: its action is enabled.
    #[must_use]
    pub const fn allows(self, command: Command) -> bool {
        self.after(command).is_some()
    }

    /// Whether a recording is under way: a recording, paused or not, that
    /// is not finished yet.
    #[must_use]
    pub const fn is_active(self) -> bool {
        !matches!(self, Self::Idle)
    }
}
