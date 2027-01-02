// SPDX-License-Identifier: Apache-2.0

//! `camera-path` and `camera-record`: the Camera worked on the machine's
//! own camera as a person works it, its frames timed by what the display
//! showed (roadmap M22.33's camera case and M22.299's open part; decisions
//! 0223, 0330 and 0263).
//!
//! - **`camera-path`**: the time from the Camera's start to its first
//!   picture on the screen and from the camera's opening to it, the frame
//!   rate and the frames dropped while the viewfinder shows, and the
//!   video and picture modes switched once each.
//! - **`camera-record`**: a video of twenty seconds (`--seconds`) recorded,
//!   the encoder that ran it named -- the graphics card's or the
//!   processor's -- the Camera's processor time and the frames dropped
//!   while it records; the video's playing waits for a player of video
//!   (roadmap M22.28), and the claim says so.
//!
//! **How it is driven: as a person drives it.** The Camera is started as
//! its desktop entry starts it, through its own unit in the person's
//! manager (`app-<id>.service`, decision 0239; [`crate::manager`]), which
//! is what the shell does when a person opens it; the overview's search on
//! the way there is the app-starts claims' (laptopappstarts), not the
//! camera's. Everything after the start is the harness's virtual keyboard
//! ([`crate::injection`]), by the Camera's own keys (its porting record's
//! key table): R the video mode, P the picture mode, T the shutter --
//! taking a video in the video mode, stopping it. The QR code mode has no
//! key of its own (the porting record's D4) and is not reached by a key:
//! it is not switched to. The keys write the Camera's own setting of its
//! mode, which the claim leaves on the picture mode (`camera-path`) or the
//! video mode (`camera-record`): the Camera says no mode in its journal,
//! so the person's is not known to be put back, and the record says so.
//!
//! **The consent.** The Camera asks the Camera portal for the camera
//! (decision 0223), which grants it from a permission it keeps or asks the
//! person. The window says its state in the journal as it comes to it
//! ([`atomos_journal::message::camera::CAMERA_WINDOW_STATE`]), the
//! catalogue's words ([`state`]). Where the window says `asking` and no
//! state after it within [`ASKED`] of that, the portal is asking the
//! person: the harness answers as the machine's person, once, by Return --
//! assumed to be the access dialog's grant: no such dialog exists yet, and
//! whether a keyboard's Return may grant a camera is M22.175's open
//! requirement -- and the record says that it was asked; where a state
//! comes within it, the portal answered from what it kept, and the record
//! says that it was not asked. The grant is not withdrawn after: which
//! store atomos's own portal keeps it in (M22.44, M22.175) is not decided,
//! and its withdrawal is carried by atomos's permission service (roadmap
//! M22.174); the record says so.
//!
//! **What is judged.** The display's own trace ([`atomos_frametrace`]),
//! recorded with every blank counted ([`Blanks::Every`]): each flip of the
//! output is a frame shown -- the viewfinder is the only thing that changes
//! while the Camera shows, the pointer still -- at its blank's time. The
//! Camera says as it shows its first frame how its frames take
//! ([`Heard::FramePath`]); the first flip from then is its first picture
//! on the screen. A frame dropped is a frame the camera sent that the
//! screen did not show, or the video does not hold, read two ways. First
//! by count: the Camera says how many frames the camera sent the
//! viewfinder as the mode changes, and how many it sent a video and how
//! many reached its encoder as the video ends
//! ([`Heard::FramesCounted`]); the frames sent are held against the
//! frames shown ([`ON_THEIR_WAY`] apart) and those that reached the
//! encoder (`dropped-frames`), so that a viewfinder that steadily shows
//! every other frame, or a video whose queue dropped half its frames, is
//! said. Then by what was shown: the frames' own cadence around a frame
//! -- the lower median of the times between the frames near it, the
//! camera's period there -- stretched past half a refresh by the frames
//! missing ([`dropped`], `dropped-by-gaps`); a camera that lowers its rate
//! in the dark drops none by it. The Camera keeps its mode from one start
//! to the next, so `camera-path` chooses the picture mode first and
//! watches from [`SWITCH`] after it, and each of its switches changes the
//! mode. A mode
//! switch is the longest time the viewfinder stood still around its key
//! ([`switched_ns`]). Bounds: the first picture within [`FIRST_PICTURE`] of
//! the camera's opening (M22.178's bound), no frame dropped while the
//! viewfinder shows or from a video's start to the shutter that stops it
//! (M22.33's "no dropped frame"), and the viewfinder never still for
//! [`SWITCH`] at a switch; the time to the first picture from the Camera's
//! start, the frame rate, a mode switch, the processor's share and the
//! encoder are recorded. These are figures: by the measuring order of
//! 2026-12-30 they are asked once the base they measure has landed.
//!
//! **Privacy.** Figures only: the harness reads no frame and no pixel --
//! the trace holds the display's times, the journal the Camera's words --
//! and the video is never read, copied or looked at. The Camera's
//! folders of pictures and videos ([`capture_folders`]) are listed by name
//! before the Camera starts and again once its unit is stopped; each
//! capture that came meanwhile -- the video recorded, one an encoder that
//! gave way began, one the stop finished, a picture a stray shutter took
//! -- is removed by that exact name, on every way out, the claim failed or
//! not, and a video begun that came into neither makes the run invalid.
//!
//! **What makes each claim fail** (each shown by its tests): the camera
//! held by another program -- the Camera's stream fails and its window
//! says `failed`, or no first frame comes -- and no encoder of video on
//! the machine -- the Camera says it could not record ([`Heard::CaptureFailed`])
//! and the window stays on the viewfinder -- and a recording that ends
//! before its shutter stops it.

use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

use atomos_directories::user::{self, Directory};
use atomos_frametrace::frames::{self, Output};
use atomos_frametrace::trace;
use atomos_journal::message::camera::{
    Counted, Heard, MESSAGES, heard_frames, heard_window_state, state,
};
use atomos_node::journal::file::Entry;
use atomos_statistics::{Level, Sample};
use atomos_syscall::fs::{self, AtFlags, Mode, OFlags, ResolveFlags};
use atomos_syscall::uinput::{KEY_ENTER, KEY_P, KEY_R, KEY_T};
use atomos_syscall_process::Errno;

use super::resize::{self, Person};
use crate::command::Settings;
use crate::injection::{self, Blanks, Hardware, Timing, Typing};
use crate::journal_reader::{self, Journals};
use crate::machine::Machine;
use crate::manager::{Manager, Starts};
use crate::memory;
use crate::pace::Wall;
use crate::record::{Measure, Record, Unit, Verdict};
use crate::session;
use crate::starts::{App, kit};

/// What `camera-path` traces to.
pub const PATH_REQUIREMENTS: [&str; 6] = ["M22.33", "M22.178", "R22.17", "R22.22", "0223", "0263"];

/// What `camera-record` traces to.
pub const RECORD_REQUIREMENTS: [&str; 6] = ["M22.299", "M22.33", "R22.20", "0330", "0223", "0263"];

/// The Camera's program, by atomos's one table of programs.
pub const PROGRAM: &str = atomos_programs::CAMERA.name;

/// How long the window is given from the Camera's start to its first
/// state: a liveness bound.
pub const STATED: Duration = Duration::from_secs(10);

/// How long the portal is given to answer from a permission it keeps once
/// the window said it asks: past it, it is asking the person.
pub const ASKED: Duration = Duration::from_secs(3);

/// How long the portal is given to answer once the harness answered its
/// dialog.
pub const ANSWERED: Duration = Duration::from_secs(10);

/// How long a camera is given from its opening to its first frame shown,
/// as a liveness bound: what is judged is [`FIRST_PICTURE`].
pub const FIRST_FRAME: Duration = Duration::from_secs(10);

/// The bound of the time from the camera's opening to its first picture on
/// the screen: M22.178's "the first frame within 1 s".
pub const FIRST_PICTURE: Duration = Duration::from_secs(1);

/// How long the viewfinder is watched in `camera-path` where `--seconds`
/// says nothing.
pub const VIEWING: Duration = Duration::from_secs(10);

/// How long a mode switch is given before the next step, its frames
/// watched.
pub const SWITCH: Duration = Duration::from_secs(2);

/// How long the viewfinder shows in `camera-record` before the video
/// mode is chosen.
pub const SHOWING: Duration = Duration::from_secs(2);

/// How long a video is recorded where `--seconds` says nothing: the
/// brief's twenty seconds.
pub const RECORDING: Duration = Duration::from_secs(20);

/// How long a recording is given to start once the shutter was pressed.
pub const STARTED: Duration = Duration::from_secs(10);

/// The frames the camera sent the viewfinder that are on their way to the
/// screen as the Camera counts them: one in the viewfinder's queue and one
/// the compositor holds for its next refresh. The count said as the mode
/// changes holds them, the frames shown by then do not, so that they are
/// not taken for frames dropped.
pub const ON_THEIR_WAY: u64 = 2;

/// The longest countdown the Camera offers before its shutter's command
/// (its `countdown` setting's ten seconds): a person's countdown runs
/// before the recording, which is timed from its start.
pub const COUNTDOWN: Duration = Duration::from_secs(10);

/// How long a recording's end is given to be written.
pub const FINISHED: Duration = Duration::from_secs(30);

/// The folder under the person's pictures and videos directories the
/// Camera keeps its captures in (atomos-camera's `places`, upstream's).
pub const FOLDER: &str = "Camera";

/// How many times between frames on each side of one judge its period
/// ([`dropped`]): a third of a second at thirty frames a second.
pub const NEIGHBOURS: usize = 5;

/// How long a key is held, and the pause after it is let go.
pub const STROKE: Duration = Duration::from_millis(20);

/// Which of the two claims.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Use {
    /// The viewfinder: the first picture, the frames, the modes.
    Path,
    /// A video recorded and handed to its player.
    Record,
}

impl Use {
    /// The claim's word.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Path => "camera-path",
            Self::Record => "camera-record",
        }
    }

    /// What it traces to.
    fn requirements(self) -> &'static [&'static str] {
        match self {
            Self::Path => &PATH_REQUIREMENTS,
            Self::Record => &RECORD_REQUIREMENTS,
        }
    }

    /// How long it watches, where `--seconds` says nothing.
    const fn default_seconds(self) -> Duration {
        match self {
            Self::Path => VIEWING,
            Self::Record => RECORDING,
        }
    }
}

/// One entry of the Camera's: its message, its text and when journald
/// received it, in microseconds of the boot's monotonic clock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Said {
    /// The catalogue's message.
    pub message: &'static atomos_catalogue::Entry,
    /// The text.
    pub text: String,
    /// When journald received it.
    pub at_us: u64,
}

impl Said {
    /// The window's state it says, where it is [`Heard::WindowState`].
    fn state(&self) -> Option<&'static str> {
        (self.message == Heard::WindowState.message())
            .then(|| heard_window_state(&self.text))
            .flatten()
    }

    /// The entry as the record says it.
    fn said(&self) -> String {
        format!("{}: {}", self.message.id, self.text)
    }
}

atomos_error::error! {
    /// Why the Camera was not followed, its captures not taken back or the
    /// display's trace not judged.
    #[derive(Debug)]
    pub enum Error {
        /// The journal could not be read or waited for.
        #[error(transparent)]
        Unheard(#[from] journal_reader::Error),
        /// The journal was waited for before it was listened to.
        #[error("the journal was not listened to")]
        Unlistened,
        /// A key was not pressed, or the display's trace not taken.
        #[error(transparent)]
        Undriven(#[from] injection::Error),
        /// A folder of the Camera's lies outside the person's home.
        #[error(
            "the Camera's folder {} is outside the person's home: no capture is taken back there", .0.display()
        )]
        Outside(PathBuf),
        /// A folder of the Camera's could not be listed.
        #[error("the Camera's folder {} is not read", folder.display())]
        Unlisted {
            /// The folder.
            folder: PathBuf,
            /// Why.
            #[source]
            source: std::io::Error,
        },
        /// A path to remove names no file in a folder.
        #[error("{} names no file in a folder", .0.display())]
        Nameless(PathBuf),
        /// A path to remove is no capture in the person's home.
        #[error("{} is no capture in the person's home: it is not removed", .0.display())]
        NoCapture(PathBuf),
        /// A capture's folder was not reached beneath the machine's root
        /// without a symbolic link, or not read.
        #[error("{} was not removed: its folder was not {what}", path.display())]
        Unreached {
            /// The capture.
            path: PathBuf,
            /// What was not done to its folder.
            what: &'static str,
            /// What the kernel answered.
            #[source]
            source: Errno,
        },
        /// A capture's folder is another user's.
        #[error("{} was not removed: its folder is user {owner}'s, not the person's", path.display())]
        Foreign {
            /// The capture.
            path: PathBuf,
            /// The folder's owner.
            owner: u32,
        },
        /// A capture's name was not taken away.
        #[error("{} was not removed", path.display())]
        Unremoved {
            /// The capture.
            path: PathBuf,
            /// What the kernel answered.
            #[source]
            source: Errno,
        },
        /// The display's trace does not read.
        #[error(transparent)]
        Unparsed(#[from] trace::Error),
        /// The display's trace makes no one output's frames.
        #[error(transparent)]
        Unframed(#[from] frames::Refused),
        /// The display's trace lost events.
        #[error("the trace lost events: {kept} of {written} kept, {losses} losses said")]
        Lost {
            /// The events kept.
            kept: u64,
            /// The events written.
            written: u64,
            /// The lines that said events were lost.
            losses: u64,
        },
        /// The display's trace holds atomic commits without their return.
        #[error("the trace holds no return of {0} atomic commits")]
        Unreturned(u64),
        /// The display's trace holds no two blanks to time a refresh by.
        #[error("the trace holds no two blanks one refresh apart")]
        Unrefreshed,
    }
}

/// What the claim asks of the machine beside the keyboard and the
/// person's manager: the seam its tests replace.
pub trait Watched {
    /// From now on, the Camera's entries are heard: none before.
    ///
    /// # Errors
    ///
    /// [`Error::Unheard`] where the journal cannot be read.
    fn listen(&mut self) -> Result<(), Error>;

    /// The Camera's entries since the last asked, oldest first, waited for
    /// at most `bound` until there is one; none where none came.
    ///
    /// # Errors
    ///
    /// [`Error::Unheard`] where the journal cannot be waited for, and
    /// [`Error::Unlistened`] where it was not listened to.
    fn said(&mut self, bound: Duration) -> Result<Vec<Said>, Error>;

    /// What of the journal could not be read, a line each.
    fn unread(&mut self) -> Vec<String>;

    /// The processor time the Camera's unit spent, its main process `pid`,
    /// in microseconds; none where it is not read.
    fn spent_us(&mut self, pid: u32) -> Option<u64>;

    /// The captures in the Camera's folders ([`capture_folders`]), by
    /// name, in order; none of a folder that is not there.
    ///
    /// # Errors
    ///
    /// [`Error::Outside`] where a folder is outside the person's home, and
    /// [`Error::Unlisted`] where one is not read.
    fn captures(&mut self) -> Result<Vec<PathBuf>, Error>;

    /// The file `path` removed by its exact name.
    ///
    /// # Errors
    ///
    /// As [`removed`]: where it is not removed.
    fn removed(&mut self, path: &Path) -> Result<(), Error>;
}

/// The machine's journal, processes and files, of the person's Camera.
#[derive(Debug)]
pub struct Machined<'a> {
    machine: &'a Machine,
    person: Person,
    unit: String,
    journals: Option<Journals>,
    unread: Vec<String>,
}

impl<'a> Machined<'a> {
    /// The Camera's unit `unit` of `person` on `machine`.
    #[must_use]
    pub fn new(machine: &'a Machine, person: Person, unit: String) -> Self {
        Self {
            machine,
            person,
            unit,
            journals: None,
            unread: Vec::new(),
        }
    }
}

/// Whether `entry` is the Camera's unit `unit`'s and one of its messages.
fn of_the_camera(entry: &Entry, unit: &str) -> bool {
    let run_by = |field: &str| entry.field(field) == Some(unit.as_bytes());
    (run_by("_SYSTEMD_USER_UNIT") || run_by("_SYSTEMD_UNIT"))
        && entry.field("MESSAGE_ID").is_some_and(|id| {
            MESSAGES
                .iter()
                .any(|message| atomos_journal::message::id(message).as_bytes() == id)
        })
}

/// `entry`, one of the Camera's ([`of_the_camera`]), as it said it.
fn heard(entry: &Entry) -> Option<Said> {
    let id = entry.field("MESSAGE_ID")?;
    let message = MESSAGES
        .iter()
        .find(|message| atomos_journal::message::id(message).as_bytes() == id)?;
    Some(Said {
        message,
        text: String::from_utf8_lossy(entry.field("MESSAGE").unwrap_or_default()).into_owned(),
        at_us: entry.monotonic,
    })
}

impl Watched for Machined<'_> {
    fn listen(&mut self) -> Result<(), Error> {
        self.journals = Some(Journals::from_now(self.machine)?);
        Ok(())
    }

    fn said(&mut self, bound: Duration) -> Result<Vec<Said>, Error> {
        let Some(journals) = self.journals.as_mut() else {
            return Err(Error::Unlistened);
        };
        let unit = self.unit.clone();
        let (entries, unread) = journals.selected(&|entry| of_the_camera(entry, &unit), bound)?;
        self.unread.extend(unread);
        Ok(entries.iter().filter_map(heard).collect())
    }

    fn unread(&mut self) -> Vec<String> {
        std::mem::take(&mut self.unread)
    }

    fn spent_us(&mut self, pid: u32) -> Option<u64> {
        let group = memory::group_of(self.machine, pid)?;
        memory::spent(self.machine, &group)
    }

    fn captures(&mut self) -> Result<Vec<PathBuf>, Error> {
        let mut captures = Vec::new();
        for folder in capture_folders(self.machine, &self.person) {
            if !beneath(&folder, &self.person.home) {
                return Err(Error::Outside(folder));
            }
            let entries = match std::fs::read_dir(self.machine.path(&folder.to_string_lossy())) {
                Ok(entries) => entries,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => {
                    return Err(Error::Unlisted {
                        folder,
                        source: error,
                    });
                }
            };
            captures.extend(
                entries
                    .filter_map(Result::ok)
                    .map(|entry| folder.join(entry.file_name()))
                    .filter(|path| capture(path, &self.person.home)),
            );
        }
        captures.sort();
        Ok(captures)
    }

    fn removed(&mut self, path: &Path) -> Result<(), Error> {
        removed(self.machine, &self.person, path)
    }
}

/// Whether `path` lies beneath `home`: absolute, `home` its start, and
/// nothing after it but names -- no `..`, no `.`.
#[must_use]
pub fn beneath(path: &Path, home: &Path) -> bool {
    path.is_absolute()
        && path.strip_prefix(home).is_ok_and(|rest| {
            rest.components()
                .all(|component| matches!(component, Component::Normal(_)))
        })
}

/// Where the person's Camera keeps its pictures and its videos: [`FOLDER`]
/// under the pictures and the videos directory the person's
/// `user-dirs.dirs` names, in the configuration home the Camera's unit has
/// (`~/.config`, the person's manager setting none), read by the one
/// reader of the file -- or under the home where it names none, as the
/// Camera does (its `places`, by GLib's reading). A picture is taken back
/// too: a shutter pressed while the picture mode holds takes one.
#[must_use]
pub fn capture_folders(machine: &Machine, person: &Person) -> [PathBuf; 2] {
    let file = person.home.join(".config").join(user::FILE);
    let paths = machine
        .text(&file.to_string_lossy())
        .ok()
        .and_then(|text| user::read(text.as_bytes(), &person.home).ok())
        .unwrap_or_default();
    [Directory::Pictures, Directory::Videos].map(|directory| {
        paths
            .get(directory)
            .map_or_else(|| person.home.clone(), Path::to_path_buf)
            .join(FOLDER)
    })
}

/// Whether `path` is a capture in `home`: a path beneath it ([`beneath`])
/// whose extension is one of a format the Camera writes a picture or a
/// video in.
#[must_use]
pub fn capture(path: &Path, home: &Path) -> bool {
    beneath(path, home)
        && path
            .extension()
            .and_then(|extension| extension.to_str())
            .and_then(atomos_encoding::recording::media_type)
            .is_some()
}

/// The video at `path` removed from `machine` by its exact name: its
/// folder opened beneath the machine's root, nothing outside it reached
/// and no symbolic link followed, held to be the person's own, and the
/// name taken away there.
/// A file already gone is no failure.
///
/// # Errors
///
/// [`Error::Nameless`] or [`Error::NoCapture`] where `path` is no video in
/// the person's home, [`Error::Unreached`] where its folder is not reached
/// so, [`Error::Foreign`] where the folder is another's, and
/// [`Error::Unremoved`] where the name is not taken away.
pub fn removed(machine: &Machine, person: &Person, path: &Path) -> Result<(), Error> {
    let refused = |what: &'static str| {
        move |source: Errno| Error::Unreached {
            path: path.to_path_buf(),
            what,
            source,
        }
    };
    let (Some(folder), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(Error::Nameless(path.to_path_buf()));
    };
    if !capture(path, &person.home) {
        return Err(Error::NoCapture(path.to_path_buf()));
    }
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW;
    let root =
        fs::open(machine.path("/").as_path(), flags, Mode::empty()).map_err(refused("reached"))?;
    let beneath = folder.strip_prefix("/").unwrap_or(folder);
    let opened = fs::openat2(
        &root,
        beneath,
        flags,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS,
    )
    .map_err(refused("reached without a symbolic link"))?;
    let owner = fs::fstat(&opened).map_err(refused("read"))?.st_uid;
    if owner != person.uid {
        return Err(Error::Foreign {
            path: path.to_path_buf(),
            owner,
        });
    }
    match fs::unlinkat(&opened, name, AtFlags::empty()) {
        Ok(()) | Err(Errno::NOENT) => Ok(()),
        Err(error) => Err(Error::Unremoved {
            path: path.to_path_buf(),
            source: error,
        }),
    }
}

/// How the camera was granted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Asked {
    /// The portal answered from what it kept, within [`ASKED`].
    No,
    /// The portal asked the person, and the harness answered by Return.
    Answered,
}

/// What the window came to after its start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Opened {
    /// The viewfinder shows the camera.
    Viewing {
        /// Whether the person was asked.
        asked: Asked,
        /// When the window came to `opening`, where it said it.
        opening_us: Option<u64>,
        /// When the Camera said its first frame shown, where it did.
        first_frame_us: Option<u64>,
    },
    /// Another end, its verdict and why.
    Ended(Verdict, String),
}

/// The Camera's entries heard, and how far its states were followed.
#[derive(Debug, Default)]
pub struct Followed {
    /// Every entry heard, oldest first.
    log: Vec<Said>,
    seen: usize,
}

impl Followed {
    /// The first state among `wanted` the window came to after those
    /// followed before, waited for at most `bound`: its word and when it
    /// was said; none within the bound. Every entry heard meanwhile is
    /// kept.
    ///
    /// # Errors
    ///
    /// As [`Watched::said`]: where the journal cannot be waited for.
    pub fn state(
        &mut self,
        watched: &mut impl Watched,
        wanted: &[&str],
        bound: Duration,
    ) -> Result<Option<(&'static str, u64)>, Error> {
        let started = Instant::now();
        loop {
            while let Some(said) = self.log.get(self.seen) {
                self.seen += 1;
                if let Some(word) = said.state().filter(|word| wanted.contains(word)) {
                    return Ok(Some((word, said.at_us)));
                }
            }
            let left = bound.saturating_sub(started.elapsed());
            let heard = watched.said(left)?;
            let (none, spent) = (heard.is_empty(), left.is_zero());
            self.log.extend(heard);
            if none || spent {
                return Ok(self.next(wanted));
            }
        }
    }

    /// The first state among `wanted` in what was heard after those
    /// followed before, followed past: none where none is.
    fn next(&mut self, wanted: &[&str]) -> Option<(&'static str, u64)> {
        while let Some(said) = self.log.get(self.seen) {
            self.seen += 1;
            if let Some(word) = said.state().filter(|word| wanted.contains(word)) {
                return Some((word, said.at_us));
            }
        }
        None
    }

    /// The first count of the frames the viewfinder was sent
    /// ([`Heard::FramesCounted`]) said at `after_us` or later, waited for
    /// at most `bound`: the frames sent and when it was said; none within
    /// the bound. Every entry heard meanwhile is kept.
    ///
    /// # Errors
    ///
    /// As [`Watched::said`]: where the journal cannot be waited for.
    pub fn viewed(
        &mut self,
        watched: &mut impl Watched,
        after_us: u64,
        bound: Duration,
    ) -> Result<Option<(u64, u64)>, Error> {
        let started = Instant::now();
        loop {
            if let Some(found) = self.viewed_since(after_us) {
                return Ok(Some(found));
            }
            let left = bound.saturating_sub(started.elapsed());
            let heard = watched.said(left)?;
            let (none, spent) = (heard.is_empty(), left.is_zero());
            self.log.extend(heard);
            if none || spent {
                return Ok(self.viewed_since(after_us));
            }
        }
    }

    /// The first count of the frames the viewfinder was sent said at
    /// `after_us` or later in what was heard.
    fn viewed_since(&self, after_us: u64) -> Option<(u64, u64)> {
        self.log
            .iter()
            .filter(|said| said.message == Heard::FramesCounted.message() && said.at_us >= after_us)
            .find_map(|said| match heard_frames(&said.text) {
                Some(Counted::Viewed { sent }) => Some((sent, said.at_us)),
                _ => None,
            })
    }

    /// The last count of a video's frames heard: those the camera sent
    /// it, and those handed on to its encoder.
    fn recorded(&self) -> Option<(u64, u64)> {
        self.log
            .iter()
            .rev()
            .filter(|said| said.message == Heard::FramesCounted.message())
            .find_map(|said| match heard_frames(&said.text) {
                Some(Counted::Recorded { sent, taken }) => Some((sent, taken)),
                _ => None,
            })
    }

    /// The last entry of `message`, where one was heard.
    fn last(&self, message: &atomos_catalogue::Entry) -> Option<&Said> {
        self.log.iter().rev().find(|said| said.message == message)
    }

    /// The text of every entry of `message`.
    fn all(&self, message: &atomos_catalogue::Entry) -> Vec<String> {
        self.log
            .iter()
            .filter(|said| said.message == message)
            .map(|said| said.text.clone())
            .collect()
    }
}

/// Every state but asking: what the window comes to once the portal
/// answered.
const ANSWERS: [&str; 6] = [
    state::UNSERVED,
    state::REFUSED,
    state::ABSENT,
    state::OPENING,
    state::VIEWING,
    state::FAILED,
];

/// Every state but viewing: the window left its viewfinder.
const LEFT_VIEWING: [&str; 10] = [
    state::ASKING,
    state::UNSERVED,
    state::REFUSED,
    state::ABSENT,
    state::OPENING,
    state::COUNTING,
    state::PHOTOGRAPHING,
    state::RECORDING,
    state::FINISHING,
    state::FAILED,
];

/// `code` pressed and let go.
fn stroke(drive: &mut impl Typing, code: u16) -> Result<(), injection::Error> {
    drive.press(code, true)?;
    drive.pause(STROKE);
    drive.press(code, false)?;
    drive.pause(STROKE);
    Ok(())
}

/// The window followed from the Camera's start to the viewfinder, its
/// consent answered where the portal asks: what it came to.
///
/// # Errors
///
/// As [`Watched::said`] where the journal cannot be waited for, and
/// [`Error::Undriven`] where a key is not pressed.
pub fn opened(
    drive: &mut impl Typing,
    watched: &mut impl Watched,
    followed: &mut Followed,
) -> Result<Opened, Error> {
    let mut first = vec![state::ASKING];
    first.extend(ANSWERS);
    let (mut asked, mut answer) = match followed.state(watched, &first, STATED)? {
        Some((state::ASKING, _)) => (Asked::No, followed.state(watched, &ANSWERS, ASKED)?),
        Some(stated) => (Asked::No, Some(stated)),
        None => {
            return Ok(Opened::Ended(
                Verdict::Failed,
                format!("the window said no state within {STATED:?} of the Camera's start"),
            ));
        }
    };
    if answer.is_none() {
        stroke(drive, KEY_ENTER)?;
        asked = Asked::Answered;
        answer = followed.state(watched, &ANSWERS, ANSWERED)?;
    }
    let Some((mut word, at_us)) = answer else {
        return Ok(Opened::Ended(
            Verdict::Invalid,
            format!(
                "the window said no state but asking within {ASKED:?} of its asking and \
                 {ANSWERED:?} of the harness's Return: the portal's dialog took no answer by the \
                 keyboard"
            ),
        ));
    };
    let mut opening_us = None;
    if word == state::OPENING {
        opening_us = Some(at_us);
        match followed.state(
            watched,
            &[state::VIEWING, state::FAILED, state::ABSENT],
            FIRST_FRAME,
        )? {
            Some((next, _)) => word = next,
            None => {
                return Ok(Opened::Ended(
                    Verdict::Failed,
                    format!("the camera showed no frame within {FIRST_FRAME:?} of its opening"),
                ));
            }
        }
    }
    let ended = |verdict, why: String| Ok(Opened::Ended(verdict, why));
    let reason = |message: &atomos_catalogue::Entry| {
        followed
            .last(message)
            .map_or_else(String::new, |said| format!(": {}", said.text))
    };
    match word {
        state::VIEWING => Ok(Opened::Viewing {
            asked,
            opening_us,
            first_frame_us: followed
                .last(Heard::FramePath.message())
                .map(|said| said.at_us),
        }),
        state::UNSERVED => ended(
            Verdict::Unmet,
            format!(
                "the session has no Camera portal{}: nothing serves the camera to the Camera, and \
                 no consent is asked (roadmap M22.44's Camera portal, M22.175)",
                reason(Heard::PortalAbsent.message())
            ),
        ),
        state::REFUSED => ended(
            Verdict::Failed,
            format!("the portal refused the camera ({})", asked.said()),
        ),
        state::ABSENT => ended(Verdict::Failed, "the Camera found no camera".to_owned()),
        _ => ended(
            Verdict::Failed,
            format!("the camera failed{}", reason(Heard::Failed.message())),
        ),
    }
}

impl Asked {
    /// What the time to the first picture from the Camera's start holds of
    /// the consent: the record's sentence.
    #[must_use]
    pub const fn counted(self) -> &'static str {
        match self {
            Self::No => "first-picture holds the portal's answer from what it keeps",
            Self::Answered => {
                "first-picture holds the harness's wait before its Return and the portal's answer \
                 after it; camera-start, from the camera's opening, holds neither"
            }
        }
    }

    /// The record's sentence.
    #[must_use]
    pub const fn said(self) -> &'static str {
        match self {
            Self::No => "the consent was not asked: the portal answered from a permission it keeps",
            Self::Answered => {
                "the consent was asked, and answered once by the harness's Return as the machine's person"
            }
        }
    }
}

/// The frames a stretch of the trace showed: their count, and the times
/// they were shown at, in nanoseconds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shown {
    /// The times, in order.
    pub times_ns: Vec<i64>,
    /// The refresh period, in nanoseconds.
    pub refresh_ns: i64,
}

/// The frames `text`, a trace, shows: each flip of its output at its
/// blank's time.
///
/// # Errors
///
/// Where the trace says nothing to be trusted: [`Error::Unparsed`] where it
/// does not read, [`Error::Unframed`] where it makes no one output's
/// frames, [`Error::Lost`] or [`Error::Unreturned`] where it lost events or
/// commits' returns, and [`Error::Unrefreshed`] where it holds no blanks to
/// time by.
pub fn shown(text: &str) -> Result<Shown, Error> {
    let trace = trace::read(text)?;
    if trace.losses > 0 || trace.kept < trace.written {
        return Err(Error::Lost {
            kept: trace.kept,
            written: trace.written,
            losses: trace.losses,
        });
    }
    let output: Output = frames::output(&trace)?;
    if output.unreturned > 0 {
        return Err(Error::Unreturned(output.unreturned));
    }
    let refresh_ns = output.refresh_ns().ok_or(Error::Unrefreshed)?;
    let times_ns = output
        .flips
        .iter()
        .map(|flip| {
            output
                .vblank(flip.sequence)
                .map_or(flip.delivered_ns, |vblank| vblank.time_ns)
        })
        .collect();
    Ok(Shown {
        times_ns,
        refresh_ns,
    })
}

impl Shown {
    /// The times within `from_ns` and `to_ns`, both included.
    fn within(&self, from_ns: i64, to_ns: i64) -> Vec<i64> {
        self.times_ns
            .iter()
            .copied()
            .filter(|time| (from_ns..=to_ns).contains(time))
            .collect()
    }
}

/// The frames dropped among frames shown at `times_ns`, a refresh being
/// `refresh_ns`: the camera's period at a time between two frames is the
/// lower median of the times between frames around it, [`NEIGHBOURS`] on
/// each side and itself (atomos-statistics' nearest rank, decision 0343),
/// so that a camera that changes its rate -- its
/// exposure lengthened in the dark -- is judged by its rate of the moment;
/// and a time of `k` periods within half a refresh lacks `k - 1` frames.
/// Fewer than three frames say no period: none.
#[must_use]
pub fn dropped(times_ns: &[i64], refresh_ns: i64) -> u64 {
    let gaps: Vec<i64> = times_ns.windows(2).map(|pair| pair[1] - pair[0]).collect();
    if gaps.len() < 2 {
        return 0;
    }
    gaps.iter()
        .enumerate()
        .map(|(index, gap)| {
            let around =
                &gaps[index.saturating_sub(NEIGHBOURS)..gaps.len().min(index + NEIGHBOURS + 1)];
            let median = Sample::of_integers(around)
                .ok()
                .map(|periods| periods.lower_quantile_rounded(Level::MEDIAN));
            match median.filter(|period| *period > 0) {
                Some(period) => {
                    u64::try_from(((gap + refresh_ns / 2) / period).saturating_sub(1)).unwrap_or(0)
                }
                None => 0,
            }
        })
        .sum()
}

/// The frame rate of frames shown at `times_ns`, in thousandths of a frame
/// a second: the frames after the first over the time they span.
#[must_use]
pub fn rate_millihertz(times_ns: &[i64]) -> i64 {
    match (times_ns.first(), times_ns.last()) {
        (Some(first), Some(last)) if last > first => {
            let frames = i64::try_from(times_ns.len() - 1).unwrap_or(i64::MAX);
            frames.saturating_mul(1_000_000_000_000) / (last - first)
        }
        _ => 0,
    }
}

/// How long a mode switch pressed at `key_ns` held the viewfinder still:
/// the longest time between two frames shown at `times_ns` from the last
/// before the key -- or the key, where none came before it -- to the
/// first after `until_ns`, or `until_ns` itself where none came after it;
/// none where no frame came after the key by `until_ns`. A freeze that
/// outlasts `until_ns` is counted whole up to the frame that ends it.
#[must_use]
pub fn switched_ns(times_ns: &[i64], key_ns: i64, until_ns: i64) -> Option<i64> {
    times_ns
        .iter()
        .find(|time| **time > key_ns && **time <= until_ns)?;
    let before = times_ns
        .iter()
        .rev()
        .find(|time| **time <= key_ns)
        .copied()
        .unwrap_or(key_ns);
    let end = times_ns
        .iter()
        .copied()
        .find(|time| *time > until_ns)
        .unwrap_or(until_ns);
    let mut points = vec![before];
    points.extend(
        times_ns
            .iter()
            .copied()
            .filter(|time| *time > key_ns && *time <= until_ns),
    );
    points.push(end);
    points.windows(2).map(|pair| pair[1] - pair[0]).max()
}

/// Nanoseconds as whole milliseconds.
const fn milliseconds(nanoseconds: i64) -> i64 {
    nanoseconds / 1_000_000
}

/// `count` as a measure's value.
fn counted(count: impl TryInto<i64>) -> i64 {
    count.try_into().unwrap_or(i64::MAX)
}

/// Microseconds of the boot's clock as nanoseconds.
fn nanoseconds_of(microseconds: u64) -> i64 {
    i64::try_from(microseconds)
        .unwrap_or(i64::MAX)
        .saturating_mul(1_000)
}

/// The claim's record.
fn record(claim: Use, verdict: Verdict, measures: Vec<Measure>, evidence: Vec<String>) -> Record {
    Record {
        claim: claim.word().to_owned(),
        requirements: claim
            .requirements()
            .iter()
            .map(|&id| (*id).to_owned())
            .collect(),
        verdict,
        measures,
        evidence,
    }
}

/// The claim `claim` asked of `machine`: unmet while no image carries the
/// Camera, which comes into the images with its portal (roadmap M22.715,
/// the owner's D-20261227-1526-22).
#[must_use]
pub fn run(claim: Use, machine: &Machine, settings: &Settings) -> Record {
    if !atomos_programs::CAMERA.carried() {
        return record(
            claim,
            Verdict::Unmet,
            Vec::new(),
            vec![
                "no image carries the Camera until its portal is there (roadmap M22.715, \
                 M22.44's Camera portal): there is no Camera to open"
                    .to_owned(),
            ],
        );
    }
    asked(claim, machine, settings, &kit())
}

/// The claim `claim` asked of `machine`, the Camera found among the kit's
/// apps `kit`.
fn asked(claim: Use, machine: &Machine, settings: &Settings, kit: &[App]) -> Record {
    let ended = |verdict, why: String| record(claim, verdict, Vec::new(), vec![why]);
    if session::compositors(machine).is_empty() {
        return ended(
            Verdict::Unmet,
            format!(
                "no process runs {}: no session to open the Camera in",
                session::COMPOSITOR
            ),
        );
    }
    let Some(person) = resize::person(machine) else {
        return ended(
            Verdict::Unmet,
            "the session's compositor runs for no person: no one's Camera to open".to_owned(),
        );
    };
    let Some(camera) = kit.iter().find(|app| app.name == PROGRAM) else {
        return ended(
            Verdict::Invalid,
            format!("{PROGRAM} is no app of the kit's table"),
        );
    };
    let seconds = settings.seconds.map_or(claim.default_seconds(), |seconds| {
        Duration::from_secs(u64::from(seconds))
    });
    let uid = person.uid;
    let mut watched = Machined::new(machine, person, camera.unit.clone());
    let mut drive = Hardware::new(machine, machine.uinput(), Wall);
    match Manager::of(machine, uid) {
        Ok(mut manager) => measured(
            claim,
            (&camera.unit, seconds),
            &mut drive,
            &mut manager,
            &mut watched,
        ),
        Err(error) => ended(Verdict::Invalid, atomos_error::said(&error)),
    }
}

/// The claim `claim` of the Camera's unit `unit`, watched for `seconds`,
/// driven through `drive`, started and stopped by `units`, heard by
/// `watched`.
pub fn measured(
    claim: Use,
    (unit, seconds): (&str, Duration),
    drive: &mut (impl Typing + Timing),
    units: &mut impl Starts,
    watched: &mut impl Watched,
) -> Record {
    let ended = |verdict, why: String| record(claim, verdict, Vec::new(), vec![why]);
    match units.running(unit) {
        Ok(false) => {}
        Ok(true) => {
            return ended(
                Verdict::Unmet,
                format!("{unit} runs already, the person's: it is not stopped"),
            );
        }
        Err(error) => return ended(Verdict::Invalid, atomos_error::said(&error)),
    }
    let node = match drive.attach_keyboard() {
        Ok(node) => node,
        Err(error) => {
            let verdict = if error.absent() {
                Verdict::Unmet
            } else {
                Verdict::Invalid
            };
            return ended(
                verdict,
                format!(
                    "the virtual keyboard was not attached: {}",
                    atomos_error::said(&error)
                ),
            );
        }
    };
    let mut evidence = vec![format!(
        "the virtual keyboard was taken by the compositor as {node}; the Camera started as its \
         desktop entry starts it, {unit}"
    )];
    let mut followed = Followed::default();
    // Both claims take back what the Camera made: `camera-path` presses
    // nothing that takes a picture, but its Return may land on the
    // shutter where the portal answered late.
    let kept = watched.captures();
    let listened = match &kept {
        Ok(_) => watched.listen().map_err(|error| atomos_error::said(&error)),
        Err(error) => Err(atomos_error::said(error)),
    };
    let mut outcome = match listened {
        Ok(()) => started(claim, (unit, seconds), drive, units, watched, &mut followed),
        Err(why) => Outcome::ended(Verdict::Invalid, why),
    };
    if let Err(error) = units.stop(unit) {
        outcome.fail(
            Verdict::Invalid,
            format!("{unit} was not stopped: {}", atomos_error::said(&error)),
        );
    }
    if let Ok(kept) = kept {
        let began = followed
            .log
            .iter()
            .any(|said| said.state() == Some(state::RECORDING));
        taken_back(watched, &kept, began, &mut outcome);
    }
    if let Err(error) = drive.detach() {
        outcome.fail(
            Verdict::Invalid,
            format!(
                "the virtual keyboard was not taken away: {}",
                atomos_error::said(&error)
            ),
        );
    }
    evidence.append(&mut outcome.evidence);
    evidence.extend(followed.log.iter().map(Said::said));
    evidence.extend(
        watched
            .unread()
            .into_iter()
            .map(|line| format!("the journal not read: {line}")),
    );
    evidence.push(
        "figures only: no frame, pixel or video was read; the trace holds the display's times"
            .to_owned(),
    );
    evidence.push(format!(
        "the Camera's mode is left as the claim's keys set it, the {} mode: the Camera says no \
         mode, so the person's is not known to be put back",
        match claim {
            Use::Path => "picture",
            Use::Record => "video",
        }
    ));
    record(claim, outcome.verdict, outcome.measures, evidence)
}

/// The captures that came into the Camera's folders since `kept` was
/// listed, removed each by its exact name: the claim's -- the Camera ran
/// for it alone, its unit not running before it started. Where a video
/// `began` and none came, the one recorded was written elsewhere, and is
/// not taken back: the run is invalid.
fn taken_back(watched: &mut impl Watched, kept: &[PathBuf], began: bool, outcome: &mut Outcome) {
    let now = match watched.captures() {
        Ok(now) => now,
        Err(error) => {
            return outcome.fail(
                Verdict::Invalid,
                format!(
                    "the captures the claim made are not found: {}",
                    atomos_error::said(&error)
                ),
            );
        }
    };
    let made: Vec<&PathBuf> = now.iter().filter(|file| !kept.contains(file)).collect();
    if began && made.is_empty() {
        outcome.fail(
            Verdict::Invalid,
            "a video was recorded, but none came into the Camera's folders: it is not taken back"
                .to_owned(),
        );
    }
    for file in made {
        match watched.removed(file) {
            Ok(()) => outcome.evidence.push(format!(
                "a capture the claim made was removed by its name, {}",
                file.display()
            )),
            Err(error) => outcome.fail(Verdict::Invalid, atomos_error::said(&error)),
        }
    }
}

/// What a claim found, as it goes.
#[derive(Debug)]
struct Outcome {
    verdict: Verdict,
    measures: Vec<Measure>,
    evidence: Vec<String>,
}

impl Outcome {
    /// An end before anything was measured.
    fn ended(verdict: Verdict, why: String) -> Self {
        Self {
            verdict,
            measures: Vec::new(),
            evidence: vec![why],
        }
    }

    /// `verdict` for `why`, where it is graver than the one held: an
    /// invalid run is never judged, an unmet claim never asked, a failure
    /// never passed over.
    fn fail(&mut self, verdict: Verdict, why: String) {
        let rank = |verdict| match verdict {
            Verdict::Invalid => 4,
            Verdict::Unmet => 3,
            Verdict::Failed => 2,
            _ => 1,
        };
        if rank(verdict) > rank(self.verdict) {
            self.verdict = verdict;
        }
        self.evidence.push(why);
    }
}

/// The claim from the Camera's start on: started, opened, measured. A
/// recording of the display begun here is ended on every way out.
fn started(
    claim: Use,
    (unit, seconds): (&str, Duration),
    drive: &mut (impl Typing + Timing),
    units: &mut impl Starts,
    watched: &mut impl Watched,
    followed: &mut Followed,
) -> Outcome {
    if claim == Use::Path
        && let Err(error) = drive.record(Blanks::Every)
    {
        return Outcome::ended(Verdict::Invalid, atomos_error::said(&error));
    }
    let (start_ns, pid, asked, opening_us, first_frame_us) =
        match viewing(unit, drive, units, watched, followed) {
            Ok(viewing) => viewing,
            Err(mut outcome) => {
                if claim == Use::Path
                    && let Err(error) = drive.recorded()
                {
                    outcome.fail(Verdict::Invalid, atomos_error::said(&error));
                }
                return outcome;
            }
        };
    let mut outcome = Outcome {
        verdict: Verdict::Held,
        measures: Vec::new(),
        evidence: vec![
            asked.said().to_owned(),
            asked.counted().to_owned(),
            "the consent is not withdrawn: which store atomos's own portal keeps it in is not \
             decided, and its withdrawal is carried by the permission service (roadmap M22.174)"
                .to_owned(),
        ],
    };
    match claim {
        Use::Path => viewed(
            drive,
            watched,
            followed,
            (start_ns, opening_us, first_frame_us, seconds),
            &mut outcome,
        ),
        Use::Record => recorded(drive, watched, followed, (pid, seconds), &mut outcome),
    }
    outcome
}

/// What the viewfinder's start was: when the Camera was started, its main
/// process, whether the person was asked, and when the camera opened and
/// its first frame was said shown.
type Viewing = (i64, u32, Asked, Option<u64>, Option<u64>);

/// The Camera started by `units` and followed to its viewfinder: what its
/// start was, or how the claim ended before it.
fn viewing(
    unit: &str,
    drive: &mut (impl Typing + Timing),
    units: &mut impl Starts,
    watched: &mut impl Watched,
    followed: &mut Followed,
) -> Result<Viewing, Outcome> {
    let start_ns = drive
        .monotonic_ns()
        .map_err(|error| Outcome::ended(Verdict::Invalid, atomos_error::said(&error)))?;
    let pid = units.start(unit).map_err(|error| {
        Outcome::ended(
            Verdict::Invalid,
            format!("{unit} did not start: {}", atomos_error::said(&error)),
        )
    })?;
    match opened(drive, watched, followed) {
        Ok(Opened::Viewing {
            asked,
            opening_us,
            first_frame_us,
        }) => Ok((start_ns, pid, asked, opening_us, first_frame_us)),
        Ok(Opened::Ended(verdict, why)) => Err(Outcome::ended(verdict, why)),
        Err(error) => Err(Outcome::ended(Verdict::Invalid, atomos_error::said(&error))),
    }
}

/// `camera-path` once the viewfinder shows: watched for `seconds`, the
/// video mode chosen and the picture mode again, the trace judged.
fn viewed(
    drive: &mut (impl Typing + Timing),
    watched: &mut impl Watched,
    followed: &mut Followed,
    (start_ns, opening_us, first_frame_us, seconds): (i64, Option<u64>, Option<u64>, Duration),
    outcome: &mut Outcome,
) {
    // The Camera keeps its mode from one start to the next: the picture
    // mode is chosen first, so that the switches watched below each change
    // the mode, whatever the run before left it in.
    let switched = stroke(drive, KEY_P)
        .and_then(|()| {
            drive.pause(SWITCH);
            drive.monotonic_ns()
        })
        .and_then(|watched_ns| {
            drive.pause(seconds);
            Ok((watched_ns, switches(drive)?))
        });
    let recording = drive.recorded();
    let ((watched_ns, keys), text) = match (switched, recording) {
        (Ok(switched), Ok(text)) => (switched, text),
        (Err(error), _) | (_, Err(error)) => {
            return outcome.fail(Verdict::Invalid, atomos_error::said(&error));
        }
    };
    match followed.state(watched, &LEFT_VIEWING, Duration::ZERO) {
        Ok(Some((word, _))) => outcome.fail(
            Verdict::Failed,
            format!("the window came to {word} while it was watched"),
        ),
        Ok(None) => {}
        Err(error) => return outcome.fail(Verdict::Invalid, atomos_error::said(&error)),
    }
    let shown = match shown(&text) {
        Ok(shown) => shown,
        Err(error) => return outcome.fail(Verdict::Invalid, atomos_error::said(&error)),
    };
    let Some(frame_ns) = first_frame_us.map(nanoseconds_of) else {
        return outcome.fail(
            Verdict::Failed,
            "the Camera said no first frame (camera-frame-path)".to_owned(),
        );
    };
    let Some(&first_ns) = shown.times_ns.iter().find(|time| **time >= frame_ns) else {
        return outcome.fail(
            Verdict::Failed,
            "no frame was shown after the Camera said its first".to_owned(),
        );
    };
    let end_ns = keys.first().map_or(i64::MAX, |(_, key)| *key);
    let steady = shown.within(first_ns.max(watched_ns), end_ns);
    let lost = dropped(&steady, shown.refresh_ns);
    sent_and_shown(watched, followed, (&shown, first_ns, end_ns), outcome);
    outcome.measures.push(Measure::new(
        "first-picture",
        milliseconds(first_ns - start_ns),
        Unit::Milliseconds,
    ));
    if let Some(opening_ns) = opening_us.map(nanoseconds_of) {
        let opened_ms = milliseconds(first_ns - opening_ns);
        outcome
            .measures
            .push(Measure::new("camera-start", opened_ms, Unit::Milliseconds));
        if first_ns - opening_ns > counted(FIRST_PICTURE.as_nanos()) {
            outcome.fail(
                Verdict::Failed,
                format!(
                    "the first picture came {opened_ms} ms after the camera's opening, past {FIRST_PICTURE:?}"
                ),
            );
        }
    }
    outcome.measures.extend([
        Measure::new("frame-rate", rate_millihertz(&steady), Unit::Millihertz),
        Measure::new("frames-shown", counted(steady.len()), Unit::Count),
        Measure::new("dropped-by-gaps", counted(lost), Unit::Count),
    ]);
    judged_switches(&shown, &keys, outcome);
    outcome.evidence.push(format!(
        "{} frames shown over the viewfinder's {} ms before the first switch; the QR code mode \
         has no key and is not switched to",
        steady.len(),
        milliseconds(steady.last().unwrap_or(&first_ns) - first_ns)
    ));
    if lost > 0 {
        outcome.fail(
            Verdict::Failed,
            format!(
                "{lost} of the camera's frames were missing from the gaps between the frames \
                 shown while the viewfinder showed"
            ),
        );
    }
}

/// Each mode switch of `keys`, its mode and when its key was pressed,
/// judged by how long it held the viewfinder `shown` still: within
/// [`SWITCH`], or the claim failed.
fn judged_switches(shown: &Shown, keys: &[(&'static str, i64)], outcome: &mut Outcome) {
    for (mode, key_ns) in keys {
        match switched_ns(
            &shown.times_ns,
            *key_ns,
            key_ns + counted(SWITCH.as_nanos()),
        ) {
            Some(still_ns) => {
                outcome.measures.push(Measure::new(
                    &format!("switch-to-{mode}"),
                    milliseconds(still_ns),
                    Unit::Milliseconds,
                ));
                if still_ns >= counted(SWITCH.as_nanos()) {
                    outcome.fail(
                        Verdict::Failed,
                        format!(
                            "the viewfinder stood still {} ms at the switch to the {mode} mode",
                            milliseconds(still_ns)
                        ),
                    );
                }
            }
            None => outcome.fail(
                Verdict::Failed,
                format!("no frame was shown within {SWITCH:?} of the switch to the {mode} mode"),
            ),
        }
    }
}

/// The frames the camera sent the viewfinder held against those `shown`:
/// the count the Camera said as the video mode was chosen, at `key_ns`
/// ([`Heard::FramesCounted`]), against the frames shown from the first,
/// at `first_ns`, to the count, those [`ON_THEIR_WAY`] apart. A frame sent
/// and never shown was dropped -- a viewfinder that shows half of what the
/// camera sends among them, whose gaps alone look steady.
fn sent_and_shown(
    watched: &mut impl Watched,
    followed: &mut Followed,
    (shown, first_ns, key_ns): (&Shown, i64, i64),
    outcome: &mut Outcome,
) {
    let after_us = u64::try_from(key_ns / 1_000).unwrap_or(0);
    let (sent, said_us) = match followed.viewed(watched, after_us, SWITCH) {
        Ok(Some(viewed)) => viewed,
        Ok(None) => {
            return outcome.fail(
                Verdict::Failed,
                format!(
                    "the Camera said no count of its frames within {SWITCH:?} of the switch to \
                     the video mode (camera-frames-counted)"
                ),
            );
        }
        Err(error) => return outcome.fail(Verdict::Invalid, atomos_error::said(&error)),
    };
    let reached =
        u64::try_from(shown.within(first_ns, nanoseconds_of(said_us)).len()).unwrap_or(u64::MAX);
    let lost = sent.saturating_sub(reached.saturating_add(ON_THEIR_WAY));
    outcome.measures.extend([
        Measure::new("frames-sent", counted(sent), Unit::Count),
        Measure::new("dropped-frames", counted(lost), Unit::Count),
    ]);
    if lost > 0 {
        outcome.fail(
            Verdict::Failed,
            format!(
                "the camera sent the viewfinder {sent} frames and {reached} were shown: {lost} \
                 were dropped"
            ),
        );
    }
}

/// The video mode chosen, and the picture mode again, each watched for
/// [`SWITCH`]: when each key was pressed.
fn switches(
    drive: &mut (impl Typing + Timing),
) -> Result<Vec<(&'static str, i64)>, injection::Error> {
    let mut keys = Vec::new();
    for (code, mode) in [(KEY_R, "video"), (KEY_P, "picture")] {
        keys.push((mode, drive.monotonic_ns()?));
        stroke(drive, code)?;
        drive.pause(SWITCH);
    }
    Ok(keys)
}

/// `camera-record` once the viewfinder shows: a video of `seconds`
/// recorded and its trace judged; its playing waits for a player.
fn recorded(
    drive: &mut (impl Typing + Timing),
    watched: &mut impl Watched,
    followed: &mut Followed,
    (pid, seconds): (u32, Duration),
    outcome: &mut Outcome,
) {
    drive.pause(SHOWING);
    if let Err(error) = stroke(drive, KEY_R) {
        return outcome.fail(Verdict::Invalid, atomos_error::said(&error));
    }
    drive.pause(SWITCH);
    if let Err(error) = drive.record(Blanks::Every) {
        return outcome.fail(Verdict::Invalid, atomos_error::said(&error));
    }
    let taken = took(drive, watched, followed, (pid, seconds), outcome);
    let trace = drive.recorded();
    let Some(span) = taken else {
        return;
    };
    judged_recording(trace, span, followed, outcome);
    sent_and_taken(followed, outcome);
    if outcome.verdict == Verdict::Held {
        outcome.fail(
            Verdict::Unmet,
            "the video is handed to no player: no app of the machine plays a video (roadmap \
             M22.28), so played, frames-played and dropped-playing wait for it"
                .to_owned(),
        );
    }
}

/// The first state among `wanted` within `bound`, or the claim failed by
/// `missing` where none came, or invalid where the journal failed.
fn awaited(
    watched: &mut impl Watched,
    followed: &mut Followed,
    (wanted, bound): (&[&str], Duration),
    outcome: &mut Outcome,
    missing: &dyn Fn(&Followed) -> String,
) -> Option<(&'static str, u64)> {
    match followed.state(watched, wanted, bound) {
        Ok(Some(stated)) => Some(stated),
        Ok(None) => {
            outcome.fail(Verdict::Failed, missing(followed));
            None
        }
        Err(error) => {
            outcome.fail(Verdict::Invalid, atomos_error::said(&error));
            None
        }
    }
}

/// The shutter pressed and a person's countdown waited out: when the
/// window said it records, in microseconds of the boot's clock; none where
/// it does not, the claim failed.
fn begun(
    drive: &mut impl Typing,
    watched: &mut impl Watched,
    followed: &mut Followed,
    outcome: &mut Outcome,
) -> Option<u64> {
    if let Err(error) = stroke(drive, KEY_T) {
        outcome.fail(Verdict::Invalid, atomos_error::said(&error));
        return None;
    }
    let wanted = [state::RECORDING, state::COUNTING, state::FAILED];
    let (mut word, mut at_us) = awaited(
        watched,
        followed,
        (&wanted, STARTED),
        outcome,
        &|followed| {
            format!(
                "no video was recorded within {STARTED:?} of the shutter{}",
                followed_failure(followed)
            )
        },
    )?;
    if word == state::COUNTING {
        outcome
            .evidence
            .push("the person's countdown ran before the recording".to_owned());
        (word, at_us) = awaited(
            watched,
            followed,
            (&[state::RECORDING, state::FAILED], STARTED + COUNTDOWN),
            outcome,
            &|_| {
                format!(
                    "no video was recorded within {:?} of the countdown",
                    STARTED + COUNTDOWN
                )
            },
        )?;
    }
    if word != state::RECORDING {
        outcome.fail(
            Verdict::Failed,
            format!("the window came to {word}, not recording"),
        );
        return None;
    }
    Some(at_us)
}

/// The shutter pressed again and the video finished: none where the
/// window did not finish it, the claim failed.
fn stopped(
    drive: &mut impl Typing,
    watched: &mut impl Watched,
    followed: &mut Followed,
    outcome: &mut Outcome,
) -> Option<()> {
    if let Err(error) = stroke(drive, KEY_T) {
        outcome.fail(Verdict::Invalid, atomos_error::said(&error));
        return None;
    }
    let (word, _) = awaited(watched, followed, (&state::ALL, STARTED), outcome, &|_| {
        format!("the shutter's second press did not finish the video within {STARTED:?}")
    })?;
    if word != state::FINISHING {
        outcome.fail(
            Verdict::Failed,
            format!("the shutter's second press brought the window to {word}, not finishing"),
        );
        return None;
    }
    let finished = [state::VIEWING, state::FAILED];
    let (word, _) = awaited(watched, followed, (&finished, FINISHED), outcome, &|_| {
        format!("the video's end was not written within {FINISHED:?}")
    })?;
    if word != state::VIEWING || followed.last(Heard::CaptureFailed.message()).is_some() {
        outcome.fail(
            Verdict::Failed,
            format!(
                "the recording ended in {word}{}",
                followed_failure(followed)
            ),
        );
        return None;
    }
    Some(())
}

/// The video taken: begun ([`begun`]), the recording watched for
/// `seconds` -- an end before the shutter's second press fails it, which
/// is then not pressed --, stopped ([`stopped`]), and its processor time
/// measured: when it recorded, from its start to the second press, in
/// nanoseconds of the boot's clock; none where it failed.
fn took(
    drive: &mut (impl Typing + Timing),
    watched: &mut impl Watched,
    followed: &mut Followed,
    (pid, seconds): (u32, Duration),
    outcome: &mut Outcome,
) -> Option<(i64, i64)> {
    let at_us = begun(drive, watched, followed, outcome)?;
    let before = watched.spent_us(pid).zip(drive.monotonic_ns().ok());
    drive.pause(seconds);
    let ended_early: Vec<&str> = state::ALL
        .into_iter()
        .filter(|word| *word != state::RECORDING)
        .collect();
    match followed.state(watched, &ended_early, Duration::ZERO) {
        Ok(None) => {}
        Ok(Some((word, _))) => {
            outcome.fail(
                Verdict::Failed,
                format!(
                    "the recording ended before the shutter stopped it: the window came to \
                     {word}{}",
                    followed_failure(followed)
                ),
            );
            return None;
        }
        Err(error) => {
            outcome.fail(Verdict::Invalid, atomos_error::said(&error));
            return None;
        }
    }
    let stop_ns = match drive.monotonic_ns() {
        Ok(stop_ns) => stop_ns,
        Err(error) => {
            outcome.fail(Verdict::Invalid, atomos_error::said(&error));
            return None;
        }
    };
    let after = watched.spent_us(pid).map(|spent| (spent, stop_ns));
    stopped(drive, watched, followed, outcome)?;
    match before.zip(after) {
        Some(((spent_before, from_ns), (spent_after, to_ns))) if to_ns > from_ns => {
            let spent = i64::try_from(spent_after.saturating_sub(spent_before)).unwrap_or(i64::MAX);
            outcome.measures.push(Measure::new(
                "processor-use",
                spent.saturating_mul(1_000_000) / (to_ns - from_ns),
                Unit::PerMille,
            ));
        }
        _ => outcome
            .evidence
            .push("the Camera's processor time was not read".to_owned()),
    }
    Some((nanoseconds_of(at_us), stop_ns))
}

/// What the Camera said of a capture that failed, as the record's tail:
/// empty where it said nothing.
fn followed_failure(followed: &Followed) -> String {
    followed
        .last(Heard::CaptureFailed.message())
        .map_or_else(String::new, |said| format!(": {}", said.text))
}

/// The recording's trace judged from its start to the shutter that
/// stopped it, `span`, and its encoder named.
fn judged_recording(
    trace: Result<String, injection::Error>,
    (from_ns, to_ns): (i64, i64),
    followed: &Followed,
    outcome: &mut Outcome,
) {
    for failed in followed.all(Heard::VideoEncoderFailed.message()) {
        outcome
            .evidence
            .push(format!("an encoder gave way: {failed}"));
    }
    match followed
        .last(Heard::VideoEncoderChosen.message())
        .and_then(|said| atomos_encoding::recording::heard(&said.text))
    {
        Some(chosen) => {
            let unit = chosen.row.encoder.unit();
            outcome.evidence.push(format!(
                "the video was encoded by {} on {}",
                chosen.row.encoder.element,
                unit.named()
            ));
            outcome.measures.push(Measure::new(
                "encoded-on-the-card",
                i64::from(unit == atomos_encoding::unit::Unit::Graphics),
                Unit::Count,
            ));
        }
        None => outcome.fail(
            Verdict::Failed,
            "the Camera named no encoder of the table as the video started".to_owned(),
        ),
    }
    let shown = match trace.map_err(Error::from).and_then(|text| shown(&text)) {
        Ok(shown) => shown,
        Err(error) => return outcome.fail(Verdict::Invalid, atomos_error::said(&error)),
    };
    let recording = shown.within(from_ns, to_ns);
    let lost = dropped(&recording, shown.refresh_ns);
    outcome.measures.extend([
        Measure::new("frame-rate", rate_millihertz(&recording), Unit::Millihertz),
        Measure::new("dropped-by-gaps", counted(lost), Unit::Count),
    ]);
    if lost > 0 {
        outcome.fail(
            Verdict::Failed,
            format!(
                "{lost} of the camera's frames were missing from the gaps between the frames \
                 shown while the video recorded"
            ),
        );
    }
}

/// The frames the camera sent the video held against those handed on to
/// its encoder, as the Camera counted them as the video ended
/// ([`Heard::FramesCounted`]): a frame sent and not handed on was dropped
/// on its way, and is missing from the video.
fn sent_and_taken(followed: &Followed, outcome: &mut Outcome) {
    let Some((sent, taken)) = followed.recorded() else {
        return outcome.fail(
            Verdict::Failed,
            "the Camera said no count of the video's frames as it ended (camera-frames-counted)"
                .to_owned(),
        );
    };
    let lost = sent.saturating_sub(taken);
    outcome.measures.extend([
        Measure::new("frames-sent", counted(sent), Unit::Count),
        Measure::new("dropped-frames", counted(lost), Unit::Count),
    ]);
    if lost > 0 {
        outcome.fail(
            Verdict::Failed,
            format!(
                "the camera sent the video {sent} frames and its encoder was handed {taken}: \
                 {lost} are missing from it"
            ),
        );
    }
}

#[cfg(test)]
mod tests;
