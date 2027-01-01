// SPDX-License-Identifier: Apache-2.0

//! The recorder: the kernel's trace of the display, set up, marked and
//! read through tracefs (`/sys/kernel/tracing`), as root in the guest.
//!
//! [`Tracefs::start`] notes the clock and the buffer it finds, stops any
//! tracing, takes the `nop` tracer and the `mono` clock -- the monotonic
//! clock DRM stamps its blanks by, so that the trace's times and the
//! blanks' are one time line -- sizes the buffer, takes away what a
//! recording that did not stop left behind -- every event of the trace
//! disabled (`events/enable`), its own filters cleared and the harness's
//! probes removed; another caller's filter on an event it leaves disabled
//! stays, harmless -- sets the
//! harness's three probes in a group of its own ([`PROBES`]), sets the
//! recording's filters, enables its events -- the display's, DRM core's
//! three and the probes ([`EVENTS`]), or those a caller names
//! ([`Tracefs::recording`]) -- empties the buffer, starts tracing and marks
//! the start; where a step fails, it takes away what the steps before it
//! set. [`Tracefs::mark`] writes a mark. [`Tracefs::stop`] marks the stop,
//! stops tracing, reads the trace whole -- with the header that accounts
//! for its events -- disables and removes what it set, in the order the
//! kernel needs (a probe whose event is enabled cannot be removed), and
//! gives the clock and the buffer back as the start found them
//! ([`Former`]): every step, whichever failed before it, so that a
//! recording never stays on, and the trace is kept where it could be read
//! ([`Stopped`]).
//!
//! One recorder serves every trace of the project's: the frame trace's,
//! and a caller's own events with their filters -- the desktop's rest,
//! whose wakeups the scheduler's and the timers' events name.
//!
//! Each write to a file of tracefs is one `write(2)` of the whole line, as
//! tracefs parses what a write hands it; nothing runs another program.
//! What the recording needs of the kernel is DRM's tracepoints, kprobes
//! and kretprobes on `drm.ko`'s functions, and the vblank interrupt left
//! on (`drm.vblankoffdelay=0`) where blanks are counted, which no image
//! built from this tree sets on its command line -- on at rest it would
//! cost power; measurement 0160's vkms guest had it by hand, and roadmap
//! M22.101 names it for the vkms test images --: the hardware harness
//! keeps it on for each recording of an animation claim
//! (`atomos-hardware-harness`'s `injection`).

use std::fs::OpenOptions;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use crate::marker::Marker;

/// Where tracefs is mounted.
pub const ROOT: &str = "/sys/kernel/tracing";

/// The group the harness's probes are in.
pub const GROUP: &str = "frametrace";

/// The buffer per CPU, in KiB: 64 MiB, room for minutes of a display's
/// events.
pub const BUFFER_KIB: u32 = 65_536;

/// The probes the harness sets, as `kprobe_events` takes them: which
/// framebuffer a commit puts on which plane (`drm_atomic_set_fb_for_plane`,
/// whose first argument is the plane's state and that state's first
/// member the plane), and each atomic commit's flags at its entry and its
/// result at its return (`drm_mode_atomic_ioctl`, whose second argument is
/// the request, its flags first).
pub const PROBES: [&str; 3] = [
    "p:frametrace/plane_framebuffer drm_atomic_set_fb_for_plane plane=+0(%di):x64 framebuffer=%si:x64",
    "p:frametrace/atomic_commit drm_mode_atomic_ioctl flags=+0(%si):x32",
    "r:frametrace/atomic_committed drm_mode_atomic_ioctl result=$retval:s32",
];

/// The events enabled, as directories under `events/`.
pub const EVENTS: [&str; 4] = [
    "drm/drm_vblank_event",
    "drm/drm_vblank_event_queued",
    "drm/drm_vblank_event_delivered",
    "frametrace",
];

/// A recording stopped.
#[derive(Debug)]
pub struct Stopped {
    /// The trace, where it could be read.
    pub trace: Result<String, Error>,
    /// The first step of the stop that failed besides the read, where one
    /// did: the stop's mark, or taking away what the recording set. A trace
    /// without its stop mark is invalid where it is judged.
    pub teardown: Result<(), Error>,
}

/// A tracefs, and the recording made in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tracefs {
    root: PathBuf,
    /// The events enabled, as directories under `events/`.
    events: Vec<String>,
    /// The filters set, each an event's directory and its filter.
    filters: Vec<(String, String)>,
    /// What the start found, which the stop gives back.
    former: Option<Former>,
}

/// The clock and the buffer a recording found, which its stop gives back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Former {
    /// The clock that was chosen, where `trace_clock` named one in
    /// brackets.
    clock: Option<String>,
    /// The buffer per CPU in KiB, where it was allocated; none where the
    /// kernel had not yet expanded it (`7 (expanded: 1408)`), which giving
    /// the buffer back (`free_buffer`) comes nearest.
    buffer_kib: Option<u32>,
}

impl Former {
    /// What `trace_clock` and `buffer_size_kb` said.
    fn read(clock: &str, buffer: &str) -> Self {
        let clock = clock
            .split_whitespace()
            .find_map(|name| name.strip_prefix('[')?.strip_suffix(']'))
            .map(str::to_owned);
        Self {
            clock,
            buffer_kib: buffer.trim().parse().ok(),
        }
    }
}

atomos_error::error! {
    /// Why the recorder failed.
    #[derive(Debug)]
    pub enum Error {
        /// A file of tracefs could not be written or read.
        #[error("{} of tracefs could not be {}", path.display(), if *writing { "written" } else { "read" })]
        Io {
            /// The file.
            path: PathBuf,
            /// Whether it was written.
            writing: bool,
            /// Why.
            #[source]
            source: std::io::Error,
        },
    }
}

impl Tracefs {
    /// The tracefs at `root`, recording the display: [`EVENTS`].
    #[must_use]
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self::recording(root, &EVENTS, &[])
    }

    /// The tracefs at `root`, recording `events`, each a directory under
    /// `events/`, with `filters`, each an event's directory and the filter
    /// its `filter` file takes. The harness's probes are set all the same;
    /// their events are recorded where `events` names their group,
    /// [`GROUP`].
    #[must_use]
    pub fn recording(root: impl Into<PathBuf>, events: &[&str], filters: &[(&str, &str)]) -> Self {
        Self {
            root: root.into(),
            events: events.iter().map(|event| (*event).to_owned()).collect(),
            filters: filters
                .iter()
                .map(|(event, filter)| ((*event).to_owned(), (*filter).to_owned()))
                .collect(),
            former: None,
        }
    }

    /// Set the recording up and start it, with `buffer_kib` of buffer per
    /// CPU. What it finds of the clock and the buffer is kept for
    /// [`Tracefs::stop`] to give back.
    ///
    /// # Errors
    ///
    /// [`Error::Io`] for a file of tracefs that could not be written: the
    /// first, and nothing after it is tried.
    pub fn start(&mut self, buffer_kib: u32) -> Result<(), Error> {
        self.former = Some(Former::read(
            &self.read("trace_clock").unwrap_or_default(),
            &self.read("buffer_size_kb").unwrap_or_default(),
        ));
        let started = self.started(buffer_kib);
        if started.is_err() {
            // The failure answered is the first; taking away what was set
            // is tried for its effect, and fails, where it does, for the
            // same cause.
            let _ = self
                .write("tracing_on", "0")
                .and(self.removed())
                .and(self.given_back());
        }
        started
    }

    /// The steps of [`Tracefs::start`], up to the first that fails.
    fn started(&self, buffer_kib: u32) -> Result<(), Error> {
        self.write("tracing_on", "0")?;
        self.write("current_tracer", "nop")?;
        self.write("trace_clock", "mono")?;
        self.write("buffer_size_kb", &buffer_kib.to_string())?;
        // What a recording that did not stop left behind is taken away
        // first: every event of the trace the recording takes whole, which
        // another caller's may have left enabled, and the harness's probes,
        // since setting one that exists fails.
        if self.root.join("events/enable").exists() {
            self.write("events/enable", "0")?;
        }
        self.removed()?;
        for probe in PROBES {
            self.append("kprobe_events", probe)?;
        }
        for (event, filter) in &self.filters {
            self.write(&format!("events/{event}/filter"), filter)?;
        }
        for event in &self.events {
            self.write(&format!("events/{event}/enable"), "1")?;
        }
        self.write("trace", "")?;
        self.write("tracing_on", "1")?;
        self.mark(&Marker::Start)
    }

    /// Write `marker` into the trace.
    ///
    /// # Errors
    ///
    /// [`Error::Io`] where `trace_marker` could not be written.
    pub fn mark(&self, marker: &Marker) -> Result<(), Error> {
        self.write("trace_marker", &marker.line())
    }

    /// The trace as far as it is recorded, read while the recording goes
    /// on -- where a claim finds the display's latest blank before it
    /// times its input by the blanks: tracefs's `trace` read without
    /// consuming it, so that the trace [`Tracefs::stop`] reads still
    /// holds every event. Its stop mark is not in it.
    ///
    /// # Errors
    ///
    /// [`Error::Io`] where `trace` could not be read.
    pub fn so_far(&self) -> Result<String, Error> {
        let path = self.root.join("trace");
        std::fs::read_to_string(&path).map_err(|source| Error::Io {
            path,
            writing: false,
            source,
        })
    }

    /// Stop the recording, read the trace and take away what the
    /// recording set: every step, whichever failed. The clock and the
    /// buffer go back to what this tracefs's start found; a stop whose
    /// start was another process's, which found nothing it knows of, gives
    /// the buffer back (`free_buffer`) and leaves the clock.
    #[must_use]
    pub fn stop(&mut self) -> Stopped {
        let marked = self.mark(&Marker::Stop);
        let stopped = self.write("tracing_on", "0");
        let path = self.root.join("trace");
        let trace = std::fs::read_to_string(&path).map_err(|source| Error::Io {
            path,
            writing: false,
            source,
        });
        let removed = self.removed();
        let given_back = self.given_back();
        Stopped {
            trace,
            teardown: marked.and(stopped).and(removed).and(given_back),
        }
    }

    /// The buffer and the clock given back as the start found them: both
    /// tried, the first failure answered.
    fn given_back(&mut self) -> Result<(), Error> {
        let former = self.former.take();
        let freed = match former.as_ref().and_then(|former| former.buffer_kib) {
            Some(kib) => self.write("buffer_size_kb", &kib.to_string()),
            // The buffer back to its least: tracefs shrinks it when
            // `free_buffer` is closed after a write.
            None => self.write("free_buffer", ""),
        };
        let clocked = match former.and_then(|former| former.clock) {
            Some(clock) => self.write("trace_clock", &clock),
            None => Ok(()),
        };
        freed.and(clocked)
    }

    /// The text of the file `relative`.
    fn read(&self, relative: &str) -> Result<String, Error> {
        let path = self.root.join(relative);
        std::fs::read_to_string(&path).map_err(|source| Error::Io {
            path,
            writing: false,
            source,
        })
    }

    /// The events disabled, the filters cleared and the harness's probes
    /// removed, where set. The probes' group is disabled whatever the
    /// recording's events: a recording of another caller's that did not
    /// stop may have left it enabled.
    fn removed(&self) -> Result<(), Error> {
        let set = self.read("kprobe_events")?;
        // A line is `<p|r>[maxactive]:<group>/<event> <place> <arguments>`.
        let ours: Vec<&str> = set
            .lines()
            .filter_map(|line| line.split_whitespace().next())
            .filter_map(|name| name.split_once(':'))
            .filter(|(kind, name)| {
                kind.starts_with(['p', 'r']) && name.starts_with(&format!("{GROUP}/"))
            })
            .map(|(_, name)| name)
            .collect();
        let group = (!self.events.iter().any(|event| event == GROUP)).then_some(GROUP);
        for event in self.events.iter().map(String::as_str).chain(group) {
            let enable = format!("events/{event}/enable");
            if self.root.join(&enable).exists() {
                self.write(&enable, "0")?;
            }
        }
        for (event, _) in &self.filters {
            let filter = format!("events/{event}/filter");
            if self.root.join(&filter).exists() {
                // A filter of "0" clears it.
                self.write(&filter, "0")?;
            }
        }
        for name in ours {
            self.append("kprobe_events", &format!("-:{name}"))?;
        }
        Ok(())
    }

    /// Write `text` over the file `relative`, in one write.
    fn write(&self, relative: &str, text: &str) -> Result<(), Error> {
        self.written(relative, text, false)
    }

    /// Append `text` to the file `relative`, in one write.
    fn append(&self, relative: &str, text: &str) -> Result<(), Error> {
        self.written(relative, text, true)
    }

    /// One write of `text` to `relative`, appended or over it.
    #[expect(
        clippy::disallowed_methods,
        reason = "a write to one of tracefs's control files, which the kernel takes as a command: no file of atomos's (§5d rule 52)"
    )]
    fn written(&self, relative: &str, text: &str, append: bool) -> Result<(), Error> {
        let path: &Path = &self.root.join(relative);
        let io = |source| Error::Io {
            path: path.to_owned(),
            writing: true,
            source,
        };
        let mut file = OpenOptions::new()
            .write(true)
            .append(append)
            .truncate(!append)
            .open(path)
            .map_err(io)?;
        // tracefs takes a write whole or refuses it, so this is one
        // write(2).
        file.write_all(format!("{text}\n").as_bytes()).map_err(io)
    }
}
