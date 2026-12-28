// SPDX-License-Identifier: Apache-2.0

//! The recorder: the kernel's trace of the display, set up, marked and
//! read through tracefs (`/sys/kernel/tracing`), as root in the guest.
//!
//! [`Tracefs::start`] stops any tracing, takes the `nop` tracer and the
//! `mono` clock -- the monotonic clock DRM stamps its blanks by, so that
//! the trace's times and the blanks' are one time line -- sizes the buffer,
//! sets the harness's three probes in a group of its own ([`PROBES`]),
//! enables DRM core's three events and the probes ([`EVENTS`]), empties the
//! buffer, starts tracing and marks the start; where a step fails, it
//! takes away what the steps before it set. [`Tracefs::mark`] writes a
//! mark. [`Tracefs::stop`] marks the stop, stops tracing, reads the trace
//! whole -- with the header that accounts for its events -- disables and
//! removes what it set, in the order the kernel needs (a probe whose event
//! is enabled cannot be removed), and gives the buffer back
//! (`free_buffer`): every step, whichever failed before it, so that a
//! recording never stays on, and the trace is kept where it could be read
//! ([`Stopped`]).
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

/// A tracefs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tracefs {
    root: PathBuf,
}

/// Why the recorder failed.
#[derive(Debug, thiserror::Error)]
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

impl Tracefs {
    /// The tracefs at `root`.
    #[must_use]
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// Set the recording up and start it, with `buffer_kib` of buffer per
    /// CPU.
    ///
    /// # Errors
    ///
    /// [`Error::Io`] for a file of tracefs that could not be written: the
    /// first, and nothing after it is tried.
    pub fn start(&self, buffer_kib: u32) -> Result<(), Error> {
        let started = self.started(buffer_kib);
        if started.is_err() {
            // The failure answered is the first; taking away what was set
            // is tried for its effect, and fails, where it does, for the
            // same cause.
            let _ = self.write("tracing_on", "0").and(self.removed());
        }
        started
    }

    /// The steps of [`Tracefs::start`], up to the first that fails.
    fn started(&self, buffer_kib: u32) -> Result<(), Error> {
        self.write("tracing_on", "0")?;
        self.write("current_tracer", "nop")?;
        self.write("trace_clock", "mono")?;
        self.write("buffer_size_kb", &buffer_kib.to_string())?;
        // Probes a recording that did not stop left behind are taken away
        // first; setting one that exists fails.
        self.removed()?;
        for probe in PROBES {
            self.append("kprobe_events", probe)?;
        }
        for event in EVENTS {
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
    /// recording set: every step, whichever failed.
    #[must_use]
    pub fn stop(&self) -> Stopped {
        let marked = self.mark(&Marker::Stop);
        let stopped = self.write("tracing_on", "0");
        let path = self.root.join("trace");
        let trace = std::fs::read_to_string(&path).map_err(|source| Error::Io {
            path,
            writing: false,
            source,
        });
        let removed = self.removed();
        // The buffer back to its least: tracefs shrinks it when
        // `free_buffer` is closed after a write.
        let freed = self.write("free_buffer", "");
        Stopped {
            trace,
            teardown: marked.and(stopped).and(removed).and(freed),
        }
    }

    /// The events disabled and the harness's probes removed, where set.
    fn removed(&self) -> Result<(), Error> {
        let path = self.root.join("kprobe_events");
        let set = std::fs::read_to_string(&path).map_err(|source| Error::Io {
            path,
            writing: false,
            source,
        })?;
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
        for event in EVENTS {
            let enable = format!("events/{event}/enable");
            if self.root.join(&enable).exists() {
                self.write(&enable, "0")?;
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
