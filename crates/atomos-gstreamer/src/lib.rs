// SPDX-License-Identifier: Apache-2.0

//! `GStreamer` started the one way every program of atomos starts it:
//! [`start`], first in the program's `main`, before its application is
//! made, and [`started`] wherever `GStreamer` is used, which reads the
//! start's outcome and never starts it.
//!
//! The order is the reason. `GObject` keeps one table of value
//! transformations, which `g_value_register_transform_func` grows and
//! `GLib` writes without a lock (2.84.4, the release atomos ships, and its
//! `main` alike); `GStreamer` keeps one of its own value types, which
//! `gst_value_register` grows, also without one. `gst_init` writes both,
//! and some types write them as they are first used. `GStreamer` started on
//! a worker while GTK made its first paintable on the main thread wrote the
//! table from two threads, and the heap was corrupted
//! (`realloc(): invalid old size`; measurement 0345, roadmap M22.362).
//!
//! So [`start`] writes everything `GStreamer`'s side ever writes there
//! before the program has a second thread: `gst_init`, and the two types
//! of `GStreamer`'s base libraries that write both tables as they are first
//! used -- `GstVideoTimeCode` and `GstEncodingProfile`, the list read from
//! the sources of `GStreamer` 1.26 and its base, good, bad and ugly
//! plugins and libav (measurement 0347 names every library read and how).
//! GDK's two of the same kind are made by the desktop kit as it makes an
//! application (`atomos_desktop_kit::program::application`), on the same
//! thread, before that application exists. Once both have run, nothing a
//! program of atomos links writes either table again, so no two threads
//! can.
//!
//! A program shows that it started `GStreamer` first by the [`Start`] its
//! `run` takes -- the function its `main` hands over to, which makes the
//! application and runs it; a test that makes the application without
//! `run` starts `GStreamer` itself, first in its own `main`.
//! `gstreamer::init` is refused everywhere but here
//! (`ci/owners.tsv`). What the start costs a program's first frame is
//! measurement 0347's.
//!
//! A program's `main` starts it first and hands the [`Start`] to its `run`;
//! whatever then uses `GStreamer` reads the start's outcome:
//!
//! ```
//! let start = atomos_gstreamer::start();
//! // The program's `run(start)` makes its application from here on, and
//! // every use of GStreamer finds it started.
//! atomos_gstreamer::started().expect("GStreamer, started first");
//! # drop(start);
//! ```

#![forbid(unsafe_code)]

use std::sync::OnceLock;

use atomos_journal::message::gstreamer::GSTREAMER_NOT_STARTED;
use glib::prelude::*;

/// The outcome of the process's start of `GStreamer`, once it was started.
static STARTED: OnceLock<Result<(), glib::Error>> = OnceLock::new();

/// The series of `GStreamer`, and of its base plugins, whose sources the
/// list of types that register their value transformations as they are
/// first used was read from. A program running another series runs
/// libraries the list was not read from; its test says so.
pub const READ_FROM: (u32, u32) = (1, 26);

/// That `GStreamer` was started, by [`start`]: what a program's `run`
/// takes, so that its `main` cannot run the application before the
/// start.
#[derive(Debug)]
pub struct Start {
    /// Made by [`start`] alone.
    _made: (),
}

/// Starts `GStreamer`: the process's first call does, every later one
/// finds it started. A program calls it first in its `main`, before its
/// application is made and before it has a second thread; a test program
/// before its tests use `GStreamer`. A start that fails is said to the
/// journal once, here; the program runs on, and every use of `GStreamer`,
/// which reads [`started`], fails and says why (decision 0111 §6).
pub fn start() -> Start {
    STARTED.get_or_init(|| {
        #[expect(
            clippy::disallowed_methods,
            reason = "the one start of GStreamer, first in a program's main (ci/owners.tsv)"
        )]
        let init = gstreamer::init;
        started_by(init, atomos_journal::say)
    });
    Start { _made: () }
}

/// Whether `GStreamer` was started: what [`start`] ended in. Never starts
/// it.
///
/// # Errors
///
/// The start's own error, where `GStreamer` could not start: its registry
/// could not be read or built; and `GStreamer`'s `LibraryError::Init`
/// where the program uses it before [`start`].
pub fn started() -> Result<(), glib::Error> {
    STARTED.get().cloned().unwrap_or_else(|| {
        Err(glib::Error::new(
            gstreamer::LibraryError::Init,
            "GStreamer was used before its program started it",
        ))
    })
}

/// What a start by `init` ends in: where it started, the types
/// [`registered`] names are registered; where it did not, `say` -- the
/// journal's, in a program -- is told why, once, as an error of
/// [`GSTREAMER_NOT_STARTED`].
fn started_by(
    init: impl FnOnce() -> Result<(), glib::Error>,
    say: impl FnOnce(atomos_journal::Priority, &'static atomos_catalogue::Entry, String),
) -> Result<(), glib::Error> {
    let started = init();
    match &started {
        Ok(()) => registered(),
        Err(error) => say(
            atomos_journal::Priority::Error,
            &GSTREAMER_NOT_STARTED,
            failure(error),
        ),
    }
    started
}

/// What the journal says of a start that failed: the error, with every
/// cause under it, as [`said`] says it.
fn failure(error: &glib::Error) -> String {
    format!("GStreamer could not start: {}", said(error))
}

/// `error` and every cause under it, as one line for the journal, each
/// error of GLib's -- GStreamer's, GIO's, GLib's own -- by its code alone,
/// its text withheld, since it names the file it failed on
/// (`atomos_journal::foreign::said`; CONTRIBUTING §12d): the way a program
/// on `GStreamer` that is not on the desktop kit says an error in its
/// journal, as one on the kit says it by `atomos_desktop_kit::journal::said`.
/// An error a peer answered over D-Bus is said by GIO's code for it -- this
/// crate links no GIO to read its name on the bus, which the kit's form
/// says.
#[must_use]
pub fn said(error: &(dyn std::error::Error + 'static)) -> String {
    atomos_journal::foreign::said(error, |cause| {
        cause.downcast_ref::<glib::Error>().map(|error| {
            atomos_journal::foreign::Coded::new(error.domain().as_str().as_str(), error.code())
        })
    })
}

/// Registers the types of `GStreamer`'s base libraries that write
/// `GObject`'s table of value transformations and `GStreamer`'s table of
/// value types as they are first used (`gstvideotimecode.c`'s `_init`,
/// `encoding-profile.c`'s `gst_encoding_profile_get_type`), so that no
/// streaming thread or worker writes them later.
fn registered() {
    gstreamer_video::VideoTimeCode::static_type();
    gstreamer_pbutils::EncodingProfile::static_type();
}

#[cfg(test)]
mod tests {
    /// Verifies: R12.4. Technique: fault injection -- a start that fails,
    /// given in place of `gst_init`, and the journal's sayer in place of
    /// the journal. Oracle: specification -- it ends in its error, is said
    /// once, as an error, by its code's name and never its text
    /// (`gsterror.h`), and registers nothing; the
    /// start that succeeds is the integration test's, in a process of its
    /// own.
    #[test]
    fn a_failed_start_ends_in_its_error_and_is_said() {
        let refused = glib::Error::new(gstreamer::CoreError::Failed, "a test refuses");
        let said = std::cell::RefCell::new(Vec::new());
        let ended = super::started_by(
            || Err(refused.clone()),
            |priority, message, line| {
                said.borrow_mut()
                    .push((priority, atomos_journal::message::id(message), line));
            },
        )
        .err()
        .unwrap_or_else(|| panic!("a refused start is said to have started"));
        assert_eq!(
            said.into_inner(),
            [(
                atomos_journal::Priority::Error,
                atomos_journal::message::id(&super::GSTREAMER_NOT_STARTED),
                "GStreamer could not start: GST_CORE_ERROR_FAILED (its text withheld)".to_owned()
            )]
        );
        assert_eq!(
            ended.kind::<gstreamer::CoreError>(),
            Some(gstreamer::CoreError::Failed)
        );
        assert_eq!(ended.message(), "a test refuses");
        assert_eq!(glib::Type::from_name("GstVideoTimeCode"), None);
        assert_eq!(glib::Type::from_name("GstEncodingProfile"), None);
    }
}
