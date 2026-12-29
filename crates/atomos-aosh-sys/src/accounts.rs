// SPDX-License-Identifier: GPL-2.0-only

//! The system's account database, walked whole: the names of every account
//! the C library's name service lists (`getpwent(3)`), local files and every
//! other source the system configures alike, which no call of std or nix
//! lists. The Shell completes `~name` from it (fish 4.10.0's
//! `doc_src/language.rst`, "Home directory expansion").

use std::ffi::OsStr;
use std::ops::ControlFlow;

use crate::raw;

/// Calls `visit` with the name of each account of the system's account
/// database, in the database's order, until the list ends or `visit`
/// answers [`ControlFlow::Break`].
///
/// One walk runs in a process at a time: a second caller, on another
/// thread, waits until the first walk ends, so that each sees the whole
/// list. `visit` therefore must not start a walk itself, which would wait
/// for its own; it may stop the walk early (a time limit, a cancel) by
/// answering `Break`. An entry without a name is passed over, and an error
/// of the name service ends the list as its end does: a database that
/// cannot be read lists nothing more, which a completion shows as fewer
/// candidates.
pub fn for_each_name(visit: impl FnMut(&OsStr) -> ControlFlow<()>) {
    raw::accounts::for_each_name(visit);
}
