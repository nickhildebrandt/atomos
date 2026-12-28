// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! Files and directories watched, and the mount table: what changes in the
//! file system, as sources of the loop -- the one watch every program of
//! atomos takes, where each once wrote its own over inotify(7), and GLib's
//! `GFileMonitor` and `GUnixMountMonitor` were the desktop's.
//!
//! - [`FileWatch`]: a directory's names, or one file through its
//!   directory, watched by inotify(7) and told as [`FileChange`]s -- a
//!   rename's two halves paired into one move, a burst of writes told
//!   once, a file renamed over the watched one told as replaced, and the
//!   kernel's queue overflowing told as changes lost, never passed over;
//! - [`MountWatch`]: the mount table, `proc_pid_mountinfo(5)`, told whole
//!   as the kernel says it changed;
//! - [`GroupWatch`]: a control group's `cgroup.events` -- whether it holds
//!   a process, whether it is frozen --, told whole as the kernel says it
//!   changed.
//!
//! Nothing here polls: each source waits on its descriptor in the loop's
//! epoll set, and is told only what the kernel says. A thread's file
//! watches share one inotify instance (`instance`): the kernel allows a
//! user only some, across all of the user's programs.

mod files;
mod groups;
mod instance;
mod mounts;

pub use files::{FileChange, FileWatch, Unread};
pub use groups::GroupWatch;
pub use mounts::MountWatch;
