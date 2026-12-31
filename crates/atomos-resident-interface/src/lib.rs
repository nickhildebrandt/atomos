// SPDX-License-Identifier: Apache-2.0

//! What the service that keeps the way to sleep and back in memory shares
//! with the build that lists it and every program that holds as it holds
//! (decision 0400, §5d rule 4).
//!
//! Every file that way reads -- the programs systemd starts for it and the
//! libraries they load, the login manager's, PID 1's and the system bus's,
//! the units and the configuration they read -- is listed by the image's
//! build (`atomos-engine`'s `resident`), and `atomos-resident` holds each:
//! open, which keeps its name and its inode in the kernel's caches, and
//! mapped and locked, which keeps every page of it in memory whoever else
//! reads it. `atomos-modules` reads the list's bound for that service's
//! unit, and `atomos-hotplug` holds its own program and libraries the same
//! way where it takes logind's delay lock (decision 0310).
//!
//! An interface crate: none of them links the service's program, and the
//! fuzz target `read_resident_list` holds the reader to any input.
//!
//! - [`list`]: the list, written by the build and read by the service.
//! - [`held`]: a file opened, mapped and locked.
//!
//! The build writes the list and the service reads back the same paths:
//!
//! ```
//! use atomos_resident_interface::list;
//!
//! let paths = vec!["/usr/bin/systemctl".to_owned(), "/usr/lib/systemd/systemd".to_owned()];
//! let text = list::written(&["this image's own files (decision 0400)"], &paths);
//! assert_eq!(list::read(&text), Ok(paths));
//! ```

#![forbid(unsafe_code)]

pub mod held;
pub mod list;
