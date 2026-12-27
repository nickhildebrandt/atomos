// SPDX-License-Identifier: Apache-2.0

//! What the print service and the module that lays its unit share of it
//! (decision 0249): one crate of the facts both name, and the configuration
//! with them, so that neither the module nor the configuration links a
//! program's library (§5d rule 4, C-DEPS-3: a socket's place is
//! the interface crate's, never a program's).
//!
//! - [`DIRECTORY`]: root's directory the service is handed its printers
//!   and its print rights in, which the unit names its configuration
//!   directory;
//! - [`SOCKET`]: the socket systemd listens on for the service;
//! - [`MOST_THREADS`]: the most threads the service runs, which the unit
//!   holds it to, made of [`CONNECTIONS`] and [`MOST_PRINTERS`].
//!
//! ```
//! use atomos_printd_interface::{CONNECTIONS, MOST_PRINTERS, MOST_THREADS, SOCKET};
//!
//! // The unit's `TasksMax=`: the service's own thread, one for each
//! // connection and one for each printer with a job.
//! assert_eq!(MOST_THREADS, 1 + CONNECTIONS + MOST_PRINTERS);
//! assert!(SOCKET.starts_with("/run/atomos-printd/"));
//! ```

#![forbid(unsafe_code)]

/// The directory the printers and the print rights lie in: root's,
/// read-only to the service's unit (its `ConfigurationDirectory=`), never
/// the service's own.
pub const DIRECTORY: &str = "/etc/atomos-printd";

/// The socket systemd listens on for the service (`atomos-printd.socket`,
/// which the desktop's printing module writes).
pub const SOCKET: &str = "/run/atomos-printd/ipp";

/// The most connections the service answers at once.
pub const CONNECTIONS: usize = 32;

/// The most printers the service serves.
pub const MOST_PRINTERS: usize = 256;

/// How many threads the service runs at most: its own, which accepts; one
/// for each connection it answers at once ([`CONNECTIONS`]); and one worker
/// for each printer with a job ([`MOST_PRINTERS`]). No thread resolves a
/// name beside them: a printer's name is resolved on the thread that asks
/// it, and the HTTPS client is handed the address taken, which it resolves
/// on no thread of its own. The printing module sets the unit's
/// `TasksMax=` from it.
pub const MOST_THREADS: usize = 1 + CONNECTIONS + MOST_PRINTERS;
