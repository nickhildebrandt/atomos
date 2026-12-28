// SPDX-License-Identifier: Apache-2.0

//! A person's own Secret Service (decision 0242, roadmap M12.4): the
//! freedesktop.org Secret Service API's collections, items and sessions,
//! served on the person's session bus as `org.freedesktop.secrets` and on
//! a socket of the provider's own, and the Secret portal's back end for
//! confined apps.
//!
//! - [`store`]: the person's secrets, sealed at rest.
//! - [`unlock`]: the key that unlocks them with the session.
//! - [`transfer`]: the sessions a secret crosses in, and where each
//!   algorithm may be used -- never `plain` on the session bus.
//! - [`objects`]: the objects' paths.
//! - [`service`]: the API answered, a core without a socket.
//! - [`portal`]: the Secret portal's back end.
//! - [`program`]: the bus, the socket and the loop.
//! - [`command_line`]: its command line's tree, by which `main` reads its
//!   words.
//!
//! It is atomos-keyring's family and apart from it: the keyring holds the
//! machine's vault as a system service; this holds one person's secrets as
//! that person, in that person's session, and reads nothing of the vault.
//!
//! A library beside the program (§5d rule 4) for what the afl targets
//! `read_secret_store` and `drive_secret_service` and the integration
//! tests link: the program's places are the session's, and only a file
//! under `tests/` starts a bus. The program is `main.rs`.

#![forbid(unsafe_code)]

pub mod command_line;
pub mod journal;
pub mod objects;
pub mod portal;
pub mod program;
pub mod service;
pub mod store;
pub mod transfer;
pub mod unlock;
