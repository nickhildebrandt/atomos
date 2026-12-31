// SPDX-License-Identifier: Apache-2.0

//! The pinned corpora the tests read, laid before the tests and read
//! offline (decision 0442; CONTRIBUTING §5d rule 33), in one store a host
//! keeps: the public test collections of `atomos-suites`, each an archive
//! pinned by its SHA-256 and size, and the PDF engine's corpus files of
//! `atomos-pdf-lab`'s manifest (decision 0254 section 8), each fetched
//! whole or read out of the ZIP or tar archive it is published in.
//!
//! - [`store`]: the files on a machine, each kept by its SHA-256 in
//!   `sha256/<first two digits>/<digest>`, laid by the stage's preparation
//!   (`cargo xtask setup corpora`) through the workspace's one fetch
//!   scheduler, within a bound the bytes it lacks give, saying where it
//!   stands while it is slow.
//! - [`laid`]: the store as it was laid, read by a test with no network:
//!   a file not laid is a failure that names the lay, one damaged names
//!   its place, and nothing fetches -- never a fetch, never a skip.
//!
//! A test reads its collection by the collection's name, as the table pins
//! it, from the store `atomos_suites::VARIABLE` names:
//!
//! ```
//! use atomos_corpora::laid::Laid;
//! use atomos_corpora::store::Error;
//! use atomos_suites::VARIABLE;
//!
//! // No store named: the failure says how one is laid.
//! let unnamed = Laid::named(None).expect_err("no store is named");
//! assert!(matches!(unnamed, Error::Unnamed));
//! assert!(unnamed.to_string().starts_with(VARIABLE));
//! ```

#![forbid(unsafe_code)]

pub mod laid;
pub mod store;
