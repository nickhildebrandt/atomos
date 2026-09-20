// SPDX-License-Identifier: Apache-2.0

//! Content-addressed layer cache over btrfs snapshots or tar.
//!
//! The backend is chosen from the filesystem the cache lands on, not configured.
//! Cache keys mix a per-module `CACHE_EPOCH` rather than a global version, so a
//! release does not invalidate every layer (§13).

#![forbid(unsafe_code)]
#![warn(missing_docs)]
