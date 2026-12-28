// SPDX-License-Identifier: Apache-2.0

//! What the shipper's oracle tests share: the digest every schema they
//! read is pinned by -- OpenTelemetry's protocol files (`protoc.rs`) and
//! OCSF's schema (`ocsf.rs`), each held to its `SHA256SUMS`.

/// The SHA-256 of `bytes`, in hexadecimal, as `SHA256SUMS` writes it.
pub(crate) fn sha256(bytes: &[u8]) -> String {
    hex::encode(atomos_cryptography::digest::content(bytes))
}
