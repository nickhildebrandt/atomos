// SPDX-License-Identifier: Apache-2.0

//! A `WireGuard` access as a project writes one, for the tests that ask what
//! it makes of the project around it: its kind (D-20261231-0202) and where
//! a pushed version arrives (decision 0100, amended 2026-12-31).

/// The network `vpn`, a `WireGuard` access, as the project's `networks`
/// declare it: its one peer, a phone, written with its address and its
/// key -- a peer the project writes, as every peer is.
pub(crate) const VPN: &str = "  - name: vpn\n    range: 10.99.0.0/24\n    vpn:\n      \
                              peers:\n        - name: phone\n          address: 10.99.0.2\n          \
                              key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n";
