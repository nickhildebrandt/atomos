// SPDX-License-Identifier: Apache-2.0

//! What the crate's integration tests share, a topic a file of its own
//! (§5d rule 30): a daemon of the test's own that speaks the protocol by
//! script ([`fake`]), what a connection's registry holds of PipeWire's
//! own daemon ([`registry`]), and what a session policy's tests run
//! against ([`policy`]). That daemon, on a runtime directory of the
//! test's, and the consumer of a video stream are the testkit's
//! (`atomos_testkit_oracles::pipewire::daemon::Daemon`,
//! `atomos_testkit_oracles::pipewire::Viewer`), shared with the compositor's
//! tests.

#![expect(
    dead_code,
    reason = "every test binary compiles all of this and none uses all of it"
)]

pub(crate) mod fake;
pub(crate) mod policy;
pub(crate) mod registry;
