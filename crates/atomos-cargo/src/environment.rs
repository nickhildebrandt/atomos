// SPDX-License-Identifier: Apache-2.0

//! What of a caller's environment a build of the workspace never inherits:
//! the one list both of the workspace's builds that start cargo themselves
//! hold to -- the release's, by the CI's driver (`atomos-ci`'s
//! `release::build`), and a program a test builds to run as an image
//! carries it (`atomos-testkit`'s `workspace`). Here, in the leaf both
//! reach, because the CI's driver may not link the harness (CONTRIBUTING.md
//! §5d rule 3) and the harness is no crate of the driver's.

/// What a caller's environment could have the compiler do beyond what the
/// commit says: flags, wrappers, a time of its own, and a sysroot of its
/// own. A build never inherits them.
///
/// - The flags and the wrappers: a coverage run's instrumentation, a
///   caching wrapper's, a person's own `RUSTFLAGS`. A release built with
///   them is another program than the commit's; a program a test builds
///   with a coverage run's flags writes that run's profiles, which its
///   reader cannot map to any program it measured.
/// - `SOURCE_DATE_EPOCH`: the time a build dates what it makes by. The
///   release gives the commit's own after taking the caller's away, so
///   that both of its builders date it alike; a test's build drops it as
///   well and sets none, so that a time a stage exported for its packaging
///   reaches no program a test runs -- nothing of the workspace reads it as
///   it compiles today, so the test's program is the commit's either way,
///   and one that comes to read it is held to the commit, not to whatever
///   the run around the test held.
/// - `ATOMOS_SYSROOT`: the sysroot a build links against -- `cargo xtask`
///   runs with its own checkout's, which a rebuild's checkout would link
///   against and lay anew.
pub const UNINHERITED: [&str; 10] = [
    "RUSTFLAGS",
    "RUSTDOCFLAGS",
    "CARGO_ENCODED_RUSTFLAGS",
    "CARGO_ENCODED_RUSTDOCFLAGS",
    "CARGO_BUILD_RUSTFLAGS",
    "RUSTC_WRAPPER",
    "RUSTC_WORKSPACE_WRAPPER",
    "CARGO_BUILD_RUSTC_WRAPPER",
    "SOURCE_DATE_EPOCH",
    "ATOMOS_SYSROOT",
];
