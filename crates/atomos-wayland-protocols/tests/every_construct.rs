// SPDX-License-Identifier: Apache-2.0

//! The code of every construct a protocol can say, compiled and linted
//! with the crate: `tests/fixtures/every-construct/every-construct.xml`, a protocol
//! of the tests' own, generated into `tests/golden/every-construct/` by
//! the generator as it stands and held to it byte for byte, as the
//! protocols' own code is. What no protocol atomos
//! speaks says yet -- a request that makes an object of any interface, an
//! event with a descriptor or one that makes an object, eight arguments --
//! is generated, compiled and linted all the same, so that a protocol that
//! says it later finds code that builds.
//!
//! The files are held to the generator by tests/generated.rs, which
//! compiles without them: `ATOMOS_BLESS=1 cargo test --test generated`
//! writes them anew where a change of the generator changes them.

/// The core protocol, as the generated code names it: `crate::wayland`.
pub use atomos_wayland_protocols::wayland;

// Generated, as the crate's own code is: rustfmt leaves it as written.
#[rustfmt::skip]
#[path = "golden/every-construct/every_construct/mod.rs"]
pub mod every_construct;
