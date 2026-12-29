// SPDX-License-Identifier: GPL-2.0-only

//! The atomos Shell's calls of the system and of PCRE2 that no safe call of
//! std or nix makes: the one crate of the Shell that may hold `unsafe`
//! (D-20261223-0659; CONTRIBUTING §3 and §15.1, exception AS). Its module
//! `raw` is the one place it may be written, the lint lifted there once;
//! each use stands under a `// SAFETY:` comment naming the precondition it
//! relies on, a test holds that precondition, and the Shell's tests on a
//! build VM run the call. What comes here, and what stays, the coordinator
//! decides file by file after the Shell's blocks U1 to U4 (the
//! coordinator's ruling 6 of 2026-12-29, D-20261227-1526-33): until then the
//! crate holds nothing, and the Shell's crates link it as their blocks move
//! their calls in.
//!
//! The crate is GPL-2.0-only, the Shell's licence, and links nothing of
//! atomos, nor does any crate of atomos link it (D-20261223-0532).
//!
//! A crate of the Shell links it, and so far finds nothing in it; the
//! first block that moves a call in writes its example here, from the call
//! a caller starts with:
//!
//! ```
//! use atomos_aosh_sys as _;
//! ```

#![deny(unsafe_code)]
