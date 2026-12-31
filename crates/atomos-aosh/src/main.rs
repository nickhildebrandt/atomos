// SPDX-License-Identifier: GPL-2.0-only
//! atomos's own.
//!
//! The program `aosh`, the atomos Shell (fish 4.10.0 adopted): one call of
//! the library's [`atomos_aosh::program::main`], which holds the start, so
//! that what the program decides is tested with the library.

#![forbid(unsafe_code)]

fn main() {
    atomos_aosh::program::main()
}
