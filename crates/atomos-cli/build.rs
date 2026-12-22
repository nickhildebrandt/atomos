// SPDX-License-Identifier: Apache-2.0

//! The allocator: Debian's jemalloc, linked into the one binary.
//!
//! glibc's allocator kept about half of a build's peak in memory the build had
//! already freed -- a package step frees a whole tree at once -- and jemalloc
//! gives it back ([decision 0020](../../docs/decisions/0020-jemalloc.md),
//! measurement 0025). It is Debian's `libjemalloc2`, linked dynamically like
//! every C library ([decision 0039](../../docs/decisions/0039-linked-against-debian.md)):
//! it provides `malloc` and `free` themselves, so linked ahead of the C library
//! it is the allocator of everything the program does, Rust's own allocations
//! included, and no line of Rust names it.
//!
//! Named as this crate's own library, so that the linker meets it before the
//! C library, which the dependencies name: the program's calls to `malloc`
//! are still unresolved there, jemalloc resolves them -- which is also what
//! keeps the linker from leaving it out as unused -- and the first library
//! that provides a symbol is the one the program binds it to.

#![forbid(unsafe_code)]

fn main() {
    println!("cargo:rustc-link-lib=dylib=jemalloc");
}
