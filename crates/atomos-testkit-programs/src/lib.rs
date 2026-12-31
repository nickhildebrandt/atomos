// SPDX-License-Identifier: Apache-2.0

//! The programs a test writes, reads and measures, built on the test kit's
//! one way of running a program (`atomos_testkit::run`).
//!
//! An [`executable`] a test puts in place, written so that starting it is
//! never refused as busy; what a program a test started has [`told`] it
//! through a named pipe, the write the event the test waits for; the lines
//! it says, searched for the first that matches within one deadline for
//! the whole search: [`said_lines`]; and the log a test [`heard`], its own
//! and no other test's.
//!
//! What a program is [`linked`] against; a program's or a library's ELF
//! object, as far as the loader reads it: [`elf`]; a kernel module's, as
//! far as its `.modinfo` is read: [`kernel_module`]; programs of a few
//! instructions, written as bytes, that make one system call no library of
//! atomos's makes and end with its answer, or make it through another
//! architecture's ABI: [`machine_code`], what a seccomp filter's breakers
//! run; and the Wayland [`wire`] spoken by hand, as a hostile client speaks
//! it.
//!
//! What a program costs: a test's work in a process of its own whose
//! [`address_space`] is bounded, so that a loop without end ends that
//! process and not the machine; a performance [`budget`]'s trial in a
//! `harness = false` target, judged in every build but the one measured for
//! coverage, and the one processor the processes a budget compares are held
//! to; and what a program keeps of work it repeats -- its heap's places
//! that grow with every repetition, each named by the stack that allocated
//! it, and its descriptors and threads -- under Valgrind's memcheck:
//! [`retained`].
//!
//! And what a page's [`transcript`] shows, held to what the program
//! printed; and a test run as a [`kernel_user`] of its own, for what the
//! kernel counts per user, the descriptors in flight among it.
//!
//! And a program's [`command_line`] held to its tree: each start line read
//! by it, and `--help`, `--version` and a word it does not know answered as
//! the tree says; a program of the [`workspace`] a test runs as an image
//! carries it, built by cargo from the checkout alone; and the [`faults`]
//! a test of an error branch puts in the world, and what it holds after it.
//!
//! A Wayland request, as a hostile client writes it -- its object, its
//! size and opcode in one word, and its arguments:
//!
//! ```
//! use atomos_testkit_programs::wire;
//!
//! let request = wire::message(wire::DISPLAY, 1, &[2]);
//! assert_eq!(request.len(), 12);
//! ```

#![forbid(unsafe_code)]

pub mod address_space;
pub mod budget;
pub mod command_line;
pub mod elf;
pub mod executable;
pub mod faults;
pub mod heard;
pub mod kernel_module;
pub mod kernel_user;
pub mod linked;
pub mod machine_code;
pub mod retained;
pub mod said_lines;
pub mod told;
pub mod transcript;
pub mod wire;
pub mod workspace;
