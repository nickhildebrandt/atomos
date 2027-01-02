// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! Its interface follows rustix's, adopted with atomos-syscall's (decision
//! 0125): ATTRIBUTION.md lists the rustix files each of its modules follows.
//!
//! A process's own system calls, beneath atomos-syscall: the error number a
//! call fails with, the signals a process notes and sends, the process
//! groups and children it ends and waits for, the orphans it reaps, the
//! parent whose end it hears, its limits of the resources it uses
//! ([`limit`]), its mask of permissions, its terminal, the locks it holds
//! on files ([`locked`]), what the kernel says under `/proc`
//! of a process group's processes and their threads ([`proc_pid`]) and of
//! the time a process spent ([`processor_time`]), the
//! namespaces its thread leaves ([`thread`]), a network card's index and
//! flags, read and set by its name ([`netdevice`]) -- the loopback of a
//! network of its own brought up -- and the control groups its processes
//! are measured in ([`control_group`]) (decision 0200); the one way a
//! program is started and run to its end within a bound ([`supervision`]),
//! with the one wrapper of `poll(2)`, which atomos-syscall's waits call
//! down to ([`event`]); and the one way a file's content is replaced and a
//! name moved ([`replacement`]), and the one handle a kept place is reached
//! by, whose one write that is ([`kept`]), with the calls it makes in a
//! directory and a file opened beneath one through no
//! symbolic link ([`file`](mod@file)), the kernel's randomness it names its
//! files by ([`random`]) and the temporary directory ([`temporary`]) --
//! beneath atomos-syscall, so that the CI's driver replaces as every
//! program does (decision 0200, its amendment of 2026-12-24); the
//! kernel's account of the machine's memory, `/proc/meminfo`, read by its
//! one parser ([`meminfo`]), which the CI's driver measures the machine by
//! as the System Monitor and the tests read it (§5d rule 28); the ticks its
//! processors spent, `/proc/stat`, read by their one reader
//! ([`processor_ticks`]), which `atomos test` and the CI's driver share;
//! the cores a process may use, counted once for the CI's driver and the
//! engine's job server ([`machine`]), and the GNU make jobserver a process
//! is handed, as its environment names it, and the one the CI's driver
//! makes for its run, of GNU make 4.4's named form ([`jobserver`]); and secret
//! memory, which the kernel itself does not map, with the size of a page
//! ([`memory`]) -- beneath atomos-secret as well, which keeps every secret
//! in it (decision 0156, its amendment of 2026-12-27); and the one
//! `mmap(2)` of atomos, each use of it a kind -- secret memory's guarded
//! regions among them -- and a file nothing can change lent as a slice,
//! judged here beside the call ([`mapping`]; decision 0393). And what the
//! kernel counts of a process's work and its waits ([`accounting`]): its
//! processor time, each thread's wait for a processor, and its control
//! group's pressure -- read here, once, for the build's stages, a test's
//! bounds and the bench alike. And the one bounded read of a file or a
//! stream, which holds no more than its bound and one byte whatever the
//! source holds ([`bounded`]; §5d rule 28, roadmap M3.403).
//!
//! It is the part of atomos-syscall that the CI's driver and atomos-output
//! link, moved here with its raw module and SAFETY comments unchanged, so
//! that the driver builds while atomos-syscall does not -- a commit may hold
//! code that does not build (decision 0059), and the commit-msg hook must
//! still commit it. atomos-syscall depends on this crate, and a caller of
//! these calls depends on it too and names them here (§5d rule 11): each
//! call is made here, and only here.
//!
//! The rules are atomos-syscall's: every `unsafe` block is in the
//! [`raw`](self) module, one call each, under the preconditions that module
//! names; no function is `unsafe` to call; each is named for the system
//! call it makes, as its manual page names it.

#![deny(unsafe_code)]

pub mod accounting;
pub mod bounded;
// The one target: the error numbers' table of names is x86-64's, and the
// crate's calls and layouts are that target's with glibc, so a build for
// another target would compile and name errors wrongly. atomos runs on one
// machine type, an x86-64 PC (Q-405).
#[cfg(not(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu")))]
compile_error!(
    "atomos-syscall-process is built for x86_64-unknown-linux-gnu alone: atomos runs on one machine \
     type, an x86-64 PC (Q-405), and the crate's error numbers, calls and layouts are that target's"
);

pub mod control_group;
mod errno;
pub mod event;
pub mod file;
pub mod jobserver;
pub mod kept;
pub mod limit;
pub mod locked;
pub mod machine;
pub mod mapping;
pub mod meminfo;
pub mod memory;
pub mod netdevice;
pub mod proc_pid;
pub mod process;
pub mod processor_ticks;
pub mod processor_time;
pub mod random;
mod raw;
pub mod replacement;
pub mod supervision;
pub mod temporary;
pub mod termios;
pub mod thread;

pub use errno::Errno;
