// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! The kernel's interface as atomos calls it: every system call atomos
//! makes beyond what the standard library offers, safe to call (decision
//! 0125).
//!
//! It is rustix adopted (the owner's decision A-2 of 2026-12-18): its
//! interface, cut down to the calls atomos makes, restructured to
//! CONTRIBUTING's rules, and made over the C library alone -- no inline
//! assembly and no parser of the vDSO of its own; glibc makes each call and
//! reads the vDSO's clock.
//!
//! It is the crate CONTRIBUTING §3 lets say `unsafe` for the kernel: every
//! `unsafe` block is in its [`raw`](self) module, one call each, under the
//! preconditions that module names. Everything else here is safe Rust that
//! decides what those calls are given -- the flags as typed sets, a path
//! as a C string, an address as the bytes the kernel reads -- and turns what
//! they answer into values. No function is `unsafe` to call but one: a call
//! that would be unsound with some argument does not take that argument (an
//! `unshare` cannot be asked to unshare the descriptor table, an `ioctl`
//! is never handed a request it did not make itself). The one is
//! [`format::vsnprintf`], a C library's log line formatted from the
//! `va_list` the library hands its handler, whose agreement with the format
//! only that library can promise (decision 0422 §5.5).
//!
//! Each function is named for the system call it makes, as its manual page
//! names it, so that the page is its documentation; where one call has
//! several uses with fixed arguments, each use is a function of its own
//! (`mount_bind`, `mount_change`). A call fails with the
//! [`Errno`](atomos_syscall_process::Errno) the kernel answered, which
//! atomos-syscall-process, beneath this crate, owns with the process and
//! signal calls, a process's limits and a terminal's settings (decision
//! 0200).
//!
//! ```
//! use atomos_syscall::fs::{self, Mode, OFlags};
//!
//! let directory = tempfile::tempdir()?;
//! let file = fs::open(
//!     directory.path().join("file"),
//!     OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL,
//!     Mode::from_raw_mode(0o600),
//! )?;
//! assert_eq!(fs::fstat(&file)?.st_mode & 0o777, 0o600);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![deny(unsafe_code)]

// The one target: the seccomp table holds x86-64's system call numbers and
// its filter checks `AUDIT_ARCH_X86_64`, the ioctl requests and layouts are
// x86-64's with glibc, so a build for another target would compile and call
// by wrong numbers. atomos runs on one machine type, an x86-64 PC (Q-405).
#[cfg(not(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu")))]
compile_error!(
    "atomos-syscall is built for x86_64-unknown-linux-gnu alone: atomos runs on one machine type, an \
     x86-64 PC (Q-405), and the crate's system call numbers, ioctl requests and layouts are that \
     target's"
);

pub mod bpf;
pub mod device_mapper;
pub mod dmabuf;
pub mod drm;
pub mod evdev;
pub mod event;
pub mod format;
pub mod fs;
pub mod io;
pub mod landlock;
pub mod malformed;
pub mod memory;
pub mod mount;
pub mod net;
pub mod path;
pub mod ppp;
pub mod process;
pub mod pseudo_terminal;
pub mod ptp;
mod raw;
pub mod seccomp;
pub mod signal;
pub mod spawn;
pub mod sync_file;
pub mod system;
pub mod thread;
pub mod time;
pub mod uinput;
pub mod usb;
pub mod userfaultfd;
