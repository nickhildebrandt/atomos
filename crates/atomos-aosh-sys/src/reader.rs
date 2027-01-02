// SPDX-License-Identifier: GPL-2.0-only

//! The line editor's calls (the Shell's block M3): `read(2)` and the
//! terminal's settings and foreground group on a descriptor the reader
//! holds as a number. Each is safe to call; what holds it is said in the
//! `raw` module beneath (preconditions RD-1 and RD-2).
//!
//! ```
//! use std::io::Write as _;
//! use std::os::fd::AsRawFd as _;
//!
//! let (reader, mut writer) = std::io::pipe()?;
//! writer.write_all(b"echo hi")?;
//! drop(writer);
//! let mut buffer = [0_u8; 16];
//! let count = atomos_aosh_sys::reader::read(reader.as_raw_fd(), &mut buffer)?;
//! assert_eq!(&buffer[..count], b"echo hi");
//! # Ok::<(), std::io::Error>(())
//! ```

pub use crate::raw::reader::{
    read, set_terminal_attributes, set_terminal_foreground, terminal_attributes,
};
