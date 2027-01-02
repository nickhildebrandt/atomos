// SPDX-License-Identifier: GPL-2.0-only

//! The line editor's `unsafe` (the Shell's block M3, `crates/atomos-aosh/src/reader/`):
//! four calls of the C library on a descriptor the reader holds as a
//! number.
//!
//! fish 4.10.0 wrote these in its reader with `BorrowedFd::borrow_raw` and
//! `libc::tcsetattr`; here each is a function that makes one call, and
//! nothing else. No function here is `unsafe` to call. The preconditions
//! are named once, here, so that each `SAFETY:` comment says only which it
//! relies on, and each has a test that names it. (The stack of the readers
//! that are reading, which fish kept in an `UnsafeCell` of its own, is safe
//! Rust in the reader itself, `crates/atomos-aosh/src/reader/stack.rs`.)
//!
//! - **RD-1** A descriptor handed in is a number the call reads and
//!   nothing more, borrowed (`BorrowedFd::borrow_raw`) for the one call
//!   where nix takes a borrowed descriptor: `read(2)`, `tcgetattr(3)`,
//!   `tcsetattr(3)` and `tcsetpgrp(3)` take any integer, and refuse one
//!   that names no open file with `EBADF` (one that names no terminal with
//!   `ENOTTY`), or act
//!   on the file it names -- never on memory of this process. Which file
//!   the number names is the caller's, as it was upstream's, which read
//!   its descriptors as numbers too: these calls take no ownership of a
//!   descriptor and close none, and a caller hands only a descriptor it
//!   holds or was given to read from (I/O safety is the caller's, as
//!   upstream's `BorrowedFd::borrow_raw` left it, not memory safety).
//! - **RD-2** The pointer handed to the C library points to memory this
//!   function borrows for the whole call, of the size the call names: the
//!   buffer `read(2)` fills, up to its length. (The terminal's settings go
//!   through nix, which owns the `struct termios` it hands the C library.)

use std::io;
use std::os::fd::{BorrowedFd, RawFd};

use nix::sys::termios::{self, SetArg, Termios};

/// The result of a call that says `-1` and sets `errno` on failure.
fn checked(answer: libc::c_int) -> Result<libc::c_int, io::Error> {
    if answer == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(answer)
    }
}

/// The descriptor `descriptor` borrowed for one call of nix's, or `EBADF`
/// where it is negative: such a number names no file, and `-1` is the one
/// number a `BorrowedFd` cannot hold, so it is refused here as the C
/// library refuses it.
fn borrowed(descriptor: RawFd) -> Result<BorrowedFd<'static>, io::Error> {
    if descriptor < 0 {
        return Err(io::Error::from_raw_os_error(libc::EBADF));
    }
    // SAFETY: RD-1 -- a number that is not negative, borrowed for the one
    // call it is handed to and closed by nobody here.
    Ok(unsafe { BorrowedFd::borrow_raw(descriptor) })
}

/// `read(2)` of the descriptor `descriptor` into `buffer`: the number of
/// bytes read, `0` at the end of the file.
///
/// # Errors
///
/// The error `read(2)` sets: `EINTR`, `EAGAIN`, `EBADF` and the rest.
pub fn read(descriptor: RawFd, buffer: &mut [u8]) -> Result<usize, io::Error> {
    // SAFETY: RD-1; RD-2 -- the buffer is borrowed mutably for the call,
    // and the call writes at most its length.
    let answer = unsafe { libc::read(descriptor, buffer.as_mut_ptr().cast(), buffer.len()) };
    if answer < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(answer.unsigned_abs())
}

/// `tcgetattr(3)` of the terminal `descriptor` names, through nix, which
/// gives the settings with their fields filled from the structure read.
///
/// # Errors
///
/// The error `tcgetattr(3)` sets: `ENOTTY` where it names no terminal,
/// `EBADF` where it names no open file.
pub fn terminal_attributes(descriptor: RawFd) -> Result<Termios, io::Error> {
    termios::tcgetattr(borrowed(descriptor)?).map_err(io::Error::from)
}

/// `tcsetattr(3)` of the terminal `descriptor` names, at once
/// (`TCSANOW`), through nix, which applies what was changed through the
/// settings' fields to the structure it hands the C library -- so that a
/// change made through a field is never dropped on the way.
///
/// # Errors
///
/// The error `tcsetattr(3)` sets: `EINTR`, `ENOTTY`, `EBADF` and the rest.
pub fn set_terminal_attributes(descriptor: RawFd, settings: &Termios) -> Result<(), io::Error> {
    termios::tcsetattr(borrowed(descriptor)?, SetArg::TCSANOW, settings).map_err(io::Error::from)
}

/// `tcsetpgrp(3)`: makes `group` the foreground process group of the
/// terminal `descriptor` names.
///
/// # Errors
///
/// The error `tcsetpgrp(3)` sets: `ENOTTY`, `EPERM`, `EBADF` and the rest.
pub fn set_terminal_foreground(descriptor: RawFd, group: libc::pid_t) -> Result<(), io::Error> {
    // SAFETY: RD-1 -- two integers, no pointer.
    checked(unsafe { libc::tcsetpgrp(descriptor, group) }).map(drop)
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd, RawFd};

    use nix::sys::termios::LocalFlags;

    use super::{read, set_terminal_attributes, set_terminal_foreground, terminal_attributes};

    /// A test's terminal: `openpty(3)`'s two ends, the controlling side and
    /// the side a program reads as its terminal.
    fn pseudo_terminal() -> (OwnedFd, OwnedFd) {
        let (mut controller, mut side) = (-1, -1);
        // SAFETY: RD-2 -- two integers of this frame the call writes the
        // descriptors into, and null for the name, the settings and the
        // size, which it then leaves as they are.
        let opened = unsafe {
            libc::openpty(
                &raw mut controller,
                &raw mut side,
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
            )
        };
        assert_eq!(opened, 0, "openpty: {}", std::io::Error::last_os_error());
        let own = |descriptor| {
            // SAFETY: RD-1 -- each end was just made by the call above for
            // this process, is open, and is owned by nothing else; each is
            // owned once, by the pair this function gives back.
            unsafe { OwnedFd::from_raw_fd(descriptor) }
        };
        (own(controller), own(side))
    }

    /// Verifies: RD-1, RD-2, REQ-SHELL-288. Technique: partition. Oracle: specification.
    ///
    /// `read(2)` hands back exactly the bytes a pipe holds, up to the
    /// buffer's length, then the end of the file once the writer is gone.
    #[test]
    fn a_read_takes_what_a_pipe_holds_up_to_the_buffer_and_then_its_end() {
        let (reader, mut writer) = std::io::pipe().unwrap();
        writer.write_all(b"abcdef").unwrap();
        drop(writer);
        let mut buffer = [0_u8; 4];
        assert_eq!(read(reader.as_raw_fd(), &mut buffer).unwrap(), 4);
        assert_eq!(&buffer, b"abcd");
        assert_eq!(read(reader.as_raw_fd(), &mut buffer).unwrap(), 2);
        assert_eq!(&buffer[..2], b"ef");
        assert_eq!(read(reader.as_raw_fd(), &mut buffer).unwrap(), 0);
    }

    /// Verifies: RD-1, REQ-SHELL-288. Technique: partition. Oracle: specification.
    ///
    /// A number that names no open file is refused with `EBADF` by every
    /// call, and one that names a file but no terminal with `ENOTTY` by the
    /// terminal's calls (POSIX's `read`, `tcgetattr`, `tcsetattr`,
    /// `tcsetpgrp`).
    #[test]
    fn a_number_that_names_no_file_or_no_terminal_is_refused_by_its_call() {
        // Above every limit on descriptors, so never open; a closed
        // descriptor's number could be reused by a test beside this one.
        let closed = RawFd::MAX;
        let mut buffer = [0_u8; 1];
        let refused = |answer: std::io::Error| answer.raw_os_error();
        // A negative number, `-1` the descriptor a reader is given where it
        // has none, is refused as no open file too.
        for negative in [-1, RawFd::MIN] {
            assert_eq!(
                terminal_attributes(negative).map_err(refused).err(),
                Some(Some(libc::EBADF))
            );
            let settings = terminal_attributes(pseudo_terminal().1.as_raw_fd()).unwrap();
            assert_eq!(
                set_terminal_attributes(negative, &settings).map_err(refused),
                Err(Some(libc::EBADF))
            );
            assert_eq!(
                read(negative, &mut buffer).map_err(refused),
                Err(Some(libc::EBADF))
            );
        }
        assert_eq!(
            read(closed, &mut buffer).map_err(refused),
            Err(Some(libc::EBADF))
        );
        assert_eq!(
            terminal_attributes(closed).map_err(refused).err(),
            Some(Some(libc::EBADF))
        );
        let (pipe, _writer) = std::io::pipe().unwrap();
        let not_a_terminal = pipe.as_raw_fd();
        let settings = terminal_attributes(not_a_terminal).map_err(refused);
        assert_eq!(settings.err(), Some(Some(libc::ENOTTY)));
        let (_controller, side) = pseudo_terminal();
        let real = terminal_attributes(side.as_raw_fd()).unwrap();
        assert_eq!(
            set_terminal_attributes(not_a_terminal, &real).map_err(refused),
            Err(Some(libc::ENOTTY))
        );
        assert_eq!(
            set_terminal_foreground(not_a_terminal, 1).map_err(refused),
            Err(Some(libc::ENOTTY))
        );
    }

    /// Verifies: RD-1, REQ-SHELL-288. Technique: state-transition. Oracle: observation.
    ///
    /// A change made through the settings' fields alone is the one
    /// `tcgetattr(3)` reads back from the terminal after `tcsetattr(3)`:
    /// nothing changed through a field is dropped on the way.
    #[test]
    fn a_change_made_through_a_field_is_the_one_read_back_from_the_terminal() {
        let (_controller, side) = pseudo_terminal();
        let mut settings = terminal_attributes(side.as_raw_fd()).unwrap();
        settings.local_flags.toggle(LocalFlags::ECHO);
        let echo = settings.local_flags.contains(LocalFlags::ECHO);
        set_terminal_attributes(side.as_raw_fd(), &settings).unwrap();
        let read_back = terminal_attributes(side.as_raw_fd()).unwrap();
        assert_eq!(read_back.local_flags.contains(LocalFlags::ECHO), echo);
    }
}
