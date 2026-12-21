// SPDX-License-Identifier: Apache-2.0
//
// The interface follows rustix 1.1.6's `io` by Dan Gohman and the rustix
// contributors, under the Apache License 2.0 (ATTRIBUTION.md).

//! What is done with any descriptor: reading from it, duplicating it, its
//! flags, and a call interrupted by a signal made again.

use std::os::fd::{AsFd, AsRawFd as _, IntoRawFd as _, OwnedFd};

use bitflags::bitflags;

use crate::{Errno, raw};

bitflags! {
    /// `FD_*`: a descriptor's own flags, as distinct from its file's.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct FdFlags: u32 {
        /// `FD_CLOEXEC`: closed when the process executes a program.
        const CLOEXEC = libc::FD_CLOEXEC as u32;

        // A set the kernel hands back keeps the bits it set.
        const _ = !0;
    }
}

/// `read(2)`: up to `buffer`'s length read; how much was, nought at the
/// end.
///
/// # Errors
///
/// What the kernel answered: [`Errno::AGAIN`] where a descriptor that does
/// not wait has nothing, [`Errno::INTR`] where a signal came first.
pub fn read(file: impl AsFd, buffer: &mut [u8]) -> Result<usize, Errno> {
    raw::io::read(file.as_fd(), buffer)
}

/// `fcntl(F_DUPFD_CLOEXEC)`: a second descriptor of the same open file,
/// closed when the process executes a program.
///
/// # Errors
///
/// What the kernel answered.
pub fn dup(file: impl AsFd) -> Result<OwnedFd, Errno> {
    raw::io::dup(file.as_fd())
}

/// `fcntl(F_GETFD)`: the descriptor's own flags.
///
/// # Errors
///
/// What the kernel answered.
pub fn fcntl_getfd(file: impl AsFd) -> Result<FdFlags, Errno> {
    raw::io::fcntl_getfd(file.as_fd()).map(|flags| FdFlags::from_bits_retain(flags.cast_unsigned()))
}

/// `fcntl(F_SETFD)`: the descriptor's own flags set.
///
/// # Errors
///
/// What the kernel answered.
pub fn fcntl_setfd(file: impl AsFd, flags: FdFlags) -> Result<(), Errno> {
    raw::io::fcntl_setfd(file.as_fd(), flags.bits().cast_signed())
}

/// `dup2(2)` three times: standard input, output and error each made a
/// copy of `file`, without `FD_CLOEXEC`, what each was closed.
///
/// `file` is taken: where its own number is one of the three -- a process
/// started with none of them open gets 0, 1 or 2 for the first file it
/// opens, as PID 1 does -- it stays open as that stream, which owns it from
/// here on; otherwise it is closed once the three are copies of it. It is
/// for a process whose descriptors 0 to 2 nothing else owns: an
/// [`OwnedFd`] held there elsewhere would find its number replaced.
///
/// # Errors
///
/// What the kernel answered.
pub fn as_standard_streams(file: OwnedFd) -> Result<(), Errno> {
    for stream in [libc::STDIN_FILENO, libc::STDOUT_FILENO, libc::STDERR_FILENO] {
        raw::io::dup2_standard(file.as_fd(), stream)?;
    }
    if file.as_raw_fd() <= libc::STDERR_FILENO {
        // The stream it is now: closing it would close that stream.
        let _stream = file.into_raw_fd();
    }
    Ok(())
}

/// `call` made again for as long as a signal interrupts it ([`Errno::INTR`]).
///
/// # Errors
///
/// What `call` answered otherwise.
pub fn retry_on_intr<T>(mut call: impl FnMut() -> Result<T, Errno>) -> Result<T, Errno> {
    loop {
        match call() {
            Err(Errno::INTR) => {}
            answered => return answered,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::os::fd::{AsRawFd as _, OwnedFd};

    use super::FdFlags;
    use crate::Errno;

    #[test]
    fn a_read_takes_what_is_there_and_nought_at_the_end() {
        let (reader, mut writer) = std::io::pipe().expect("a pipe");
        writer.write_all(b"written").expect("written");
        let mut buffer = [0_u8; 4];
        assert_eq!(super::read(&reader, &mut buffer), Ok(4));
        assert_eq!(&buffer, b"writ");
        assert_eq!(super::read(&reader, &mut buffer), Ok(3));
        drop(writer);
        assert_eq!(super::read(&reader, &mut buffer), Ok(0));
        // A descriptor open for writing alone cannot be read.
        let (_reader, writer) = std::io::pipe().expect("a pipe");
        assert_eq!(super::read(&writer, &mut buffer), Err(Errno::BADF));
    }

    #[test]
    fn a_copy_is_another_number_for_the_same_file_and_closed_on_exec() {
        let (reader, mut writer) = std::io::pipe().expect("a pipe");
        let copy = super::dup(&writer).expect("copied");
        assert_ne!(copy.as_raw_fd(), writer.as_raw_fd());
        assert!(
            super::fcntl_getfd(&copy)
                .expect("its flags")
                .contains(FdFlags::CLOEXEC)
        );
        let mut copy = std::fs::File::from(copy);
        copy.write_all(b"c").expect("written");
        writer.write_all(b"w").expect("written");
        let mut buffer = [0_u8; 2];
        assert_eq!(super::read(&reader, &mut buffer), Ok(2));
        assert_eq!(&buffer, b"cw");
    }

    /// Whether descriptor `stream` of this process is `file`, as `/proc`
    /// says.
    fn is(stream: i32, file: &crate::fs::Stat) -> bool {
        std::fs::metadata(format!("/proc/self/fd/{stream}"))
            .is_ok_and(|found| std::os::unix::fs::MetadataExt::ino(&found) == file.st_ino)
    }

    #[test]
    fn the_standard_streams_are_made_copies_of_a_file_in_a_process_of_its_own() {
        // Standard output of this test's process is the harness's; the
        // replacement is shown in a child, which asks /proc what each of
        // its three streams is and ends.
        let (reader, writer) = std::io::pipe().expect("a pipe");
        let writer = OwnedFd::from(writer);
        let status = crate::raw::process::forked(|| {
            let pipe = crate::fs::fstat(&writer).expect("the pipe");
            let number = writer.as_raw_fd();
            super::as_standard_streams(writer).is_ok()
                && is(0, &pipe)
                && is(1, &pipe)
                && is(2, &pipe)
                // Above the three, the file itself is closed.
                && !std::path::Path::new(&format!("/proc/self/fd/{number}")).exists()
        });
        assert_eq!(status, 0);
        let mut read = Vec::new();
        std::io::Read::read_to_end(&mut &reader, &mut read).expect("read");
        assert_eq!(read, b"");
    }

    #[test]
    fn a_process_started_with_no_standard_streams_keeps_all_three() {
        // PID 1 started from an initramfs without /dev/console: none of 0 to
        // 2 open, so the console opens as 0 -- and closing it after the
        // copies would close standard input again.
        let directory = tempfile::tempdir().expect("a directory");
        let console = directory.path().join("console");
        std::fs::write(&console, b"").expect("made");
        let status = crate::raw::process::forked(|| {
            crate::raw::io::close_standard_streams();
            let file = std::fs::OpenOptions::new()
                .read(true)
                .append(true)
                .open(&console)
                .expect("opened");
            let opened = crate::fs::fstat(&file).expect("the file");
            let number = std::os::fd::AsRawFd::as_raw_fd(&file);
            number == 0
                && super::as_standard_streams(OwnedFd::from(file)).is_ok()
                && is(0, &opened)
                && is(1, &opened)
                && is(2, &opened)
                && std::io::Write::write_all(&mut std::io::stdout(), b"out\n").is_ok()
                && std::io::Write::write_all(&mut std::io::stderr(), b"error\n").is_ok()
        });
        assert_eq!(status, 0);
        assert_eq!(std::fs::read(&console).expect("read"), b"out\nerror\n");
    }

    #[test]
    fn a_call_a_signal_interrupts_is_made_again() {
        let mut calls = 0;
        let answered = super::retry_on_intr(|| {
            calls += 1;
            if calls < 3 {
                Err(Errno::INTR)
            } else {
                Ok(calls)
            }
        });
        assert_eq!(answered, Ok(3));
        assert_eq!(
            super::retry_on_intr(|| Err::<(), _>(Errno::BADF)),
            Err(Errno::BADF)
        );
    }
}
