// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! Taken from atomos-init's system calls (decision 0125).
//!
//! The device-mapper's requests, made through its control device
//! (`/dev/mapper/control`): what PID 1 makes the verified root with.
//!
//! A request is a `struct dm_ioctl` -- the header, which says its own
//! length in `data_size` -- and what follows it. The kernel reads and
//! writes as much of the buffer as the header says, so the header is
//! checked against the buffer before the request is made: a length that
//! reached past it would have the kernel write memory that is not the
//! request's.

use std::os::fd::AsFd;

use atomos_syscall_process::Errno;

use crate::raw;

/// `struct dm_ioctl`'s size: what every request begins with. Read outside
/// this crate by atomos-init's unit test
/// `the_device_mapper_s_header_is_the_one_atomos_init_writes`.
pub const HEADER: usize = 312;

/// Where the header says the request's length: `data_size`, after the
/// three words of the version.
const LENGTH_AT: usize = 12;

/// A request of the device-mapper's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Command {
    /// `DM_DEV_CREATE`: a device, by its name.
    DevCreate,
    /// `DM_DEV_REMOVE`: a device taken away, by its name.
    DevRemove,
    /// `DM_TABLE_LOAD`: a device's table loaded.
    TableLoad,
    /// `DM_DEV_SUSPEND`: a device suspended, or -- without the flag -- its
    /// loaded table made live.
    DevSuspend,
}

impl Command {
    /// The request's number: `_IOWR(0xfd, n, struct dm_ioctl)`.
    const fn raw(self) -> libc::Ioctl {
        match self {
            Self::DevCreate => 0xC138_FD03,
            Self::DevRemove => 0xC138_FD04,
            Self::DevSuspend => 0xC138_FD06,
            Self::TableLoad => 0xC138_FD09,
        }
    }
}

/// One request made through `control`, the buffer read and answered in
/// place.
///
/// # Errors
///
/// [`Errno::INVAL`] for a buffer shorter than the header, or a header that
/// says a length shorter than itself or longer than the buffer; what the
/// kernel answered.
pub fn request(control: impl AsFd, command: Command, buffer: &mut [u8]) -> Result<(), Errno> {
    let said = buffer
        .get(LENGTH_AT..)
        .and_then(|after| after.first_chunk::<4>())
        .filter(|_| buffer.len() >= HEADER)
        .map(|length| u32::from_ne_bytes(*length))
        .and_then(|length| usize::try_from(length).ok())
        .ok_or(Errno::INVAL)?;
    if said < HEADER || said > buffer.len() {
        return Err(Errno::INVAL);
    }
    raw::system::device_mapper(control.as_fd(), command.raw(), buffer)
}

#[cfg(test)]
mod tests {
    use atomos_syscall_process::Errno;

    use super::{Command, HEADER, LENGTH_AT};

    /// A request whose header says `said` as its length, in a buffer of
    /// `length`.
    fn request(length: usize, said: u32) -> Vec<u8> {
        let mut buffer = vec![0_u8; length];
        if let Some(field) = buffer.get_mut(LENGTH_AT..LENGTH_AT + 4) {
            field.copy_from_slice(&said.to_ne_bytes());
        }
        buffer
    }

    /// A buffer shorter than its header, or a header that says a length past
    /// its buffer, is refused before the `ioctl` is made.
    ///
    /// Verifies: SC-7
    #[test]
    fn a_header_that_reaches_past_its_buffer_never_reaches_the_kernel() {
        let null = std::fs::File::open("/dev/null").expect("/dev/null");
        let header = u32::try_from(HEADER).expect("small");
        for (length, said) in [
            (HEADER - 1, header),
            (8, header),
            (HEADER, header + 8),
            (HEADER + 8, header - 1),
        ] {
            let mut buffer = request(length, said);
            assert_eq!(
                super::request(&null, Command::DevCreate, &mut buffer),
                Err(Errno::INVAL),
                "{length} {said}"
            );
        }
    }

    #[test]
    fn a_well_formed_request_reaches_the_device_it_is_made_on() {
        // /dev/null is no control device: the kernel refuses the request
        // as one it does not know, which shows it was made.
        let null = std::fs::File::open("/dev/null").expect("/dev/null");
        for command in [
            Command::DevCreate,
            Command::TableLoad,
            Command::DevSuspend,
            Command::DevRemove,
        ] {
            let mut buffer = request(HEADER + 8, u32::try_from(HEADER + 8).expect("small"));
            assert_eq!(
                super::request(&null, command, &mut buffer),
                Err(Errno::NOTTY),
                "{command:?}"
            );
        }
    }

    #[test]
    fn the_requests_are_the_kernel_s_numbers() {
        // _IOWR(DM_IOCTL, n, struct dm_ioctl): read and write, the size, the
        // type 0xfd, the command.
        let made = |command: u64| (3 << 30) | ((HEADER as u64) << 16) | (0xfd << 8) | command;
        assert_eq!(Command::DevCreate.raw(), made(3));
        assert_eq!(Command::DevRemove.raw(), made(4));
        assert_eq!(Command::DevSuspend.raw(), made(6));
        assert_eq!(Command::TableLoad.raw(), made(9));
    }
}
