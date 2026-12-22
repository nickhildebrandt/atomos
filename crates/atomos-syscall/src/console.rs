// SPDX-License-Identifier: Apache-2.0
//
// atomos's own, written from the kernel's UAPI header `linux/vt.h`,
// `Documentation/admin-guide/devices.txt` and console_ioctl(2); nothing of
// rustix.

//! The Linux console's virtual terminals: whether a file is one, and the
//! switch to another (`console_ioctl(2)`).
//!
//! A virtual terminal is the character device of major 4 and minor 1 to 63,
//! `/dev/tty1` to `/dev/tty63`; minor 0 is `/dev/tty0`, whichever is in
//! front, and minors from 64 on are serial lines. [`vt_activate`] is the
//! switch the kernel's own Ctrl+Alt+Fn makes on a text console: where the
//! terminal in front is in `VT_PROCESS` mode, as logind keeps a session's,
//! the process that holds it is asked to let go, and the switch is made
//! once it did. The kernel lets a process make it on its own controlling
//! terminal; on any other only with `CAP_SYS_TTY_CONFIG`.

use std::os::fd::AsFd;

use atomos_syscall_process::Errno;

use crate::fs::{self, FileType, Stat};
use crate::raw;

/// The major number of the terminals, `TTY_MAJOR`.
pub const TERMINAL_MAJOR: u32 = 4;

/// The highest virtual terminal's number, `MAX_NR_CONSOLES`.
pub const LAST_VIRTUAL_TERMINAL: u32 = 63;

/// Whether the file `status` describes is a virtual terminal, `/dev/tty1`
/// to `/dev/tty63`.
#[must_use]
pub fn is_virtual_terminal(status: &Stat) -> bool {
    FileType::from_raw_mode(status.st_mode) == FileType::CharacterDevice
        && fs::major(status.st_rdev) == TERMINAL_MAJOR
        && (1..=LAST_VIRTUAL_TERMINAL).contains(&fs::minor(status.st_rdev))
}

/// `ioctl(VT_ACTIVATE)` on `terminal`: the virtual terminal numbered
/// `number` brought to the front. It does not wait for the switch, which
/// the process holding the terminal in front may yet refuse.
///
/// # Errors
///
/// What the kernel answered: [`Errno::NOTTY`] for a file that is no
/// virtual terminal, [`Errno::PERM`] for one that is not the caller's
/// controlling terminal, without `CAP_SYS_TTY_CONFIG`, and [`Errno::NXIO`]
/// for a number outside 1 to [`LAST_VIRTUAL_TERMINAL`].
pub fn vt_activate(terminal: impl AsFd, number: u32) -> Result<(), Errno> {
    raw::console::vt_activate(terminal.as_fd(), libc::c_ulong::from(number))
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::os::unix::net::UnixStream;

    use atomos_syscall_process::Errno;

    use super::{LAST_VIRTUAL_TERMINAL, TERMINAL_MAJOR, is_virtual_terminal, vt_activate};
    use crate::fs::{self, FileType};
    use crate::raw::console::VT_ACTIVATE;

    #[test]
    fn a_virtual_terminal_is_a_character_device_of_major_4_and_minor_1_to_63() {
        // /dev/null, the character device 1:3: no terminal.
        let null = fs::fstat(File::open("/dev/null").expect("/dev/null")).expect("its status");
        assert!(!is_virtual_terminal(&null));
        let terminal = |minor| fs::Stat {
            st_rdev: libc::makedev(TERMINAL_MAJOR, minor),
            ..null
        };
        assert!(is_virtual_terminal(&terminal(1)));
        assert!(is_virtual_terminal(&terminal(LAST_VIRTUAL_TERMINAL)));
        // /dev/tty0, whichever is in front, and the serial lines after.
        assert!(!is_virtual_terminal(&terminal(0)));
        assert!(!is_virtual_terminal(&terminal(LAST_VIRTUAL_TERMINAL + 1)));
        // The same numbers on a block device, or a file, are none.
        let block = fs::Stat {
            st_mode: FileType::BlockDevice.as_raw_mode() | 0o600,
            ..terminal(1)
        };
        assert!(!is_virtual_terminal(&block));
        let file = fs::fstat(File::open("/proc/self/status").expect("a file")).expect("status");
        assert!(!is_virtual_terminal(&fs::Stat {
            st_rdev: libc::makedev(TERMINAL_MAJOR, 1),
            ..file
        }));
    }

    #[test]
    fn a_switch_asked_of_what_is_no_terminal_is_refused_as_the_kernel_refuses_it() {
        // No build machine's process has a virtual terminal: the kernel's
        // refusal shows the request was made, with its number by value.
        assert_eq!(
            vt_activate(File::open("/dev/null").expect("/dev/null"), 2),
            Err(Errno::NOTTY)
        );
        let (one, _other) = UnixStream::pair().expect("a pair");
        assert_eq!(vt_activate(&one, 2), Err(Errno::NOTTY));
        // _IO('V', 6), as linux/vt.h defines it.
        assert_eq!(VT_ACTIVATE, 0x5606);
    }
}
