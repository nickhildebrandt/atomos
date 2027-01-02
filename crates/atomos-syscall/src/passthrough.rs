// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! rustix passes no disk's commands through (decision 0125): written from
//! the kernel's UAPI headers `scsi/sg.h` and `linux/nvme_ioctl.h`,
//! `block/scsi_ioctl.c` and `drivers/nvme/host/ioctl.c` (Linux 6.12).
//!
//! A disk's own commands passed through to it (roadmap M7.92): a SCSI
//! command by `SG_IO` on a disk's block device -- an ATA command among
//! them, wrapped as SAT's ATA PASS-THROUGH, which libata and a USB bridge
//! that speaks SAT translate -- and an `NVMe` administrative command by
//! `NVME_IOCTL_ADMIN_CMD` on a namespace's block device.
//!
//! What a command is, and what its answer means, is the caller's: these
//! hand it to the kernel and give back what the kernel says. Data only ever
//! comes from the disk -- into a mutable buffer, never more than its length
//! -- and an `NVMe` command is handed a buffer only where its opcode says
//! its data comes from the controller ([`Errno::INVAL`] otherwise), so that
//! nothing of the process's memory is ever sent to a disk.
//!
//! What the kernel asks of the caller: `CAP_SYS_RAWIO` for a SCSI command
//! outside the few it lets anybody send (`scsi_cmd_allowed`), and
//! `CAP_SYS_ADMIN` for an `NVMe` administrative command (`nvme_cmd_allowed`);
//! a descriptor opened to read is enough for either with them.
//!
//! Every command is bounded: a [`Duration`] is made whole milliseconds, at
//! least one -- `SG_IO` reads nought as its default of a minute -- and at
//! most [`crate::usb::MOST_MILLISECONDS`], as usbfs's transfers are
//! ([`crate::usb::milliseconds`]): the kernel turns milliseconds into
//! jiffies through an `int` either way.

use std::os::fd::AsFd;
use std::time::Duration;

use atomos_syscall_process::Errno;

use crate::raw;
use crate::usb::milliseconds;

/// What the kernel says of a SCSI command once it ran.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScsiDone {
    /// The target's status: `GOOD` (nought), or `CHECK CONDITION` (2)
    /// with sense.
    pub status: u8,
    /// The host adapter's status (`DID_*`): nought where it passed the
    /// command on.
    pub host: u16,
    /// The driver's status (`DRIVER_*`): nought, or `DRIVER_SENSE` (8)
    /// where it wrote sense.
    pub driver: u16,
    /// How many bytes of sense it wrote: the beginning of the sense buffer,
    /// at most its length.
    pub sense: usize,
    /// How many bytes of the data it did not transfer, at most the data's
    /// length.
    pub residue: usize,
}

/// The fields of an `NVMe` administrative command a caller sets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmeAdmin {
    /// Its opcode, whose lowest two bits say which way its data goes.
    pub opcode: u8,
    /// The namespace it names, or none (nought), or every one (all ones).
    pub namespace: u32,
    /// Its command dwords 10 to 15.
    pub dwords: [u32; 6],
}

/// What the controller answered an `NVMe` administrative command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmeDone {
    /// The command's status as the kernel returns it: nought where it
    /// succeeded, its status field -- the status code and its type, with
    /// the more and do-not-retry bits -- where the controller refused it.
    pub status: u32,
    /// The command's dword 0.
    pub result: u32,
}

/// `ioctl(SG_IO)`: the SCSI `command` sent to the disk `device` -- its data,
/// where `data` is not empty, read from the disk into `data` -- its sense
/// written into `sense`, and what came of it, within `timeout`.
///
/// # Errors
///
/// [`Errno::INVAL`] for a command shorter than six bytes or longer than
/// sixteen; `ENOTTY` for a descriptor of no disk that takes SCSI commands
/// (an `NVMe` namespace, a `virtio` disk, a file); `EPERM` without
/// `CAP_SYS_RAWIO` for a command the kernel lets nobody else send; `EIO`
/// and `ENODEV` where the disk has gone.
pub fn scsi(
    device: impl AsFd,
    command: &[u8],
    data: &mut [u8],
    sense: &mut [u8],
    timeout: Duration,
) -> Result<ScsiDone, Errno> {
    let done = raw::passthrough::scsi(device.as_fd(), command, data, sense, milliseconds(timeout))?;
    Ok(ScsiDone {
        status: done.status,
        host: done.host,
        driver: done.driver,
        sense: done.sense,
        residue: done.residue,
    })
}

/// `ioctl(NVME_IOCTL_ADMIN_CMD)`: `command` sent to the controller of the
/// namespace `device` -- its data, where `data` is not empty, read from the
/// controller into `data` -- and what the controller answered, within
/// `timeout`.
///
/// # Errors
///
/// [`Errno::INVAL`] for a buffer handed to a command whose data does not
/// come from the controller, or longer than 32 bits count; `ENOTTY` for a
/// descriptor of no `NVMe` device; `EACCES` or `EPERM` without
/// `CAP_SYS_ADMIN`; `EINTR` or `ETIMEDOUT` where the controller did not
/// answer in time.
pub fn nvme_admin(
    device: impl AsFd,
    command: NvmeAdmin,
    data: &mut [u8],
    timeout: Duration,
) -> Result<NvmeDone, Errno> {
    let (status, result) = raw::passthrough::nvme_admin(
        device.as_fd(),
        raw::passthrough::NvmeAdmin {
            opcode: command.opcode,
            namespace: command.namespace,
            dwords: command.dwords,
        },
        data,
        milliseconds(timeout),
    )?;
    Ok(NvmeDone { status, result })
}

#[cfg(test)]
mod tests {
    use std::fs::File;

    use atomos_syscall_process::Errno;
    use atomos_testkit::timeout::Timeout;

    use super::{NvmeAdmin, nvme_admin, scsi};
    use crate::raw::passthrough::{FROM_CONTROLLER, NVME_ADMIN, NvmeCommand, SG_IO, ScsiRequest};

    /// `_IOC_SIZE`: the size of the argument a request number carries.
    const fn size_of_request(request: libc::Ioctl) -> usize {
        ((request >> 16) & 0x3fff) as usize
    }

    fn null() -> File {
        File::open("/dev/null").expect("/dev/null")
    }

    // Requirement: SC-7 of decision 0125 -- an `ioctl` is made only with
    // the request the kernel defines. Technique: exhaustive, both requests.
    // Oracle: reference, the kernel's header as linux-raw-sys generated it
    // for `NVMe`'s, and `scsi/sg.h`'s literal `0x2285` for `SG_IO`, which
    // carries no size and is in no header linux-raw-sys generates.
    #[test]
    fn every_request_is_numbered_as_the_kernel_s_header_numbers_it() {
        use linux_raw_sys::ioctl as kernel;
        assert_eq!(NVME_ADMIN, libc::Ioctl::from(kernel::NVME_IOCTL_ADMIN_CMD));
        assert_eq!(SG_IO, 0x2285);
    }

    // Requirement: SC-4 -- a structure the kernel reads is laid out as its
    // header lays it out. Technique: exhaustive, both structures. Oracle:
    // the sizes x86-64's kernel gives them -- `struct sg_io_hdr` 88 bytes,
    // `struct nvme_passthru_cmd` 72, the latter as its request number
    // carries it.
    #[test]
    fn each_structure_is_as_long_as_the_kernel_s() {
        assert_eq!(size_of::<ScsiRequest>(), 88);
        assert_eq!(size_of::<NvmeCommand>(), 72);
        assert_eq!(size_of_request(NVME_ADMIN), size_of::<NvmeCommand>());
    }

    // Requirement: a command is six to sixteen bytes, as the kernel takes
    // one. Technique: boundary values. Oracle: the kernel's bounds
    // (`blk_fill_sgv4_hdr_rq`, `sg_io`), refused here before any call.
    #[test]
    fn a_command_the_kernel_takes_is_six_to_sixteen_bytes_long() {
        let (mut data, mut sense) = ([0u8; 0], [0u8; 32]);
        for refused in [5, 17] {
            assert_eq!(
                scsi(
                    null(),
                    &vec![0u8; refused],
                    &mut data,
                    &mut sense,
                    Timeout::Answer.duration()
                ),
                Err(Errno::INVAL),
                "{refused} bytes"
            );
        }
        for taken in [6, 16] {
            // Taken, and handed to a file that is no disk, which refuses
            // the request itself.
            assert_eq!(
                scsi(
                    null(),
                    &vec![0u8; taken],
                    &mut data,
                    &mut sense,
                    Timeout::Answer.duration()
                ),
                Err(Errno::NOTTY),
                "{taken} bytes"
            );
        }
    }

    // Requirement: nothing of the process's memory is sent to a disk -- an
    // `NVMe` command is handed a buffer only where its data comes from the
    // controller. Technique: exhaustive over the opcode's two direction bits.
    // Oracle: the NVMe Base Specification 2.3, figure 91 (`10b`, from the
    // controller); a command without a buffer reaches the kernel whatever its
    // direction, and a file that is no device refuses it.
    #[test]
    fn a_buffer_is_handed_only_to_a_command_whose_data_comes_from_the_controller() {
        for direction in 0u8..4 {
            let command = NvmeAdmin {
                opcode: 0x04 | direction,
                namespace: 1,
                dwords: [0; 6],
            };
            let handed = nvme_admin(null(), command, &mut [0u8; 64], Timeout::Answer.duration());
            let expected = if direction == FROM_CONTROLLER {
                Errno::NOTTY
            } else {
                Errno::INVAL
            };
            assert_eq!(handed, Err(expected), "direction {direction:02b}");
            assert_eq!(
                nvme_admin(null(), command, &mut [], Timeout::Answer.duration()),
                Err(Errno::NOTTY),
                "direction {direction:02b}, no buffer"
            );
        }
    }
}
