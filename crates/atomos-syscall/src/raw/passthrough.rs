// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! rustix passes no disk's commands through (decision 0125): written from
//! the kernel's UAPI headers `scsi/sg.h` and `linux/nvme_ioctl.h`,
//! `block/scsi_ioctl.c` and `drivers/nvme/host/ioctl.c` (Linux 6.12).
//!
//! A disk's own commands passed through to it: SCSI's, by `SG_IO` on a
//! disk's block device, and `NVMe`'s administrative ones, by
//! `NVME_IOCTL_ADMIN_CMD` on a namespace's block device or its controller's
//! character device. The structures the kernel's UAPI declares them with,
//! laid out as its headers lay them out, and one call each.
//!
//! glibc declares neither structure, so they are declared here,
//! `#[repr(C)]`, field for field and in the header's order, and
//! `passthrough`'s tests hold each size to the size the kernel's header
//! gives it, and `NVMe`'s request number to `linux-raw-sys`.
//!
//! Data only ever comes from the disk: no function here takes a buffer for
//! the kernel to read and send, so a command passed through writes nothing
//! of the process's memory to a disk -- what it does to the disk is the
//! command's, which the caller builds. Each buffer the kernel writes is a
//! mutable slice borrowed for the call, its address and its length set from
//! that one slice (SC-3, SC-7).

use std::os::fd::{AsRawFd as _, BorrowedFd};

use atomos_syscall_process::Errno;

use super::checked;

/// `SG_IO`: a request numbered before the kernel encoded sizes into its
/// numbers, `0x2285`, as `scsi/sg.h` defines it.
pub(crate) const SG_IO: libc::Ioctl = 0x2285;

/// `NVME_IOCTL_ADMIN_CMD`: `_IOWR('N', 0x41, struct nvme_admin_cmd)`.
pub(crate) const NVME_ADMIN: libc::Ioctl =
    (3 << 30) | ((size_of::<NvmeCommand>() as libc::Ioctl) << 16) | (0x4e << 8) | 0x41;

/// `'S'`: what `interface_id` says of a request of the SCSI generic
/// interface's version 3, the one `SG_IO` takes on a block device.
const SCSI_GENERIC: libc::c_int = b'S' as libc::c_int;

/// `SG_DXFER_NONE`: a command that moves no data.
const TRANSFER_NONE: libc::c_int = -1;

/// `SG_DXFER_FROM_DEV`: a command whose data comes from the disk.
const TRANSFER_FROM_DEVICE: libc::c_int = -3;

/// The data direction of an `NVMe` opcode whose data comes from the
/// controller: its lowest two bits, `10b`.
pub(crate) const FROM_CONTROLLER: u8 = 0b10;

/// The most sense the kernel is told the buffer holds: `mx_sb_len` is a
/// byte.
const MOST_SENSE: usize = 255;

/// `struct sg_io_hdr`.
#[derive(Debug)]
#[repr(C)]
pub(crate) struct ScsiRequest {
    pub(crate) interface_id: libc::c_int,
    pub(crate) dxfer_direction: libc::c_int,
    pub(crate) cmd_len: libc::c_uchar,
    pub(crate) mx_sb_len: libc::c_uchar,
    pub(crate) iovec_count: libc::c_ushort,
    pub(crate) dxfer_len: libc::c_uint,
    pub(crate) dxferp: *mut libc::c_void,
    pub(crate) cmdp: *const libc::c_uchar,
    pub(crate) sbp: *mut libc::c_uchar,
    pub(crate) timeout: libc::c_uint,
    pub(crate) flags: libc::c_uint,
    pub(crate) pack_id: libc::c_int,
    pub(crate) usr_ptr: *mut libc::c_void,
    pub(crate) status: libc::c_uchar,
    pub(crate) masked_status: libc::c_uchar,
    pub(crate) message_status: libc::c_uchar,
    pub(crate) sb_len_wr: libc::c_uchar,
    pub(crate) host_status: libc::c_ushort,
    pub(crate) driver_status: libc::c_ushort,
    pub(crate) resid: libc::c_int,
    pub(crate) duration: libc::c_uint,
    pub(crate) info: libc::c_uint,
}

/// `struct nvme_passthru_cmd`, which `struct nvme_admin_cmd` names.
#[derive(Debug)]
#[repr(C)]
pub(crate) struct NvmeCommand {
    pub(crate) opcode: u8,
    pub(crate) flags: u8,
    pub(crate) rsvd1: u16,
    pub(crate) nsid: u32,
    pub(crate) cdw2: u32,
    pub(crate) cdw3: u32,
    pub(crate) metadata: u64,
    pub(crate) addr: u64,
    pub(crate) metadata_len: u32,
    pub(crate) data_len: u32,
    pub(crate) cdw10: u32,
    pub(crate) cdw11: u32,
    pub(crate) cdw12: u32,
    pub(crate) cdw13: u32,
    pub(crate) cdw14: u32,
    pub(crate) cdw15: u32,
    pub(crate) timeout_ms: u32,
    pub(crate) result: u32,
}

/// What the kernel says of a SCSI command once it ran: the target's status,
/// the host adapter's and the driver's, how many bytes of sense it wrote --
/// at most the buffer's length -- and how many of the data it did not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ScsiDone {
    pub(crate) status: u8,
    pub(crate) host: u16,
    pub(crate) driver: u16,
    pub(crate) sense: usize,
    pub(crate) residue: usize,
}

/// A buffer's length as the kernel's 32 bits take it: refused where it does
/// not fit, so that the kernel is never told less than the buffer it may
/// touch is long (SC-3).
fn length32(length: usize) -> Result<u32, Errno> {
    u32::try_from(length).map_err(|_| Errno::INVAL)
}

/// `ioctl(SG_IO)` of the SCSI command `command` -- six to sixteen bytes, as
/// `blk_fill_sgv4_hdr_rq` and `sg_io` take one -- whose data, where `data`
/// is not empty, comes from the disk into `data`; its sense written into
/// `sense`; within `timeout` milliseconds.
pub(crate) fn scsi(
    device: BorrowedFd<'_>,
    command: &[u8],
    data: &mut [u8],
    sense: &mut [u8],
    timeout: u32,
) -> Result<ScsiDone, Errno> {
    if !(6..=16).contains(&command.len()) {
        return Err(Errno::INVAL);
    }
    let most = sense.len().min(MOST_SENSE);
    let sense = &mut sense[..most];
    let mut request = ScsiRequest {
        interface_id: SCSI_GENERIC,
        dxfer_direction: if data.is_empty() {
            TRANSFER_NONE
        } else {
            TRANSFER_FROM_DEVICE
        },
        cmd_len: u8::try_from(command.len()).map_err(|_| Errno::INVAL)?,
        mx_sb_len: u8::try_from(sense.len()).map_err(|_| Errno::INVAL)?,
        iovec_count: 0,
        dxfer_len: length32(data.len())?,
        dxferp: if data.is_empty() {
            std::ptr::null_mut()
        } else {
            data.as_mut_ptr().cast()
        },
        cmdp: command.as_ptr(),
        sbp: sense.as_mut_ptr(),
        timeout,
        flags: 0,
        pack_id: 0,
        usr_ptr: std::ptr::null_mut(),
        status: 0,
        masked_status: 0,
        message_status: 0,
        sb_len_wr: 0,
        host_status: 0,
        driver_status: 0,
        resid: 0,
        duration: 0,
        info: 0,
    };
    // SAFETY: SC-2; SC-4 -- a `struct sg_io_hdr` borrowed mutably for the
    // call, which the kernel reads and writes its answer into; SC-3 and
    // SC-7 -- the data's address and length are set from one slice borrowed
    // mutably for the call, a transfer from the disk alone (the kernel
    // writes into it, never more than `dxfer_len`, `blk_rq_map_user`), or
    // none and a null address with no transfer; the sense's from another,
    // of at most 255 bytes, which the kernel writes no more than
    // `mx_sb_len` of (`scsi_cmd_ioctl`'s `copy_to_user` of `min(len,
    // mx_sb_len)`); the command's from a slice of six to sixteen bytes the
    // kernel only reads, `cmd_len` of them; no iovec. SC-15: no other
    // address -- `usr_ptr` is null and the kernel never reads through it.
    checked(unsafe { libc::ioctl(device.as_raw_fd(), SG_IO, std::ptr::from_mut(&mut request)) })?;
    Ok(ScsiDone {
        status: request.status,
        host: request.host_status,
        driver: request.driver_status,
        sense: usize::from(request.sb_len_wr).min(sense.len()),
        residue: usize::try_from(request.resid).unwrap_or(0).min(data.len()),
    })
}

/// The fields of an `NVMe` administrative command a caller sets: its
/// opcode, the namespace it names and its command dwords 10 to 15.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct NvmeAdmin {
    pub(crate) opcode: u8,
    pub(crate) namespace: u32,
    pub(crate) dwords: [u32; 6],
}

/// `ioctl(NVME_IOCTL_ADMIN_CMD)` of `command`, whose data, where `data` is
/// not empty, comes from the controller into `data`, within `timeout`
/// milliseconds: the controller's status -- nought where the command
/// succeeded, its status field otherwise, as the kernel returns it -- and
/// the command's dword 0.
pub(crate) fn nvme_admin(
    device: BorrowedFd<'_>,
    command: NvmeAdmin,
    data: &mut [u8],
    timeout: u32,
) -> Result<(u32, u32), Errno> {
    // The opcode's lowest two bits are its data's direction (`NVMe` Base
    // Specification 2.3, figure 91: 10b from the controller); a buffer is
    // handed only to a command whose data comes from the controller.
    if !data.is_empty() && command.opcode & 0b11 != FROM_CONTROLLER {
        return Err(Errno::INVAL);
    }
    let [cdw10, cdw11, cdw12, cdw13, cdw14, cdw15] = command.dwords;
    let mut request = NvmeCommand {
        opcode: command.opcode,
        flags: 0,
        rsvd1: 0,
        nsid: command.namespace,
        cdw2: 0,
        cdw3: 0,
        metadata: 0,
        addr: if data.is_empty() {
            0
        } else {
            data.as_mut_ptr().expose_provenance() as u64
        },
        metadata_len: 0,
        data_len: length32(data.len())?,
        cdw10,
        cdw11,
        cdw12,
        cdw13,
        cdw14,
        cdw15,
        timeout_ms: timeout,
        result: 0,
    };
    // SAFETY: SC-2; SC-4 -- a `struct nvme_passthru_cmd` borrowed mutably
    // for the call, which the kernel reads and writes the command's dword 0
    // into; SC-3 and SC-7 -- the data's address and length are set from one
    // slice borrowed mutably for the call, or nought and no data (the
    // kernel maps `data_len` bytes at `addr`, `nvme_map_user_request`,
    // and moves data the way the opcode's lowest two bits say, checked
    // above to be from the controller where there is a buffer); no
    // metadata. SC-15: no other address.
    let status = checked(unsafe {
        libc::ioctl(
            device.as_raw_fd(),
            NVME_ADMIN,
            std::ptr::from_mut(&mut request),
        )
    })?;
    Ok((u32::try_from(status).unwrap_or(0), request.result))
}
