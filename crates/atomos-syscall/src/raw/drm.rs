// SPDX-License-Identifier: Apache-2.0
//
// atomos's own, written from the kernel's UAPI headers `drm/drm.h` and
// `drm/drm_mode.h` (Linux 6.12), in place of the drm crate (decision 0157).

//! Kernel mode setting's requests, made through a DRM device's card node:
//! the structures the kernel's UAPI declares them with, laid out as its
//! headers lay them out, and one call each.
//!
//! The structures are the kernel's, not the C library's: glibc declares none
//! of them, so they are declared here, `#[repr(C)]`, field for field and
//! in the headers' order, and `drm`'s tests hold every offset and size to
//! `/usr/include/drm/drm_mode.h` and `drm/drm.h` as Debian's
//! `linux-libc-dev` installs them. Every request number is
//! `DRM_IOWR(nr, struct ...)` or, for the one the kernel only reads,
//! `DRM_IOW`, computed from the structure's own size, so that a layout and
//! its request cannot disagree.
//!
//! Some requests carry arrays: the structure holds each one's address as a
//! `__u64` and its length as a count beside it. Each such pair is set here
//! from one slice, borrowed for the call -- mutably where the kernel writes
//! it -- and the kernel reads or writes no more elements than the count
//! (SC-7). What it answers in the counts is how many there are, which may
//! be more than it wrote: the safe module reads no element past the slice.

use std::os::fd::{AsRawFd as _, BorrowedFd};

use atomos_syscall_process::Errno;

use super::checked;

/// `DRM_IOCTL_BASE`, `'d'`: the type byte of every DRM request.
const BASE: libc::Ioctl = 0x64;

/// `_IOC_SIZEBITS`: the bits a request has for its structure's size.
const SIZE_BITS: u32 = 14;

/// `DRM_IOWR(nr, type)`: `_IOWR('d', nr, type)`, a request that reads and
/// writes a structure of `size` bytes. A size its 14 bits cannot hold
/// would run into the direction's bits, and is refused: at compile time for
/// every request this crate names, which are constants.
pub(crate) const fn read_write(number: libc::Ioctl, size: usize) -> libc::Ioctl {
    assert!(
        size < 1 << SIZE_BITS,
        "a structure too large for a request's size"
    );
    (3 << 30) | ((size as libc::Ioctl) << 16) | (BASE << 8) | number
}

/// `DRM_IOW(nr, type)`: `_IOW('d', nr, type)`, a request whose structure
/// of `size` bytes the kernel only reads; refused as [`read_write`] refuses.
pub(crate) const fn write(number: libc::Ioctl, size: usize) -> libc::Ioctl {
    assert!(
        size < 1 << SIZE_BITS,
        "a structure too large for a request's size"
    );
    (1 << 30) | ((size as libc::Ioctl) << 16) | (BASE << 8) | number
}

/// `DRM_IOCTL_GEM_CLOSE`.
pub(crate) const GEM_CLOSE: libc::Ioctl = write(0x09, size_of::<GemClose>());
/// `DRM_IOCTL_PRIME_FD_TO_HANDLE`.
pub(crate) const PRIME_FD_TO_HANDLE: libc::Ioctl = read_write(0x2E, size_of::<PrimeHandle>());
/// `DRM_IOCTL_MODE_GETRESOURCES`.
pub(crate) const GET_RESOURCES: libc::Ioctl = read_write(0xA0, size_of::<CardResources>());
/// `DRM_IOCTL_MODE_SETCRTC`.
pub(crate) const SET_CRTC: libc::Ioctl = read_write(0xA2, size_of::<SetCrtc>());
/// `DRM_IOCTL_MODE_GETENCODER`.
pub(crate) const GET_ENCODER: libc::Ioctl = read_write(0xA6, size_of::<GetEncoder>());
/// `DRM_IOCTL_MODE_GETCONNECTOR`.
pub(crate) const GET_CONNECTOR: libc::Ioctl = read_write(0xA7, size_of::<GetConnector>());
/// `DRM_IOCTL_MODE_RMFB`, defined with an `unsigned int`.
pub(crate) const REMOVE_FRAMEBUFFER: libc::Ioctl = read_write(0xAF, size_of::<libc::c_uint>());
/// `DRM_IOCTL_MODE_PAGE_FLIP`.
pub(crate) const PAGE_FLIP: libc::Ioctl = read_write(0xB0, size_of::<CrtcPageFlip>());
/// `DRM_IOCTL_MODE_ADDFB2`.
pub(crate) const ADD_FRAMEBUFFER: libc::Ioctl = read_write(0xB8, size_of::<FramebufferCommand>());
/// `DRM_IOCTL_MODE_CREATE_DUMB`: the tests' buffers, which a device without
/// a renderer, vkms, scans out.
#[cfg(test)]
pub(crate) const CREATE_DUMB: libc::Ioctl = read_write(0xB2, size_of::<CreateDumb>());
/// `DRM_IOCTL_MODE_DESTROY_DUMB`.
#[cfg(test)]
pub(crate) const DESTROY_DUMB: libc::Ioctl = read_write(0xB4, size_of::<DestroyDumb>());

/// `DRM_MODE_PAGE_FLIP_EVENT`: the flip's completion is sent as an event.
pub(crate) const PAGE_FLIP_EVENT: u32 = 0x01;

/// `struct drm_mode_modeinfo`: a display mode, as the kernel lists it and is
/// handed it back.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct ModeInfo {
    pub(crate) clock: u32,
    pub(crate) hdisplay: u16,
    pub(crate) hsync_start: u16,
    pub(crate) hsync_end: u16,
    pub(crate) htotal: u16,
    pub(crate) hskew: u16,
    pub(crate) vdisplay: u16,
    pub(crate) vsync_start: u16,
    pub(crate) vsync_end: u16,
    pub(crate) vtotal: u16,
    pub(crate) vscan: u16,
    pub(crate) vrefresh: u32,
    pub(crate) flags: u32,
    pub(crate) kind: u32,
    pub(crate) name: [u8; 32],
}

/// `struct drm_mode_card_res`.
#[repr(C)]
#[derive(Debug, Default)]
pub(crate) struct CardResources {
    pub(crate) fb_id_ptr: u64,
    pub(crate) crtc_id_ptr: u64,
    pub(crate) connector_id_ptr: u64,
    pub(crate) encoder_id_ptr: u64,
    pub(crate) count_fbs: u32,
    pub(crate) count_crtcs: u32,
    pub(crate) count_connectors: u32,
    pub(crate) count_encoders: u32,
    pub(crate) min_width: u32,
    pub(crate) max_width: u32,
    pub(crate) min_height: u32,
    pub(crate) max_height: u32,
}

/// `struct drm_mode_crtc`.
#[repr(C)]
#[derive(Debug, Default)]
pub(crate) struct SetCrtc {
    pub(crate) set_connectors_ptr: u64,
    pub(crate) count_connectors: u32,
    pub(crate) crtc_id: u32,
    pub(crate) fb_id: u32,
    pub(crate) x: u32,
    pub(crate) y: u32,
    pub(crate) gamma_size: u32,
    pub(crate) mode_valid: u32,
    pub(crate) mode: ModeInfo,
}

/// `struct drm_mode_get_encoder`.
#[repr(C)]
#[derive(Debug, Default)]
pub(crate) struct GetEncoder {
    pub(crate) encoder_id: u32,
    pub(crate) encoder_type: u32,
    pub(crate) crtc_id: u32,
    pub(crate) possible_crtcs: u32,
    pub(crate) possible_clones: u32,
}

/// `struct drm_mode_get_connector`.
#[repr(C)]
#[derive(Debug, Default)]
pub(crate) struct GetConnector {
    pub(crate) encoders_ptr: u64,
    pub(crate) modes_ptr: u64,
    pub(crate) props_ptr: u64,
    pub(crate) prop_values_ptr: u64,
    pub(crate) count_modes: u32,
    pub(crate) count_props: u32,
    pub(crate) count_encoders: u32,
    pub(crate) encoder_id: u32,
    pub(crate) connector_id: u32,
    pub(crate) connector_type: u32,
    pub(crate) connector_type_id: u32,
    pub(crate) connection: u32,
    pub(crate) mm_width: u32,
    pub(crate) mm_height: u32,
    pub(crate) subpixel: u32,
    pub(crate) pad: u32,
}

/// `struct drm_mode_fb_cmd2`.
#[repr(C)]
#[derive(Debug, Default)]
pub(crate) struct FramebufferCommand {
    pub(crate) fb_id: u32,
    pub(crate) width: u32,
    pub(crate) height: u32,
    pub(crate) pixel_format: u32,
    pub(crate) flags: u32,
    pub(crate) handles: [u32; 4],
    pub(crate) pitches: [u32; 4],
    pub(crate) offsets: [u32; 4],
    pub(crate) modifier: [u64; 4],
}

/// `struct drm_mode_crtc_page_flip`.
#[repr(C)]
#[derive(Debug, Default)]
pub(crate) struct CrtcPageFlip {
    pub(crate) crtc_id: u32,
    pub(crate) fb_id: u32,
    pub(crate) flags: u32,
    pub(crate) reserved: u32,
    pub(crate) user_data: u64,
}

/// `struct drm_mode_create_dumb`.
#[cfg(test)]
#[repr(C)]
#[derive(Debug, Default)]
pub(crate) struct CreateDumb {
    pub(crate) height: u32,
    pub(crate) width: u32,
    pub(crate) bpp: u32,
    pub(crate) flags: u32,
    pub(crate) handle: u32,
    pub(crate) pitch: u32,
    pub(crate) size: u64,
}

/// `struct drm_mode_destroy_dumb`.
#[cfg(test)]
#[repr(C)]
#[derive(Debug, Default)]
pub(crate) struct DestroyDumb {
    pub(crate) handle: u32,
}

/// `struct drm_gem_close`: the handle of a buffer object on this open of
/// the device, given back.
#[repr(C)]
#[derive(Debug, Default)]
pub(crate) struct GemClose {
    pub(crate) handle: u32,
    pub(crate) pad: u32,
}

/// `struct drm_prime_handle`: a DMA-BUF's descriptor, and the handle of the
/// buffer object it is on this open of the device.
#[repr(C)]
#[derive(Debug, Default)]
pub(crate) struct PrimeHandle {
    pub(crate) handle: u32,
    pub(crate) flags: u32,
    pub(crate) fd: i32,
}

/// A slice's length as the `__u32` count the kernel is told, or
/// [`Errno::INVAL`] for one no count can say.
fn count<T>(slice: &[T]) -> Result<u32, Errno> {
    u32::try_from(slice.len()).map_err(|_| Errno::INVAL)
}

/// A slice's address as the `__u64` the kernel follows (SC-7). The
/// provenance is exposed: the kernel writes through the integer.
fn address<T>(slice: &[T]) -> u64 {
    slice.as_ptr().expose_provenance() as u64
}

/// The address of a slice the kernel writes.
fn address_mut<T>(slice: &mut [T]) -> u64 {
    slice.as_mut_ptr().expose_provenance() as u64
}

/// The `struct drm_mode_card_res` that asks for `crtcs` and `connectors`:
/// each array's address and count from its one slice (SC-7), the frame
/// buffers' and encoders' arrays not asked (address and count 0).
fn resources_request(crtcs: &mut [u32], connectors: &mut [u32]) -> Result<CardResources, Errno> {
    Ok(CardResources {
        crtc_id_ptr: address_mut(crtcs),
        connector_id_ptr: address_mut(connectors),
        count_crtcs: count(crtcs)?,
        count_connectors: count(connectors)?,
        ..CardResources::default()
    })
}

/// `ioctl(DRM_IOCTL_MODE_GETRESOURCES)`: the device's CRTCs and connectors,
/// as many as each slice holds; `request` says after it how many of each
/// there are.
pub(crate) fn get_resources(
    card: BorrowedFd<'_>,
    request: &mut CardResources,
    crtcs: &mut [u32],
    connectors: &mut [u32],
) -> Result<(), Errno> {
    *request = resources_request(crtcs, connectors)?;
    // SAFETY: SC-2; SC-4 -- a `struct drm_mode_card_res`, borrowed for the
    // call; SC-7 -- `GET_RESOURCES` is defined with it, each array address
    // is the slice beside its count, both borrowed mutably for the call, and
    // the kernel writes at most that count of IDs into each, `u32`s of which
    // any bytes are a value; the frame buffers' and encoders' are not asked
    // (count 0, address 0).
    checked(unsafe { libc::ioctl(card.as_raw_fd(), GET_RESOURCES, std::ptr::from_mut(request)) })
        .map(drop)
}

/// The `struct drm_mode_get_connector` that asks for the connector
/// `connector`'s `modes` and `encoders`: each array's address and count
/// from its one slice (SC-7), the properties not asked (addresses and
/// count 0).
fn connector_request(
    connector: u32,
    modes: &mut [ModeInfo],
    encoders: &mut [u32],
) -> Result<GetConnector, Errno> {
    Ok(GetConnector {
        encoders_ptr: address_mut(encoders),
        modes_ptr: address_mut(modes),
        count_modes: count(modes)?,
        count_encoders: count(encoders)?,
        connector_id: connector,
        ..GetConnector::default()
    })
}

/// `ioctl(DRM_IOCTL_MODE_GETCONNECTOR)`: the connector `connector`'s modes
/// and encoders, each list written whole where its slice holds it;
/// `request` says after it how many of each there are, and whether a
/// display is connected. With no room for a mode, the kernel probes the
/// connector first, where the caller is DRM's master.
pub(crate) fn get_connector(
    card: BorrowedFd<'_>,
    connector: u32,
    request: &mut GetConnector,
    modes: &mut [ModeInfo],
    encoders: &mut [u32],
) -> Result<(), Errno> {
    *request = connector_request(connector, modes, encoders)?;
    // SAFETY: SC-2; SC-4 -- a `struct drm_mode_get_connector`, borrowed for
    // the call; SC-7 -- `GET_CONNECTOR` is defined with it, the modes'
    // address is a slice of `struct drm_mode_modeinfo` and the encoders' one
    // of IDs, each beside its count and borrowed mutably for the call; the
    // kernel copies a list only where its count holds the whole of it, and
    // what it copies is integers and arrays of them, of which any bytes are
    // a value; the properties are not asked (count 0, address 0).
    checked(unsafe { libc::ioctl(card.as_raw_fd(), GET_CONNECTOR, std::ptr::from_mut(request)) })
        .map(drop)
}

/// `ioctl(DRM_IOCTL_MODE_GETENCODER)` of the encoder `request` names, which
/// says after it the CRTC the encoder drives, 0 for none, and the mask of
/// those it can.
pub(crate) fn get_encoder(card: BorrowedFd<'_>, request: &mut GetEncoder) -> Result<(), Errno> {
    // SAFETY: SC-2; SC-4 -- a `struct drm_mode_get_encoder` of integers,
    // borrowed for the call; SC-7, the request it is defined with.
    checked(unsafe { libc::ioctl(card.as_raw_fd(), GET_ENCODER, std::ptr::from_mut(request)) })
        .map(drop)
}

/// The `struct drm_mode_crtc` that sets `crtc` to show `framebuffer` from
/// its top left corner in `mode`, on `connectors`: their array's address
/// and count from the one slice (SC-7).
fn crtc_request(
    crtc: u32,
    framebuffer: u32,
    connectors: &[u32],
    mode: &ModeInfo,
) -> Result<SetCrtc, Errno> {
    Ok(SetCrtc {
        set_connectors_ptr: address(connectors),
        count_connectors: count(connectors)?,
        crtc_id: crtc,
        fb_id: framebuffer,
        mode_valid: 1,
        mode: *mode,
        ..SetCrtc::default()
    })
}

/// `ioctl(DRM_IOCTL_MODE_SETCRTC)`: `crtc` shows `framebuffer` from its
/// top left corner in `mode`, on `connectors`.
pub(crate) fn set_crtc(
    card: BorrowedFd<'_>,
    crtc: u32,
    framebuffer: u32,
    connectors: &[u32],
    mode: &ModeInfo,
) -> Result<(), Errno> {
    let mut request = crtc_request(crtc, framebuffer, connectors, mode)?;
    // SAFETY: SC-2; SC-4 -- a `struct drm_mode_crtc`, borrowed for the call;
    // SC-7 -- `SET_CRTC` is defined with it, and the connectors' address is
    // a slice of IDs beside its count, borrowed for the call, which the
    // kernel only reads.
    checked(unsafe { libc::ioctl(card.as_raw_fd(), SET_CRTC, &raw mut request) }).map(drop)
}

/// `ioctl(DRM_IOCTL_MODE_ADDFB2)`: the framebuffer `request` describes,
/// whose ID it says after it.
pub(crate) fn add_framebuffer(
    card: BorrowedFd<'_>,
    request: &mut FramebufferCommand,
) -> Result<(), Errno> {
    // SAFETY: SC-2; SC-4 -- a `struct drm_mode_fb_cmd2` of integers and
    // arrays of them, borrowed for the call; SC-7, the request it is
    // defined with.
    checked(unsafe {
        libc::ioctl(
            card.as_raw_fd(),
            ADD_FRAMEBUFFER,
            std::ptr::from_mut(request),
        )
    })
    .map(drop)
}

/// `ioctl(DRM_IOCTL_MODE_RMFB)`.
pub(crate) fn remove_framebuffer(card: BorrowedFd<'_>, framebuffer: u32) -> Result<(), Errno> {
    let mut id: libc::c_uint = framebuffer;
    // SAFETY: SC-2; SC-7 -- `REMOVE_FRAMEBUFFER` is defined with an
    // `unsigned int`, here one borrowed for the call.
    checked(unsafe { libc::ioctl(card.as_raw_fd(), REMOVE_FRAMEBUFFER, &raw mut id) }).map(drop)
}

/// `ioctl(DRM_IOCTL_MODE_PAGE_FLIP)` with `DRM_MODE_PAGE_FLIP_EVENT`:
/// `crtc` shows `framebuffer` from its next vertical blank on, and the
/// kernel sends an event when it does.
pub(crate) fn page_flip(card: BorrowedFd<'_>, crtc: u32, framebuffer: u32) -> Result<(), Errno> {
    let mut request = CrtcPageFlip {
        crtc_id: crtc,
        fb_id: framebuffer,
        flags: PAGE_FLIP_EVENT,
        ..CrtcPageFlip::default()
    };
    // SAFETY: SC-2; SC-4 -- a `struct drm_mode_crtc_page_flip` of integers,
    // borrowed for the call; SC-7, the request it is defined with.
    checked(unsafe { libc::ioctl(card.as_raw_fd(), PAGE_FLIP, &raw mut request) }).map(drop)
}

/// `ioctl(DRM_IOCTL_PRIME_FD_TO_HANDLE)`: the handle on this open of the
/// device of the buffer object the DMA-BUF `request` names is of, which
/// the kernel writes into it.
pub(crate) fn prime_fd_to_handle(
    card: BorrowedFd<'_>,
    request: &mut PrimeHandle,
) -> Result<(), Errno> {
    // SAFETY: SC-2; SC-4 -- a `struct drm_prime_handle` of integers,
    // borrowed for the call and read after it; SC-7, the request it is
    // defined with. Its descriptor is the caller's, borrowed for the call.
    checked(unsafe {
        libc::ioctl(
            card.as_raw_fd(),
            PRIME_FD_TO_HANDLE,
            std::ptr::from_mut(request),
        )
    })
    .map(drop)
}

/// `ioctl(DRM_IOCTL_GEM_CLOSE)`.
pub(crate) fn gem_close(card: BorrowedFd<'_>, handle: u32) -> Result<(), Errno> {
    let mut request = GemClose { handle, pad: 0 };
    // SAFETY: SC-2; SC-4 -- a `struct drm_gem_close` of two integers,
    // borrowed for the call, which the kernel only reads; SC-7, the request
    // it is defined with.
    checked(unsafe { libc::ioctl(card.as_raw_fd(), GEM_CLOSE, &raw mut request) }).map(drop)
}

/// `ioctl(DRM_IOCTL_MODE_CREATE_DUMB)`: a buffer of `width` by `height`
/// pixels of 32 bits for a test to scan out, its handle and pitch.
#[cfg(all(test, feature = "kms"))]
pub(crate) fn create_dumb(
    card: BorrowedFd<'_>,
    width: u32,
    height: u32,
) -> Result<(u32, u32), Errno> {
    let mut request = CreateDumb {
        height,
        width,
        bpp: 32,
        ..CreateDumb::default()
    };
    // SAFETY: SC-2; SC-4 -- a `struct drm_mode_create_dumb` of integers,
    // borrowed for the call and read after it; SC-7, the request it is
    // defined with.
    checked(unsafe { libc::ioctl(card.as_raw_fd(), CREATE_DUMB, &raw mut request) })?;
    Ok((request.handle, request.pitch))
}

/// `ioctl(DRM_IOCTL_MODE_DESTROY_DUMB)`.
#[cfg(all(test, feature = "kms"))]
pub(crate) fn destroy_dumb(card: BorrowedFd<'_>, handle: u32) -> Result<(), Errno> {
    let mut request = DestroyDumb { handle };
    // SAFETY: SC-2; SC-4 -- a `struct drm_mode_destroy_dumb`, one integer;
    // SC-7, the request it is defined with.
    checked(unsafe { libc::ioctl(card.as_raw_fd(), DESTROY_DUMB, &raw mut request) }).map(drop)
}

#[cfg(test)]
mod tests {
    use atomos_syscall_process::Errno;

    use super::{ModeInfo, connector_request, count, crtc_request, read_write, resources_request};

    /// A slice's address, as the kernel is to follow it.
    fn at<T>(slice: &[T]) -> u64 {
        slice.as_ptr().addr() as u64
    }

    /// A resources request carries each list's address and count from one
    /// slice, and a list not asked for as no address and no count, so the
    /// kernel writes no element past a list.
    ///
    /// Verifies: SC-7
    #[test]
    fn a_resources_request_carries_each_list_by_its_own_address_and_length() {
        let (mut crtcs, mut connectors) = ([0_u32; 3], [0_u32; 5]);
        let request = resources_request(&mut crtcs, &mut connectors).expect("a request");
        assert_eq!((request.crtc_id_ptr, request.count_crtcs), (at(&crtcs), 3));
        assert_eq!(
            (request.connector_id_ptr, request.count_connectors),
            (at(&connectors), 5)
        );
        // The lists not asked: no address the kernel could write through.
        assert_eq!((request.fb_id_ptr, request.count_fbs), (0, 0));
        assert_eq!((request.encoder_id_ptr, request.count_encoders), (0, 0));
    }

    #[test]
    fn a_connector_request_carries_each_list_by_its_own_address_and_length() {
        let mut modes = [ModeInfo::default(); 2];
        let mut encoders = [0_u32; 4];
        let request = connector_request(61, &mut modes, &mut encoders).expect("a request");
        assert_eq!(request.connector_id, 61);
        assert_eq!((request.modes_ptr, request.count_modes), (at(&modes), 2));
        assert_eq!(
            (request.encoders_ptr, request.count_encoders),
            (at(&encoders), 4)
        );
        assert_eq!(
            (
                request.props_ptr,
                request.prop_values_ptr,
                request.count_props
            ),
            (0, 0, 0)
        );
    }

    #[test]
    fn a_mode_set_carries_its_connectors_by_their_address_and_length() {
        let connectors = [40_u32, 41];
        let mode = ModeInfo {
            hdisplay: 1024,
            vdisplay: 768,
            ..ModeInfo::default()
        };
        let request = crtc_request(33, 88, &connectors, &mode).expect("a request");
        assert_eq!(
            (request.set_connectors_ptr, request.count_connectors),
            (at(&connectors), 2)
        );
        assert_eq!((request.crtc_id, request.fb_id), (33, 88));
        assert_eq!((request.x, request.y), (0, 0));
        assert_eq!((request.mode_valid, request.mode), (1, mode));
    }

    #[test]
    fn a_list_longer_than_a_count_can_say_is_refused() {
        // Zero-sized elements: a slice of more than u32::MAX of them costs
        // no memory.
        let long = vec![(); (1 << 32) + 1];
        assert_eq!(count(&long), Err(Errno::INVAL));
        assert_eq!(count(&long[..1 << 31]), Ok(1 << 31));
    }

    #[test]
    #[should_panic(expected = "a structure too large for a request's size")]
    fn a_structure_too_large_for_a_request_s_size_bits_is_refused() {
        let _ = read_write(0xA0, 1 << 14);
    }
}
