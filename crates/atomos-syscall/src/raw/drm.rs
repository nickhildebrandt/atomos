// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! Written from the kernel's UAPI headers `drm/drm.h` and `drm/drm_mode.h`
//! (Linux 6.12), in place of the drm crate (decision 0157).
//!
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

/// `DRM_IOCTL_GET_CAP`.
pub(crate) const GET_CAP: libc::Ioctl = read_write(0x0C, size_of::<GetCap>());
/// `DRM_IOCTL_CRTC_GET_SEQUENCE`.
pub(crate) const CRTC_GET_SEQUENCE: libc::Ioctl = read_write(0x3B, size_of::<CrtcGetSequence>());
/// `DRM_IOCTL_SET_CLIENT_CAP`.
pub(crate) const SET_CLIENT_CAP: libc::Ioctl = write(0x0D, size_of::<SetClientCap>());
/// `DRM_IOCTL_MODE_GETRESOURCES`.
pub(crate) const GET_RESOURCES: libc::Ioctl = read_write(0xA0, size_of::<CardResources>());
/// `DRM_IOCTL_MODE_GETENCODER`.
pub(crate) const GET_ENCODER: libc::Ioctl = read_write(0xA6, size_of::<GetEncoder>());
/// `DRM_IOCTL_MODE_GETCONNECTOR`.
pub(crate) const GET_CONNECTOR: libc::Ioctl = read_write(0xA7, size_of::<GetConnector>());
/// `DRM_IOCTL_MODE_RMFB`, defined with an `unsigned int`.
pub(crate) const REMOVE_FRAMEBUFFER: libc::Ioctl = read_write(0xAF, size_of::<libc::c_uint>());
/// `DRM_IOCTL_MODE_GETPROPERTY`.
pub(crate) const GET_PROPERTY: libc::Ioctl = read_write(0xAA, size_of::<GetProperty>());
/// `DRM_IOCTL_MODE_GETPROPBLOB`.
pub(crate) const GET_BLOB: libc::Ioctl = read_write(0xAC, size_of::<GetBlob>());
/// `DRM_IOCTL_MODE_GETPLANERESOURCES`.
pub(crate) const GET_PLANE_RESOURCES: libc::Ioctl =
    read_write(0xB5, size_of::<GetPlaneResources>());
/// `DRM_IOCTL_MODE_GETPLANE`.
pub(crate) const GET_PLANE: libc::Ioctl = read_write(0xB6, size_of::<GetPlane>());
/// `DRM_IOCTL_MODE_OBJ_GETPROPERTIES`.
pub(crate) const GET_OBJECT_PROPERTIES: libc::Ioctl =
    read_write(0xB9, size_of::<GetObjectProperties>());
/// `DRM_IOCTL_MODE_ATOMIC`.
pub(crate) const ATOMIC: libc::Ioctl = read_write(0xBC, size_of::<Atomic>());
/// `DRM_IOCTL_MODE_CREATEPROPBLOB`.
pub(crate) const CREATE_BLOB: libc::Ioctl = read_write(0xBD, size_of::<CreateBlob>());
/// `DRM_IOCTL_MODE_DESTROYPROPBLOB`.
pub(crate) const DESTROY_BLOB: libc::Ioctl = read_write(0xBE, size_of::<DestroyBlob>());
/// `DRM_IOCTL_MODE_ADDFB2`.
pub(crate) const ADD_FRAMEBUFFER: libc::Ioctl = read_write(0xB8, size_of::<FramebufferCommand>());
/// `DRM_IOCTL_MODE_CLOSEFB` (Linux 6.8).
pub(crate) const CLOSE_FRAMEBUFFER: libc::Ioctl = read_write(0xD0, size_of::<CloseFramebuffer>());
/// `DRM_IOCTL_MODE_CREATE_DUMB`: the tests' buffers, which a device without
/// a renderer, vkms, scans out.
#[cfg(test)]
pub(crate) const CREATE_DUMB: libc::Ioctl = read_write(0xB2, size_of::<CreateDumb>());
/// `DRM_IOCTL_MODE_DESTROY_DUMB`.
#[cfg(test)]
pub(crate) const DESTROY_DUMB: libc::Ioctl = read_write(0xB4, size_of::<DestroyDumb>());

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

/// `struct drm_set_client_cap`.
#[repr(C)]
#[derive(Debug, Default)]
pub(crate) struct SetClientCap {
    pub(crate) capability: u64,
    pub(crate) value: u64,
}

/// `struct drm_mode_get_plane_res`.
#[repr(C)]
#[derive(Debug, Default)]
pub(crate) struct GetPlaneResources {
    pub(crate) plane_id_ptr: u64,
    pub(crate) count_planes: u32,
}

/// `struct drm_mode_get_plane`.
#[repr(C)]
#[derive(Debug, Default)]
pub(crate) struct GetPlane {
    pub(crate) plane_id: u32,
    pub(crate) crtc_id: u32,
    pub(crate) fb_id: u32,
    pub(crate) possible_crtcs: u32,
    pub(crate) gamma_size: u32,
    pub(crate) count_format_types: u32,
    pub(crate) format_type_ptr: u64,
}

/// `struct drm_mode_obj_get_properties`.
#[repr(C)]
#[derive(Debug, Default)]
pub(crate) struct GetObjectProperties {
    pub(crate) props_ptr: u64,
    pub(crate) prop_values_ptr: u64,
    pub(crate) count_props: u32,
    pub(crate) obj_id: u32,
    pub(crate) obj_type: u32,
}

/// `struct drm_mode_get_property`.
#[repr(C)]
#[derive(Debug, Default)]
pub(crate) struct GetProperty {
    pub(crate) values_ptr: u64,
    pub(crate) enum_blob_ptr: u64,
    pub(crate) prop_id: u32,
    pub(crate) flags: u32,
    pub(crate) name: [u8; 32],
    pub(crate) count_values: u32,
    pub(crate) count_enum_blobs: u32,
}

/// `struct drm_mode_property_enum`: one value an enumerated property may
/// take, and its name.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct PropertyEnum {
    pub(crate) value: u64,
    pub(crate) name: [u8; 32],
}

/// `struct drm_mode_get_blob`.
#[repr(C)]
#[derive(Debug, Default)]
pub(crate) struct GetBlob {
    pub(crate) blob_id: u32,
    pub(crate) length: u32,
    pub(crate) data: u64,
}

/// `struct drm_mode_create_blob`.
#[repr(C)]
#[derive(Debug, Default)]
pub(crate) struct CreateBlob {
    pub(crate) data: u64,
    pub(crate) length: u32,
    pub(crate) blob_id: u32,
}

/// `struct drm_mode_destroy_blob`.
#[repr(C)]
#[derive(Debug, Default)]
pub(crate) struct DestroyBlob {
    pub(crate) blob_id: u32,
}

/// `struct drm_mode_atomic`.
#[repr(C)]
#[derive(Debug, Default)]
pub(crate) struct Atomic {
    pub(crate) flags: u32,
    pub(crate) count_objs: u32,
    pub(crate) objs_ptr: u64,
    pub(crate) count_props_ptr: u64,
    pub(crate) props_ptr: u64,
    pub(crate) prop_values_ptr: u64,
    pub(crate) reserved: u64,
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

/// `struct drm_mode_closefb`.
#[repr(C)]
#[derive(Debug, Default)]
pub(crate) struct CloseFramebuffer {
    pub(crate) fb_id: u32,
    pub(crate) pad: u32,
}

/// `struct drm_mode_destroy_dumb`.
#[cfg(test)]
#[repr(C)]
#[derive(Debug, Default)]
pub(crate) struct DestroyDumb {
    pub(crate) handle: u32,
}

/// `struct drm_get_cap`: a capability of the device asked, and its value,
/// which the kernel writes.
#[repr(C)]
#[derive(Debug, Default)]
pub(crate) struct GetCap {
    pub(crate) capability: u64,
    pub(crate) value: u64,
}

/// `struct drm_crtc_get_sequence`: a CRTC asked for its most recent
/// vertical blank, whose number and time the kernel writes.
#[repr(C)]
#[derive(Debug, Default)]
pub(crate) struct CrtcGetSequence {
    pub(crate) crtc_id: u32,
    pub(crate) active: u32,
    pub(crate) sequence: u64,
    pub(crate) sequence_ns: i64,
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

/// `ioctl(DRM_IOCTL_SET_CLIENT_CAP)`: the open of the device told that its
/// program understands `capability`, set to `value`.
pub(crate) fn set_client_cap(
    card: BorrowedFd<'_>,
    capability: u64,
    value: u64,
) -> Result<(), Errno> {
    let mut request = SetClientCap { capability, value };
    // SAFETY: SC-2; SC-4 -- a `struct drm_set_client_cap` of two integers,
    // borrowed for the call, which the kernel only reads; SC-7, the request
    // it is defined with.
    checked(unsafe { libc::ioctl(card.as_raw_fd(), SET_CLIENT_CAP, &raw mut request) }).map(drop)
}

/// The `struct drm_mode_get_plane_res` that asks for `planes`: the
/// array's address and count from its one slice (SC-7).
fn plane_resources_request(planes: &mut [u32]) -> Result<GetPlaneResources, Errno> {
    Ok(GetPlaneResources {
        plane_id_ptr: address_mut(planes),
        count_planes: count(planes)?,
    })
}

/// `ioctl(DRM_IOCTL_MODE_GETPLANERESOURCES)`: the device's planes, as many
/// as `planes` holds; `request` says after it how many there are.
pub(crate) fn get_plane_resources(
    card: BorrowedFd<'_>,
    request: &mut GetPlaneResources,
    planes: &mut [u32],
) -> Result<(), Errno> {
    *request = plane_resources_request(planes)?;
    // SAFETY: SC-2; SC-4 -- a `struct drm_mode_get_plane_res`, borrowed for
    // the call; SC-7 -- `GET_PLANE_RESOURCES` is defined with it, and the
    // planes' address is the slice beside its count, borrowed mutably for
    // the call; the kernel writes IDs one by one, never more than the count
    // holds (`drm_mode_getplane_res`), `u32`s of which any bytes are a
    // value.
    checked(unsafe {
        libc::ioctl(
            card.as_raw_fd(),
            GET_PLANE_RESOURCES,
            std::ptr::from_mut(request),
        )
    })
    .map(drop)
}

/// The `struct drm_mode_get_plane` that asks for the plane `plane` and its
/// `formats`: the array's address and count from its one slice (SC-7).
fn plane_request(plane: u32, formats: &mut [u32]) -> Result<GetPlane, Errno> {
    Ok(GetPlane {
        plane_id: plane,
        count_format_types: count(formats)?,
        format_type_ptr: address_mut(formats),
        ..GetPlane::default()
    })
}

/// `ioctl(DRM_IOCTL_MODE_GETPLANE)`: the plane `plane`, its formats written
/// where `formats` holds them all; `request` says after it how many there
/// are, the CRTC and framebuffer it shows, and the mask of the CRTCs it can
/// be on.
pub(crate) fn get_plane(
    card: BorrowedFd<'_>,
    plane: u32,
    request: &mut GetPlane,
    formats: &mut [u32],
) -> Result<(), Errno> {
    *request = plane_request(plane, formats)?;
    // SAFETY: SC-2; SC-4 -- a `struct drm_mode_get_plane`, borrowed for the
    // call; SC-7 -- `GET_PLANE` is defined with it, and the formats' address
    // is the slice beside its count, borrowed mutably for the call; the
    // kernel copies the formats only where the count holds them all,
    // `u32`s of which any bytes are a value.
    checked(unsafe { libc::ioctl(card.as_raw_fd(), GET_PLANE, std::ptr::from_mut(request)) })
        .map(drop)
}

/// The `struct drm_mode_obj_get_properties` that asks for the properties
/// of the object `object` of type `kind` and their values: both arrays'
/// addresses from their slices, which must be as long as each other for
/// the one count (SC-7), [`Errno::INVAL`] otherwise.
fn object_properties_request(
    object: u32,
    kind: u32,
    properties: &mut [u32],
    values: &mut [u64],
) -> Result<GetObjectProperties, Errno> {
    if properties.len() != values.len() {
        return Err(Errno::INVAL);
    }
    Ok(GetObjectProperties {
        props_ptr: address_mut(properties),
        prop_values_ptr: address_mut(values),
        count_props: count(properties)?,
        obj_id: object,
        obj_type: kind,
    })
}

/// `ioctl(DRM_IOCTL_MODE_OBJ_GETPROPERTIES)`: the properties of the object
/// `object` of type `kind` and their values, each pair written where the
/// slices hold them all; `request` says after it how many there are.
///
/// The kernel is told one count for both slices, so they must be as long
/// as each other: [`Errno::INVAL`] otherwise, before any call.
pub(crate) fn get_object_properties(
    card: BorrowedFd<'_>,
    object: u32,
    kind: u32,
    request: &mut GetObjectProperties,
    properties: &mut [u32],
    values: &mut [u64],
) -> Result<(), Errno> {
    *request = object_properties_request(object, kind, properties, values)?;
    // SAFETY: SC-2; SC-4 -- a `struct drm_mode_obj_get_properties`, borrowed
    // for the call; SC-7 -- `GET_OBJECT_PROPERTIES` is defined with it, and
    // both addresses are slices of the one count, checked above, borrowed
    // mutably for the call; the kernel writes at most that count of IDs and
    // of values, integers of which any bytes are a value.
    checked(unsafe {
        libc::ioctl(
            card.as_raw_fd(),
            GET_OBJECT_PROPERTIES,
            std::ptr::from_mut(request),
        )
    })
    .map(drop)
}

/// The `struct drm_mode_get_property` that asks for the property
/// `property`, its `values` and its enumeration's `enums`: each array's
/// address and count from its one slice (SC-7).
fn property_request(
    property: u32,
    values: &mut [u64],
    enums: &mut [PropertyEnum],
) -> Result<GetProperty, Errno> {
    Ok(GetProperty {
        values_ptr: address_mut(values),
        enum_blob_ptr: address_mut(enums),
        prop_id: property,
        count_values: count(values)?,
        count_enum_blobs: count(enums)?,
        ..GetProperty::default()
    })
}

/// `ioctl(DRM_IOCTL_MODE_GETPROPERTY)`: the property `property` -- its
/// name and flags -- and, where each slice holds the whole list, its
/// values and its enumeration's names; `request` says after it how many
/// there are of each.
pub(crate) fn get_property(
    card: BorrowedFd<'_>,
    property: u32,
    request: &mut GetProperty,
    values: &mut [u64],
    enums: &mut [PropertyEnum],
) -> Result<(), Errno> {
    *request = property_request(property, values, enums)?;
    // SAFETY: SC-2; SC-4 -- a `struct drm_mode_get_property`, borrowed for
    // the call; SC-7 -- `GET_PROPERTY` is defined with it, the values'
    // address is a slice of `__u64` and the enumeration's one of `struct
    // drm_mode_property_enum`, each beside its count and borrowed mutably
    // for the call; the kernel copies a list only where its count holds the
    // whole of it, integers and bytes of which any are a value.
    checked(unsafe { libc::ioctl(card.as_raw_fd(), GET_PROPERTY, std::ptr::from_mut(request)) })
        .map(drop)
}

/// The `struct drm_mode_get_blob` that asks for the bytes of the blob
/// `blob` into `data`: its address and length from the one slice (SC-7).
fn blob_request(blob: u32, data: &mut [u8]) -> Result<GetBlob, Errno> {
    Ok(GetBlob {
        blob_id: blob,
        length: count(data)?,
        data: address_mut(data),
    })
}

/// `ioctl(DRM_IOCTL_MODE_GETPROPBLOB)`: the bytes of the blob `blob`,
/// written where `data` holds them all; `request` says after it how many
/// there are.
pub(crate) fn get_blob(
    card: BorrowedFd<'_>,
    blob: u32,
    request: &mut GetBlob,
    data: &mut [u8],
) -> Result<(), Errno> {
    *request = blob_request(blob, data)?;
    // SAFETY: SC-2; SC-4 -- a `struct drm_mode_get_blob`, borrowed for the
    // call; SC-7 -- `GET_BLOB` is defined with it, and the data's address is
    // the slice beside its length, borrowed mutably for the call; the kernel
    // copies the blob's bytes only where the length is the blob's exactly,
    // so never past the slice.
    checked(unsafe { libc::ioctl(card.as_raw_fd(), GET_BLOB, std::ptr::from_mut(request)) })
        .map(drop)
}

/// The `struct drm_mode_create_blob` of the bytes of `mode`: its address
/// and its own size (SC-7).
fn mode_blob_request(mode: &ModeInfo) -> Result<CreateBlob, Errno> {
    Ok(CreateBlob {
        data: std::ptr::from_ref(mode).expose_provenance() as u64,
        length: u32::try_from(size_of::<ModeInfo>()).map_err(|_| Errno::INVAL)?,
        blob_id: 0,
    })
}

/// `ioctl(DRM_IOCTL_MODE_CREATEPROPBLOB)` of the bytes of `mode`: a blob a
/// CRTC's `MODE_ID` names, its ID written into `request`.
pub(crate) fn create_mode_blob(
    card: BorrowedFd<'_>,
    mode: &ModeInfo,
    request: &mut CreateBlob,
) -> Result<(), Errno> {
    *request = mode_blob_request(mode)?;
    // SAFETY: SC-2; SC-4 -- a `struct drm_mode_create_blob`, borrowed for the
    // call and read after it; SC-7 -- `CREATE_BLOB` is defined with it, and
    // its data is `mode`, a `struct drm_mode_modeinfo` borrowed for the call
    // with its own size as the length, which the kernel only reads.
    checked(unsafe { libc::ioctl(card.as_raw_fd(), CREATE_BLOB, std::ptr::from_mut(request)) })
        .map(drop)
}

/// `struct drm_mode_rect`: a rectangle by its edges, the first two inside
/// it and the last two past it -- a damage clip of a plane's
/// `FB_DAMAGE_CLIPS` in a blob of them.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct ModeRect {
    pub(crate) x1: i32,
    pub(crate) y1: i32,
    pub(crate) x2: i32,
    pub(crate) y2: i32,
}

/// The `struct drm_mode_create_blob` of the bytes of `rects`: the
/// address of the first and the size of them all (SC-7).
fn rects_blob_request(rects: &[ModeRect]) -> Result<CreateBlob, Errno> {
    Ok(CreateBlob {
        data: rects.as_ptr().expose_provenance() as u64,
        length: u32::try_from(size_of_val(rects)).map_err(|_| Errno::INVAL)?,
        blob_id: 0,
    })
}

/// `ioctl(DRM_IOCTL_MODE_CREATEPROPBLOB)` of the bytes of `rects`: a blob
/// a plane's `FB_DAMAGE_CLIPS` names, its ID written into `request`.
pub(crate) fn create_rects_blob(
    card: BorrowedFd<'_>,
    rects: &[ModeRect],
    request: &mut CreateBlob,
) -> Result<(), Errno> {
    *request = rects_blob_request(rects)?;
    // SAFETY: SC-2; SC-4 -- a `struct drm_mode_create_blob`, borrowed for the
    // call and read after it; SC-7 -- `CREATE_BLOB` is defined with it, and
    // its data is `rects`, `struct drm_mode_rect`s borrowed for the call with
    // their size as the length, which the kernel only reads.
    checked(unsafe { libc::ioctl(card.as_raw_fd(), CREATE_BLOB, std::ptr::from_mut(request)) })
        .map(drop)
}

/// The `struct drm_mode_create_blob` of `data`: its address and its
/// length (SC-7).
fn data_blob_request(data: &[u8]) -> Result<CreateBlob, Errno> {
    Ok(CreateBlob {
        data: data.as_ptr().expose_provenance() as u64,
        length: u32::try_from(data.len()).map_err(|_| Errno::INVAL)?,
        blob_id: 0,
    })
}

/// `ioctl(DRM_IOCTL_MODE_CREATEPROPBLOB)` of `data`: a blob a property
/// such as a CRTC's `CTM` or `GAMMA_LUT` names, its ID written into
/// `request`.
pub(crate) fn create_blob(
    card: BorrowedFd<'_>,
    data: &[u8],
    request: &mut CreateBlob,
) -> Result<(), Errno> {
    *request = data_blob_request(data)?;
    // SAFETY: SC-2; SC-4 -- a `struct drm_mode_create_blob`, borrowed for the
    // call and read after it; SC-7 -- `CREATE_BLOB` is defined with it, and
    // its data is `data`, a slice borrowed for the call with its own length,
    // which the kernel only reads.
    checked(unsafe { libc::ioctl(card.as_raw_fd(), CREATE_BLOB, std::ptr::from_mut(request)) })
        .map(drop)
}

/// `ioctl(DRM_IOCTL_MODE_DESTROYPROPBLOB)`.
pub(crate) fn destroy_blob(card: BorrowedFd<'_>, blob: u32) -> Result<(), Errno> {
    let mut request = DestroyBlob { blob_id: blob };
    // SAFETY: SC-2; SC-4 -- a `struct drm_mode_destroy_blob`, one integer;
    // SC-7, the request it is defined with.
    checked(unsafe { libc::ioctl(card.as_raw_fd(), DESTROY_BLOB, &raw mut request) }).map(drop)
}

/// The `struct drm_mode_atomic` with `flags` and `user_data` of `arrays` --
/// the objects, each one's count of properties, and the properties and
/// their values -- each array's address from its slice (SC-7), where the
/// slices agree as [`atomic`] says, [`Errno::INVAL`] otherwise.
fn atomic_request(
    flags: u32,
    user_data: u64,
    arrays: (&[u32], &[u32], &[u32], &[u64]),
) -> Result<Atomic, Errno> {
    let (objects, counts, properties, values) = arrays;
    let pairs = counts.iter().try_fold(0_usize, |sum, &count| {
        sum.checked_add(usize::try_from(count).ok()?)
    });
    if counts.len() != objects.len()
        || pairs != Some(properties.len())
        || properties.len() != values.len()
    {
        return Err(Errno::INVAL);
    }
    Ok(Atomic {
        flags,
        count_objs: count(objects)?,
        objs_ptr: address(objects),
        count_props_ptr: address(counts),
        props_ptr: address(properties),
        prop_values_ptr: address(values),
        user_data,
        ..Atomic::default()
    })
}

/// The ending of the name of a property whose value the kernel takes as an
/// address in the caller's memory and writes to: `OUT_FENCE_PTR` of a CRTC,
/// which the kernel writes a fence's descriptor to (and `-1` at once, even
/// for a commit only tested), and `WRITEBACK_OUT_FENCE_PTR` of a writeback
/// connector (`drm_atomic_uapi.c`) -- the kernel's own name for such a
/// property.
const ADDRESS: &[u8] = b"_PTR";

/// Whether the property named `name`, as the kernel writes it into a fixed
/// array of C, takes an address the kernel writes to ([`ADDRESS`]).
fn takes_an_address(name: &[u8; 32]) -> bool {
    let length = name
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(name.len());
    name[..length].ends_with(ADDRESS)
}

/// [`Errno::PERM`] where one of `properties` -- each asked once, by
/// `name_of` -- takes an address the kernel writes to: safe code hands no
/// address of its memory to the kernel to write, so no such property is
/// set (SC-15).
fn refuse_addresses(
    properties: &[u32],
    mut name_of: impl FnMut(u32) -> Result<[u8; 32], Errno>,
) -> Result<(), Errno> {
    for (at, &property) in properties.iter().enumerate() {
        if properties[..at].contains(&property) {
            continue;
        }
        if takes_an_address(&name_of(property)?) {
            return Err(Errno::PERM);
        }
    }
    Ok(())
}

/// The name of `property` of `card`, asked with no room for its values or
/// its enumeration: the kernel writes the name either way.
fn property_name(card: BorrowedFd<'_>, property: u32) -> Result<[u8; 32], Errno> {
    let mut answer = GetProperty::default();
    get_property(card, property, &mut answer, &mut [], &mut []).map(|()| answer.name)
}

/// `ioctl(DRM_IOCTL_MODE_ATOMIC)` with `flags`: each of `objects` given as
/// many of the property and value pairs, in order, as its count in `counts`
/// says.
///
/// The kernel reads as many counts as objects, and as many properties and
/// values as the counts add up to: [`Errno::INVAL`], before any call, where
/// the slices do not agree so. Each property is first asked its name, on
/// the same descriptor, and one that takes an address the kernel writes to
/// is refused with [`Errno::PERM`], the call not made (SC-15).
pub(crate) fn atomic(
    card: BorrowedFd<'_>,
    flags: u32,
    user_data: u64,
    objects: &[u32],
    counts: &[u32],
    properties: &[u32],
    values: &[u64],
) -> Result<(), Errno> {
    let mut request = atomic_request(flags, user_data, (objects, counts, properties, values))?;
    refuse_addresses(properties, |property| property_name(card, property))?;
    // SAFETY: SC-2; SC-4 -- a `struct drm_mode_atomic`, borrowed for the
    // call; SC-7 -- `ATOMIC` is defined with it; the objects' and the
    // counts' addresses are slices of `count_objs` IDs each, and the
    // properties' and values' slices of as many as the counts add up to, as
    // checked above, all borrowed for the call, which the kernel only reads;
    // SC-15 -- no value is one the kernel takes as an address to write, each
    // property's name read from this descriptor's device just before.
    checked(unsafe { libc::ioctl(card.as_raw_fd(), ATOMIC, &raw mut request) }).map(drop)
}

/// `ioctl(DRM_IOCTL_MODE_CLOSEFB)`.
pub(crate) fn close_framebuffer(card: BorrowedFd<'_>, framebuffer: u32) -> Result<(), Errno> {
    let mut request = CloseFramebuffer {
        fb_id: framebuffer,
        pad: 0,
    };
    // SAFETY: SC-2; SC-4 -- a `struct drm_mode_closefb` of two integers,
    // borrowed for the call, which the kernel only reads; SC-7, the request
    // it is defined with.
    checked(unsafe { libc::ioctl(card.as_raw_fd(), CLOSE_FRAMEBUFFER, &raw mut request) }).map(drop)
}

/// `ioctl(DRM_IOCTL_GET_CAP)`: the value of the capability `request`
/// names, which the kernel writes into it.
pub(crate) fn get_cap(card: BorrowedFd<'_>, request: &mut GetCap) -> Result<(), Errno> {
    // SAFETY: SC-2; SC-4 -- a `struct drm_get_cap` of two integers,
    // borrowed for the call and read after it; SC-7, the request it is
    // defined with. Its descriptor is the caller's, borrowed for the call.
    checked(unsafe { libc::ioctl(card.as_raw_fd(), GET_CAP, std::ptr::from_mut(request)) })
        .map(drop)
}

/// `ioctl(DRM_IOCTL_CRTC_GET_SEQUENCE)`: the most recent vertical blank of
/// the CRTC `request` names, its number and time, which the kernel writes
/// into it.
pub(crate) fn crtc_get_sequence(
    card: BorrowedFd<'_>,
    request: &mut CrtcGetSequence,
) -> Result<(), Errno> {
    // SAFETY: SC-2; SC-4 -- a `struct drm_crtc_get_sequence` of integers,
    // borrowed for the call and read after it; SC-7, the request it is
    // defined with. Its descriptor is the caller's, borrowed for the call.
    checked(unsafe {
        libc::ioctl(
            card.as_raw_fd(),
            CRTC_GET_SEQUENCE,
            std::ptr::from_mut(request),
        )
    })
    .map(drop)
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

    use super::{
        ModeInfo, ModeRect, PropertyEnum, atomic_request, blob_request, connector_request, count,
        data_blob_request, mode_blob_request, object_properties_request, plane_request,
        plane_resources_request, property_request, read_write, rects_blob_request,
        refuse_addresses, resources_request, takes_an_address,
    };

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
    fn a_plane_request_carries_its_list_by_its_own_address_and_length() {
        let mut planes = [0_u32; 3];
        let request = plane_resources_request(&mut planes).expect("a request");
        assert_eq!(
            (request.plane_id_ptr, request.count_planes),
            (at(&planes), 3)
        );
        let mut formats = [0_u32; 6];
        let request = plane_request(31, &mut formats).expect("a request");
        assert_eq!(request.plane_id, 31);
        assert_eq!(
            (request.format_type_ptr, request.count_format_types),
            (at(&formats), 6)
        );
    }

    #[test]
    fn a_properties_request_carries_both_lists_by_their_addresses_and_one_count() {
        let (mut properties, mut values) = ([0_u32; 4], [0_u64; 4]);
        let request = object_properties_request(61, 0xcccc_cccc, &mut properties, &mut values)
            .expect("a request");
        assert_eq!((request.obj_id, request.obj_type), (61, 0xcccc_cccc));
        assert_eq!(
            (
                request.props_ptr,
                request.prop_values_ptr,
                request.count_props
            ),
            (at(&properties), at(&values), 4)
        );
        // One count for two lists: lists of two lengths are refused.
        let mut fewer = [0_u64; 3];
        assert_eq!(
            object_properties_request(61, 0xcccc_cccc, &mut properties, &mut fewer).err(),
            Some(Errno::INVAL)
        );
    }

    #[test]
    fn a_property_request_carries_each_list_by_its_own_address_and_length() {
        let mut values = [0_u64; 3];
        let mut enums = [PropertyEnum::default(); 2];
        let request = property_request(7, &mut values, &mut enums).expect("a request");
        assert_eq!(request.prop_id, 7);
        assert_eq!((request.values_ptr, request.count_values), (at(&values), 3));
        assert_eq!(
            (request.enum_blob_ptr, request.count_enum_blobs),
            (at(&enums), 2)
        );
    }

    #[test]
    fn a_blob_is_read_into_its_slice_and_a_mode_s_made_of_its_own_bytes() {
        let mut data = [0_u8; 128];
        let request = blob_request(41, &mut data).expect("a request");
        assert_eq!(
            (request.blob_id, request.data, request.length),
            (41, at(&data), 128)
        );
        let mode = ModeInfo {
            hdisplay: 1024,
            ..ModeInfo::default()
        };
        let request = mode_blob_request(&mode).expect("a request");
        assert_eq!(request.data, at(std::slice::from_ref(&mode)));
        assert_eq!(request.length, 68, "struct drm_mode_modeinfo's size");
        assert_eq!(request.blob_id, 0);
        let lut = [7_u8; 8 * 33];
        let request = data_blob_request(&lut).expect("a request");
        assert_eq!((request.data, request.length), (at(&lut), 264));
        assert_eq!(request.blob_id, 0);
    }

    /// A blob of damage clips carries the first rectangle's address and the
    /// bytes of them all, 16 a rectangle as `struct drm_mode_rect` has them,
    /// so the kernel reads every clip and none past the last.
    ///
    /// Verifies: SC-7
    #[test]
    fn a_blob_of_rectangles_carries_their_address_and_their_whole_size() {
        let rects = [
            ModeRect {
                x1: 0,
                y1: 0,
                x2: 8,
                y2: 8,
            },
            ModeRect {
                x1: -1,
                y1: 2,
                x2: 3,
                y2: 4,
            },
        ];
        let request = rects_blob_request(&rects).expect("a request");
        assert_eq!(request.data, at(&rects));
        assert_eq!(request.length, 32, "two struct drm_mode_rect");
        assert_eq!(request.blob_id, 0);
    }

    /// `name` as the kernel writes a property's name: in 32 bytes, the rest
    /// zero.
    fn c_named(name: &str) -> [u8; 32] {
        let mut bytes = [0; 32];
        bytes[..name.len()].copy_from_slice(name.as_bytes());
        bytes
    }

    /// A commit setting a property whose name ends in `_PTR` is refused with
    /// `EPERM` before it is made, each property's name asked once.
    ///
    /// Verifies: SC-15
    #[test]
    fn a_property_the_kernel_writes_through_is_refused_before_the_commit() {
        let names = |property: u32| match property {
            1 => Ok(c_named("FB_ID")),
            2 => Ok(c_named("OUT_FENCE_PTR")),
            3 => Ok(c_named("WRITEBACK_OUT_FENCE_PTR")),
            4 => Ok([b'X'; 32]),
            5 => Ok(c_named("PTR_IN_FRONT")),
            _ => Err(Errno::NOENT),
        };
        assert_eq!(refuse_addresses(&[], names), Ok(()));
        assert_eq!(refuse_addresses(&[1, 4, 5], names), Ok(()));
        assert_eq!(refuse_addresses(&[1, 2], names), Err(Errno::PERM));
        assert_eq!(refuse_addresses(&[3, 1], names), Err(Errno::PERM));
        // A property the device has not is said as the kernel said it.
        assert_eq!(refuse_addresses(&[1, 9, 2], names), Err(Errno::NOENT));
        // Each property is asked once, however often it is set.
        let mut asked = Vec::new();
        let counted = refuse_addresses(&[1, 4, 1, 4, 1], |property| {
            asked.push(property);
            names(property)
        });
        assert_eq!((counted, asked), (Ok(()), vec![1, 4]));
        // A name that fills its 32 bytes is read whole.
        let mut full = [b'A'; 32];
        full[28..].copy_from_slice(b"_PTR");
        assert!(takes_an_address(&full));
    }

    #[test]
    fn an_atomic_request_carries_its_four_lists_where_they_agree() {
        let (objects, counts) = ([40_u32, 61], [1_u32, 2]);
        let (properties, values) = ([1_u32, 2, 4], [61_u64, 0, 41]);
        let request = atomic_request(0x0201, 9, (&objects, &counts, &properties, &values))
            .expect("a request");
        assert_eq!((request.flags, request.user_data), (0x0201, 9));
        assert_eq!((request.objs_ptr, request.count_objs), (at(&objects), 2));
        assert_eq!(request.count_props_ptr, at(&counts));
        assert_eq!(
            (request.props_ptr, request.prop_values_ptr),
            (at(&properties), at(&values))
        );
        assert_eq!(request.reserved, 0);
        // A count for each object; as many pairs as the counts add up to.
        for (objects, counts, properties, values) in [
            (&[40_u32][..], &counts[..], &properties[..], &values[..]),
            (&objects[..], &[1_u32, 1][..], &properties[..], &values[..]),
            (&objects[..], &counts[..], &properties[..], &values[..2]),
            (
                &objects[..],
                &[1, u32::MAX][..],
                &properties[..],
                &values[..],
            ),
        ] {
            assert_eq!(
                atomic_request(0, 0, (objects, counts, properties, values)).err(),
                Some(Errno::INVAL)
            );
        }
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
