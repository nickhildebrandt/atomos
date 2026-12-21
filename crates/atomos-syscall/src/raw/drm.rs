// SPDX-License-Identifier: Apache-2.0
//
// atomos's own, written from the kernel's UAPI headers `drm/drm.h` and
// `drm/drm_mode.h` (Linux 6.12), in place of the drm crate (decision 0112's
// amendment).

//! Kernel mode setting's requests, made through a DRM device's card node:
//! the structures the kernel's UAPI declares them with, laid out as its
//! headers lay them out, and one call each.
//!
//! The structures are the kernel's, not the C library's: glibc declares none
//! of them, so they are declared here, `#[repr(C)]`, field for field and
//! in the headers' order, and `drm`'s tests hold every offset and size to
//! `/usr/include/drm/drm_mode.h` as Debian's `linux-libc-dev` installs it.
//! Every request number is `DRM_IOWR(nr, struct ...)`, computed from the
//! structure's own size, so that a layout and its request cannot disagree.
//!
//! Some requests carry arrays: the structure holds each one's address as a
//! `__u64` and its length as a count beside it. Each such pair is set here
//! from one slice, borrowed for the call -- mutably where the kernel writes
//! it -- and the kernel reads or writes no more elements than the count
//! (SC-7). What it answers in the counts is how many there are, which may
//! be more than it wrote: the safe module reads no element past the slice.

use std::os::fd::{AsRawFd as _, BorrowedFd};

use super::checked;
use crate::Errno;

/// `DRM_IOCTL_BASE`, `'d'`: the type byte of every DRM request.
const BASE: libc::Ioctl = 0x64;

/// `DRM_IOWR(nr, type)`: `_IOWR('d', nr, type)`, a request that reads and
/// writes a structure of `size` bytes.
pub(crate) const fn read_write(number: libc::Ioctl, size: usize) -> libc::Ioctl {
    (3 << 30) | ((size as libc::Ioctl) << 16) | (BASE << 8) | number
}

/// `DRM_IOW(nr, type)`: `_IOW('d', nr, type)`, a request that only hands
/// the kernel a structure of `size` bytes.
pub(crate) const fn write(number: libc::Ioctl, size: usize) -> libc::Ioctl {
    (1 << 30) | ((size as libc::Ioctl) << 16) | (BASE << 8) | number
}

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

/// `struct drm_mode_destroy_dumb`.
#[cfg(test)]
#[repr(C)]
#[derive(Debug, Default)]
pub(crate) struct DestroyDumb {
    pub(crate) handle: u32,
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

/// `ioctl(DRM_IOCTL_MODE_GETRESOURCES)`: the device's CRTCs and connectors,
/// as many as each slice holds; `request` says after it how many of each
/// there are.
pub(crate) fn get_resources(
    card: BorrowedFd<'_>,
    request: &mut CardResources,
    crtcs: &mut [u32],
    connectors: &mut [u32],
) -> Result<(), Errno> {
    *request = CardResources {
        crtc_id_ptr: address_mut(crtcs),
        connector_id_ptr: address_mut(connectors),
        count_crtcs: count(crtcs)?,
        count_connectors: count(connectors)?,
        ..CardResources::default()
    };
    // SAFETY: SC-2; SC-4 -- a `struct drm_mode_card_res`, borrowed for the
    // call; SC-7 -- `GET_RESOURCES` is defined with it, each array address
    // is the slice beside its count, both borrowed mutably for the call, and
    // the kernel writes at most that count of IDs into each, `u32`s of which
    // any bytes are a value; the frame buffers' and encoders' are not asked
    // (count 0, address 0).
    checked(unsafe { libc::ioctl(card.as_raw_fd(), GET_RESOURCES, std::ptr::from_mut(request)) })
        .map(drop)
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
    *request = GetConnector {
        encoders_ptr: address_mut(encoders),
        modes_ptr: address_mut(modes),
        count_modes: count(modes)?,
        count_encoders: count(encoders)?,
        connector_id: connector,
        ..GetConnector::default()
    };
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

/// `ioctl(DRM_IOCTL_MODE_GETPLANERESOURCES)`: the device's planes, as many
/// as `planes` holds; `request` says after it how many there are.
pub(crate) fn get_plane_resources(
    card: BorrowedFd<'_>,
    request: &mut GetPlaneResources,
    planes: &mut [u32],
) -> Result<(), Errno> {
    *request = GetPlaneResources {
        plane_id_ptr: address_mut(planes),
        count_planes: count(planes)?,
    };
    // SAFETY: SC-2; SC-4 -- a `struct drm_mode_get_plane_res`, borrowed for
    // the call; SC-7 -- `GET_PLANE_RESOURCES` is defined with it, and the
    // planes' address is the slice beside its count, borrowed mutably for
    // the call; the kernel writes IDs only where the count holds them all,
    // `u32`s of which any bytes are a value.
    checked(unsafe {
        libc::ioctl(
            card.as_raw_fd(),
            GET_PLANE_RESOURCES,
            std::ptr::from_mut(request),
        )
    })
    .map(drop)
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
    *request = GetPlane {
        plane_id: plane,
        count_format_types: count(formats)?,
        format_type_ptr: address_mut(formats),
        ..GetPlane::default()
    };
    // SAFETY: SC-2; SC-4 -- a `struct drm_mode_get_plane`, borrowed for the
    // call; SC-7 -- `GET_PLANE` is defined with it, and the formats' address
    // is the slice beside its count, borrowed mutably for the call; the
    // kernel copies the formats only where the count holds them all,
    // `u32`s of which any bytes are a value.
    checked(unsafe { libc::ioctl(card.as_raw_fd(), GET_PLANE, std::ptr::from_mut(request)) })
        .map(drop)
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
    if properties.len() != values.len() {
        return Err(Errno::INVAL);
    }
    *request = GetObjectProperties {
        props_ptr: address_mut(properties),
        prop_values_ptr: address_mut(values),
        count_props: count(properties)?,
        obj_id: object,
        obj_type: kind,
    };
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
    *request = GetProperty {
        values_ptr: address_mut(values),
        enum_blob_ptr: address_mut(enums),
        prop_id: property,
        count_values: count(values)?,
        count_enum_blobs: count(enums)?,
        ..GetProperty::default()
    };
    // SAFETY: SC-2; SC-4 -- a `struct drm_mode_get_property`, borrowed for
    // the call; SC-7 -- `GET_PROPERTY` is defined with it, the values'
    // address is a slice of `__u64` and the enumeration's one of `struct
    // drm_mode_property_enum`, each beside its count and borrowed mutably
    // for the call; the kernel copies a list only where its count holds the
    // whole of it, integers and bytes of which any are a value.
    checked(unsafe { libc::ioctl(card.as_raw_fd(), GET_PROPERTY, std::ptr::from_mut(request)) })
        .map(drop)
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
    *request = GetBlob {
        blob_id: blob,
        length: count(data)?,
        data: address_mut(data),
    };
    // SAFETY: SC-2; SC-4 -- a `struct drm_mode_get_blob`, borrowed for the
    // call; SC-7 -- `GET_BLOB` is defined with it, and the data's address is
    // the slice beside its length, borrowed mutably for the call; the kernel
    // copies the blob's bytes only where the length is the blob's exactly,
    // so never past the slice.
    checked(unsafe { libc::ioctl(card.as_raw_fd(), GET_BLOB, std::ptr::from_mut(request)) })
        .map(drop)
}

/// `ioctl(DRM_IOCTL_MODE_CREATEPROPBLOB)` of the bytes of `mode`: a blob a
/// CRTC's `MODE_ID` names, its ID written into `request`.
pub(crate) fn create_mode_blob(
    card: BorrowedFd<'_>,
    mode: &ModeInfo,
    request: &mut CreateBlob,
) -> Result<(), Errno> {
    *request = CreateBlob {
        data: std::ptr::from_ref(mode).expose_provenance() as u64,
        length: u32::try_from(size_of::<ModeInfo>()).map_err(|_| Errno::INVAL)?,
        blob_id: 0,
    };
    // SAFETY: SC-2; SC-4 -- a `struct drm_mode_create_blob`, borrowed for the
    // call and read after it; SC-7 -- `CREATE_BLOB` is defined with it, and
    // its data is `mode`, a `struct drm_mode_modeinfo` borrowed for the call
    // with its own size as the length, which the kernel only reads.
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

/// `ioctl(DRM_IOCTL_MODE_ATOMIC)` with `flags`: each of `objects` given as
/// many of the property and value pairs, in order, as its count in `counts`
/// says.
///
/// The kernel reads as many counts as objects, and as many properties and
/// values as the counts add up to: [`Errno::INVAL`], before any call, where
/// the slices do not agree so.
pub(crate) fn atomic(
    card: BorrowedFd<'_>,
    flags: u32,
    user_data: u64,
    objects: &[u32],
    counts: &[u32],
    properties: &[u32],
    values: &[u64],
) -> Result<(), Errno> {
    let pairs = counts.iter().try_fold(0_usize, |sum, &count| {
        sum.checked_add(usize::try_from(count).ok()?)
    });
    if counts.len() != objects.len()
        || pairs != Some(properties.len())
        || properties.len() != values.len()
    {
        return Err(Errno::INVAL);
    }
    let mut request = Atomic {
        flags,
        count_objs: count(objects)?,
        objs_ptr: address(objects),
        count_props_ptr: address(counts),
        props_ptr: address(properties),
        prop_values_ptr: address(values),
        user_data,
        ..Atomic::default()
    };
    // SAFETY: SC-2; SC-4 -- a `struct drm_mode_atomic`, borrowed for the
    // call; SC-7 -- `ATOMIC` is defined with it; the objects' and the
    // counts' addresses are slices of `count_objs` IDs each, and the
    // properties' and values' slices of as many as the counts add up to, as
    // checked above, all borrowed for the call, which the kernel only reads.
    checked(unsafe { libc::ioctl(card.as_raw_fd(), ATOMIC, &raw mut request) }).map(drop)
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
