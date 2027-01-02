// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! The tests of DRM's calls: their layouts against the kernel's UAPI,
//! their lists, values and events, and each call on vkms in a guest.

use std::collections::BTreeMap;
use std::fs::File;
use std::mem::{offset_of, size_of, size_of_val};
use std::os::unix::net::UnixStream;

use atomos_syscall_process::Errno;
use proptest::prelude::{any, prop, proptest};

use super::{
    ATTEMPTS, Buffer, ConnectorId, CrtcId, CrtcMask, EVENT_HEADER, EVENT_LENGTH_AT, EVENT_TYPE_AT,
    Encoder, EncoderId, FLIP_COMPLETE, Flip, FramebufferId, MICROSECONDS_AT, Mode, Resources,
    SECONDS_AT, SEQUENCE_AT, USER_DATA_AT, VBLANK_EVENT, connector_of, encoder_of, framebuffer_of,
    planar_framebuffer_of, resources,
};
use crate::malformed::{Malformed, Unreadable};
use crate::raw::drm::{
    ADD_FRAMEBUFFER, ATOMIC, Atomic, CLOSE_FRAMEBUFFER, CREATE_BLOB, CREATE_DUMB, CardResources,
    CloseFramebuffer, CreateBlob, CreateDumb, DESTROY_BLOB, DESTROY_DUMB, DestroyBlob, DestroyDumb,
    FramebufferCommand, GET_BLOB, GET_CONNECTOR, GET_ENCODER, GET_OBJECT_PROPERTIES, GET_PLANE,
    GET_PLANE_RESOURCES, GET_PROPERTY, GET_RESOURCES, GetBlob, GetConnector, GetEncoder,
    GetObjectProperties, GetPlane, GetPlaneResources, GetProperty, ModeInfo, PropertyEnum,
    REMOVE_FRAMEBUFFER, SET_CLIENT_CAP, SetClientCap, read_write, write,
};

/// The kernel's UAPI header the structures are declared in, as Debian's
/// `linux-libc-dev` installs it: a test-time dependency of the host,
/// named here because nothing else of the crate needs it.
const HEADER: &str = "/usr/include/drm/drm_mode.h";

/// The header of the events and of the request numbers' macro.
const EVENTS_HEADER: &str = "/usr/include/drm/drm.h";

/// A C header without its comments.
fn uncommented(path: &str) -> String {
    let text = std::fs::read_to_string(path).expect("linux-libc-dev's header");
    let mut kept = String::new();
    let mut rest = text.as_str();
    while let Some(start) = rest.find("/*") {
        kept.push_str(&rest[..start]);
        let end = rest[start..].find("*/").expect("a comment that ends");
        rest = &rest[start + end + 2..];
    }
    kept.push_str(rest);
    kept
}

/// The value a `#define` of `header` gives `name`, its expression as
/// written.
fn defined<'a>(header: &'a str, name: &str) -> &'a str {
    header
        .lines()
        .find_map(|line| {
            line.strip_prefix("#define ")
                .and_then(|rest| rest.trim_start().strip_prefix(name))
                .filter(|value| value.starts_with([' ', '\t']))
        })
        .map_or_else(|| panic!("{name} is not defined"), str::trim)
}

/// The fields of `struct name` in `header`, in order, each with its
/// offset and size as C lays it out -- every member at its natural
/// alignment -- the structure's size and its alignment. The members
/// these structures have are the kernel's fixed-width integers, `char`,
/// arrays of them and structures of the same header.
fn layout(header: &str, name: &str) -> (Vec<(String, usize, usize)>, usize, usize) {
    let opening = format!("struct {name} {{");
    let body = header
        .split_once(&opening)
        .and_then(|(_, rest)| rest.split_once("};"))
        .map_or_else(|| panic!("struct {name} is not declared"), |(body, _)| body);
    let (mut fields, mut offset, mut alignment) = (Vec::new(), 0_usize, 1_usize);
    for declaration in body
        .split(';')
        .map(str::trim)
        .filter(|line| !line.is_empty())
    {
        let (kind, field) = declaration
            .rsplit_once(char::is_whitespace)
            .expect("a type and a name");
        let (field, count) = match field.split_once('[') {
            Some((field, length)) => {
                let length = length.trim_end_matches(']');
                let count = length
                    .parse()
                    .unwrap_or_else(|_| defined(header, length).parse().expect("a length"));
                (field, count)
            }
            None => (field, 1),
        };
        let (size, aligned) = match kind.trim() {
            "__u8" | "char" => (1, 1),
            "__u16" => (2, 2),
            "__u32" | "__s32" => (4, 4),
            "__u64" | "__s64" => (8, 8),
            other => {
                let inner = other
                    .strip_prefix("struct ")
                    .unwrap_or_else(|| panic!("struct {name}: a member of type {other}"));
                let (_, size, aligned) = layout(header, inner);
                (size, aligned)
            }
        };
        offset = offset.next_multiple_of(aligned);
        fields.push((field.to_owned(), offset, size * count));
        offset += size * count;
        alignment = alignment.max(aligned);
    }
    (fields, offset.next_multiple_of(alignment), alignment)
}

/// The fields of a structure of this crate, each by the name the
/// kernel's header gives it, with its offset and size.
macro_rules! fields {
    ($structure:ty { $($name:literal: $field:ident),* $(,)? }) => {{
        let value = <$structure>::default();
        vec![$(($name, offset_of!($structure, $field), size_of_val(&value.$field))),*]
    }};
}

/// Holds a structure of this crate to the kernel's: the same members in
/// the same order at the same offsets and of the same sizes, and the
/// same size whole.
fn holds(header: &str, name: &str, ours: &[(&str, usize, usize)], size: usize) {
    let (theirs, their_size, _) = layout(header, name);
    let ours: Vec<(String, usize, usize)> = ours
        .iter()
        .map(|&(field, offset, length)| (field.to_owned(), offset, length))
        .collect();
    assert_eq!(ours, theirs, "struct {name}");
    assert_eq!(size, their_size, "struct {name}'s size");
}

mod kernel {
    use super::{
        ADD_FRAMEBUFFER, ATOMIC, Atomic, BTreeMap, CLOSE_FRAMEBUFFER, CREATE_BLOB, CREATE_DUMB,
        CardResources, CloseFramebuffer, CreateBlob, CreateDumb, DESTROY_BLOB, DESTROY_DUMB,
        DestroyBlob, DestroyDumb, EVENT_HEADER, EVENT_LENGTH_AT, EVENT_TYPE_AT, EVENTS_HEADER,
        FLIP_COMPLETE, FramebufferCommand, GET_BLOB, GET_CONNECTOR, GET_ENCODER,
        GET_OBJECT_PROPERTIES, GET_PLANE, GET_PLANE_RESOURCES, GET_PROPERTY, GET_RESOURCES,
        GetBlob, GetConnector, GetEncoder, GetObjectProperties, GetPlane, GetPlaneResources,
        GetProperty, HEADER, MICROSECONDS_AT, ModeInfo, PropertyEnum, REMOVE_FRAMEBUFFER,
        SECONDS_AT, SEQUENCE_AT, SET_CLIENT_CAP, SetClientCap, USER_DATA_AT, VBLANK_EVENT, defined,
        holds, layout, offset_of, read_write, size_of, size_of_val, uncommented, write,
    };
    use crate::raw::drm::{CRTC_GET_SEQUENCE, CrtcGetSequence, GET_CAP, GetCap};

    #[test]
    fn a_mode_is_laid_out_as_the_kernel_s_header_lays_it_out() {
        let ours = fields!(ModeInfo {
            "clock": clock,
            "hdisplay": hdisplay,
            "hsync_start": hsync_start,
            "hsync_end": hsync_end,
            "htotal": htotal,
            "hskew": hskew,
            "vdisplay": vdisplay,
            "vsync_start": vsync_start,
            "vsync_end": vsync_end,
            "vtotal": vtotal,
            "vscan": vscan,
            "vrefresh": vrefresh,
            "flags": flags,
            "type": kind,
            "name": name,
        });
        let header = uncommented(HEADER);
        holds(&header, "drm_mode_modeinfo", &ours, size_of::<ModeInfo>());
    }

    #[test]
    fn a_device_s_resources_are_laid_out_as_the_kernel_s_header_lays_them_out() {
        let ours = fields!(CardResources {
            "fb_id_ptr": fb_id_ptr,
            "crtc_id_ptr": crtc_id_ptr,
            "connector_id_ptr": connector_id_ptr,
            "encoder_id_ptr": encoder_id_ptr,
            "count_fbs": count_fbs,
            "count_crtcs": count_crtcs,
            "count_connectors": count_connectors,
            "count_encoders": count_encoders,
            "min_width": min_width,
            "max_width": max_width,
            "min_height": min_height,
            "max_height": max_height,
        });
        let header = uncommented(HEADER);
        holds(
            &header,
            "drm_mode_card_res",
            &ours,
            size_of::<CardResources>(),
        );
    }

    #[test]
    fn an_encoder_is_laid_out_as_the_kernel_s_header_lays_it_out() {
        let ours = fields!(GetEncoder {
            "encoder_id": encoder_id,
            "encoder_type": encoder_type,
            "crtc_id": crtc_id,
            "possible_crtcs": possible_crtcs,
            "possible_clones": possible_clones,
        });
        let header = uncommented(HEADER);
        holds(
            &header,
            "drm_mode_get_encoder",
            &ours,
            size_of::<GetEncoder>(),
        );
    }

    #[test]
    fn a_connector_is_laid_out_as_the_kernel_s_header_lays_it_out() {
        let ours = fields!(GetConnector {
            "encoders_ptr": encoders_ptr,
            "modes_ptr": modes_ptr,
            "props_ptr": props_ptr,
            "prop_values_ptr": prop_values_ptr,
            "count_modes": count_modes,
            "count_props": count_props,
            "count_encoders": count_encoders,
            "encoder_id": encoder_id,
            "connector_id": connector_id,
            "connector_type": connector_type,
            "connector_type_id": connector_type_id,
            "connection": connection,
            "mm_width": mm_width,
            "mm_height": mm_height,
            "subpixel": subpixel,
            "pad": pad,
        });
        let header = uncommented(HEADER);
        holds(
            &header,
            "drm_mode_get_connector",
            &ours,
            size_of::<GetConnector>(),
        );
    }

    #[test]
    fn a_framebuffer_is_laid_out_as_the_kernel_s_header_lays_it_out() {
        let ours = fields!(FramebufferCommand {
            "fb_id": fb_id,
            "width": width,
            "height": height,
            "pixel_format": pixel_format,
            "flags": flags,
            "handles": handles,
            "pitches": pitches,
            "offsets": offsets,
            "modifier": modifier,
        });
        let header = uncommented(HEADER);
        holds(
            &header,
            "drm_mode_fb_cmd2",
            &ours,
            size_of::<FramebufferCommand>(),
        );
    }

    #[test]
    fn a_framebuffer_closed_is_laid_out_as_the_kernel_s_header_lays_it_out() {
        let ours = fields!(CloseFramebuffer {
            "fb_id": fb_id,
            "pad": pad,
        });
        let header = uncommented(HEADER);
        holds(
            &header,
            "drm_mode_closefb",
            &ours,
            size_of::<CloseFramebuffer>(),
        );
    }

    #[test]
    fn the_planes_and_properties_are_laid_out_as_the_kernel_s_headers_lay_them_out() {
        let header = uncommented(HEADER);
        let events = uncommented(EVENTS_HEADER);
        let ours = fields!(SetClientCap {
            "capability": capability,
            "value": value,
        });
        holds(
            &events,
            "drm_set_client_cap",
            &ours,
            size_of::<SetClientCap>(),
        );
        let ours = fields!(GetPlaneResources {
            "plane_id_ptr": plane_id_ptr,
            "count_planes": count_planes,
        });
        holds(
            &header,
            "drm_mode_get_plane_res",
            &ours,
            size_of::<GetPlaneResources>(),
        );
        let ours = fields!(GetPlane {
            "plane_id": plane_id,
            "crtc_id": crtc_id,
            "fb_id": fb_id,
            "possible_crtcs": possible_crtcs,
            "gamma_size": gamma_size,
            "count_format_types": count_format_types,
            "format_type_ptr": format_type_ptr,
        });
        holds(&header, "drm_mode_get_plane", &ours, size_of::<GetPlane>());
        let ours = fields!(GetObjectProperties {
            "props_ptr": props_ptr,
            "prop_values_ptr": prop_values_ptr,
            "count_props": count_props,
            "obj_id": obj_id,
            "obj_type": obj_type,
        });
        holds(
            &header,
            "drm_mode_obj_get_properties",
            &ours,
            size_of::<GetObjectProperties>(),
        );
        let ours = fields!(GetProperty {
            "values_ptr": values_ptr,
            "enum_blob_ptr": enum_blob_ptr,
            "prop_id": prop_id,
            "flags": flags,
            "name": name,
            "count_values": count_values,
            "count_enum_blobs": count_enum_blobs,
        });
        holds(
            &header,
            "drm_mode_get_property",
            &ours,
            size_of::<GetProperty>(),
        );
        let ours = fields!(PropertyEnum {
            "value": value,
            "name": name,
        });
        holds(
            &header,
            "drm_mode_property_enum",
            &ours,
            size_of::<PropertyEnum>(),
        );
    }

    #[test]
    fn the_blobs_and_the_atomic_commit_are_laid_out_as_the_kernel_s_header_lays_them_out() {
        let header = uncommented(HEADER);
        let ours = fields!(GetBlob {
            "blob_id": blob_id,
            "length": length,
            "data": data,
        });
        holds(&header, "drm_mode_get_blob", &ours, size_of::<GetBlob>());
        let ours = fields!(CreateBlob {
            "data": data,
            "length": length,
            "blob_id": blob_id,
        });
        holds(
            &header,
            "drm_mode_create_blob",
            &ours,
            size_of::<CreateBlob>(),
        );
        let ours = fields!(DestroyBlob { "blob_id": blob_id });
        holds(
            &header,
            "drm_mode_destroy_blob",
            &ours,
            size_of::<DestroyBlob>(),
        );
        let ours = fields!(Atomic {
            "flags": flags,
            "count_objs": count_objs,
            "objs_ptr": objs_ptr,
            "count_props_ptr": count_props_ptr,
            "props_ptr": props_ptr,
            "prop_values_ptr": prop_values_ptr,
            "reserved": reserved,
            "user_data": user_data,
        });
        holds(&header, "drm_mode_atomic", &ours, size_of::<Atomic>());
    }

    #[test]
    fn the_tests_dumb_buffers_are_laid_out_as_the_kernel_s_header_lays_them_out() {
        let header = uncommented(HEADER);
        let ours = fields!(CreateDumb {
            "height": height,
            "width": width,
            "bpp": bpp,
            "flags": flags,
            "handle": handle,
            "pitch": pitch,
            "size": size,
        });
        holds(
            &header,
            "drm_mode_create_dumb",
            &ours,
            size_of::<CreateDumb>(),
        );
        let ours = fields!(DestroyDumb { "handle": handle });
        holds(
            &header,
            "drm_mode_destroy_dumb",
            &ours,
            size_of::<DestroyDumb>(),
        );
    }

    #[test]
    fn a_capability_and_a_crtc_s_blank_are_laid_out_as_the_kernel_s_header_lays_them_out() {
        let header = uncommented(EVENTS_HEADER);
        let ours = fields!(GetCap {
            "capability": capability,
            "value": value,
        });
        holds(&header, "drm_get_cap", &ours, size_of::<GetCap>());
        let ours = fields!(CrtcGetSequence {
            "crtc_id": crtc_id,
            "active": active,
            "sequence": sequence,
            "sequence_ns": sequence_ns,
        });
        holds(
            &header,
            "drm_crtc_get_sequence",
            &ours,
            size_of::<CrtcGetSequence>(),
        );
        assert_eq!(
            defined(&header, "DRM_IOCTL_GET_CAP").trim(),
            "DRM_IOWR(0x0c, struct drm_get_cap)"
        );
        let size = layout(&header, "drm_get_cap").1;
        assert_eq!(GET_CAP, read_write(0x0c, size));
        assert_eq!(
            defined(&header, "DRM_IOCTL_CRTC_GET_SEQUENCE").trim(),
            "DRM_IOWR(0x3b, struct drm_crtc_get_sequence)"
        );
        let size = layout(&header, "drm_crtc_get_sequence").1;
        assert_eq!(
            CRTC_GET_SEQUENCE,
            (3 << 30) | ((size as u64) << 16) | (0x64 << 8) | 0x3b
        );
        // The capabilities asked, by the numbers the header defines.
        for (name, capability) in [
            (
                "DRM_CAP_CURSOR_WIDTH",
                super::super::Capability::CursorWidth,
            ),
            (
                "DRM_CAP_CURSOR_HEIGHT",
                super::super::Capability::CursorHeight,
            ),
        ] {
            let defined = defined(&header, name);
            let number = defined.trim().trim_start_matches("0x");
            assert_eq!(
                u64::from_str_radix(number, 16).ok(),
                Some(capability.number()),
                "{name}"
            );
        }
    }

    #[test]
    fn every_request_is_the_number_the_kernel_s_header_defines() {
        let header = uncommented(EVENTS_HEADER);
        let structures = uncommented(HEADER);
        // `_IOWR(DRM_IOCTL_BASE, nr, type)`: read and write, the size,
        // the type 'd', the number.
        assert_eq!(defined(&header, "DRM_IOCTL_BASE"), "'d'");
        let requests = [
            ("DRM_IOCTL_SET_CLIENT_CAP", SET_CLIENT_CAP),
            ("DRM_IOCTL_MODE_GETRESOURCES", GET_RESOURCES),
            ("DRM_IOCTL_MODE_GETENCODER", GET_ENCODER),
            ("DRM_IOCTL_MODE_GETCONNECTOR", GET_CONNECTOR),
            ("DRM_IOCTL_MODE_GETPROPERTY", GET_PROPERTY),
            ("DRM_IOCTL_MODE_GETPROPBLOB", GET_BLOB),
            ("DRM_IOCTL_MODE_RMFB", REMOVE_FRAMEBUFFER),
            ("DRM_IOCTL_MODE_GETPLANERESOURCES", GET_PLANE_RESOURCES),
            ("DRM_IOCTL_MODE_GETPLANE", GET_PLANE),
            ("DRM_IOCTL_MODE_ADDFB2", ADD_FRAMEBUFFER),
            ("DRM_IOCTL_MODE_OBJ_GETPROPERTIES", GET_OBJECT_PROPERTIES),
            ("DRM_IOCTL_MODE_ATOMIC", ATOMIC),
            ("DRM_IOCTL_MODE_CREATEPROPBLOB", CREATE_BLOB),
            ("DRM_IOCTL_MODE_DESTROYPROPBLOB", DESTROY_BLOB),
            ("DRM_IOCTL_MODE_CLOSEFB", CLOSE_FRAMEBUFFER),
            ("DRM_IOCTL_MODE_CREATE_DUMB", CREATE_DUMB),
            ("DRM_IOCTL_MODE_DESTROY_DUMB", DESTROY_DUMB),
        ];
        for (name, ours) in requests {
            let definition = defined(&header, name);
            // `DRM_IOW` hands the kernel the structure, `DRM_IOWR` takes
            // it back too: the direction's two bits.
            let (direction, rest) = definition
                .strip_prefix("DRM_IOWR(")
                .map(|rest| (3_u64, rest))
                .or_else(|| definition.strip_prefix("DRM_IOW(").map(|rest| (1, rest)))
                .unwrap_or_else(|| panic!("{name} is no DRM_IOWR or DRM_IOW"));
            let (number, kind) = rest
                .strip_suffix(')')
                .and_then(|rest| rest.split_once(','))
                .unwrap_or_else(|| panic!("{name}'s arguments"));
            let number = u64::from_str_radix(number.trim().trim_start_matches("0x"), 16)
                .expect("a number in hexadecimal");
            let size = match kind.trim() {
                "unsigned int" => 4,
                "struct drm_set_client_cap" => super::layout(&header, "drm_set_client_cap").1,
                structure => {
                    let structure = structure.strip_prefix("struct ").expect("a structure");
                    super::layout(&structures, structure).1
                }
            };
            let theirs = (direction << 30) | ((size as u64) << 16) | (0x64 << 8) | number;
            assert_eq!(ours, theirs, "{name}");
            let number = u8::try_from(number).expect("a request's number is a byte");
            let made = if direction == 3 {
                read_write(number, size)
            } else {
                write(number, size)
            };
            assert_eq!(made, theirs, "{name}, made at run time");
        }
    }

    #[test]
    fn every_constant_is_the_kernel_s() {
        let header = uncommented(HEADER);
        let events = uncommented(EVENTS_HEADER);
        assert_eq!(defined(&header, "DRM_MODE_TYPE_PREFERRED"), "(1<<3)");
        assert_eq!(crate::drm::TYPE_PREFERRED, 1 << 3);
        assert_eq!(defined(&header, "DRM_MODE_FLAG_INTERLACE"), "(1<<4)");
        assert_eq!(crate::drm::FLAG_INTERLACE, 1 << 4);
        assert_eq!(defined(&header, "DRM_MODE_FLAG_DBLSCAN"), "(1<<5)");
        assert_eq!(crate::drm::FLAG_DOUBLE_SCAN, 1 << 5);
        assert_eq!(defined(&header, "DRM_MODE_PAGE_FLIP_EVENT"), "0x01");
        assert_eq!(crate::drm::PAGE_FLIP_EVENT, 0x01);
        assert_eq!(defined(&events, "DRM_EVENT_FLIP_COMPLETE"), "0x02");
        assert_eq!(FLIP_COMPLETE, 0x02);
        assert_eq!(defined(&header, "DRM_MODE_ATOMIC_TEST_ONLY"), "0x0100");
        assert_eq!(crate::drm::ATOMIC_TEST_ONLY, 0x0100);
        assert_eq!(defined(&header, "DRM_MODE_ATOMIC_NONBLOCK"), "0x0200");
        assert_eq!(crate::drm::ATOMIC_NONBLOCK, 0x0200);
        assert_eq!(defined(&header, "DRM_MODE_ATOMIC_ALLOW_MODESET"), "0x0400");
        assert_eq!(crate::drm::ATOMIC_ALLOW_MODESET, 0x0400);
        assert_eq!(defined(&header, "DRM_MODE_OBJECT_CRTC"), "0xcccccccc");
        assert_eq!(crate::drm::OBJECT_CRTC, 0xcccc_cccc);
        assert_eq!(defined(&header, "DRM_MODE_OBJECT_CONNECTOR"), "0xc0c0c0c0");
        assert_eq!(crate::drm::OBJECT_CONNECTOR, 0xc0c0_c0c0);
        assert_eq!(defined(&header, "DRM_MODE_OBJECT_PLANE"), "0xeeeeeeee");
        assert_eq!(crate::drm::OBJECT_PLANE, 0xeeee_eeee);
        // The client capabilities, by their numbers.
        for (name, capability) in [
            (
                "DRM_CLIENT_CAP_UNIVERSAL_PLANES",
                crate::drm::ClientCapability::UniversalPlanes,
            ),
            (
                "DRM_CLIENT_CAP_ATOMIC",
                crate::drm::ClientCapability::Atomic,
            ),
            (
                "DRM_CLIENT_CAP_CURSOR_PLANE_HOTSPOT",
                crate::drm::ClientCapability::CursorPlaneHotspot,
            ),
        ] {
            assert_eq!(
                defined(&events, name),
                capability.number().to_string(),
                "{name}"
            );
        }
        // Every connector's kind by the kernel's number, and the word
        // the kernel's `drm_connector_enum_list` names it by.
        for (number, name, word) in [
            (0, "Unknown", "Unknown"),
            (1, "VGA", "VGA"),
            (2, "DVII", "DVI-I"),
            (3, "DVID", "DVI-D"),
            (4, "DVIA", "DVI-A"),
            (5, "Composite", "Composite"),
            (6, "SVIDEO", "SVIDEO"),
            (7, "LVDS", "LVDS"),
            (8, "Component", "Component"),
            (9, "9PinDIN", "DIN"),
            (10, "DisplayPort", "DP"),
            (11, "HDMIA", "HDMI-A"),
            (12, "HDMIB", "HDMI-B"),
            (13, "TV", "TV"),
            (14, "eDP", "eDP"),
            (15, "VIRTUAL", "Virtual"),
            (16, "DSI", "DSI"),
            (17, "DPI", "DPI"),
            (18, "WRITEBACK", "Writeback"),
            (19, "SPI", "SPI"),
            (20, "USB", "USB"),
        ] {
            let defined_as = defined(&header, &format!("DRM_MODE_CONNECTOR_{name}"));
            assert_eq!(defined_as, number.to_string(), "{name}");
            assert_eq!(crate::drm::ConnectorKind::of(number).word(), word, "{name}");
        }
        assert_eq!(
            crate::drm::ConnectorKind::of(21),
            crate::drm::ConnectorKind::Unknown
        );
    }

    #[test]
    fn the_events_are_read_at_the_kernel_s_offsets() {
        // `Flip::read` reads `struct drm_event` and `struct
        // drm_event_vblank` by their offsets: the type at 0, the length
        // at 4, the commit's number at 8, the seconds at 16, the
        // microseconds at 20, the sequence at 24 and the CRTC at 28, of
        // 32 bytes.
        let events = uncommented(EVENTS_HEADER);
        let offsets = |name| {
            let (fields, size, _) = layout(&events, name);
            let offsets = fields.into_iter().map(|(field, offset, _)| (field, offset));
            (offsets.collect::<BTreeMap<_, _>>(), size)
        };
        let (header, size) = offsets("drm_event");
        assert_eq!(
            (header["type"], header["length"], size),
            (EVENT_TYPE_AT, EVENT_LENGTH_AT, EVENT_HEADER)
        );
        let (flip, size) = offsets("drm_event_vblank");
        assert_eq!(
            (
                flip["base"],
                flip["user_data"],
                flip["tv_sec"],
                flip["tv_usec"],
                flip["sequence"],
                flip["crtc_id"],
                size
            ),
            (
                0,
                USER_DATA_AT,
                SECONDS_AT,
                MICROSECONDS_AT,
                SEQUENCE_AT,
                28,
                VBLANK_EVENT
            )
        );
    }
}

/// A device's lists as the kernel answers `DRM_IOCTL_MODE_GETRESOURCES`
/// and `DRM_IOCTL_MODE_GETCONNECTOR`, and as they change between two
/// askings: `lists[n]` is what the `n`th asking finds, its last for
/// every later one.
struct Device<T> {
    lists: Vec<(Vec<T>, Vec<u32>)>,
    asked: usize,
}

impl<T: Clone> Device<T> {
    fn new(lists: Vec<(Vec<T>, Vec<u32>)>) -> Self {
        Self { lists, asked: 0 }
    }

    /// The lists the next asking finds.
    fn next(&mut self) -> (Vec<T>, Vec<u32>) {
        let found = self.lists[self.asked.min(self.lists.len() - 1)].clone();
        self.asked += 1;
        found
    }

    /// `drm_mode_getresources`: as many of each list as the room for it
    /// holds, and how many there are.
    fn resources(&mut self, first: &mut [T], second: &mut [u32]) -> (u32, u32) {
        let (firsts, seconds) = self.next();
        for (room, value) in first.iter_mut().zip(&firsts) {
            *room = value.clone();
        }
        for (room, value) in second.iter_mut().zip(&seconds) {
            *room = *value;
        }
        (length(&firsts), length(&seconds))
    }

    /// `drm_mode_getconnector`: each list whole where its room holds
    /// it, nothing of it otherwise, and how many there are.
    fn connector(&mut self, first: &mut [T], second: &mut [u32]) -> (u32, u32) {
        let (firsts, seconds) = self.next();
        if first.len() >= firsts.len() {
            first[..firsts.len()].clone_from_slice(&firsts);
        }
        if second.len() >= seconds.len() {
            second[..seconds.len()].copy_from_slice(&seconds);
        }
        (length(&firsts), length(&seconds))
    }
}

/// A list's length as the kernel's `__u32` count says it.
fn length<T>(list: &[T]) -> u32 {
    u32::try_from(list.len()).expect("a short list")
}

/// A mode of `width` by `height`, its type and flags as given.
fn mode(width: u16, height: u16, kind: u32, flags: u32) -> ModeInfo {
    ModeInfo {
        clock: 148_500,
        hdisplay: width,
        htotal: 2200,
        vdisplay: height,
        vtotal: 1125,
        vscan: 0,
        kind,
        flags,
        ..ModeInfo::default()
    }
}

mod lists {
    use super::{
        ATTEMPTS, Buffer, CardResources, ConnectorId, CrtcId, CrtcMask, Device, EncoderId, Errno,
        FramebufferCommand, FramebufferId, GetConnector, GetEncoder, Mode, ModeInfo, connector_of,
        encoder_of, framebuffer_of, mode, planar_framebuffer_of, resources,
    };
    use crate::drm::{BufferPlane, IMPLICIT_MODIFIER, PlanarBuffer};

    /// The device's resources as `drm_mode_getresources` answers.
    fn asked(
        device: &mut Device<u32>,
    ) -> impl FnMut(&mut CardResources, &mut [u32], &mut [u32]) -> Result<(), Errno> + '_ {
        |answer, crtcs, connectors| {
            let (crtc_count, connector_count) = device.resources(crtcs, connectors);
            answer.count_crtcs = crtc_count;
            answer.count_connectors = connector_count;
            Ok(())
        }
    }

    /// The device's connector as `drm_mode_getconnector` answers, with a
    /// display on it, the room it was given for its modes kept in
    /// `rooms`.
    fn probed<'a>(
        device: &'a mut Device<ModeInfo>,
        rooms: &'a mut Vec<usize>,
    ) -> impl FnMut(&mut GetConnector, &mut [ModeInfo], &mut [u32]) -> Result<(), Errno> + 'a {
        |answer, modes, encoders| {
            rooms.push(modes.len());
            let (mode_count, encoder_count) = device.connector(modes, encoders);
            answer.count_modes = mode_count;
            answer.count_encoders = encoder_count;
            answer.connection = 1;
            Ok(())
        }
    }

    #[test]
    fn a_device_s_lists_are_asked_for_their_length_then_read_whole() {
        let mut device = Device::new(vec![(vec![31, 32], vec![40, 41, 42])]);
        let found = resources(asked(&mut device)).expect("the lists");
        assert_eq!(found.crtcs, [CrtcId(31), CrtcId(32)]);
        assert_eq!(
            found.connectors(),
            [ConnectorId(40), ConnectorId(41), ConnectorId(42)]
        );
        // One asking for the lengths, one for the lists.
        assert_eq!(device.asked, 2);
    }

    #[test]
    fn a_device_without_lists_is_asked_once() {
        let mut device = Device::<u32>::new(vec![(vec![], vec![])]);
        let found = resources(asked(&mut device)).expect("the lists");
        assert!(found.crtcs.is_empty() && found.connectors().is_empty());
        assert_eq!(device.asked, 1);
    }

    #[test]
    fn a_list_that_grew_between_two_askings_is_asked_again() {
        // A display plugged in after the lengths were said: the second
        // asking has no room for the third connector, the third has.
        let mut device = Device::new(vec![
            (vec![31], vec![40, 41]),
            (vec![31], vec![40, 41, 42]),
            (vec![31], vec![40, 41, 42]),
        ]);
        let found = resources(asked(&mut device)).expect("the lists");
        assert_eq!(found.connectors().len(), 3);
        assert_eq!(device.asked, 3);
    }

    #[test]
    fn a_list_that_shrank_between_two_askings_is_what_the_last_said() {
        let mut device = Device::new(vec![(vec![31, 32], vec![40, 41]), (vec![31], vec![40])]);
        let found = resources(asked(&mut device)).expect("the lists");
        assert_eq!(found.crtcs, [CrtcId(31)]);
        assert_eq!(found.connectors(), [ConnectorId(40)]);
    }

    #[test]
    fn lists_that_never_settle_are_given_up_as_again() {
        let mut grown = 0;
        let given_up = resources(|answer, _, connectors| {
            grown += 1;
            answer.count_connectors = u32::try_from(connectors.len() + 1).expect("small");
            Ok(())
        });
        assert_eq!(given_up, Err(Errno::AGAIN));
        assert_eq!(grown, ATTEMPTS);
        let mut grown = 0;
        let given_up = connector_of(|answer, modes, _| {
            grown += 1;
            answer.count_modes = u32::try_from(modes.len() + 1).expect("small");
            answer.connection = 1;
            Ok(())
        });
        assert_eq!(given_up, Err(Errno::AGAIN));
        assert_eq!(grown, ATTEMPTS);
    }

    #[test]
    fn what_the_kernel_refuses_is_handed_on() {
        assert_eq!(resources(|_, _, _| Err(Errno::NOTTY)), Err(Errno::NOTTY));
        assert_eq!(connector_of(|_, _, _| Err(Errno::NOENT)), Err(Errno::NOENT));
        assert_eq!(
            encoder_of(EncoderId(1), |_| Err(Errno::NOENT)),
            Err(Errno::NOENT)
        );
        let buffer = Buffer {
            handle: 1,
            width: 64,
            height: 64,
            format: u32::from_le_bytes(*b"XR24"),
            pitch: 256,
        };
        assert_eq!(
            framebuffer_of(&buffer, |_| Err(Errno::NOENT)),
            Err(Errno::NOENT)
        );
    }

    #[test]
    fn a_request_that_waits_on_nothing_interruptible_hands_eintr_on() {
        // None of the four waits interruptibly in Linux 6.12, so an
        // EINTR is no signal's, and is not hidden by asking again.
        assert_eq!(resources(|_, _, _| Err(Errno::INTR)), Err(Errno::INTR));
        assert_eq!(connector_of(|_, _, _| Err(Errno::INTR)), Err(Errno::INTR));
        assert_eq!(
            encoder_of(EncoderId(1), |_| Err(Errno::INTR)),
            Err(Errno::INTR)
        );
        let buffer = Buffer {
            handle: 1,
            width: 64,
            height: 64,
            format: u32::from_le_bytes(*b"XR24"),
            pitch: 256,
        };
        assert_eq!(
            framebuffer_of(&buffer, |_| Err(Errno::INTR)),
            Err(Errno::INTR)
        );
    }

    #[test]
    fn a_connector_is_probed_with_no_room_then_read_whole() {
        let modes = vec![mode(1920, 1080, 1 << 3, 0), mode(1280, 720, 0, 0)];
        let mut device = Device::new(vec![(modes.clone(), vec![50])]);
        let mut rooms = Vec::new();
        let found = connector_of(probed(&mut device, &mut rooms)).expect("the connector");
        // The first asking has no room for a mode: the kernel's probe.
        assert_eq!(rooms, [0, 2]);
        assert!(found.is_connected());
        assert_eq!(found.modes(), [Mode(modes[0]), Mode(modes[1])]);
        assert_eq!(found.encoders(), [EncoderId(50)]);
    }

    #[test]
    fn a_connector_without_modes_is_probed_once() {
        // A connector with no display has no modes but its encoders:
        // the second asking, for the encoders, gives room for a mode, so
        // that the kernel does not probe again.
        let mut device = Device::new(vec![(vec![], vec![50])]);
        let mut rooms = Vec::new();
        let found = connector_of(probed(&mut device, &mut rooms)).expect("the connector");
        assert_eq!(rooms, [0, 1]);
        assert_eq!(found.modes(), []);
        assert_eq!(found.encoders(), [EncoderId(50)]);
    }

    #[test]
    fn a_connector_whose_modes_shrank_is_what_the_last_asking_said() {
        let three = vec![
            mode(1920, 1080, 0, 0),
            mode(1280, 720, 0, 0),
            mode(640, 480, 0, 0),
        ];
        let two = three[..2].to_vec();
        let mut device = Device::new(vec![(three, vec![50]), (two.clone(), vec![50])]);
        let mut rooms = Vec::new();
        let found = connector_of(probed(&mut device, &mut rooms)).expect("the connector");
        assert_eq!(rooms, [0, 3]);
        let read: Vec<Mode> = two.into_iter().map(Mode).collect();
        assert_eq!(found.modes(), read);
    }

    #[test]
    fn a_connector_whose_modes_grew_is_asked_until_they_fit() {
        // The kernel copies a connector's list only where the room
        // holds all of it: a third mode found by another's probe leaves
        // the second asking's room unwritten.
        let two = vec![mode(1920, 1080, 0, 0), mode(1280, 720, 0, 0)];
        let mut three = two.clone();
        three.push(mode(640, 480, 0, 0));
        let mut device = Device::new(vec![
            (two, vec![50]),
            (three.clone(), vec![50]),
            (three.clone(), vec![50]),
        ]);
        let mut rooms = Vec::new();
        let found = connector_of(probed(&mut device, &mut rooms)).expect("the connector");
        let read: Vec<Mode> = three.into_iter().map(Mode).collect();
        assert_eq!(found.modes(), read);
        assert_eq!(rooms, [0, 2, 3]);
    }

    #[test]
    fn a_connector_is_connected_only_where_the_kernel_says_so() {
        // connector_status_connected, _disconnected, _unknown.
        for (connection, connected) in [(1, true), (2, false), (3, false), (0, false)] {
            let found = connector_of(|answer, _, _| {
                answer.connection = connection;
                Ok(())
            })
            .expect("the connector");
            assert_eq!(found.is_connected(), connected, "{connection}");
        }
    }

    #[test]
    fn an_encoder_is_asked_by_its_id_and_says_the_crtcs_the_kernel_says() {
        let mut asked = Vec::new();
        for (id, crtcs) in [(50, 0b11), (51, 0b10)] {
            let encoder = encoder_of(EncoderId(id), |request: &mut GetEncoder| {
                asked.push(request.encoder_id);
                request.possible_crtcs = crtcs;
                Ok(())
            })
            .expect("the encoder");
            assert_eq!(encoder.possible_crtcs(), CrtcMask(crtcs));
        }
        assert_eq!(
            encoder_of(EncoderId(52), |_| Err(Errno::NOENT)),
            Err(Errno::NOENT)
        );
        assert_eq!(asked, [50, 51]);
    }

    #[test]
    fn a_framebuffer_is_asked_of_one_plane_in_the_buffer_s_own_format_and_layout() {
        let buffer = Buffer {
            handle: 7,
            width: 1920,
            height: 1080,
            format: u32::from_le_bytes(*b"XR24"),
            pitch: 7680,
        };
        let made = framebuffer_of(&buffer, |request: &mut FramebufferCommand| {
            assert_eq!((request.width, request.height), (1920, 1080));
            assert_eq!(request.pixel_format, u32::from_le_bytes(*b"XR24"));
            assert_eq!(request.handles, [7, 0, 0, 0]);
            assert_eq!(request.pitches, [7680, 0, 0, 0]);
            assert_eq!(request.offsets, [0; 4]);
            // No DRM_MODE_FB_MODIFIERS: the buffer object's own layout.
            assert_eq!((request.flags, request.modifier), (0, [0; 4]));
            request.fb_id = 88;
            Ok(())
        });
        assert_eq!(made, Ok(FramebufferId(88)));
    }

    /// Technique: equivalence partitions of a buffer's planes -- none,
    /// one to four, five -- and of its modifier, named or implicit.
    /// Oracle: `struct drm_mode_fb_cmd2` as the kernel reads it: each
    /// plane in its place, the modifier with `DRM_MODE_FB_MODIFIERS` for
    /// each plane, or neither for the implicit layout.
    #[test]
    fn a_framebuffer_of_planes_names_each_plane_and_their_modifier() {
        // NV12 of an Intel GPU's Y tiling: two planes in one buffer.
        let nv12 = PlanarBuffer {
            width: 1920,
            height: 1080,
            format: u32::from_le_bytes(*b"NV12"),
            modifier: 0x0100_0000_0000_0002,
            planes: vec![
                BufferPlane {
                    handle: 4,
                    pitch: 2048,
                    offset: 0,
                },
                BufferPlane {
                    handle: 4,
                    pitch: 2048,
                    offset: 2048 * 1088,
                },
            ],
        };
        let made = planar_framebuffer_of(&nv12, |request: &mut FramebufferCommand| {
            assert_eq!((request.width, request.height), (1920, 1080));
            assert_eq!(request.pixel_format, u32::from_le_bytes(*b"NV12"));
            assert_eq!(request.handles, [4, 4, 0, 0]);
            assert_eq!(request.pitches, [2048, 2048, 0, 0]);
            assert_eq!(request.offsets, [0, 2048 * 1088, 0, 0]);
            assert_eq!(request.flags, 1 << 1, "DRM_MODE_FB_MODIFIERS");
            assert_eq!(
                request.modifier,
                [0x0100_0000_0000_0002, 0x0100_0000_0000_0002, 0, 0]
            );
            request.fb_id = 89;
            Ok(())
        });
        assert_eq!(made, Ok(FramebufferId(89)));
        // The implicit layout: no flag and no modifier, as a buffer of
        // the device's own.
        let implicit = PlanarBuffer {
            modifier: IMPLICIT_MODIFIER,
            ..nv12.clone()
        };
        let made = planar_framebuffer_of(&implicit, |request: &mut FramebufferCommand| {
            assert_eq!((request.flags, request.modifier), (0, [0; 4]));
            assert_eq!(request.handles, [4, 4, 0, 0]);
            Ok(())
        });
        assert_eq!(made, Ok(FramebufferId(0)));
        // Four planes fit; none and five are refused before the kernel.
        let plane = nv12.planes[0];
        for (count, answer) in [
            (0, Err(Errno::INVAL)),
            (4, Ok(FramebufferId(0))),
            (5, Err(Errno::INVAL)),
        ] {
            let buffer = PlanarBuffer {
                planes: vec![plane; count],
                ..nv12.clone()
            };
            let mut asked = false;
            let made = planar_framebuffer_of(&buffer, |_| {
                asked = true;
                Ok(())
            });
            assert_eq!(made, answer, "{count} plane(s)");
            assert_eq!(asked, answer.is_ok(), "{count} plane(s)");
        }
        // The kernel's refusal is the caller's.
        assert_eq!(
            planar_framebuffer_of(&nv12, |_| Err(Errno::INVAL)),
            Err(Errno::INVAL)
        );
    }

    #[test]
    fn the_implicit_modifier_is_the_kernel_s_drm_format_mod_invalid() {
        // `fourcc_mod_code(NONE, DRM_FORMAT_RESERVED)`: vendor 0, the
        // 56 bits of the reserved value all set.
        assert_eq!(IMPLICIT_MODIFIER, (1 << 56) - 1);
    }
}

mod values {
    use super::{
        CrtcId, CrtcMask, Encoder, FramebufferId, Mode, ModeInfo, Resources, connector_of, mode,
    };
    use crate::drm::{BlobId, ConnectorId, ConnectorKind};

    #[test]
    fn a_mode_says_what_the_kernel_listed() {
        let preferred = Mode(mode(1920, 1080, 1 << 3, 0));
        assert_eq!(preferred.size(), (1920, 1080));
        assert_eq!(preferred.clock_khz(), 148_500);
        assert_eq!((preferred.htotal(), preferred.vtotal()), (2200, 1125));
        assert_eq!(preferred.vscan(), 0);
        assert!(preferred.is_preferred());
        assert!(!preferred.is_interlaced() && !preferred.is_double_scan());
        // DRM_MODE_TYPE_DRIVER alone, and the flags of an interlaced
        // mode scanned twice, beside a sync polarity.
        let other = Mode(mode(720, 576, 1 << 6, (1 << 4) | (1 << 5) | 1));
        assert!(!other.is_preferred());
        assert!(other.is_interlaced() && other.is_double_scan());
        // A mode whose lines are each scanned more than once says how
        // often.
        let scanned = Mode(ModeInfo {
            vscan: 2,
            ..mode(640, 480, 0, 0)
        });
        assert_eq!(scanned.vscan(), 2);
    }

    #[test]
    fn an_encoder_s_possible_crtcs_are_the_device_s_by_their_bits() {
        let crtcs: Vec<CrtcId> = (100..140).map(CrtcId).collect();
        let resources = Resources::new(crtcs.clone(), vec![ConnectorId(7)]);
        assert_eq!(resources.connectors(), [ConnectorId(7)]);
        let encoder = Encoder {
            possible_crtcs: CrtcMask(0b1010 | (1 << 31)),
        };
        let possible: Vec<CrtcId> = resources.crtcs_in(encoder.possible_crtcs()).collect();
        // Bit n is the nth CRTC; none past the 32nd is any mask's.
        assert_eq!(possible, [crtcs[1], crtcs[3], crtcs[31]]);
        assert_eq!(resources.crtcs(), crtcs);
        let none = Encoder {
            possible_crtcs: CrtcMask(0),
        };
        assert_eq!(resources.crtcs_in(none.possible_crtcs()).count(), 0);
    }

    #[test]
    fn a_blob_is_named_by_a_property_s_value_but_for_nought() {
        assert_eq!(BlobId::of(0), None);
        assert_eq!(BlobId::of(41), Some(BlobId(41)));
        assert_eq!(BlobId::of(1 << 32), None);
        assert_eq!(BlobId(41).value(), 41);
        assert_eq!(CrtcId(61).value(), 61);
        assert_eq!(FramebufferId(90).value(), 90);
    }

    #[test]
    fn a_connector_is_named_by_its_kind_and_number_and_says_its_display_s_size() {
        let found = connector_of(|answer, _, _| {
            answer.connector_type = 14;
            answer.connector_type_id = 1;
            answer.mm_width = 309;
            answer.mm_height = 174;
            answer.connection = 1;
            Ok(())
        })
        .expect("the connector");
        assert_eq!(found.name(), "eDP-1");
        assert_eq!(found.kind(), ConnectorKind::EmbeddedDisplayPort);
        assert_eq!(found.size_millimetres(), (309, 174));
        let kinds = [
            (ConnectorKind::EmbeddedDisplayPort, true),
            (ConnectorKind::Lvds, true),
            (ConnectorKind::Dsi, true),
            (ConnectorKind::HdmiA, false),
            (ConnectorKind::DisplayPort, false),
            (ConnectorKind::Virtual, false),
        ];
        for (kind, built_in) in kinds {
            assert_eq!(kind.is_built_in(), built_in, "{kind:?}");
        }
    }
}

/// The bytes of a `struct drm_event` of `kind`, `length` long, whose
/// body holds a flip's fields where it is long enough.
fn event(kind: u32, length: u32, seconds: u32, microseconds: u32, crtc: u32) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend(kind.to_ne_bytes());
    bytes.extend(length.to_ne_bytes());
    bytes.extend(0xfeed_u64.to_ne_bytes());
    bytes.extend(seconds.to_ne_bytes());
    bytes.extend(microseconds.to_ne_bytes());
    bytes.extend(7_u32.to_ne_bytes());
    bytes.extend(crtc.to_ne_bytes());
    bytes.resize(usize::try_from(length).expect("small"), 0);
    bytes
}

mod events {
    use super::{EVENT_HEADER, FLIP_COMPLETE, Flip, Malformed, event};

    #[test]
    fn a_flip_s_event_says_its_time_its_sequence_and_its_commit_s_number() {
        let mut bytes = event(FLIP_COMPLETE, 32, 12, 345_678, 61);
        bytes[24..28].copy_from_slice(&0x0102_0304_u32.to_ne_bytes());
        let flips = Flip::read(&bytes).expect("a flip");
        assert_eq!(flips.len(), 1);
        assert_eq!(flips[0].time_us(), 12_345_678);
        assert_eq!(flips[0].sequence(), 0x0102_0304);
        assert_eq!(flips[0].number(), 0xfeed);
        // All 64 bits of the number come back.
        let mut wide = bytes.clone();
        wide[8..16].copy_from_slice(&u64::MAX.to_ne_bytes());
        let flips = Flip::read(&wide).expect("a flip");
        assert_eq!(flips[0].number(), u64::MAX);
    }

    #[test]
    fn events_of_other_types_are_passed_over() {
        // A vertical blank's event (DRM_EVENT_VBLANK), a CRTC
        // sequence's (DRM_EVENT_CRTC_SEQUENCE) and a driver's own,
        // longer one, among two flips, the first without its CRTC.
        let mut bytes = event(0x01, 32, 1, 0, 61);
        bytes.extend(event(FLIP_COMPLETE, 32, 2, 0, 0));
        bytes.extend(event(0x03, 32, 3, 0, 61));
        bytes.extend(event(0x8000_0000, 48, 4, 0, 61));
        bytes.extend(event(FLIP_COMPLETE, 40, 5, 6, 62));
        let flips = Flip::read(&bytes).expect("the flips");
        let read: Vec<i64> = flips.iter().map(Flip::time_us).collect();
        assert_eq!(read, [2_000_000, 5_000_006]);
    }

    #[test]
    fn an_event_of_its_header_alone_is_passed_over() {
        // A driver's event may have no body: eight bytes, the shortest
        // length an event has.
        let mut bytes = event(0x8000_0001, 8, 0, 0, 0);
        bytes.extend(event(FLIP_COMPLETE, 32, 1, 2, 61));
        let flips = Flip::read(&bytes).expect("a flip after it");
        assert_eq!(flips.len(), 1);
        assert_eq!(flips[0].time_us(), 1_000_002);
    }

    #[test]
    fn no_bytes_are_no_flips() {
        assert_eq!(Flip::read(&[]), Ok(Vec::new()));
    }

    /// Technique: partition (a header cut, an event cut, a flip
    /// shorter than its structure, bytes after the last event) and
    /// boundary (every length a flip's event is cut to; the lengths
    /// under the header's). Oracle: specification -- the kernel's
    /// include/uapi/drm/drm.h: `struct drm_event` of 8 bytes says the
    /// length of the whole event, and a `DRM_EVENT_FLIP_COMPLETE`
    /// event is a `struct drm_event_vblank` of 32.
    #[test]
    fn an_event_cut_short_or_of_a_length_that_is_none_is_refused() {
        let whole = event(FLIP_COMPLETE, 32, 1, 0, 61);
        for cut in 1..whole.len() {
            let expected = if cut < EVENT_HEADER {
                Malformed::Header {
                    at: 0,
                    header: EVENT_HEADER,
                    left: cut,
                }
            } else {
                Malformed::Cut {
                    at: 0,
                    said: whole.len(),
                    left: cut,
                }
            };
            assert_eq!(Flip::read(&whole[..cut]), Err(expected), "{cut}");
        }
        assert_eq!(
            Flip::read(&event(FLIP_COMPLETE, 24, 1, 0, 61)),
            Err(Malformed::Record { at: 0, length: 24 }),
            "a flip shorter than its structure"
        );
        assert_eq!(
            Flip::read(&[whole.clone(), whole[..3].to_vec()].concat()),
            Err(Malformed::Header {
                at: 32,
                header: EVENT_HEADER,
                left: 3
            }),
            "bytes after the last"
        );
        // A length shorter than the header that says it -- zero among
        // them, which would never move on.
        for length in [0_u32, 4, 7] {
            let mut short = event(0x01, 32, 0, 0, 0);
            short[4..8].copy_from_slice(&length.to_ne_bytes());
            assert_eq!(
                Flip::read(&short),
                Err(Malformed::Record {
                    at: 0,
                    length: usize::try_from(length).expect("small")
                }),
                "{length}"
            );
        }
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn any_bytes_are_read_as_flips_or_refused_and_never_past_their_end(
        bytes in prop::collection::vec(any::<u8>(), 0..256)
    ) {
        if let Ok(flips) = Flip::read(&bytes) {
            // Every flip took 32 bytes of its own at the least.
            assert!(flips.len() * 32 <= bytes.len());
        }
    }

    #[test]
    fn the_flips_written_are_the_flips_read(
        written in prop::collection::vec(
            (any::<bool>(), 32_u32..64, any::<u32>(), 0_u32..1_000_000, any::<u32>()),
            0..16,
        )
    ) {
        let mut bytes = Vec::new();
        let mut expected = Vec::new();
        for &(flip, length, seconds, microseconds, crtc) in &written {
            let kind = if flip { FLIP_COMPLETE } else { 0x01 };
            bytes.extend(event(kind, length, seconds, microseconds, crtc));
            if flip {
                expected.push(i64::from(seconds) * 1_000_000 + i64::from(microseconds));
            }
        }
        let read: Vec<i64> = Flip::read(&bytes)
            .expect("events the kernel's shape")
            .iter()
            .map(Flip::time_us)
            .collect();
        assert_eq!(read, expected);
    }
}

mod calls {
    use std::io::Write as _;

    use super::{
        Buffer, ConnectorId, CrtcId, EncoderId, Errno, FLIP_COMPLETE, File, Flip, FramebufferId,
        Malformed, Mode, UnixStream, Unreadable, event, mode,
    };
    use crate::drm::{
        AtomicRequest, BlobId, ClientCapability, Commit, PlaneId, PropertyId, add_framebuffer,
        atomic_commit, close_framebuffer, create_mode_blob, destroy_blob, get_blob, get_connector,
        get_encoder, get_plane, get_plane_resources, get_properties, get_property, get_resources,
        remove_framebuffer, set_client_capability,
    };
    use crate::drm::{Blank, Capability, blank_of, capability_of, crtc_sequence, get_capability};

    #[test]
    fn every_request_reaches_the_device_it_is_made_on() {
        // /dev/null is no DRM device: the kernel refuses each request as
        // one it does not know, which shows it was made, with the
        // structure the request is defined with.
        let null = File::open("/dev/null").expect("/dev/null");
        let not_a_device = Some(Errno::NOTTY);
        assert_eq!(get_resources(&null).err(), not_a_device);
        assert_eq!(get_connector(&null, ConnectorId(1)).err(), not_a_device);
        assert_eq!(get_encoder(&null, EncoderId(1)).err(), not_a_device);
        let buffer = Buffer {
            handle: 1,
            width: 64,
            height: 64,
            format: u32::from_le_bytes(*b"XR24"),
            pitch: 256,
        };
        assert_eq!(add_framebuffer(&null, &buffer).err(), not_a_device);
        let planar = crate::drm::PlanarBuffer {
            width: 64,
            height: 64,
            format: u32::from_le_bytes(*b"XR24"),
            modifier: crate::drm::IMPLICIT_MODIFIER,
            planes: vec![crate::drm::BufferPlane {
                handle: 1,
                pitch: 256,
                offset: 0,
            }],
        };
        assert_eq!(
            crate::drm::add_planar_framebuffer(&null, &planar).err(),
            not_a_device
        );
        assert_eq!(
            remove_framebuffer(&null, FramebufferId(1)).err(),
            not_a_device
        );
        assert_eq!(
            close_framebuffer(&null, FramebufferId(1)).err(),
            not_a_device
        );
        assert_eq!(
            set_client_capability(&null, ClientCapability::Atomic).err(),
            not_a_device
        );
        assert_eq!(get_plane_resources(&null).err(), not_a_device);
        assert_eq!(get_plane(&null, PlaneId(1)).err(), not_a_device);
        assert_eq!(get_properties(&null, CrtcId(1)).err(), not_a_device);
        assert_eq!(get_property(&null, PropertyId(1)).err(), not_a_device);
        assert_eq!(get_blob(&null, BlobId(1)).err(), not_a_device);
        let mode = Mode(mode(64, 64, 0, 0));
        assert_eq!(create_mode_blob(&null, &mode).err(), not_a_device);
        let clip = crate::drm::DamageClip {
            left: 0,
            top: 0,
            right: 1,
            bottom: 1,
        };
        assert_eq!(
            crate::drm::create_damage_blob(&null, &[clip]).err(),
            not_a_device
        );
        assert_eq!(destroy_blob(&null, BlobId(1)).err(), not_a_device);
        let mut request = AtomicRequest::new();
        request.set(ConnectorId(1), PropertyId(2), 3);
        assert_eq!(
            atomic_commit(&null, &request, Commit::Flip(1)).err(),
            not_a_device
        );
        assert_eq!(
            atomic_commit(&null, &AtomicRequest::new(), Commit::TestModeset).err(),
            not_a_device
        );
        assert_eq!(
            get_capability(&null, Capability::CursorWidth).err(),
            not_a_device
        );
        assert_eq!(crtc_sequence(&null, CrtcId(1)).err(), not_a_device);
    }

    #[test]
    fn a_capability_is_asked_by_its_number_and_answered_by_its_value() {
        for (capability, number) in [(Capability::CursorWidth, 8), (Capability::CursorHeight, 9)] {
            let answered = capability_of(capability, |request| {
                assert_eq!((request.capability, request.value), (number, 0));
                request.value = 256;
                Ok(())
            });
            assert_eq!(answered, Ok(256));
        }
        assert_eq!(
            capability_of(Capability::CursorWidth, |_| Err(Errno::INVAL)),
            Err(Errno::INVAL)
        );
    }

    #[test]
    fn a_crtc_s_blank_is_asked_by_its_id_and_answered_whole() {
        let answered = blank_of(CrtcId(41), |request| {
            assert_eq!(
                (
                    request.crtc_id,
                    request.active,
                    request.sequence,
                    request.sequence_ns
                ),
                (41, 0, 0, 0)
            );
            request.active = 1;
            request.sequence = 900;
            request.sequence_ns = 15_000_000_123;
            Ok(())
        });
        assert_eq!(
            answered,
            Ok(Blank {
                sequence: 900,
                time_ns: 15_000_000_123,
                active: true,
            })
        );
        let idle = blank_of(CrtcId(41), |request| {
            request.sequence = 1;
            Ok(())
        });
        assert_eq!(idle.map(|blank| blank.active), Ok(false));
        assert_eq!(
            blank_of(CrtcId(41), |_| Err(Errno::INVAL)),
            Err(Errno::INVAL)
        );
    }

    #[test]
    fn arrays_the_kernel_would_read_past_are_refused_before_any_call() {
        // /dev/null would answer ENOTTY: EINVAL is the check's.
        let null = File::open("/dev/null").expect("/dev/null");
        let card = std::os::fd::AsFd::as_fd(&null);
        let mut answer = crate::raw::drm::GetObjectProperties::default();
        assert_eq!(
            crate::raw::drm::get_object_properties(
                card,
                1,
                2,
                &mut answer,
                &mut [0; 2],
                &mut [0; 1]
            ),
            Err(Errno::INVAL)
        );
        for (objects, counts, properties, values) in [
            (&[1_u32][..], &[1_u32, 1][..], &[1_u32][..], &[1_u64][..]),
            (&[1], &[2], &[1], &[1]),
            (&[1], &[1], &[1], &[1, 2]),
            (&[1, 2], &[u32::MAX, 2], &[1], &[1]),
        ] {
            assert_eq!(
                crate::raw::drm::atomic(card, 0, 0, objects, counts, properties, values),
                Err(Errno::INVAL),
                "{objects:?} {counts:?} {properties:?} {values:?}"
            );
        }
        assert_eq!(
            crate::raw::drm::atomic(card, 0, 0, &[1], &[1], &[1], &[1]),
            Err(Errno::NOTTY)
        );
    }

    #[test]
    fn the_events_queued_are_read_at_once() {
        let (mut kernel, card) = UnixStream::pair().expect("a pair");
        let mut bytes = event(FLIP_COMPLETE, 32, 1, 2, 61);
        bytes.extend(event(FLIP_COMPLETE, 32, 1, 16_669, 61));
        kernel.write_all(&bytes).expect("written");
        let flips = Flip::read_from(&card).expect("the flips");
        assert_eq!(flips.len(), 2);
        assert_eq!(flips[1].time_us(), 1_016_669);
    }

    #[test]
    fn a_device_that_does_not_wait_and_has_nothing_has_no_flips() {
        let (_kernel, card) = UnixStream::pair().expect("a pair");
        card.set_nonblocking(true).expect("not waiting");
        assert_eq!(Flip::read_from(&card), Ok(Vec::new()));
    }

    #[test]
    fn a_read_the_kernel_refuses_is_handed_on() {
        // Opened for writing alone, a file cannot be read.
        let written = File::options()
            .write(true)
            .open("/dev/null")
            .expect("/dev/null");
        assert_eq!(
            Flip::read_from(&written),
            Err(Unreadable::Kernel(Errno::BADF))
        );
    }

    /// Technique: partition (a read that gives bytes which are no
    /// events). Oracle: specification -- include/uapi/drm/drm.h: a
    /// `DRM_EVENT_FLIP_COMPLETE` event is a `struct drm_event_vblank`
    /// of 32 bytes, so one cut after 20 is no event, and is told as the
    /// bytes' fault, not as an error number the kernel never answered.
    #[test]
    fn a_read_of_a_cut_event_is_refused_as_malformed() {
        let (mut kernel, card) = UnixStream::pair().expect("a pair");
        let whole = event(FLIP_COMPLETE, 32, 1, 2, 61);
        kernel.write_all(&whole[..20]).expect("written");
        assert_eq!(
            Flip::read_from(&card),
            Err(Unreadable::Malformed(Malformed::Cut {
                at: 0,
                said: 32,
                left: 20
            }))
        );
    }
}

/// The name of the vkms card among the DRM devices of the sysfs at
/// `sysfs`: the `card<N>` -- not a connector of a card, `card<N>-<name>`
/// -- whose device is the platform device vkms registers, `vkms`, which
/// no driver of sysfs's is bound to. None where there is no such card,
/// or no DRM at all, as on the build VMs' cloud kernel.
fn vkms_card(sysfs: &std::path::Path) -> Option<String> {
    let devices = std::fs::read_dir(sysfs.join("class/drm")).ok()?;
    devices.filter_map(Result::ok).find_map(|device| {
        let name = device.file_name().into_string().ok()?;
        if !name.starts_with("card") || name.contains('-') {
            return None;
        }
        let platform = std::fs::read_link(device.path().join("device")).ok()?;
        platform
            .file_name()
            .is_some_and(|platform| platform == "vkms")
            .then_some(name)
    })
}

/// No DRM at all, as on the build VMs' cloud kernel; a card of another
/// driver, its connector and a render node; the vkms card's connector,
/// which is no card; and the vkms card beside them, which alone is it.
#[test]
fn the_vkms_card_is_the_card_of_the_platform_device_vkms_and_none_without_one() {
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::fs::symlink;

    let sysfs = tempfile::tempdir().expect("a sysfs of the test's own");
    assert_eq!(vkms_card(sysfs.path()), None, "no DRM at all");
    let drm = sysfs.path().join("class/drm");
    let device = |name: &str, linked: &str| {
        let directory = drm.join(name);
        std::fs::create_dir_all(&directory).expect("a DRM device");
        symlink(linked, directory.join("device")).expect("its device");
    };
    device("card0", "../../../0000:00:02.0");
    device("card0-Virtual-1", "../../card0");
    std::fs::create_dir_all(drm.join("version")).expect("an entry of no device");
    std::fs::create_dir_all(drm.join("card2")).expect("a card whose device cannot be read");
    std::fs::create_dir_all(drm.join(std::ffi::OsStr::from_bytes(b"card\xff")))
        .expect("a name that is no text");
    assert_eq!(vkms_card(sysfs.path()), None, "a card of another driver");
    device("card1-Virtual-1", "../../../vkms");
    assert_eq!(vkms_card(sysfs.path()), None, "a connector is no card");
    device("card1", "../../../vkms");
    assert_eq!(vkms_card(sysfs.path()), Some("card1".to_owned()));
}

/// The requests made of a vkms card, the kernel's virtual KMS driver:
/// an atomic mode set tested and made, page flips committed and their
/// events, and what the kernel refuses. They run where the vkms driver
/// is loaded and nothing else holds DRM's master of its card -- a guest,
/// never a build machine -- with the `kms` feature, as measurement 0143
/// records (decision 0157).
#[cfg(feature = "kms")]
mod vkms {
    use std::collections::BTreeMap;
    use std::fs::File;
    use std::os::fd::AsFd as _;
    use std::sync::{Mutex, PoisonError};

    use super::{Buffer, Errno, Flip, FramebufferId};
    use crate::drm::{
        AtomicRequest, BlobId, Capability, ClientCapability, Commit, ConnectorId, CrtcId,
        DamageClip, Mode, Object, PlaneId, PropertyId, add_framebuffer, atomic_commit,
        close_framebuffer, create_damage_blob, create_mode_blob, crtc_sequence, destroy_blob,
        get_capability, get_connector, get_encoder, get_plane, get_plane_resources, get_properties,
        get_property, get_resources, remove_framebuffer, set_client_capability,
    };
    use crate::event::{PollFd, PollFlags, poll};
    use crate::raw;
    use crate::time::{ClockId, Timespec, clock_gettime};

    /// The card is the tests' one at a time: the first open of it is
    /// DRM's master, and another test's at the same time would not be.
    static CARD: Mutex<()> = Mutex::new(());

    /// `DRM_FORMAT_XRGB8888`, the format every scanout plane has.
    const XRGB8888: u32 = u32::from_le_bytes(*b"XR24");

    /// The vkms device's card node ([`super::vkms_card`]), opened for
    /// reading and writing and told it is spoken to atomically. On a
    /// machine without one -- a build machine, a person's own -- the test
    /// fails saying where it runs: a test runs or fails, saying what
    /// installs what it lacks, and prints no skip of its own
    /// (CONTRIBUTING, "The allowed skips are held both ways").
    fn card() -> File {
        let Some(name) = super::vkms_card(std::path::Path::new("/sys")) else {
            panic!(
                "no vkms card: the kms feature's tests run in a guest whose kernel has the \
                 vkms driver loaded (decision 0157, measurement 0143), never on a build \
                 machine, whose cloud kernel has no DRM"
            );
        };
        let card = File::options()
            .read(true)
            .write(true)
            .open(format!("/dev/dri/{name}"))
            .expect("the vkms card");
        set_client_capability(&card, ClientCapability::UniversalPlanes).expect("universal planes");
        set_client_capability(&card, ClientCapability::Atomic).expect("atomic");
        card
    }

    /// The IDs of `object`'s properties by their names.
    fn named(card: &File, object: impl Into<Object>) -> BTreeMap<String, PropertyId> {
        get_properties(card, object)
            .expect("the properties")
            .into_iter()
            .map(|(id, _)| {
                (
                    get_property(card, id)
                        .expect("a property")
                        .name()
                        .to_owned(),
                    id,
                )
            })
            .collect()
    }

    /// What the tests show: the connector, its preferred mode, the CRTC
    /// that drives it, its primary plane, the properties each is set
    /// by, and two framebuffers of the mode's size, each with the dumb
    /// buffer it is made of.
    struct Screen {
        connector: ConnectorId,
        mode: Mode,
        crtc: CrtcId,
        plane: PlaneId,
        properties: [BTreeMap<String, PropertyId>; 3],
        framebuffers: [(u32, FramebufferId); 2],
    }

    impl Screen {
        /// The configuration that shows `framebuffer` in the mode of
        /// the blob `mode`, the whole of it on the whole screen.
        fn shown(&self, mode: BlobId, framebuffer: FramebufferId) -> AtomicRequest {
            let [connector, crtc, plane] = &self.properties;
            let (width, height) = self.mode.size();
            let mut request = AtomicRequest::new();
            request.set(self.connector, connector["CRTC_ID"], self.crtc.value());
            request.set(self.crtc, crtc["MODE_ID"], mode.value());
            request.set(self.crtc, crtc["ACTIVE"], 1);
            for (name, value) in [
                ("FB_ID", framebuffer.value()),
                ("CRTC_ID", self.crtc.value()),
                ("SRC_X", 0),
                ("SRC_Y", 0),
                ("SRC_W", u64::from(width) << 16),
                ("SRC_H", u64::from(height) << 16),
                ("CRTC_X", 0),
                ("CRTC_Y", 0),
                ("CRTC_W", u64::from(width)),
                ("CRTC_H", u64::from(height)),
            ] {
                request.set(self.plane, plane[name], value);
            }
            request
        }

        /// A flip to `framebuffer`: the primary plane's `FB_ID` alone.
        fn flip(&self, framebuffer: FramebufferId) -> AtomicRequest {
            let mut request = AtomicRequest::new();
            request.set(self.plane, self.properties[2]["FB_ID"], framebuffer.value());
            request
        }

        /// The framebuffers and their buffers given back.
        fn release(&self, card: &File) {
            for (handle, framebuffer) in self.framebuffers {
                remove_framebuffer(card, framebuffer).expect("removed");
                // A framebuffer removed is no framebuffer of the card's.
                assert_eq!(remove_framebuffer(card, framebuffer), Err(Errno::NOENT));
                raw::drm::destroy_dumb(card.as_fd(), handle).expect("destroyed");
            }
        }
    }

    /// The screen of `card`, chosen as the compositor chooses it.
    fn screen(card: &File) -> Screen {
        let resources = get_resources(card).expect("the card's resources");
        let connector = *resources
            .connectors()
            .first()
            .expect("vkms's virtual connector");
        let found = get_connector(card, connector).expect("the connector");
        assert!(found.is_connected(), "vkms's connector is always connected");
        assert_eq!(found.name(), "Virtual-1");
        let mode = *found
            .modes()
            .iter()
            .find(|mode| mode.is_preferred())
            .expect("a preferred mode");
        let encoder = get_encoder(card, found.encoders()[0]).expect("its encoder");
        let crtc = resources
            .crtcs_in(encoder.possible_crtcs())
            .next()
            .expect("a CRTC");
        let index = resources
            .crtcs()
            .iter()
            .position(|&each| each == crtc)
            .expect("a CRTC of the card's");
        let plane = get_plane_resources(card)
            .expect("the planes")
            .into_iter()
            .find(|&plane| {
                let on = get_plane(card, plane).expect("a plane");
                let kinds = named(card, plane);
                let kind = get_properties(card, plane)
                    .expect("the plane's properties")
                    .into_iter()
                    .find(|&(id, _)| id == kinds["type"])
                    .map(|(_, value)| value);
                let primary = get_property(card, kinds["type"])
                    .expect("the type")
                    .value_named("Primary");
                let on_crtc = resources
                    .crtcs_in(on.possible_crtcs())
                    .any(|each| each == crtc);
                on_crtc && kind.is_some() && kind == primary && on.formats().contains(&XRGB8888)
            })
            .expect("the CRTC's primary plane");
        assert!(index < 32);
        let (width, height) = (u32::from(mode.size().0), u32::from(mode.size().1));
        let framebuffer = || {
            let (handle, pitch) =
                raw::drm::create_dumb(card.as_fd(), width, height).expect("a dumb buffer");
            let buffer = Buffer {
                handle,
                width,
                height,
                format: XRGB8888,
                pitch,
            };
            (
                handle,
                add_framebuffer(card, &buffer).expect("a framebuffer"),
            )
        };
        Screen {
            connector,
            mode,
            crtc,
            plane,
            properties: [
                named(card, connector),
                named(card, crtc),
                named(card, plane),
            ],
            framebuffers: [framebuffer(), framebuffer()],
        }
    }

    /// The flips `card` says it completed since a commit asked for an
    /// event of the CRTC whose frame lasts `frame_us`: an event is what
    /// the test expects within a few frames, as a flip completes at the
    /// next vertical blank, which vkms's timer makes every frame. Thirty
    /// frames leave the guest's timer room under a busy host.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test of atomos-syscall's own, over the poll(2) it owns (ci/owners.tsv, decision 0149)"
    )]
    fn flips(card: &File, frame_us: i64) -> Vec<Flip> {
        let mut ready = [PollFd::new(card, PollFlags::IN)];
        let window_us = 30 * frame_us;
        let window = Timespec {
            tv_sec: window_us / 1_000_000,
            tv_nsec: window_us % 1_000_000 * 1000,
        };
        assert_eq!(
            poll(&mut ready, Some(&window)),
            Ok(1),
            "an event within thirty frames of {frame_us} us"
        );
        Flip::read_from(card).expect("the card's events")
    }

    #[test]
    #[expect(
        clippy::disallowed_macros,
        reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
    )]
    fn a_mode_is_tested_then_set_and_every_flip_is_shown_at_a_vertical_blank_its_event_says() {
        let _alone = CARD.lock().unwrap_or_else(PoisonError::into_inner);
        let card = card();
        let screen = screen(&card);
        // vkms prefers XRES_DEF by YRES_DEF.
        assert_eq!(screen.mode.size(), (1024, 768));
        let [(_, first), (_, second)] = screen.framebuffers;
        let mode = create_mode_blob(&card, &screen.mode).expect("the mode's blob");
        let shown = screen.shown(mode, first);
        atomic_commit(&card, &shown, Commit::TestModeset).expect("the mode set, tested");
        atomic_commit(&card, &shown, Commit::Modeset).expect("the mode set");
        // A blob a commit holds may be destroyed: the CRTC keeps it.
        destroy_blob(&card, mode).expect("the blob destroyed");
        let frame_us = i64::from(screen.mode.htotal()) * i64::from(screen.mode.vtotal()) * 1000
            / i64::from(screen.mode.clock_khz());
        let mut times = Vec::new();
        for round in 0..8 {
            let next = if round % 2 == 0 { second } else { first };
            let number = 0x1000_0000_0000 + round;
            atomic_commit(&card, &screen.flip(next), Commit::Flip(number)).expect("a flip");
            if round == 0 {
                // A second flip while the first waits is refused.
                assert_eq!(
                    atomic_commit(&card, &screen.flip(first), Commit::Flip(1)),
                    Err(Errno::BUSY)
                );
            }
            let flips = flips(&card, frame_us);
            assert_eq!(flips.len(), 1, "one event a flip");
            assert_eq!(flips[0].number(), number, "the commit's own number back");
            times.push(flips[0].time_us());
        }
        let now = clock_gettime(ClockId::Monotonic).expect("the monotonic clock");
        let now_us = now.tv_sec * 1_000_000 + now.tv_nsec / 1000;
        eprintln!("vkms: a frame of {frame_us} us; flips at {times:?}; now {now_us}");
        let last = *times.last().expect("eight flips");
        assert!(
            last <= now_us && now_us - last < 1_000_000,
            "stamped by CLOCK_MONOTONIC"
        );
        for pair in times.windows(2) {
            // Each flip is shown at a vertical blank after the one
            // before: a whole number of frames later, at least one.
            let gap = pair[1] - pair[0];
            let frames = (gap + frame_us / 2) / frame_us;
            assert!(frames >= 1, "{gap} us between two flips");
            assert!(
                (gap - frames * frame_us).abs() <= frame_us / 20,
                "{gap} us is no whole number of {frame_us} us frames"
            );
        }
        // A mode set is no flip: refused as one, the CRTC left as it is.
        let other = create_mode_blob(&card, &screen.mode).expect("another blob");
        let mut modeset = screen.shown(other, first);
        modeset.set(screen.crtc, screen.properties[1]["ACTIVE"], 0);
        assert_eq!(
            atomic_commit(&card, &modeset, Commit::Flip(1)),
            Err(Errno::INVAL)
        );
        destroy_blob(&card, other).expect("the other blob destroyed");
        screen.release(&card);
    }

    #[test]
    fn a_framebuffer_closed_stays_on_the_screen_after_its_open_is_gone() {
        // Decision 0294's exact handover: the next holder has the card
        // open beside the master, which leaves the frame it shows there
        // and ends. Left open, the frame goes with its open, and the
        // primary plane shows nothing until the next master's first
        // commit; closed, the plane shows it still.
        let _alone = CARD.lock().unwrap_or_else(PoisonError::into_inner);
        for closed in [false, true] {
            let master = card();
            let screen = screen(&master);
            let next = card();
            let [(_, shown), (_, other)] = screen.framebuffers;
            let mode = create_mode_blob(&master, &screen.mode).expect("the mode's blob");
            atomic_commit(&master, &screen.shown(mode, shown), Commit::Modeset)
                .expect("the master's mode set");
            destroy_blob(&master, mode).expect("the blob destroyed");
            if closed {
                close_framebuffer(&master, shown).expect("closed");
                // No framebuffer of the master's open any more.
                assert_eq!(remove_framebuffer(&master, shown), Err(Errno::NOENT));
                assert_eq!(close_framebuffer(&master, shown), Err(Errno::NOENT));
            }
            // Another open's framebuffer is none of its own to close.
            assert_eq!(close_framebuffer(&next, other), Err(Errno::NOENT));
            for (handle, _) in screen.framebuffers {
                raw::drm::destroy_dumb(master.as_fd(), handle).expect("destroyed");
            }
            drop(master);
            let framebuffer = screen.properties[2]["FB_ID"];
            let left = get_properties(&next, screen.plane)
                .expect("the plane's properties")
                .into_iter()
                .find(|&(id, _)| id == framebuffer)
                .map(|(_, value)| value);
            if closed {
                assert_eq!(left, Some(shown.value()), "the frame left on the screen");
            } else {
                assert_eq!(left, Some(0), "the frame gone with its open");
            }
        }
    }

    #[test]
    fn an_open_of_the_card_beside_its_master_is_refused_every_commit() {
        // The refusal the compositor takes for its session's being away
        // (`kms::refusal`): EACCES, the kernel's drm_ioctl_permit.
        let _alone = CARD.lock().unwrap_or_else(PoisonError::into_inner);
        let master = card();
        let screen = screen(&master);
        let beside = card();
        let [(_, first), (_, second)] = screen.framebuffers;
        let mode = create_mode_blob(&master, &screen.mode).expect("the mode's blob");
        let shown = screen.shown(mode, first);
        for commit in [Commit::TestModeset, Commit::Modeset] {
            assert_eq!(
                atomic_commit(&beside, &shown, commit),
                Err(Errno::ACCESS),
                "{commit:?}"
            );
        }
        atomic_commit(&master, &shown, Commit::Modeset).expect("the master's mode set");
        assert_eq!(
            atomic_commit(&beside, &screen.flip(second), Commit::Flip(1)),
            Err(Errno::ACCESS)
        );
        // What it may still do: read the card's resources.
        assert_eq!(get_resources(&beside), get_resources(&master));
        destroy_blob(&master, mode).expect("the blob destroyed");
        screen.release(&master);
    }

    #[test]
    fn what_the_card_does_not_have_it_says_it_does_not() {
        let _alone = CARD.lock().unwrap_or_else(PoisonError::into_inner);
        let card = card();
        let screen = screen(&card);
        let unknown = u32::MAX;
        assert_eq!(
            get_connector(&card, ConnectorId(unknown)),
            Err(Errno::NOENT)
        );
        assert_eq!(
            get_encoder(&card, super::EncoderId(unknown)),
            Err(Errno::NOENT)
        );
        assert_eq!(get_plane(&card, PlaneId(unknown)), Err(Errno::NOENT));
        assert_eq!(get_property(&card, PropertyId(unknown)), Err(Errno::NOENT));
        assert_eq!(
            crate::drm::get_blob(&card, BlobId(unknown)),
            Err(Errno::NOENT)
        );
        assert_eq!(destroy_blob(&card, BlobId(unknown)), Err(Errno::NOENT));
        // A plane of no such ID is no object: ENOENT. A framebuffer of
        // no such ID is a value an object property cannot take, which
        // drm_property_change_valid_get refuses: EINVAL (seen on vkms,
        // 2026-12-21).
        let mut nowhere = AtomicRequest::new();
        nowhere.set(PlaneId(unknown), screen.properties[2]["FB_ID"], 0);
        assert_eq!(
            atomic_commit(&card, &nowhere, Commit::Flip(1)),
            Err(Errno::NOENT)
        );
        assert_eq!(
            atomic_commit(&card, &screen.flip(FramebufferId(unknown)), Commit::Flip(1)),
            Err(Errno::INVAL)
        );
        // A buffer object of no such handle; no handle at all, which
        // framebuffer_check refuses before any is looked up; and a
        // fourcc the kernel does not know.
        let buffer = Buffer {
            handle: unknown,
            width: 64,
            height: 64,
            format: XRGB8888,
            pitch: 256,
        };
        assert_eq!(add_framebuffer(&card, &buffer), Err(Errno::NOENT));
        let no_handle = Buffer {
            handle: 0,
            ..buffer
        };
        assert_eq!(add_framebuffer(&card, &no_handle), Err(Errno::INVAL));
        let (handle, _) = screen.framebuffers[0];
        let unknown_format = Buffer {
            handle,
            format: u32::from_le_bytes(*b"ZZZZ"),
            ..buffer
        };
        assert_eq!(add_framebuffer(&card, &unknown_format), Err(Errno::INVAL));
        screen.release(&card);
    }

    #[test]
    fn a_configuration_the_crtc_cannot_show_is_refused() {
        let _alone = CARD.lock().unwrap_or_else(PoisonError::into_inner);
        let card = card();
        let screen = screen(&card);
        let [(first_handle, first), (_, second)] = screen.framebuffers;
        // A blob holds any bytes; a mode of no clock is refused as the
        // CRTC's MODE_ID is set to it: drm_mode_convert_umode finds it
        // no mode by drm_mode_validate_basic.
        let no_clock = Mode(raw::drm::ModeInfo {
            clock: 0,
            ..screen.mode.0
        });
        let broken = create_mode_blob(&card, &no_clock).expect("a blob of any mode");
        assert_eq!(
            atomic_commit(&card, &screen.shown(broken, first), Commit::TestModeset),
            Err(Errno::INVAL)
        );
        destroy_blob(&card, broken).expect("the blob destroyed");
        // A connector set on a CRTC of no such ID: a value its CRTC_ID
        // cannot take (drm_property_change_valid_get).
        let blob = create_mode_blob(&card, &screen.mode).expect("the mode's blob");
        let mut elsewhere = screen.shown(blob, first);
        elsewhere.set(
            screen.connector,
            screen.properties[0]["CRTC_ID"],
            u64::from(u32::MAX - 1),
        );
        assert_eq!(
            atomic_commit(&card, &elsewhere, Commit::TestModeset),
            Err(Errno::INVAL)
        );
        // The CRTC's OUT_FENCE_PTR, which the kernel would write -1
        // through at once: refused before the call, the memory it names
        // untouched (SC-15).
        let fence = std::cell::Cell::new(0_i32);
        let mut fenced = screen.shown(blob, first);
        fenced.set(
            screen.crtc,
            screen.properties[1]["OUT_FENCE_PTR"],
            fence.as_ptr() as u64,
        );
        assert_eq!(
            atomic_commit(&card, &fenced, Commit::TestModeset),
            Err(Errno::PERM)
        );
        assert_eq!(fence.get(), 0);
        atomic_commit(&card, &screen.shown(blob, first), Commit::Modeset).expect("the mode set");
        let frame_us = i64::from(screen.mode.htotal()) * i64::from(screen.mode.vtotal()) * 1000
            / i64::from(screen.mode.clock_khz());
        let made = |width: u32, height: u32, format: u32| {
            let (handle, pitch) =
                raw::drm::create_dumb(card.as_fd(), width, height).expect("a dumb buffer");
            let buffer = Buffer {
                handle,
                width,
                height,
                format,
                pitch,
            };
            (
                handle,
                add_framebuffer(&card, &buffer).expect("a framebuffer"),
            )
        };
        let (width, height) = (
            u32::from(screen.mode.size().0),
            u32::from(screen.mode.size().1),
        );
        // A framebuffer smaller than the plane's source rectangle:
        // drm_atomic_plane_check's ENOSPC.
        let small = made(64, 64, XRGB8888);
        assert_eq!(
            atomic_commit(&card, &screen.flip(small.1), Commit::Flip(1)),
            Err(Errno::NOSPC)
        );
        // One of another format the plane scans out is flipped to: an
        // atomic commit may change the format, where a legacy page flip
        // may not.
        let alpha = made(width, height, u32::from_le_bytes(*b"AR24"));
        atomic_commit(&card, &screen.flip(alpha.1), Commit::Flip(2)).expect("a flip to ARGB8888");
        assert_eq!(flips(&card, frame_us).len(), 1);
        atomic_commit(&card, &screen.flip(first), Commit::Flip(3)).expect("a flip back");
        assert_eq!(flips(&card, frame_us).len(), 1);
        // The framebuffer shown removed turns its plane off
        // (drm_framebuffer_remove; vkms keeps the CRTC on without it); a
        // flip then gives a framebuffer to a plane on no CRTC, which
        // drm_atomic_plane_check refuses.
        remove_framebuffer(&card, first).expect("removed");
        assert_eq!(
            atomic_commit(&card, &screen.flip(second), Commit::Flip(4)),
            Err(Errno::INVAL)
        );
        raw::drm::destroy_dumb(card.as_fd(), first_handle).expect("destroyed");
        for (handle, framebuffer) in [screen.framebuffers[1], small, alpha] {
            remove_framebuffer(&card, framebuffer).expect("removed");
            raw::drm::destroy_dumb(card.as_fd(), handle).expect("destroyed");
        }
        destroy_blob(&card, blob).expect("the blob destroyed");
    }

    /// `DRM_FORMAT_ARGB8888`, the format a cursor plane blends.
    const ARGB8888: u32 = u32::from_le_bytes(*b"AR24");

    /// The cursor plane of the CRTC `crtc` of `card`, by its type.
    fn cursor_plane(card: &File, crtc: CrtcId) -> PlaneId {
        let resources = get_resources(card).expect("the card's resources");
        get_plane_resources(card)
            .expect("the planes")
            .into_iter()
            .find(|&plane| {
                let on = get_plane(card, plane).expect("a plane");
                let kinds = named(card, plane);
                let kind = get_properties(card, plane)
                    .expect("the plane's properties")
                    .into_iter()
                    .find(|&(id, _)| id == kinds["type"])
                    .map(|(_, value)| value);
                let cursor = get_property(card, kinds["type"])
                    .expect("the type")
                    .value_named("Cursor");
                resources
                    .crtcs_in(on.possible_crtcs())
                    .any(|each| each == crtc)
                    && kind.is_some()
                    && kind == cursor
                    && on.formats().contains(&ARGB8888)
            })
            .expect("vkms's cursor plane, which it has by default (enable_cursor)")
    }

    #[test]
    #[expect(
        clippy::disallowed_macros,
        reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
    )]
    fn a_set_crtc_s_blank_is_the_first_pixel_its_flips_say_and_a_cursor_needs_no_mode_set() {
        // Decision 0289: a cursor plane's size is the card's to say, its
        // moves are timed from the CRTC's last blank, which must be the
        // time a flip's event says -- the first pixel after the blank,
        // not the blank's start -- and its showing is tested without a
        // mode set, as its moves are made.
        let _alone = CARD.lock().unwrap_or_else(PoisonError::into_inner);
        let card = card();
        // No virtual GPU: its cursor plane is listed without a hotspot,
        // which it refuses to take.
        assert_eq!(
            set_client_capability(&card, ClientCapability::CursorPlaneHotspot),
            Err(Errno::OPNOTSUPP)
        );
        for capability in [Capability::CursorWidth, Capability::CursorHeight] {
            assert!(
                get_capability(&card, capability).expect("a cursor's size answered") > 0,
                "{capability:?}"
            );
        }
        let screen = screen(&card);
        let [(_, first), (_, second)] = screen.framebuffers;
        let mode = create_mode_blob(&card, &screen.mode).expect("the mode's blob");
        let shown = screen.shown(mode, first);
        atomic_commit(&card, &shown, Commit::Modeset).expect("the mode set");
        destroy_blob(&card, mode).expect("the blob destroyed");
        let frame_us = i64::from(screen.mode.htotal()) * i64::from(screen.mode.vtotal()) * 1000
            / i64::from(screen.mode.clock_khz());

        // A flip, tested and made; its blank read at once.
        atomic_commit(&card, &screen.flip(second), Commit::Test).expect("a flip, tested");
        atomic_commit(&card, &screen.flip(second), Commit::Flip(9)).expect("a flip");
        let flipped = flips(&card, frame_us)[0].time_us();
        let blank = crtc_sequence(&card, screen.crtc).expect("the CRTC's last blank");
        assert!(blank.active, "the CRTC is set");
        assert!(blank.sequence > 0, "it has had blanks");
        // On the grid of the flips' first pixels: a whole number of
        // frames after the flip, never a blank's length off it (vkms's
        // blank in this mode lasts 38 lines, some 780 us).
        let gap = blank.time_ns / 1000 - flipped;
        let frames = (gap + frame_us / 2) / frame_us;
        eprintln!("vkms: flipped at {flipped} us, the CRTC's blank {gap} us on");
        assert!((0..30).contains(&frames), "{gap} us after the flip");
        assert!(
            (gap - frames * frame_us).abs() <= 20,
            "{gap} us is no whole number of {frame_us} us frames"
        );

        // The cursor plane shown at a corner left of and above the
        // screen, tested without a mode set: the corner signed as the
        // kernel reads it, not cut to 32 bits.
        let plane = cursor_plane(&card, screen.crtc);
        let properties = named(&card, plane);
        let (handle, pitch) = raw::drm::create_dumb(card.as_fd(), 64, 64).expect("a dumb buffer");
        let framebuffer = add_framebuffer(
            &card,
            &Buffer {
                handle,
                width: 64,
                height: 64,
                format: ARGB8888,
                pitch,
            },
        )
        .expect("a cursor's framebuffer");
        let cursor_at = |x: u64, y: u64| {
            let mut request = AtomicRequest::new();
            for (name, value) in [
                ("FB_ID", framebuffer.value()),
                ("CRTC_ID", screen.crtc.value()),
                ("SRC_X", 0),
                ("SRC_Y", 0),
                ("SRC_W", 64 << 16),
                ("SRC_H", 64 << 16),
                ("CRTC_X", x),
                ("CRTC_Y", y),
                ("CRTC_W", 64),
                ("CRTC_H", 64),
            ] {
                request.set(plane, properties[name], value);
            }
            request
        };
        let (left, above) = (i64::from(-10_i32), i64::from(-3_i32));
        atomic_commit(
            &card,
            &cursor_at(left.cast_unsigned(), above.cast_unsigned()),
            Commit::Test,
        )
        .expect("a corner left of and above the screen");
        assert_eq!(
            atomic_commit(
                &card,
                &cursor_at(u64::from((-10_i32).cast_unsigned()), 0),
                Commit::Test
            ),
            Err(Errno::INVAL),
            "a corner cut to 32 bits is out of the property's range"
        );
        remove_framebuffer(&card, framebuffer).expect("removed");
        raw::drm::destroy_dumb(card.as_fd(), handle).expect("destroyed");
        screen.release(&card);
    }

    /// Technique: equivalence partitions of a damage clip against the
    /// framebuffer -- inside, past its edge, empty -- and a blob of none.
    /// Oracle: the kernel's answers (`drm_atomic_plane_check`): a flip
    /// telling clips inside is taken, made and flipped; one past the
    /// framebuffer or empty is refused; a blob of no clip is never made.
    #[test]
    fn a_flip_tells_its_damage_clips_inside_its_framebuffer_and_no_other() {
        let _alone = CARD.lock().unwrap_or_else(PoisonError::into_inner);
        let card = card();
        let screen = screen(&card);
        let [(_, first), (_, second)] = screen.framebuffers;
        let clips_property = *screen.properties[2]
            .get("FB_DAMAGE_CLIPS")
            .expect("vkms's primary plane takes damage clips");
        let mode = create_mode_blob(&card, &screen.mode).expect("the mode's blob");
        let shown = screen.shown(mode, first);
        atomic_commit(&card, &shown, Commit::Modeset).expect("the mode set");
        destroy_blob(&card, mode).expect("the blob destroyed");
        let (width, height) = screen.mode.size();
        let (width, height) = (i32::from(width), i32::from(height));
        let flip_telling = |clips: &[DamageClip]| {
            let blob = create_damage_blob(&card, clips).expect("a blob of clips");
            let mut request = screen.flip(second);
            request.set(screen.plane, clips_property, blob.value());
            (request, blob)
        };
        let clip = |left, top, right, bottom| DamageClip {
            left,
            top,
            right,
            bottom,
        };
        let inside = [
            clip(0, 0, 16, 16),
            clip(width - 8, height - 8, width, height),
        ];
        let (request, blob) = flip_telling(&inside);
        atomic_commit(&card, &request, Commit::Test).expect("clips inside, tested");
        atomic_commit(&card, &request, Commit::Flip(31)).expect("clips inside, flipped");
        // The plane's state holds the blob: destroyed at once, the flip
        // still completes.
        destroy_blob(&card, blob).expect("the blob destroyed");
        let frame_us = i64::from(screen.mode.htotal()) * i64::from(screen.mode.vtotal()) * 1000
            / i64::from(screen.mode.clock_khz());
        assert_eq!(flips(&card, frame_us)[0].number(), 31);
        for refused in [
            clip(width - 8, 0, width + 1, 8),
            clip(0, height - 1, 8, height + 1),
            clip(-1, 0, 8, 8),
            clip(8, 8, 8, 9),
        ] {
            let (request, blob) = flip_telling(&[refused]);
            assert_eq!(
                atomic_commit(&card, &request, Commit::Test),
                Err(Errno::INVAL),
                "{refused:?}"
            );
            destroy_blob(&card, blob).expect("the blob destroyed");
        }
        assert_eq!(create_damage_blob(&card, &[]), Err(Errno::INVAL));
        // Told nothing -- the property 0 -- the whole changed.
        let mut whole = screen.flip(first);
        whole.set(screen.plane, clips_property, 0);
        atomic_commit(&card, &whole, Commit::Test).expect("the whole, tested");
        screen.release(&card);
    }
}
