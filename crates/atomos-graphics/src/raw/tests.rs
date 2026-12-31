// SPDX-License-Identifier: Apache-2.0

//! The raw module's tests: each entry point asked as its precondition
//! (GR-n) says, on a display of the machine the test runs on.

use std::ffi::c_void;
use std::os::fd::{AsFd as _, AsRawFd as _};

use atomos_testkit::timeout::Timeout;

use super::{
    EGL_BAD_ATTRIBUTE, GbmImportFdModifierData, ImageAttributes, ImportPlane, NativeDisplay,
    OBJECT_FORMAT, allocations, bind_pack_buffer, bytes_read, choose_configs, client_extensions,
    config_attribute, config_count, covers, create_buffer, create_context, create_fence,
    delete_buffer, device_entry_points, device_queries, display, dmabuf_queries, driver_queries,
    flush, image_targets, import_request, mapped_bytes, pack_buffer_storage, pixel_store,
    proc_address, query_string, query_surface, read_pack_buffer, read_pixels_packed, terminated,
    texture_image, texture_sub_image, wait_fence, with_dmabuf_image,
};
use crate::display::has;
use crate::khronos::{
    EGL_BUFFER_AGE_EXT, EGL_DRM_RENDER_NODE_FILE_EXT, EGL_EXTENSIONS, EGL_NONE,
    EGL_RENDERABLE_TYPE, EGL_SURFACE_TYPE, GL_UNPACK_ALIGNMENT, GL_UNPACK_ROW_LENGTH,
    GL_UNPACK_SKIP_PIXELS, GL_UNPACK_SKIP_ROWS,
};
use crate::{Colour, Display, Error, Format, Rect, Renderer, Size};

/// The surfaceless display, initialised as the crate initialises it
/// ([`Display::surfaceless`]), on the device chosen for the process.
fn surfaceless() -> super::DisplayHandle {
    Display::surfaceless()
        .expect("the surfaceless display")
        .inner
        .handle
        .clone()
}

/// No display handle is made unless EGL returned and initialised one.
///
/// Verifies: GR-1
#[test]
fn a_platform_egl_does_not_know_gives_no_display_gr_1() {
    // GR-1: no display is made for what is no native display of a
    // platform EGL has; EGL says why, and no handle exists to misuse.
    let native = NativeDisplay {
        platform: 0x1234,
        pointer: std::ptr::null_mut(),
    };
    // EGL_BAD_PARAMETER.
    assert!(matches!(
        display(native),
        Err(Error::Display { code: 0x300C })
    ));
}

/// Configs are read into an array of the size EGL is told, the count it
/// returns clamped, and an unterminated list never reaches EGL.
///
/// Verifies: GR-2, GR-5
#[test]
fn a_surface_egl_does_not_know_is_refused_when_asked_gr_1() {
    // GR-1: EGL is asked of its own display; `EGL_NO_SURFACE` is no
    // surface, and EGL says so rather than reading one.
    let handle = surfaceless();
    // EGL_BAD_SURFACE.
    assert!(matches!(
        query_surface(&handle, None, EGL_BUFFER_AGE_EXT),
        Err(Error::Query { code: 0x300D })
    ));
}

#[test]
fn a_display_s_configs_and_their_attributes_are_asked_gr_5() {
    // GR-5: the configs are read into a zero-filled array of the size
    // EGL is told, and the count clamps it.
    let handle = surfaceless();
    // Of any surface type: a device's display has no window configs, and
    // EGL asks for window ones unless told otherwise.
    let attributes = [EGL_RENDERABLE_TYPE, 4, EGL_SURFACE_TYPE, -1, EGL_NONE];
    let count = config_count(&handle, &attributes).expect("the count");
    assert!(count > 0);
    // Fewer than there are: the count EGL returns is clamped to the array.
    let configs = choose_configs(&handle, &attributes, 1).expect("the configs");
    assert_eq!(configs.len(), 1);
    let renderable = config_attribute(&handle, configs[0], EGL_RENDERABLE_TYPE);
    assert_eq!(renderable.expect("the renderable types") & 4, 4);
    // An attribute EGL has no such name for is its failure, said.
    assert!(matches!(
        config_attribute(&handle, configs[0], 0x7FFF),
        Err(Error::Config {
            code: EGL_BAD_ATTRIBUTE
        })
    ));
    assert!(matches!(
        config_count(&handle, &[EGL_RENDERABLE_TYPE, 4]),
        Err(Error::Config {
            code: EGL_BAD_ATTRIBUTE
        })
    ));
    assert!(matches!(
        choose_configs(&handle, &[EGL_RENDERABLE_TYPE, 4], 1),
        Err(Error::Config {
            code: EGL_BAD_ATTRIBUTE
        })
    ));
}

/// An extension's entry points are looked up only where it is advertised.
///
/// Verifies: GR-7
#[test]
fn the_dmabuf_queries_are_looked_for_only_where_the_display_names_them_gr_7() {
    // GR-7: a display that does not advertise the extension gets no
    // entry point, whatever EGL would hand out for the name.
    assert!(dmabuf_queries("EGL_KHR_surfaceless_context").is_none());
    assert!(dmabuf_queries("EGL_EXT_image_dma_buf_import_modifiers").is_some());
}

/// The entry points found by name are called as their specification's
/// signatures, and what they refuse comes back as EGL's failure.
///
/// Verifies: GR-7
#[test]
fn a_string_egl_does_not_know_is_its_failure_with_the_code_read_back() {
    // Requirement: a failed eglQueryString is said as the failure it is,
    // never read as an empty string (an empty extension list would say
    // "lacks EGL_..." for a query that failed). Technique: partition of
    // the names into one EGL knows and one it does not. Oracle: the EGL
    // 1.5 specification, 3.3: an unknown name is EGL_BAD_PARAMETER
    // (0x300C), and EGL_EXTENSIONS of an initialised display is a list.
    let handle = surfaceless();
    assert!(matches!(
        query_string(&handle, EGL_NONE),
        Err(Error::StringQuery {
            name: EGL_NONE,
            code: 0x300C
        })
    ));
    let extensions = query_string(&handle, EGL_EXTENSIONS).expect("the extensions");
    assert!(
        has(&extensions, "EGL_KHR_surfaceless_context"),
        "{extensions}"
    );
}

#[test]
fn a_format_the_display_does_not_import_has_its_modifiers_refused_gr_7() {
    // GR-7: the entry point is called only on a display that advertises
    // it, and what it refuses comes back as EGL's failure, said: fourcc 0
    // is no format (EGL_BAD_PARAMETER).
    let handle = surfaceless();
    let extensions = query_string(&handle, EGL_EXTENSIONS).expect("the extensions");
    let queries = dmabuf_queries(&extensions).expect("the dmabuf queries");
    assert!(matches!(
        queries.modifier_count(&handle, 0),
        Err(Error::Dmabuf { code: 0x300C })
    ));
    assert!(matches!(
        queries.modifiers(&handle, 0, 1),
        Err(Error::Dmabuf { code: 0x300C })
    ));
}

/// An image's attribute list without `EGL_NONE` is refused before EGL is
/// called, what EGL refuses comes back as its code, and nothing is bound
/// to an image that was not made.
///
/// Verifies: GR-2, GR-15
#[test]
fn an_image_list_unterminated_or_refused_by_egl_makes_no_image_gr_2_gr_15() {
    // GR-2: a list without EGL_NONE is refused before the call; GR-15:
    // what EGL refuses -- an image of no size, of no format, of no plane
    // (EGL_BAD_PARAMETER) -- comes back as its code, and nothing is
    // bound to an image that was not made.
    let handle = surfaceless();
    let mut bound = false;
    // A pair whose value is EGL_NONE's number ends no list.
    for unterminated in [vec![0x3057, 1], vec![0x3057, EGL_NONE as isize]] {
        let unterminated = ImageAttributes {
            numbers: unterminated,
            described: std::marker::PhantomData,
        };
        assert!(matches!(
            with_dmabuf_image(&handle, &unterminated, |_| bound = true),
            Err(Error::Import {
                code: EGL_BAD_ATTRIBUTE
            })
        ));
    }
    let empty = ImageAttributes {
        numbers: vec![EGL_NONE as isize],
        described: std::marker::PhantomData,
    };
    assert!(matches!(
        with_dmabuf_image(&handle, &empty, |_| bound = true),
        Err(Error::Import { code: 0x300C })
    ));
    assert!(!bound);
    // GR-7: GL_OES_EGL_image's entry point only where it is named.
    assert!(image_targets("GL_OES_EGL_image_external").is_none());
    assert!(image_targets("GL_OES_EGL_image").is_some());
}

/// Technique: boundary values of the stride against a row of four
/// bytes a pixel, and of the counts' arithmetic. Oracle: GR-18 -- the
/// slice a mapping is handed on as ends at the last row's last byte,
/// at the stride GBM gave; none is handed on where the stride is
/// shorter than a row, the mapping has no row, or the count overflows.
///
/// Verifies: GR-18
#[test]
fn an_object_is_made_in_the_one_format_its_mapping_counts_gr_18() {
    // GR-18: ARGB8888 alone, four bytes a pixel -- a pixel of one row
    // is a mapping of four bytes, at any stride that holds it.
    assert_eq!(OBJECT_FORMAT, Format::Argb8888);
    assert_eq!(OBJECT_FORMAT.fourcc(), u32::from_le_bytes(*b"AR24"));
    assert_eq!(OBJECT_FORMAT.bytes_per_pixel(), 4);
    assert_eq!(mapped_bytes(1, 1, 4).ok(), Some(4));
    assert_eq!(mapped_bytes(1, 2, 4).ok(), Some(8));
    assert!(mapped_bytes(1, 2, 3).is_err(), "a stride short of a pixel");
}

/// Technique: boundary values of the stride against a row of four
/// bytes a pixel, and of the counts' arithmetic. Oracle: GR-18 -- the
/// slice a mapping is handed on as ends at the last row's last byte,
/// at the stride GBM gave; none is handed on where the stride is
/// shorter than a row, the mapping has no row, or the count overflows.
///
/// Verifies: GR-18
#[test]
fn a_mapping_is_handed_on_as_exactly_its_rows_at_their_stride_gr_18() {
    let bytes = |width, height, stride| mapped_bytes(width, height, stride).ok();
    // 64 by 64 at the plane's own stride, and at a wider one: the last
    // row's padding is not the mapping's.
    assert_eq!(bytes(64, 64, 256), Some(64 * 256));
    assert_eq!(bytes(64, 64, 512), Some(63 * 512 + 256));
    assert_eq!(bytes(64, 1, 4096), Some(256));
    assert_eq!(bytes(0, 1, 0), Some(0), "an empty row is a row");
    // A stride a byte short of a row hands on nothing, nor does a
    // mapping of no row, nor a row of u32::MAX pixels, which no stride
    // of u32 holds.
    assert_eq!(bytes(64, 64, 255), None);
    assert_eq!(bytes(64, 0, 256), None);
    assert_eq!(bytes(u32::MAX, 2, u32::MAX), None);
    let refused = mapped_bytes(64, 64, 255).expect_err("short of a row");
    assert_eq!(refused.kind(), std::io::ErrorKind::InvalidData);
    assert_eq!(
        refused.to_string(),
        "GBM mapped 64 rows of 64 pixels 255 bytes apart, which no slice of them covers"
    );
}

/// Technique: equivalence partitions of a buffer's planes -- none,
/// one, four, five -- and boundary values of a stride and an offset
/// against C's `int`. Oracle: GR-21 -- the request names as many
/// descriptors as it carries, each plane's numbers in its place, the
/// slots past them nought, and none is made of a buffer GBM's
/// structure cannot describe.
///
/// Verifies: GR-21
#[test]
fn an_import_request_names_each_plane_and_no_other_gr_21() {
    let null = std::fs::File::open("/dev/null").expect("/dev/null");
    let plane = |stride, offset| ImportPlane {
        fd: null.as_fd(),
        stride,
        offset,
    };
    let described = (1920, 1080, u32::from_le_bytes(*b"NV12"), 7);
    let request =
        import_request(described, &[plane(2048, 0), plane(2048, 2048 * 1088)]).expect("two");
    let fd = null.as_raw_fd();
    assert_eq!(
        request,
        GbmImportFdModifierData {
            width: 1920,
            height: 1080,
            format: u32::from_le_bytes(*b"NV12"),
            num_fds: 2,
            fds: [fd, fd, 0, 0],
            strides: [2048, 2048, 0, 0],
            offsets: [0, 2048 * 1088, 0, 0],
            modifier: 7,
        }
    );
    assert_eq!(
        import_request(described, &[plane(1, 0); 4])
            .expect("four")
            .num_fds,
        4
    );
    for refused in [
        import_request(described, &[]),
        import_request(described, &[plane(1, 0); 5]),
        import_request(described, &[plane(u32::MAX, 0)]),
        import_request(described, &[plane(4, 1 << 31)]),
    ] {
        let refused = refused.expect_err("no request");
        assert_eq!(refused.kind(), std::io::ErrorKind::InvalidInput);
    }
    assert!(import_request(described, &[plane(i32::MAX.cast_unsigned(), 0)]).is_ok());
}

/// A slice shorter than what GL reads is refused before the call.
///
/// Verifies: GR-4
#[test]
fn short_pixels_never_reach_gl_gr_4() {
    // GR-4: refused before the call, so no context is even needed.
    assert!(!texture_image(2, 2, 2, &[0; 15]));
    assert!(!texture_sub_image(0, 0, 2, 2, 3, &[0; 19]));
}

/// A list that does not end with `EGL_NONE` is refused before EGL is
/// called.
///
/// Verifies: GR-2
#[test]
fn an_attribute_list_without_its_end_is_refused_gr_2() {
    // GR-2: the list that does not end with EGL_NONE never reaches EGL.
    let failed = |code| Error::Context { code };
    for unterminated in [&[][..], &[0x3040, 4]] {
        assert!(matches!(
            terminated(unterminated, failed),
            Err(Error::Context {
                code: EGL_BAD_ATTRIBUTE
            })
        ));
        assert!(matches!(
            create_context(&surfaceless(), None, unterminated),
            Err(Error::Context {
                code: EGL_BAD_ATTRIBUTE
            })
        ));
    }
    assert!(terminated(&[0x3040, 4, EGL_NONE], failed).is_ok());
}

/// The bytes GL reads are counted with checked arithmetic, and a slice
/// one byte short of them is refused.
///
/// Verifies: GR-4
#[test]
fn pixels_short_of_what_gl_reads_are_refused_gr_4() {
    // GR-4: two rows of two pixels, at a row length of three pixels: GL
    // reads one whole row and the second's first two pixels.
    assert_eq!(bytes_read(2, 2, 3), Some(12 + 8));
    assert!(covers(&[0; 20], 2, 2, 3));
    assert!(!covers(&[0; 19], 2, 2, 3));
    // A row length shorter than the width would make rows overlap.
    assert!(!covers(&[0; 64], 4, 1, 3));
    // No rows, and a size that does not fit, are no reads at all.
    assert_eq!(bytes_read(1, 0, 1), None);
    assert_eq!(bytes_read(u32::MAX, u32::MAX, u32::MAX), None);
}

/// A null address is no function, and a name that is no C string never
/// reaches EGL.
///
/// Verifies: GR-6, GR-7
#[test]
fn an_entry_point_egl_does_not_have_is_none_gr_7() {
    // GR-7: no address, no function.
    assert!(proc_address("eglAtomosHasNoSuchEntryPoint").is_none());
    // GR-6: a name with a NUL inside it never reaches EGL.
    assert!(proc_address("eglQueryString\0").is_none());
    assert!(proc_address("eglQueryString").is_some());
}

/// EGL answers through the foreign declarations as egl.h gives them.
///
/// Verifies: GR-11
#[test]
fn egl_s_strings_are_read_through_the_declared_signatures_gr_11() {
    // GR-11: a declaration that differed from egl.h would hand EGL the
    // wrong arguments, and no extension string would come back.
    let extensions = query_string(&surfaceless(), EGL_EXTENSIONS).expect("the extensions");
    assert!(
        extensions.contains("EGL_KHR_surfaceless_context"),
        "{extensions}"
    );
}

/// The driver's name is asked only of a display that names
/// `EGL_MESA_query_driver`, and Mesa names one for the surfaceless
/// display.
///
/// Verifies: GR-7
#[test]
fn the_driver_name_is_asked_only_where_the_display_names_the_extension_gr_7() {
    let display = surfaceless();
    assert!(driver_queries("EGL_KHR_surfaceless_context").is_none());
    let extensions = query_string(&display, EGL_EXTENSIONS).expect("the extensions");
    let driver = driver_queries(&extensions)
        .expect("Mesa's display names EGL_MESA_query_driver")
        .name(&display)
        .expect("the driver's name");
    assert_ne!(driver, "");
}

/// The device queries are looked up only where EGL's client extensions
/// name all three extensions choosing a device needs, the first missing
/// one said by name, and a missing entry point by its own name.
///
/// Verifies: GR-7, GR-25
#[test]
fn the_device_queries_are_looked_for_only_where_egl_names_them_gr_7() {
    // GR-7: a client extension is EGL's own, of no display; where one is
    // missing, no entry point is looked for (`never` panics if one is).
    let [enumeration, query, platform] = super::DEVICE_EXTENSIONS;
    let mut words = [0_u8; 2];
    let [devices, string]: [*mut c_void; 2] =
        [(&raw mut words[0]).cast(), (&raw mut words[1]).cast()];
    let [devices_name, string_name] = ["eglQueryDevicesEXT", "eglQueryDeviceStringEXT"];
    // Each of the two names its own address, any other name none.
    let both = |name: &str| {
        [(devices_name, devices), (string_name, string)]
            .into_iter()
            .find_map(|(known, address)| (known == name).then_some(address))
    };
    let never = |name: &str| -> Option<*mut c_void> { panic!("looked for {name}") };
    let refused = |client: &[&str]| match device_entry_points(never, &client.join(" ")) {
        Err(Error::EglClientExtension { name }) => name,
        other => panic!("{other:?}"),
    };
    assert_eq!(refused(&[]), enumeration);
    assert_eq!(refused(&[enumeration, platform]), query);
    assert_eq!(refused(&[enumeration, query]), platform);
    // Each name's own address, in order; an entry point EGL lacks is said
    // by its name, the first missing first, never as an extension.
    let all = [platform, query, enumeration].join(" ");
    assert_eq!(
        device_entry_points(both, &all).ok(),
        Some([devices, string])
    );
    let lacking = |lacks: fn(&str) -> bool| match device_entry_points(
        |name: &str| both(name).filter(|_| !lacks(name)),
        &all,
    ) {
        Err(Error::EntryPoint { name }) => name,
        other => panic!("{other:?}"),
    };
    assert_eq!(lacking(|name| name.ends_with("StringEXT")), string_name);
    assert_eq!(lacking(|name| name == "eglQueryDevicesEXT"), devices_name);
    assert_eq!(lacking(|_| true), devices_name);
    // GR-25: the client extensions are EGL_NO_DISPLAY's, and Mesa's name
    // all three.
    let client = client_extensions().expect("EGL's client extensions");
    assert!(device_queries(&client).is_ok(), "{client}");
}

/// The machine's devices are read into an array of the size EGL is told,
/// each a handle EGL keeps and gives again, and a device's strings are
/// copied or refused with EGL's code: its extensions, a name it does not
/// know, and its render node's file. The specification:
/// `EGL_EXT_device_query` (Khronos), a name the device does not know being
/// `EGL_BAD_PARAMETER` and null, and GR-11's declarations as eglext.h
/// gives them, without which no string would come back.
///
/// Verifies: GR-5, GR-6, GR-11, GR-25
#[test]
fn every_device_egl_names_is_a_handle_it_gives_again_gr_25() {
    let client = client_extensions().expect("EGL's client extensions");
    let queries = device_queries(&client).expect("the device queries");
    let count = queries.device_count().expect("the count");
    let devices = queries.devices(count).expect("the devices");
    // GR-25: at least Mesa's software rasteriser; the same handles in the
    // same order when asked again, as EGL keeps its devices.
    let first = *devices.first().expect("a device");
    assert_eq!(queries.devices(count).expect("the devices again"), devices);
    // GR-5: fewer than there are, the count EGL returns clamped to the
    // array.
    assert_eq!(queries.devices(1).expect("one device"), [first]);
    // Each one's extensions are a string of its own, copied (GR-6): Mesa's
    // software device, or a DRM device, whose render node's file is named,
    // or -- Mesa's software device -- none, and no error.
    for device in &devices {
        let extensions = queries
            .string(*device, EGL_EXTENSIONS)
            .map(String::from_utf8)
            .expect("the device's extensions")
            .expect("ASCII");
        let software = extensions.contains("EGL_MESA_device_software");
        assert!(
            software || extensions.contains("EGL_EXT_device_drm"),
            "{extensions}"
        );
        let node = queries.string(*device, EGL_DRM_RENDER_NODE_FILE_EXT);
        assert!(
            node.as_ref()
                .is_ok_and(|node| node.starts_with(b"/dev/dri/renderD"))
                || (node == Err(0x3000) && software),
            "{node:?} {extensions}"
        );
    }
    // EGL_BAD_PARAMETER: no string of that name, read back at once.
    assert_eq!(queries.string(first, 0x1234), Err(0x300C));
    // A handle moves between threads as EGL lets it (GR-25): asked on
    // another, it names the same device.
    let elsewhere = std::thread::spawn(move || {
        queries
            .string(first, EGL_EXTENSIONS)
            .expect("the device's extensions there")
    })
    .join()
    .expect("the other thread");
    assert_eq!(
        elsewhere,
        queries.string(first, EGL_EXTENSIONS).expect("here")
    );
}

/// An upload reads its slice by the unpack state it set itself, whatever
/// another left.
///
/// Verifies: GR-4
#[test]
fn an_upload_sets_the_unpack_state_it_is_read_by_gr_4() {
    // GR-4: whatever unpack state the context was left in -- a row
    // length, skipped rows and pixels, an alignment of eight -- the
    // upload sets its own, so GL reads the slice it was handed and no
    // byte past it. Two rows of a stride of three pixels, the third of
    // each never read.
    let mut renderer =
        Renderer::new(&Display::surfaceless().expect("the display")).expect("a renderer");
    let size = Size {
        width: 2,
        height: 2,
    };
    let mut output = renderer.offscreen(size).expect("an output");
    let red = [255, 0, 0, 255];
    let pixels: Vec<u8> = [red, red, [9; 4], red, red, [9; 4]].concat();
    renderer.context.current(None).expect("current");
    let unpacked = || {
        pixel_store(GL_UNPACK_ROW_LENGTH, 1000);
        pixel_store(GL_UNPACK_SKIP_ROWS, 5);
        pixel_store(GL_UNPACK_SKIP_PIXELS, 7);
        pixel_store(GL_UNPACK_ALIGNMENT, 8);
    };
    unpacked();
    let texture = renderer
        .upload(Format::Abgr8888, size, 12, &pixels)
        .expect("the texture");
    unpacked();
    renderer
        .update(&texture, Rect::of(size), 12, &pixels)
        .expect("the update");
    let mut frame = renderer.frame(&mut output).expect("a frame");
    frame.draw(
        &texture,
        Rect::of(size),
        Rect::of(size),
        1.0,
        &[Rect::of(size)],
    );
    frame.finish().expect("the frame");
    let drawn = renderer.read(&output, Rect::of(size)).expect("the pixels");
    assert_eq!(drawn, red.repeat(4));
}

/// A fence of the renderer's context signals for a thread that has no
/// context, and goes there.
///
/// Verifies: GR-19
#[test]
fn a_fence_made_on_the_renderer_s_thread_is_waited_for_on_another_gr_19() {
    let display = Display::surfaceless().expect("the display");
    let mut renderer = Renderer::new(&display).expect("a renderer");
    let size = Size {
        width: 8,
        height: 8,
    };
    let mut output = renderer.offscreen(size).expect("an output");
    let mut frame = renderer.frame(&mut output).expect("a frame");
    frame.clear(Colour::BLACK, &[Rect::of(size)]);
    frame.finish().expect("the frame");
    // The renderer's context is current on this thread.
    let fence = create_fence(&display.inner.handle).expect("a fence");
    flush();
    let waited = std::thread::spawn(move || {
        let waited = wait_fence(&fence, Timeout::Answer.duration());
        // Destroyed on this thread, its wait ended.
        drop(fence);
        waited
    })
    .join()
    .expect("the waiting thread");
    assert!(matches!(waited, Ok(true)), "{waited:?}");
}

/// Verifies: GR-20
#[test]
fn a_pack_buffer_is_read_whole_and_holds_what_the_frame_drew_gr_20() {
    let display = Display::surfaceless().expect("the display");
    let mut renderer = Renderer::new(&display).expect("a renderer");
    let size = Size {
        width: 3,
        height: 2,
    };
    let mut output = renderer.offscreen(size).expect("an output");
    let mut frame = renderer.frame(&mut output).expect("a frame");
    frame.clear(Colour::BLACK, &[Rect::of(size)]);
    let red = Colour {
        red: 1.0,
        green: 0.0,
        blue: 0.0,
        alpha: 1.0,
    };
    let corner = Rect {
        x: 2,
        y: 1,
        width: 1,
        height: 1,
    };
    frame.fill(corner, red, &[Rect::of(size)]);
    frame.finish().expect("the frame");
    let drawn = renderer.read(&output, Rect::of(size)).expect("the pixels");
    let length = bytes_read(3, 2, 3).expect("a length");
    let buffer = create_buffer();
    bind_pack_buffer(buffer);
    pack_buffer_storage(length);
    read_pixels_packed(0, 0, 3, 2);
    assert_eq!(read_pack_buffer(length).as_deref(), Some(drawn.as_slice()));
    assert_eq!(&drawn[5 * 4..], [255, 0, 0, 255]);
    // Read twice: each mapping is its own, and unmapped again.
    assert_eq!(read_pack_buffer(length), Some(drawn));
    bind_pack_buffer(0);
    delete_buffer(buffer);
    assert_eq!(super::gl_error(), crate::khronos::GL_NO_ERROR);
}

/// The counting allocator hands an allocation on and counts it once.
///
/// Verifies: GR-12
#[test]
fn a_warm_frame_allocates_nothing_gr_12() {
    // Desktop quality FL-11. GR-12: the counting allocator hands every
    // call on, and counts: one box is one allocation.
    let before = allocations();
    drop(std::hint::black_box(Box::new(1_u8)));
    assert_eq!(allocations() - before, 1);
    let mut renderer =
        Renderer::new(&Display::surfaceless().expect("the display")).expect("a renderer");
    let size = Size {
        width: 64,
        height: 64,
    };
    let mut output = renderer.offscreen(size).expect("an output");
    let texture = renderer
        .upload(
            Format::Argb8888,
            Size {
                width: 16,
                height: 16,
            },
            64,
            &[128; 1024],
        )
        .expect("a texture");
    let damage = [Rect::of(size)];
    let mut draw = |renderer: &mut Renderer| {
        let mut frame = renderer.frame(&mut output).expect("a frame");
        frame.clear(Colour::BLACK, &damage);
        for corner in 0..4 {
            let at = Rect {
                x: corner * 16,
                y: corner * 8,
                width: 16,
                height: 16,
            };
            frame.draw(&texture, Rect::of(texture.size()), at, 1.0, &damage);
            frame.fill(at, Colour::TRANSPARENT, &damage);
        }
        frame.finish().expect("the frame");
    };
    for _ in 0..20 {
        draw(&mut renderer);
    }
    let before = allocations();
    for _ in 0..100 {
        draw(&mut renderer);
    }
    assert_eq!(allocations() - before, 0, "allocations in 100 warm frames");
}
