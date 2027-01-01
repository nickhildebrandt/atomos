// SPDX-License-Identifier: Apache-2.0

//! `zwp_linux_dmabuf_v1` over the wire, per version: the global's version
//! by the device, the formats told at binding before version 4 and the
//! feedback from it, buffers of real DMA-BUFs (`/dev/udmabuf`) made and
//! imported, and a hostile client's every refusal -- each ending that
//! client alone, or failing its buffer. Its planes' bound, shared with the
//! pools, is `tests/descriptors.rs`'s.

mod common;

use std::fs::File;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::FileExt as _;

use atomos_wayland::geometry::Size;
use atomos_wayland::linux_dmabuf::{
    DMABUF_VERSION, DMABUF_VERSION_WITHOUT_DEVICE, DmabufState, Format, FormatTable,
    MOST_SURFACE_FEEDBACKS,
};
use atomos_wayland_harness::{
    AR24, DEVICE, FORMATS, IMPLICIT, Imported, NV12, Verdict, X_TILED, XR24,
};
use atomos_wayland_protocols::linux_dmabuf::client::zwp_linux_buffer_params_v1::{
    self, Flags, ZwpLinuxBufferParamsV1,
};
use atomos_wayland_protocols::linux_dmabuf::client::zwp_linux_dmabuf_feedback_v1::{
    self, Event as Told,
};
use atomos_wayland_protocols::linux_dmabuf::client::zwp_linux_dmabuf_v1::{self, ZwpLinuxDmabufV1};
use wayland_client::protocol::wl_buffer::WlBuffer;
use wayland_client::{Proxy, WEnum};

use common::client::Event;
use common::{PAGE, World, memory, udmabuf_page};

/// `zwp_linux_buffer_params_v1.error`'s codes, as the protocol numbers
/// them.
const ALREADY_USED: u32 = 0;
const PLANE_INDEX: u32 = 1;
const PLANE_SET: u32 = 2;
const INCOMPLETE: u32 = 3;
const INVALID_FORMAT: u32 = 4;
const INVALID_DIMENSIONS: u32 = 5;
const OUT_OF_BOUNDS: u32 = 6;
const INVALID_WL_BUFFER: u32 = 7;

/// The params object's interface, as an error names it.
const PARAMS: &str = "zwp_linux_buffer_params_v1";

/// The global bound at `version`, with a params object of it.
fn params(world: &mut World, version: u32) -> (ZwpLinuxDmabufV1, ZwpLinuxBufferParamsV1) {
    let dmabuf: ZwpLinuxDmabufV1 = world.bind(version);
    let params = dmabuf.create_params(&world.queue(), ());
    world.pump();
    (dmabuf, params)
}

/// `fd` added as plane `index`, at `offset` and `stride`, of `modifier`.
fn add(
    params: &ZwpLinuxBufferParamsV1,
    fd: &impl AsFd,
    index: u32,
    place: (u32, u32),
    modifier: u64,
) {
    let [high, low] =
        [modifier >> 32, modifier & 0xffff_ffff].map(|half| u32::try_from(half).expect("32 bits"));
    params.add(fd.as_fd(), index, place.0, place.1, high, low);
}

/// The buffers `created` told of, and whether `failed` came, in the
/// events heard.
fn outcome(events: &[Event]) -> (Vec<WlBuffer>, bool) {
    let mut created = Vec::new();
    let mut failed = false;
    for event in events {
        match event {
            Event::Params(_, zwp_linux_buffer_params_v1::Event::Created { buffer }) => {
                created.push(buffer.clone());
            }
            Event::Params(_, zwp_linux_buffer_params_v1::Event::Failed) => failed = true,
            _ => {}
        }
    }
    (created, failed)
}

#[test]
fn the_global_is_version_five_with_a_device_and_three_without() {
    let mut world = World::new();
    let offered = |world: &World| {
        world
            .heard
            .globals
            .iter()
            .filter(|global| global.interface == "zwp_linux_dmabuf_v1")
            .map(|global| global.version)
            .collect::<Vec<_>>()
    };
    assert_eq!(offered(&world), [5]);
    assert_eq!(world.server.dmabuf.version(), DMABUF_VERSION);
    let deviceless = DmabufState::new::<atomos_wayland_harness::Harness>(
        &world.handle(),
        FormatTable::new(FORMATS).expect("a table"),
        None,
    );
    world.pump();
    assert_eq!(deviceless.version(), DMABUF_VERSION_WITHOUT_DEVICE);
    assert_eq!(offered(&world), [5, 3]);
    assert_ne!(deviceless.global(), world.server.dmabuf.global());
}

#[test]
fn before_version_four_binding_tells_each_modifier_or_each_format_once() {
    let mut world = World::new();
    let _deviceless = DmabufState::new::<atomos_wayland_harness::Harness>(
        &world.handle(),
        FormatTable::new(FORMATS).expect("a table"),
        None,
    );
    // Version 3 tells every row as a modifier, in the table's order.
    let _three: ZwpLinuxDmabufV1 = world.bind_last(3);
    let told: Vec<(u32, u64)> = world
        .heard()
        .into_iter()
        .map(|event| match event {
            Event::Dmabuf(zwp_linux_dmabuf_v1::Event::Modifier {
                format,
                modifier_hi,
                modifier_lo,
            }) => (
                format,
                u64::from(modifier_hi) << 32 | u64::from(modifier_lo),
            ),
            other => panic!("a modifier, not {other:?}"),
        })
        .collect();
    assert_eq!(
        told,
        [
            (NV12, 0),
            (AR24, 0),
            (AR24, X_TILED),
            (XR24, 0),
            (XR24, IMPLICIT)
        ]
    );
    // Versions 1 and 2 tell each format of a linear layout or its
    // creator's once, XRGB with both among them.
    for version in [1, 2] {
        let _older: ZwpLinuxDmabufV1 = world.bind_last(version);
        let told: Vec<u32> = world
            .heard()
            .into_iter()
            .map(|event| match event {
                Event::Dmabuf(zwp_linux_dmabuf_v1::Event::Format { format }) => format,
                other => panic!("a format, not {other:?}"),
            })
            .collect();
        assert_eq!(told, [NV12, AR24, XR24], "version {version}");
    }
    // From version 4 on, binding tells nothing: the feedback does.
    for version in [4, 5] {
        let _feedback_kind: ZwpLinuxDmabufV1 = world.bind(version);
        assert!(world.heard().is_empty(), "version {version}");
    }
}

#[test]
fn a_feedback_names_the_table_the_device_and_one_tranche_of_every_row() {
    let mut world = World::new();
    let surface = world.surface();
    for version in [4, 5] {
        let dmabuf: ZwpLinuxDmabufV1 = world.bind(version);
        let default = dmabuf.get_default_feedback(&world.queue(), ());
        let of_surface = dmabuf.get_surface_feedback(&surface, &world.queue(), ());
        let events = world.heard();
        for feedback in [&default, &of_surface] {
            let said: Vec<&zwp_linux_dmabuf_feedback_v1::Event> = events
                .iter()
                .filter_map(|event| match event {
                    Event::DmabufFeedback(id, event) if *id == feedback.id() => Some(event),
                    _ => None,
                })
                .collect();
            let [
                zwp_linux_dmabuf_feedback_v1::Event::FormatTable { fd, size },
                zwp_linux_dmabuf_feedback_v1::Event::MainDevice { device },
                zwp_linux_dmabuf_feedback_v1::Event::TrancheTargetDevice { device: target },
                zwp_linux_dmabuf_feedback_v1::Event::TrancheFlags { flags },
                zwp_linux_dmabuf_feedback_v1::Event::TrancheFormats { indices },
                zwp_linux_dmabuf_feedback_v1::Event::TrancheDone,
                zwp_linux_dmabuf_feedback_v1::Event::Done,
            ] = said.as_slice()
            else {
                panic!("version {version}: a feedback of one tranche, not {said:?}");
            };
            // The table, read as a client maps it: each row once, in order.
            assert_eq!(*size, 80);
            let mut rows = vec![0; 80];
            File::from(fd.try_clone().expect("the table again"))
                .read_exact_at(&mut rows, 0)
                .expect("the table read");
            let read: Vec<Format> = rows
                .as_chunks::<16>()
                .0
                .iter()
                .map(|row| Format {
                    fourcc: u32::from_ne_bytes(row[..4].try_into().expect("4 bytes")),
                    modifier: u64::from_ne_bytes(row[8..].try_into().expect("8 bytes")),
                })
                .collect();
            let mut sorted = FORMATS.to_vec();
            sorted.sort_unstable();
            assert_eq!(read, sorted);
            assert_eq!(*device, DEVICE.to_ne_bytes());
            assert_eq!(target, device);
            assert_eq!(
                *flags,
                WEnum::Value(zwp_linux_dmabuf_feedback_v1::TrancheFlags::empty())
            );
            assert_eq!(*indices, [0_u16, 1, 2, 3, 4].map(u16::to_ne_bytes).concat());
        }
    }
    world.assert_served();
}

/// The events each of `feedbacks` heard in `events`, as a list per
/// feedback.
fn told_each<'a>(
    events: &'a [Event],
    feedbacks: &[&zwp_linux_dmabuf_feedback_v1::ZwpLinuxDmabufFeedbackV1],
) -> Vec<Vec<&'a zwp_linux_dmabuf_feedback_v1::Event>> {
    feedbacks
        .iter()
        .map(|feedback| {
            events
                .iter()
                .filter_map(|event| match event {
                    Event::DmabufFeedback(id, event) if *id == feedback.id() => Some(event),
                    _ => None,
                })
                .collect()
        })
        .collect()
}

/// Verifies: M22.70 (the scanout tranche). Technique: state-transition,
/// boundary. Oracle: specification (linux-dmabuf's feedback, a tranche
/// flagged `scanout` before the default one).
#[test]
fn a_surface_s_feedback_is_told_its_scanout_tranche_first_and_the_default_again() {
    let mut world = World::new();
    let surface = world.surface();
    let dmabuf: ZwpLinuxDmabufV1 = world.bind(DMABUF_VERSION);
    // One past the surface's bound: the last is never told a tranche.
    let feedbacks: Vec<_> = (0..=MOST_SURFACE_FEEDBACKS)
        .map(|_| dmabuf.get_surface_feedback(&surface, &world.queue(), ()))
        .collect();
    let default = dmabuf.get_default_feedback(&world.queue(), ());
    let _ = world.heard();
    let served = world
        .on_server::<atomos_wayland_protocols::wayland::server::wl_surface::WlSurface>(&surface);
    let id = atomos_wayland_server::Resource::id(&served);
    let xrgb = |format: Format| format.fourcc == XR24;
    world.server.dmabuf.tell_scanout(&id, Some(&xrgb));
    let events = world.heard();
    let all: Vec<_> = feedbacks.iter().chain([&default]).collect();
    let told = told_each(&events, &all);
    for (index, said) in told.iter().enumerate() {
        if index >= MOST_SURFACE_FEEDBACKS {
            assert!(said.is_empty(), "past the bound, and the default's");
            continue;
        }
        let [
            Told::FormatTable { .. },
            Told::MainDevice { .. },
            Told::TrancheTargetDevice { .. },
            Told::TrancheFlags { flags: scanout },
            Told::TrancheFormats { indices: taken },
            Told::TrancheDone,
            Told::TrancheTargetDevice { .. },
            Told::TrancheFlags { flags },
            Told::TrancheFormats { indices },
            Told::TrancheDone,
            Told::Done,
        ] = said.as_slice()
        else {
            panic!("a feedback of two tranches, not {said:?}");
        };
        assert_eq!(
            *scanout,
            WEnum::Value(zwp_linux_dmabuf_feedback_v1::TrancheFlags::SCANOUT)
        );
        // XRGB's two rows, in the table's order.
        assert_eq!(*taken, [3_u16, 4].map(u16::to_ne_bytes).concat());
        assert_eq!(
            *flags,
            WEnum::Value(zwp_linux_dmabuf_feedback_v1::TrancheFlags::empty())
        );
        assert_eq!(*indices, [0_u16, 1, 2, 3, 4].map(u16::to_ne_bytes).concat());
    }
    // None, or a plane that takes none of the rows: the default alone.
    let nothing = |_: Format| false;
    world.server.dmabuf.tell_scanout(&id, Some(&nothing));
    world.server.dmabuf.tell_scanout(&id, None);
    let events = world.heard();
    let told = told_each(&events, &all);
    assert_eq!(
        told[0].len(),
        14,
        "two feedbacks of one tranche: {:?}",
        told[0]
    );
    world.assert_served();
}

#[test]
fn a_buffer_of_a_dmabuf_is_imported_when_made_and_told_when_destroyed() {
    let mut world = World::new();
    let (dmabuf, params) = params(&mut world, DMABUF_VERSION);
    let fd = udmabuf_page();
    // 16 by 16 pixels of linear ARGB, 64 bytes a row.
    add(&params, &fd, 0, (0, 64), 0);
    params.create(16, 16, AR24, Flags::empty());
    let (created, failed) = outcome(&world.heard());
    assert!(!failed);
    let [buffer] = created.as_slice() else {
        panic!("one buffer made, not {created:?}");
    };
    assert_eq!(
        world.server.imported,
        [Imported {
            id: 0,
            size: Size::new(16, 16),
            format: Format {
                fourcc: AR24,
                modifier: 0
            },
            planes: vec![(0, 64)],
            y_inverted: false,
        }]
    );
    // Made at once, two planes of NV12 in one DMA-BUF, upside down.
    let at_once = dmabuf.create_params(&world.queue(), ());
    add(&at_once, &fd, 0, (0, 16), 0);
    add(&at_once, &fd, 1, (256, 16), 0);
    let immediate = at_once.create_immed(16, 16, NV12, Flags::Y_INVERT, &world.queue(), ());
    world.pump();
    assert_eq!(
        world.server.imported.last(),
        Some(&Imported {
            id: 1,
            size: Size::new(16, 16),
            format: Format {
                fourcc: NV12,
                modifier: 0
            },
            planes: vec![(0, 16), (256, 16)],
            y_inverted: true,
        })
    );
    // A buffer made is shown as any other: attached and committed.
    let surface = world.surface();
    surface.attach(Some(&immediate), 0, 0);
    surface.commit();
    world.assert_served();
    assert_eq!(world.server.committed.len(), 1);
    // Destroyed, each is told, and the params objects go with no effect.
    buffer.destroy();
    params.destroy();
    at_once.destroy();
    world.pump();
    assert_eq!(world.server.dmabufs_destroyed, [0]);
    surface.attach(None, 0, 0);
    surface.commit();
    immediate.destroy();
    dmabuf.destroy();
    world.pump();
    assert_eq!(world.server.dmabufs_destroyed, [0, 1]);
    world.assert_served();
}

/// What a client asks of a params object.
type Asked<'a> = Box<dyn Fn(&ZwpLinuxBufferParamsV1) + 'a>;

#[test]
fn a_buffer_its_client_could_not_foresee_failing_fails_without_ending_it() {
    let mut world = World::new();
    let fd = udmabuf_page();
    let not_a_dmabuf = memory(PAGE);
    let mut cases: Vec<(&str, u32, Asked<'_>)> = Vec::new();
    cases.push((
        "a memfd, no DMA-BUF",
        DMABUF_VERSION,
        Box::new(|params| {
            add(params, &not_a_dmabuf, 0, (0, 64), 0);
            params.create(16, 16, AR24, Flags::empty());
        }),
    ));
    cases.push((
        "an interlaced buffer",
        DMABUF_VERSION,
        Box::new(|params| {
            add(params, &fd, 0, (0, 64), 0);
            params.create(16, 16, AR24, Flags::INTERLACED);
        }),
    ));
    cases.push((
        "a flag the protocol lacks",
        DMABUF_VERSION,
        Box::new(|params| {
            add(params, &fd, 0, (0, 64), 0);
            params.create(16, 16, AR24, Flags::from_bits_retain(8));
        }),
    ));
    cases.push((
        "planes of two modifiers before version 5",
        4,
        Box::new(|params| {
            add(params, &fd, 0, (0, 16), 0);
            add(params, &fd, 1, (256, 16), X_TILED);
            params.create(16, 16, NV12, Flags::empty());
        }),
    ));
    for (case, version, asked) in &cases {
        let (_dmabuf, params) = params(&mut world, *version);
        asked(&params);
        let (created, failed) = outcome(&world.heard());
        assert!(failed && created.is_empty(), "{case}");
        world.assert_served();
    }
    assert_eq!(world.server.imported, Vec::<Imported>::new());
    // What the compositor refuses to import fails as well.
    world.server.verdict = Verdict::Refused("the importer refused it");
    let (_dmabuf, refused) = params(&mut world, DMABUF_VERSION);
    add(&refused, &fd, 0, (0, 64), 0);
    refused.create(16, 16, AR24, Flags::empty());
    assert_eq!(outcome(&world.heard()), (Vec::new(), true));
    world.assert_served();
    // And so does a buffer where the compositor imports none any more.
    world.server.verdict = Verdict::Unimported;
    let (_dmabuf, unimported) = params(&mut world, DMABUF_VERSION);
    add(&unimported, &fd, 0, (0, 64), 0);
    unimported.create(16, 16, AR24, Flags::empty());
    assert_eq!(outcome(&world.heard()), (Vec::new(), true));
    world.assert_served();
    assert_eq!(world.server.imported, Vec::<Imported>::new());
}

#[test]
fn a_buffer_made_at_once_that_cannot_be_made_ends_its_client() {
    for refusing in [None, Some("the importer refused it")] {
        let mut world = World::new();
        world.server.verdict = refusing.map_or(Verdict::Imported, Verdict::Refused);
        let (_dmabuf, params) = params(&mut world, DMABUF_VERSION);
        let fd = udmabuf_page();
        let not_a_dmabuf = memory(PAGE);
        let plane: &dyn AsFd = if refusing.is_some() {
            &fd
        } else {
            &not_a_dmabuf
        };
        params.add(plane.as_fd(), 0, 0, 64, 0, 0);
        let _buffer = params.create_immed(16, 16, AR24, Flags::empty(), &world.queue(), ());
        let mut neighbour = world.neighbour();
        let message = world.assert_refused(PARAMS, INVALID_WL_BUFFER);
        assert_eq!(
            message,
            refusing.unwrap_or("plane 0's descriptor is no DMA-BUF")
        );
        world.assert_neighbour_served(&mut neighbour);
    }
    // Where the compositor imports none any more, it says so.
    let mut world = World::new();
    world.server.verdict = Verdict::Unimported;
    let (_dmabuf, params) = params(&mut world, DMABUF_VERSION);
    let fd = udmabuf_page();
    params.add(fd.as_fd(), 0, 0, 64, 0, 0);
    let _buffer = params.create_immed(16, 16, AR24, Flags::empty(), &world.queue(), ());
    let message = world.assert_refused(PARAMS, INVALID_WL_BUFFER);
    assert_eq!(message, "the compositor imports no DMA-BUF");
}

/// What a hostile client sends, on a params object of `version`.
type Hostile = fn(&mut World, &ZwpLinuxDmabufV1, &ZwpLinuxBufferParamsV1, &OwnedFd);

/// Asserts that each of `cases` ends its client with its code and words,
/// leaves another client served, and leaves nothing imported of the one
/// ended.
fn assert_each_ends_its_client_alone(cases: &[(&str, u32, Hostile, u32, &str)]) {
    for &(case, version, hostile, code, said) in cases {
        let mut world = World::new();
        let mut neighbour = world.neighbour();
        let (dmabuf, params) = params(&mut world, version);
        let fd = udmabuf_page();
        hostile(&mut world, &dmabuf, &params, &fd);
        let message = world.assert_refused(PARAMS, code);
        assert_eq!(message, said, "{case}");
        world.assert_neighbour_served(&mut neighbour);
        // What a buffer made before imported goes with the client ended.
        let imported: Vec<u64> = world
            .server
            .imported
            .iter()
            .map(|buffer| buffer.id)
            .collect();
        assert_eq!(world.server.dmabufs_destroyed, imported, "{case}");
    }
}

#[test]
fn each_obvious_bug_in_adding_planes_ends_its_client_alone() {
    assert_each_ends_its_client_alone(&[
        (
            "a fifth plane",
            DMABUF_VERSION,
            |_, _, params, fd| add(params, fd, 4, (0, 64), 0),
            PLANE_INDEX,
            "plane 4 is past the fourth",
        ),
        (
            "a plane twice",
            DMABUF_VERSION,
            |_, _, params, fd| {
                add(params, fd, 0, (0, 64), 0);
                add(params, fd, 0, (0, 64), 0);
            },
            PLANE_SET,
            "plane 0 was added before",
        ),
        (
            "a plane after create",
            DMABUF_VERSION,
            |_, _, params, fd| {
                add(params, fd, 0, (0, 64), 0);
                params.create(16, 16, AR24, Flags::empty());
                add(params, fd, 1, (0, 64), 0);
            },
            ALREADY_USED,
            "a params object makes one buffer",
        ),
        (
            "create twice",
            DMABUF_VERSION,
            |world, _, params, fd| {
                add(params, fd, 0, (0, 64), 0);
                params.create(16, 16, AR24, Flags::empty());
                let _buffer = params.create_immed(16, 16, AR24, Flags::empty(), &world.queue(), ());
            },
            ALREADY_USED,
            "a params object makes one buffer",
        ),
        (
            "two modifiers from version 5",
            DMABUF_VERSION,
            |_, _, params, fd| {
                add(params, fd, 0, (0, 16), 0);
                add(params, fd, 1, (256, 16), X_TILED);
            },
            INVALID_FORMAT,
            "plane 1's modifier 0x100000000000001 is not the other planes'",
        ),
        (
            "no plane",
            DMABUF_VERSION,
            |_, _, params, _| params.create(16, 16, AR24, Flags::empty()),
            INCOMPLETE,
            "plane 0 was never added",
        ),
        (
            "a gap among the planes",
            4,
            |_, _, params, fd| {
                add(params, fd, 0, (0, 16), 0);
                add(params, fd, 2, (256, 16), 0);
                params.create(16, 16, NV12, Flags::empty());
            },
            INCOMPLETE,
            "plane 1 was never added",
        ),
    ]);
}

#[test]
fn each_obvious_bug_in_a_buffer_s_geometry_ends_its_client_alone() {
    assert_each_ends_its_client_alone(&[
        (
            "no pixel",
            DMABUF_VERSION,
            |_, _, params, fd| {
                add(params, fd, 0, (0, 64), 0);
                params.create(0, 16, AR24, Flags::empty());
            },
            INVALID_DIMENSIONS,
            "a buffer of 0x16 has no pixel",
        ),
        (
            "a format not served",
            DMABUF_VERSION,
            |_, _, params, fd| {
                add(params, fd, 0, (0, 64), X_TILED);
                params.create(16, 16, XR24, Flags::empty());
            },
            INVALID_FORMAT,
            "the format 0x34325258 with the modifier 0x100000000000001 is not served",
        ),
        (
            "a plane past its DMA-BUF",
            DMABUF_VERSION,
            |_, _, params, fd| {
                add(params, fd, 0, (0, 64), 0);
                params.create(16, 65, AR24, Flags::empty());
            },
            OUT_OF_BOUNDS,
            "plane 0 ends at byte 4160, past its DMA-BUF's 4096",
        ),
        (
            "a later plane past its DMA-BUF",
            DMABUF_VERSION,
            |_, _, params, fd| {
                add(params, fd, 0, (0, 16), 0);
                add(params, fd, 1, (4090, 16), 0);
                params.create(16, 16, NV12, Flags::empty());
            },
            OUT_OF_BOUNDS,
            "plane 1 ends at byte 4106, past its DMA-BUF's 4096",
        ),
        (
            "an eventfd, an anonymous inode of no byte",
            DMABUF_VERSION,
            |_, _, params, _| {
                let event =
                    atomos_syscall::event::eventfd(0, atomos_syscall::event::EventfdFlags::empty())
                        .expect("an eventfd");
                add(params, &event, 0, (0, 64), 0);
                params.create(16, 16, AR24, Flags::empty());
            },
            OUT_OF_BOUNDS,
            "plane 0 ends at byte 1024, past its DMA-BUF's 0",
        ),
    ]);
}
