// SPDX-License-Identifier: GPL-3.0-or-later

//! The desktop's own tests, in a file of their own beside the desktop
//! they hold (C-LENGTH-1: the module grew past 3000 lines with them).

#![cfg(test)]

use atomos_journal::Priority;
use atomos_journal::message::compositor::COMPOSITOR_DMABUF_NOT_SERVED;
use atomos_wayland::compositor::{Damage, SurfaceState};
use atomos_wayland::geometry::{Point, Rectangle, Size, Transform};
use atomos_wayland::output::{Identity, Mode, Output, State};
use atomos_wayland::seat::KeymapFile;
use atomos_wayland::viewporter::Viewport;
use atomos_wayland_server::Display;

use super::{Desktop, WireString, buffer_damage, clients_told, grown};

#[test]
fn a_device_is_named_by_its_major_and_minor_numbers_and_none_is_said_too() {
    // glibc's makedev(226, 128): the first render node.
    assert_eq!(
        clients_told(Some((226 << 8) | 128)),
        "clients told the DRM device 226:128"
    );
    assert_eq!(
        clients_told(None),
        "on no DRM device, so clients draw in software"
    );
}

#[test]
fn without_an_importer_no_dmabuf_is_served_and_that_is_said() {
    let display = Display::<Desktop>::new(atomos_wayland::quota::IDS);
    let output = Output::new(
        Identity {
            name: WireString::new("HEADLESS-1").expect("no NUL"),
            description: WireString::new("a screen of no device").expect("no NUL"),
            make: WireString::new("atomos").expect("no NUL"),
            model: WireString::new("headless").expect("no NUL"),
            size_millimetres: Size::default(),
        },
        State {
            mode: Mode {
                size: Size::new(64, 48),
                refresh: 60_000,
            },
            transform: Transform::Normal,
            scale: atomos_display_scale::Scale::ONE,
            location: Point::default(),
        },
    );
    let keymap = KeymapFile::new("xkb_keymap {};").expect("a keymap");
    // No pointer image, the system's cursor file not there: what is
    // served does not depend on one.
    let cursor = Err(crate::cursor::Error::absent());
    let mut desktop = Desktop::new(
        &display.handle(),
        vec![output],
        keymap,
        crate::input::keyboard::Keyboard::new(&crate::input::layout::Layout::default())
            .expect("us")
            .typing(),
        cursor,
    );
    let said = desktop.serve_dmabuf(
        &display.handle(),
        Err(atomos_graphics::Error::EglExtension {
            name: "EGL_EXT_image_dma_buf_import_modifiers",
        }),
    );
    assert_eq!(
        (said.0, said.1.id),
        (Priority::Warning, COMPOSITOR_DMABUF_NOT_SERVED.id)
    );
    // Why, with its cause.
    assert!(
        said.2
            .ends_with("the EGL display lacks EGL_EXT_image_dma_buf_import_modifiers"),
        "{}",
        said.2
    );
    assert!(desktop.dmabuf.is_none());
}

#[test]
fn a_rectangle_grows_by_its_margin_on_every_side_and_saturates() {
    let menu = Rectangle::new(Point::new(10, 20), Size::new(40, 30));
    assert_eq!(
        grown(menu, 5),
        Rectangle::new(Point::new(5, 15), Size::new(50, 40))
    );
    let far = Rectangle::new(Point::new(i32::MIN, 0), Size::new(i32::MAX, 1));
    let huge = grown(far, 32);
    assert_eq!(huge.location.x, i32::MIN);
    assert_eq!(huge.size.width, i32::MAX);
}

#[test]
fn damage_is_bounded_and_kept_inside_the_buffer() {
    let size = Size::new(100, 50);
    let at = |scale: i32| SurfaceState {
        buffer_scale: scale,
        ..SurfaceState::default()
    };
    assert_eq!(buffer_damage(&[], size, &at(1)), None);
    let surface = Damage::Surface(Rectangle::new(Point::new(10, 10), Size::new(5, 5)));
    assert_eq!(
        buffer_damage(&[surface], size, &at(2)),
        Some(Rectangle::new(Point::new(20, 20), Size::new(10, 10)))
    );
    let buffer = Damage::Buffer(Rectangle::new(Point::new(90, 40), Size::new(50, 50)));
    assert_eq!(
        buffer_damage(&[buffer], size, &at(1)),
        Some(Rectangle::new(Point::new(90, 40), Size::new(10, 10)))
    );
    assert_eq!(
        buffer_damage(&[buffer, Damage::Whole], size, &at(1)),
        Some(Rectangle::from_size(size))
    );
    let outside = Damage::Buffer(Rectangle::new(Point::new(200, 200), Size::new(5, 5)));
    assert_eq!(buffer_damage(&[outside], size, &at(1)), None);
}

/// Verifies: the porting record's W2-3 (damage through the viewport).
/// Technique: partition -- a viewport that halves, a quarter turn.
/// Oracle: wlroots' and Weston's mapping, worked by hand.
#[test]
fn surface_damage_names_the_pixels_through_the_viewport_and_the_transform() {
    let size = Size::new(200, 200);
    let halved = SurfaceState {
        viewport: Viewport {
            source: None,
            destination: Some(Size::new(100, 100)),
        },
        ..SurfaceState::default()
    };
    let lower_right = Damage::Surface(Rectangle::new(Point::new(50, 50), Size::new(50, 50)));
    assert_eq!(
        buffer_damage(&[lower_right], size, &halved),
        Some(Rectangle::new(Point::new(100, 100), Size::new(100, 100)))
    );
    let turned = SurfaceState {
        buffer_transform: Transform::Rotated90,
        ..SurfaceState::default()
    };
    let wide = Size::new(200, 100);
    // The surface is 100 wide and 200 high; its top left square of 10
    // is the buffer's bottom left: the buffer turned 90 degrees
    // counter-clockwise shows its left edge at the surface's top
    // (Weston's `weston_transformed_coord`).
    let corner = Damage::Surface(Rectangle::new(Point::new(0, 0), Size::new(10, 10)));
    assert_eq!(
        buffer_damage(&[corner], wide, &turned),
        Some(Rectangle::new(Point::new(0, 90), Size::new(10, 10)))
    );
}

/// What nobody sees costs nothing, held at the desktop itself (R22.29,
/// M22.827, speed-r12-2 and speed-r23-1): a client on one end of a socket
/// pair, its requests dispatched into a desktop of one output of 320 x 240
/// -- no session, no screen --, and each frame's reads done by hand
/// ([`Desktop::upload`], [`Desktop::take_feedback`]). What the desktop
/// decides -- whether a commit asks for pixels, which trees a frame reads,
/// in what turn, which feedback is told what -- is asked of it directly.
mod unseen {
    use std::os::fd::AsFd as _;
    use std::os::unix::fs::FileExt as _;
    use std::os::unix::net::UnixStream;
    use std::sync::Arc;
    use std::time::Duration;

    use atomos_graphics::Renderer;
    use atomos_syscall::fs::MemfdFlags;
    use atomos_wayland::access::ClientAccess;
    use atomos_wayland::compositor::COMPOSITOR_VERSION;
    use atomos_wayland::geometry::{Point, Size};
    use atomos_wayland::output::{Identity, Mode, Output, State};
    use atomos_wayland::presentation::{Presented, Refresh};
    use atomos_wayland::seat::KeymapFile;
    use atomos_wayland_protocols::WireString;
    use atomos_wayland_protocols::presentation_time::client::{
        wp_presentation, wp_presentation_feedback,
    };
    use atomos_wayland_protocols::presentation_time::server::wp_presentation_feedback::Kind;
    use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
    use atomos_wayland_protocols::xdg_shell::client::{xdg_surface, xdg_toplevel, xdg_wm_base};
    use atomos_wayland_server::{Display, ObjectId, Resource as _};
    use wayland_client::backend::WaylandError;
    use wayland_client::protocol::{
        wl_buffer, wl_compositor, wl_region, wl_registry, wl_shm, wl_shm_pool, wl_surface,
    };
    use wayland_client::{
        Connection, Dispatch, EventQueue, Proxy as _, QueueHandle, delegate_noop,
    };

    use crate::desktop::reads::Debt;
    use crate::desktop::{Changed, Content, Desktop, tree_ids};

    /// The output's side across and down.
    const OUTPUT: (i32, i32) = (320, 240);

    /// The window beneath: 50 pixels square, centred, from (135, 95).
    const SIDE: i32 = 50;

    /// What the client was told.
    #[derive(Debug, Default)]
    struct Told {
        /// The globals' names and interfaces.
        globals: Vec<(u32, String)>,
        /// The last configure's serial, not yet acknowledged.
        configure: Option<u32>,
        /// The buffers released, in order, each as often as it was.
        released: Vec<wl_buffer::WlBuffer>,
        /// How many feedbacks were told presented, and how many discarded.
        presented: usize,
        discarded: usize,
    }

    impl Dispatch<wl_registry::WlRegistry, ()> for Told {
        fn event(
            told: &mut Self,
            _registry: &wl_registry::WlRegistry,
            event: wl_registry::Event,
            (): &(),
            _connection: &Connection,
            _handle: &QueueHandle<Self>,
        ) {
            if let wl_registry::Event::Global {
                name, interface, ..
            } = event
            {
                told.globals.push((name, interface));
            }
        }
    }

    impl Dispatch<wl_buffer::WlBuffer, ()> for Told {
        fn event(
            told: &mut Self,
            buffer: &wl_buffer::WlBuffer,
            _event: wl_buffer::Event,
            (): &(),
            _connection: &Connection,
            _handle: &QueueHandle<Self>,
        ) {
            told.released.push(buffer.clone());
        }
    }

    impl Dispatch<xdg_wm_base::XdgWmBase, ()> for Told {
        fn event(
            _told: &mut Self,
            wm_base: &xdg_wm_base::XdgWmBase,
            event: xdg_wm_base::Event,
            (): &(),
            _connection: &Connection,
            _handle: &QueueHandle<Self>,
        ) {
            let xdg_wm_base::Event::Ping { serial } = event;
            wm_base.pong(serial);
        }
    }

    impl Dispatch<xdg_surface::XdgSurface, ()> for Told {
        fn event(
            told: &mut Self,
            _surface: &xdg_surface::XdgSurface,
            event: xdg_surface::Event,
            (): &(),
            _connection: &Connection,
            _handle: &QueueHandle<Self>,
        ) {
            let xdg_surface::Event::Configure { serial } = event;
            told.configure = Some(serial);
        }
    }

    impl Dispatch<wp_presentation_feedback::WpPresentationFeedback, ()> for Told {
        fn event(
            told: &mut Self,
            _feedback: &wp_presentation_feedback::WpPresentationFeedback,
            event: wp_presentation_feedback::Event,
            (): &(),
            _connection: &Connection,
            _handle: &QueueHandle<Self>,
        ) {
            match event {
                wp_presentation_feedback::Event::Presented { .. } => told.presented += 1,
                wp_presentation_feedback::Event::Discarded => told.discarded += 1,
                wp_presentation_feedback::Event::SyncOutput { .. } => {}
            }
        }
    }

    delegate_noop!(Told: wl_compositor::WlCompositor);
    delegate_noop!(Told: wl_region::WlRegion);
    delegate_noop!(Told: wl_shm_pool::WlShmPool);
    delegate_noop!(Told: ignore wl_shm::WlShm);
    delegate_noop!(Told: ignore wl_surface::WlSurface);
    delegate_noop!(Told: ignore xdg_toplevel::XdgToplevel);
    delegate_noop!(Told: ignore wp_presentation::WpPresentation);

    /// A window of the client's: its surface, and the roles that keep it
    /// one.
    struct Window {
        surface: wl_surface::WlSurface,
        _xdg: xdg_surface::XdgSurface,
        _toplevel: xdg_toplevel::XdgToplevel,
    }

    /// The desktop, the display it serves, its one client with its
    /// registry, and a renderer its reads go to.
    struct Harness {
        display: Display<Desktop>,
        desktop: Desktop,
        /// The one client, which every dispatch names: the display names
        /// none ready itself.
        client: atomos_wayland_server::ClientId,
        connection: Connection,
        queue: EventQueue<Told>,
        registry: wl_registry::WlRegistry,
        told: Told,
        renderer: Renderer,
    }

    impl Harness {
        /// The desktop with its client connected, the globals told.
        fn new() -> Self {
            let display = Display::<Desktop>::new(atomos_wayland::quota::IDS);
            let output = Output::new(
                Identity {
                    name: WireString::literal("HEADLESS-1"),
                    description: WireString::literal("a screen of no device"),
                    make: WireString::literal("atomos"),
                    model: WireString::literal("headless"),
                    size_millimetres: Size::default(),
                },
                State {
                    mode: Mode {
                        size: Size::new(OUTPUT.0, OUTPUT.1),
                        refresh: 60_000,
                    },
                    transform: atomos_wayland::geometry::Transform::Normal,
                    scale: atomos_display_scale::Scale::ONE,
                    location: Point::default(),
                },
            );
            let keymap = KeymapFile::new("xkb_keymap {};").expect("a keymap");
            let desktop = Desktop::new(
                &display.handle(),
                vec![output],
                keymap,
                crate::input::keyboard::Keyboard::new(&crate::input::layout::Layout::default())
                    .expect("us")
                    .typing(),
                Err(crate::cursor::Error::absent()),
            );
            let (ours, theirs) = UnixStream::pair().expect("a socket pair");
            for end in [&ours, &theirs] {
                end.set_nonblocking(true).expect("not blocking");
            }
            let client = display
                .handle()
                .insert_client(ours, Arc::new(ClientAccess::public()))
                .expect("a client")
                .id();
            let connection = Connection::from_socket(theirs).expect("a connection");
            let queue = connection.new_event_queue();
            let registry = connection.display().get_registry(&queue.handle(), ());
            let egl = atomos_graphics::Display::surfaceless().expect("a surfaceless display");
            let mut harness = Self {
                display,
                desktop,
                client,
                connection,
                queue,
                registry,
                told: Told::default(),
                renderer: Renderer::new(&egl).expect("a renderer"),
            };
            harness.pump();
            harness
        }

        /// What either side sent, read and dispatched, back and forth until
        /// both are quiet.
        fn pump(&mut self) {
            for _ in 0..4 {
                self.connection.flush().expect("sent");
                let _read = self
                    .display
                    .dispatch_clients(&mut self.desktop, std::slice::from_ref(&self.client));
                self.display.flush_clients().expect("sent");
                if let Some(guard) = self.connection.prepare_read() {
                    match guard.read() {
                        Ok(_) => {}
                        Err(WaylandError::Io(error))
                            if error.kind() == std::io::ErrorKind::WouldBlock => {}
                        Err(error) => panic!("the client ended: {}", atomos_error::said(&error)),
                    }
                }
                self.queue
                    .dispatch_pending(&mut self.told)
                    .expect("dispatched");
            }
        }

        /// The global `interface` bound at `version`.
        fn bind<I>(&self, interface: &str, version: u32) -> I
        where
            I: wayland_client::Proxy + 'static,
            Told: Dispatch<I, ()>,
        {
            let (name, _) = self
                .told
                .globals
                .iter()
                .find(|(_, held)| held == interface)
                .unwrap_or_else(|| panic!("no global {interface}"));
            self.registry.bind(*name, version, &self.queue.handle(), ())
        }

        /// A buffer of `width` x `height`, every pixel `pixel`, of `format`.
        fn buffer(
            &self,
            (width, height): (i32, i32),
            format: wl_shm::Format,
            pixel: u32,
        ) -> wl_buffer::WlBuffer {
            let file = std::fs::File::from(
                atomos_syscall::fs::memfd_create("atomos-desktop-test", MemfdFlags::empty())
                    .expect("a memfd"),
            );
            let length = usize::try_from(width * height).expect("a size");
            file.write_all_at(&pixel.to_le_bytes().repeat(length), 0)
                .expect("the pixels");
            let shm: wl_shm::WlShm = self.bind("wl_shm", 1);
            let pool = shm.create_pool(file.as_fd(), width * height * 4, &self.queue.handle(), ());
            let buffer = pool.create_buffer(
                0,
                width,
                height,
                width * 4,
                format,
                &self.queue.handle(),
                (),
            );
            pool.destroy();
            buffer
        }

        /// A window mapped with a buffer of `size`, of `format`, drawn by a
        /// frame: placed in the middle of the output.
        fn window(&mut self, size: (i32, i32), format: wl_shm::Format) -> Window {
            let compositor: wl_compositor::WlCompositor =
                self.bind("wl_compositor", COMPOSITOR_VERSION);
            let wm_base: xdg_wm_base::XdgWmBase = self.bind("xdg_wm_base", 6);
            let handle = self.queue.handle();
            let surface = compositor.create_surface(&handle, ());
            let xdg = wm_base.get_xdg_surface(&surface, &handle, ());
            let toplevel = xdg.get_toplevel(&handle, ());
            surface.commit();
            self.pump();
            xdg.ack_configure(self.told.configure.take().expect("configured"));
            let buffer = self.buffer(size, format, 0xff00_00ff);
            surface.attach(Some(&buffer), 0, 0);
            surface.damage_buffer(0, 0, size.0, size.1);
            surface.commit();
            self.pump();
            self.frame();
            Window {
                surface,
                _xdg: xdg,
                _toplevel: toplevel,
            }
        }

        /// `buffer` attached to `window`, its rows from `top` for `rows`
        /// damaged, committed with presentation feedback asked, and
        /// dispatched.
        fn commit(
            &mut self,
            window: &Window,
            buffer: &wl_buffer::WlBuffer,
            (top, rows): (i32, i32),
        ) {
            let presentation: wp_presentation::WpPresentation = self.bind("wp_presentation", 2);
            let _feedback = presentation.feedback(&window.surface, &self.queue.handle(), ());
            window.surface.attach(Some(buffer), 0, 0);
            window.surface.damage_buffer(0, top, SIDE, rows);
            window.surface.commit();
            self.pump();
        }

        /// A frame's reads and feedback: what it reads, read; the feedback
        /// it tells, told -- presented where the frame shows it.
        fn frame(&mut self) {
            self.desktop.upload(&mut self.renderer);
            let (mut presented, zero_copy) = self.desktop.take_feedback(None);
            presented.extend(zero_copy);
            let shown = Presented {
                time: Duration::ZERO,
                refresh: Refresh::Unknown,
                sequence: 0,
                flags: Kind::empty(),
            };
            atomos_wayland::presentation::presented(presented, None, &shown);
            self.pump();
        }

        /// `window` moved to `at` on the output, as a person's drag moves
        /// it.
        fn moved(&mut self, window: &Window, at: (i32, i32)) {
            let id = window.surface.id().protocol_id();
            let held = self
                .desktop
                .windows
                .iter_mut()
                .find(|held| held.toplevel.wl_surface().id().protocol_id() == id)
                .expect("the window");
            held.location = Some(Point::new(at.0, at.1));
            self.desktop.changed = Changed::Places;
            self.desktop.seen = None;
        }

        /// The desktop's surface of `window`.
        fn server(&self, window: &Window) -> WlSurface {
            let id = window.surface.id().protocol_id();
            self.desktop
                .windows
                .iter()
                .map(|held| held.toplevel.wl_surface().clone())
                .find(|surface| surface.id().protocol_id() == id)
                .expect("the window")
        }

        /// The desktop's content of `window`.
        fn content(&self, window: &Window) -> &Content {
            let id: ObjectId = self.server(window).id();
            self.desktop.contents.get(&id).expect("its content")
        }

        /// How often the client was told `buffer` was released.
        fn releases(&self, buffer: &wl_buffer::WlBuffer) -> usize {
            self.told
                .released
                .iter()
                .filter(|released| *released == buffer)
                .count()
        }
    }

    /// Verifies: R22.29, M22.827 (speed-r12-2, rules 1, 2 and 3).
    /// Technique: state-transition -- covered, drawing twice with feedback,
    /// then uncovered. Oracle: specification -- a commit nobody sees asks
    /// for no pixels and no frame (`shows_commit`, `Changed`), is left out
    /// of a frame's reads (`seen_trees`), waits marked unseen, releases the
    /// buffer it replaces at once, and its feedback is told `discarded`
    /// (`take_feedback`); uncovered, the newest is read.
    #[test]
    fn a_covered_commit_asks_no_pixels_is_not_read_and_releases_what_it_replaces() {
        let mut harness = Harness::new();
        let beneath = harness.window((SIDE, SIDE), wl_shm::Format::Argb8888);
        let cover = harness.window(OUTPUT, wl_shm::Format::Xrgb8888);
        let first = harness.buffer((SIDE, SIDE), wl_shm::Format::Argb8888, 0xffff_0000);
        let second = harness.buffer((SIDE, SIDE), wl_shm::Format::Argb8888, 0xff00_ff00);
        harness.commit(&beneath, &first, (0, SIDE));
        harness.commit(&beneath, &second, (0, SIDE));
        assert_eq!(harness.desktop.changed, Changed::Nothing);
        assert!(!harness.desktop.wants_frame());
        let surface = harness.server(&beneath);
        assert!(!harness.desktop.shows_commit(&surface));
        assert_eq!(
            (harness.releases(&first), harness.releases(&second)),
            (1, 0)
        );
        // The earlier commit's feedback, replaced, is told at once.
        assert_eq!((harness.told.presented, harness.told.discarded), (0, 1));
        let tree = tree_ids(&surface);
        assert_eq!(
            harness.desktop.seen_trees(vec![tree]),
            Vec::<Vec<ObjectId>>::new()
        );
        assert!(harness.content(&beneath).pending.is_some());
        assert!(harness.content(&beneath).unseen);
        harness.frame();
        assert_eq!((harness.told.presented, harness.told.discarded), (0, 2));
        assert_eq!(harness.releases(&second), 0, "waits, unread");
        // Uncovered: the newest read, and released.
        harness.moved(&cover, OUTPUT);
        harness.frame();
        assert!(harness.content(&beneath).pending.is_none());
        assert_eq!(harness.releases(&second), 1);
    }

    /// Verifies: R22.29, M22.827 (speed-r23-1, rule 5). Technique:
    /// state-transition -- damage beneath the cover, then where the window
    /// is seen, then the one buffer committed again beneath the cover.
    /// Oracle: specification -- damage wholly hidden asks for no pixels and
    /// leaves the buffer waiting; damage seen reads it with what waited
    /// under it; a buffer committed again that was read last is read
    /// whatever its damage, its client waiting for it, and released.
    #[test]
    fn damage_nobody_sees_waits_and_a_one_buffer_client_is_read_and_released_each_time() {
        let mut harness = Harness::new();
        let beneath = harness.window((SIDE, SIDE), wl_shm::Format::Argb8888);
        let cover = harness.window((OUTPUT.0, 200), wl_shm::Format::Xrgb8888);
        // Over the window's rows from 25 down: rows 0 to 24 are seen.
        harness.moved(&cover, (0, 120));
        harness.frame();
        let surface = harness.server(&beneath);
        let first = harness.buffer((SIDE, SIDE), wl_shm::Format::Argb8888, 0xffff_0000);
        harness.commit(&beneath, &first, (30, 20));
        assert_eq!(harness.desktop.changed, Changed::Nothing);
        assert!(!harness.desktop.shows_commit(&surface));
        assert_eq!(
            harness.desktop.seen_trees(vec![tree_ids(&surface)]),
            Vec::<Vec<ObjectId>>::new()
        );
        assert!(harness.content(&beneath).pending.is_some());
        // Damage where it is seen: read, with what waited beneath.
        let second = harness.buffer((SIDE, SIDE), wl_shm::Format::Argb8888, 0xff00_ff00);
        harness.commit(&beneath, &second, (0, 10));
        assert_eq!(harness.desktop.changed, Changed::Pixels);
        assert!(harness.desktop.shows_commit(&surface));
        harness.frame();
        assert!(harness.content(&beneath).pending.is_none());
        assert_eq!(
            (harness.releases(&first), harness.releases(&second)),
            (1, 1)
        );
        // The one buffer again, its damage beneath the cover.
        harness.commit(&beneath, &second, (30, 10));
        assert_eq!(harness.desktop.changed, Changed::Pixels);
        harness.frame();
        assert_eq!(harness.releases(&second), 2);
    }

    /// Verifies: R22.29, M22.827 (speed-r23-1, rule 5). Technique: state
    /// -- the allowance spent, a tree uncovered and another of the same
    /// holder waiting in turn. Oracle: specification -- what waited unseen
    /// is read ahead of the turn, with the focus's precedence, whatever is
    /// left of the allowance; the other, which only the turn would read,
    /// waits.
    #[test]
    fn a_tree_uncovered_is_read_ahead_of_the_turn_with_the_allowance_spent() {
        let mut harness = Harness::new();
        let beneath = harness.window((SIDE, SIDE), wl_shm::Format::Argb8888);
        let beside = harness.window((SIDE, SIDE), wl_shm::Format::Argb8888);
        harness.moved(&beside, (0, 0));
        let cover = harness.window((100, 100), wl_shm::Format::Xrgb8888);
        harness.moved(&cover, (110, 70));
        harness.frame();
        let hidden = harness.buffer((SIDE, SIDE), wl_shm::Format::Argb8888, 0xffff_0000);
        harness.commit(&beneath, &hidden, (0, SIDE));
        harness.frame();
        assert!(harness.content(&beneath).unseen);
        let seen = harness.buffer((SIDE, SIDE), wl_shm::Format::Argb8888, 0xff00_ff00);
        harness.commit(&beside, &seen, (0, SIDE));
        harness.moved(&cover, (220, 140));
        harness.desktop.grant_reads(0, 16_667);
        harness
            .desktop
            .reading
            .allowance
            .spend(u64::MAX, Debt::Kept);
        assert!(harness.desktop.reading.allowance.left() < 0);
        harness.frame();
        assert!(harness.content(&beneath).pending.is_none(), "read ahead");
        assert!(harness.content(&beside).pending.is_some(), "waits its turn");
        assert_eq!((harness.releases(&hidden), harness.releases(&seen)), (1, 0));
    }

    /// Verifies: R22.29, M22.827 (speed-r12-2, rule 3). Technique:
    /// partition -- a window seen in part, one covered whole. Oracle:
    /// specification -- the feedback of a surface anything of which is
    /// seen is told presented with the frame; a covered one's, discarded.
    #[test]
    fn the_feedback_of_a_window_seen_in_part_is_presented_and_of_one_covered_discarded() {
        let mut harness = Harness::new();
        let beneath = harness.window((SIDE, SIDE), wl_shm::Format::Argb8888);
        let cover = harness.window((OUTPUT.0, 200), wl_shm::Format::Xrgb8888);
        harness.moved(&cover, (0, 120));
        harness.frame();
        let drawn = harness.buffer((SIDE, SIDE), wl_shm::Format::Argb8888, 0xffff_0000);
        harness.commit(&beneath, &drawn, (0, SIDE));
        assert!(harness.desktop.wants_frame());
        harness.frame();
        assert_eq!((harness.told.presented, harness.told.discarded), (1, 0));
        harness.moved(&cover, (0, 0));
        harness.frame();
        let hidden = harness.buffer((SIDE, SIDE), wl_shm::Format::Argb8888, 0xff00_ff00);
        harness.commit(&beneath, &hidden, (0, SIDE));
        assert!(!harness.desktop.wants_frame());
        harness.frame();
        assert_eq!((harness.told.presented, harness.told.discarded), (1, 1));
    }
}
