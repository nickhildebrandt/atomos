// SPDX-License-Identifier: GPL-3.0-or-later

//! The KMS screen's own tests, in a file of their own beside the screen
//! they hold (C-LENGTH-1: the module grew past 3000 lines with them).

use std::cell::RefCell;
use std::path::Path;
use std::rc::Rc;

use atomos_catalogue::Entry;
use atomos_journal::Priority;
use atomos_journal::message::compositor::{
    COMPOSITOR_DRAWS_IN_SOFTWARE, COMPOSITOR_DRAWS_ON_THE_GPU, COMPOSITOR_MONITOR_ON_ANOTHER_GPU,
    COMPOSITOR_OTHER_GPUS_NOT_READ,
};
use atomos_syscall::drm::Mode;
use atomos_syscall_process::Errno;

use super::{
    Made, Unmade, all_or_none, colour, drawn_with, refusal, still_there, unshown_monitors,
};
use crate::desktop::Desktop;
use crate::kms::colour::{Step, Unmapped};
use crate::kms::plan;
use crate::session;

#[test]
fn the_renderer_is_named_with_its_node_and_whether_it_draws_in_software() {
    // The two messages the hardware harness's driver reads: a GPU's
    // driver as information, a software rasteriser as a warning, each
    // naming the renderer and the card the frames are drawn on.
    let (priority, message, line) = drawn_with(
        "Mesa Intel(R) Graphics (ADL GT2)",
        false,
        Path::new("/dev/dri/card0"),
    );
    assert_eq!(
        (priority, message.id),
        (Priority::Info, COMPOSITOR_DRAWS_ON_THE_GPU.id)
    );
    assert_eq!(
        line,
        "draws with Mesa Intel(R) Graphics (ADL GT2) on /dev/dri/card0, on the GPU"
    );
    let (priority, message, line) = drawn_with("softpipe", true, Path::new("/dev/dri/card1"));
    assert_eq!(
        (priority, message.id),
        (Priority::Warning, COMPOSITOR_DRAWS_IN_SOFTWARE.id)
    );
    assert_eq!(
        line,
        "draws with softpipe on /dev/dri/card1, in software: every frame costs the processor"
    );
}

/// Technique: equivalence partitioning of `drm`'s entries in sysfs --
/// the card's own connectors, another card's connected and disconnected
/// ones, a card itself, a render node, an entry not named as a card's, no
/// sysfs at all. Oracle: the kernel's names, `card<N>-<connector>` with
/// its `status`; a warning for each monitor connected to another card, in
/// order, and one saying sysfs could not be read.
#[test]
fn a_monitor_on_another_gpu_is_said_not_shown() {
    let drm = tempfile::tempdir().expect("a directory");
    let entry = |name: &str, status: Option<&str>| {
        let made = drm.path().join(name);
        std::fs::create_dir_all(&made).expect("the entry");
        if let Some(status) = status {
            std::fs::write(made.join("status"), status).expect("its status");
        }
    };
    entry("card0", None);
    entry("card0-eDP-1", Some("connected\n"));
    entry("card1", None);
    entry("card1-HDMI-A-1", Some("connected\n"));
    entry("card1-DP-2", Some("disconnected\n"));
    entry("card1-DP-1", Some("connected\n"));
    entry("card2-DP-3", Some("unknown\n"));
    entry("cardx-DP-4", Some("connected\n"));
    entry("renderD128", None);
    entry("version", None);
    let card = Path::new("/dev/dri/card0");
    // Each a warning, the lines of those of `message` alone: a monitor on
    // another card, or another card's monitors not known.
    let said = |drm: &Path, card: &Path, message: &Entry| -> Vec<String> {
        unshown_monitors(drm, card)
            .into_iter()
            .map(|(priority, of, line)| {
                assert_eq!(priority, Priority::Warning, "{line}");
                assert_eq!(of.id, message.id, "{line}");
                line
            })
            .collect()
    };
    let (shown, unread) = (
        &COMPOSITOR_MONITOR_ON_ANOTHER_GPU,
        &COMPOSITOR_OTHER_GPUS_NOT_READ,
    );
    assert_eq!(
        said(drm.path(), card, shown),
        [
            "the monitor on DP-1 of /dev/dri/card1 is not shown: the screen is drawn and shown \
             on one GPU, /dev/dri/card0, and a second GPU's monitors wait for roadmap M22.9",
            "the monitor on HDMI-A-1 of /dev/dri/card1 is not shown: the screen is drawn and \
             shown on one GPU, /dev/dri/card0, and a second GPU's monitors wait for roadmap \
             M22.9",
        ]
    );
    assert_eq!(
        said(drm.path(), Path::new("/dev/dri/card1"), shown),
        [
            "the monitor on eDP-1 of /dev/dri/card0 is not shown: the screen is drawn and shown \
             on one GPU, /dev/dri/card1, and a second GPU's monitors wait for roadmap M22.9"
        ]
    );
    let nowhere = drm.path().join("absent");
    assert_eq!(
        said(&nowhere, card, unread),
        [format!(
            "whether a monitor is connected to a GPU other than /dev/dri/card0 is not known: {} \
             could not be read: No such file or directory (os error 2)",
            nowhere.display()
        )]
    );
    assert_eq!(
        said(drm.path(), Path::new("/"), shown),
        Vec::<String>::new()
    );
}

#[test]
fn what_is_made_for_every_head_is_made_for_all_or_undone() {
    // Made of 1, 2 and 3, failing at `fails_at`: what was made, and
    // what was undone.
    let made = |fails_at: Option<i32>| {
        let mut undone = Vec::new();
        let made = all_or_none(
            [1, 2, 3],
            |item| {
                if Some(item) == fails_at {
                    Err(Errno::NOMEM)
                } else {
                    Ok(item * 10)
                }
            },
            |one| undone.push(one),
        );
        (made, undone)
    };
    assert_eq!(made(None), (Ok(vec![10, 20, 30]), vec![]));
    assert_eq!(made(Some(3)), (Err(Errno::NOMEM), vec![10, 20]));
    assert_eq!(made(Some(1)), (Err(Errno::NOMEM), vec![]));
}

#[test]
fn a_connector_gone_since_the_list_was_read_is_passed_over() {
    assert_eq!(
        still_there(Ok(7), "describe a connector").ok(),
        Some(Some(7))
    );
    assert_eq!(
        still_there::<u8>(Err(Errno::NOENT), "describe a connector").ok(),
        Some(None)
    );
    let refused =
        still_there::<u8>(Err(Errno::ACCESS), "describe a connector").expect_err("another refusal");
    assert_eq!(
        refused.to_string(),
        "the DRM device refused to describe a connector"
    );
}

#[test]
fn a_refusal_for_want_of_drm_s_master_is_the_session_s_being_away() {
    for errno in [Errno::ACCESS, Errno::PERM] {
        assert!(matches!(
            refusal("flip a page", errno),
            session::Error::Away
        ));
    }
    let failed = refusal("flip a page", Errno::BUSY);
    assert_eq!(failed.to_string(), "the DRM device refused to flip a page");
    assert!(matches!(
        failed,
        session::Error::Kms(super::Error::Device { .. })
    ));
}

/// Oracle: the line the desktop's QEMU test reads, to the letter: the
/// flip counted from the commit's return, not its beginning, and the
/// commit's own time, each rounded up to the millisecond, so that a
/// time over a bound by less than one is never said within it.
#[test]
fn a_head_says_how_long_after_its_mode_set_its_first_frame_was_shown() {
    assert_eq!(
        super::shown_after_the_mode_set("Virtual-1", 10_000_000, 10_189_600, 10_789_601),
        "Virtual-1 flipped to its first frame since its mode set 601 ms after the mode \
         set's commit returned, which took 190 ms"
    );
    assert_eq!(
        super::shown_after_the_mode_set("Virtual-1", 5_000, 5_000, 405_000),
        "Virtual-1 flipped to its first frame since its mode set 400 ms after the mode \
         set's commit returned, which took 0 ms"
    );
}

/// A card of the tests' own and two heads it shows, which the screen's
/// tests and its cursor planes' share: the card answers each request as
/// its [`Script`] tells it -- each refusal by its errno -- and keeps
/// what it was asked; it is the GBM device of the pointer's buffers
/// too, whose pixels it keeps. Each head is drawn on a framebuffer of
/// its own ([`Surface`]), whose pixels a test reads back.
pub(crate) mod card {
    use std::cell::{Cell, RefCell};
    use std::collections::VecDeque;
    use std::fs::File;
    use std::io;
    use std::rc::Rc;

    use atomos_display_scale::Scale;
    use atomos_graphics::{
        CursorBuffer, CursorDevice, Display, Error, Frame, Granted, Offscreen, Rect, Renderer, Size,
    };
    use atomos_monitor::Identity;
    use atomos_syscall::drm::{
        AtomicRequest, Blank, BlobId, Buffer, Capability, Commit, CrtcId, DamageClip, Flip,
        FramebufferId, Mode, PlaneId, PropertyId,
    };
    use atomos_syscall_process::Errno;
    use atomos_wayland::geometry::{Physical, Point, Size as Extent, Transform};
    use atomos_wayland::output::{self, Output};
    use atomos_wayland::seat::KeymapFile;
    use atomos_wayland_protocols::WireString;
    use atomos_wayland_server::Display as Wayland;

    use crate::compose::{self, Composer};
    use crate::desktop::Desktop;
    use crate::input::keyboard::Keyboard;
    use crate::input::layout::Layout;
    use crate::kms::colour::{Step, Unmapped};
    use crate::kms::plan::{self, Inventory, Object};
    use crate::kms::{Card, Framed, Kms, Objects, Running, Standing, Unreadable, cursor, scanout};
    use crate::logind::DeviceNumber;
    use crate::paint::View;
    use crate::session::Head;

    /// What the card is told to answer, and what it was asked: shared
    /// by the card, its second opens and the buffers made on it.
    #[derive(Debug, Default)]
    pub(crate) struct Script {
        /// The answers to the next atomic commits, in order; a commit
        /// past them is taken.
        pub(crate) answers: VecDeque<Result<(), Errno>>,
        /// Every commit asked, taken or refused, and how it was asked.
        pub(crate) commits: Vec<(Commit, AtomicRequest)>,
        /// Every framebuffer refused, by errno, once this many were
        /// made.
        pub(crate) no_framebuffer: Option<(usize, Errno)>,
        /// The buffers framebuffers were made of, in order: the first
        /// is framebuffer 101.
        pub(crate) framebuffers: Vec<Buffer>,
        /// The framebuffers removed.
        pub(crate) removed: Vec<FramebufferId>,
        /// Every CRTC's last blank; none refuses the asking.
        pub(crate) blank: Option<Blank>,
        /// How often a CRTC's last blank was asked.
        pub(crate) blanks_asked: Cell<usize>,
        /// The size the card names its cursor planes' buffers, across
        /// and down; none where it names none.
        pub(crate) cursor_size: Option<(u64, u64)>,
        /// A second open refused.
        pub(crate) no_second_open: bool,
        /// GBM's refusal of a buffer, by errno.
        pub(crate) no_buffer: Option<Errno>,
        /// GBM's refusal of a mapping, by errno.
        pub(crate) no_mapping: Option<Errno>,
        /// The buffers made on it: the first is handle 1.
        pub(crate) buffers: u32,
        /// The pixels last written into each buffer, by its handle.
        pub(crate) written: Vec<(u32, Vec<u8>)>,
        /// How many times a buffer was written, all of them together.
        pub(crate) writes: usize,
        /// The page flips the next read of the card's events says.
        pub(crate) flips: Vec<Flip>,
        /// The damage clips of each blob made of them: the first is blob
        /// 601.
        pub(crate) damage_blobs: Vec<Vec<DamageClip>>,
        /// A blob of damage clips refused, by errno.
        pub(crate) no_damage_blob: Option<Errno>,
        /// The blobs destroyed.
        pub(crate) destroyed_blobs: Vec<BlobId>,
        /// The clients' buffers framebuffers were made of, by their
        /// format, in order: the first is framebuffer 701.
        pub(crate) client_framebuffers: Vec<u32>,
        /// A client's buffer's framebuffer refused, by errno.
        pub(crate) no_client_framebuffer: Option<Errno>,
        /// The data of every blob made of bytes, in order: the first is
        /// blob 201.
        pub(crate) blobs: Vec<Vec<u8>>,
        /// Every blob made of bytes refused, by errno, once this many were
        /// made.
        pub(crate) no_blob: Option<(usize, Errno)>,
        /// Every mode's blob refused, by errno.
        pub(crate) no_mode_blob: Option<Errno>,
    }

    /// The tests' card, and the GBM device of its cursor buffers.
    #[derive(Debug, Clone, Default)]
    pub(crate) struct Scripted(pub(crate) Rc<RefCell<Script>>);

    /// A buffer object of [`Scripted`]'s: its handle and size.
    #[derive(Debug)]
    pub(crate) struct Kept {
        handle: u32,
        size: Size,
        script: Rc<RefCell<Script>>,
    }

    impl Card for Scripted {
        type Cursors = Self;

        fn try_clone(&self) -> Result<Self, io::Error> {
            if self.0.borrow().no_second_open {
                return Err(Errno::MFILE.into());
            }
            Ok(self.clone())
        }

        fn get_capability(&self, capability: Capability) -> Result<u64, Errno> {
            let (across, down) = self.0.borrow().cursor_size.ok_or(Errno::INVAL)?;
            Ok(match capability {
                Capability::CursorWidth => across,
                Capability::CursorHeight => down,
            })
        }

        fn create_mode_blob(&self, _mode: &Mode) -> Result<BlobId, Errno> {
            if let Some(errno) = self.0.borrow().no_mode_blob {
                return Err(errno);
            }
            BlobId::of(1).ok_or(Errno::INVAL)
        }

        fn create_damage_blob(&self, clips: &[DamageClip]) -> Result<BlobId, Errno> {
            let mut script = self.0.borrow_mut();
            if let Some(errno) = script.no_damage_blob {
                return Err(errno);
            }
            script.damage_blobs.push(clips.to_vec());
            let made = u32::try_from(script.damage_blobs.len()).map_err(|_| Errno::NOSPC)?;
            BlobId::of(u64::from(600 + made)).ok_or(Errno::INVAL)
        }

        fn create_blob(&self, data: &[u8]) -> Result<BlobId, Errno> {
            let mut script = self.0.borrow_mut();
            if let Some((made, errno)) = script.no_blob
                && script.blobs.len() >= made
            {
                return Err(errno);
            }
            script.blobs.push(data.to_vec());
            let made = u64::try_from(script.blobs.len()).map_err(|_| Errno::NOSPC)?;
            BlobId::of(200 + made).ok_or(Errno::INVAL)
        }

        fn destroy_blob(&self, blob: BlobId) -> Result<(), Errno> {
            self.0.borrow_mut().destroyed_blobs.push(blob);
            Ok(())
        }

        /// Refuses a flip that names no object, as the kernel does: an
        /// event asked of a commit with no CRTC in it would never come
        /// (`drm_atomic_uapi.c`, `prepare_signaling`).
        fn atomic_commit(&self, request: &AtomicRequest, commit: Commit) -> Result<(), Errno> {
            let mut script = self.0.borrow_mut();
            script.commits.push((commit, request.clone()));
            if matches!(commit, Commit::Flip(_)) && *request == AtomicRequest::new() {
                return Err(Errno::INVAL);
            }
            script.answers.pop_front().unwrap_or(Ok(()))
        }

        fn add_framebuffer(&self, buffer: &Buffer) -> Result<FramebufferId, Errno> {
            let mut script = self.0.borrow_mut();
            if let Some((made, errno)) = script.no_framebuffer
                && script.framebuffers.len() >= made
            {
                return Err(errno);
            }
            script.framebuffers.push(*buffer);
            let made = u32::try_from(script.framebuffers.len()).map_err(|_| Errno::NOSPC)?;
            Ok(FramebufferId::new(100 + made))
        }

        fn remove_framebuffer(&self, framebuffer: FramebufferId) -> Result<(), Errno> {
            self.0.borrow_mut().removed.push(framebuffer);
            Ok(())
        }

        fn close_framebuffer(&self, _framebuffer: FramebufferId) -> Result<(), Errno> {
            Ok(())
        }

        fn crtc_sequence(&self, _crtc: CrtcId) -> Result<Blank, Errno> {
            let script = self.0.borrow();
            script.blanks_asked.set(script.blanks_asked.get() + 1);
            script.blank.ok_or(Errno::INVAL)
        }

        fn read_flips(&self) -> Result<Vec<Flip>, Unreadable> {
            Ok(std::mem::take(&mut self.0.borrow_mut().flips))
        }

        fn client_framebuffer(
            &self,
            _renderer: &Renderer,
            (_dmabuf, fourcc): (&atomos_graphics::Dmabuf<'_>, u32),
        ) -> Result<FramebufferId, Errno> {
            let mut script = self.0.borrow_mut();
            if let Some(errno) = script.no_client_framebuffer {
                return Err(errno);
            }
            script.client_framebuffers.push(fourcc);
            let made = u32::try_from(script.client_framebuffers.len()).map_err(|_| Errno::NOSPC)?;
            Ok(FramebufferId::new(700 + made))
        }

        fn cursor_buffer(
            &self,
            _renderer: &Renderer,
            size: Size,
        ) -> Result<CursorBuffer<Self>, Error> {
            CursorBuffer::new(self, size)
        }
    }

    impl CursorDevice for Scripted {
        type Object = Kept;

        fn create(&self, size: Size, _granted: &Granted) -> Option<Result<Kept, io::Error>> {
            let mut script = self.0.borrow_mut();
            if let Some(errno) = script.no_buffer {
                return Some(Err(errno.into()));
            }
            script.buffers += 1;
            Some(Ok(Kept {
                handle: script.buffers,
                size,
                script: Rc::clone(&self.0),
            }))
        }

        fn write_mapped(
            object: &mut Kept,
            write: impl FnOnce(&mut [u8], usize),
        ) -> Result<(), io::Error> {
            if let Some(errno) = object.script.borrow().no_mapping {
                return Err(errno.into());
            }
            let row = usize::try_from(object.size.width).unwrap_or_default() * 4;
            let rows = usize::try_from(object.size.height).unwrap_or_default();
            let mut pixels = vec![0xEE; row * rows];
            write(&mut pixels, row);
            let mut script = object.script.borrow_mut();
            script.writes += 1;
            script
                .written
                .retain(|(handle, _)| *handle != object.handle);
            script.written.push((object.handle, pixels));
            Ok(())
        }

        fn stride(object: &Kept) -> u32 {
            object.size.width * 4
        }

        fn handle(object: &Kept) -> u32 {
            object.handle
        }
    }

    /// A head's framebuffer, which keeps what the last frame drew:
    /// of age 0 until a frame was begun on it, then 1, as a GBM
    /// surface's back buffer that held the frame before. Each is
    /// numbered as it is made, from one, the screen's heads' together.
    #[derive(Debug)]
    pub(crate) struct Surface {
        framebuffer: Offscreen,
        drawn: bool,
        /// Its number among the surfaces made.
        pub(crate) number: u32,
        /// How many surfaces were made.
        pub(crate) made: Rc<Cell<u32>>,
    }

    impl Surface {
        /// A new surface of `size` on `renderer`, the next of `made`.
        fn made(renderer: &mut Renderer, size: Size, made: &Rc<Cell<u32>>) -> Self {
            made.set(made.get() + 1);
            Self {
                framebuffer: renderer.offscreen(size).expect("a framebuffer"),
                drawn: false,
                number: made.get(),
                made: Rc::clone(made),
            }
        }
    }

    impl crate::kms::Surface for Surface {
        type Buffer = ();

        fn renewed(&self, renderer: &mut Renderer) -> Result<Self, Error> {
            Ok(Self::made(renderer, self.framebuffer.size(), &self.made))
        }
    }

    impl compose::Target for Surface {
        fn age(&mut self, _renderer: &mut Renderer) -> Result<u32, Error> {
            Ok(u32::from(self.drawn))
        }

        fn begin<'r>(&mut self, renderer: &'r mut Renderer) -> Result<Frame<'r>, Error> {
            self.drawn = true;
            renderer.frame(&mut self.framebuffer)
        }
    }

    /// The screen of the tests' card.
    pub(crate) type Screen = Kms<Scripted, Surface>;

    /// Each head's size: QEMU's smallest.
    pub(crate) const HEAD: Size = Size {
        width: 64,
        height: 48,
    };

    /// The views of the two heads, side by side at scale 1.
    pub(crate) fn views() -> [View; 2] {
        views_at(Scale::ONE)
    }

    /// The views of the two heads, side by side, each at `scale`: the
    /// second's corner where the first's logical width ends.
    pub(crate) fn views_at(scale: Scale) -> [View; 2] {
        let width = Extent::<Physical>::new(64, 48).to_logical(scale).width;
        [0, width].map(|x| View {
            origin: Point::new(x, 0),
            scale,
            size: HEAD,
        })
    }

    /// Every plane property a commit of the screen sets, by the ID the
    /// card gives it: its place here, from one.
    const PROPERTIES: [&str; 13] = [
        "FB_ID",
        "CRTC_ID",
        "SRC_X",
        "SRC_Y",
        "SRC_W",
        "SRC_H",
        "CRTC_X",
        "CRTC_Y",
        "CRTC_W",
        "CRTC_H",
        "HOTSPOT_X",
        "HOTSPOT_Y",
        "FB_DAMAGE_CLIPS",
    ];

    /// The ID the card gives the plane property `name`.
    pub(crate) fn property(name: &str) -> PropertyId {
        let place = PROPERTIES
            .iter()
            .position(|each| *each == name)
            .unwrap_or(99);
        PropertyId::new(u32::try_from(place).unwrap_or(99) + 1)
    }

    /// The plane at `index` of the card's list: 30 on.
    pub(crate) fn plane_id(index: usize) -> PlaneId {
        PlaneId::new(30 + u32::try_from(index).unwrap_or(99))
    }

    /// A screen of two heads on the tests' card, nothing set on it yet:
    /// head `n` on CRTC `n`, its primary plane at `2n` of the card's
    /// list and its cursor plane, of a virtual GPU's -- one that takes
    /// a hotspot --, at `2n + 1`, where `planes[n]`. The pointer's
    /// buffers are 64x64.
    pub(crate) fn screen(planes: [bool; 2]) -> (Screen, Rc<RefCell<Script>>) {
        let display = Display::surfaceless().expect("the surfaceless display");
        let mut renderer = Renderer::new(&display).expect("a renderer");
        let names: std::collections::BTreeMap<String, PropertyId> = PROPERTIES
            .iter()
            .map(|name| ((*name).to_owned(), property(name)))
            .collect();
        let made = Rc::new(Cell::new(0));
        let mut objects = Objects::default();
        for (head, &plane) in planes.iter().enumerate() {
            let crtc = 40 + u32::try_from(head).unwrap_or(99);
            objects.crtcs.push(CrtcId::new(crtc));
            objects
                .planes
                .extend([plane_id(2 * head), plane_id(2 * head + 1)]);
            objects.argb.extend([false, plane]);
            objects.properties.extend(
                [2 * head, 2 * head + 1].map(|index| (Object::Plane(index), names.clone())),
            );
        }
        let heads = planes
            .iter()
            .enumerate()
            .map(|(index, &plane)| {
                let name = format!("Virtual-{}", index + 1);
                let planned = plan::Head {
                    connector: index,
                    crtc: index,
                    primary: 2 * index,
                    cursor: plane.then_some(2 * index + 1),
                    mode: 0,
                    scale: Scale::ONE,
                    identity: Identity {
                        connector: name.clone(),
                        manufacturer: None,
                        product: None,
                        serial: None,
                    },
                    colour: Step::Unmapped(Unmapped::NoEdid),
                };
                Running {
                    shown: None,
                    flipping: None,
                    held: None,
                    last_blank_us: None,
                    mode_set: false,
                    target: Surface::made(&mut renderer, HEAD, &made),
                    cursor: objects.cursor_plane(planned.cursor),
                    composer: Composer::new(HEAD),
                    plan: planned,
                    mode: Mode::default(),
                    head: virtual_head(index, name),
                    renewing: false,
                    mode_set_us: None,
                    told_changed: None,
                    buffers: scanout::Buffers::default(),
                    orphans: Vec::new(),
                    choice: scanout::Choice::Composite,
                    said_choice: None,
                    tranche: scanout::Tranche::default(),
                    colour_refused: false,
                    canvas: None,
                    drawn_by: None,
                }
            })
            .collect();
        let script = Rc::new(RefCell::new(Script::default()));
        let kms = Kms {
            heads,
            retired: Vec::new(),
            renderer,
            inventory: Inventory::default(),
            objects,
            standing: Standing::Unset,
            blanked: false,
            checking: false,
            heads_changed: false,
            recoloured: Vec::new(),
            numbered: 2,
            said: Vec::new(),
            pointer: cursor::Pointer::new(64, 64),
            number: DeviceNumber {
                major: 226,
                minor: 0,
            },
            name: String::from("card0"),
            uevents: File::open("/dev/null").expect("the null device").into(),
            refusals: crate::kms::udev::Refusals::default(),
            card: Scripted(Rc::clone(&script)),
            clock: Rc::new(atomos_monotonic::Monotonic),
        };
        (kms, script)
    }

    /// The head the tests' screen describes at `index` of its heads,
    /// named `name`: a virtual display of the tests' size at 60 Hz, on
    /// CRTC `index`.
    fn virtual_head(index: usize, name: String) -> Head {
        Head {
            name,
            description: String::from("Virtual display"),
            make: String::from("Unknown"),
            model: String::from("Unknown"),
            size_millimetres: (0, 0),
            size: HEAD,
            refresh_millihertz: 60_000,
            vblank_duration_us: 500,
            scale: Scale::ONE,
            serial: u64::try_from(index).unwrap_or_default() + 1,
            crtc: u32::try_from(index).unwrap_or_default(),
            device: None,
        }
    }

    /// `kms`'s heads set on the card, as a configuration's commit sets
    /// them: their cursor planes prepared.
    pub(crate) fn set(kms: &mut Screen) {
        kms.standing = Standing::Set;
        kms.prepare_cursors();
    }

    /// A desktop of one output across both heads' areas, whose pointer
    /// shows a theme's image of `size` pixels, opaque red, its hotspot
    /// at (1, 2) -- none where `size` is none --, and the display it
    /// serves.
    pub(crate) fn desktop(size: Option<u32>) -> (Wayland<Desktop>, Desktop) {
        let display = Wayland::<Desktop>::new(atomos_wayland::quota::IDS).expect("a display");
        let output = Output::new(
            output::Identity {
                name: WireString::literal("Virtual-1"),
                description: WireString::literal("both heads"),
                make: WireString::literal("atomos"),
                model: WireString::literal("test"),
                size_millimetres: Extent::default(),
            },
            output::State {
                mode: output::Mode {
                    size: Extent::new(128, 48),
                    refresh: 60_000,
                },
                transform: Transform::Normal,
                scale: Scale::ONE,
                location: Point::default(),
            },
        );
        let keymap = KeymapFile::new("xkb_keymap {};").expect("a keymap");
        // An image of `size` pixels made for the cursor's own size: drawn
        // at its pixels at scale 1 ([`crate::cursor::scaled`]).
        let image = size.map_or(Err(crate::cursor::Error::absent()), |side| {
            let pixels = usize::try_from(side * side).unwrap_or_default();
            Ok(crate::cursor::Theme {
                images: vec![crate::cursor::Image {
                    nominal: crate::cursor::SIZE,
                    width: side,
                    height: side,
                    hotspot: (1, 2),
                    pixels: [0, 0, 0xff, 0xff].repeat(pixels),
                }],
            })
        });
        let typing = Keyboard::new(&Layout::default()).expect("us").typing();
        let desktop = Desktop::new(&display.handle(), vec![output], keymap, typing, image);
        (display, desktop)
    }

    /// The frame of the head at `head` drawn by the screen as its
    /// [`crate::session::Screen::render`] draws it ([`Kms::draw`]) --
    /// the pointer in it unless the planes show it -- and its pixel at
    /// `x`, `y`, RGBA; none where nothing changed since its last frame,
    /// which is then not drawn.
    pub(crate) fn frame_pixel(
        kms: &mut Screen,
        desktop: &mut Desktop,
        head: usize,
        (x, y): (i32, i32),
    ) -> Option<[u8; 4]> {
        let drawn = kms.draw(head, desktop, &views()[head]).expect("a frame");
        let drawn = matches!(drawn, Framed::Drawn);
        let running = &kms.heads[head];
        let rect = Rect {
            x,
            y,
            width: 1,
            height: 1,
        };
        let pixel = kms
            .renderer
            .read(&running.target.framebuffer, rect)
            .expect("its pixels");
        drawn.then(|| [pixel[0], pixel[1], pixel[2], pixel[3]])
    }
}

/// The line a head says at its first frame since a mode set, on two
/// heads of the tests' card.
mod mode_set {
    use atomos_journal::Priority;
    use atomos_journal::message::compositor::COMPOSITOR_FIRST_FRAME_AFTER_MODE_SET;
    use atomos_syscall::drm::Flip;

    use super::card::{screen, set};

    /// A page flip event of the commit numbered `number`, shown at
    /// `seconds` and `microseconds`, as a read of the device returns
    /// it: a `struct drm_event_vblank`.
    pub(super) fn flip(number: u64, seconds: u32, microseconds: u32) -> Flip {
        let mut event = Vec::new();
        event.extend(2_u32.to_ne_bytes());
        event.extend(32_u32.to_ne_bytes());
        event.extend(number.to_ne_bytes());
        event.extend(seconds.to_ne_bytes());
        event.extend(microseconds.to_ne_bytes());
        event.extend(7_u32.to_ne_bytes());
        event.extend(40_u32.to_ne_bytes());
        Flip::read(&event).expect("a flip").pop().expect("one flip")
    }

    /// Technique: state transition of a head from its mode set through
    /// flips -- a cursor plane's through the device's events, the
    /// head's page flips at the step every page flip of the device's
    /// takes (`Kms::flipped`), as the test card's surfaceless display
    /// makes no buffer a frame's flip could hold. Oracle: a flip of a
    /// commit no head waits for -- a cursor plane's alone -- says
    /// nothing and leaves the mode set's time for the head's own first
    /// flip; that first page flip says the line once, counted from the
    /// commit's return, and every page flip after it says none; a head
    /// never set says none.
    #[test]
    fn a_head_says_its_mode_set_s_time_once_at_its_first_frame_since() {
        let (mut kms, script) = screen([true, false]);
        set(&mut kms);
        let before = kms.said.clone();
        kms.heads[0].mode_set_us = Some((10_000_000, 10_189_600));
        script.borrow_mut().flips.push(flip(99, 10, 300_000));
        assert!(kms.flipped().expect("read").is_empty(), "a cursor's flip");
        assert_eq!(kms.said, before, "nothing said of a cursor's flip");
        let shown = kms.page_flipped(0, &flip(3, 10, 789_601));
        assert_eq!(shown.time_us, 10_789_601, "the first frame's flip");
        let line = (
            Priority::Info,
            &COMPOSITOR_FIRST_FRAME_AFTER_MODE_SET,
            String::from(
                "Virtual-1 flipped to its first frame since its mode set 601 ms after the \
                 mode set's commit returned, which took 190 ms",
            ),
        );
        assert_eq!(
            &kms.said[before.len()..],
            std::slice::from_ref(&line),
            "said once"
        );
        let _later = kms.page_flipped(0, &flip(4, 10, 806_268));
        let _other = kms.page_flipped(1, &flip(5, 10, 806_268));
        assert_eq!(
            kms.said[before.len()..],
            [line],
            "a later flip, and a head whose mode set was not timed"
        );
    }
}

/// The lock's renewal of what holds the session's picture (decision
/// 0293, rule 4), on two heads of the tests' card.
mod renewal {
    use atomos_syscall::drm::{Commit, FramebufferId};

    use super::card::{HEAD, Screen, desktop, frame_pixel, screen, set};
    use crate::kms::Standing;

    /// The number of the surface each head draws on.
    fn surfaces(kms: &Screen) -> Vec<u32> {
        kms.heads
            .iter()
            .map(|running| running.target.number)
            .collect()
    }

    /// Technique: state-based testing of the two heads before and after.
    /// Oracle: a head not renewing keeps its surface frame after frame;
    /// after the lock each head's next frame is drawn whole into a new
    /// surface of its own, made with that frame, which it keeps from
    /// then on; each cursor plane lets go of its two buffers -- their
    /// framebuffers removed -- and is given two new ones at once, its
    /// showing tested again.
    #[test]
    fn after_a_lock_each_head_s_next_frame_is_drawn_whole_into_a_new_surface() {
        let (mut kms, script) = screen([true, true]);
        set(&mut kms);
        let (_display, mut desktop) = desktop(Some(8));
        for head in 0..2 {
            assert!(frame_pixel(&mut kms, &mut desktop, head, (0, 0)).is_some());
            assert_eq!(
                frame_pixel(&mut kms, &mut desktop, head, (0, 0)),
                None,
                "nothing changed: no frame"
            );
        }
        assert_eq!(surfaces(&kms), [1, 2], "each head kept its surface");
        kms.renew();
        assert!(kms.heads.iter().all(|running| running.renewing));
        assert_eq!(surfaces(&kms), [1, 2], "made with the next frame");
        let whole = u64::from(HEAD.width * HEAD.height);
        assert!(frame_pixel(&mut kms, &mut desktop, 0, (0, 0)).is_some());
        assert_eq!(
            surfaces(&kms),
            [3, 2],
            "the first head's frame on a new one"
        );
        assert!(frame_pixel(&mut kms, &mut desktop, 1, (0, 0)).is_some());
        assert_eq!(surfaces(&kms), [3, 4]);
        for head in 0..2 {
            assert!(!kms.heads[head].renewing, "head {head} renewed");
            assert_eq!(kms.heads[head].composer.painted().damaged, whole);
            assert_eq!(frame_pixel(&mut kms, &mut desktop, head, (0, 0)), None);
        }
        assert_eq!(surfaces(&kms), [3, 4], "kept once renewed");
        assert_eq!(kms.heads[0].target.made.get(), 4, "two made, one a head");
        let script = script.borrow();
        let removed: Vec<u64> = script.removed.iter().map(|id| id.value()).collect();
        assert_eq!(
            removed,
            [101, 102, 103, 104],
            "the old buffers' framebuffers"
        );
        assert_eq!(script.framebuffers.len(), 8, "two new buffers a plane");
        let kinds: Vec<Commit> = script.commits.iter().map(|(commit, _)| *commit).collect();
        assert_eq!(kinds, [Commit::Test; 4], "each plane tested again");
    }

    /// Oracle: off the device -- the session away, or a configuration
    /// to set --, the cursor planes let go of their buffers and are
    /// given none until the heads are set again.
    #[test]
    fn renewal_off_the_device_lets_the_cursor_buffers_go_until_the_next_mode_set() {
        let (mut kms, script) = screen([true, true]);
        set(&mut kms);
        kms.standing = Standing::Unset;
        kms.renew();
        assert!(kms.heads.iter().all(|running| running.renewing));
        assert_eq!(script.borrow().removed.len(), 4);
        assert_eq!(script.borrow().framebuffers.len(), 4, "none made");
        set(&mut kms);
        assert_eq!(script.borrow().framebuffers.len(), 8);
        drop(kms);
        let removed = script.borrow().removed.clone();
        assert_eq!(
            removed[4..],
            [105, 106, 107, 108].map(FramebufferId::new),
            "the planes' framebuffers removed as the screen goes"
        );
    }
}

/// A frame held for its blank (roadmap M22.358), on the tests' card:
/// its point put on the CRTC's own grid, its commit there and not
/// before, and its framebuffer let go with the session's.
mod hold {
    use std::cell::RefCell;
    use std::rc::Rc;

    use atomos_syscall::drm::{Blank, Commit, FramebufferId};
    use atomos_syscall_process::Errno;

    use super::card::{HEAD, Screen, Script, desktop, frame_pixel, screen};
    use crate::frame_clock::interval_of;
    use crate::kms::{Scanout, plan};

    /// The refresh of the tests' heads, in microseconds.
    fn interval() -> i64 {
        interval_of(60_000)
    }

    /// A frame drawn into framebuffer `framebuffer`.
    const fn frame(framebuffer: u32) -> Scanout<()> {
        Scanout::drawn((), FramebufferId::new(framebuffer), None, Vec::new())
    }

    /// Where the first head of `kms` holds the frame drawn at `now` for
    /// the blank at `foretold`, the frame let go of again; none where
    /// it is committed at once.
    fn held_at(kms: &mut Screen, foretold: i64, now: i64) -> Option<i64> {
        kms.hold_or_commit(0, frame(900), Some(foretold), interval(), now)
            .expect("held");
        kms.heads[0].held.take().map(|held| held.at_us)
    }

    /// How each commit the card was asked was made.
    fn commits(script: &Rc<RefCell<Script>>) -> Vec<Commit> {
        script
            .borrow()
            .commits
            .iter()
            .map(|(commit, _)| *commit)
            .collect()
    }

    /// Technique: the CRTC's last blank said, unsaid, and of a CRTC
    /// that drives no monitor. Oracle: the frame is held to the point
    /// of the blank of the CRTC's grid nearest the time its frame clock
    /// foretold; to the point foretold where the CRTC says none.
    #[test]
    fn a_frame_is_held_to_the_point_of_the_crtc_s_own_blank() {
        let (mut kms, script) = screen([false, false]);
        let foretold = 50_000_000;
        let now = foretold - 3 * interval();
        let vblank = kms.heads[0].head.vblank_duration_us;
        let at_foretold = plan::commit_point(foretold, interval(), vblank);
        assert_eq!(
            held_at(&mut kms, foretold, now),
            Some(at_foretold),
            "none said"
        );
        // The display's grid 3 ms after the one foretold: an idle
        // while's drift.
        let blank_us = foretold - 40 * interval() + 3_000;
        script.borrow_mut().blank = Some(Blank {
            sequence: 9,
            time_ns: blank_us * 1_000,
            active: true,
        });
        assert_eq!(
            held_at(&mut kms, foretold, now),
            Some(plan::commit_point(foretold + 3_000, interval(), vblank))
        );
        script.borrow_mut().blank = Some(Blank {
            sequence: 9,
            time_ns: blank_us * 1_000,
            active: false,
        });
        assert_eq!(
            held_at(&mut kms, foretold, now),
            Some(at_foretold),
            "a CRTC that drives no monitor"
        );
        assert_eq!(commits(&script), [], "none committed");
    }

    /// Technique: the head's last flip a refresh old and older, the
    /// CRTC's last blank on a grid drifted from it. Oracle: a flip a
    /// refresh old at most puts the frame's blank on its own grid and
    /// the CRTC is not asked; an older one asks it, once a frame; a
    /// frame drawn for no blank asks nothing.
    #[test]
    fn the_crtc_is_asked_its_blank_only_where_the_head_s_own_is_older_than_a_refresh() {
        let (mut kms, script) = screen([false, false]);
        let foretold = 50_000_000;
        let now = foretold - 3 * interval();
        let vblank = kms.heads[0].head.vblank_duration_us;
        script.borrow_mut().blank = Some(Blank {
            sequence: 9,
            time_ns: (foretold - 40 * interval() + 3_000) * 1_000,
            active: true,
        });
        let asked = |script: &Rc<RefCell<Script>>| script.borrow().blanks_asked.get();
        // Shown a millisecond early on the grid foretold, a moment ago.
        kms.heads[0].last_blank_us = Some(now - 1_000);
        assert_eq!(
            held_at(&mut kms, foretold, now),
            Some(plan::commit_point(foretold - 1_000, interval(), vblank))
        );
        assert_eq!(asked(&script), 0, "its own blank is fresh");
        kms.heads[0].last_blank_us = Some(now - interval() - 1);
        assert_eq!(
            held_at(&mut kms, foretold, now),
            Some(plan::commit_point(foretold + 3_000, interval(), vblank))
        );
        assert_eq!(asked(&script), 1, "older than a refresh");
        kms.hold_or_commit(0, frame(901), None, interval(), now)
            .expect("committed");
        assert_eq!(asked(&script), 1, "no blank to put on a grid");
    }

    /// Technique: boundary values of the latch before the frame's blank.
    /// Oracle: a frame drawn by that latch is held; one drawn after it,
    /// or naming no blank, is committed at once, as the head's flip.
    #[test]
    fn a_frame_drawn_after_the_latch_before_its_blank_is_committed_at_once() {
        let (mut kms, script) = screen([false, false]);
        let foretold = 50_000_000;
        let vblank = kms.heads[0].head.vblank_duration_us;
        let latch_before = foretold - vblank - interval();
        assert!(held_at(&mut kms, foretold, latch_before - 1).is_some());
        assert_eq!(held_at(&mut kms, foretold, latch_before), None);
        kms.hold_or_commit(1, frame(901), None, interval(), latch_before)
            .expect("committed");
        assert_eq!(commits(&script), [Commit::Flip(3), Commit::Flip(4)]);
        let flipping: Vec<_> = kms
            .heads
            .iter()
            .map(|running| {
                running
                    .flipping
                    .as_ref()
                    .map(|(number, scanout)| (*number, scanout.framebuffer.value()))
            })
            .collect();
        assert_eq!(flipping, [Some((3, 900)), Some((4, 901))]);
        assert_eq!(script.borrow().removed, [], "both on their way");
    }

    /// Technique: a state transition by the clock. Oracle: a frame held
    /// is the screen's deadline and keeps its head busy; asked before
    /// its point it waits, at its point it is committed as the head's
    /// flip; a head that is none is passed over.
    #[test]
    fn a_frame_held_is_committed_at_its_point_and_not_before() {
        let (mut kms, script) = screen([false, false]);
        let foretold = 50_000_000;
        let now = foretold - 3 * interval();
        kms.hold_or_commit(0, frame(900), Some(foretold), interval(), now)
            .expect("held");
        let at = kms.heads[0].held.as_ref().map(|held| held.at_us);
        let at = at.expect("held");
        assert_eq!(kms.held_deadline(), Some(at));
        assert!(kms.is_busy(0), "its frame is on its way");
        assert!(!kms.is_busy(1));
        kms.commit_held(0, at - 1).expect("waiting");
        kms.commit_held(7, at).expect("no such head");
        assert_eq!(commits(&script), [], "before its point");
        kms.commit_held(0, at).expect("committed");
        assert_eq!(commits(&script), [Commit::Flip(3)]);
        assert!(kms.heads[0].held.is_none());
        assert_eq!(kms.held_deadline(), None);
        assert!(kms.is_busy(0), "now its flip");
        kms.commit_held(0, at + interval()).expect("nothing held");
        assert_eq!(commits(&script).len(), 1);
    }

    /// Technique: a fault injected at the held frame's commit. Oracle:
    /// the device's refusal is the commit's error, the frame's
    /// framebuffer removed and the head's next frame drawn whole; a
    /// device that is another session's is said as such.
    #[test]
    fn a_frame_held_the_device_refuses_is_let_go_and_the_next_drawn_whole() {
        for (errno, away) in [(Errno::INVAL, false), (Errno::ACCESS, true)] {
            let (mut kms, script) = screen([false, false]);
            let (_display, mut desktop) = desktop(None);
            assert!(frame_pixel(&mut kms, &mut desktop, 0, (0, 0)).is_some());
            assert_eq!(frame_pixel(&mut kms, &mut desktop, 0, (0, 0)), None);
            let foretold = 50_000_000;
            kms.hold_or_commit(0, frame(900), Some(foretold), interval(), 0)
                .expect("held");
            script.borrow_mut().answers.push_back(Err(errno));
            let refused = kms.commit_held(0, foretold).expect_err("refused");
            assert_eq!(matches!(refused, crate::session::Error::Away), away);
            assert!(kms.heads[0].held.is_none() && kms.heads[0].flipping.is_none());
            assert_eq!(script.borrow().removed, [FramebufferId::new(900)]);
            assert!(frame_pixel(&mut kms, &mut desktop, 0, (0, 0)).is_some());
            assert_eq!(
                kms.heads[0].composer.painted().damaged,
                u64::from(HEAD.width * HEAD.height),
                "drawn whole next"
            );
        }
    }

    /// Technique: state-based testing of the session's end of its
    /// picture. Oracle: concealed, a head's held frame's framebuffer is
    /// removed with the rest, and nothing is held; a head retired with
    /// a frame held has it removed as the head goes.
    #[test]
    fn a_frame_held_goes_with_the_picture_and_with_its_head() {
        let (mut kms, script) = screen([false, false]);
        kms.hold_or_commit(0, frame(900), Some(50_000_000), interval(), 0)
            .expect("held");
        kms.conceal();
        assert!(kms.heads[0].held.is_none());
        assert_eq!(kms.held_deadline(), None);
        assert_eq!(script.borrow().removed, [FramebufferId::new(900)]);
        kms.hold_or_commit(1, frame(901), Some(50_000_000), interval(), 0)
            .expect("held");
        let running = kms.heads.remove(1);
        kms.drop_head(running);
        assert_eq!(script.borrow().removed, [900, 901].map(FramebufferId::new));
    }
}

/// A frame's flip telling its primary plane what changed
/// (`FB_DAMAGE_CLIPS`, rules R22.29), on the tests' card.
mod damage {
    use std::cell::RefCell;
    use std::rc::Rc;

    use atomos_syscall::drm::{AtomicRequest, BlobId, Commit, DamageClip, FramebufferId};
    use atomos_syscall_process::Errno;

    use super::card::{Screen, Script, plane_id, property, screen};
    use crate::kms::Scanout;
    use crate::kms::plan::{Plane, PlaneKind};

    /// A frame drawn into framebuffer `framebuffer`, which changed
    /// `clips` since the one before.
    fn frame(framebuffer: u32, clips: Vec<DamageClip>) -> Scanout<()> {
        Scanout::drawn((), FramebufferId::new(framebuffer), None, clips)
    }

    /// The tests' screen, its primary planes with `FB_DAMAGE_CLIPS`
    /// where `clips` says so.
    fn with_planes(clips: bool) -> (Screen, Rc<RefCell<Script>>) {
        let (mut kms, script) = screen([false, false]);
        kms.inventory.planes = (0..4)
            .map(|index| Plane {
                kind: if index % 2 == 0 {
                    PlaneKind::Primary
                } else {
                    PlaneKind::Cursor
                },
                crtcs: 0b11,
                scans_renderer_format: true,
                current: None,
                damage_clips: clips,
            })
            .collect();
        (kms, script)
    }

    /// The flip of the first head to `framebuffer`, telling `clips`.
    fn flipped(framebuffer: u64, clips: Option<u64>) -> AtomicRequest {
        let mut request = AtomicRequest::new();
        request.set(plane_id(0), property("FB_ID"), framebuffer);
        if let Some(blob) = clips {
            request.set(plane_id(0), property("FB_DAMAGE_CLIPS"), blob);
        }
        request
    }

    const CLIP: DamageClip = DamageClip {
        left: 1,
        top: 2,
        right: 10,
        bottom: 20,
    };

    /// Technique: state-based, a plane with the property and one
    /// without, clips and none, a blob the card refuses. Oracle: the
    /// commit the card was asked, the blobs made and destroyed.
    #[test]
    fn a_flip_tells_its_plane_the_frame_s_clips_and_the_blob_goes_once_committed() {
        let (mut kms, script) = with_planes(true);
        kms.commit_scanout(0, frame(900, vec![CLIP]))
            .expect("committed");
        assert_eq!(script.borrow().damage_blobs, [vec![CLIP]]);
        assert_eq!(
            script.borrow().commits.last().cloned(),
            Some((Commit::Flip(3), flipped(900, Some(601))))
        );
        assert_eq!(
            script.borrow().destroyed_blobs,
            [BlobId::of(601).expect("a blob")],
            "the plane's state holds it"
        );
        // A frame drawn whole tells none: the property 0, no blob.
        let (mut kms, script) = with_planes(true);
        kms.commit_scanout(0, frame(901, Vec::new()))
            .expect("committed");
        assert_eq!(script.borrow().damage_blobs, Vec::<Vec<DamageClip>>::new());
        assert_eq!(
            script.borrow().commits.last().cloned(),
            Some((Commit::Flip(3), flipped(901, Some(0))))
        );
        // A blob the card refuses: the whole, as for none, and the
        // statistics count the whole the flip told.
        let (mut kms, script) = with_planes(true);
        script.borrow_mut().no_damage_blob = Some(Errno::NOMEM);
        kms.heads[0].told_changed = Some(1);
        kms.commit_scanout(0, frame(902, vec![CLIP]))
            .expect("committed");
        let size = kms.heads[0].head.size;
        assert_eq!(
            kms.heads[0].told_changed,
            Some(u64::from(size.width) * u64::from(size.height))
        );
        assert_eq!(
            script.borrow().commits.last().cloned(),
            Some((Commit::Flip(3), flipped(902, Some(0))))
        );
        assert_eq!(script.borrow().destroyed_blobs, []);
        // A plane without the property is told nothing of it.
        let (mut kms, script) = with_planes(false);
        kms.commit_scanout(0, frame(903, vec![CLIP]))
            .expect("committed");
        assert_eq!(script.borrow().damage_blobs, Vec::<Vec<DamageClip>>::new());
        assert_eq!(
            script.borrow().commits.last().cloned(),
            Some((Commit::Flip(3), flipped(903, None)))
        );
    }

    /// Technique: a refused flip. Oracle: the blob made for it is
    /// destroyed all the same, and the frame let go.
    #[test]
    fn a_refused_flip_s_blob_is_destroyed_with_it() {
        let (mut kms, script) = with_planes(true);
        script.borrow_mut().answers.push_back(Err(Errno::INVAL));
        assert!(kms.commit_scanout(0, frame(900, vec![CLIP])).is_err());
        assert_eq!(
            script.borrow().destroyed_blobs,
            [BlobId::of(601).expect("a blob")]
        );
        assert!(kms.heads[0].flipping.is_none());
        assert_eq!(script.borrow().removed, [FramebufferId::new(900)]);
    }
}

/// What the screen asks the tests' card of clients' buffers: each made a
/// framebuffer once and tested before its first flip, a refused one let go
/// of and not asked again, and their framebuffers let go of as their
/// buffers go, or as the session leaves the front.
mod direct {
    use std::fs::File;
    use std::os::fd::AsFd as _;

    use atomos_graphics::{Dmabuf, DmabufPlane};
    use atomos_journal::Priority;
    use atomos_journal::message::compositor::{
        COMPOSITOR_BUFFER_UNREADY, COMPOSITOR_DIRECT_SCANOUT,
    };
    use atomos_syscall::drm::{AtomicRequest, Commit, FramebufferId};
    use atomos_syscall_process::Errno;
    use atomos_wayland::compositor::{CompositorHandler as _, Unready};
    use atomos_wayland_protocols::wayland::server::wl_buffer::WlBuffer;
    use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
    use atomos_wayland_server::{Display, ObjectId, Resource as _};

    use super::card::{HEAD, desktop, frame_pixel, plane_id, property, screen};
    use super::mode_set::flip;
    use crate::kms::Scanout;
    use crate::kms::scanout::{Choice, Known, Refusal};

    const AR24: u32 = u32::from_le_bytes(*b"AR24");
    const XR24: u32 = u32::from_le_bytes(*b"XR24");

    /// Technique: state-based, a buffer taken, one the test refuses and
    /// one the card cannot import. Oracle: the framebuffers the card made
    /// and removed, and the commits it was asked.
    #[test]
    fn a_client_s_buffer_is_made_a_framebuffer_once_and_tested_before_its_first_flip() {
        let (mut kms, script) = screen([false, false]);
        let null = File::open("/dev/null").expect("the null device");
        let planes = [DmabufPlane {
            fd: null.as_fd(),
            offset: 0,
            stride: 256,
        }];
        let dmabuf = Dmabuf {
            size: HEAD,
            fourcc: AR24,
            modifier: 0,
            planes: &planes,
            y_inverted: false,
        };
        // Inert, as a buffer its client destroyed is to the screen.
        let display = Display::<()>::new(atomos_wayland::quota::IDS).expect("a display");
        let buffer =
            WlBuffer::from_id(&display.handle(), ObjectId::null()).expect("an inert object");
        let asked = |kms: &mut super::card::Screen, id: u64| {
            kms.client_framebuffer(0, (id, &buffer), (&dmabuf, XR24))
        };
        assert_eq!(asked(&mut kms, 7), Ok(FramebufferId::new(701)));
        let mut tested = AtomicRequest::new();
        tested.set(plane_id(0), property("FB_ID"), 701);
        assert_eq!(script.borrow().client_framebuffers, [XR24]);
        assert_eq!(script.borrow().commits, [(Commit::Test, tested)]);
        assert_eq!(
            kms.heads[0].buffers.known(7),
            Some(Known::Taken(FramebufferId::new(701)))
        );
        // Taken: neither made nor tested again.
        assert_eq!(asked(&mut kms, 7), Ok(FramebufferId::new(701)));
        assert_eq!(script.borrow().commits.len(), 1);
        // Refused by the test: tainted, its framebuffer let go of once no
        // frame shows it -- here a frame of the same framebuffer waiting for
        // its flip stands in for one, as after a flip of it refused.
        script.borrow_mut().answers.push_back(Err(Errno::INVAL));
        kms.heads[0].flipping = Some((
            3,
            Scanout::drawn((), FramebufferId::new(702), None, Vec::new()),
        ));
        assert_eq!(asked(&mut kms, 8), Err(Refusal::Tested));
        assert_eq!(script.borrow().removed, Vec::<FramebufferId>::new());
        assert_eq!(asked(&mut kms, 8), Err(Refusal::Tainted));
        kms.heads[0].flipping = None;
        kms.retire(0, None);
        assert_eq!(script.borrow().removed, [FramebufferId::new(702)]);
        // Not imported: refused for that once, then as refused before.
        script.borrow_mut().no_client_framebuffer = Some(Errno::INVAL);
        assert_eq!(asked(&mut kms, 9), Err(Refusal::Imported));
        assert_eq!(asked(&mut kms, 9), Err(Refusal::Tainted));
        assert_eq!(script.borrow().client_framebuffers.len(), 2);
        // The buffers are inert -- gone, to the screen --: the head's next
        // frame lets their framebuffers go.
        let (_display, mut desktop) = desktop(None);
        let _pixel = frame_pixel(&mut kms, &mut desktop, 0, (0, 0));
        assert_eq!(
            script.borrow().removed,
            [FramebufferId::new(702), FramebufferId::new(701)]
        );
        assert_eq!(kms.heads[0].buffers.known(7), None);
        assert_eq!(kms.heads[0].choice, Choice::Composite);
    }

    #[test]
    fn the_session_leaving_the_front_lets_go_of_every_client_s_framebuffer() {
        let (mut kms, script) = screen([false, false]);
        let display = Display::<()>::new(atomos_wayland::quota::IDS).expect("a display");
        let buffer =
            WlBuffer::from_id(&display.handle(), ObjectId::null()).expect("an inert object");
        let taken = Known::Taken(FramebufferId::new(701));
        assert_eq!(kms.heads[0].buffers.learn(7, buffer.clone(), taken), None);
        kms.heads[1].orphans.push(FramebufferId::new(702));
        let gone = Known::Taken(FramebufferId::new(703));
        assert_eq!(kms.heads[1].buffers.learn(8, buffer, gone), None);
        let retired = kms.heads.remove(1);
        kms.drop_head(retired);
        assert_eq!(
            script.borrow().removed,
            [FramebufferId::new(703), FramebufferId::new(702)]
        );
        kms.conceal();
        assert_eq!(
            script.borrow().removed,
            [
                FramebufferId::new(703),
                FramebufferId::new(702),
                FramebufferId::new(701)
            ]
        );
    }

    /// Technique: each reason a commit applies without its drawing waited
    /// for, told to the desktop. Oracle: the desktop's lines.
    #[test]
    fn a_commit_applied_without_its_drawing_waited_for_is_said_with_why() {
        let (_wayland, mut desktop) = desktop(None);
        let _ = desktop.take_said();
        let display = Display::<()>::new(atomos_wayland::quota::IDS).expect("a display");
        let surface =
            WlSurface::from_id(&display.handle(), ObjectId::null()).expect("an inert object");
        desktop.unready(&surface, Unready::Unexported(Errno::NOTTY));
        desktop.unready(&surface, Unready::Failed(Errno::IO));
        let said: Vec<String> = desktop
            .take_said()
            .into_iter()
            .filter(|(_, message, _)| message.id == COMPOSITOR_BUFFER_UNREADY.id)
            .map(|(_, _, line)| line)
            .collect();
        assert_eq!(said.len(), 2, "{said:?}");
        assert!(
            said[0].starts_with(
                "a client's buffer was shown without its drawing waited for, as the kernel \
                 would not say when its drawing ends: "
            ),
            "{said:?}"
        );
        assert!(
            said[1].contains("as the GPU's drawing of it failed: "),
            "{said:?}"
        );
    }

    /// Technique: state transition, a choice made and its frames shown.
    /// Oracle: the head's lines, said at the flips alone.
    #[test]
    fn a_head_says_once_that_it_shows_a_client_s_buffer_as_it_is() {
        let (mut kms, _script) = screen([false, false]);
        let scanned = Choice::Scanout {
            element: 0,
            fourcc: XR24,
        };
        kms.chose(0, scanned);
        assert_eq!(kms.heads[0].choice, scanned);
        assert!(kms.said.is_empty(), "nothing said before a frame is shown");
        for number in [3, 4] {
            let mut frame = Scanout::drawn((), FramebufferId::new(900), None, Vec::new());
            frame.choice = Some(scanned);
            kms.heads[0].flipping = Some((number, frame));
            let _shown = kms.page_flipped(0, &flip(number, 10, 0));
        }
        let said: Vec<(Priority, &str, String)> = kms
            .said
            .iter()
            .map(|(priority, message, line)| (*priority, message.id, line.clone()))
            .collect();
        assert_eq!(
            said,
            [(
                Priority::Info,
                COMPOSITOR_DIRECT_SCANOUT.id,
                String::from(
                    "Virtual-1 shows a client's buffer itself, in XR24, its frames no longer \
                     composited"
                )
            )]
        );
    }
}

/// A head's colour step mapping sRGB onto Display P3 on a pipeline of
/// `degamma` and `gamma` entries.
fn mapped_onto_p3(degamma: u32, gamma: u32) -> Step {
    let panel = atomos_colour::gamut::Primaries::DISPLAY_P3;
    Step::Mapped {
        panel,
        matrix: atomos_colour::gamut::Primaries::SRGB
            .matrix_to(&panel)
            .expect("a matrix"),
        by: colour::By::Crtc(colour::Pipeline { degamma, gamma }),
    }
}

/// Verifies: REQ-DISPLAY-13. Technique: partition, fault-injection. Oracle: specification.
/// The CRTC's tables made as blobs, all or none. (`struct drm_color_lut` of
/// eight bytes an entry, `struct drm_color_ctm` of nine S31.32 coefficients).
#[test]
fn a_mapped_head_s_tables_are_made_with_its_mode_or_none_are() {
    let (kms, script) = card::screen([false, false]);
    let step = mapped_onto_p3(33, 1024);
    let made = Made::on(&kms.card, &Mode::default(), &step).expect("blobs");
    assert_eq!(
        made.ids(),
        plan::Blobs {
            mode: 1,
            degamma: 201,
            matrix: 202,
            gamma: 203,
        }
    );
    let lengths: Vec<usize> = script.borrow().blobs.iter().map(Vec::len).collect();
    assert_eq!(lengths, [33 * 8, 72, 1024 * 8]);
    made.destroy(&kms.card);
    let destroyed: Vec<u64> = script
        .borrow()
        .destroyed_blobs
        .iter()
        .map(|blob| blob.value())
        .collect();
    assert_eq!(destroyed, [1, 201, 202, 203]);
    // A head shown as drawn: its mode's blob alone.
    let plain = Made::on(
        &kms.card,
        &Mode::default(),
        &Step::Unmapped(Unmapped::AtSrgb(atomos_colour::gamut::Primaries::SRGB)),
    )
    .expect("a blob");
    assert_eq!(plain.ids().matrix, 0);
    // The matrix refused: the table and the mode made before it undone.
    script.borrow_mut().destroyed_blobs.clear();
    script.borrow_mut().no_blob = Some((4, Errno::NOMEM));
    assert_eq!(
        Made::on(&kms.card, &Mode::default(), &step),
        Err(Unmade::Table(Errno::NOMEM))
    );
    let destroyed: Vec<u64> = script
        .borrow()
        .destroyed_blobs
        .iter()
        .map(|blob| blob.value())
        .collect();
    assert_eq!(destroyed, [204, 1]);
    // The mode's refused: no table made, the mode's refusal said.
    script.borrow_mut().no_mode_blob = Some(Errno::NOMEM);
    assert_eq!(
        Made::on(&kms.card, &Mode::default(), &step),
        Err(Unmade::Mode(Errno::NOMEM))
    );
    assert_eq!(script.borrow().blobs.len(), 4);
}

/// The screen of two heads, the first mapping its colours onto P3 on a
/// CRTC of the whole pipeline.
fn screen_mapping() -> (card::Screen, Rc<RefCell<card::Script>>) {
    let (mut kms, script) = card::screen([false, false]);
    kms.heads[0].plan.colour = mapped_onto_p3(33, 1024);
    (kms, script)
}

/// Verifies: REQ-DISPLAY-13. Technique: decision-table, fault-injection. Oracle: specification.
/// A monitor is never given up for its colours; detect and warn. The device
/// refuses the configuration with the CRTC's colours and takes it without
/// them -- mapped by a pass of the composition, said once, at every mode set
/// after --; refuses it either way -- the configuration's refusal, the steps
/// kept, and asked again of fewer heads --; or takes it.
#[test]
fn colours_the_device_refuses_on_the_crtc_are_mapped_by_a_pass_and_said() {
    let blobs = [plan::Blobs::default(); 2];
    let (mut kms, script) = screen_mapping();
    script
        .borrow_mut()
        .answers
        .extend([Err(Errno::INVAL), Ok(())]);
    assert!(kms.test_first(2, &blobs).is_ok());
    assert!(kms.heads[0].colour_refused && !kms.heads[1].colour_refused);
    let Step::Mapped { matrix, .. } = mapped_onto_p3(33, 1024) else {
        panic!("a mapped step");
    };
    assert_eq!(
        kms.heads[0].colour(),
        Step::Mapped {
            panel: atomos_colour::gamut::Primaries::DISPLAY_P3,
            matrix,
            by: colour::By::Composition,
        }
    );
    assert!(!kms.heads[0].maps(), "no tables on its CRTC");
    assert_eq!(kms.said, [colour::refused("Virtual-1")]);
    assert_eq!(script.borrow().commits.len(), 2);
    // At the next mode set it is mapped by the pass still: asked once,
    // without its tables, nothing said again.
    kms.said.clear();
    assert!(kms.test_first(2, &blobs).is_ok());
    assert!(kms.heads[0].colour_refused && kms.said.is_empty());
    assert_eq!(script.borrow().commits.len(), 3);
    // Refused either way: the configuration's refusal, the steps kept;
    // asked of the first head alone, taken only without its colours.
    let (mut kms, script) = screen_mapping();
    script.borrow_mut().answers.extend([
        Err(Errno::INVAL),
        Err(Errno::INVAL),
        Err(Errno::INVAL),
        Ok(()),
    ]);
    assert!(kms.test_first(2, &blobs).is_err());
    assert!(kms.heads[0].maps() && kms.said.is_empty());
    assert!(kms.test_first(1, &blobs).is_ok());
    assert!(kms.heads[0].colour_refused);
    assert_eq!(kms.said, [colour::refused("Virtual-1")]);
    assert_eq!(script.borrow().commits.len(), 4);
    // Taken with them: one test.
    let (mut kms, script) = screen_mapping();
    assert!(kms.test_first(2, &blobs).is_ok());
    assert!(kms.heads[0].maps());
    assert_eq!(script.borrow().commits.len(), 1);
    // Nothing mapped: one test, its refusal the configuration's.
    let (mut kms, script) = card::screen([false, false]);
    script.borrow_mut().answers.push_back(Err(Errno::INVAL));
    assert!(kms.test_first(2, &blobs).is_err());
    assert_eq!(script.borrow().commits.len(), 1);
    assert_eq!(kms.said, []);
}

/// Verifies: REQ-DISPLAY-13. Technique: fault-injection. Oracle: specification.
/// A mode set is never given up for its colours; detect and warn. The
/// device holds every table: each head's blobs made. It holds none: each
/// head's mode alone, the mapping head's colours mapped by the pass, said
/// once.
#[test]
fn a_device_that_will_not_hold_a_colour_table_maps_the_colours_by_the_pass() {
    let (mut kms, script) = screen_mapping();
    let made = kms.make_blobs().expect("every blob");
    let tables: Vec<u64> = made.iter().map(|made| made.ids().matrix).collect();
    assert_eq!(tables, [202, 0]);
    assert!(kms.heads[0].maps() && kms.said.is_empty());
    for made in made {
        made.destroy(&kms.card);
    }
    // Both heads mapping, the second's first table refused: the first's
    // undone, both mapped by the pass.
    let (mut kms, script_refusing) = screen_mapping();
    kms.heads[1].plan.colour = mapped_onto_p3(33, 1024);
    script_refusing.borrow_mut().no_blob = Some((3, Errno::NOMEM));
    let made = kms.make_blobs().expect("the modes' blobs");
    assert!(made.iter().all(|made| made.ids().matrix == 0));
    let undone: Vec<u64> = script_refusing
        .borrow()
        .destroyed_blobs
        .iter()
        .map(|blob| blob.value())
        .collect();
    assert_eq!(
        undone,
        [1, 1, 201, 202, 203],
        "its mode, then the first's blobs"
    );
    assert!(
        kms.heads
            .iter()
            .all(|running| running.colour_refused && running.colour().composed().is_some())
    );
    assert_eq!(
        kms.said,
        [colour::refused("Virtual-1"), colour::refused("Virtual-2")]
    );
    assert_eq!(script.borrow().blobs.len(), 3, "the first device's three");
}

/// Verifies: REQ-DISPLAY-13. Technique: fault-injection. Oracle: specification.
/// A mode's blob refused -- the device short of memory a moment -- refuses
/// the mode set: no head's colours are flagged as refused, nothing is said
/// of them, and a mode set asked again maps them on the CRTC.
#[test]
fn a_mode_s_blob_refused_refuses_the_mode_set_and_flags_no_colours() {
    let (mut kms, script) = screen_mapping();
    script.borrow_mut().no_mode_blob = Some(Errno::NOMEM);
    assert_eq!(kms.make_blobs().err(), Some(Errno::NOMEM));
    assert!(kms.heads.iter().all(|running| !running.colour_refused));
    assert!(kms.heads[0].maps() && kms.said.is_empty());
    script.borrow_mut().no_mode_blob = None;
    let made = kms.make_blobs().expect("every blob");
    assert_eq!(made[0].ids().matrix, 202);
}

/// Verifies: REQ-DISPLAY-13. Technique: state-based. Oracle: specification.
/// A refusal of a CRTC's colours is of its step on that CRTC. Planned the
/// same, the head stays mapped by the pass, nothing said; on another CRTC,
/// or with another step, the refusal is forgotten and the new step said.
#[test]
fn a_refusal_of_a_crtc_s_colours_lasts_until_the_step_or_the_crtc_changes() {
    let (mut kms, _script) = screen_mapping();
    let mut said = Vec::new();
    let running = &mut kms.heads[0];
    running.colour_refused = true;
    let planned = running.plan.clone();
    running.replan(planned.clone(), &mut said);
    assert!(running.colour_refused && said.is_empty());
    running.replan(
        plan::Head {
            crtc: planned.crtc + 1,
            ..planned.clone()
        },
        &mut said,
    );
    assert!(!running.colour_refused && said.is_empty());
    running.colour_refused = true;
    let unmapped = Step::Unmapped(Unmapped::NoEdid);
    running.replan(
        plan::Head {
            colour: unmapped,
            ..planned
        },
        &mut said,
    );
    assert!(!running.colour_refused);
    assert_eq!(said, [colour::said("Virtual-1", &unmapped)]);
}

/// `pixel`, sRGB-encoded bytes, mapped by `matrix` from linear sRGB to a
/// panel's linear RGB and encoded again, each channel clipped to the
/// panel's range (IEC 61966-2-1:1999's transfer, written out apart from the
/// compositor's).
fn mapped_by(pixel: [u8; 3], matrix: &atomos_colour::gamut::Matrix) -> [f64; 3] {
    let linear = pixel.map(|channel| {
        let value = f64::from(channel) / 255.0;
        if value <= 0.040_45 {
            value / 12.92
        } else {
            ((value + 0.055) / 1.055).powf(2.4)
        }
    });
    matrix.map(|row| {
        let value = (row[0] * linear[0] + row[1] * linear[1] + row[2] * linear[2]).clamp(0.0, 1.0);
        let encoded = if value <= 0.003_130_8 {
            value * 12.92
        } else {
            1.055 * value.powf(1.0 / 2.4) - 0.055
        };
        encoded * 255.0
    })
}

/// Verifies: REQ-DISPLAY-13. Technique: state-based. Oracle: specification.
/// A head whose CRTC maps its colours draws its frames as composed; refused
/// there, each frame is composed into a canvas and drawn, mapped, by a pass
/// -- whole at the first, nothing where nothing changed --; mapped on its
/// CRTC again, the canvas goes and the next frame is drawn whole as
/// composed. The pointer's opaque sRGB red is the pixel held to the
/// mapping written out here, within one step of eight bits.
#[test]
fn a_head_whose_crtc_refused_its_colours_maps_them_by_a_pass() {
    let (mut kms, _script) = screen_mapping();
    let (_display, mut desktop) = card::desktop(Some(8));
    desktop.place_pointer(0, 10.0, 20.0);
    let red = [0xff, 0, 0, 0xff];
    let pixel = |kms: &mut card::Screen, desktop: &mut Desktop| {
        card::frame_pixel(kms, desktop, 0, (10, 20))
    };
    assert_eq!(pixel(&mut kms, &mut desktop), Some(red), "as composed");
    assert!(kms.heads[0].canvas.is_none());
    kms.heads[0].colour_refused = true;
    let mapped = pixel(&mut kms, &mut desktop).expect("drawn whole");
    let Step::Mapped { matrix, .. } = kms.heads[0].colour() else {
        panic!("a mapped step");
    };
    let expected = mapped_by([0xff, 0, 0], &matrix);
    for (channel, (&drawn, wanted)) in mapped.iter().zip(expected).enumerate() {
        assert!(
            (f64::from(drawn) - wanted).abs() <= 1.0,
            "channel {channel}: drew {drawn}, mapped {wanted}"
        );
    }
    assert_eq!(mapped[3], 0xff, "opaque");
    assert_ne!(mapped, red);
    assert_eq!(
        kms.heads[0].composer.painted().damaged,
        u64::from(card::HEAD.width * card::HEAD.height),
        "a new canvas is drawn whole"
    );
    assert_eq!(pixel(&mut kms, &mut desktop), None, "nothing changed");
    assert!(kms.heads[0].canvas.is_some(), "the canvas kept");
    kms.heads[0].colour_refused = false;
    assert_eq!(pixel(&mut kms, &mut desktop), Some(red));
    assert!(kms.heads[0].canvas.is_none(), "the canvas gone");
    assert_eq!(
        kms.heads[0].composer.painted().damaged,
        u64::from(card::HEAD.width * card::HEAD.height),
        "the surface's frames were mapped: drawn whole"
    );
}

/// Verifies: REQ-DISPLAY-13. Technique: state-based. Oracle: specification.
/// A head whose colours a mode set maps another way than the frame on its
/// screen was drawn by is drawn whole at its next frame, asked of the
/// session though nothing on it changed: its CRTC's colours refused (the
/// frame drawn as composed, shown unmapped otherwise), taken again (the
/// frame mapped by the pass, mapped twice otherwise), or its panel's
/// matrix another. A head drawn as it is mapped is asked nothing.
#[test]
fn a_head_mapped_anew_at_a_mode_set_is_drawn_whole_though_nothing_changed() {
    let (mut kms, _script) = screen_mapping();
    let (_display, mut desktop) = card::desktop(Some(8));
    desktop.place_pointer(0, 10.0, 20.0);
    let whole = u64::from(card::HEAD.width * card::HEAD.height);
    let redrawn = |kms: &mut card::Screen, desktop: &mut Desktop| {
        kms.recolour();
        let asked = kms.take_recoloured();
        let drawn = card::frame_pixel(kms, desktop, 0, (10, 20));
        if drawn.is_some() {
            assert_eq!(kms.heads[0].composer.painted().damaged, whole);
        }
        (asked, drawn)
    };
    assert!(card::frame_pixel(&mut kms, &mut desktop, 0, (10, 20)).is_some());
    assert_eq!(redrawn(&mut kms, &mut desktop), (vec![], None), "as it is");
    kms.heads[0].colour_refused = true;
    let (asked, mapped) = redrawn(&mut kms, &mut desktop);
    assert_eq!(asked, [0], "refused on the CRTC: mapped by the pass now");
    assert!(mapped.is_some_and(|pixel| pixel != [0xff, 0, 0, 0xff]));
    kms.heads[0].plan.colour = Step::Mapped {
        panel: atomos_colour::gamut::Primaries::BT2020,
        matrix: atomos_colour::gamut::Primaries::SRGB
            .matrix_to(&atomos_colour::gamut::Primaries::BT2020)
            .expect("a matrix"),
        by: colour::By::Composition,
    };
    let (asked, wider) = redrawn(&mut kms, &mut desktop);
    assert_eq!(asked, [0], "another matrix");
    assert!(wider.is_some() && wider != mapped);
    kms.heads[0].plan.colour = mapped_onto_p3(33, 1024);
    kms.heads[0].colour_refused = false;
    assert_eq!(
        redrawn(&mut kms, &mut desktop),
        (vec![0], Some([0xff, 0, 0, 0xff])),
        "on its CRTC again: drawn as composed"
    );
    assert_eq!(redrawn(&mut kms, &mut desktop), (vec![], None));
}
