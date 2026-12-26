// SPDX-License-Identifier: GPL-3.0-or-later

//! The monitors of a DRM device, driven by atomic commits: every connected
//! monitor a head of its own -- a CRTC, its primary plane, a GBM surface
//! drawn on the GPU and scanned out -- in its preferred mode, laid side by
//! side, the built-in panel first; page flips whose completion is each
//! head's frame clock's presentation; and hot plug, as udev says it
//! ([`udev`]) -- the part of Mutter's `MetaKms` and `MetaMonitorManager`
//! that talks to the device.
//!
//! The decisions are [`plan`]'s and [`atomos_monitor`]'s, pure and tested
//! there; this module reads the device into an [`plan::Inventory`] and turns
//! the plan's assignments into atomic commits. A configuration is first
//! tested (`TEST_ONLY`), then set in one blocking commit, each new head
//! showing the background until its first frame; nothing is set that the
//! kernel did not first say it would take. Where it refuses the whole --
//! a dock or a link that cannot drive every monitor at once -- the heads
//! are given up from the last, the primary never, until it takes the
//! rest, and the session lays out what is left. A frame is then one
//! non-blocking commit of its head's primary plane, numbered, its
//! completion an event that carries the number back: an event is its own
//! commit's, never a head's that took the CRTC since. What a frame draws
//! is each head's own [`Composer`]'s to find: only what changed since the
//! frame its back buffer holds, by the buffer's age as EGL says it, and a
//! frame that changed nothing on the head is neither drawn nor committed.
//! A frame is committed for the vertical blank its frame clock drew it
//! for, never for an earlier one: one drawn for a later blank than the
//! next -- dispatched early by an estimate a costly frame raised -- is held
//! until half a refresh before that blank's latch ([`plan::commit_point`]),
//! the blank read on the CRTC's own grid ([`plan::blank_nearest`]),
//! and committed then by the session's loop ([`Screen::commit_held`]),
//! carrying the pointer's move; any other is committed as soon as it is
//! drawn (roadmap M22.358). Either way the commit is made while the GPU may
//! still draw it: the kernel latches the buffer only once its writers'
//! fences signalled. Those fences are taken with the commit, as a sync
//! file, and read once its flip completed: when they signalled is when the
//! frame's drawing finished, which the head's frame clock counts
//! ([`session::Drawing`], porting record D-7).
//!
//! udev's word of the card's hot plug arms a timer of [`COALESCING`]; when it
//! fires, the device is read again, and only where the plan changed are
//! the heads set anew (desktop-quality ST-17: a storm of hot plugs is at
//! most five mode sets a second). A head whose monitor stayed keeps its
//! surface and its picture through the new commit.
//!
//! The device is the session's, opened by logind, which takes DRM's master
//! from it while another session is in front ([`Screen::set_active`]).
//! It is the one open of the card the compositor holds, and it only sets
//! modes and flips: the frames are drawn on the GPU's render node -- the
//! interface for drawing, which can set no mode -- and each buffer drawn
//! is shared with the card's open as a DMA-BUF and scanned out from there
//! (`DRM_IOCTL_PRIME_FD_TO_HANDLE`). Mesa names the GPU's driver by the
//! node of the descriptor it is given, which libdrm looks for in
//! `/dev/dri` (measured, the inputlag block's report): the render node is
//! there, bound into the compositor's `/dev`; the card is not, and never
//! needs to be. A GPU with no render node, or none the compositor can
//! open or Mesa has no driver for, draws on the card's own open -- with
//! the GPU's driver where Mesa has one for the card, in software otherwise,
//! whose frames go into dumb buffers, which only a card has. Either way it
//! says one line, `draws with <renderer> on <node>`, ending `, on the GPU`
//! or, as a warning, `, in software`, which the hardware harness's driver
//! keeps in each trend row.
//!
//! What a master reads of the card is every framebuffer on it, whoever
//! made it (`DRM_IOCTL_MODE_GETFB2`), and a handle to one holds its buffer,
//! which a GBM surface draws into again and again. So as the session
//! leaves the front, every framebuffer it made is removed -- the ones on
//! the screen too, which turns the monitors dark until the next session
//! sets its modes -- and each head's GBM surface is let go: the next frame
//! is drawn into a new one (decision 0293, rule 3). As the screen locks,
//! each head draws from then on into a new surface too, whose buffers never
//! held the session's picture (rule 4).
//!
//! The pointer is on each head's cursor plane where every head has one
//! ([`cursor`]), drawn there at the head's own scale, and no frame of a
//! head whose plane shows it draws it: each move is carried by the
//! head's next frame where one is ready before the blank that
//! latches it, and is a commit of that plane alone otherwise, at the
//! latest point before that blank.
//!
//! Not here yet (roadmap M22.9): a KMS
//! thread, overlay planes, direct scanout and the secondary-GPU copy. The
//! module runs whole only on a machine with a display, which no build
//! machine has: the release tier measures it in the desktop test's machine, on
//! QEMU's standard VGA and on a virtio GPU (`ci/coverage-machines.tsv`,
//! roadmap M0.101), and it holds the device's requests alone -- every
//! decision it acts on, which head is kept, which given up, which flip is
//! whose, what a value of a commit is, what a head is called, is
//! [`plan`]'s, [`udev`]'s and [`atomos_monitor`]'s, tested there. The
//! card's requests once it is read go through one trait, [`Card`] -- the
//! card's own open on a machine --, and a head's surface is renewed
//! through another, [`Surface`] -- a GBM surface on a machine. On a card
//! and surfaces of their own, its tests hold what the cursor planes do
//! with each of the card's answers ([`cursor`]), a head's frame drawn as
//! a frame of the screen is drawn, and the lock's renewal: each head's
//! next frame drawn whole into a new surface, and the cursor planes'
//! buffers made anew. A frame's buffer scanned out and flipped, a mode
//! set, the device read and a hot plug only a machine runs.

pub mod cursor;
pub mod plan;
pub mod udev;

use std::collections::HashMap;
use std::fs::File;
use std::io;
use std::os::fd::{AsFd as _, OwnedFd};
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_event_loop::{Generic, LoopHandle, PostAction, TimeoutAction, Timer};
use atomos_graphics::{
    CursorBuffer, CursorDevice, Display, Frame, GbmTarget, Renderer, ScanoutBuffer, Size,
};
use atomos_journal::Priority;
use atomos_monitor::{Candidate, edid};
use atomos_syscall::drm::{
    self, AtomicRequest, Blank, BlobId, Buffer, Capability, ClientCapability, Commit, ConnectorId,
    CrtcId, Flip, FramebufferId, Mode, PlaneId, PropertyId,
};
use atomos_syscall::{dmabuf, sync_file};
use atomos_syscall_process::Errno;

use crate::compose::{self, Check, Composer};
use crate::desktop::Desktop;
use crate::drawing::Drawing;
use crate::logind::DeviceNumber;
use crate::paint::{BACKGROUND, HANDOVER_BLACK, View};
use crate::scene::Painted;
use crate::session::{self, Head, Rendered, Screen, Session};
use crate::time::now_us;
use crate::timing::Timing;
use plan::{Assignment, Carried, Inventory, Object, PlaneKind};

/// How long after udev's word of a hot plug the device is read again: the
/// words of one plugging, and of a storm, are read as one (R22.41).
pub const COALESCING: Duration = Duration::from_millis(200);

/// `DRM_FORMAT_XRGB8888`, the format the renderer's surfaces scan out.
const XRGB8888: u32 = u32::from_le_bytes(*b"XR24");

/// Why the screen could not be set up or drawn.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The device said no.
    #[error("the DRM device refused to {what}")]
    Device {
        /// What it was asked.
        what: &'static str,
        /// Why.
        #[source]
        source: io::Error,
    },
    /// No connector has a display that can be shown.
    #[error("no connected display with a mode, a free CRTC and a primary plane")]
    NoDisplay,
    /// An object lacks a property every atomic driver has.
    #[error("the DRM device's {object} has no property {property}")]
    NoProperty {
        /// The object, as the plan names it.
        object: String,
        /// The property.
        property: &'static str,
    },
    /// The renderer failed.
    #[error(transparent)]
    Graphics(#[from] atomos_graphics::Error),
}

/// The card's calls the screen makes once the device is read: the mode
/// blobs, the commits, the framebuffers and the buffers imported for them,
/// a CRTC's last blank, the events of the flips, a second open for a
/// cursor plane -- each a DRM request the kernel answers --, and the
/// pointer's buffers made for the cursor planes, which libgbm makes on the
/// renderer's GBM device. The card's own open, a [`File`], is the one
/// card on a machine; a unit
/// test's card refuses as the test tells it, so that what the screen does
/// with each refusal is held. Reading the device -- its resources,
/// connectors, planes and properties -- is the open's alone: the kernel's
/// answers are values only it makes.
pub trait Card: Sized + std::fmt::Debug {
    /// What the pointer's buffers are made on: the renderer's GBM device.
    type Cursors: CursorDevice + std::fmt::Debug;

    /// Another open of the same card, which a cursor plane keeps to remove
    /// its framebuffers when it goes.
    ///
    /// # Errors
    ///
    /// When the open cannot be duplicated.
    fn try_clone(&self) -> Result<Self, io::Error>;

    /// `DRM_IOCTL_GET_CAP` ([`drm::get_capability`]).
    ///
    /// # Errors
    ///
    /// The kernel's refusal.
    fn get_capability(&self, capability: Capability) -> Result<u64, Errno>;

    /// [`drm::create_mode_blob`].
    ///
    /// # Errors
    ///
    /// The kernel's refusal.
    fn create_mode_blob(&self, mode: &Mode) -> Result<BlobId, Errno>;

    /// [`drm::destroy_blob`].
    ///
    /// # Errors
    ///
    /// The kernel's refusal.
    fn destroy_blob(&self, blob: BlobId) -> Result<(), Errno>;

    /// [`drm::atomic_commit`].
    ///
    /// # Errors
    ///
    /// The kernel's refusal.
    fn atomic_commit(&self, request: &AtomicRequest, commit: Commit) -> Result<(), Errno>;

    /// [`drm::add_framebuffer`].
    ///
    /// # Errors
    ///
    /// The kernel's refusal.
    fn add_framebuffer(&self, buffer: &Buffer) -> Result<FramebufferId, Errno>;

    /// [`drm::remove_framebuffer`].
    ///
    /// # Errors
    ///
    /// The kernel's refusal.
    fn remove_framebuffer(&self, framebuffer: FramebufferId) -> Result<(), Errno>;

    /// [`drm::close_framebuffer`].
    ///
    /// # Errors
    ///
    /// The kernel's refusal.
    fn close_framebuffer(&self, framebuffer: FramebufferId) -> Result<(), Errno>;

    /// [`drm::import_buffer`]: the handle the card's open has for the
    /// DMA-BUF `buffer`.
    ///
    /// # Errors
    ///
    /// The kernel's refusal.
    fn import_buffer(&self, buffer: &OwnedFd) -> Result<u32, Errno>;

    /// [`drm::close_buffer`].
    ///
    /// # Errors
    ///
    /// The kernel's refusal.
    fn close_buffer(&self, handle: u32) -> Result<(), Errno>;

    /// [`drm::crtc_sequence`].
    ///
    /// # Errors
    ///
    /// The kernel's refusal.
    fn crtc_sequence(&self, crtc: CrtcId) -> Result<Blank, Errno>;

    /// The flips completed since the last read ([`Flip::read_from`]).
    ///
    /// # Errors
    ///
    /// The kernel's refusal.
    fn read_flips(&self) -> Result<Vec<Flip>, Errno>;

    /// A cursor plane's buffer of `size`, made on `renderer`'s GBM device
    /// ([`CursorBuffer::new`]).
    ///
    /// # Errors
    ///
    /// As [`CursorBuffer::new`]'s.
    fn cursor_buffer(
        &self,
        renderer: &Renderer,
        size: Size,
    ) -> Result<CursorBuffer<Self::Cursors>, atomos_graphics::Error>;
}

/// The card's own open: each DRM call the kernel's; the pointer's buffers
/// libgbm's, made on the renderer's GBM device ([`CursorBuffer::new`]).
impl Card for File {
    type Cursors = Renderer;

    fn try_clone(&self) -> Result<Self, io::Error> {
        Self::try_clone(self)
    }

    fn get_capability(&self, capability: Capability) -> Result<u64, Errno> {
        drm::get_capability(self, capability)
    }

    fn create_mode_blob(&self, mode: &Mode) -> Result<BlobId, Errno> {
        drm::create_mode_blob(self, mode)
    }

    fn destroy_blob(&self, blob: BlobId) -> Result<(), Errno> {
        drm::destroy_blob(self, blob)
    }

    fn atomic_commit(&self, request: &AtomicRequest, commit: Commit) -> Result<(), Errno> {
        drm::atomic_commit(self, request, commit)
    }

    fn add_framebuffer(&self, buffer: &Buffer) -> Result<FramebufferId, Errno> {
        drm::add_framebuffer(self, buffer)
    }

    fn remove_framebuffer(&self, framebuffer: FramebufferId) -> Result<(), Errno> {
        drm::remove_framebuffer(self, framebuffer)
    }

    fn close_framebuffer(&self, framebuffer: FramebufferId) -> Result<(), Errno> {
        drm::close_framebuffer(self, framebuffer)
    }

    fn import_buffer(&self, buffer: &OwnedFd) -> Result<u32, Errno> {
        drm::import_buffer(self, buffer)
    }

    fn close_buffer(&self, handle: u32) -> Result<(), Errno> {
        drm::close_buffer(self, handle)
    }

    fn crtc_sequence(&self, crtc: CrtcId) -> Result<Blank, Errno> {
        drm::crtc_sequence(self, crtc)
    }

    fn read_flips(&self) -> Result<Vec<Flip>, Errno> {
        Flip::read_from(self)
    }

    fn cursor_buffer(
        &self,
        renderer: &Renderer,
        size: Size,
    ) -> Result<CursorBuffer<Renderer>, atomos_graphics::Error> {
        CursorBuffer::new(renderer, size)
    }
}

/// What a head's frames are drawn on: a GBM surface on a machine. The
/// one call of its own the screen makes of it, whatever it is, is its
/// renewal -- a new surface of its size, whose buffers never held the
/// picture the old one's did --; a unit test's surface counts the ones it
/// made.
pub trait Surface: compose::Target + Sized {
    /// What a frame drawn on it is scanned out of: held while the frame is
    /// on the screen, on its way there, or held for its blank.
    type Buffer: std::fmt::Debug;

    /// A new surface of this one's size, on `renderer`'s display.
    ///
    /// # Errors
    ///
    /// When the display cannot make one.
    fn renewed(&self, renderer: &mut Renderer) -> Result<Self, atomos_graphics::Error>;
}

/// A GBM surface is renewed by a new one of its size ([`GbmTarget::new`]).
impl Surface for GbmTarget {
    type Buffer = ScanoutBuffer;

    fn renewed(&self, renderer: &mut Renderer) -> Result<Self, atomos_graphics::Error> {
        Self::new(renderer, self.size())
    }
}

/// What the device refused, said with the request.
fn refused(what: &'static str) -> impl Fn(Errno) -> Error {
    move |source| Error::Device {
        what,
        source: source.into(),
    }
}

/// What the device answered of an object it listed: none where the
/// object is gone since -- a connector of a `DisplayPort` hub unplugged
/// between the list and the question answers `ENOENT` --, whose hot plug
/// is read next; any other refusal is `what` refused.
fn still_there<T>(answer: Result<T, Errno>, what: &'static str) -> Result<Option<T>, Error> {
    match answer {
        Ok(found) => Ok(Some(found)),
        Err(Errno::NOENT) => Ok(None),
        Err(source) => Err(refused(what)(source)),
    }
}

/// What `make` makes of each of `items`, all or none: where one fails,
/// those made before are undone by `undo`, and the failure returned.
fn all_or_none<I, T, E>(
    items: impl IntoIterator<Item = I>,
    mut make: impl FnMut(I) -> Result<T, E>,
    mut undo: impl FnMut(T),
) -> Result<Vec<T>, E> {
    let mut kept = Vec::new();
    for item in items {
        match make(item) {
            Ok(one) => kept.push(one),
            Err(error) => {
                kept.into_iter().for_each(&mut undo);
                return Err(error);
            }
        }
    }
    Ok(kept)
}

/// A frame scanned out, or waiting for its flip.
#[derive(Debug)]
struct Scanout<B> {
    _buffer: B,
    framebuffer: FramebufferId,
    /// The fences its drawing left on the buffer, as a sync file, where
    /// the buffer could be asked for them: read once its flip completed,
    /// they say when the GPU finished drawing it.
    fences: Option<OwnedFd>,
}

impl<B> Scanout<B> {
    /// What its fences say of its drawing, once its flip completed: they
    /// are read once and let go.
    fn drawing(&mut self) -> session::Drawing {
        self.fences
            .take()
            .map_or(session::Drawing::Unknown, |fences| {
                session::Drawing::of_fences(sync_file::state(&fences))
            })
    }
}

/// A frame drawn for a blank later than the next, held: committed at
/// `at_us`, in microseconds of `CLOCK_MONOTONIC`, it is latched at that
/// blank's latch, `latch_us`, and not at an earlier one.
#[derive(Debug)]
struct Held<B> {
    scanout: Scanout<B>,
    at_us: i64,
    latch_us: i64,
}

/// The fences of the writers of `buffer` -- the GPU drawing the frame --
/// as a sync file, taken as the frame is committed (`dmabuf`'s
/// `export_write_fences`): none where the buffer cannot be shared, and the
/// frame clock then counts the commit's time alone.
fn write_fences(buffer: &ScanoutBuffer) -> Option<OwnedFd> {
    buffer
        .share()
        .ok()
        .and_then(|shared| dmabuf::export_write_fences(shared).ok())
}

/// One head as the card `C` shows it, drawn on a surface `S`: a GBM
/// surface on a machine.
///
/// The fields drop in their order: the buffers on the screen before the
/// GBM surface they came from.
#[derive(Debug)]
struct Running<C: Card, S: Surface> {
    shown: Option<Scanout<S::Buffer>>,
    /// The frame committed and not yet shown, and the number of its commit,
    /// which its event carries back.
    flipping: Option<(u64, Scanout<S::Buffer>)>,
    /// The frame drawn for a later blank than the next, held until the
    /// point it is committed at ([`plan::commit_point`]).
    held: Option<Held<S::Buffer>>,
    /// When the head's last frame was shown, its flip's time: the head's
    /// own last vertical blank, where one was shown.
    last_blank_us: Option<i64>,
    /// Whether the frame drawn last set the configuration first
    /// ([`Screen::take_mode_set`]).
    mode_set: bool,
    target: S,
    /// Its cursor plane, where it has one that scans ARGB8888.
    cursor: Option<cursor::Plane<C>>,
    /// What its frames draw: only what changed since its back buffer's.
    composer: Composer,
    plan: plan::Head,
    mode: Mode,
    head: Head,
    /// Whether its surface's buffers held a picture the session let go
    /// of: its next frame is drawn into a new surface ([`Running::renew`]).
    renewing: bool,
    /// When its last mode set's commit began and when it returned, in
    /// microseconds of `CLOCK_MONOTONIC`, until the flip of its first frame
    /// after it, which says how long after them it came
    /// ([`shown_after_the_mode_set`]).
    mode_set_us: Option<(i64, i64)>,
}

impl<C: Card, S: Surface> Running<C, S> {
    /// What the head says at the flip of a frame of its own at
    /// `flipped_us`: how long after its last mode set's commit its first
    /// frame since was shown ([`shown_after_the_mode_set`]) -- once, at
    /// that first flip; none at every flip after it, and none where no mode
    /// set was timed.
    fn shown_since_its_mode_set(&mut self, flipped_us: i64) -> Option<String> {
        let (began_us, set_us) = self.mode_set_us.take()?;
        Some(shown_after_the_mode_set(
            &self.head.name,
            began_us,
            set_us,
            flipped_us,
        ))
    }

    /// A new surface for the head where its buffers held a picture the
    /// session let go of, the old one let go: its buffers are freed once
    /// no framebuffer holds them (decision 0293, rules 3 and 4).
    fn renew(&mut self, renderer: &mut Renderer) -> Result<(), Error> {
        if self.renewing {
            self.target = self.target.renewed(renderer)?;
            self.renewing = false;
        }
        Ok(())
    }
}

impl<C: Card> Running<C, GbmTarget> {
    /// A head new on the device, nothing shown yet: drawn on `target`, its
    /// frames checked where `checking`, the pointer on `cursor` where it
    /// has a cursor plane that scans ARGB8888 -- known from the start, so
    /// that the pointer's image is drawn for it before the first move --,
    /// whose buffers are made when its mode is set
    /// ([`Kms::prepare_cursors`]).
    fn new(
        target: GbmTarget,
        (plan, mode): (plan::Head, Mode),
        head: Head,
        cursor: Option<cursor::Plane<C>>,
        checking: bool,
    ) -> Self {
        let mut composer = Composer::new(target.size());
        composer.set_checking(checking);
        Self {
            shown: None,
            flipping: None,
            held: None,
            last_blank_us: None,
            mode_set: false,
            target,
            cursor,
            composer,
            plan,
            mode,
            head,
            renewing: false,
            mode_set_us: None,
        }
    }
}

/// What the head `name` says at the flip of its first frame after a mode
/// set whose commit began at `began_us` and returned at `set_us`, the flip
/// at `flipped_us`, each in microseconds of `CLOCK_MONOTONIC`, the kernel's
/// stamp of the flip among them: how long after the commit returned the
/// frame was shown, and how long the commit took, each rounded up to the
/// millisecond. The first is how long the mode set showed a picture of its
/// own -- on QEMU's standard VGA its cleared memory, black
/// ([`Kms::render`]) --, which the desktop's QEMU test holds to its bound,
/// by a clock the screen's pictures, taken as fast as QEMU answers on a
/// loaded machine, are not. From the return, not the beginning: Linux
/// 6.12's `bochs-drm` pins the frame into video memory before the commit's
/// hardware part, which shows it where the firmware's picture lay, and
/// enables the display, which clears it, in that part's last step
/// (`drm_atomic_helper_commit_tail`, `bochs_pipe_enable`); what follows
/// before the return is its registers' writes, and no wait, as the device
/// has no vertical blank to wait for. The commit takes 120 to 210 ms there
/// (2026-12-25), which no black holds.
fn shown_after_the_mode_set(name: &str, began_us: i64, set_us: i64, flipped_us: i64) -> String {
    let milliseconds = |us: i64| us.max(0).saturating_add(999) / 1000;
    format!(
        "{name} flipped to its first frame since its mode set {} ms after the mode set's commit \
         returned, which took {} ms",
        milliseconds(flipped_us.saturating_sub(set_us)),
        milliseconds(set_us.saturating_sub(began_us))
    )
}

/// The device's objects, by the places the plan names them by, and their
/// properties by name.
#[derive(Debug, Default)]
struct Objects {
    crtcs: Vec<CrtcId>,
    connectors: Vec<ConnectorId>,
    planes: Vec<PlaneId>,
    modes: Vec<Vec<Mode>>,
    /// Whether each plane scans ARGB8888, which a cursor plane blends.
    argb: Vec<bool>,
    /// The sizes each plane recommends, in its order of preference
    /// (`SIZE_HINTS`, [`cursor::plan::size_hints`]): none where it names
    /// none.
    size_hints: Vec<Vec<(u32, u32)>>,
    properties: HashMap<Object, HashMap<String, PropertyId>>,
}

/// A device being read into an [`Inventory`].
struct Reader<'a> {
    card: &'a File,
    resources: drm::Resources,
    /// Every property's name by its ID: objects of one kind share them.
    names: HashMap<PropertyId, String>,
    inventory: Inventory,
    objects: Objects,
    notes: Vec<String>,
}

impl Reader<'_> {
    /// `object`'s properties, each its ID and value by its name.
    fn properties(
        &mut self,
        object: drm::Object,
    ) -> Result<HashMap<String, (PropertyId, u64)>, Error> {
        let mut found = HashMap::new();
        for (property, value) in drm::get_properties(self.card, object)
            .map_err(refused("list an object's properties"))?
        {
            let name = if let Some(name) = self.names.get(&property) {
                name.clone()
            } else {
                let described = drm::get_property(self.card, property)
                    .map_err(refused("describe a property"))?;
                self.names.insert(property, described.name().to_owned());
                described.name().to_owned()
            };
            found.insert(name, (property, value));
        }
        Ok(found)
    }

    /// Keeps the IDs of `object`'s `properties`, for the commits.
    fn keep(&mut self, object: Object, properties: HashMap<String, (PropertyId, u64)>) {
        let ids = properties
            .into_iter()
            .map(|(name, (id, _))| (name, id))
            .collect();
        self.objects.properties.insert(object, ids);
    }

    /// The place of `crtc` in the device's list.
    fn place_of(&self, crtc: CrtcId) -> Option<usize> {
        self.resources.crtcs().iter().position(|each| *each == crtc)
    }

    /// The mask, by the places of the device's list, of the CRTCs of
    /// `possible`.
    fn mask_of(&self, possible: drm::CrtcMask) -> u32 {
        self.resources
            .crtcs_in(possible)
            .filter_map(|crtc| self.place_of(crtc))
            .filter_map(|place| {
                u32::try_from(place)
                    .ok()
                    .and_then(|bit| 1_u32.checked_shl(bit))
            })
            .fold(0, |mask, bit| mask | bit)
    }

    /// The connector `connector`, next in the list, its EDID read where it
    /// has one -- one that does not read is said. One gone since the
    /// device's list was read is passed over ([`still_there`]).
    fn connector(&mut self, connector: ConnectorId) -> Result<(), Error> {
        let index = self.objects.connectors.len();
        let Some(found) = still_there(
            drm::get_connector(self.card, connector),
            "describe a connector",
        )?
        else {
            return Ok(());
        };
        let properties = self.properties(connector.into())?;
        let bytes = properties
            .get("EDID")
            .and_then(|&(_, value)| BlobId::of(value))
            .and_then(|blob| drm::get_blob(self.card, blob).ok());
        let edid = bytes.and_then(|bytes| {
            edid::read(&bytes)
                .map_err(|error| {
                    self.notes.push(format!(
                        "{}'s EDID is not read: {}",
                        found.name(),
                        atomos_error::said(&error)
                    ));
                })
                .ok()
        });
        let mut crtcs = 0;
        for &encoder in found.encoders() {
            if let Ok(encoder) = drm::get_encoder(self.card, encoder) {
                crtcs |= self.mask_of(encoder.possible_crtcs());
            }
        }
        let current = properties.get("CRTC_ID").and_then(|&(_, value)| {
            self.resources
                .crtcs()
                .iter()
                .position(|crtc| value != 0 && crtc.value() == value)
        });
        self.inventory.connectors.push(plan::Connector {
            name: found.name(),
            built_in: found.kind().is_built_in(),
            // A writeback connector shows no monitor.
            connected: found.is_connected() && found.kind() != drm::ConnectorKind::Writeback,
            size_millimetres: found.size_millimetres(),
            edid,
            modes: found.modes().iter().map(candidate).collect(),
            crtcs,
            current,
            // DRM_MODE_LINK_STATUS_BAD is 1.
            link_status: properties.get("link-status").map(|&(_, value)| value == 1),
        });
        self.objects.connectors.push(connector);
        self.objects.modes.push(found.modes().to_vec());
        self.keep(Object::Connector(index), properties);
        Ok(())
    }

    /// The plane at `index`, `plane`, its kind read from its `type`
    /// enumeration by the names of its values.
    fn plane(&mut self, index: usize, plane: PlaneId) -> Result<(), Error> {
        let found = drm::get_plane(self.card, plane).map_err(refused("describe a plane"))?;
        let properties = self.properties(plane.into())?;
        let kind = match properties.get("type") {
            Some(&(property, value)) => {
                let described = drm::get_property(self.card, property)
                    .map_err(refused("describe a plane's type"))?;
                if described.value_named("Primary") == Some(value) {
                    PlaneKind::Primary
                } else if described.value_named("Cursor") == Some(value) {
                    PlaneKind::Cursor
                } else {
                    PlaneKind::Overlay
                }
            }
            None => PlaneKind::Overlay,
        };
        self.inventory.planes.push(plan::Plane {
            kind,
            crtcs: self.mask_of(found.possible_crtcs()),
            scans_renderer_format: found.formats().contains(&XRGB8888),
            current: found.crtc().and_then(|crtc| self.place_of(crtc)),
        });
        self.objects.planes.push(plane);
        self.objects
            .argb
            .push(found.formats().contains(&cursor::ARGB8888));
        // A blob that cannot be read names no size: the device's is taken.
        let hints = properties
            .get("SIZE_HINTS")
            .filter(|_| kind == PlaneKind::Cursor)
            .and_then(|&(_, value)| BlobId::of(value))
            .and_then(|blob| drm::get_blob(self.card, blob).ok())
            .map_or_else(Vec::new, |blob| cursor::plan::size_hints(&blob));
        self.objects.size_hints.push(hints);
        self.keep(Object::Plane(index), properties);
        Ok(())
    }
}

/// Where the heads' configuration stands on the device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Standing {
    /// Not on it -- at the start, after a hot plug, or back in front: the
    /// next frame sets it.
    Unset,
    /// On it.
    Set,
    /// The session is not in front: logind took DRM's master from it, and
    /// nothing is drawn until it is back, when the configuration is set
    /// again.
    Away,
}

/// A DRM device's monitors, on the card `C`, each drawn on a surface `S`:
/// the card's own open and GBM surfaces on a machine.
///
/// The fields drop in their order: the heads -- their buffers and
/// surfaces -- before the renderer, and the device last.
#[derive(Debug)]
pub struct Kms<C: Card = File, S: Surface = GbmTarget> {
    heads: Vec<Running<C, S>>,
    /// The heads gone, dropped once the configuration without them is set.
    retired: Vec<Running<C, S>>,
    renderer: Renderer,
    inventory: Inventory,
    objects: Objects,
    /// Whether the heads' configuration is on the device, or the session
    /// away from the front.
    standing: Standing,
    /// Whether every monitor is off for want of input ([`Screen::blank`]):
    /// nothing is drawn until it is on again, its configuration set anew.
    blanked: bool,
    /// Whether every frame drawn is checked against it drawn whole
    /// ([`compose`]): a head set anew is checked too.
    checking: bool,
    /// Whether heads were given up since the session last asked: a
    /// configuration the device refused, shown without them.
    heads_changed: bool,
    /// The last number given, to a head or to a flip's commit: each is
    /// new, so a flip's event names its own commit and a head's serial
    /// says it was kept.
    numbered: u64,
    said: Vec<(Priority, String)>,
    /// The pointer's image for the cursor planes, and its moves measured.
    pointer: cursor::Pointer,
    number: DeviceNumber,
    /// The card's name, as its node and `/sys/class/drm` name it: `card0`
    /// -- the node's name is its class device's, or logind's
    /// [`DeviceNumber::of`](crate::logind::DeviceNumber::of) would have
    /// found no numbers for it.
    name: String,
    uevents: OwnedFd,
    card: C,
}

impl Kms {
    /// The monitors of the DRM device `device`, the card node `path` of
    /// device number `number`, which logind opened for the session
    /// ([`crate::logind::Logind::take_device`]), drawn as `drawing` says
    /// ([`crate::drawing::decided`]): on the GPU's render node, or on the
    /// card's own open in software.
    ///
    /// # Errors
    ///
    /// When the device cannot be asked or speaks no atomic KMS, has no
    /// display that can be shown, or the renderer cannot be made on it.
    pub fn new(
        device: OwnedFd,
        path: &Path,
        number: DeviceNumber,
        drawing: Drawing,
    ) -> Result<Self, Error> {
        let card = File::from(device);
        drm::set_client_capability(&card, ClientCapability::UniversalPlanes)
            .map_err(refused("list every plane"))?;
        drm::set_client_capability(&card, ClientCapability::Atomic)
            .map_err(refused("speak atomic mode setting"))?;
        // A virtual GPU lists its cursor plane to a client that sets the
        // plane's hotspot ([`cursor`]); every other driver refuses this,
        // and lists its cursor planes without it.
        let _virtual = drm::set_client_capability(&card, ClientCapability::CursorPlaneHotspot);
        let uevents = udev::open(udev::DRM).map_err(refused("be watched for hot plugs"))?;
        let mut said = Vec::new();
        let (renderer, drawn_on) = match drawing {
            Drawing::Gpu { node, renderer } => (renderer, node),
            // Mesa's software rasteriser puts its frames into dumb buffers,
            // which only the card has: a GPU Mesa has no driver for -- a
            // virtual one without 3D, virtio-gpu's -- is drawn for on the
            // card's own open.
            Drawing::Software(why) => {
                said.extend(why.said());
                (on_the_card(&card)?, path.to_owned())
            }
        };
        said.push(drawn_with(
            renderer.name(),
            renderer.is_software(),
            &drawn_on,
        ));
        let (cursor_width, cursor_height) = cursor::plane_size(&card);
        let mut kms = Self {
            heads: Vec::new(),
            retired: Vec::new(),
            renderer,
            inventory: Inventory::default(),
            objects: Objects::default(),
            standing: Standing::Unset,
            blanked: false,
            checking: false,
            heads_changed: false,
            numbered: 0,
            said,
            pointer: cursor::Pointer::new(cursor_width, cursor_height),
            number,
            name: path
                .file_name()
                .map_or_else(String::new, |name| name.to_string_lossy().into_owned()),
            uevents,
            card,
        };
        if !kms.read_and_plan()? {
            return Err(Error::NoDisplay);
        }
        Ok(kms)
    }

    /// Reads the device and plans its heads; where the plan differs from
    /// the heads shown, makes the new heads' surfaces and marks the
    /// configuration to be set. Whether anything changed; false where no
    /// monitor can be shown, which keeps the heads as they are.
    fn read_and_plan(&mut self) -> Result<bool, Error> {
        let (inventory, objects, notes) = self.read()?;
        for note in notes {
            self.said.push((Priority::Warning, note));
        }
        let (heads, unshown) = plan::plan(&inventory);
        for why in unshown {
            self.said.push((Priority::Warning, why.to_string()));
        }
        if heads.is_empty() {
            self.said.push((
                Priority::Warning,
                String::from("no monitor can be shown; the last ones are kept"),
            ));
            return Ok(false);
        }
        let modes: Vec<Mode> = heads
            .iter()
            .map(|planned| objects.modes[planned.connector][planned.mode])
            .collect();
        let planned: Vec<(&plan::Head, &Mode)> = heads.iter().zip(&modes).collect();
        let shown: Vec<(&plan::Head, &Mode)> = self
            .heads
            .iter()
            .map(|running| (&running.plan, &running.mode))
            .collect();
        if plan::unchanged(&shown, &planned) && !plan::link_failed(&inventory, &heads) {
            self.inventory = inventory;
            self.objects = objects;
            return Ok(false);
        }
        let (carried, last) = plan::carry(&shown, &planned, self.numbered);
        // What can fail is done before a head is touched: the surfaces of
        // the heads that are new. A failure leaves the heads as they were.
        let mut surfaces = Vec::new();
        for (carried, mode) in carried.iter().zip(&modes) {
            surfaces.push(match carried {
                Carried::Kept(_) => None,
                Carried::New(_) => {
                    let (width, height) = mode.size();
                    Some(GbmTarget::new(
                        &self.renderer,
                        Size {
                            width: u32::from(width),
                            height: u32::from(height),
                        },
                    )?)
                }
            });
        }
        self.numbered = last;
        let mut old: Vec<Option<Running<File, GbmTarget>>> = std::mem::take(&mut self.heads)
            .into_iter()
            .map(Some)
            .collect();
        let mut running = Vec::new();
        for ((planned, mode), (carried, target)) in heads
            .into_iter()
            .zip(modes)
            .zip(carried.into_iter().zip(surfaces))
        {
            let connector = &inventory.connectors[planned.connector];
            let described =
                |serial| plan::describe(connector, &planned, mode.size(), &timing(&mode), serial);
            match (carried, target) {
                (Carried::Kept(index), _) => {
                    if let Some(mut was) = old[index].take() {
                        was.head = plan::kept(&mut self.said, &was.head, connector, described);
                        was.plan = planned;
                        running.push(was);
                    }
                }
                (Carried::New(serial), Some(target)) => {
                    let head = described(serial);
                    self.said.push((
                        Priority::Info,
                        plan::introduction(&head, connector.built_in),
                    ));
                    let cursor = objects.cursor_plane(planned.cursor);
                    running.push(Running::new(
                        target,
                        (planned, mode),
                        head,
                        cursor,
                        self.checking,
                    ));
                }
                (Carried::New(_), None) => {}
            }
        }
        self.inventory = inventory;
        self.objects = objects;
        self.heads = running;
        if self.standing == Standing::Set {
            self.standing = Standing::Unset;
        }
        // The heads gone are dropped once the new configuration is set:
        // their framebuffers, removed while shown, would turn their CRTCs
        // off before the commit does.
        self.retired.extend(old.into_iter().flatten());
        Ok(true)
    }

    /// The device read: its CRTCs, connectors with their EDIDs and modes,
    /// and planes, with every property's ID by its name; and what was found
    /// wanting, to be said.
    fn read(&self) -> Result<(Inventory, Objects, Vec<String>), Error> {
        let mut reader = Reader {
            card: &self.card,
            resources: drm::get_resources(&self.card).map_err(refused("list its resources"))?,
            names: HashMap::new(),
            inventory: Inventory::default(),
            objects: Objects::default(),
            notes: Vec::new(),
        };
        reader.objects.crtcs = reader.resources.crtcs().to_vec();
        for (index, crtc) in reader.resources.crtcs().to_vec().into_iter().enumerate() {
            let properties = reader.properties(crtc.into())?;
            reader.inventory.crtcs.push(plan::Crtc {
                variable_refresh: properties.contains_key("VRR_ENABLED"),
            });
            reader.keep(Object::Crtc(index), properties);
        }
        for connector in reader.resources.connectors().to_vec() {
            reader.connector(connector)?;
        }
        let planes = drm::get_plane_resources(&self.card).map_err(refused("list its planes"))?;
        for (index, plane) in planes.into_iter().enumerate() {
            reader.plane(index, plane)?;
        }
        Ok((reader.inventory, reader.objects, reader.notes))
    }

    /// Sets the heads' configuration: each head without a picture yet
    /// given one -- the head at `drawn`, the frame of `desktop` on `view`
    /// it is to show, so that the picture the screen had meets the same
    /// picture (decision 0269), each other the background, or black where
    /// the desktop's handover frame covers it --, the whole tested, then
    /// made in one blocking commit; the heads gone dropped after it. Where
    /// the device refuses the whole -- a dock or a link that cannot drive
    /// every monitor at once -- the heads are given up from the last, the
    /// primary never, until it takes what is left; each given up is said,
    /// and read again at the next hot plug. Whether the head at `drawn`
    /// was given its frame.
    fn configure(
        &mut self,
        drawn: usize,
        desktop: &mut Desktop,
        view: &View,
    ) -> Result<bool, session::Error> {
        let covered = desktop.handover_frame().is_some();
        let mut framed = false;
        for index in 0..self.heads.len() {
            if self.heads[index].shown.is_none() && self.heads[index].flipping.is_none() {
                let scanout = if index == drawn {
                    framed = true;
                    self.first_frame(index, desktop, view)?
                } else {
                    self.background(index, if covered { HANDOVER_BLACK } else { BACKGROUND })?
                };
                self.heads[index].shown = Some(scanout);
            }
        }
        let blobs = all_or_none(
            &self.heads,
            |running| self.card.create_mode_blob(&running.mode),
            |blob| {
                let _destroyed = self.card.destroy_blob(blob);
            },
        )
        .map_err(refused("hold a mode"))?;
        let committed = plan::fit(
            self.heads.len(),
            |count| self.commit_first(count, &blobs, Commit::TestModeset),
            |error| matches!(error, session::Error::Away),
        )
        .and_then(|(count, given_up)| {
            // The clock's reads are the line's alone: one refused leaves
            // the mode set as it went, and its head says no time.
            let began_us = now_us().ok();
            self.commit_first(count, &blobs, Commit::Modeset)?;
            let mode_set_us = began_us.zip(now_us().ok());
            Ok((count, given_up, mode_set_us))
        });
        for blob in blobs {
            // The CRTCs hold the blobs they show; one never shown is freed.
            let _destroyed = self.card.destroy_blob(blob);
        }
        let (count, given_up, mode_set_us) = committed?;
        for running in &mut self.heads[..count] {
            running.mode_set_us = mode_set_us;
        }
        for (index, error) in given_up {
            self.said.push((
                Priority::Warning,
                format!(
                    "{} is not shown: {}",
                    self.heads[index].head.name,
                    atomos_error::said(&error)
                ),
            ));
        }
        if count < self.heads.len() {
            self.retired.extend(self.heads.drain(count..));
            self.heads_changed = true;
        }
        self.standing = Standing::Set;
        self.prepare_cursors();
        for retired in std::mem::take(&mut self.retired) {
            self.drop_head(retired);
        }
        Ok(framed && drawn < self.heads.len())
    }

    /// Makes the configuration of the first `count` heads as `commit`
    /// says, with their mode blobs `blobs`: every other CRTC and plane off.
    fn commit_first(
        &self,
        count: usize,
        blobs: &[BlobId],
        commit: Commit,
    ) -> Result<(), session::Error> {
        let shown = &self.heads[..count];
        let plans: Vec<plan::Head> = shown.iter().map(|running| running.plan.clone()).collect();
        let sizes: Vec<(u16, u16)> = shown.iter().map(|running| running.mode.size()).collect();
        let assignments = plan::modeset(&self.inventory, &plans, &sizes);
        let request = self.request(&assignments, blobs)?;
        self.card.atomic_commit(&request, commit).map_err(|source| {
            refusal(
                if commit == Commit::TestModeset {
                    "take the monitors' configuration"
                } else {
                    "set the monitors' modes"
                },
                source,
            )
        })
    }

    /// A frame of `colour` alone for the head at `index`: what a new head
    /// shows from its mode set to its first frame.
    fn background(
        &mut self,
        index: usize,
        colour: atomos_graphics::Colour,
    ) -> Result<Scanout<ScanoutBuffer>, session::Error> {
        let running = &mut self.heads[index];
        running.renew(&mut self.renderer)?;
        let size = running.target.size();
        let mut frame = running.target.frame(&mut self.renderer)?;
        frame.clear(colour, &[atomos_graphics::Rect::of(size)]);
        frame.finish()?;
        let buffer = running.target.present()?;
        let framebuffer = framebuffer_of(&self.card, &running.target, &buffer)?;
        Ok(Scanout {
            _buffer: buffer,
            framebuffer,
            fences: None,
        })
    }

    /// The frame of `desktop` on `view` for the head at `index`, drawn
    /// whole: what it shows from its mode set on.
    fn first_frame(
        &mut self,
        index: usize,
        desktop: &mut Desktop,
        view: &View,
    ) -> Result<Scanout<ScanoutBuffer>, session::Error> {
        let running = &mut self.heads[index];
        running.composer.invalidate();
        running
            .composer
            .compose(&mut self.renderer, &mut running.target, desktop, view)?;
        let buffer = running.target.present()?;
        let framebuffer = framebuffer_of(&self.card, &running.target, &buffer)?;
        Ok(Scanout {
            _buffer: buffer,
            framebuffer,
            fences: None,
        })
    }
}

/// What the screen draws on its heads' surfaces, whatever they are.
impl<C: Card, S: Surface> Kms<C, S> {
    /// Every framebuffer the session made is removed -- the ones on the
    /// screen, which turn dark, those waiting for their flips or held for
    /// their blanks, and those of heads gone -- and every head's surface is
    /// let go for a new
    /// one, its next frame drawn whole (decision 0293, rule 3). A
    /// framebuffer is removed without DRM's master, so this holds after
    /// logind took it as much as before.
    fn conceal(&mut self) {
        for retired in std::mem::take(&mut self.retired) {
            self.drop_head(retired);
        }
        for running in &mut self.heads {
            let flipping = running.flipping.take().map(|(_, scanout)| scanout);
            let held = running.held.take().map(|held| held.scanout);
            for scanout in [running.shown.take(), flipping, held].into_iter().flatten() {
                // One the device no longer knows is gone already.
                let _removed = self.card.remove_framebuffer(scanout.framebuffer);
            }
            // Its surface goes now, the buffers that held the picture with
            // it; where a new one cannot be made yet, the next frame makes
            // it, and fails as a frame does.
            running.renewing = true;
            let _renewed = running.renew(&mut self.renderer);
            running.composer.invalidate();
        }
        // The pointer's planes let go of their buffers too; new ones are
        // made when the heads are set at the session's return.
        self.let_go_of_cursors();
    }

    /// A head no longer shown: its framebuffers freed.
    fn drop_head(&self, running: Running<C, S>) {
        let flipping = running.flipping.map(|(_, scanout)| scanout);
        let held = running.held.map(|held| held.scanout);
        for scanout in [running.shown, flipping, held].into_iter().flatten() {
            let _freed = self.card.remove_framebuffer(scanout.framebuffer);
        }
    }

    /// `scanout` is on the head at `index` now: the one before it is freed.
    fn retire(&mut self, index: usize, scanout: Option<Scanout<S::Buffer>>) {
        if let Some(old) = std::mem::replace(&mut self.heads[index].shown, scanout) {
            // A framebuffer the device no longer shows; failing to free it
            // leaks one handle until the device is closed.
            let _freed = self.card.remove_framebuffer(old.framebuffer);
        }
    }

    /// Draws what of `desktop` changed on `view`, the head at `head`,
    /// since the frame its surface's back buffer holds -- into a new
    /// surface first where the head is renewing ([`Running::renew`]) --:
    /// whether a frame was drawn, none where nothing changed. The drawing
    /// of [`Screen::render`]'s frame.
    fn draw(
        &mut self,
        head: usize,
        desktop: &mut Desktop,
        view: &View,
    ) -> Result<bool, session::Error> {
        let running = &mut self.heads[head];
        running.renew(&mut self.renderer)?;
        Ok(running
            .composer
            .compose(&mut self.renderer, &mut running.target, desktop, view)?)
    }
}

/// What the screen asks of its card whatever its heads are drawn on.
impl<C: Card, S: Surface> Kms<C, S> {
    /// The page flips completed since the last call, each by its head
    /// ([`Screen::flips`], [`Kms::page_flipped`]); a flip of a cursor's
    /// plane alone is no head's.
    fn flipped(&mut self) -> Result<Vec<(usize, session::Flip)>, session::Error> {
        let events = self
            .card
            .read_flips()
            .map_err(refused("say what happened"))?;
        let mut flips = Vec::new();
        for flip in events {
            // Known by its commit's number: an event of a head given up,
            // or of one before a mode set, names no head shown now.
            let waiting: Vec<Option<u64>> = self
                .heads
                .iter()
                .map(|running| running.flipping.as_ref().map(|&(number, _)| number))
                .collect();
            let Some(index) = plan::flipped(&waiting, flip.number()) else {
                // A commit of a cursor plane alone, which shows no frame.
                let _moved = self.cursor_flip(flip.number(), flip.time_us());
                continue;
            };
            flips.push((index, self.page_flipped(index, &flip)));
        }
        Ok(flips)
    }

    /// The head at `index` shows the frame `flip` completed: the frame
    /// before it is freed, and the head's first frame since its mode set
    /// says how long after the mode set it was shown
    /// ([`Running::shown_since_its_mode_set`]).
    fn page_flipped(&mut self, index: usize, flip: &Flip) -> session::Flip {
        if let Some(line) = self.heads[index].shown_since_its_mode_set(flip.time_us()) {
            self.said.push((Priority::Info, line));
        }
        let mut done = self.heads[index]
            .flipping
            .take()
            .map(|(_, scanout)| scanout);
        // The kernel waited for the buffer's fences before it latched it:
        // they say when its drawing finished.
        let shown = session::Flip {
            time_us: flip.time_us(),
            sequence: u64::from(flip.sequence()),
            drawing: done
                .as_mut()
                .map_or(session::Drawing::Unknown, Scanout::drawing),
        };
        self.retire(index, done);
        self.heads[index].last_blank_us = Some(flip.time_us());
        self.cursor_latched(index, flip.number(), flip.time_us());
        shown
    }

    /// The atomic request of `assignments`, each value resolved: a CRTC's
    /// ID, a head's mode blob of `blobs`, a head's newest framebuffer.
    fn request(
        &self,
        assignments: &[Assignment],
        blobs: &[BlobId],
    ) -> Result<AtomicRequest, Error> {
        let crtcs: Vec<u64> = self.objects.crtcs.iter().map(|crtc| crtc.value()).collect();
        let blobs: Vec<u64> = blobs.iter().map(|blob| blob.value()).collect();
        let number = |scanout: &Scanout<S::Buffer>| scanout.framebuffer.value();
        let framebuffers: Vec<_> = self
            .heads
            .iter()
            .map(|running| {
                (
                    running
                        .flipping
                        .as_ref()
                        .map(|(_, scanout)| number(scanout)),
                    running.shown.as_ref().map(number),
                )
            })
            .collect();
        let mut request = AtomicRequest::new();
        for assignment in assignments {
            let property = self
                .objects
                .properties
                .get(&assignment.object)
                .and_then(|named| named.get(assignment.property))
                .copied()
                .ok_or_else(|| Error::NoProperty {
                    object: format!("{:?}", assignment.object),
                    property: assignment.property,
                })?;
            let value = plan::resolve(assignment.value, &crtcs, &blobs, &framebuffers);
            match assignment.object {
                Object::Connector(index) => {
                    request.set(self.objects.connectors[index], property, value);
                }
                Object::Crtc(index) => request.set(self.objects.crtcs[index], property, value),
                Object::Plane(index) => request.set(self.objects.planes[index], property, value),
            }
        }
        Ok(request)
    }

    /// Commits `set` for the next vertical blank, as the commit numbered
    /// `number`, whose event says when it was shown.
    fn commit_frame(&self, set: &[plan::Assignment], number: u64) -> Result<(), session::Error> {
        self.request(set, &[])
            .map_err(session::Error::from)
            .and_then(|request| {
                self.card
                    .atomic_commit(&request, Commit::Flip(number))
                    .map_err(|source| refusal("flip a page", source))
            })
    }

    /// Commits `scanout`, the frame just drawn or held on the head at
    /// `head`, for the next vertical blank, carrying the head's pointer
    /// where it changed -- one commit for both --; where the device refuses
    /// it, it is let go and the head's next frame drawn whole.
    fn commit_scanout(
        &mut self,
        head: usize,
        scanout: Scanout<S::Buffer>,
    ) -> Result<(), session::Error> {
        self.numbered += 1;
        let number = self.numbered;
        self.heads[head].flipping = Some((number, scanout));
        let primary = self.heads[head].plan.primary;
        let committed = self.commit_with_cursor(head, number, &plan::flip(head, primary));
        if committed.is_err() {
            if let Some((_, dropped)) = self.heads[head].flipping.take() {
                let _freed = self.card.remove_framebuffer(dropped.framebuffer);
            }
            // The frame was never shown: the next is drawn whole.
            self.heads[head].composer.invalidate();
        }
        committed
    }

    /// Hands `scanout`, the frame drawn by `now_us` on the head at `head`
    /// for the blank its frame clock foretold at `presentation_us`, on a
    /// head refreshing every `interval_us`, to the device: held until its
    /// point where committing it now would show it before that blank
    /// ([`plan::hold_point`]), committed at once otherwise and where it
    /// names no blank. The blank is put on the CRTC's own grid
    /// ([`plan::blank_nearest`]), from the head's last flip where that is a
    /// refresh old at most ([`plan::recent_blank`]), else from the CRTC's
    /// last blank as the kernel says it, asked only then -- as Mutter reads
    /// the last blank again only where its own is older than a refresh
    /// (`meta_kms_crtc_determine_deadline`); it is taken as foretold where
    /// the CRTC says none.
    ///
    /// # Errors
    ///
    /// The device's refusal of a frame committed at once.
    fn hold_or_commit(
        &mut self,
        head: usize,
        scanout: Scanout<S::Buffer>,
        presentation_us: Option<i64>,
        interval_us: i64,
        now_us: i64,
    ) -> Result<(), session::Error> {
        let running = &self.heads[head];
        let vblank_us = running.head.vblank_duration_us;
        let point = presentation_us.and_then(|presentation| {
            // The head's own last blank where it is a refresh old at most;
            // the kernel's where it is older, or none was shown.
            let blank_us =
                plan::recent_blank(running.last_blank_us, now_us, interval_us).or_else(|| {
                    self.objects
                        .crtcs
                        .get(running.plan.crtc)
                        .and_then(|crtc| self.card.crtc_sequence(*crtc).ok())
                        .filter(|blank| blank.active)
                        .map(|blank| blank.time_ns / 1_000)
                });
            let presentation = blank_us.map_or(presentation, |blank_us| {
                plan::blank_nearest(presentation, blank_us, interval_us)
            });
            plan::hold_point(presentation, now_us, interval_us, vblank_us)
                .map(|at_us| (at_us, presentation.saturating_sub(vblank_us)))
        });
        match point {
            Some((at_us, latch_us)) => {
                self.heads[head].held = Some(Held {
                    scanout,
                    at_us,
                    latch_us,
                });
                Ok(())
            }
            None => self.commit_scanout(head, scanout),
        }
    }

    /// When the screen is next to commit ([`Screen::commit_deadline`]): the
    /// earlier of a frame held for its blank and a cursor plane's move
    /// waiting for its point.
    fn commit_deadline(&self) -> Option<i64> {
        self.held_deadline()
            .into_iter()
            .chain(self.cursor_deadline())
            .min()
    }

    /// When the next frame held for its blank is committed: none for a
    /// head whose cursor plane's commit waits for its flip, whose event
    /// wakes the session first ([`plan::held_due`]).
    fn held_deadline(&self) -> Option<i64> {
        self.heads
            .iter()
            .filter(|running| {
                !running
                    .cursor
                    .as_ref()
                    .is_some_and(cursor::Plane::is_flipping)
            })
            .filter_map(|running| running.held.as_ref().map(|held| held.at_us))
            .min()
    }

    /// Commits the frame the head at `head` holds where its point has come
    /// at `now_us` ([`plan::held_due`]). A head kept through a hot plug
    /// read since -- its configuration to be set anew -- keeps its CRTC and
    /// mode, and its frame is committed as one drawn before the hot plug is
    /// flipped.
    ///
    /// # Errors
    ///
    /// The device's refusal of the frame, which is let go.
    fn commit_held(&mut self, head: usize, now_us: i64) -> Result<(), session::Error> {
        let Some(running) = self.heads.get(head) else {
            return Ok(());
        };
        let plane_flipping = running
            .cursor
            .as_ref()
            .is_some_and(cursor::Plane::is_flipping);
        if running
            .held
            .as_ref()
            .is_some_and(|held| plan::held_due(held.at_us, now_us, plane_flipping))
            && let Some(held) = self.heads[head].held.take()
        {
            self.commit_scanout(head, held.scanout)?;
        }
        Ok(())
    }

    /// Whether the head at `head` is busy ([`Screen::is_busy`]): it waits
    /// for a flip of its frame or of its cursor plane alone -- the CRTC
    /// takes one commit at a vertical blank --, or holds a frame for its
    /// blank: one frame at a time is on its way to a head (D-44 (1)).
    fn is_busy(&self, head: usize) -> bool {
        self.standing == Standing::Away
            || self.blanked
            || self.heads.get(head).is_none_or(|running| {
                running.flipping.is_some()
                    || running.held.is_some()
                    || running
                        .cursor
                        .as_ref()
                        .is_some_and(cursor::Plane::is_flipping)
            })
    }

    /// The screen locks: every head's frames from now on are drawn into a
    /// surface of their own, whose buffers never held the session's
    /// picture, each drawn whole; the buffers of the one before go as the
    /// frames drawn locked replace them on the screen (decision 0293, rule
    /// 4). The cursor planes' buffers are let go of at once and, where the
    /// heads are set, made anew, the pointer shown in them by the frame
    /// drawn locked; where they are not, with the next mode set.
    fn renew(&mut self) {
        for running in &mut self.heads {
            running.renewing = true;
            running.composer.invalidate();
        }
        self.let_go_of_cursors();
        if self.standing == Standing::Set {
            self.prepare_cursors();
        }
    }
}

/// A GBM surface's back buffers, as the frames draw into them: aged as
/// EGL says, drawn by [`compose`] like the headless screen's framebuffer.
impl compose::Target for GbmTarget {
    fn age(&mut self, renderer: &mut Renderer) -> Result<u32, atomos_graphics::Error> {
        self.buffer_age(renderer)
    }

    fn begin<'r>(
        &mut self,
        renderer: &'r mut Renderer,
    ) -> Result<Frame<'r>, atomos_graphics::Error> {
        self.frame(renderer)
    }
}

impl Screen for Kms {
    /// `CLOCK_MONOTONIC`, which the kernel stamps a page flip with.
    fn now_us(&self) -> Result<i64, atomos_syscall_process::Errno> {
        now_us()
    }

    fn heads(&self) -> Vec<Head> {
        self.heads
            .iter()
            .map(|running| running.head.clone())
            .collect()
    }

    /// This machine's, and the card's whose node logind handed over: its
    /// GPU draws the frames, or the processor does on its open.
    fn hardware(&self) -> Option<crate::frame_record::Hardware> {
        Some(crate::frame_record::Hardware {
            root: PathBuf::from("/"),
            card: self.name.clone(),
        })
    }

    fn renderer(&mut self) -> &mut Renderer {
        &mut self.renderer
    }

    /// Draws what of `desktop` changed on `view`, the head at `head`,
    /// since the frame its back buffer holds -- its age, as EGL says it --
    /// and commits it for the vertical blank `presentation_us` it was drawn
    /// for: at once where the latch before that blank has passed, else held
    /// until that blank's point ([`plan::hold_point`],
    /// [`Screen::commit_held`]); its flip event says when it was shown.
    /// Sets the configuration first where it is not on the device. A frame
    /// that changed nothing on the head is neither drawn nor committed.
    ///
    /// A head the configuration gave its first frame draws it again at
    /// once, whole, and hands it to the device as any frame: setting a
    /// mode may take what the frame drew from under it -- QEMU's standard
    /// VGA clears the first screen of
    /// its video memory whenever `bochs-drm` enables the display
    /// (`hw/display/vga.c`, `VBE_DISPI_INDEX_ENABLE` without
    /// `VBE_DISPI_NOCLEARMEM`), which is black on the screen until the next
    /// frame (measurement 0187) -- and the frame after it is whole. What is
    /// black until its flip is the kernel's to end; at that flip the head
    /// says how long after the mode set's commit it came, in the line
    /// `shown_after_the_mode_set` words.
    fn render(
        &mut self,
        head: usize,
        desktop: &mut Desktop,
        view: &View,
        interval_us: i64,
        presentation_us: Option<i64>,
    ) -> Result<Rendered, session::Error> {
        let mode_set = self.standing != Standing::Set;
        if mode_set && self.configure(head, desktop, view)? {
            self.heads[head].composer.invalidate();
        }
        if head >= self.heads.len() {
            // Given up by the configuration just set: nothing to show.
            return Ok(Rendered::Shown(now_us()?));
        }
        self.heads[head].mode_set = mode_set;
        if !self.draw(head, desktop, view)? {
            return Ok(Rendered::Unchanged);
        }
        let running = &mut self.heads[head];
        let buffer = running.target.present()?;
        let framebuffer = framebuffer_of(&self.card, &running.target, &buffer)?;
        let fences = write_fences(&buffer);
        let scanout = Scanout {
            _buffer: buffer,
            framebuffer,
            fences,
        };
        self.hold_or_commit(head, scanout, presentation_us, interval_us, now_us()?)?;
        Ok(Rendered::Flipping)
    }

    fn painted(&self, head: usize) -> Painted {
        self.heads
            .get(head)
            .map_or_else(Painted::default, |running| running.composer.painted())
    }

    fn invalidate(&mut self) {
        for running in &mut self.heads {
            running.composer.invalidate();
        }
    }

    fn set_checking(&mut self, on: bool) {
        self.checking = on;
        for running in &mut self.heads {
            running.composer.set_checking(on);
        }
    }

    fn check(&self, head: usize) -> Check {
        self.heads
            .get(head)
            .map_or(Check::Off, |running| running.composer.check())
    }

    fn is_busy(&self, head: usize) -> bool {
        Self::is_busy(self, head)
    }

    /// Off: every connector, CRTC and plane turned off in one commit -- the
    /// configuration of no head ([`plan::modeset`]) -- so that each monitor
    /// has no signal and sleeps, as DPMS's off comes to on the atomic
    /// interface (Mutter's power save turns each CRTC's `ACTIVE` off the
    /// same way). Nothing is drawn until [`Screen::unblank`], a monitor
    /// plugged meanwhile included: its next frame sets the configuration
    /// again, each head showing the picture it showed.
    fn blank(&mut self) -> Result<(), session::Error> {
        if self.standing == Standing::Away {
            return Err(session::Error::Away);
        }
        self.commit_first(0, &[], Commit::Modeset)?;
        self.blanked = true;
        self.standing = Standing::Unset;
        Ok(())
    }

    /// On again: the next frame sets the heads' configuration anew.
    fn unblank(&mut self) {
        self.blanked = false;
    }

    /// Every head's framebuffer shown closed rather than removed
    /// (`DRM_IOCTL_MODE_CLOSEFB`): each CRTC goes on showing it after the
    /// device is closed, where the screen's next holder has the device open
    /// already, instead of being turned off until that holder's first
    /// commit. Every head's is asked; where the kernel refuses one, that
    /// head's frame goes with the device, and the first refusal is said.
    fn leave_shown(&mut self) -> Result<(), session::Error> {
        let mut left = Ok(());
        for running in &mut self.heads {
            if let Some(shown) = running.shown.take() {
                left = left.and(
                    self.card
                        .close_framebuffer(shown.framebuffer)
                        .map_err(|source| refusal("leave a frame on the screen", source)),
                );
            }
        }
        left
    }

    /// The session left the front, or came back to it: as it leaves,
    /// every framebuffer it made and every buffer that held its picture go
    /// (`Kms::conceal`), and nothing is drawn while it is away; back, the
    /// next frame sets the configuration again, which the session in front
    /// may have changed, into new surfaces, and that it is drawn whole the
    /// session asks ([`Screen::invalidate`]). A flip queued before it left
    /// still completes, and its event is read as any other: the kernel
    /// finishes a commit it took before another master's mode set, and
    /// sends its event to the open that made it, whose number no head
    /// waits for any more.
    fn set_active(&mut self, active: bool) {
        if active {
            self.standing = Standing::Unset;
        } else {
            self.standing = Standing::Away;
            self.conceal();
        }
    }

    /// The screen locks: every head's next frame is drawn whole into a new
    /// GBM surface, and the cursor planes' buffers are made anew
    /// (`Kms::renew`).
    fn renew(&mut self) {
        Self::renew(self);
    }

    /// The page flips completed since the last call, each by its head: in
    /// microseconds of `CLOCK_MONOTONIC`, as the kernel stamped them, and
    /// its CRTC's retrace counter.
    fn flips(&mut self) -> Result<Vec<(usize, session::Flip)>, session::Error> {
        self.flipped()
    }

    /// Reads the device again; where the plan changed, the new heads are
    /// set with the next frame.
    fn rescan(&mut self) -> Result<bool, session::Error> {
        Ok(self.read_and_plan()?)
    }

    fn take_said(&mut self) -> Vec<(Priority, String)> {
        std::mem::take(&mut self.said)
    }

    fn place_cursor(
        &mut self,
        desktop: &mut Desktop,
        views: &[View],
        input_us: Option<i64>,
    ) -> Vec<bool> {
        Self::place_cursor(self, desktop, views, input_us)
    }

    fn commit_deadline(&self) -> Option<i64> {
        Self::commit_deadline(self)
    }

    fn commit_held(&mut self, head: usize, now_us: i64) -> Result<(), session::Error> {
        Self::commit_held(self, head, now_us)
    }

    fn commit_cursors(
        &mut self,
        now_us: i64,
        frames: &[Option<i64>],
    ) -> Result<bool, session::Error> {
        Self::commit_cursors(self, now_us, frames)
    }

    fn take_cursor_measures(&mut self) -> Vec<(i64, i64)> {
        Self::take_cursor_measures(self)
    }

    fn take_mode_set(&mut self, head: usize) -> bool {
        self.heads
            .get_mut(head)
            .is_some_and(|running| std::mem::take(&mut running.mode_set))
    }

    fn take_heads_changed(&mut self) -> bool {
        std::mem::take(&mut self.heads_changed)
    }

    fn read_hot_plugs(&mut self) -> bool {
        udev::hot_plugged(&self.uevents, self.number.major, self.number.minor)
    }

    /// The device, whose readiness says a page flip completed, and the
    /// kernel's uevents, a hot plug among which arms a timer of
    /// [`COALESCING`] that reads the device again.
    fn register<T: Screen + 'static>(
        &self,
        handle: &LoopHandle<Session<T>>,
    ) -> Result<(), session::Error> {
        let device = self.card.as_fd().try_clone_to_owned()?;
        handle.insert_source(Generic::new(device), |(), session: &mut Session<T>| {
            session.flipped(now_us()?).map_err(io::Error::other)?;
            Ok(PostAction::Continue)
        })?;
        let uevents = self.uevents.try_clone()?;
        let armed = std::rc::Rc::new(std::cell::Cell::new(false));
        let timers = handle.clone();
        handle.insert_source(
            Generic::new(uevents),
            move |(), session: &mut Session<T>| {
                if !session.read_hot_plugs() || armed.get() {
                    return Ok(PostAction::Continue);
                }
                armed.set(true);
                let disarm = std::rc::Rc::clone(&armed);
                timers
                    .insert_source(
                        Timer::from_duration(COALESCING),
                        move |_, session: &mut Session<T>| {
                            disarm.set(false);
                            if let Err(error) = now_us()
                                .map_err(session::Error::from)
                                .and_then(|now| session.hotplugged(now))
                            {
                                session.say_failure("the monitors could not be read again", &error);
                            }
                            TimeoutAction::Drop
                        },
                    )
                    .map_err(io::Error::other)?;
                Ok(PostAction::Continue)
            },
        )?;
        Ok(())
    }
}

/// A kernel mode as the plan weighs it.
fn candidate(mode: &Mode) -> Candidate {
    Candidate {
        size: mode.size(),
        refresh_millihertz: timing(mode).refresh_millihertz(),
        preferred: mode.is_preferred(),
        interlaced: mode.is_interlaced(),
    }
}

/// A KMS framebuffer of `buffer`, drawn on `target`, in its own format and
/// layout, as Mutter's is (`drmModeAddFB2`).
///
/// A buffer drawn on the render node is first shared with the card's open,
/// and the handle it has there given back once the framebuffer holds the
/// buffer: the framebuffer keeps it alive until it is removed. One drawn on
/// the card's own open is made a framebuffer of the handle GBM holds for
/// it, which stays GBM's and is never closed here.
fn framebuffer_of(
    card: &impl Card,
    target: &GbmTarget,
    buffer: &ScanoutBuffer,
) -> Result<FramebufferId, Error> {
    let imported = if target.is_on_render_node() {
        let shared = buffer.share()?;
        Some(
            card.import_buffer(&shared)
                .map_err(refused("import a buffer"))?,
        )
    } else {
        None
    };
    framebuffer_of_imported(
        card,
        imported,
        Buffer {
            handle: buffer.handle(),
            width: buffer.width(),
            height: buffer.height(),
            format: buffer.format().fourcc(),
            pitch: buffer.stride(),
        },
    )
}

/// A KMS framebuffer of `buffer`: of the handle `imported` the card's open
/// has for it where it was shared with that open, of its own handle
/// otherwise ([`framebuffer_of`]); an imported handle is given back once
/// the framebuffer holds the buffer.
fn framebuffer_of_imported(
    card: &impl Card,
    imported: Option<u32>,
    buffer: Buffer,
) -> Result<FramebufferId, Error> {
    let scanned = Buffer {
        handle: imported.unwrap_or(buffer.handle),
        ..buffer
    };
    let made = card
        .add_framebuffer(&scanned)
        .map_err(refused("make a framebuffer"));
    if let Some(handle) = imported {
        // The framebuffer holds the buffer now, or was not made; either way
        // the handle is not needed again, and the kernel counts no
        // references to it, so it is given back exactly once, here.
        let _given_back = card.close_buffer(handle);
    }
    made
}

/// A renderer on the DRM node `node`, whose surfaces each head draws into.
fn renderer_on(node: OwnedFd) -> Result<Renderer, Error> {
    let display = Display::gbm(node)?;
    Ok(Renderer::new(&display)?)
}

/// A renderer on the card's own open: for a GPU with no render node the
/// compositor can draw on, which Mesa's software rasteriser draws for into
/// dumb buffers, which only a card has.
fn on_the_card(card: &File) -> Result<Renderer, Error> {
    let node: OwnedFd = card
        .try_clone()
        .map_err(|source| Error::Device {
            what: "be opened twice",
            source,
        })?
        .into();
    renderer_on(node)
}

/// What every line naming the renderer the frames are drawn with begins
/// with: said once as the screen is opened, whichever node the renderer is
/// on. The hardware harness's driver (`cargo xtask hardware`) reads the last
/// such line of the session's unit into every trend row, so that a figure
/// measured on a machine says what drew its frames.
const DRAWS_WITH: &str = "draws with ";

/// How a GPU's own driver's line ends: after the renderer's name and node.
const ON_THE_GPU: &str = ", on the GPU";

/// How a software rasteriser's line ends, before why that is a warning.
const IN_SOFTWARE: &str = ", in software";

/// The line that names the renderer `name` drawing on the DRM node
/// `node`, a software rasteriser where `software`: a warning then, as every
/// frame costs the processor.
fn drawn_with(name: &str, software: bool, node: &Path) -> (Priority, String) {
    if software {
        (
            Priority::Warning,
            format!(
                "{DRAWS_WITH}{name} on {}{IN_SOFTWARE}: every frame costs the processor",
                node.display()
            ),
        )
    } else {
        (
            Priority::Info,
            format!("{DRAWS_WITH}{name} on {}{ON_THE_GPU}", node.display()),
        )
    }
}

/// What the device's refusal `source` of what it was asked, `what`, is to
/// the session: [`session::Error::Away`] where it refused for want of DRM's
/// master -- `EACCES`, as the kernel's `drm_ioctl_permit` answers an open
/// that is not the master (atomos-syscall's `kms` tests show it on vkms),
/// or `EPERM` -- which logind took for another session before it said the
/// session left the front; a failure of the device otherwise. A frame
/// refused so is dropped, as Smithay's `DeviceInactive` and `KWin`'s
/// inactive session drop it, rather than ending the session.
fn refusal(what: &'static str, source: Errno) -> session::Error {
    if source == Errno::ACCESS || source == Errno::PERM {
        session::Error::Away
    } else {
        Error::Device {
            what,
            source: source.into(),
        }
        .into()
    }
}

/// A mode's timing.
fn timing(mode: &Mode) -> Timing {
    Timing {
        clock_khz: mode.clock_khz(),
        htotal: mode.htotal(),
        vdisplay: mode.size().1,
        vtotal: mode.vtotal(),
        double_scan: mode.is_double_scan(),
        interlace: mode.is_interlaced(),
        vscan: mode.vscan(),
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_journal::Priority;
    use atomos_syscall_process::Errno;

    use super::{all_or_none, drawn_with, refusal, still_there};
    use crate::session;

    #[test]
    fn the_renderer_is_named_with_its_node_and_whether_it_draws_in_software() {
        // The two forms the hardware harness's driver reads (DRAWS_WITH): a
        // GPU's driver as information, a software rasteriser as a warning,
        // each naming the node the frames are drawn on.
        assert_eq!(
            drawn_with(
                "Mesa Intel(R) Graphics (ADL GT2)",
                false,
                Path::new("/dev/dri/renderD128")
            ),
            (
                Priority::Info,
                "draws with Mesa Intel(R) Graphics (ADL GT2) on /dev/dri/renderD128, on the GPU"
                    .to_owned()
            )
        );
        assert_eq!(
            drawn_with("softpipe", true, Path::new("/dev/dri/card1")),
            (
                Priority::Warning,
                "draws with softpipe on /dev/dri/card1, in software: every frame costs the processor"
                    .to_owned()
            )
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
        let refused = still_there::<u8>(Err(Errno::ACCESS), "describe a connector")
            .expect_err("another refusal");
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
        use std::os::fd::OwnedFd;
        use std::rc::Rc;

        use atomos_display_scale::Scale;
        use atomos_graphics::{
            CursorBuffer, CursorDevice, Display, Error, Frame, Granted, Offscreen, Rect, Renderer,
            Size,
        };
        use atomos_monitor::Identity;
        use atomos_syscall::drm::{
            AtomicRequest, Blank, BlobId, Buffer, Capability, Commit, CrtcId, Flip, FramebufferId,
            Mode, PlaneId, PropertyId,
        };
        use atomos_syscall_process::Errno;
        use atomos_wayland::geometry::{Physical, Point, Size as Extent, Transform};
        use atomos_wayland::output::{self, Output};
        use atomos_wayland::seat::KeymapFile;
        use atomos_wayland_protocols::WireString;
        use wayland_server::Display as Wayland;

        use crate::compose::{self, Composer};
        use crate::desktop::Desktop;
        use crate::kms::plan::{self, Inventory, Object};
        use crate::kms::{Card, Kms, Objects, Running, Standing, cursor};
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
            /// A DMA-BUF's import refused, by errno.
            pub(crate) no_import: Option<Errno>,
            /// The DMA-BUFs imported, by the handle each was given: 501 on.
            pub(crate) imported: Vec<u32>,
            /// The handles given back.
            pub(crate) closed: Vec<u32>,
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
            /// Whether the pointer's buffers are on a render node.
            pub(crate) render_node: bool,
            /// The buffers made on it: the first is handle 1.
            pub(crate) buffers: u32,
            /// The pixels last written into each buffer, by its handle.
            pub(crate) written: Vec<(u32, Vec<u8>)>,
            /// How many times a buffer was written, all of them together.
            pub(crate) writes: usize,
            /// The page flips the next read of the card's events says.
            pub(crate) flips: Vec<Flip>,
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
                BlobId::of(1).ok_or(Errno::INVAL)
            }

            fn destroy_blob(&self, _blob: BlobId) -> Result<(), Errno> {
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

            fn import_buffer(&self, _buffer: &OwnedFd) -> Result<u32, Errno> {
                let mut script = self.0.borrow_mut();
                if let Some(errno) = script.no_import {
                    return Err(errno);
                }
                let handle =
                    501 + u32::try_from(script.imported.len()).map_err(|_| Errno::NOSPC)?;
                script.imported.push(handle);
                Ok(handle)
            }

            fn close_buffer(&self, handle: u32) -> Result<(), Errno> {
                self.0.borrow_mut().closed.push(handle);
                Ok(())
            }

            fn crtc_sequence(&self, _crtc: CrtcId) -> Result<Blank, Errno> {
                let script = self.0.borrow();
                script.blanks_asked.set(script.blanks_asked.get() + 1);
                script.blank.ok_or(Errno::INVAL)
            }

            fn read_flips(&self) -> Result<Vec<Flip>, Errno> {
                Ok(std::mem::take(&mut self.0.borrow_mut().flips))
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

            fn is_on_render_node(&self) -> bool {
                self.0.borrow().render_node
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

            fn share(_object: &Kept) -> Result<OwnedFd, Error> {
                File::open("/dev/null")
                    .map(OwnedFd::from)
                    .map_err(|_| Error::Share)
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
        const PROPERTIES: [&str; 12] = [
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
            let names: std::collections::HashMap<String, PropertyId> = PROPERTIES
                .iter()
                .map(|name| ((*name).to_owned(), property(name)))
                .collect();
            let made = Rc::new(Cell::new(0));
            let mut objects = Objects::default();
            for (head, &plane) in planes.iter().enumerate() {
                objects
                    .crtcs
                    .push(CrtcId::new(40 + u32::try_from(head).unwrap_or(99)));
                objects
                    .planes
                    .extend([plane_id(2 * head), plane_id(2 * head + 1)]);
                objects.argb.extend([false, plane]);
                for index in [2 * head, 2 * head + 1] {
                    objects
                        .properties
                        .insert(Object::Plane(index), names.clone());
                }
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
                        head: Head {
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
                        },
                        renewing: false,
                        mode_set_us: None,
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
                numbered: 2,
                said: Vec::new(),
                pointer: cursor::Pointer::new(64, 64),
                number: DeviceNumber {
                    major: 226,
                    minor: 0,
                },
                name: String::from("card0"),
                uevents: File::open("/dev/null").expect("the null device").into(),
                card: Scripted(Rc::clone(&script)),
            };
            (kms, script)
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
            let display = Wayland::<Desktop>::new().expect("a display");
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
            let image = size.map_or(Err(crate::cursor::Error::Missing), |side| {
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
            let desktop = Desktop::new(&display.handle(), vec![output], keymap, image);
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
        use atomos_syscall::drm::Flip;

        use super::card::{screen, set};

        /// A page flip event of the commit numbered `number`, shown at
        /// `seconds` and `microseconds`, as a read of the device returns
        /// it: a `struct drm_event_vblank`.
        fn flip(number: u64, seconds: u32, microseconds: u32) -> Flip {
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
            Scanout {
                _buffer: (),
                framebuffer: FramebufferId::new(framebuffer),
                fences: None,
            }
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
}
