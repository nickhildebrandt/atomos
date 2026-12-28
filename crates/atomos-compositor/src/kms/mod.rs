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
//! It is the one open of the card the compositor holds: it sets the modes,
//! flips the frames, and is the GBM device they are drawn on, whose own
//! handles of the buffers drawn are made framebuffers -- one device and
//! one path for every GPU, as Mutter's native backend draws on the card
//! logind hands it. Mesa names the GPU's driver by the node of the
//! descriptor it is given, which libdrm looks for in `/dev/dri` (measured,
//! the inputlag block's report): the cards' nodes are there, bound into the
//! compositor's `/dev`, which no person may open (decision 0293, rule 1),
//! the compositor's own account among them. The compositor opens no other
//! node of the GPU, so that no close of its own is the device's last before
//! it has the card (`crate::drawing`). Whichever renderer Mesa makes on the
//! card, the compositor says one line, `draws with <renderer> on <node>`,
//! ending `, on the GPU` or, as a warning, `, in software`, which the
//! hardware harness's driver keeps in each trend row; no branch of this
//! module depends on which.
//!
//! The monitors shown are this card's alone: a monitor connected to another
//! GPU -- a hybrid laptop's second one -- is not shown, and each such
//! monitor is said, as a warning, when the screen is opened, until roadmap
//! M22.9 draws for a second GPU's outputs as Mutter does, a copy of each
//! frame for them alone. udev's word of a hot plug is heard for this card
//! alone, so a monitor plugged into another GPU later is not said.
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
//! A flip tells the primary plane what of the frame changed since the
//! frame before (`FB_DAMAGE_CLIPS`, [`plan::damage_clips`]), so that a
//! panel that updates in part -- Intel's selective update -- fetches no
//! more; a mode set tells every plane that has the property nothing.
//!
//! **Direct scanout** ([`scanout`]): where a client's buffer of DMA-BUFs
//! covers a head whole, opaque, unscaled and untransformed, with nothing
//! over it but the pointer on its plane, the head's primary plane shows
//! that buffer itself -- no copy into the head's surface, the GPU idle --
//! and every frame that cannot is counted by its reason (R22.31). A
//! framebuffer is made of a client's buffer once, for as long as its
//! client has it, and its first flip is asked of the device with a
//! `TEST_ONLY` commit first; a buffer the device refuses, at the test or at
//! its flip, is not asked again, and the frame is composited at once. The
//! frame of a client's buffer holds the buffer, so that its client has it
//! back only once the frame left the screen, and its surface's
//! presentation feedback says no copy was made (`zero_copy`). The head's
//! surface holds none of those frames: the first frame composited again is
//! drawn whole.
//!
//! Not here yet (roadmap M22.9): a KMS thread, overlay planes, the scanout
//! tranche of `linux-dmabuf`'s feedback and the wait for a client's buffer
//! to be ready (porting record D-28), the head's own buffers in the
//! modifiers the plane takes (roadmap M22.70, measured first), and the
//! secondary-GPU copy. The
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

pub mod colour;
pub mod cursor;
pub mod plan;
pub mod scanout;
pub mod udev;

use std::collections::BTreeMap;
use std::fs::File;
use std::io;
use std::os::fd::{AsFd as _, OwnedFd};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::Duration;

use atomos_event_loop::{Generic, LoopHandle, PostAction, TimeoutAction, Timer};
use atomos_graphics::{
    Canvas, CursorBuffer, CursorDevice, Display, Frame, GbmTarget, ImportedBuffer, Rect, Renderer,
    ScanoutBuffer, Size,
};
use atomos_hardware::edid;
use atomos_journal::entry::Entry;
use atomos_journal::field::{Field, Technical};
use atomos_journal::message::compositor::{
    COMPOSITOR_DIRECT_SCANOUT, COMPOSITOR_EDID_NOT_READ, COMPOSITOR_FIRST_FRAME_AFTER_MODE_SET,
    COMPOSITOR_MONITOR_ON_ANOTHER_GPU, COMPOSITOR_NO_MONITOR_SHOWN, COMPOSITOR_OTHER_GPUS_NOT_READ,
    NODE, RENDERER,
};
use atomos_journal::{Priority, Said};
use atomos_monitor::Candidate;
use atomos_monotonic::{Monotonic, Now};
use atomos_syscall::drm::{
    self, AtomicRequest, Blank, BlobId, Buffer, BufferPlane, Capability, ClientCapability, Commit,
    ConnectorId, CrtcId, DamageClip, Flip, FramebufferId, Mode, PlanarBuffer, PlaneId, PropertyId,
};
use atomos_syscall::malformed::{Malformed, Unreadable};
use atomos_syscall::{dmabuf, sync_file};
use atomos_syscall_process::Errno;
use atomos_wayland::linux_dmabuf::{Dmabuf, Format};
use atomos_wayland_protocols::wayland::server::wl_buffer::WlBuffer;
use atomos_wayland_server::{ObjectId, Resource as _};

use crate::compose::{self, Check, Composer};
use crate::desktop::Desktop;
use crate::desktop::direct::described;
use crate::drawing::Told;
use crate::logind::DeviceNumber;
use crate::paint::{self, BACKGROUND, HANDOVER_BLACK, View};
use crate::scene::{Element, Painted};
use crate::session::{self, Head, Rendered, Screen, Session};
use crate::time::now_us;
use crate::timing::Timing;
use plan::{Assignment, Carried, Inventory, Object, PlaneKind};
use scanout::{Choice, Kind, Known, Refusal};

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
    /// What the device gave to read is no events as the kernel writes them.
    #[error("the DRM device's events are not as the kernel writes them")]
    Events(#[source] Malformed),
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
/// blobs, the commits, the framebuffers, a CRTC's last blank, the events of
/// the flips, a second open for a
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

    /// [`drm::create_damage_blob`].
    ///
    /// # Errors
    ///
    /// The kernel's refusal.
    fn create_damage_blob(&self, clips: &[DamageClip]) -> Result<BlobId, Errno>;

    /// [`drm::create_blob`].
    ///
    /// # Errors
    ///
    /// The kernel's refusal.
    fn create_blob(&self, data: &[u8]) -> Result<BlobId, Errno>;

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
    /// The kernel's refusal, or what it gave not as it writes events.
    fn read_flips(&self) -> Result<Vec<Flip>, Unreadable>;

    /// A framebuffer of the client's buffer `dmabuf` in the format
    /// `fourcc` -- its own, or its own without alpha ([`scanout::choose`])
    /// --: imported on `renderer`'s GBM device, which draws on the card's
    /// own open (the free function `client_framebuffer`).
    ///
    /// # Errors
    ///
    /// The kernel's or GBM's refusal.
    fn client_framebuffer(
        &self,
        renderer: &Renderer,
        buffer: (&atomos_graphics::Dmabuf<'_>, u32),
    ) -> Result<FramebufferId, Errno>;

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

    fn create_damage_blob(&self, clips: &[DamageClip]) -> Result<BlobId, Errno> {
        drm::create_damage_blob(self, clips)
    }

    fn create_blob(&self, data: &[u8]) -> Result<BlobId, Errno> {
        drm::create_blob(self, data)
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

    fn crtc_sequence(&self, crtc: CrtcId) -> Result<Blank, Errno> {
        drm::crtc_sequence(self, crtc)
    }

    fn read_flips(&self) -> Result<Vec<Flip>, Unreadable> {
        Flip::read_from(self)
    }

    fn client_framebuffer(
        &self,
        renderer: &Renderer,
        buffer: (&atomos_graphics::Dmabuf<'_>, u32),
    ) -> Result<FramebufferId, Errno> {
        client_framebuffer(self, renderer, buffer)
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

/// Which of a head's blobs the device would not make, by its answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Unmade {
    /// Its mode's: the mode set cannot be made.
    Mode(Errno),
    /// One of its colour tables': the pass maps its colours instead.
    Table(Errno),
}

impl Unmade {
    /// The device's answer.
    const fn errno(self) -> Errno {
        match self {
            Self::Mode(errno) | Self::Table(errno) => errno,
        }
    }
}

/// The blobs of a head's mode set, made on its card: its mode's, and its
/// colour step's three tables where it is mapped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Made {
    mode: BlobId,
    colour: Option<[BlobId; 3]>,
}

impl Made {
    /// The blobs of the mode `mode` and of the colour step `step` made on
    /// `card`: all of them, or none, each made undone.
    ///
    /// # Errors
    ///
    /// The blob the device would not make, by its answer.
    fn on<C: Card>(card: &C, mode: &Mode, step: &colour::Step) -> Result<Self, Unmade> {
        let mode = card.create_mode_blob(mode).map_err(Unmade::Mode)?;
        let colour::Step::Mapped {
            matrix,
            by: colour::By::Crtc(pipeline),
            ..
        } = step
        else {
            return Ok(Self { mode, colour: None });
        };
        let tables = [
            colour::degamma(pipeline.degamma),
            colour::ctm(matrix),
            colour::gamma(pipeline.gamma),
        ];
        all_or_none(
            tables,
            |table| card.create_blob(&table),
            |blob| {
                let _destroyed = card.destroy_blob(blob);
            },
        )
        .map(|made| Self {
            mode,
            colour: made.try_into().ok(),
        })
        .map_err(|errno| {
            let _destroyed = card.destroy_blob(mode);
            Unmade::Table(errno)
        })
    }

    /// Its IDs, as the commits name them.
    fn ids(&self) -> plan::Blobs {
        let [degamma, matrix, gamma] = self
            .colour
            .map_or([0; 3], |tables| tables.map(BlobId::value));
        plan::Blobs {
            mode: self.mode.value(),
            degamma,
            matrix,
            gamma,
        }
    }

    /// Every blob of it, destroyed: the CRTCs hold the blobs they show,
    /// and one never shown is freed.
    fn destroy<C: Card>(self, card: &C) {
        let tables = self.colour.into_iter().flatten();
        for blob in std::iter::once(self.mode).chain(tables) {
            let _destroyed = card.destroy_blob(blob);
        }
    }
}

/// A head's canvas as the frames composed into it see it: a buffer that
/// holds the frame before, of age one once drawn, never shown itself.
struct Layer(Canvas);

impl compose::Target for Layer {
    fn age(&mut self, _renderer: &mut Renderer) -> Result<u32, atomos_graphics::Error> {
        Ok(1)
    }

    fn begin<'r>(
        &mut self,
        renderer: &'r mut Renderer,
    ) -> Result<Frame<'r>, atomos_graphics::Error> {
        renderer.frame_on(&mut self.0)
    }
}

/// A frame scanned out, or waiting for its flip: a buffer drawn on the
/// head's surface, or a client's.
#[derive(Debug)]
struct Scanout<B> {
    _buffer: Option<B>,
    /// The client's buffer it is, where it is one: its framebuffer is the
    /// head's, kept for the buffer ([`scanout::Buffers`]), not the frame's.
    client: Option<Client>,
    framebuffer: FramebufferId,
    /// The fences its drawing left on the buffer, as a sync file, where
    /// the buffer could be asked for them: read once its flip completed,
    /// they say when the GPU finished drawing it.
    fences: Option<OwnedFd>,
    /// What of it changed since the frame before, as its flip tells the
    /// plane ([`plan::damage_clips`]): none for a frame drawn whole.
    clips: Vec<DamageClip>,
    /// How its head chose to make it ([`Kms::chose`]), said once the frame
    /// is shown, at its flip: none for a frame no choice made.
    choice: Option<Choice>,
}

/// A client's buffer a frame shows.
#[derive(Debug)]
struct Client {
    /// A hold of the frame's own on the buffer: its client has it back
    /// only once no frame shows it ([`Desktop::showing`]).
    held: atomos_wayland::compositor::Held,
    /// The buffer's id ([`scanout::Buffer::id`]).
    id: u64,
    /// The surface it is of, whose presentation feedback says it was
    /// shown with no copy (`zero_copy`).
    surface: ObjectId,
}

impl<B> Scanout<B> {
    /// A frame of `buffer`, drawn on the head's surface, scanned out of
    /// `framebuffer`, its drawing's `fences` taken where they could be,
    /// its changes since the frame before told by `clips`.
    const fn drawn(
        buffer: B,
        framebuffer: FramebufferId,
        fences: Option<OwnedFd>,
        clips: Vec<DamageClip>,
    ) -> Self {
        Self {
            _buffer: Some(buffer),
            client: None,
            framebuffer,
            fences,
            clips,
            choice: None,
        }
    }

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
    /// The pixels its last frame's flip told the primary plane changed
    /// ([`plan::told_changed`]); none where the plane has no
    /// `FB_DAMAGE_CLIPS`.
    told_changed: Option<u64>,
    /// The clients' buffers it scanned out or tried, each with the
    /// framebuffer made of it once, or why it is refused.
    buffers: scanout::Buffers<FramebufferId, WlBuffer>,
    /// The framebuffers of clients' buffers it let go of -- gone, or
    /// refused -- that a frame may still show: removed once none does.
    orphans: Vec<FramebufferId>,
    /// Whether its last frame was shown from a client's buffer, or why
    /// not ([`scanout::Choice`]).
    choice: scanout::Choice,
    /// What it said last of the clients' buffers ([`scanout::said`]).
    said_choice: Option<scanout::Choice>,
    /// The surface told its scanout tranche ([`scanout::Tranche`]).
    tranche: scanout::Tranche<ObjectId>,
    /// Whether the device refused its CRTC's colour pipeline in a test
    /// commit: its colours are mapped by a pass of the composition from
    /// then on, until its step or its CRTC changes, the plan's step kept,
    /// so that a plan read again is the same plan.
    colour_refused: bool,
    /// The canvas its frames are composed into where a pass maps them onto
    /// its panel's primaries ([`colour::Step::composed`]); made at its
    /// first such frame.
    canvas: Option<Canvas>,
    /// The matrix the pass mapped the frame last drawn into its surface
    /// by; none where that frame was drawn as it is composed.
    drawn_by: Option<[[f32; 3]; 3]>,
}

impl<C: Card, S: Surface> Running<C, S> {
    /// The colour step its mode sets and frames make: its plan's, but by
    /// a pass of the composition where the device refused its CRTC's.
    fn colour(&self) -> colour::Step {
        match self.plan.colour {
            colour::Step::Mapped { panel, matrix, .. } if self.colour_refused => {
                colour::Step::Mapped {
                    panel,
                    matrix,
                    by: colour::By::Composition,
                }
            }
            step => step,
        }
    }

    /// Its plan replaced by `planned`: its colour step said where it
    /// changed, into `said`, and a refusal of its CRTC's colours forgotten
    /// where its step or its CRTC changed, the refusal being of those.
    fn replan(&mut self, planned: plan::Head, said: &mut Vec<Said>) {
        if self.plan.colour != planned.colour {
            said.push(colour::said(&self.head.name, &planned.colour));
        }
        if self.plan.colour != planned.colour || self.plan.crtc != planned.crtc {
            self.colour_refused = false;
        }
        self.plan = planned;
    }

    /// Whether its mode sets map its colours on its CRTC.
    fn maps(&self) -> bool {
        self.colour().on_the_crtc()
    }

    /// Draws what of `elements` changed into its surface: whether a frame
    /// was drawn, none where nothing changed ([`Composer::draw`]). Where its
    /// colours are mapped by a pass of the composition
    /// ([`colour::Step::composed`]), the frame is composed into its canvas
    /// and the pass draws the canvas, mapped, over the whole surface.
    ///
    /// # Errors
    ///
    /// When the canvas cannot be made, or the frame or the pass fails as
    /// [`Composer::draw`] says.
    fn compose(
        &mut self,
        renderer: &mut Renderer,
        elements: &[Element<'_>],
    ) -> Result<bool, atomos_graphics::Error> {
        let Some(matrix) = self.colour().composed() else {
            if self.canvas.take().is_some() {
                // Its buffers hold frames the pass mapped.
                self.composer.invalidate();
            }
            let drawn = self.composer.draw(renderer, &mut self.target, elements)?;
            if drawn {
                self.drawn_by = None;
            }
            return Ok(drawn);
        };
        let size = self.composer.size();
        let canvas = match self.canvas.take() {
            Some(canvas) if canvas.size() == size => canvas,
            _ => {
                // A new canvas holds nothing, the surface's buffers frames
                // not mapped: both are drawn whole.
                self.composer.invalidate();
                renderer.canvas(size)?
            }
        };
        let mut layer = Layer(canvas);
        let drawn = self.composer.draw(renderer, &mut layer, elements);
        let canvas = self.canvas.insert(layer.0);
        if !drawn? {
            return Ok(false);
        }
        // Asked first, as a surface's buffer is chosen by the question;
        // whatever the buffer holds, the pass draws over all of it.
        let _age = self.target.age(renderer)?;
        let mut frame = self.target.begin(renderer)?;
        frame.draw_mapped(canvas, &matrix, &[Rect::of(size)]);
        frame.finish()?;
        self.drawn_by = Some(matrix);
        Ok(true)
    }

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
    /// The formats each plane scans out, with their modifiers where it
    /// names them (`IN_FORMATS`): what a client's buffer is held to.
    scanned: Vec<scanout::Scanned>,
    properties: BTreeMap<Object, BTreeMap<String, PropertyId>>,
}

/// A device being read into an [`Inventory`].
struct Reader<'a> {
    card: &'a File,
    resources: drm::Resources,
    /// Every property's name by its ID's number: objects of one kind share
    /// them.
    names: BTreeMap<u32, String>,
    inventory: Inventory,
    objects: Objects,
    notes: Vec<String>,
}

impl Reader<'_> {
    /// `object`'s properties, each its ID and value by its name.
    fn properties(
        &mut self,
        object: drm::Object,
    ) -> Result<BTreeMap<String, (PropertyId, u64)>, Error> {
        let mut found = BTreeMap::new();
        for (property, value) in drm::get_properties(self.card, object)
            .map_err(refused("list an object's properties"))?
        {
            let name = if let Some(name) = self.names.get(&property.id()) {
                name.clone()
            } else {
                let described = drm::get_property(self.card, property)
                    .map_err(refused("describe a property"))?;
                self.names
                    .insert(property.id(), described.name().to_owned());
                described.name().to_owned()
            };
            found.insert(name, (property, value));
        }
        Ok(found)
    }

    /// Keeps the IDs of `object`'s `properties`, for the commits.
    fn keep(&mut self, object: Object, properties: BTreeMap<String, (PropertyId, u64)>) {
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
            damage_clips: properties.contains_key("FB_DAMAGE_CLIPS"),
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
        // A blob that cannot be read names no modifiers: the plane is
        // taken to scan its formats in the implicit layout alone.
        let scanned = properties
            .get("IN_FORMATS")
            .and_then(|&(_, value)| BlobId::of(value))
            .and_then(|blob| drm::get_blob(self.card, blob).ok())
            .and_then(|blob| drm::FormatModifiers::read(&blob).ok())
            .map_or_else(
                || scanout::Scanned::implicit(found.formats()),
                |read| scanout::Scanned::with_modifiers(read.formats()),
            );
        self.objects.scanned.push(scanned);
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
    /// The heads, by their indices, whose colours a mode set mapped another
    /// way than the frames on their screens were drawn by, since the
    /// session last asked ([`Kms::recolour`]).
    recoloured: Vec<usize>,
    /// The last number given, to a head or to a flip's commit: each is
    /// new, so a flip's event names its own commit and a head's serial
    /// says it was kept.
    numbered: u64,
    said: Vec<Said>,
    /// The pointer's image for the cursor planes, and its moves measured.
    pointer: cursor::Pointer,
    number: DeviceNumber,
    /// The card's name, as its node and `/sys/class/drm` name it: `card0`
    /// -- the node's name is its class device's, or logind's
    /// [`DeviceNumber::of`](crate::logind::DeviceNumber::of) would have
    /// found no numbers for it.
    name: String,
    uevents: OwnedFd,
    refusals: udev::Refusals,
    card: C,
    /// The clock its frames count in, `CLOCK_MONOTONIC`: one, shared with
    /// the desktop that times its reads by it.
    clock: Rc<dyn Now>,
}

impl Kms {
    /// The monitors of the DRM device `device`, the card node `path` of
    /// device number `number`, which logind opened for the session
    /// ([`crate::logind::Logind::take_device`]), drawn on that open: the
    /// one drawing path, whatever renderer Mesa makes for the card -- said,
    /// and a warning where it is not what the session's units were started
    /// for (`told`).
    ///
    /// # Errors
    ///
    /// When the device cannot be asked or speaks no atomic KMS, has no
    /// display that can be shown, or the renderer cannot be made on it.
    pub fn new(
        device: OwnedFd,
        path: &Path,
        number: DeviceNumber,
        told: Told,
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
        let uevents = udev::open().map_err(refused("be watched for hot plugs"))?;
        // Said at once: what draws the frames is the compositor's start's,
        // before any monitor is read.
        let renderer = renderer_on(&card)?;
        let (priority, message, line) = drawn_with(renderer.name(), renderer.is_software(), path);
        let node = path.display().to_string();
        let fields = [
            Field::new(RENDERER, &Technical(renderer.name())),
            Field::new(NODE, &Technical(&node)),
        ];
        atomos_journal::record(&Entry::new(priority, message, &line).with(&fields));
        // Then whether that is what the session's units were started for,
        // and each monitor this card does not show.
        let differs = told.otherwise(renderer.is_software());
        let others = unshown_monitors(Path::new(SYSFS_DRM), path);
        for (priority, message, line) in differs.into_iter().chain(others) {
            atomos_journal::say(priority, message, line);
        }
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
            recoloured: Vec::new(),
            numbered: 0,
            said: Vec::new(),
            pointer: cursor::Pointer::new(cursor_width, cursor_height),
            number,
            name: path
                .file_name()
                .map_or_else(String::new, |name| name.to_string_lossy().into_owned()),
            uevents,
            refusals: udev::Refusals::default(),
            card,
            clock: Rc::new(Monotonic),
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
            self.said
                .push((Priority::Warning, &COMPOSITOR_EDID_NOT_READ, note));
        }
        let (heads, unshown) = plan::plan(&inventory);
        for why in unshown.iter().map(ToString::to_string) {
            self.said.push(crate::journal::monitor_not_shown(why));
        }
        if heads.is_empty() {
            self.said.push((
                Priority::Warning,
                &COMPOSITOR_NO_MONITOR_SHOWN,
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
                        was.replan(planned, &mut self.said);
                        running.push(was);
                    }
                }
                (Carried::New(serial), Some(target)) => {
                    let head = described(serial);
                    self.said
                        .push(crate::journal::monitor_shown(plan::introduction(
                            &head,
                            connector.built_in,
                        )));
                    self.said.push(colour::said(&head.name, &planned.colour));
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
            names: BTreeMap::new(),
            inventory: Inventory::default(),
            objects: Objects::default(),
            notes: Vec::new(),
        };
        reader.objects.crtcs = reader.resources.crtcs().to_vec();
        for (index, crtc) in reader.resources.crtcs().to_vec().into_iter().enumerate() {
            let properties = reader.properties(crtc.into())?;
            let value = |name: &str| properties.get(name).map(|&(_, value)| value);
            reader.inventory.crtcs.push(plan::Crtc {
                variable_refresh: properties.contains_key("VRR_ENABLED"),
                colour: colour::pipeline(value),
                colour_properties: colour::present(value),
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
        let made = self.make_blobs().map_err(refused("hold a mode"))?;
        let blobs: Vec<plan::Blobs> = made.iter().map(Made::ids).collect();
        let committed = plan::fit(
            self.heads.len(),
            |count| self.test_first(count, &blobs),
            |error| matches!(error, session::Error::Away),
        )
        .and_then(|(count, given_up)| {
            if framed
                && drawn < count
                && self.heads[drawn].drawn_by != self.heads[drawn].colour().composed()
            {
                // The device refused the CRTC's colours of the head whose
                // frame was drawn for it: drawn again, mapped by the pass,
                // before it is shown.
                let scanout = self.first_frame(drawn, desktop, view)?;
                self.retire(drawn, Some(scanout));
            }
            // The clock's reads are the line's alone: one refused leaves
            // the mode set as it went, and its head says no time.
            let began_us = now_us().ok();
            self.commit_first(count, &blobs, Commit::Modeset)?;
            let mode_set_us = began_us.zip(now_us().ok());
            Ok((count, given_up, mode_set_us))
        });
        for made in made {
            made.destroy(&self.card);
        }
        let (count, given_up, mode_set_us) = committed?;
        for running in &mut self.heads[..count] {
            running.mode_set_us = mode_set_us;
        }
        for (index, error) in given_up {
            self.said.push(crate::journal::monitor_not_shown(format!(
                "{} is not shown: {}",
                self.heads[index].head.name,
                atomos_error::said(&error)
            )));
        }
        if count < self.heads.len() {
            self.retired.extend(self.heads.drain(count..));
            self.heads_changed = true;
        }
        self.recolour();
        self.standing = Standing::Set;
        self.prepare_cursors();
        for retired in std::mem::take(&mut self.retired) {
            self.drop_head(retired);
        }
        Ok(framed && drawn < self.heads.len())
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
        running.drawn_by = None;
        let buffer = running.target.present()?;
        let framebuffer = framebuffer_of(&self.card, &buffer)?;
        Ok(Scanout::drawn(buffer, framebuffer, None, Vec::new()))
    }

    /// The frame of `desktop` on `view` for the head at `index`, drawn
    /// whole: what it shows from its mode set on.
    fn first_frame(
        &mut self,
        index: usize,
        desktop: &mut Desktop,
        view: &View,
    ) -> Result<Scanout<ScanoutBuffer>, session::Error> {
        desktop.upload(&mut self.renderer);
        let elements = paint::elements(desktop, view);
        let running = &mut self.heads[index];
        running.composer.invalidate();
        running.compose(&mut self.renderer, &elements)?;
        let buffer = running.target.present()?;
        let framebuffer = framebuffer_of(&self.card, &buffer)?;
        Ok(Scanout::drawn(buffer, framebuffer, None, Vec::new()))
    }
}

/// What the screen draws on its heads' surfaces, whatever they are.
impl<C: Card, S: Surface> Kms<C, S> {
    /// Each head whose colours are mapped now another way than the frame
    /// on its screen was drawn by -- by the pass where the frame was drawn
    /// as it is composed, or the reverse, or by another matrix -- as a mode
    /// set refused or took its CRTC's colours, or a monitor read again
    /// changed them: drawn whole at its next frame, which the session is
    /// asked for ([`Screen::take_recoloured`]). Without it a head the
    /// desktop does not change would show its frame unmapped, or mapped
    /// twice, until something on it did.
    fn recolour(&mut self) {
        for (index, running) in self.heads.iter_mut().enumerate() {
            if running.drawn_by != running.colour().composed() {
                running.composer.invalidate();
                if !self.recoloured.contains(&index) {
                    self.recoloured.push(index);
                }
            }
        }
    }

    /// The heads [`Kms::recolour`] found mapped anew since the last call,
    /// by their indices.
    fn take_recoloured(&mut self) -> Vec<usize> {
        std::mem::take(&mut self.recoloured)
    }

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
            let drawn = [running.shown.take(), flipping, held]
                .into_iter()
                .flatten()
                .filter(|scanout| scanout.client.is_none())
                .map(|scanout| scanout.framebuffer);
            let clients = running.buffers.forget_all();
            for framebuffer in drawn.chain(clients).chain(running.orphans.drain(..)) {
                // One the device no longer knows is gone already.
                let _removed = self.card.remove_framebuffer(framebuffer);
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

    /// A head no longer shown: its framebuffers freed, those made of
    /// clients' buffers among them.
    fn drop_head(&self, mut running: Running<C, S>) {
        let flipping = running.flipping.map(|(_, scanout)| scanout);
        let held = running.held.map(|held| held.scanout);
        let drawn = [running.shown, flipping, held]
            .into_iter()
            .flatten()
            .filter(|scanout| scanout.client.is_none())
            .map(|scanout| scanout.framebuffer);
        let clients = running.buffers.forget_all();
        for framebuffer in drawn.chain(clients).chain(running.orphans) {
            let _freed = self.card.remove_framebuffer(framebuffer);
        }
    }

    /// `scanout` is on the head at `index` now: the one before it is freed.
    /// A client's buffer's framebuffer is the head's, kept for the buffer;
    /// what is let go of it goes once no frame shows it ([`Kms::sweep`]).
    fn retire(&mut self, index: usize, scanout: Option<Scanout<S::Buffer>>) {
        if let Some(old) = std::mem::replace(&mut self.heads[index].shown, scanout)
            && old.client.is_none()
        {
            // A framebuffer the device no longer shows; failing to free it
            // leaks one handle until the device is closed.
            let _freed = self.card.remove_framebuffer(old.framebuffer);
        }
        self.sweep(index);
    }

    /// Removes the framebuffers of clients' buffers the head at `index`
    /// let go of ([`Running::orphans`]) that no frame of it shows, waits
    /// for or holds any more: removing one shown would turn its plane off.
    fn sweep(&mut self, index: usize) {
        let card = &self.card;
        let running = &mut self.heads[index];
        let showing: Vec<FramebufferId> = [
            running.shown.as_ref(),
            running.flipping.as_ref().map(|(_, scanout)| scanout),
            running.held.as_ref().map(|held| &held.scanout),
        ]
        .into_iter()
        .flatten()
        .map(|scanout| scanout.framebuffer)
        .collect();
        running.orphans.retain(|framebuffer| {
            let shown = showing.contains(framebuffer);
            if !shown {
                let _freed = card.remove_framebuffer(*framebuffer);
            }
            shown
        });
    }

    /// The client's buffer `id`, which `buffer` tells the life of, refused
    /// on the head at `index` for `refusal` until its client destroys it:
    /// its framebuffer let go of.
    fn taint(&mut self, index: usize, (id, buffer): (u64, &WlBuffer), refusal: Refusal) {
        let running = &mut self.heads[index];
        let tainted = Known::Tainted(refusal);
        if let Some(framebuffer) = running.buffers.learn(id, buffer.clone(), tainted) {
            running.orphans.push(framebuffer);
        }
        self.sweep(index);
    }

    /// The framebuffer of the client's buffer `id` -- which `buffer` tells
    /// the life of, `described` its DMA-BUFs -- in the format `fourcc`, on
    /// the head at `index`: made once for the buffer, and its first flip
    /// tested before it is committed (`TEST_ONLY`, wlroots 99da6ccc), so
    /// that a frame the device would refuse is composited at once; or why
    /// it cannot be shown. A buffer refused once is not asked again: the
    /// device would refuse it again.
    fn client_framebuffer(
        &mut self,
        index: usize,
        (id, buffer): (u64, &WlBuffer),
        (described, fourcc): (&atomos_graphics::Dmabuf<'_>, u32),
    ) -> Result<FramebufferId, Refusal> {
        let known = if let Some(known) = self.heads[index].buffers.known(id) {
            known
        } else {
            let made = self
                .card
                .client_framebuffer(&self.renderer, (described, fourcc))
                .map_or(Known::Tainted(Refusal::Imported), Known::Made);
            self.heads[index].buffers.learn(id, buffer.clone(), made);
            if made == Known::Tainted(Refusal::Imported) {
                return Err(Refusal::Imported);
            }
            made
        };
        match known {
            Known::Taken(framebuffer) => Ok(framebuffer),
            Known::Tainted(_) => Err(Refusal::Tainted),
            Known::Made(framebuffer) => {
                let primary = self.heads[index].plan.primary;
                let tested = self
                    .request(&plan::tested(primary, framebuffer.value()), &[])
                    .is_ok_and(|request| self.card.atomic_commit(&request, Commit::Test).is_ok());
                if tested {
                    let taken = Known::Taken(framebuffer);
                    self.heads[index].buffers.learn(id, buffer.clone(), taken);
                    Ok(framebuffer)
                } else {
                    self.taint(index, (id, buffer), Refusal::Tested);
                    Err(Refusal::Tested)
                }
            }
        }
    }

    /// Makes the configuration of the first `count` heads as `commit`
    /// says, with their blobs `blobs`: every other CRTC and plane off, each
    /// head's colours as its step says ([`Running::colour`]).
    fn commit_first(
        &self,
        count: usize,
        blobs: &[plan::Blobs],
        commit: Commit,
    ) -> Result<(), session::Error> {
        let shown = &self.heads[..count];
        let plans: Vec<plan::Head> = shown
            .iter()
            .map(|running| plan::Head {
                colour: running.colour(),
                ..running.plan.clone()
            })
            .collect();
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

    /// The blobs of every head's mode and of the colour tables of each
    /// that maps its colours on its CRTC, all or none. Where the device
    /// will not hold a colour table, the colours of each such head are
    /// mapped by a pass of the composition from then on, said: a mode set
    /// is never given up for them. A mode's blob refused refuses the mode
    /// set, and flags no head's colours.
    ///
    /// # Errors
    ///
    /// The device's refusal of a mode's blob.
    fn make_blobs(&mut self) -> Result<Vec<Made>, Errno> {
        let make = |heads: &[Running<C, S>]| {
            all_or_none(
                heads,
                |running| Made::on(&self.card, &running.mode, &running.colour()),
                |made| made.destroy(&self.card),
            )
        };
        match make(&self.heads) {
            Err(Unmade::Table(_)) if self.heads.iter().any(Running::maps) => {
                for running in &mut self.heads {
                    if running.maps() {
                        running.colour_refused = true;
                        self.said.push(colour::refused(&running.head.name));
                    }
                }
                make(&self.heads).map_err(Unmade::errno)
            }
            answer => answer.map_err(Unmade::errno),
        }
    }

    /// Tests the configuration of the first `count` heads, with their
    /// blobs `blobs`: with their CRTCs' colour pipelines and, where the
    /// device refuses that, without them, their colours mapped by a pass of
    /// the composition from then on -- at every mode set after, until the
    /// head's step or CRTC changes --, each head's said once: a monitor is
    /// never given up for its colours ([`plan::colours_refused`]).
    ///
    /// # Errors
    ///
    /// The refusal with the pipelines, where the device refuses the
    /// configuration either way: the configuration's, which the fit gives
    /// heads up for.
    fn test_first(&mut self, count: usize, blobs: &[plan::Blobs]) -> Result<(), session::Error> {
        let mapping: Vec<bool> = self.heads[..count].iter().map(Running::maps).collect();
        let answer = plan::colours_refused(mapping.contains(&true), |with| {
            for (running, &maps) in self.heads.iter_mut().zip(&mapping) {
                if maps {
                    running.colour_refused = !with;
                }
            }
            self.commit_first(count, blobs, Commit::TestModeset)
        });
        let refused = matches!(answer, Ok(true));
        for (running, &maps) in self.heads.iter_mut().zip(&mapping) {
            if maps {
                running.colour_refused = refused;
                if refused {
                    self.said.push(colour::refused(&running.head.name));
                }
            }
        }
        answer.map(|_| ())
    }

    /// The frame of `desktop` on `view` for the head at `head`, into a new
    /// surface first where the head is renewing ([`Running::renew`]): the
    /// client's buffer that covers the head shown as it is, where the
    /// device takes it ([`Kms::direct`]); else what changed since the
    /// frame its surface's back buffer holds, drawn; none where nothing
    /// changed. The drawing of [`Screen::render`]'s frame.
    fn draw(
        &mut self,
        head: usize,
        desktop: &mut Desktop,
        view: &View,
    ) -> Result<Framed<S::Buffer>, session::Error> {
        self.heads[head].renew(&mut self.renderer)?;
        desktop.upload(&mut self.renderer);
        let (elements, kinds) = paint::elements_and_kinds(desktop, view);
        let (choice, scanout) = self.direct(head, desktop, &elements, &kinds);
        self.chose(head, choice);
        if matches!(choice, Choice::Scanout { .. }) {
            return Ok(scanout.map_or(Framed::Unchanged, Framed::Scanned));
        }
        let running = &mut self.heads[head];
        let drawn = running.compose(&mut self.renderer, &elements)?;
        Ok(if drawn {
            Framed::Drawn
        } else {
            Framed::Unchanged
        })
    }

    /// The frame of `elements`, each of the kind of the same place in
    /// `kinds`, of `desktop`, on the head at `head`, as direct scanout
    /// makes it ([`scanout`]): whether it is shown from a client's buffer,
    /// or why not, and the frame of that buffer, where anything changed
    /// since the frame before. The framebuffers of clients' buffers gone
    /// since are let go of first.
    fn direct(
        &mut self,
        head: usize,
        desktop: &Desktop,
        elements: &[Element<'_>],
        kinds: &[Kind],
    ) -> (Choice, Option<Scanout<S::Buffer>>) {
        let gone = self.heads[head].buffers.forget_gone(WlBuffer::is_alive);
        self.heads[head].orphans.extend(gone);
        self.sweep(head);
        let running = &self.heads[head];
        let none = scanout::Scanned::default();
        let scanned = self
            .objects
            .scanned
            .get(running.plan.primary)
            .unwrap_or(&none);
        // A head whose colours a pass of the composition maps shows no
        // client's buffer as it is: the buffer's colours would reach the
        // panel unmapped.
        let choice = if running.colour().composed().is_some() {
            Choice::Composite
        } else {
            scanout::choose(elements, kinds, running.head.size, scanned)
        };
        self.tell_tranche(head, desktop, elements, kinds, choice);
        let Choice::Scanout { element, fourcc } = choice else {
            return (choice, None);
        };
        let Some(&Kind::Dmabuf(buffer)) = kinds.get(element) else {
            return (Choice::Composite, None);
        };
        let Some((surface, hold)) = desktop.showing(buffer.id) else {
            return (Choice::Composite, None);
        };
        let made = hold.buffer().data::<Dmabuf>().map(|dmabuf| {
            described(dmabuf, |described| {
                self.client_framebuffer(head, (buffer.id, hold.buffer()), (described, fourcc))
            })
        });
        let framebuffer = match made {
            Some(Ok(framebuffer)) => framebuffer,
            Some(Err(refusal)) => return (Choice::Refused(refusal), None),
            None => return (Choice::Composite, None),
        };
        let running = &mut self.heads[head];
        if !running.composer.pass(elements) {
            return (choice, None);
        }
        let clips = self.tell_changed(head);
        let client = Client {
            held: hold,
            id: buffer.id,
            surface,
        };
        let scanout = Scanout {
            _buffer: None,
            client: Some(client),
            framebuffer,
            fences: None,
            clips,
            choice: Some(choice),
        };
        (choice, Some(scanout))
    }

    /// The frame of `elements`, each of the kind of the same place in
    /// `kinds`, on the head at `head`, made as `choice` says: its
    /// candidate for scanout counted ([`scanout::Tranche`]), and where the
    /// surface told the head's scanout tranche changes, the one before told
    /// the default feedback again and the new one the formats the head's
    /// primary plane scans out.
    fn tell_tranche(
        &mut self,
        head: usize,
        desktop: &Desktop,
        elements: &[Element<'_>],
        kinds: &[Kind],
        choice: Choice,
    ) {
        let running = &self.heads[head];
        let candidate = scanout::candidate(elements, kinds, running.head.size, choice)
            .and_then(|index| match kinds.get(index) {
                Some(Kind::Dmabuf(buffer)) => desktop.showing(buffer.id),
                _ => None,
            })
            .map(|(surface, _)| surface);
        let Some((untold, told)) = self.heads[head].tranche.frame(candidate) else {
            return;
        };
        if let Some(surface) = untold {
            desktop.tell_scanout(&surface, None);
        }
        if let Some(surface) = told {
            let none = scanout::Scanned::default();
            let primary = self.heads[head].plan.primary;
            let scanned = self.objects.scanned.get(primary).unwrap_or(&none);
            let takes = |format: Format| scanned.takes(format.fourcc, format.modifier).is_ok();
            desktop.tell_scanout(&surface, Some(&takes));
        }
    }

    /// What the frame just made on the head at `head` changed since the
    /// frame before, as the clips its flip tells the primary plane
    /// ([`plan::damage_clips`]), and how many pixels they tell, kept where
    /// the plane has `FB_DAMAGE_CLIPS` ([`Running::told_changed`]).
    fn tell_changed(&mut self, head: usize) -> Vec<DamageClip> {
        let running = &mut self.heads[head];
        let size = running.head.size;
        let clips = plan::damage_clips(running.composer.changes(), size);
        running.told_changed = self
            .inventory
            .planes
            .get(running.plan.primary)
            .filter(|plane| plane.damage_clips)
            .map(|_| plan::told_changed(&clips, size));
        clips
    }

    /// The head at `head` makes its frame as `choice` says: counted with
    /// the frame ([`Screen::painted`]). The frame carries it, and it is
    /// said once the frame is shown ([`Kms::say_chosen`]): a frame that
    /// changed nothing, or whose flip was refused, is never shown.
    fn chose(&mut self, head: usize, choice: Choice) {
        self.heads[head].choice = choice;
    }

    /// A frame of the head at `head` made as `choice` says was shown: said
    /// where it is news ([`scanout::said`]).
    fn say_chosen(&mut self, head: usize, choice: Choice) {
        let running = &mut self.heads[head];
        if let Some(line) = scanout::said(&running.head.name, &mut running.said_choice, choice) {
            self.said
                .push((Priority::Info, &COMPOSITOR_DIRECT_SCANOUT, line));
        }
    }
}

/// What a head's frame came to ([`Kms::draw`]).
#[derive(Debug)]
enum Framed<B> {
    /// Nothing changed on the head: nothing is drawn or committed.
    Unchanged,
    /// Drawn on the head's surface, to be scanned out of its buffer.
    Drawn,
    /// A client's buffer, shown as it is.
    Scanned(Scanout<B>),
}

/// What the screen asks of its card whatever its heads are drawn on.
impl<C: Card, S: Surface> Kms<C, S> {
    /// The page flips completed since the last call, each by its head
    /// ([`Screen::flips`], [`Kms::page_flipped`]); a flip of a cursor's
    /// plane alone is no head's.
    fn flipped(&mut self) -> Result<Vec<(usize, session::Flip)>, session::Error> {
        let events = self.card.read_flips().map_err(|error| match error {
            Unreadable::Kernel(errno) => refused("say what happened")(errno),
            Unreadable::Malformed(malformed) => Error::Events(malformed),
        })?;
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
            let message = &COMPOSITOR_FIRST_FRAME_AFTER_MODE_SET;
            self.said.push((Priority::Info, message, line));
        }
        let mut done = self.heads[index]
            .flipping
            .take()
            .map(|(_, scanout)| scanout);
        if let Some(choice) = done.as_ref().and_then(|scanout| scanout.choice) {
            self.say_chosen(index, choice);
        }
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
    /// ID, a head's mode or colour table blob of `blobs`, a head's newest
    /// framebuffer.
    fn request(
        &self,
        assignments: &[Assignment],
        blobs: &[plan::Blobs],
    ) -> Result<AtomicRequest, Error> {
        let crtcs: Vec<u64> = self.objects.crtcs.iter().map(|crtc| crtc.value()).collect();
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
            let value = plan::resolve(assignment.value, &crtcs, blobs, &framebuffers);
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
        let primary = self.heads[head].plan.primary;
        let mut flip = plan::flip(head, primary);
        let blob = self.damage_of(head, &scanout.clips, &mut flip);
        self.heads[head].flipping = Some((number, scanout));
        let committed = self.commit_with_cursor(head, number, &flip);
        if let Some(blob) = blob {
            // The plane's new state holds the blob as long as it shows
            // the frame, as a CRTC holds its mode's ([`Kms::configure`]).
            let _destroyed = self.card.destroy_blob(blob);
        }
        if let Err(error) = &committed {
            if let Some((_, dropped)) = self.heads[head].flipping.take() {
                match dropped.client {
                    None => {
                        let _freed = self.card.remove_framebuffer(dropped.framebuffer);
                    }
                    // A client's buffer the device refused is not asked
                    // again; one refused for want of DRM's master is.
                    Some(client) if !matches!(error, session::Error::Away) => {
                        let buffer = (client.id, client.held.buffer());
                        self.taint(head, buffer, Refusal::Flipped);
                    }
                    Some(_) => {}
                }
            }
            // The frame was never shown: the next is drawn whole.
            self.heads[head].composer.invalidate();
        }
        committed
    }

    /// Adds to `flip` what of the frame `clips` says changed, where the
    /// plane at `primary` has `FB_DAMAGE_CLIPS`: the blob of the clips,
    /// returned to be destroyed once the commit was made, or none -- the
    /// whole -- where there are none, or the device refused their blob,
    /// which costs a part update and nothing else.
    fn damage_of(
        &mut self,
        head: usize,
        clips: &[DamageClip],
        flip: &mut Vec<Assignment>,
    ) -> Option<BlobId> {
        let primary = self.heads[head].plan.primary;
        if !self
            .inventory
            .planes
            .get(primary)
            .is_some_and(|plane| plane.damage_clips)
        {
            return None;
        }
        let blob = if clips.is_empty() {
            None
        } else {
            self.card.create_damage_blob(clips).ok()
        };
        if blob.is_none() {
            // The flip tells the whole: so do the statistics.
            let running = &mut self.heads[head];
            running.told_changed = Some(plan::told_changed(&[], running.head.size));
        }
        flip.push(plan::damage(primary, blob.map(BlobId::value)));
        blob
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
    /// The device's refusal of the frame, which is let go;
    /// [`session::Error::ScanoutRefused`] for a frame of a client's buffer
    /// the device refused, which is composited next.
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
            let client = held.scanout.client.is_some();
            match self.commit_scanout(head, held.scanout) {
                // A client's buffer refused is tainted: the session draws
                // the head again, composited.
                Err(error) if client && !matches!(error, session::Error::Away) => {
                    return Err(session::Error::ScanoutRefused);
                }
                committed => committed?,
            }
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
    fn clock(&self) -> Rc<dyn Now> {
        Rc::clone(&self.clock)
    }

    /// Each head running, drawn by this device's GPU.
    fn heads(&self) -> Vec<Head> {
        self.heads
            .iter()
            .map(|running| Head {
                device: Some(self.number),
                ..running.head.clone()
            })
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
        match self.draw(head, desktop, view)? {
            Framed::Unchanged => return Ok(Rendered::Unchanged),
            Framed::Drawn => {}
            Framed::Scanned(scanout) => {
                match self.hold_or_commit(head, scanout, presentation_us, interval_us, now_us()?) {
                    Ok(()) => return Ok(Rendered::Flipping),
                    Err(session::Error::Away) => return Err(session::Error::Away),
                    // Refused, the buffer is tainted: the frame is
                    // composited at once, and drawn whole.
                    Err(_) => {}
                }
                self.chose(head, Choice::Refused(Refusal::Flipped));
                let running = &mut self.heads[head];
                running
                    .composer
                    .compose(&mut self.renderer, &mut running.target, desktop, view)?;
            }
        }
        let clips = self.tell_changed(head);
        let running = &mut self.heads[head];
        let buffer = running.target.present()?;
        let framebuffer = framebuffer_of(&self.card, &buffer)?;
        let fences = write_fences(&buffer);
        let mut scanout = Scanout::drawn(buffer, framebuffer, fences, clips);
        scanout.choice = Some(self.heads[head].choice);
        self.hold_or_commit(head, scanout, presentation_us, interval_us, now_us()?)?;
        Ok(Rendered::Flipping)
    }

    fn painted(&self, head: usize) -> Painted {
        self.heads
            .get(head)
            .map_or_else(Painted::default, |running| Painted {
                told_changed: running.told_changed,
                scanout: running.choice,
                ..running.composer.painted()
            })
    }

    /// The surface of the client's buffer the head at `head`'s last frame
    /// shows as it is, where it shows one: the frame held for its blank,
    /// or waiting for its flip.
    fn scanned_out(&self, head: usize) -> Option<ObjectId> {
        let running = self.heads.get(head)?;
        running
            .held
            .as_ref()
            .map(|held| &held.scanout)
            .or_else(|| running.flipping.as_ref().map(|(_, scanout)| scanout))
            .and_then(|scanout| scanout.client.as_ref())
            .map(|client| client.surface.clone())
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

    fn take_said(&mut self) -> Vec<Said> {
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

    fn take_cursor_leads(&mut self) -> Vec<(usize, i64)> {
        Self::take_cursor_leads(self)
    }

    fn take_mode_set(&mut self, head: usize) -> bool {
        self.heads
            .get_mut(head)
            .is_some_and(|running| std::mem::take(&mut running.mode_set))
    }

    fn take_heads_changed(&mut self) -> bool {
        std::mem::take(&mut self.heads_changed)
    }

    fn take_recoloured(&mut self) -> Vec<usize> {
        Self::take_recoloured(self)
    }

    fn read_hot_plugs(&mut self) -> bool {
        let card = (self.number.major, self.number.minor);
        udev::hot_plugged(&self.uevents, card, &mut self.refusals, &mut self.said)
    }

    /// The device, whose readiness says a page flip completed, and the
    /// kernel's uevents, a hot plug among which arms a timer of
    /// [`COALESCING`] that reads the device again.
    fn register<T: Screen + 'static>(
        &self,
        handle: &LoopHandle<Session<T>>,
    ) -> Result<(), session::Error> {
        let device = self.card.as_fd().try_clone_to_owned()?;
        let flips = Generic::<_, session::Error>::new(device);
        handle.insert_source(flips, |_, session: &mut Session<T>| {
            session.flipped(now_us()?)?;
            Ok(PostAction::Continue)
        })?;
        let uevents = self.uevents.try_clone()?;
        let armed = std::rc::Rc::new(std::cell::Cell::new(false));
        let timers = handle.clone();
        handle.insert_source(
            Generic::<_, session::Error>::new(uevents),
            move |_, session: &mut Session<T>| {
                if !session.read_hot_plugs() || armed.get() {
                    return Ok(PostAction::Continue);
                }
                armed.set(true);
                let disarm = std::rc::Rc::clone(&armed);
                timers.insert_source(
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
                )?;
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

/// A KMS framebuffer of `buffer`, in its own format and layout, as
/// Mutter's is (`drmModeAddFB2`), of the handle GBM holds for it on the
/// card's open, which stays GBM's and is never closed here.
fn framebuffer_of(card: &impl Card, buffer: &ScanoutBuffer) -> Result<FramebufferId, Error> {
    card.add_framebuffer(&Buffer {
        handle: buffer.handle(),
        width: buffer.width(),
        height: buffer.height(),
        format: buffer.format().fourcc(),
        pitch: buffer.stride(),
    })
    .map_err(refused("make a framebuffer"))
}

/// A framebuffer of the client's buffer `dmabuf` in the format `fourcc`,
/// made on the card's open `card` ([`Card::client_framebuffer`]). The
/// renderer draws on the card's own open, whose handles GBM counts for the
/// textures it samples: the buffer is imported through GBM
/// (`gbm_bo_import`, [`ImportedBuffer`]), whose handles are never closed
/// here, and let go once the framebuffer holds the buffer.
fn client_framebuffer(
    card: &File,
    renderer: &Renderer,
    (dmabuf, fourcc): (&atomos_graphics::Dmabuf<'_>, u32),
) -> Result<FramebufferId, Errno> {
    let imported = ImportedBuffer::new(renderer, dmabuf).map_err(|_| Errno::INVAL)?;
    drm::add_planar_framebuffer(
        card,
        &PlanarBuffer {
            width: dmabuf.size.width,
            height: dmabuf.size.height,
            format: fourcc,
            modifier: dmabuf.modifier,
            planes: imported
                .handles()
                .iter()
                .zip(dmabuf.planes)
                .map(|(&handle, plane)| BufferPlane {
                    handle,
                    pitch: plane.stride,
                    offset: plane.offset,
                })
                .collect(),
        },
    )
}

/// A renderer on the card's own open, whose surfaces each head draws into:
/// a second descriptor of the one open logind handed over, which the GBM
/// device the renderer is made on keeps.
fn renderer_on(card: &File) -> Result<Renderer, Error> {
    let open: OwnedFd = card
        .try_clone()
        .map_err(|source| Error::Device {
            what: "be opened twice",
            source,
        })?
        .into();
    let display = Display::gbm(open)?;
    Ok(Renderer::new(&display)?)
}

/// Where the kernel lists the DRM devices and their connectors in sysfs.
const SYSFS_DRM: &str = "/sys/class/drm";

/// A warning for each monitor connected to a GPU other than the card `card`
/// (`/dev/dri/card0`) -- a connector of another card whose `status` is
/// `connected`, as `drm`'s class in sysfs (`drm`) lists it, `card1-HDMI-A-1`
/// --, which this screen does not show: the screen is drawn and shown on
/// one card. None where every monitor is on the card; one that says so
/// where sysfs cannot be read.
fn unshown_monitors(drm: &Path, card: &Path) -> Vec<Said> {
    let Some(own) = card.file_name().and_then(|name| name.to_str()) else {
        return Vec::new();
    };
    let entries = match std::fs::read_dir(drm) {
        Ok(entries) => entries,
        Err(error) => {
            return vec![(
                Priority::Warning,
                &COMPOSITOR_OTHER_GPUS_NOT_READ,
                format!(
                    "whether a monitor is connected to a GPU other than {} is not known: {} \
                     could not be read: {}",
                    card.display(),
                    drm.display(),
                    atomos_error::said(&error)
                ),
            )];
        }
    };
    let mut connected: Vec<(String, String)> = entries
        .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
        .filter_map(|name| {
            let (other, connector) = name.split_once('-')?;
            let numbered = other.strip_prefix("card").is_some_and(|number| {
                !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit())
            });
            (numbered && other != own).then(|| (other.to_owned(), connector.to_owned()))
        })
        .filter(|(other, connector)| {
            std::fs::read_to_string(drm.join(format!("{other}-{connector}")).join("status"))
                .is_ok_and(|status| status.trim_end() == "connected")
        })
        .collect();
    connected.sort();
    connected
        .into_iter()
        .map(|(other, connector)| {
            (
                Priority::Warning,
                &COMPOSITOR_MONITOR_ON_ANOTHER_GPU,
                format!(
                    "the monitor on {connector} of /dev/dri/{other} is not shown: the screen is \
                     drawn and shown on one GPU, {}, and a second GPU's monitors wait for roadmap \
                     M22.9",
                    card.display()
                ),
            )
        })
        .collect()
}

/// What every line naming the renderer the frames are drawn with begins
/// with: said once as the screen is opened, naming the card it draws on,
/// as `compositor-draws-on-the-gpu` or `compositor-draws-in-software`
/// with the renderer and the card in fields of their own, [`RENDERER`] and
/// [`NODE`]. The hardware harness's driver (`cargo xtask machine verify`)
/// reads the last such entry of the session's compositor into every trend
/// row, so that a figure measured on a machine says what drew its frames.
const DRAWS_WITH: &str = "draws with ";

/// How a GPU's own driver's line ends: after the renderer's name and node.
const ON_THE_GPU: &str = ", on the GPU";

/// How a software rasteriser's line ends, before why that is a warning.
const IN_SOFTWARE: &str = ", in software";

/// The entry that names the renderer `name` drawing on the DRM node
/// `node`, a software rasteriser where `software`: a warning then, as every
/// frame costs the processor.
fn drawn_with(name: &str, software: bool, node: &Path) -> Said {
    if software {
        crate::journal::draws_in_software(
            Priority::Warning,
            format!(
                "{DRAWS_WITH}{name} on {}{IN_SOFTWARE}: every frame costs the processor",
                node.display()
            ),
        )
    } else {
        crate::journal::draws_on_the_gpu(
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
mod tests;
