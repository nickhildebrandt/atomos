// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! Written from the kernel's UAPI headers `drm/drm.h` and `drm/drm_mode.h` and
//! its documentation of them (Linux 6.12), in place of the drm crate (decision
//! 0157).
//!
//! Kernel mode setting through a DRM device's card node, as the
//! compositor drives its monitors: the device's CRTCs, connectors, encoders
//! and planes, their properties, a connector's modes and EDID, framebuffers
//! made of buffer objects, atomic commits -- tested first, then made -- and
//! the events that say a commit's page flip completed.
//!
//! Each function is named for the request it makes, as the kernel's
//! `DRM_IOCTL_*` names it. The device is a card node the caller opened
//! (logind's, for a session), told first that its program speaks the
//! atomic interface ([`set_client_capability`]); the request that changes
//! what is shown, [`atomic_commit`], needs DRM's master on it, and the
//! kernel refuses it with [`Errno::ACCESS`] without. The legacy requests
//! that set a CRTC or flip a page alone are not made: an atomic commit does
//! both, all of a configuration at once, and the kernel can be asked
//! whether it would take one before it is made (Mutter's `MetaKmsImplDevice`
//! takes the same way, decision 0157's amendment of 2026-12-21).
//!
//! A list the kernel writes is asked for twice: once for its length, then
//! with room for it; where it grew in between -- a display plugged in -- it
//! is asked again, as libdrm's `drmModeGetConnector` does, but at most
//! eight times. A connector is probed on the first asking alone, as the
//! kernel's documentation of `DRM_IOCTL_MODE_GETCONNECTOR` says a program
//! must at its start: the kernel probes where it is given no room for a
//! mode and the caller is DRM's master, and every later asking has room
//! for one at the least.
//!
//! [`atomic_commit`] is made again where a signal interrupted it: Linux
//! 6.12 takes its mode-setting locks interruptibly
//! (`DRM_MODESET_ACQUIRE_INTERRUPTIBLE`) and waits for an earlier commit
//! of the same CRTC interruptibly, both before the new state is swapped in,
//! and answers `EINTR` before anything changed, as libdrm's `drmIoctl`
//! assumes for every request. None of the other requests waits
//! interruptibly there -- `RMFB` removes a framebuffer shown in a worker of
//! its own for that reason, and the property and plane readers take their
//! locks uninterruptibly -- so none of them is made again. `EAGAIN`, which
//! `drmIoctl` makes again too, none of them answers, and making it again
//! would spin.

mod atomic;
mod formats;
mod ids;

use std::os::fd::AsFd;

use atomos_syscall_process::Errno;

use crate::malformed::{Malformed, Unreadable, field, offset};
use crate::raw;

pub use atomic::{
    AtomicRequest, ClientCapability, Commit, DamageClip, Object, Plane, Property, PropertyKind,
    atomic_commit, create_damage_blob, create_mode_blob, destroy_blob, get_blob, get_plane,
    get_plane_resources, get_properties, get_property, set_client_capability,
};
pub use formats::FormatModifiers;
pub use ids::{
    BlobId, ConnectorId, CrtcId, CrtcMask, EncoderId, FramebufferId, PlaneId, PropertyId,
};

/// How many times a list is asked for before [`Errno::AGAIN`]: it grows
/// only by hardware coming in between two askings.
const ATTEMPTS: usize = 8;

/// `connector_status_connected`, the kernel's `enum
/// drm_connector_status` (libdrm's `DRM_MODE_CONNECTED`): a display is on
/// the connector.
const CONNECTED: u32 = 1;

/// `DRM_MODE_TYPE_PREFERRED`: the mode the display prefers.
const TYPE_PREFERRED: u32 = 1 << 3;

/// `DRM_MODE_FLAG_INTERLACE`.
const FLAG_INTERLACE: u32 = 1 << 4;

/// `DRM_MODE_FLAG_DBLSCAN`.
const FLAG_DOUBLE_SCAN: u32 = 1 << 5;

/// `DRM_MODE_OBJECT_CRTC`.
const OBJECT_CRTC: u32 = 0xcccc_cccc;

/// `DRM_MODE_OBJECT_CONNECTOR`.
const OBJECT_CONNECTOR: u32 = 0xc0c0_c0c0;

/// `DRM_MODE_OBJECT_PLANE`.
const OBJECT_PLANE: u32 = 0xeeee_eeee;

/// `DRM_MODE_PAGE_FLIP_EVENT`: the commit's completion is sent as an event.
const PAGE_FLIP_EVENT: u32 = 0x01;

/// `DRM_MODE_ATOMIC_TEST_ONLY`.
const ATOMIC_TEST_ONLY: u32 = 0x0100;

/// `DRM_MODE_ATOMIC_NONBLOCK`.
const ATOMIC_NONBLOCK: u32 = 0x0200;

/// `DRM_MODE_ATOMIC_ALLOW_MODESET`.
const ATOMIC_ALLOW_MODESET: u32 = 0x0400;

/// `DRM_EVENT_FLIP_COMPLETE`: the event of a commit asked with
/// `DRM_MODE_PAGE_FLIP_EVENT`.
const FLIP_COMPLETE: u32 = 0x02;

/// `struct drm_event`'s size: every event's header, its type and length.
const EVENT_HEADER: usize = 8;

/// Where `struct drm_event`'s `type` and `length` are.
const EVENT_TYPE_AT: usize = 0;
const EVENT_LENGTH_AT: usize = 4;

/// `struct drm_event_vblank`'s size: a flip's event.
const VBLANK_EVENT: usize = 32;

/// Where `struct drm_event_vblank`'s `user_data`, `tv_sec`, `tv_usec` and
/// `sequence` are.
const USER_DATA_AT: usize = 8;
const SECONDS_AT: usize = 16;
const MICROSECONDS_AT: usize = 20;
const SEQUENCE_AT: usize = 24;

/// The bytes of events the kernel queues for one open of a device at most
/// (`drm_file.event_space`): one read of this many takes them all.
const EVENT_SPACE: usize = 4096;

/// A device's CRTCs and connectors, in the kernel's order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resources {
    crtcs: Vec<CrtcId>,
    connectors: Vec<ConnectorId>,
}

impl Resources {
    /// A device's CRTCs and connectors described, not asked: a device
    /// recorded, or a test's. Called outside this crate by
    /// atomos-hardware-harness's unit tests of `capture::kms`.
    #[must_use]
    pub const fn new(crtcs: Vec<CrtcId>, connectors: Vec<ConnectorId>) -> Self {
        Self { crtcs, connectors }
    }

    /// The connectors.
    #[must_use]
    pub fn connectors(&self) -> &[ConnectorId] {
        &self.connectors
    }

    /// The CRTCs, in the device's order.
    #[must_use]
    pub fn crtcs(&self) -> &[CrtcId] {
        &self.crtcs
    }

    /// The CRTCs `mask` names, in the device's order.
    pub fn crtcs_in(&self, mask: CrtcMask) -> impl Iterator<Item = CrtcId> + '_ {
        self.crtcs
            .iter()
            .zip(0..u32::BITS)
            .filter(move |&(_, bit)| mask.0 & (1 << bit) != 0)
            .map(|(&crtc, _)| crtc)
    }
}

/// A connector: its kind and number, whether a display is on it, the
/// display's size, its modes, and the encoders that can drive it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Connector {
    kind: ConnectorKind,
    number: u32,
    connected: bool,
    size_millimetres: (u32, u32),
    modes: Vec<Mode>,
    encoders: Vec<EncoderId>,
}

/// What a connector is, as the kernel's `DRM_MODE_CONNECTOR_*` says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ConnectorKind {
    /// `DRM_MODE_CONNECTOR_VGA`.
    Vga,
    /// `DRM_MODE_CONNECTOR_DVII`.
    DviI,
    /// `DRM_MODE_CONNECTOR_DVID`.
    DviD,
    /// `DRM_MODE_CONNECTOR_DVIA`.
    DviA,
    /// `DRM_MODE_CONNECTOR_Composite`.
    Composite,
    /// `DRM_MODE_CONNECTOR_SVIDEO`.
    Svideo,
    /// `DRM_MODE_CONNECTOR_LVDS`: a laptop's panel, of old.
    Lvds,
    /// `DRM_MODE_CONNECTOR_Component`.
    Component,
    /// `DRM_MODE_CONNECTOR_9PinDIN`.
    Din,
    /// `DRM_MODE_CONNECTOR_DisplayPort`.
    DisplayPort,
    /// `DRM_MODE_CONNECTOR_HDMIA`.
    HdmiA,
    /// `DRM_MODE_CONNECTOR_HDMIB`.
    HdmiB,
    /// `DRM_MODE_CONNECTOR_TV`.
    Tv,
    /// `DRM_MODE_CONNECTOR_eDP`: a laptop's panel.
    EmbeddedDisplayPort,
    /// `DRM_MODE_CONNECTOR_VIRTUAL`: a virtual machine's or vkms's.
    Virtual,
    /// `DRM_MODE_CONNECTOR_DSI`: a tablet's or a phone's panel.
    Dsi,
    /// `DRM_MODE_CONNECTOR_DPI`.
    Dpi,
    /// `DRM_MODE_CONNECTOR_WRITEBACK`: no display, but a CRTC's pixels
    /// written back to memory.
    Writeback,
    /// `DRM_MODE_CONNECTOR_SPI`.
    Spi,
    /// `DRM_MODE_CONNECTOR_USB`.
    Usb,
    /// `DRM_MODE_CONNECTOR_Unknown`, or a number this crate does not know.
    Unknown,
}

impl ConnectorKind {
    /// The kind the kernel's number `number` is.
    const fn of(number: u32) -> Self {
        match number {
            1 => Self::Vga,
            2 => Self::DviI,
            3 => Self::DviD,
            4 => Self::DviA,
            5 => Self::Composite,
            6 => Self::Svideo,
            7 => Self::Lvds,
            8 => Self::Component,
            9 => Self::Din,
            10 => Self::DisplayPort,
            11 => Self::HdmiA,
            12 => Self::HdmiB,
            13 => Self::Tv,
            14 => Self::EmbeddedDisplayPort,
            15 => Self::Virtual,
            16 => Self::Dsi,
            17 => Self::Dpi,
            18 => Self::Writeback,
            19 => Self::Spi,
            20 => Self::Usb,
            _ => Self::Unknown,
        }
    }

    /// The word the kernel names the kind by, in a connector's name and
    /// sysfs (`drm_connector_enum_list`).
    #[must_use]
    pub(crate) const fn word(self) -> &'static str {
        match self {
            Self::Vga => "VGA",
            Self::DviI => "DVI-I",
            Self::DviD => "DVI-D",
            Self::DviA => "DVI-A",
            Self::Composite => "Composite",
            Self::Svideo => "SVIDEO",
            Self::Lvds => "LVDS",
            Self::Component => "Component",
            Self::Din => "DIN",
            Self::DisplayPort => "DP",
            Self::HdmiA => "HDMI-A",
            Self::HdmiB => "HDMI-B",
            Self::Tv => "TV",
            Self::EmbeddedDisplayPort => "eDP",
            Self::Virtual => "Virtual",
            Self::Dsi => "DSI",
            Self::Dpi => "DPI",
            Self::Writeback => "Writeback",
            Self::Spi => "SPI",
            Self::Usb => "USB",
            Self::Unknown => "Unknown",
        }
    }

    /// Whether a display on it is the machine's own panel -- eDP, LVDS or
    /// DSI -- as Mutter's `meta_output_is_laptop` says.
    #[must_use]
    pub const fn is_built_in(self) -> bool {
        matches!(self, Self::EmbeddedDisplayPort | Self::Lvds | Self::Dsi)
    }
}

impl Connector {
    /// Its kind.
    #[must_use]
    pub fn kind(&self) -> ConnectorKind {
        self.kind
    }

    /// Its name, as the kernel names it: its kind's word and its number
    /// among the device's connectors of that kind, `eDP-1`, `HDMI-A-2`.
    #[must_use]
    pub fn name(&self) -> String {
        format!("{}-{}", self.kind.word(), self.number)
    }

    /// The display's size in millimetres, across and down, as the kernel
    /// read it from its EDID; 0 where it did not say.
    #[must_use]
    pub fn size_millimetres(&self) -> (u32, u32) {
        self.size_millimetres
    }

    /// Whether a display is on it; `false` where the kernel says it is not,
    /// or cannot tell.
    #[must_use]
    pub fn is_connected(&self) -> bool {
        self.connected
    }

    /// Its modes, as the kernel lists them.
    #[must_use]
    pub fn modes(&self) -> &[Mode] {
        &self.modes
    }

    /// The encoders that can drive it.
    #[must_use]
    pub fn encoders(&self) -> &[EncoderId] {
        &self.encoders
    }
}

/// A display mode as the kernel listed it, `struct drm_mode_modeinfo`; the
/// one value a mode's blob is made of ([`create_mode_blob`]): a program
/// sets only a mode the kernel listed. Its default, every field nought, is
/// no monitor's mode and for tests alone: a fake card's heads hold it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Mode(raw::drm::ModeInfo);

impl Mode {
    /// The pixels shown, across and down.
    #[must_use]
    pub fn size(&self) -> (u16, u16) {
        (self.0.hdisplay, self.0.vdisplay)
    }

    /// The pixel clock, in kilohertz.
    #[must_use]
    pub fn clock_khz(&self) -> u32 {
        self.0.clock
    }

    /// The pixels of a line, blanking included.
    #[must_use]
    pub fn htotal(&self) -> u16 {
        self.0.htotal
    }

    /// The lines of a frame, blanking included.
    #[must_use]
    pub fn vtotal(&self) -> u16 {
        self.0.vtotal
    }

    /// How many times each line is scanned, where more than once.
    #[must_use]
    pub fn vscan(&self) -> u16 {
        self.0.vscan
    }

    /// Whether the display prefers it.
    #[must_use]
    pub fn is_preferred(&self) -> bool {
        self.0.kind & TYPE_PREFERRED != 0
    }

    /// Whether each line is scanned twice.
    #[must_use]
    pub fn is_double_scan(&self) -> bool {
        self.0.flags & FLAG_DOUBLE_SCAN != 0
    }

    /// Whether a frame is two interlaced fields.
    #[must_use]
    pub fn is_interlaced(&self) -> bool {
        self.0.flags & FLAG_INTERLACE != 0
    }
}

/// An encoder: the CRTCs it can drive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Encoder {
    possible_crtcs: CrtcMask,
}

impl Encoder {
    /// The CRTCs it can drive.
    #[must_use]
    pub fn possible_crtcs(&self) -> CrtcMask {
        self.possible_crtcs
    }
}

/// A buffer object of one plane, as a framebuffer is made of it: its handle
/// on the device, its size in pixels, its format and the bytes of a row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Buffer {
    /// Its GEM handle on the device the framebuffer is made on.
    pub handle: u32,
    /// Its width in pixels.
    pub width: u32,
    /// Its height in pixels.
    pub height: u32,
    /// Its DRM fourcc format (`drm_fourcc.h`).
    pub format: u32,
    /// The bytes from one row to the next.
    pub pitch: u32,
}

/// `DRM_FORMAT_MOD_INVALID`: no modifier -- the layout the buffer's maker
/// chose, which its driver knows by the buffer itself.
pub const IMPLICIT_MODIFIER: u64 = 0x00ff_ffff_ffff_ffff;

/// `DRM_MODE_FB_MODIFIERS`: the framebuffer's request names its layout's
/// modifier.
const FB_MODIFIERS: u32 = 1 << 1;

/// One plane of a [`PlanarBuffer`]: the buffer object it lies in, by its
/// handle on the device, where in it the plane begins, and the bytes from
/// one row to the next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BufferPlane {
    /// The GEM handle, on the device the framebuffer is made on, of the
    /// buffer object the plane lies in.
    pub handle: u32,
    /// The bytes from one row's start to the next's.
    pub pitch: u32,
    /// Where the plane begins in its buffer object, in bytes.
    pub offset: u32,
}

/// A buffer of one to four planes -- a client's DMA-BUFs imported --, in
/// the layout its modifier names: what a framebuffer is made of for a
/// buffer the device did not make for itself ([`add_planar_framebuffer`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanarBuffer {
    /// Its width in pixels.
    pub width: u32,
    /// Its height in pixels.
    pub height: u32,
    /// Its DRM fourcc format (`drm_fourcc.h`).
    pub format: u32,
    /// Its layout's modifier, every plane's; [`IMPLICIT_MODIFIER`] for the
    /// layout the driver knows by the buffer.
    pub modifier: u64,
    /// Its planes, from the first.
    pub planes: Vec<BufferPlane>,
}

/// A page flip the kernel completed: a `DRM_EVENT_FLIP_COMPLETE` event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Flip {
    time_us: i64,
    sequence: u32,
    number: u64,
}

impl Flip {
    /// The number the commit was made with ([`Commit::Flip`]), as the
    /// event's `user_data` carries it back.
    #[must_use]
    pub fn number(&self) -> u64 {
        self.number
    }

    /// When the flip was shown -- the vertical blank it took effect at --
    /// in microseconds of `CLOCK_MONOTONIC`, as the kernel stamped it.
    #[must_use]
    pub fn time_us(&self) -> i64 {
        self.time_us
    }

    /// The CRTC's count of vertical blanks at the flip, as the kernel
    /// counted them: what a presentation's feedback says as its sequence.
    #[must_use]
    pub fn sequence(&self) -> u32 {
        self.sequence
    }

    /// The page flips among the events in `bytes`, as a read of a DRM
    /// device returns them: each a `struct drm_event` header and its body,
    /// back to back; events of any other type are passed over. Called
    /// outside this crate by atomos-compositor's unit tests of `kms` and
    /// the fuzz target `read_drm_events`.
    ///
    /// # Errors
    ///
    /// [`Malformed`] where the bytes end inside an event's header
    /// ([`Malformed::Header`]), an event says a length longer than what is
    /// left ([`Malformed::Cut`]), or a length shorter than its header or,
    /// for a flip, than its `struct drm_event_vblank`
    /// ([`Malformed::Record`]).
    pub fn read(bytes: &[u8]) -> Result<Vec<Self>, Malformed> {
        let mut flips = Vec::new();
        let mut rest = bytes;
        while !rest.is_empty() {
            let at = offset(bytes, rest);
            let left = rest.len();
            let Some(header) = rest.first_chunk::<EVENT_HEADER>() else {
                return Err(Malformed::Header {
                    at,
                    header: EVENT_HEADER,
                    left,
                });
            };
            let length = widened(u32::from_ne_bytes(
                field::<EVENT_LENGTH_AT, 4, EVENT_HEADER>(header),
            ));
            let Some((event, after)) = rest.split_at_checked(length) else {
                return Err(Malformed::Cut {
                    at,
                    said: length,
                    left,
                });
            };
            if length < EVENT_HEADER {
                return Err(Malformed::Record { at, length });
            }
            let kind = u32::from_ne_bytes(field::<EVENT_TYPE_AT, 4, EVENT_HEADER>(header));
            if kind == FLIP_COMPLETE {
                let flip: &[u8; VBLANK_EVENT] = event
                    .first_chunk()
                    .ok_or(Malformed::Record { at, length })?;
                let seconds = u32::from_ne_bytes(field::<SECONDS_AT, 4, VBLANK_EVENT>(flip));
                let microseconds =
                    u32::from_ne_bytes(field::<MICROSECONDS_AT, 4, VBLANK_EVENT>(flip));
                flips.push(Self {
                    // A `__u32` of seconds in microseconds, and a `__u32`
                    // beside it, are far within an `i64`: neither step
                    // saturates.
                    time_us: i64::from(seconds)
                        .saturating_mul(1_000_000)
                        .saturating_add(i64::from(microseconds)),
                    sequence: u32::from_ne_bytes(field::<SEQUENCE_AT, 4, VBLANK_EVENT>(flip)),
                    number: u64::from_ne_bytes(field::<USER_DATA_AT, 8, VBLANK_EVENT>(flip)),
                });
            }
            rest = after;
        }
        Ok(flips)
    }

    /// The page flips `card` completed since it was last read: one read of
    /// all the events the kernel queued. None, where the device does not
    /// wait and nothing is queued.
    ///
    /// # Errors
    ///
    /// What the kernel answered ([`Unreadable::Kernel`]), and
    /// [`Flip::read`]'s ([`Unreadable::Malformed`]).
    pub fn read_from(card: impl AsFd) -> Result<Vec<Self>, Unreadable> {
        let mut bytes = [0_u8; EVENT_SPACE];
        match raw::io::read(card.as_fd(), &mut bytes) {
            // The read answers no more than the buffer's length (SC-3).
            Ok(length) => Ok(Self::read(bytes.get(..length).unwrap_or_default())?),
            Err(Errno::AGAIN) => Ok(Vec::new()),
            Err(error) => Err(Unreadable::Kernel(error)),
        }
    }
}

/// A `__u32` the kernel wrote -- a count, an event's length -- as a
/// `usize`: whole on every target whose `usize` has 32 bits at the least,
/// which the assertion below holds at compile time.
fn widened(value: u32) -> usize {
    value as usize
}

const _: () = assert!(usize::BITS >= u32::BITS, "a __u32 is a usize whole");

/// `DRM_IOCTL_MODE_GETRESOURCES`: the device's CRTCs and connectors.
///
/// # Errors
///
/// What the kernel answered -- [`Errno::NOTTY`] for a file that is no DRM
/// device, [`Errno::OPNOTSUPP`] for one without mode setting -- and
/// [`Errno::AGAIN`] where the lists kept growing.
pub fn get_resources(card: impl AsFd) -> Result<Resources, Errno> {
    let card = card.as_fd();
    resources(|answer, crtcs, connectors| raw::drm::get_resources(card, answer, crtcs, connectors))
}

/// The lists `ask` writes, and counts in its answer: asked with the room
/// the last answer said, until both fit, at most [`ATTEMPTS`] times.
fn resources(
    mut ask: impl FnMut(&mut raw::drm::CardResources, &mut [u32], &mut [u32]) -> Result<(), Errno>,
) -> Result<Resources, Errno> {
    let (mut crtcs, mut connectors) = (Vec::new(), Vec::new());
    for _ in 0..ATTEMPTS {
        let mut answer = raw::drm::CardResources::default();
        ask(&mut answer, &mut crtcs, &mut connectors)?;
        let crtc_count = widened(answer.count_crtcs);
        let connector_count = widened(answer.count_connectors);
        if crtc_count <= crtcs.len() && connector_count <= connectors.len() {
            crtcs.truncate(crtc_count);
            connectors.truncate(connector_count);
            return Ok(Resources {
                crtcs: crtcs.into_iter().map(CrtcId).collect(),
                connectors: connectors.into_iter().map(ConnectorId).collect(),
            });
        }
        crtcs.resize(crtc_count, 0);
        connectors.resize(connector_count, 0);
    }
    Err(Errno::AGAIN)
}

/// `DRM_IOCTL_MODE_GETCONNECTOR`: `connector`, probed first where the
/// caller is DRM's master.
///
/// # Errors
///
/// What the kernel answered -- [`Errno::NOENT`] for no connector of that
/// ID -- and [`Errno::AGAIN`] where its lists kept growing.
pub fn get_connector(card: impl AsFd, connector: ConnectorId) -> Result<Connector, Errno> {
    let card = card.as_fd();
    connector_of(|answer, modes, encoders| {
        raw::drm::get_connector(card, connector.0, answer, modes, encoders)
    })
}

/// The connector `ask` describes: asked with no room first, so that the
/// kernel probes it, then with the room the last answer said -- for one
/// mode at the least, so that it is probed once -- until both lists fit,
/// at most [`ATTEMPTS`] times. The kernel writes a list only where its room
/// holds the whole of it.
fn connector_of(
    mut ask: impl FnMut(
        &mut raw::drm::GetConnector,
        &mut [raw::drm::ModeInfo],
        &mut [u32],
    ) -> Result<(), Errno>,
) -> Result<Connector, Errno> {
    let (mut modes, mut encoders) = (Vec::new(), Vec::new());
    for _ in 0..ATTEMPTS {
        let mut answer = raw::drm::GetConnector::default();
        ask(&mut answer, &mut modes, &mut encoders)?;
        let mode_count = widened(answer.count_modes);
        let encoder_count = widened(answer.count_encoders);
        if mode_count <= modes.len() && encoder_count <= encoders.len() {
            modes.truncate(mode_count);
            encoders.truncate(encoder_count);
            return Ok(Connector {
                kind: ConnectorKind::of(answer.connector_type),
                number: answer.connector_type_id,
                connected: answer.connection == CONNECTED,
                size_millimetres: (answer.mm_width, answer.mm_height),
                modes: modes.into_iter().map(Mode).collect(),
                encoders: encoders.into_iter().map(EncoderId).collect(),
            });
        }
        // Room for a mode at the least from the second asking on: no room
        // is what makes the kernel probe, and the first asking did.
        modes.resize(mode_count.max(1), raw::drm::ModeInfo::default());
        encoders.resize(encoder_count, 0);
    }
    Err(Errno::AGAIN)
}

/// `DRM_IOCTL_MODE_GETENCODER`: `encoder`.
///
/// # Errors
///
/// What the kernel answered: [`Errno::NOENT`] for no encoder of that ID.
pub fn get_encoder(card: impl AsFd, encoder: EncoderId) -> Result<Encoder, Errno> {
    let card = card.as_fd();
    encoder_of(encoder, |request| raw::drm::get_encoder(card, request))
}

/// The encoder `encoder` as `ask` answers for it: the CRTCs it can
/// drive.
fn encoder_of(
    encoder: EncoderId,
    ask: impl FnOnce(&mut raw::drm::GetEncoder) -> Result<(), Errno>,
) -> Result<Encoder, Errno> {
    let mut request = raw::drm::GetEncoder {
        encoder_id: encoder.0,
        ..raw::drm::GetEncoder::default()
    };
    ask(&mut request)?;
    Ok(Encoder {
        possible_crtcs: CrtcMask(request.possible_crtcs),
    })
}

/// `DRM_IOCTL_MODE_ADDFB2`: a framebuffer of `buffer`, of its own format,
/// with no modifier -- the buffer object's own layout, as it was allocated.
///
/// # Errors
///
/// What the kernel answered: [`Errno::NOENT`] for a handle that is no
/// buffer object of this open of the device, [`Errno::INVAL`] for a handle
/// of 0 or a format it does not know, or one its driver cannot scan out.
pub fn add_framebuffer(card: impl AsFd, buffer: &Buffer) -> Result<FramebufferId, Errno> {
    let card = card.as_fd();
    framebuffer_of(buffer, |request| raw::drm::add_framebuffer(card, request))
}

/// `DRM_IOCTL_MODE_ADDFB2` of a buffer of planes: a framebuffer of
/// `buffer`, its planes and their layout's modifier named
/// (`DRM_MODE_FB_MODIFIERS`), or with none where its modifier is
/// [`IMPLICIT_MODIFIER`] -- the layout its driver knows by the buffer, as
/// [`add_framebuffer`]'s.
///
/// # Errors
///
/// [`Errno::INVAL`] for no plane or more than four, made no request of;
/// what the kernel answered otherwise: [`Errno::INVAL`] for a format, a
/// modifier or a layout the device cannot scan out, [`Errno::NOENT`] for
/// a handle of no buffer object of this open.
pub fn add_planar_framebuffer(
    card: impl AsFd,
    buffer: &PlanarBuffer,
) -> Result<FramebufferId, Errno> {
    let card = card.as_fd();
    planar_framebuffer_of(buffer, |request| raw::drm::add_framebuffer(card, request))
}

/// The framebuffer of the planes of `buffer` that `ask` makes: each
/// plane's handle, pitch and offset in its place, the modifier of each
/// where it names one; its ID as the kernel says it.
fn planar_framebuffer_of(
    buffer: &PlanarBuffer,
    ask: impl FnOnce(&mut raw::drm::FramebufferCommand) -> Result<(), Errno>,
) -> Result<FramebufferId, Errno> {
    if buffer.planes.is_empty() || buffer.planes.len() > 4 {
        return Err(Errno::INVAL);
    }
    let named = buffer.modifier != IMPLICIT_MODIFIER;
    let mut request = raw::drm::FramebufferCommand {
        width: buffer.width,
        height: buffer.height,
        pixel_format: buffer.format,
        flags: if named { FB_MODIFIERS } else { 0 },
        ..raw::drm::FramebufferCommand::default()
    };
    let places = request
        .handles
        .iter_mut()
        .zip(&mut request.pitches)
        .zip(&mut request.offsets)
        .zip(&mut request.modifier);
    for (plane, (((handle, pitch), offset), modifier)) in buffer.planes.iter().zip(places) {
        *handle = plane.handle;
        *pitch = plane.pitch;
        *offset = plane.offset;
        if named {
            *modifier = buffer.modifier;
        }
    }
    ask(&mut request)?;
    Ok(FramebufferId(request.fb_id))
}

/// The framebuffer of `buffer` that `ask` makes: one plane, at offset 0,
/// no flags and so no modifier; its ID as the kernel says it.
fn framebuffer_of(
    buffer: &Buffer,
    ask: impl FnOnce(&mut raw::drm::FramebufferCommand) -> Result<(), Errno>,
) -> Result<FramebufferId, Errno> {
    let mut request = raw::drm::FramebufferCommand {
        width: buffer.width,
        height: buffer.height,
        pixel_format: buffer.format,
        handles: [buffer.handle, 0, 0, 0],
        pitches: [buffer.pitch, 0, 0, 0],
        ..raw::drm::FramebufferCommand::default()
    };
    ask(&mut request)?;
    Ok(FramebufferId(request.fb_id))
}

/// `DRM_IOCTL_MODE_RMFB`: `framebuffer` removed; a plane that shows it is
/// turned off, and its CRTC with it only where the driver refuses the CRTC
/// on without that plane (`drm_framebuffer_remove`).
///
/// # Errors
///
/// What the kernel answered: [`Errno::NOENT`] for no framebuffer of that
/// ID made on this open of the device.
pub fn remove_framebuffer(card: impl AsFd, framebuffer: FramebufferId) -> Result<(), Errno> {
    raw::drm::remove_framebuffer(card.as_fd(), framebuffer.0)
}

/// `DRM_IOCTL_MODE_CLOSEFB` (Linux 6.8): `framebuffer` given up by this
/// open of the device but left where it is shown. A CRTC that shows it goes
/// on showing it after this open is closed, until DRM's next master shows
/// another; it is no framebuffer of this open's any more, so removing or
/// closing it again is refused. It stays readable to the next master
/// (`DRM_IOCTL_MODE_GETFB2`): only a frame that shows nobody's content may
/// be left so -- the handover frame of decision 0269.
///
/// # Errors
///
/// What the kernel answered: [`Errno::NOENT`] for no framebuffer of that
/// ID made on this open of the device; [`Errno::INVAL`] from a kernel
/// before 6.8, which has no such request.
pub fn close_framebuffer(card: impl AsFd, framebuffer: FramebufferId) -> Result<(), Errno> {
    raw::drm::close_framebuffer(card.as_fd(), framebuffer.0)
}

/// A capability of a DRM device, as [`get_capability`] asks it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Capability {
    /// `DRM_CAP_CURSOR_WIDTH`: the width, in pixels, of the buffers the
    /// device's cursor planes take -- the size Mutter's and wlroots's cursor
    /// buffers are made at; 64 where the driver names none.
    CursorWidth,
    /// `DRM_CAP_CURSOR_HEIGHT`: their height, as [`Capability::CursorWidth`].
    CursorHeight,
}

impl Capability {
    /// The number `drm.h` defines it as.
    const fn number(self) -> u64 {
        match self {
            Self::CursorWidth => 0x8,
            Self::CursorHeight => 0x9,
        }
    }
}

/// `DRM_IOCTL_GET_CAP`: the value of the device's `capability`.
///
/// # Errors
///
/// What the kernel answered: [`Errno::INVAL`] for a capability it does not
/// know.
pub fn get_capability(card: impl AsFd, capability: Capability) -> Result<u64, Errno> {
    let card = card.as_fd();
    capability_of(capability, |request| raw::drm::get_cap(card, request))
}

/// The value `ask` answers of `capability`: the request made of it, and the
/// value the kernel wrote into it.
fn capability_of(
    capability: Capability,
    ask: impl FnOnce(&mut raw::drm::GetCap) -> Result<(), Errno>,
) -> Result<u64, Errno> {
    let mut request = raw::drm::GetCap {
        capability: capability.number(),
        value: 0,
    };
    ask(&mut request)?;
    Ok(request.value)
}

/// A CRTC's most recent vertical blank, as [`crtc_sequence`] answers it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Blank {
    /// Its number, counted by the kernel for the CRTC.
    pub sequence: u64,
    /// When its first pixel went out -- the end of the blank, which is
    /// when a page flip's event says its frame was shown --, in
    /// nanoseconds of `CLOCK_MONOTONIC`.
    pub time_ns: i64,
    /// Whether the CRTC drives its monitor.
    pub active: bool,
}

/// `DRM_IOCTL_CRTC_GET_SEQUENCE`: the most recent vertical blank of
/// `crtc`, which a commit is timed by: the next ones follow it every
/// refresh. The kernel turns the CRTC's blank interrupts on for the asking
/// where they were off, and reads the blank from the hardware.
///
/// # Errors
///
/// What the kernel answered: [`Errno::INVAL`] for no CRTC of that ID, or a
/// driver that counts no blanks; [`Errno::OPNOTSUPP`] for a device without
/// mode setting.
pub fn crtc_sequence(card: impl AsFd, crtc: CrtcId) -> Result<Blank, Errno> {
    let card = card.as_fd();
    blank_of(crtc, |request| raw::drm::crtc_get_sequence(card, request))
}

/// The blank `ask` answers of `crtc`: the request made of it, and what the
/// kernel wrote into it.
fn blank_of(
    crtc: CrtcId,
    ask: impl FnOnce(&mut raw::drm::CrtcGetSequence) -> Result<(), Errno>,
) -> Result<Blank, Errno> {
    let mut request = raw::drm::CrtcGetSequence {
        crtc_id: crtc.0,
        ..raw::drm::CrtcGetSequence::default()
    };
    ask(&mut request)?;
    Ok(Blank {
        sequence: request.sequence,
        time_ns: request.sequence_ns,
        active: request.active != 0,
    })
}

#[cfg(test)]
mod tests;
