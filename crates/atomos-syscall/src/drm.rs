// SPDX-License-Identifier: Apache-2.0
//
// atomos's own, written from the kernel's UAPI headers `drm/drm.h` and
// `drm/drm_mode.h` and its documentation of them (Linux 6.12), in place of
// the drm crate (decision 0157).

//! Kernel mode setting through a DRM device's card node: the device's CRTCs
//! and connectors, a connector's modes and encoders, framebuffers made of
//! buffer objects, a mode set, page flips, and the events that say a flip
//! completed -- the legacy KMS interface, as the compositor's one monitor
//! uses it.
//!
//! Each function is named for the request it makes, as the kernel's
//! `DRM_IOCTL_MODE_*` names it. The device is a card node the caller opened
//! (logind's, for a session); the requests that change what is shown --
//! [`set_crtc`] and [`page_flip`] -- need DRM's master on it, and the
//! kernel refuses them with [`Errno::ACCESS`] without.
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
//! [`set_crtc`] and [`page_flip`] are made again where a signal interrupted
//! them: Linux 6.12 takes their mode-setting locks interruptibly
//! (`DRM_MODESET_ACQUIRE_INTERRUPTIBLE`), and answers `EINTR` before
//! anything changed. None of the other five requests waits interruptibly
//! there -- `RMFB` removes a framebuffer shown in a worker of its own for
//! that reason -- so none of them is made again. `EAGAIN`, which libdrm's
//! `drmIoctl` makes again too, none of the seven answers, and making it
//! again would spin.

use std::os::fd::{AsFd, AsRawFd as _, RawFd};

use atomos_syscall_process::Errno;

use crate::{io, raw};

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

/// `DRM_EVENT_FLIP_COMPLETE`: the event of a page flip asked with
/// `DRM_MODE_PAGE_FLIP_EVENT`.
const FLIP_COMPLETE: u32 = 0x02;

/// `struct drm_event`'s size: every event's header, its type and length.
const EVENT_HEADER: usize = 8;

/// `struct drm_event_vblank`'s size: a flip's event.
const VBLANK_EVENT: usize = 32;

/// The bytes of events the kernel queues for one open of a device at most
/// (`drm_file.event_space`): one read of this many takes them all.
const EVENT_SPACE: usize = 4096;

/// A CRTC: what scans a framebuffer out in a mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CrtcId(u32);

/// A connector: where a display is plugged in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ConnectorId(u32);

/// An encoder: what turns a CRTC's pixels into a connector's signal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct EncoderId(u32);

/// A framebuffer: a buffer object as a CRTC scans it out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FramebufferId(u32);

/// A device's CRTCs and connectors, in the kernel's order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resources {
    crtcs: Vec<CrtcId>,
    connectors: Vec<ConnectorId>,
}

impl Resources {
    /// The connectors.
    #[must_use]
    pub fn connectors(&self) -> &[ConnectorId] {
        &self.connectors
    }

    /// The CRTCs `encoder` can drive: those its `possible_crtcs` mask names,
    /// bit `n` for the `n`th CRTC of the device's list.
    pub fn possible_crtcs(&self, encoder: &Encoder) -> impl Iterator<Item = CrtcId> + '_ {
        let mask = encoder.possible_crtcs;
        self.crtcs
            .iter()
            .zip(0..u32::BITS)
            .filter(move |&(_, bit)| mask & (1 << bit) != 0)
            .map(|(&crtc, _)| crtc)
    }
}

/// A connector: whether a display is on it, its modes, and the encoders
/// that can drive it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Connector {
    connected: bool,
    modes: Vec<Mode>,
    encoders: Vec<EncoderId>,
}

impl Connector {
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
/// one value [`set_crtc`] takes, so that the mode set is always one the
/// kernel gave.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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

/// An encoder: the CRTC it drives, and those it can.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Encoder {
    crtc: Option<CrtcId>,
    possible_crtcs: u32,
}

impl Encoder {
    /// The CRTC it drives now, if any.
    #[must_use]
    pub fn crtc(&self) -> Option<CrtcId> {
        self.crtc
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

/// A page flip the kernel completed: a `DRM_EVENT_FLIP_COMPLETE` event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Flip {
    crtc: Option<CrtcId>,
    time_us: i64,
    sequence: u32,
}

impl Flip {
    /// The CRTC that flipped; `None` where the kernel did not say (before
    /// Linux 4.12).
    #[must_use]
    pub fn crtc(&self) -> Option<CrtcId> {
        self.crtc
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
    /// back to back; events of any other type are passed over.
    ///
    /// # Errors
    ///
    /// [`Errno::INVAL`] where an event is cut short, says a length shorter
    /// than its header or longer than what is left, or a flip's is shorter
    /// than its `struct drm_event_vblank`.
    pub fn read(bytes: &[u8]) -> Result<Vec<Self>, Errno> {
        let mut flips = Vec::new();
        let mut rest = bytes;
        while let Some(header) = rest.first_chunk::<EVENT_HEADER>() {
            let length = widened(word(header, 4));
            if length < EVENT_HEADER || length > rest.len() {
                return Err(Errno::INVAL);
            }
            let (event, after) = rest.split_at(length);
            if word(header, 0) == FLIP_COMPLETE {
                let flip: &[u8; VBLANK_EVENT] = event.first_chunk().ok_or(Errno::INVAL)?;
                let crtc = word(flip, 28);
                flips.push(Self {
                    crtc: (crtc != 0).then_some(CrtcId(crtc)),
                    time_us: i64::from(word(flip, 16)) * 1_000_000 + i64::from(word(flip, 20)),
                    sequence: word(flip, 24),
                });
            }
            rest = after;
        }
        if rest.is_empty() {
            Ok(flips)
        } else {
            Err(Errno::INVAL)
        }
    }

    /// The page flips `card` completed since it was last read: one read of
    /// all the events the kernel queued. None, where the device does not
    /// wait and nothing is queued.
    ///
    /// # Errors
    ///
    /// What the kernel answered, and [`Flip::read`]'s.
    pub fn read_from(card: impl AsFd) -> Result<Vec<Self>, Errno> {
        let mut bytes = [0_u8; EVENT_SPACE];
        match raw::io::read(card.as_fd(), &mut bytes) {
            Ok(length) => Self::read(&bytes[..length]),
            Err(Errno::AGAIN) => Ok(Vec::new()),
            Err(error) => Err(error),
        }
    }
}

/// The `__u32` at `at` of a kernel structure's bytes, in the machine's
/// order.
fn word<const N: usize>(bytes: &[u8; N], at: usize) -> u32 {
    u32::from_ne_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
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
                connected: answer.connection == CONNECTED,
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

/// The encoder `encoder` as `ask` answers for it: the CRTC it drives, none
/// for the kernel's 0.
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
        crtc: (request.crtc_id != 0).then_some(CrtcId(request.crtc_id)),
        possible_crtcs: request.possible_crtcs,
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

/// `DRM_IOCTL_MODE_RMFB`: `framebuffer` removed; a CRTC that shows it is
/// turned off.
///
/// # Errors
///
/// What the kernel answered: [`Errno::NOENT`] for no framebuffer of that
/// ID made on this open of the device.
pub fn remove_framebuffer(card: impl AsFd, framebuffer: FramebufferId) -> Result<(), Errno> {
    raw::drm::remove_framebuffer(card.as_fd(), framebuffer.0)
}

/// `DRM_IOCTL_PRIME_FD_TO_HANDLE`: the handle, on this open of the device,
/// of the buffer object the DMA-BUF `buffer` shares -- a buffer another
/// open of the same GPU, its render node, drew into, made a framebuffer of
/// here ([`add_framebuffer`]). The handle is this open's to give back
/// with [`close_buffer`], once: the kernel counts no references to it, and
/// importing the same buffer again answers the same handle.
///
/// # Errors
///
/// What the kernel answered: [`Errno::BADF`] for a descriptor that is no
/// DMA-BUF, [`Errno::INVAL`] for one of a device this one cannot share.
pub fn import_buffer(card: impl AsFd, buffer: impl AsFd) -> Result<u32, Errno> {
    let card = card.as_fd();
    imported(buffer.as_fd().as_raw_fd(), |request| {
        raw::drm::prime_fd_to_handle(card, request)
    })
}

/// The handle `ask` imports the DMA-BUF `buffer` as: the request made of
/// it, and the handle the kernel wrote into it.
fn imported(
    buffer: RawFd,
    ask: impl FnOnce(&mut raw::drm::PrimeHandle) -> Result<(), Errno>,
) -> Result<u32, Errno> {
    let mut request = raw::drm::PrimeHandle {
        fd: buffer,
        ..raw::drm::PrimeHandle::default()
    };
    ask(&mut request)?;
    Ok(request.handle)
}

/// `DRM_IOCTL_GEM_CLOSE`: the handle [`import_buffer`] answered, given
/// back; the buffer itself lives on while anything else holds it.
///
/// # Errors
///
/// What the kernel answered: [`Errno::INVAL`] for a handle of no buffer
/// object of this open of the device.
pub fn close_buffer(card: impl AsFd, handle: u32) -> Result<(), Errno> {
    raw::drm::gem_close(card.as_fd(), handle)
}

/// `DRM_IOCTL_MODE_SETCRTC`: `crtc` shows `framebuffer` from its top left
/// corner, in `mode`, on `connectors`.
///
/// # Errors
///
/// What the kernel answered: [`Errno::ACCESS`] without DRM's master,
/// [`Errno::NOENT`] for a CRTC, framebuffer or connector of no such ID,
/// [`Errno::NOSPC`] for a framebuffer smaller than the mode, and
/// [`Errno::INVAL`] for a mode it refuses or a framebuffer the CRTC cannot
/// show.
pub fn set_crtc(
    card: impl AsFd,
    crtc: CrtcId,
    framebuffer: FramebufferId,
    connectors: &[ConnectorId],
    mode: &Mode,
) -> Result<(), Errno> {
    let card = card.as_fd();
    mode_set(
        crtc,
        framebuffer,
        connectors,
        mode,
        |crtc, framebuffer, connectors, mode| {
            raw::drm::set_crtc(card, crtc, framebuffer, connectors, mode)
        },
    )
}

/// The mode set `ask` makes, of the kernel's IDs: made again where a signal
/// interrupted it.
fn mode_set(
    crtc: CrtcId,
    framebuffer: FramebufferId,
    connectors: &[ConnectorId],
    mode: &Mode,
    mut ask: impl FnMut(u32, u32, &[u32], &raw::drm::ModeInfo) -> Result<(), Errno>,
) -> Result<(), Errno> {
    let connectors: Vec<u32> = connectors.iter().map(|connector| connector.0).collect();
    io::retry_on_intr(|| ask(crtc.0, framebuffer.0, &connectors, &mode.0))
}

/// `DRM_IOCTL_MODE_PAGE_FLIP` with `DRM_MODE_PAGE_FLIP_EVENT`: `crtc`
/// shows `framebuffer` from its next vertical blank on, and the kernel says
/// when it did as a [`Flip`] read from the device.
///
/// # Errors
///
/// What the kernel answered: [`Errno::ACCESS`] without DRM's master,
/// [`Errno::NOENT`] for a CRTC or framebuffer of no such ID,
/// [`Errno::BUSY`] while a flip of the CRTC is still waiting or where it
/// shows no framebuffer, [`Errno::NOSPC`] for a framebuffer smaller than
/// its mode, and [`Errno::INVAL`] for one of another format than the one
/// shown.
pub fn page_flip(card: impl AsFd, crtc: CrtcId, framebuffer: FramebufferId) -> Result<(), Errno> {
    let card = card.as_fd();
    flip(crtc, framebuffer, |crtc, framebuffer| {
        raw::drm::page_flip(card, crtc, framebuffer)
    })
}

/// The flip `ask` asks for, of the kernel's IDs: asked again where a signal
/// interrupted it.
fn flip(
    crtc: CrtcId,
    framebuffer: FramebufferId,
    mut ask: impl FnMut(u32, u32) -> Result<(), Errno>,
) -> Result<(), Errno> {
    io::retry_on_intr(|| ask(crtc.0, framebuffer.0))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs::File;
    use std::mem::{offset_of, size_of, size_of_val};
    use std::os::unix::net::UnixStream;

    use atomos_syscall_process::Errno;
    use proptest::prelude::{any, prop, proptest};

    use super::{
        ATTEMPTS, Buffer, ConnectorId, CrtcId, EVENT_HEADER, Encoder, EncoderId, FLIP_COMPLETE,
        Flip, FramebufferId, Mode, Resources, VBLANK_EVENT, connector_of, encoder_of, flip,
        framebuffer_of, mode_set, resources,
    };
    use crate::raw::drm::{
        ADD_FRAMEBUFFER, CREATE_DUMB, CardResources, CreateDumb, CrtcPageFlip, DESTROY_DUMB,
        DestroyDumb, FramebufferCommand, GEM_CLOSE, GET_CONNECTOR, GET_ENCODER, GET_RESOURCES,
        GemClose, GetConnector, GetEncoder, ModeInfo, PAGE_FLIP, PAGE_FLIP_EVENT,
        PRIME_FD_TO_HANDLE, PrimeHandle, REMOVE_FRAMEBUFFER, SET_CRTC, SetCrtc, read_write, write,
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
            ADD_FRAMEBUFFER, BTreeMap, CREATE_DUMB, CardResources, CreateDumb, CrtcPageFlip,
            DESTROY_DUMB, DestroyDumb, EVENT_HEADER, EVENTS_HEADER, FLIP_COMPLETE,
            FramebufferCommand, GEM_CLOSE, GET_CONNECTOR, GET_ENCODER, GET_RESOURCES, GemClose,
            GetConnector, GetEncoder, HEADER, ModeInfo, PAGE_FLIP, PAGE_FLIP_EVENT,
            PRIME_FD_TO_HANDLE, PrimeHandle, REMOVE_FRAMEBUFFER, SET_CRTC, SetCrtc, VBLANK_EVENT,
            defined, holds, layout, offset_of, read_write, size_of, size_of_val, uncommented,
            write,
        };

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
        fn a_mode_set_is_laid_out_as_the_kernel_s_header_lays_it_out() {
            let ours = fields!(SetCrtc {
                "set_connectors_ptr": set_connectors_ptr,
                "count_connectors": count_connectors,
                "crtc_id": crtc_id,
                "fb_id": fb_id,
                "x": x,
                "y": y,
                "gamma_size": gamma_size,
                "mode_valid": mode_valid,
                "mode": mode,
            });
            let header = uncommented(HEADER);
            holds(&header, "drm_mode_crtc", &ours, size_of::<SetCrtc>());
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
        fn a_page_flip_is_laid_out_as_the_kernel_s_header_lays_it_out() {
            let ours = fields!(CrtcPageFlip {
                "crtc_id": crtc_id,
                "fb_id": fb_id,
                "flags": flags,
                "reserved": reserved,
                "user_data": user_data,
            });
            let header = uncommented(HEADER);
            holds(
                &header,
                "drm_mode_crtc_page_flip",
                &ours,
                size_of::<CrtcPageFlip>(),
            );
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
        fn a_shared_buffer_and_its_handle_are_laid_out_as_the_kernel_s_header_lays_them_out() {
            let header = uncommented(EVENTS_HEADER);
            let ours = fields!(PrimeHandle {
                "handle": handle,
                "flags": flags,
                "fd": fd,
            });
            holds(&header, "drm_prime_handle", &ours, size_of::<PrimeHandle>());
            let ours = fields!(GemClose {
                "handle": handle,
                "pad": pad,
            });
            holds(&header, "drm_gem_close", &ours, size_of::<GemClose>());
        }

        #[test]
        fn the_requests_of_drm_h_are_the_numbers_it_defines() {
            let header = uncommented(EVENTS_HEADER);
            assert_eq!(
                defined(&header, "DRM_IOCTL_PRIME_FD_TO_HANDLE").trim(),
                "DRM_IOWR(0x2e, struct drm_prime_handle)"
            );
            let size = layout(&header, "drm_prime_handle").1;
            assert_eq!(
                PRIME_FD_TO_HANDLE,
                (3 << 30) | ((size as u64) << 16) | (0x64 << 8) | 0x2e
            );
            // `DRM_IOW`: the kernel only reads it.
            assert_eq!(
                defined(&header, "DRM_IOCTL_GEM_CLOSE").trim(),
                "DRM_IOW (0x09, struct drm_gem_close)"
            );
            let size = layout(&header, "drm_gem_close").1;
            let theirs = (1 << 30) | ((size as u64) << 16) | (0x64 << 8) | 0x09;
            assert_eq!(GEM_CLOSE, theirs);
            assert_eq!(write(0x09, size), theirs, "made at run time");
        }

        #[test]
        fn every_request_is_the_number_the_kernel_s_header_defines() {
            let header = uncommented(EVENTS_HEADER);
            let structures = uncommented(HEADER);
            // `_IOWR(DRM_IOCTL_BASE, nr, type)`: read and write, the size,
            // the type 'd', the number.
            assert_eq!(defined(&header, "DRM_IOCTL_BASE"), "'d'");
            let requests = [
                ("DRM_IOCTL_MODE_GETRESOURCES", GET_RESOURCES),
                ("DRM_IOCTL_MODE_SETCRTC", SET_CRTC),
                ("DRM_IOCTL_MODE_GETENCODER", GET_ENCODER),
                ("DRM_IOCTL_MODE_GETCONNECTOR", GET_CONNECTOR),
                ("DRM_IOCTL_MODE_RMFB", REMOVE_FRAMEBUFFER),
                ("DRM_IOCTL_MODE_PAGE_FLIP", PAGE_FLIP),
                ("DRM_IOCTL_MODE_ADDFB2", ADD_FRAMEBUFFER),
                ("DRM_IOCTL_MODE_CREATE_DUMB", CREATE_DUMB),
                ("DRM_IOCTL_MODE_DESTROY_DUMB", DESTROY_DUMB),
            ];
            for (name, ours) in requests {
                let (number, kind) = defined(&header, name)
                    .strip_prefix("DRM_IOWR(")
                    .and_then(|rest| rest.strip_suffix(')'))
                    .and_then(|rest| rest.split_once(','))
                    .unwrap_or_else(|| panic!("{name} is no DRM_IOWR"));
                let number = u64::from_str_radix(number.trim().trim_start_matches("0x"), 16)
                    .expect("a number in hexadecimal");
                let size = match kind.trim() {
                    "unsigned int" => 4,
                    structure => {
                        let structure = structure.strip_prefix("struct ").expect("a structure");
                        super::layout(&structures, structure).1
                    }
                };
                let theirs = (3 << 30) | ((size as u64) << 16) | (0x64 << 8) | number;
                assert_eq!(ours, theirs, "{name}");
                assert_eq!(read_write(number, size), theirs, "{name}, made at run time");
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
            assert_eq!(defined(&events, "DRM_EVENT_FLIP_COMPLETE"), "0x02");
            assert_eq!(FLIP_COMPLETE, 0x02);
            assert_eq!(PAGE_FLIP_EVENT, 0x01);
        }

        #[test]
        fn the_events_are_read_at_the_kernel_s_offsets() {
            // `Flip::read` reads `struct drm_event` and `struct
            // drm_event_vblank` by their offsets: the type at 0, the length
            // at 4, the seconds at 16, the microseconds at 20 and the CRTC
            // at 28, of 32 bytes.
            let events = uncommented(EVENTS_HEADER);
            let offsets = |name| {
                let (fields, size, _) = layout(&events, name);
                let offsets = fields.into_iter().map(|(field, offset, _)| (field, offset));
                (offsets.collect::<BTreeMap<_, _>>(), size)
            };
            let (header, size) = offsets("drm_event");
            assert_eq!(
                (header["type"], header["length"], size),
                (0, 4, EVENT_HEADER)
            );
            let (flip, size) = offsets("drm_event_vblank");
            assert_eq!(
                (
                    flip["base"],
                    flip["tv_sec"],
                    flip["tv_usec"],
                    flip["crtc_id"],
                    size
                ),
                (0, 16, 20, 28, VBLANK_EVENT)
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
            ATTEMPTS, Buffer, CardResources, ConnectorId, CrtcId, Device, EncoderId, Errno,
            FramebufferCommand, FramebufferId, GetConnector, GetEncoder, Mode, ModeInfo,
            connector_of, encoder_of, flip, framebuffer_of, mode, mode_set, resources,
        };

        /// The device's resources as `drm_mode_getresources` answers.
        fn asked(
            device: &mut Device<u32>,
        ) -> impl FnMut(&mut CardResources, &mut [u32], &mut [u32]) -> Result<(), Errno> + '_
        {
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
        ) -> impl FnMut(&mut GetConnector, &mut [ModeInfo], &mut [u32]) -> Result<(), Errno> + 'a
        {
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
        fn a_mode_set_a_signal_interrupted_is_made_again_with_the_same_ids() {
            // drm_mode_setcrtc's interruptible modeset locks answer EINTR
            // before anything changed.
            let shown = mode(1920, 1080, 0, 0);
            let mut asked = Vec::new();
            let set = mode_set(
                CrtcId(33),
                FramebufferId(7),
                &[ConnectorId(40), ConnectorId(41)],
                &Mode(shown),
                |crtc, framebuffer, connectors, mode| {
                    asked.push((crtc, framebuffer, connectors.to_vec(), *mode));
                    if asked.len() == 1 {
                        Err(Errno::INTR)
                    } else {
                        Ok(())
                    }
                },
            );
            assert_eq!(set, Ok(()));
            let once = (33, 7, vec![40, 41], shown);
            assert_eq!(asked, [once.clone(), once]);
            // Any other refusal is the caller's.
            let refused = mode_set(
                CrtcId(33),
                FramebufferId(7),
                &[],
                &Mode(shown),
                |_, _, _, _| Err(Errno::NOSPC),
            );
            assert_eq!(refused, Err(Errno::NOSPC));
        }

        #[test]
        fn a_flip_a_signal_interrupted_is_asked_again_with_the_same_ids() {
            let mut asked = Vec::new();
            let flipped = flip(CrtcId(33), FramebufferId(8), |crtc, framebuffer| {
                asked.push((crtc, framebuffer));
                if asked.len() == 1 {
                    Err(Errno::INTR)
                } else {
                    Ok(())
                }
            });
            assert_eq!(flipped, Ok(()));
            assert_eq!(asked, [(33, 8), (33, 8)]);
            assert_eq!(
                flip(CrtcId(33), FramebufferId(8), |_, _| Err(Errno::BUSY)),
                Err(Errno::BUSY)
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
        fn an_encoder_is_asked_by_its_id_and_drives_the_crtc_the_kernel_says() {
            let mut asked = Vec::new();
            let driving = encoder_of(EncoderId(50), |request: &mut GetEncoder| {
                asked.push(request.encoder_id);
                request.crtc_id = 33;
                request.possible_crtcs = 0b11;
                Ok(())
            })
            .expect("the encoder");
            assert_eq!(driving.crtc(), Some(CrtcId(33)));
            assert_eq!(driving.possible_crtcs, 0b11);
            // The kernel's 0 is no CRTC.
            let idle = encoder_of(EncoderId(51), |request: &mut GetEncoder| {
                asked.push(request.encoder_id);
                request.possible_crtcs = 0b10;
                Ok(())
            })
            .expect("the encoder");
            assert_eq!(idle.crtc(), None);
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
    }

    mod values {
        use super::{CrtcId, Encoder, Mode, ModeInfo, Resources, mode};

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
            let resources = Resources {
                crtcs: crtcs.clone(),
                connectors: Vec::new(),
            };
            let encoder = Encoder {
                crtc: None,
                possible_crtcs: 0b1010 | (1 << 31),
            };
            let possible: Vec<CrtcId> = resources.possible_crtcs(&encoder).collect();
            // Bit n is the nth CRTC; none past the 32nd is any mask's.
            assert_eq!(possible, [crtcs[1], crtcs[3], crtcs[31]]);
            let none = Encoder {
                crtc: Some(crtcs[0]),
                possible_crtcs: 0,
            };
            assert_eq!(resources.possible_crtcs(&none).count(), 0);
            assert_eq!(none.crtc(), Some(crtcs[0]));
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
        use super::{CrtcId, Errno, FLIP_COMPLETE, Flip, event};

        #[test]
        fn a_flip_s_event_says_its_crtc_its_time_and_its_sequence() {
            let mut bytes = event(FLIP_COMPLETE, 32, 12, 345_678, 61);
            bytes[24..28].copy_from_slice(&0x0102_0304_u32.to_ne_bytes());
            let flips = Flip::read(&bytes).expect("a flip");
            assert_eq!(flips.len(), 1);
            assert_eq!(flips[0].crtc(), Some(CrtcId(61)));
            assert_eq!(flips[0].time_us(), 12_345_678);
            assert_eq!(flips[0].sequence(), 0x0102_0304);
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
            let read: Vec<(Option<CrtcId>, i64)> = flips
                .iter()
                .map(|flip| (flip.crtc(), flip.time_us()))
                .collect();
            assert_eq!(read, [(None, 2_000_000), (Some(CrtcId(62)), 5_000_006)]);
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

        #[test]
        fn an_event_cut_short_or_of_a_length_that_is_none_is_refused() {
            let whole = event(FLIP_COMPLETE, 32, 1, 0, 61);
            for (bytes, what) in [
                (whole[..5].to_vec(), "a header cut short"),
                (whole[..31].to_vec(), "a flip cut short"),
                (
                    event(FLIP_COMPLETE, 24, 1, 0, 61),
                    "a flip shorter than its event",
                ),
                (
                    [whole.clone(), whole[..3].to_vec()].concat(),
                    "bytes after the last",
                ),
            ] {
                assert_eq!(Flip::read(&bytes), Err(Errno::INVAL), "{what}");
            }
            // A length shorter than the header that says it -- zero among
            // them, which would never move on.
            for length in [0_u32, 4, 7] {
                let mut short = event(0x01, 32, 0, 0, 0);
                short[4..8].copy_from_slice(&length.to_ne_bytes());
                assert_eq!(Flip::read(&short), Err(Errno::INVAL), "{length}");
            }
        }
    }

    proptest! {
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
                    expected.push((
                        (crtc != 0).then_some(CrtcId(crtc)),
                        i64::from(seconds) * 1_000_000 + i64::from(microseconds),
                    ));
                }
            }
            let read: Vec<(Option<CrtcId>, i64)> = Flip::read(&bytes)
                .expect("events the kernel's shape")
                .iter()
                .map(|flip| (flip.crtc(), flip.time_us()))
                .collect();
            assert_eq!(read, expected);
        }
    }

    mod calls {
        use std::io::Write as _;

        use super::{
            Buffer, ConnectorId, CrtcId, EncoderId, Errno, FLIP_COMPLETE, File, Flip,
            FramebufferId, Mode, UnixStream, event, mode,
        };
        use crate::drm::{
            add_framebuffer, close_buffer, get_connector, get_encoder, get_resources,
            import_buffer, imported, page_flip, remove_framebuffer, set_crtc,
        };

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
            assert_eq!(
                remove_framebuffer(&null, FramebufferId(1)).err(),
                not_a_device
            );
            let mode = Mode(mode(64, 64, 0, 0));
            assert_eq!(
                set_crtc(&null, CrtcId(1), FramebufferId(1), &[ConnectorId(1)], &mode).err(),
                not_a_device
            );
            assert_eq!(
                page_flip(&null, CrtcId(1), FramebufferId(1)).err(),
                not_a_device
            );
            assert_eq!(import_buffer(&null, &null).err(), not_a_device);
            assert_eq!(close_buffer(&null, 1).err(), not_a_device);
        }

        #[test]
        fn a_buffer_shared_is_asked_for_by_its_descriptor_and_answered_by_its_handle() {
            let answered = imported(7, |request| {
                assert_eq!((request.fd, request.handle, request.flags), (7, 0, 0));
                request.handle = 42;
                Ok(())
            });
            assert_eq!(answered, Ok(42));
            assert_eq!(imported(7, |_| Err(Errno::BADF)), Err(Errno::BADF));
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
            assert_eq!(Flip::read_from(&written), Err(Errno::BADF));
        }
    }

    /// The requests made of a vkms card, the kernel's virtual KMS driver:
    /// a mode set, page flips and their events, and what the kernel
    /// refuses. They run where the vkms driver is loaded and nothing else
    /// holds DRM's master of its card -- a guest, never a build machine --
    /// with the `kms` feature, as measurement 0143 records (decision 0157).
    #[cfg(feature = "kms")]
    mod vkms {
        use std::fs::File;
        use std::os::fd::AsFd as _;
        use std::sync::{Mutex, PoisonError};

        use super::{Buffer, Errno, Flip, FramebufferId};
        use crate::drm::{
            ConnectorId, CrtcId, Mode, add_framebuffer, get_connector, get_encoder, get_resources,
            page_flip, remove_framebuffer, set_crtc,
        };
        use crate::event::{PollFd, PollFlags, poll};
        use crate::raw;
        use crate::time::{ClockId, Timespec, clock_gettime};

        /// The card is the tests' one at a time: the first open of it is
        /// DRM's master, and another test's at the same time would not be.
        static CARD: Mutex<()> = Mutex::new(());

        /// `DRM_FORMAT_XRGB8888`, the format every scanout plane has.
        const XRGB8888: u32 = u32::from_le_bytes(*b"XR24");

        /// The vkms device's card node, opened for reading and writing: the
        /// card of the platform device vkms registers, `vkms`, which no
        /// driver of sysfs's is bound to.
        fn card() -> File {
            let devices = std::fs::read_dir("/sys/class/drm").expect("sysfs's DRM devices");
            for device in devices {
                let name = device.expect("a DRM device").file_name();
                let name = name.to_str().expect("an ASCII name");
                if !name.starts_with("card") || name.contains('-') {
                    continue;
                }
                let device = std::fs::read_link(format!("/sys/class/drm/{name}/device"))
                    .expect("the card's device");
                if device.file_name().is_some_and(|device| device == "vkms") {
                    return File::options()
                        .read(true)
                        .write(true)
                        .open(format!("/dev/dri/{name}"))
                        .expect("the vkms card");
                }
            }
            panic!("no vkms card: the kms tests run where the vkms driver is loaded");
        }

        /// What the tests show: the connector, its preferred mode, the CRTC
        /// that drives it, and two framebuffers of that size, each with the
        /// dumb buffer it is made of.
        struct Screen {
            connector: ConnectorId,
            mode: Mode,
            crtc: CrtcId,
            framebuffers: [(u32, FramebufferId); 2],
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
            let mode = *found
                .modes()
                .iter()
                .find(|mode| mode.is_preferred())
                .expect("a preferred mode");
            let encoder = get_encoder(card, found.encoders()[0]).expect("its encoder");
            let crtc = encoder
                .crtc()
                .or_else(|| resources.possible_crtcs(&encoder).next())
                .expect("a CRTC");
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
                framebuffers: [framebuffer(), framebuffer()],
            }
        }

        /// The flips `card` says it completed since a flip was asked of the
        /// CRTC whose frame lasts `frame_us`: an event is what the test
        /// expects within a few frames, as a flip completes at the next
        /// vertical blank, which vkms's timer makes every frame. Thirty
        /// frames leave the guest's timer room under a busy host.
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
        fn a_mode_is_set_and_every_flip_is_shown_at_a_vertical_blank_its_event_says() {
            let _alone = CARD.lock().unwrap_or_else(PoisonError::into_inner);
            let card = card();
            let screen = screen(&card);
            // vkms prefers XRES_DEF by YRES_DEF.
            assert_eq!(screen.mode.size(), (1024, 768));
            let [(_, first), (_, second)] = screen.framebuffers;
            set_crtc(&card, screen.crtc, first, &[screen.connector], &screen.mode)
                .expect("the mode set");
            let frame_us = i64::from(screen.mode.htotal()) * i64::from(screen.mode.vtotal()) * 1000
                / i64::from(screen.mode.clock_khz());
            let mut times = Vec::new();
            for round in 0..8 {
                let next = if round % 2 == 0 { second } else { first };
                page_flip(&card, screen.crtc, next).expect("a flip");
                if round == 0 {
                    // A second flip while the first waits is refused.
                    assert_eq!(page_flip(&card, screen.crtc, first), Err(Errno::BUSY));
                }
                let flips = flips(&card, frame_us);
                assert_eq!(flips.len(), 1, "one event a flip");
                assert_eq!(flips[0].crtc(), Some(screen.crtc));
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
            for (handle, framebuffer) in screen.framebuffers {
                remove_framebuffer(&card, framebuffer).expect("removed");
                // A framebuffer removed is no framebuffer of the card's.
                assert_eq!(remove_framebuffer(&card, framebuffer), Err(Errno::NOENT));
                raw::drm::destroy_dumb(card.as_fd(), handle).expect("destroyed");
            }
        }

        #[test]
        fn an_open_of_the_card_beside_its_master_is_refused_a_mode_and_a_flip() {
            // The refusal the compositor takes for its session's being away
            // (`kms::refusal`): EACCES, the kernel's drm_ioctl_permit.
            let _alone = CARD.lock().unwrap_or_else(PoisonError::into_inner);
            let master = card();
            let screen = screen(&master);
            let beside = card();
            let [(_, first), (_, second)] = screen.framebuffers;
            assert_eq!(
                set_crtc(
                    &beside,
                    screen.crtc,
                    first,
                    &[screen.connector],
                    &screen.mode
                ),
                Err(Errno::ACCESS)
            );
            set_crtc(
                &master,
                screen.crtc,
                first,
                &[screen.connector],
                &screen.mode,
            )
            .expect("the master's mode set");
            assert_eq!(page_flip(&beside, screen.crtc, second), Err(Errno::ACCESS));
            // What it may still do: read the card's resources.
            assert_eq!(get_resources(&beside), get_resources(&master));
            for (handle, framebuffer) in screen.framebuffers {
                remove_framebuffer(&master, framebuffer).expect("removed");
                raw::drm::destroy_dumb(master.as_fd(), handle).expect("destroyed");
            }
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
            let shown = screen.framebuffers[0].1;
            set_crtc(&card, screen.crtc, shown, &[screen.connector], &screen.mode)
                .expect("the mode set");
            // drm_mode_setcrtc looks each of its objects up, and refuses a
            // mode drm_mode_validate_basic finds no mode: one of no clock.
            // A framebuffer ID of all ones is no unknown one there but the
            // kernel's "the one the CRTC shows", so the unknown one is the
            // next below it.
            let no_framebuffer = FramebufferId(unknown - 1);
            for (crtc, framebuffer, connector) in [
                (CrtcId(unknown), shown, screen.connector),
                (screen.crtc, no_framebuffer, screen.connector),
                (screen.crtc, shown, ConnectorId(unknown)),
            ] {
                assert_eq!(
                    set_crtc(&card, crtc, framebuffer, &[connector], &screen.mode),
                    Err(Errno::NOENT),
                    "{crtc:?} {framebuffer:?} {connector:?}"
                );
            }
            let no_clock = Mode(raw::drm::ModeInfo {
                clock: 0,
                ..screen.mode.0
            });
            assert_eq!(
                set_crtc(&card, screen.crtc, shown, &[screen.connector], &no_clock),
                Err(Errno::INVAL)
            );
            // A flip of a CRTC that shows a framebuffer.
            assert_eq!(page_flip(&card, CrtcId(unknown), shown), Err(Errno::NOENT));
            assert_eq!(
                page_flip(&card, screen.crtc, no_framebuffer),
                Err(Errno::NOENT)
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
            for (handle, framebuffer) in screen.framebuffers {
                remove_framebuffer(&card, framebuffer).expect("removed");
                raw::drm::destroy_dumb(card.as_fd(), handle).expect("destroyed");
            }
        }

        #[test]
        fn a_framebuffer_the_crtc_cannot_show_is_refused() {
            let _alone = CARD.lock().unwrap_or_else(PoisonError::into_inner);
            let card = card();
            let screen = screen(&card);
            let shown = screen.framebuffers[0].1;
            set_crtc(&card, screen.crtc, shown, &[screen.connector], &screen.mode)
                .expect("the mode set");
            // A framebuffer smaller than the mode -- drm_crtc_check_viewport's
            // ENOSPC, to a mode set and to a flip alike -- and one of another
            // format than the one shown, which a flip may not change.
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
            let small = made(64, 64, XRGB8888);
            let alpha = made(width, height, u32::from_le_bytes(*b"AR24"));
            assert_eq!(
                set_crtc(
                    &card,
                    screen.crtc,
                    small.1,
                    &[screen.connector],
                    &screen.mode
                ),
                Err(Errno::NOSPC)
            );
            assert_eq!(page_flip(&card, screen.crtc, small.1), Err(Errno::NOSPC));
            assert_eq!(page_flip(&card, screen.crtc, alpha.1), Err(Errno::INVAL));
            // The framebuffer shown removed turns the CRTC off, and a CRTC
            // that shows none is refused a flip.
            remove_framebuffer(&card, shown).expect("removed");
            assert_eq!(
                page_flip(&card, screen.crtc, screen.framebuffers[1].1),
                Err(Errno::BUSY)
            );
            raw::drm::destroy_dumb(card.as_fd(), screen.framebuffers[0].0).expect("destroyed");
            for (handle, framebuffer) in [screen.framebuffers[1], small, alpha] {
                remove_framebuffer(&card, framebuffer).expect("removed");
                raw::drm::destroy_dumb(card.as_fd(), handle).expect("destroyed");
            }
        }
    }
}
