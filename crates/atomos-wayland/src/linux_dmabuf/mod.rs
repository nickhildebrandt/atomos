// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! `zwp_linux_dmabuf_v1`: buffers a client draws on its GPU and shares as
//! DMA-BUFs, which the compositor samples where they lie -- no byte copied,
//! where `wl_shm` copies every frame (roadmap M22.5).
//!
//! **The version follows the device.** With the DRM device the compositor
//! renders on known, version 5 is served: each client asks for the
//! *feedback* -- the format table, the main device, and one tranche of every
//! format and modifier on it -- and Mesa opens that device's render node
//! from the main device and draws on the GPU. Without one -- the
//! surfaceless display, which has no node -- version 3 is served, whose
//! formats and modifiers are told as events when the global is bound, as
//! Weston serves it; Mesa then draws in software, as it would anyway. One
//! constructor decides both, so a feedback always names a device.
//!
//! **A tranche for scanout is not served yet.** A scanout tranche hints
//! that a surface's buffers could be shown on a plane of the display
//! without being sampled; Mutter and Weston send it per surface only for a
//! surface the compositor would scan out, which waits for direct scanout
//! (roadmap M22.70). A surface's feedback is the default one until then.
//!
//! **A buffer is checked as the protocol has it, then imported when it is
//! made** ([`check_params`]): an obvious bug of its client -- a plane index past
//! the fourth or set twice, a gap among its planes, no pixel, a format the
//! table lacks, a plane past its DMA-BUF -- ends the client with the
//! protocol's error; a buffer that cannot be imported for a reason its
//! client may not foresee -- a descriptor that is no DMA-BUF, an interlaced
//! buffer, a layout the importer refuses -- is `failed`, or, asked for with
//! `create_immed`, `invalid_wl_buffer`. The compositor imports each buffer
//! when it is made ([`DmabufHandler::import_dmabuf`]), as Mutter does, so
//! that a buffer made is one that can be shown; the protocol allows no
//! error on a buffer once made.
//!
//! **Planes are bounded** ([`quota::DESCRIPTORS`](crate::quota::DESCRIPTORS)):
//! each is a descriptor the compositor keeps, added to a params object or
//! in a buffer, counted with its client's `wl_shm` pools
//! ([`crate::descriptors`]).
//!
//! **Synchronisation is implicit**: the kernel orders the GPU's reads of a
//! buffer after its client's writes through the fences the buffer carries.
//! A commit is applied without waiting for them on the CPU, which Mutter
//! does to keep a late client from delaying a frame; that wait belongs with
//! the commit queue that `linux-drm-syncobj` and `fifo` need (M22.5, M22.6).

mod params;
mod table;

use std::os::fd::AsFd as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize};

use atomos_wayland_protocols::linux_dmabuf::server::zwp_linux_buffer_params_v1::ZwpLinuxBufferParamsV1;
use atomos_wayland_protocols::linux_dmabuf::server::zwp_linux_dmabuf_feedback_v1::{
    TrancheFlags, ZwpLinuxDmabufFeedbackV1,
};
use atomos_wayland_protocols::linux_dmabuf::server::zwp_linux_dmabuf_v1::{self, ZwpLinuxDmabufV1};
use atomos_wayland_protocols::wayland::server::wl_buffer::WlBuffer;
use atomos_wayland_server::{
    Client, DataInit, Dispatch, DisplayHandle, GlobalDispatch, Make, New, Resource, Taken,
};
use atomos_wayland_server::{ClientId, GlobalId};

use crate::geometry::{Buffer, Size};

pub use self::params::{Added, Checked, MOST_PLANES, ParamsData, Plane, Refused, check_params};
pub use self::table::{Format, FormatTable, MOST_FORMATS, Untabled};

/// The version served where the compositor's DRM device is known: 5, whose
/// planes all name one modifier. Version 6's `set_sampling_device` is for a
/// compositor that samples on more than one device.
pub const DMABUF_VERSION: u32 = 5;

/// The version served where no DRM device is known: 3, the last that tells
/// formats and modifiers as events rather than by a feedback, which must
/// name a device.
pub const DMABUF_VERSION_WITHOUT_DEVICE: u32 = 3;

/// `DRM_FORMAT_MOD_LINEAR`: rows one after another.
const LINEAR_MODIFIER: u64 = 0;

/// `DRM_FORMAT_MOD_INVALID`: the layout its creator chose, not named.
const IMPLICIT_MODIFIER: u64 = 0x00ff_ffff_ffff_ffff;

/// What every object of the global carries: the table, the device, and the
/// next buffer's id.
#[derive(Debug)]
pub struct Served {
    table: FormatTable,
    /// The main device's number as the protocol sends it, a `dev_t` in the
    /// machine's order; empty where none is known, and then the version
    /// served has no feedback.
    main_device: Vec<u8>,
    /// Every row's index, as one tranche names them all.
    indices: Vec<u8>,
    /// The next buffer's id.
    next: AtomicU64,
}

impl Served {
    /// What the global of `table` on the device `device` serves, no buffer
    /// made yet.
    fn new(table: FormatTable, device: Option<u64>) -> Self {
        Self {
            indices: table.indices(),
            table,
            main_device: device.map_or_else(Vec::new, |device| device.to_ne_bytes().to_vec()),
            next: AtomicU64::new(0),
        }
    }
}

/// The `zwp_linux_dmabuf_v1` global.
#[derive(Debug)]
pub struct DmabufState {
    global: GlobalId,
    version: u32,
}

impl DmabufState {
    /// The global, made on `display`, of every format and modifier of
    /// `table`, which tells clients to draw their buffers on the DRM device
    /// numbered `device` (its `st_rdev`, the protocol's main device; the
    /// GPU's render node, which need not be the node the server samples
    /// on): [`DMABUF_VERSION`] where it is known,
    /// [`DMABUF_VERSION_WITHOUT_DEVICE`] where not.
    #[must_use]
    pub fn new<D>(display: &DisplayHandle, table: FormatTable, device: Option<u64>) -> Self
    where
        D: GlobalDispatch<ZwpLinuxDmabufV1, Arc<Served>> + 'static,
    {
        let version = device.map_or(DMABUF_VERSION_WITHOUT_DEVICE, |_| DMABUF_VERSION);
        Self {
            global: display.create_global::<D, ZwpLinuxDmabufV1, Arc<Served>>(
                version,
                Arc::new(Served::new(table, device)),
            ),
            version,
        }
    }

    /// The global.
    #[must_use]
    pub fn global(&self) -> GlobalId {
        self.global.clone()
    }

    /// The version served.
    #[must_use]
    pub const fn version(&self) -> u32 {
        self.version
    }
}

/// A buffer of DMA-BUFs, checked and imported: what its `wl_buffer`
/// carries.
#[derive(Debug)]
pub struct Dmabuf {
    id: u64,
    size: Size<Buffer>,
    format: Format,
    planes: Vec<Plane>,
    y_inverted: bool,
    holds: AtomicUsize,
}

impl Dmabuf {
    /// How many holds the buffer has ([`crate::compositor::Held`]).
    pub(crate) const fn holds(&self) -> &AtomicUsize {
        &self.holds
    }

    /// Its id, one no other buffer of the global has: what the compositor
    /// keeps its texture by.
    #[must_use]
    pub const fn id(&self) -> u64 {
        self.id
    }

    /// Its size in pixels.
    #[must_use]
    pub const fn size(&self) -> Size<Buffer> {
        self.size
    }

    /// Its format, and every plane's one modifier.
    #[must_use]
    pub const fn format(&self) -> Format {
        self.format
    }

    /// Its planes, from plane 0 on.
    #[must_use]
    pub fn planes(&self) -> &[Plane] {
        &self.planes
    }

    /// Whether its first row is the image's last.
    #[must_use]
    pub const fn is_y_inverted(&self) -> bool {
        self.y_inverted
    }
}

/// What the compositor is told by this module.
pub trait DmabufHandler {
    /// Why a buffer could not be imported.
    type Unimported: std::error::Error;

    /// `dmabuf`, of `client`, is to be made a buffer: imported as the
    /// compositor samples it (`Some(Ok)`), refused with why (`Some(Err)`),
    /// or not imported at all, where the compositor imports none any more
    /// (`None`). A buffer not imported is `failed`, or `invalid_wl_buffer`
    /// where asked for with `create_immed`, and its client is told why.
    fn import_dmabuf(
        &mut self,
        client: &Client,
        dmabuf: &Dmabuf,
    ) -> Option<Result<(), Self::Unimported>>;

    /// The buffer of `dmabuf` was destroyed, or its client is gone: what
    /// was imported of it goes.
    fn dmabuf_destroyed(&mut self, dmabuf: &Dmabuf);
}

impl<D> GlobalDispatch<ZwpLinuxDmabufV1, Arc<Served>, D> for DmabufState
where
    D: GlobalDispatch<ZwpLinuxDmabufV1, Arc<Served>>
        + Dispatch<ZwpLinuxDmabufV1, Arc<Served>>
        + Make<ZwpLinuxDmabufV1, Arc<Served>>
        + 'static,
{
    fn bind(
        _state: &mut D,
        _handle: &DisplayHandle,
        _client: &Client,
        resource: New<ZwpLinuxDmabufV1>,
        global_data: &Arc<Served>,
        data_init: &mut DataInit<'_, D>,
    ) -> Taken {
        let (dmabuf, taken) = data_init.init(resource, Arc::clone(global_data));
        let version = dmabuf.version();
        if version >= zwp_linux_dmabuf_v1::REQUEST_GET_DEFAULT_FEEDBACK_SINCE {
            return taken;
        }
        let mut told = None;
        for format in global_data.table.formats() {
            if version >= zwp_linux_dmabuf_v1::EVENT_MODIFIER_SINCE {
                let [high, low] = [format.modifier >> 32, format.modifier & 0xffff_ffff]
                    .map(|half| u32::try_from(half).unwrap_or_default());
                dmabuf.modifier(format.fourcc, high, low);
            } else if [LINEAR_MODIFIER, IMPLICIT_MODIFIER].contains(&format.modifier)
                && told != Some(format.fourcc)
            {
                // Before modifiers, a format is one whose layout is linear
                // or its creator's, each told once.
                dmabuf.format(format.fourcc);
                told = Some(format.fourcc);
            }
        }
        taken
    }
}

impl<D> Dispatch<ZwpLinuxDmabufV1, Arc<Served>, D> for DmabufState
where
    D: Dispatch<ZwpLinuxDmabufV1, Arc<Served>> + 'static,
{
    fn request(
        _state: &mut D,
        _client: &Client,
        _dmabuf: &ZwpLinuxDmabufV1,
        request: zwp_linux_dmabuf_v1::Request,
        _data: &Arc<Served>,
        _handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        match request {
            // Buffers made of the global stay.
            zwp_linux_dmabuf_v1::Request::Destroy => {}
        }
    }
}

impl<D> Make<ZwpLinuxDmabufV1, Arc<Served>, D> for DmabufState
where
    D: Make<ZwpLinuxDmabufV1, Arc<Served>>
        + Dispatch<ZwpLinuxBufferParamsV1, ParamsData>
        + Make<ZwpLinuxBufferParamsV1, ParamsData>
        + Dispatch<ZwpLinuxDmabufFeedbackV1, ()>
        + 'static,
{
    fn make(
        _state: &mut D,
        _client: &Client,
        _dmabuf: &ZwpLinuxDmabufV1,
        making: zwp_linux_dmabuf_v1::Making,
        data: &Arc<Served>,
        _handle: &DisplayHandle,
        data_init: &mut DataInit<'_, D>,
    ) -> Taken {
        match making {
            zwp_linux_dmabuf_v1::Making::CreateParams { params_id } => {
                data_init
                    .init(params_id, ParamsData::new(Arc::clone(data)))
                    .1
            }
            zwp_linux_dmabuf_v1::Making::GetDefaultFeedback { id }
            | zwp_linux_dmabuf_v1::Making::GetSurfaceFeedback { id, .. } => {
                let (feedback, taken) = data_init.init(id, ());
                send_feedback(&feedback, data);
                taken
            }
        }
    }
}

/// The feedback: the table, the main device, and one tranche of every row
/// on it, sampled there. The table is a descriptor: where the client holds
/// a message's worth passed it unread, the feedback waits whole for its
/// reading ([`crate::clients::passing`]).
fn send_feedback(feedback: &ZwpLinuxDmabufFeedbackV1, served: &Arc<Served>) {
    let later = || {
        let (feedback, served) = (feedback.clone(), Arc::clone(served));
        Some(Box::new(move || feedback_told(&feedback, &served)) as crate::clients::passing::Later)
    };
    if crate::clients::passing::passes_now(feedback.client(), 1, later) {
        feedback_told(feedback, served);
    }
}

/// [`send_feedback`]'s events, sent.
fn feedback_told(feedback: &ZwpLinuxDmabufFeedbackV1, served: &Served) {
    feedback.format_table(served.table.file().as_fd(), served.table.size());
    feedback.main_device(served.main_device.clone());
    feedback.tranche_target_device(served.main_device.clone());
    feedback.tranche_flags(TrancheFlags::empty());
    feedback.tranche_formats(served.indices.clone());
    feedback.tranche_done();
    feedback.done();
}

impl<D> Dispatch<WlBuffer, Dmabuf, D> for DmabufState
where
    D: Dispatch<WlBuffer, Dmabuf> + DmabufHandler + 'static,
{
    fn request(
        _state: &mut D,
        _client: &Client,
        _buffer: &WlBuffer,
        _request: <WlBuffer as Resource>::Request,
        _data: &Dmabuf,
        _handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        // Destroy: the backend's work, and then `destroyed`.
    }

    fn destroyed(state: &mut D, _client: ClientId, _buffer: &WlBuffer, data: &Dmabuf) {
        state.dmabuf_destroyed(data);
    }
}

/// Delegates `zwp_linux_dmabuf_v1`, its params and the `wl_buffer`s made of
/// them to [`DmabufState`], and its feedback, whose one request is its
/// destructor, to [`crate::compositor::Inert`], for the compositor's state
/// type `$state`.
#[macro_export]
macro_rules! delegate_linux_dmabuf {
    ($state:ty) => {
        atomos_wayland_server::delegate_global_dispatch!($state: [atomos_wayland_protocols::linux_dmabuf::server::zwp_linux_dmabuf_v1::ZwpLinuxDmabufV1: std::sync::Arc<$crate::linux_dmabuf::Served>] => $crate::linux_dmabuf::DmabufState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::linux_dmabuf::server::zwp_linux_dmabuf_v1::ZwpLinuxDmabufV1: std::sync::Arc<$crate::linux_dmabuf::Served>] => $crate::linux_dmabuf::DmabufState);
        atomos_wayland_server::delegate_make!($state: [atomos_wayland_protocols::linux_dmabuf::server::zwp_linux_dmabuf_v1::ZwpLinuxDmabufV1: std::sync::Arc<$crate::linux_dmabuf::Served>] => $crate::linux_dmabuf::DmabufState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::linux_dmabuf::server::zwp_linux_buffer_params_v1::ZwpLinuxBufferParamsV1: $crate::linux_dmabuf::ParamsData] => $crate::linux_dmabuf::DmabufState);
        atomos_wayland_server::delegate_make!($state: [atomos_wayland_protocols::linux_dmabuf::server::zwp_linux_buffer_params_v1::ZwpLinuxBufferParamsV1: $crate::linux_dmabuf::ParamsData] => $crate::linux_dmabuf::DmabufState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::linux_dmabuf::server::zwp_linux_dmabuf_feedback_v1::ZwpLinuxDmabufFeedbackV1: ()] => $crate::compositor::Inert);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::wayland::server::wl_buffer::WlBuffer: $crate::linux_dmabuf::Dmabuf] => $crate::linux_dmabuf::DmabufState);
    };
}
