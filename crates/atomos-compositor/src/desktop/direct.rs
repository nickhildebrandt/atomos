// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! What the desktop tells direct scanout ([`crate::kms::scanout`]): what each
//! thing a frame draws is to it -- a client's buffer of DMA-BUFs, one the
//! compositor copied, a single pixel of opaque black, or the compositor's
//! own --, and the surface that shows a client's buffer with a hold of its
//! own on it, which a display scanning the buffer out keeps; and the
//! surface a display would scan out told its scanout tranche.

use std::os::fd::AsFd as _;

use atomos_graphics::DmabufPlane;
use atomos_wayland::compositor::Held;
use atomos_wayland::linux_dmabuf::{Dmabuf, Format};
use atomos_wayland_server::{ObjectId, Resource as _};

use super::{Desktop, Drawn};
use crate::kms::scanout::{self, Kind};

impl Desktop {
    /// What `drawn` is to direct scanout ([`crate::kms::scanout`]): the
    /// client's DMA-BUF buffer its surface shows, a single-pixel buffer of
    /// opaque black, any other client's buffer -- copied into a texture of
    /// the compositor's --, or what the compositor draws itself.
    #[must_use]
    pub fn scanout_kind(&self, drawn: &Drawn<'_>) -> Kind {
        let content = match drawn {
            Drawn::Texture {
                surface: Some(surface),
                ..
            } => self.contents.get(surface),
            Drawn::Texture { surface: None, .. } | Drawn::Fill { .. } => None,
        };
        content.map_or(Kind::Own, |content| {
            let dmabuf = content
                .shown
                .as_ref()
                .and_then(|shown| shown.buffer().data::<Dmabuf>());
            match dmabuf {
                _ if content.black => Kind::Black,
                Some(dmabuf) => Kind::Dmabuf(scanout::Buffer::of(dmabuf)),
                None => Kind::Copied,
            }
        })
    }

    /// The surface that shows the client's DMA-BUF buffer `id`, and a hold
    /// of its own on the buffer: what a display scanning the buffer out
    /// keeps, so that its client takes it back only once the display let
    /// go of it (`wl_buffer.release`).
    #[must_use]
    pub fn showing(&self, id: u64) -> Option<(ObjectId, Held)> {
        self.contents.iter().find_map(|(surface, content)| {
            let shown = content.shown.as_ref()?;
            (shown.buffer().data::<Dmabuf>()?.id() == id)
                .then(|| (surface.clone(), shown.held().clone()))
        })
    }

    /// `surface`'s feedback objects told the formats a display's plane
    /// scans out, which `scanned` takes, as a tranche of their own before
    /// the default one -- the surface the display's candidate for scanout
    /// --, or the default feedback again where `scanned` is none
    /// (`DmabufState::tell_scanout`). Nothing where no DMA-BUF is served.
    pub fn tell_scanout(&self, surface: &ObjectId, scanned: Option<&dyn Fn(Format) -> bool>) {
        self.dmabuf
            .iter()
            .for_each(|(state, _)| state.tell_scanout(surface, scanned));
    }
}

/// What `then` makes of the client's buffer `dmabuf` as its DMA-BUFs
/// describe it, borrowed: to be imported as a texture, or for scanout
/// ([`crate::kms`]).
pub(crate) fn described<T>(
    dmabuf: &Dmabuf,
    then: impl FnOnce(&atomos_graphics::Dmabuf<'_>) -> T,
) -> T {
    let planes: Vec<DmabufPlane<'_>> = dmabuf
        .planes()
        .iter()
        .map(|plane| DmabufPlane {
            fd: plane.fd().as_fd(),
            offset: plane.offset(),
            stride: plane.stride(),
        })
        .collect();
    let size = dmabuf.size();
    then(&atomos_graphics::Dmabuf {
        // The protocol took only positive sides.
        size: atomos_graphics::Size {
            width: u32::try_from(size.width).unwrap_or_default(),
            height: u32::try_from(size.height).unwrap_or_default(),
        },
        fourcc: dmabuf.format().fourcc,
        modifier: dmabuf.format().modifier,
        planes: &planes,
        y_inverted: dmabuf.is_y_inverted(),
    })
}
