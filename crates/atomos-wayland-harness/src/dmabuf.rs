// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The reference compositor's importer of DMA-BUF buffers: a stand-in for
//! a renderer's, whose verdict on each buffer asked for is the harness's
//! [`Verdict`] -- set by a test, or moved on by a fuzz input's
//! [`Act::Verdict`](crate::Act::Verdict) -- and which keeps each buffer it
//! imported as it was described, and the id of each destroyed.

use atomos_wayland::geometry::{Buffer, Size};
use atomos_wayland::linux_dmabuf::{Dmabuf, DmabufHandler, Format};
use atomos_wayland_server::Client;

use crate::{Harness, Verdict};

/// `DRM_FORMAT_ARGB8888`.
pub const AR24: u32 = u32::from_le_bytes(*b"AR24");

/// `DRM_FORMAT_XRGB8888`.
pub const XR24: u32 = u32::from_le_bytes(*b"XR24");

/// `DRM_FORMAT_NV12`.
pub const NV12: u32 = u32::from_le_bytes(*b"NV12");

/// `I915_FORMAT_MOD_X_TILED`: a tiled layout, one modifier among many.
pub const X_TILED: u64 = (1 << 56) | 1;

/// `DRM_FORMAT_MOD_INVALID`: the layout its creator chose.
pub const IMPLICIT: u64 = 0x00ff_ffff_ffff_ffff;

/// What the reference compositor imports: linear ARGB, XRGB and NV12,
/// ARGB tiled, and XRGB in its creator's layout.
pub const FORMATS: [Format; 5] = [
    Format {
        fourcc: AR24,
        modifier: 0,
    },
    Format {
        fourcc: AR24,
        modifier: X_TILED,
    },
    Format {
        fourcc: XR24,
        modifier: 0,
    },
    Format {
        fourcc: XR24,
        modifier: IMPLICIT,
    },
    Format {
        fourcc: NV12,
        modifier: 0,
    },
];

/// The DRM device the reference compositor samples on: the first render
/// node, major 226 and minor 128, as glibc's `makedev` numbers it.
pub const DEVICE: u64 = (226 << 8) | 128;

/// A DMA-BUF buffer the reference compositor imported, as it was
/// described.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Imported {
    /// The buffer's id among the DMA-BUFs.
    pub id: u64,
    /// Its size, in the buffer's pixels.
    pub size: Size<Buffer>,
    /// Its format and modifier.
    pub format: Format,
    /// Each plane's offset and stride.
    pub planes: Vec<(u32, u32)>,
    /// Whether its first row is the image's last.
    pub y_inverted: bool,
}

/// Why the reference compositor's importer refused a buffer: what its
/// verdict said.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct Refused(pub &'static str);

impl DmabufHandler for Harness {
    type Unimported = Refused;

    fn import_dmabuf(&mut self, _client: &Client, dmabuf: &Dmabuf) -> Option<Result<(), Refused>> {
        match self.verdict {
            Verdict::Unimported => None,
            Verdict::Refused(why) => Some(Err(Refused(why))),
            Verdict::Imported => {
                self.imported.push(Imported {
                    id: dmabuf.id(),
                    size: dmabuf.size(),
                    format: dmabuf.format(),
                    planes: dmabuf
                        .planes()
                        .iter()
                        .map(|plane| (plane.offset(), plane.stride()))
                        .collect(),
                    y_inverted: dmabuf.is_y_inverted(),
                });
                Some(Ok(()))
            }
        }
    }

    fn dmabuf_destroyed(&mut self, dmabuf: &Dmabuf) {
        self.dmabufs_destroyed.push(dmabuf.id());
    }
}

atomos_wayland::delegate_linux_dmabuf!(Harness);
