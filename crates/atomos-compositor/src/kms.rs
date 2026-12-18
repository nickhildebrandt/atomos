// SPDX-License-Identifier: GPL-3.0-or-later

//! The screen on a DRM device: the first connected connector, its
//! preferred mode, a CRTC its encoder can drive, a GBM surface drawn on the
//! GPU and scanned out, and page flips whose completion is the frame
//! clock's presentation -- the legacy path of Mutter's `MetaKms`, for one
//! monitor.
//!
//! What is not here yet: atomic commits, planes, several monitors, hot
//! plug, a session through logind (the device is opened directly, so the
//! compositor needs to be its first opener), and the secondary-GPU copy
//! (`docs/desktop/ports/compositor.md`). The module only runs on a machine
//! with a display, which no build machine has: coverage excepts it
//! (`ci/coverage-exceptions.tsv`), and its mode arithmetic is
//! [`crate::timing`]'s, tested there.

use std::fs::{File, OpenOptions};
use std::io;
use std::num::NonZeroU32;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use atomos_graphics::{Display, GbmTarget, Renderer, ScanoutBuffer, Size};
use calloop::generic::Generic;
use calloop::{Interest, LoopHandle, PostAction};
use drm::control::{
    Device as _, Mode, ModeFlags, ModeTypeFlags, PageFlipFlags, connector, crtc, framebuffer,
};

use crate::desktop::Desktop;
use crate::paint::paint;
use crate::session::{self, Screen, Session};
use crate::time::now_us;
use crate::timing::Timing;

/// A DRM device file.
#[derive(Debug)]
struct Card(File);

impl AsFd for Card {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

impl drm::Device for Card {}
impl drm::control::Device for Card {}

/// Why the screen could not be set up or drawn.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The device could not be opened.
    #[error("the DRM device {path} could not be opened")]
    Open {
        /// The device.
        path: String,
        /// Why.
        #[source]
        source: io::Error,
    },
    /// The device said no.
    #[error("the DRM device refused to {what}")]
    Device {
        /// What it was asked.
        what: &'static str,
        /// Why.
        #[source]
        source: io::Error,
    },
    /// GBM gave a scanout buffer no handle on the device.
    #[error("a scanout buffer has no handle on the DRM device")]
    NoHandle,
    /// No connector has a display with a mode, or no CRTC can drive it.
    #[error("no connected display with a mode and a free CRTC")]
    NoDisplay,
    /// The renderer failed.
    #[error(transparent)]
    Graphics(#[from] atomos_graphics::Error),
}

/// A scanout buffer as the device knows it: GBM's handle for it.
#[derive(Debug)]
struct Scanned {
    size: (u32, u32),
    format: drm::buffer::DrmFourcc,
    pitch: u32,
    handle: drm::buffer::Handle,
}

impl drm::buffer::Buffer for Scanned {
    fn size(&self) -> (u32, u32) {
        self.size
    }

    fn format(&self) -> drm::buffer::DrmFourcc {
        self.format
    }

    fn pitch(&self) -> u32 {
        self.pitch
    }

    fn handle(&self) -> drm::buffer::Handle {
        self.handle
    }
}

/// A frame scanned out, or waiting for its flip.
#[derive(Debug)]
struct Scanout {
    _buffer: ScanoutBuffer,
    framebuffer: framebuffer::Handle,
}

/// One monitor on a DRM device.
///
/// The fields drop in their order: the buffers on the screen before the
/// GBM surface they came from, the surface before its renderer, and the
/// device last.
#[derive(Debug)]
pub struct Kms {
    shown: Option<Scanout>,
    flipping: Option<Scanout>,
    target: GbmTarget,
    renderer: Renderer,
    crtc: crtc::Handle,
    connector: connector::Handle,
    mode: Mode,
    set: bool,
    card: Card,
}

impl Kms {
    /// The first connected display on the device at `path`.
    ///
    /// # Errors
    ///
    /// When the device cannot be opened or asked, has no display, or the
    /// renderer cannot be made on it.
    pub fn open(path: &Path) -> Result<Self, Error> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(rustix::fs::OFlags::CLOEXEC.bits().cast_signed())
            .open(path)
            .map_err(|source| Error::Open {
                path: path.display().to_string(),
                source,
            })?;
        let card = Card(file);
        let (connector, mode, crtc) = choose(&card)?;
        // GBM draws on the same open of the device, as Mutter's does: the
        // framebuffers are made of its buffers' own handles, which GBM owns
        // and which are never closed here.
        let node: OwnedFd = card
            .0
            .try_clone()
            .map_err(|source| Error::Device {
                what: "be opened twice",
                source,
            })?
            .into();
        let display = Display::gbm(node)?;
        let renderer = Renderer::new(&display)?;
        let (width, height) = mode.size();
        let target = GbmTarget::new(
            &renderer,
            Size {
                width: u32::from(width),
                height: u32::from(height),
            },
        )?;
        Ok(Self {
            shown: None,
            flipping: None,
            target,
            renderer,
            crtc,
            connector,
            mode,
            set: false,
            card,
        })
    }

    /// A KMS framebuffer of `buffer`, made of the handle GBM holds for it
    /// on the same open of the device, as Mutter's is. The handle stays
    /// GBM's: it is never closed here.
    fn framebuffer(&self, buffer: &ScanoutBuffer) -> Result<framebuffer::Handle, Error> {
        let handle = NonZeroU32::new(buffer.handle())
            .map(drm::buffer::Handle::from)
            .ok_or(Error::NoHandle)?;
        let scanned = Scanned {
            size: (buffer.width(), buffer.height()),
            format: buffer.format(),
            pitch: buffer.stride(),
            handle,
        };
        self.card
            .add_framebuffer(&scanned, 24, 32)
            .map_err(|source| Error::Device {
                what: "make a framebuffer",
                source,
            })
    }

    /// `scanout` is on the screen now: the one before it is freed.
    fn retire(&mut self, scanout: Option<Scanout>) {
        if let Some(old) = std::mem::replace(&mut self.shown, scanout) {
            // A framebuffer the device no longer shows; failing to free it
            // leaks one handle until the device is closed.
            let _freed = self.card.destroy_framebuffer(old.framebuffer);
        }
    }
}

impl Screen for Kms {
    fn size(&self) -> Size {
        self.target.size()
    }

    /// The mode's refresh rate: the pixel clock over the pixels of a whole
    /// frame, blanking included.
    fn refresh_millihertz(&self) -> u32 {
        timing(&self.mode).refresh_millihertz()
    }

    fn vblank_duration_us(&self) -> i64 {
        timing(&self.mode).vblank_duration_us()
    }

    /// Draws `desktop` and queues it for the next vertical blank, whose
    /// flip event says when it was shown. The first frame sets the mode,
    /// and is shown from then on.
    fn render(
        &mut self,
        desktop: &mut Desktop,
        _interval_us: i64,
    ) -> Result<Option<i64>, session::Error> {
        desktop.upload(&mut self.renderer);
        let size = self.target.size();
        let mut frame = self.target.frame(&mut self.renderer)?;
        paint(desktop, &mut frame, size);
        frame.finish()?;
        let buffer = self.target.present()?;
        let framebuffer = self.framebuffer(&buffer)?;
        let scanout = Scanout {
            _buffer: buffer,
            framebuffer,
        };
        if self.set {
            self.card
                .page_flip(self.crtc, framebuffer, PageFlipFlags::EVENT, None)
                .map_err(|source| Error::Device {
                    what: "flip a page",
                    source,
                })?;
            self.flipping = Some(scanout);
            return Ok(None);
        }
        self.card
            .set_crtc(
                self.crtc,
                Some(framebuffer),
                (0, 0),
                &[self.connector],
                Some(self.mode),
            )
            .map_err(|source| Error::Device {
                what: "set the mode",
                source,
            })?;
        self.set = true;
        self.retire(Some(scanout));
        Ok(Some(crate::time::now_us()))
    }

    fn is_busy(&self) -> bool {
        self.flipping.is_some()
    }

    /// The page flips completed since the last call, in microseconds of
    /// `CLOCK_MONOTONIC`, as the kernel stamped them.
    fn flips(&mut self) -> Result<Vec<i64>, session::Error> {
        let events = self.card.receive_events().map_err(|source| Error::Device {
            what: "say what happened",
            source,
        })?;
        let mut flips = Vec::new();
        for event in events {
            if let drm::control::Event::PageFlip(flip) = event
                && flip.crtc == self.crtc
            {
                flips.push(i64::try_from(flip.duration.as_micros()).unwrap_or(i64::MAX));
                let done = self.flipping.take();
                self.retire(done);
            }
        }
        Ok(flips)
    }

    /// The device, whose readiness says a page flip completed.
    fn register<T: Screen + 'static>(
        &self,
        handle: &LoopHandle<'static, Session<T>>,
    ) -> Result<(), session::Error> {
        let device = self.card.as_fd().try_clone_to_owned()?;
        handle.insert_source(
            Generic::new(device, Interest::READ, calloop::Mode::Level),
            |_, _, session: &mut Session<T>| {
                session.flipped(now_us()).map_err(io::Error::other)?;
                Ok(PostAction::Continue)
            },
        )?;
        Ok(())
    }
}

/// The first connected connector with a mode, its preferred mode (or its
/// first), and a CRTC its encoders can drive.
fn choose(card: &Card) -> Result<(connector::Handle, Mode, crtc::Handle), Error> {
    let resources = card.resource_handles().map_err(|source| Error::Device {
        what: "list its resources",
        source,
    })?;
    for &handle in resources.connectors() {
        let Ok(info) = card.get_connector(handle, false) else {
            continue;
        };
        if info.state() != connector::State::Connected {
            continue;
        }
        let Some(mode) = info
            .modes()
            .iter()
            .find(|mode| mode.mode_type().contains(ModeTypeFlags::PREFERRED))
            .or_else(|| info.modes().first())
            .copied()
        else {
            continue;
        };
        let crtc = info
            .encoders()
            .iter()
            .filter_map(|encoder| card.get_encoder(*encoder).ok())
            .find_map(|encoder| {
                encoder.crtc().or_else(|| {
                    resources
                        .filter_crtcs(encoder.possible_crtcs())
                        .first()
                        .copied()
                })
            });
        if let Some(crtc) = crtc {
            return Ok((handle, mode, crtc));
        }
    }
    Err(Error::NoDisplay)
}

/// A mode's timing.
fn timing(mode: &Mode) -> Timing {
    let (_, _, htotal) = mode.hsync();
    let (_, vdisplay) = mode.size();
    let (_, _, vtotal) = mode.vsync();
    Timing {
        clock_khz: mode.clock(),
        htotal,
        vdisplay,
        vtotal,
        double_scan: mode.flags().contains(ModeFlags::DBLSCAN),
        interlace: mode.flags().contains(ModeFlags::INTERLACE),
        vscan: mode.vscan(),
    }
}
