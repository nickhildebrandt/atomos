// SPDX-License-Identifier: GPL-3.0-or-later

//! The screen on a DRM device: the first connected connector, its
//! preferred mode, a CRTC its encoder can drive, a GBM surface drawn on the
//! GPU and scanned out, and page flips whose completion is the frame
//! clock's presentation -- the legacy path of Mutter's `MetaKms`, for one
//! monitor.
//!
//! The device is the session's, opened by logind, which takes DRM's master
//! from it while another session is in front ([`Screen::set_active`]).
//! What is not here yet: atomic commits, planes, several monitors, hot
//! plug, and the secondary-GPU copy
//! (`docs/desktop/ports/compositor.md`). The module only runs on a machine
//! with a display, which no build machine has: coverage excepts it
//! (`ci/coverage-exceptions.tsv`), and its mode arithmetic is
//! [`crate::timing`]'s, tested there.

use std::fs::File;
use std::io;
use std::os::fd::{AsFd as _, OwnedFd};

use atomos_graphics::{Display, Frame, GbmTarget, Renderer, ScanoutBuffer, Size};
use atomos_syscall::Errno;
use atomos_syscall::drm::{self, Buffer, ConnectorId, CrtcId, Flip, FramebufferId, Mode};
use calloop::generic::Generic;
use calloop::{Interest, LoopHandle, PostAction};

use crate::compose::{self, Check, Composer};
use crate::desktop::Desktop;
use crate::scene::Painted;
use crate::session::{self, Rendered, Screen, Session};
use crate::time::now_us;
use crate::timing::Timing;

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
    /// No connector has a display with a mode, or no CRTC can drive it.
    #[error("no connected display with a mode and a free CRTC")]
    NoDisplay,
    /// The renderer failed.
    #[error(transparent)]
    Graphics(#[from] atomos_graphics::Error),
}

/// A frame scanned out, or waiting for its flip.
#[derive(Debug)]
struct Scanout {
    _buffer: ScanoutBuffer,
    framebuffer: FramebufferId,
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
    composer: Composer,
    crtc: CrtcId,
    connector: ConnectorId,
    mode: Mode,
    set: bool,
    /// Whether the session is not in front: logind took DRM's master from
    /// it, and nothing is drawn until it is back.
    paused: bool,
    card: File,
}

impl Kms {
    /// The first connected display on the DRM device `device`, which
    /// logind opened for the session ([`crate::logind::Logind::take_device`]).
    ///
    /// # Errors
    ///
    /// When the device cannot be asked, has no display, or the renderer
    /// cannot be made on it.
    pub fn new(device: OwnedFd) -> Result<Self, Error> {
        let card = File::from(device);
        let (connector, mode, crtc) = choose(&card)?;
        // GBM draws on the same open of the device, as Mutter's does: the
        // framebuffers are made of its buffers' own handles, which GBM owns
        // and which are never closed here.
        let node: OwnedFd = card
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
        let composer = Composer::new(target.size());
        Ok(Self {
            shown: None,
            flipping: None,
            target,
            renderer,
            composer,
            crtc,
            connector,
            mode,
            set: false,
            paused: false,
            card,
        })
    }

    /// A KMS framebuffer of `buffer`, made of the handle GBM holds for it
    /// on the same open of the device, in its own format and layout, as
    /// Mutter's is (`drmModeAddFB2`). The handle stays GBM's: it is never
    /// closed here.
    fn framebuffer(&self, buffer: &ScanoutBuffer) -> Result<FramebufferId, Error> {
        let scanned = Buffer {
            handle: buffer.handle(),
            width: buffer.width(),
            height: buffer.height(),
            format: buffer.format() as u32,
            pitch: buffer.stride(),
        };
        drm::add_framebuffer(&self.card, &scanned).map_err(|source| Error::Device {
            what: "make a framebuffer",
            source: source.into(),
        })
    }

    /// `scanout` is on the screen now: the one before it is freed.
    fn retire(&mut self, scanout: Option<Scanout>) {
        if let Some(old) = std::mem::replace(&mut self.shown, scanout) {
            // A framebuffer the device no longer shows; failing to free it
            // leaks one handle until the device is closed.
            let _freed = drm::remove_framebuffer(&self.card, old.framebuffer);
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

    /// Draws what of `desktop` changed since the frame the back buffer
    /// holds -- its age, as EGL says it -- and queues it for the next
    /// vertical blank, whose flip event says when it was shown. The first
    /// frame sets the mode, and is shown from then on.
    fn render(
        &mut self,
        desktop: &mut Desktop,
        _interval_us: i64,
    ) -> Result<Rendered, session::Error> {
        if !self
            .composer
            .compose(&mut self.renderer, &mut self.target, desktop)?
        {
            return Ok(Rendered::Unchanged);
        }
        let buffer = self.target.present()?;
        let framebuffer = self.framebuffer(&buffer)?;
        let scanout = Scanout {
            _buffer: buffer,
            framebuffer,
        };
        if self.set {
            if let Err(source) = drm::page_flip(&self.card, self.crtc, framebuffer) {
                let _freed = drm::remove_framebuffer(&self.card, framebuffer);
                return Err(refusal("flip a page", source));
            }
            self.flipping = Some(scanout);
            return Ok(Rendered::Flipping);
        }
        if let Err(source) = drm::set_crtc(
            &self.card,
            self.crtc,
            framebuffer,
            &[self.connector],
            &self.mode,
        ) {
            let _freed = drm::remove_framebuffer(&self.card, framebuffer);
            return Err(refusal("set the mode", source));
        }
        self.set = true;
        self.retire(Some(scanout));
        Ok(Rendered::Shown(crate::time::now_us()?))
    }

    fn painted(&self) -> Painted {
        self.composer.painted()
    }

    fn invalidate(&mut self) {
        self.composer.invalidate();
    }

    fn set_checking(&mut self, on: bool) {
        self.composer.set_checking(on);
    }

    fn check(&self) -> Check {
        self.composer.check()
    }

    fn is_busy(&self) -> bool {
        self.flipping.is_some() || self.paused
    }

    /// The session left the front, or came back to it: while it is away
    /// nothing is drawn; back, the next frame sets the mode again, which
    /// the session in front may have changed, and a flip that was queued
    /// when it left, whose event never comes, is forgotten. That it is
    /// drawn whole the session asks ([`Screen::invalidate`]).
    fn set_active(&mut self, active: bool) {
        self.paused = !active;
        if active {
            self.set = false;
            let lost = self.flipping.take();
            self.retire(lost);
        }
    }

    /// The page flips completed since the last call, in microseconds of
    /// `CLOCK_MONOTONIC`, as the kernel stamped them.
    fn flips(&mut self) -> Result<Vec<i64>, session::Error> {
        let events = Flip::read_from(&self.card).map_err(|source| Error::Device {
            what: "say what happened",
            source: source.into(),
        })?;
        let mut flips = Vec::new();
        for flip in events {
            if flip.crtc() == Some(self.crtc) {
                flips.push(flip.time_us());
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
                session.flipped(now_us()?).map_err(io::Error::other)?;
                Ok(PostAction::Continue)
            },
        )?;
        Ok(())
    }
}

/// The first connected connector with a mode, probed, its preferred mode
/// (or its first), and a CRTC its encoders can drive.
fn choose(card: &File) -> Result<(ConnectorId, Mode, CrtcId), Error> {
    let resources = drm::get_resources(card).map_err(|source| Error::Device {
        what: "list its resources",
        source: source.into(),
    })?;
    for &connector in resources.connectors() {
        let Ok(info) = drm::get_connector(card, connector) else {
            continue;
        };
        if !info.is_connected() {
            continue;
        }
        let Some(mode) = info
            .modes()
            .iter()
            .find(|mode| mode.is_preferred())
            .or_else(|| info.modes().first())
            .copied()
        else {
            continue;
        };
        let crtc = info
            .encoders()
            .iter()
            .filter_map(|encoder| drm::get_encoder(card, *encoder).ok())
            .find_map(|encoder| {
                encoder
                    .crtc()
                    .or_else(|| resources.possible_crtcs(&encoder).next())
            });
        if let Some(crtc) = crtc {
            return Ok((connector, mode, crtc));
        }
    }
    Err(Error::NoDisplay)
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
    use atomos_syscall::Errno;

    use super::refusal;
    use crate::session;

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
}
