// SPDX-License-Identifier: GPL-3.0-or-later

//! The client side of the protocols beyond the core and xdg-shell: the
//! session lock, and the public globals a toolkit uses -- presentation
//! times and their pacing, viewports, fractional scale, activation -- and the launcher's
//! security contexts. What each is told lands in [`Told`].

use atomos_compositor::session::Screen;
use atomos_wayland_protocols::commit_timing::client::{
    wp_commit_timer_v1, wp_commit_timing_manager_v1,
};
use atomos_wayland_protocols::desktop_shell::client::atomos_desktop_shell_v1;
use atomos_wayland_protocols::ext_session_lock::client::{
    ext_session_lock_manager_v1, ext_session_lock_surface_v1, ext_session_lock_v1,
};
use atomos_wayland_protocols::fifo::client::{wp_fifo_manager_v1, wp_fifo_v1};
use atomos_wayland_protocols::fractional_scale::client::{
    wp_fractional_scale_manager_v1, wp_fractional_scale_v1,
};
use atomos_wayland_protocols::presentation_time::client::{
    wp_presentation, wp_presentation_feedback,
};
use atomos_wayland_protocols::security_context::client::{
    wp_security_context_manager_v1, wp_security_context_v1,
};
use atomos_wayland_protocols::tearing_control::client::{
    wp_tearing_control_manager_v1, wp_tearing_control_v1,
};
use atomos_wayland_protocols::viewporter::client::{wp_viewport, wp_viewporter};
use atomos_wayland_protocols::xdg_activation::client::{
    xdg_activation_token_v1, xdg_activation_v1,
};
use wayland_client::protocol::{wl_output, wl_surface};
use wayland_client::{Connection, Dispatch, QueueHandle, WEnum, delegate_noop};

use super::world::{Feedback, Told, World};

impl<S: Screen> World<S> {
    /// The session locked by this client: a lock asked for, nothing waited.
    pub(crate) fn lock(&self) -> ext_session_lock_v1::ExtSessionLockV1 {
        let manager: ext_session_lock_manager_v1::ExtSessionLockManagerV1 =
            self.bind("ext_session_lock_manager_v1", 1);
        manager.lock(&self.handle(), ())
    }

    /// A lock surface of `lock` on the output, its configure acknowledged
    /// and a buffer of the size it gives shown, every pixel `pixel`.
    pub(crate) fn lock_surface(
        &mut self,
        lock: &ext_session_lock_v1::ExtSessionLockV1,
        pixel: u32,
    ) -> wl_surface::WlSurface {
        let output: wl_output::WlOutput = self.bind("wl_output", 4);
        let surface = self.bare();
        let seen = self.told.lock_configures.len();
        let role = lock.get_lock_surface(&surface, &output, &self.handle(), ());
        self.until(
            |told| told.lock_configures.len() > seen,
            "the lock surface's configure",
        );
        let (serial, width, height) = self.told.lock_configures[seen];
        role.ack_configure(serial);
        self.show(
            &surface,
            i32::try_from(width).expect("a width"),
            i32::try_from(height).expect("a height"),
            pixel,
        );
        surface
    }

    /// Asks to be told when `surface`'s next commit is shown.
    pub(crate) fn feedback(
        &self,
        surface: &wl_surface::WlSurface,
    ) -> wp_presentation_feedback::WpPresentationFeedback {
        let presentation: wp_presentation::WpPresentation = self.bind("wp_presentation", 2);
        presentation.feedback(surface, &self.handle(), ())
    }
}

impl Dispatch<ext_session_lock_v1::ExtSessionLockV1, ()> for Told {
    fn event(
        told: &mut Self,
        _lock: &ext_session_lock_v1::ExtSessionLockV1,
        event: ext_session_lock_v1::Event,
        (): &(),
        _connection: &Connection,
        _handle: &QueueHandle<Self>,
    ) {
        match event {
            ext_session_lock_v1::Event::Locked => told.lock.push("locked"),
            ext_session_lock_v1::Event::Finished => told.lock.push("finished"),
        }
    }
}

impl Dispatch<ext_session_lock_surface_v1::ExtSessionLockSurfaceV1, ()> for Told {
    fn event(
        told: &mut Self,
        _surface: &ext_session_lock_surface_v1::ExtSessionLockSurfaceV1,
        event: ext_session_lock_surface_v1::Event,
        (): &(),
        _connection: &Connection,
        _handle: &QueueHandle<Self>,
    ) {
        let ext_session_lock_surface_v1::Event::Configure {
            serial,
            width,
            height,
        } = event;
        told.lock_configures.push((serial, width, height));
    }
}

impl Dispatch<wp_presentation::WpPresentation, ()> for Told {
    fn event(
        told: &mut Self,
        _presentation: &wp_presentation::WpPresentation,
        event: wp_presentation::Event,
        (): &(),
        _connection: &Connection,
        _handle: &QueueHandle<Self>,
    ) {
        let wp_presentation::Event::ClockId { clk_id } = event;
        told.clock = Some(clk_id);
    }
}

impl Dispatch<wp_presentation_feedback::WpPresentationFeedback, ()> for Told {
    fn event(
        told: &mut Self,
        _feedback: &wp_presentation_feedback::WpPresentationFeedback,
        event: wp_presentation_feedback::Event,
        (): &(),
        _connection: &Connection,
        _handle: &QueueHandle<Self>,
    ) {
        match event {
            wp_presentation_feedback::Event::Presented {
                tv_sec_hi,
                tv_sec_lo,
                tv_nsec,
                refresh,
                seq_hi,
                seq_lo,
                flags,
            } => {
                let seconds = (u64::from(tv_sec_hi) << 32) | u64::from(tv_sec_lo);
                told.feedback.push(Feedback::Presented {
                    time_us: seconds * 1_000_000 + u64::from(tv_nsec) / 1000,
                    refresh_ns: refresh,
                    sequence: (u64::from(seq_hi) << 32) | u64::from(seq_lo),
                    flags: match flags {
                        WEnum::Value(kind) => kind.bits(),
                        WEnum::Unknown(bits) => bits,
                    },
                });
            }
            wp_presentation_feedback::Event::Discarded => told.feedback.push(Feedback::Discarded),
            // The output it was shown on: the tests' screen is one output.
            wp_presentation_feedback::Event::SyncOutput { .. } => {}
        }
    }
}

impl Dispatch<wp_fractional_scale_v1::WpFractionalScaleV1, ()> for Told {
    fn event(
        told: &mut Self,
        _scale: &wp_fractional_scale_v1::WpFractionalScaleV1,
        event: wp_fractional_scale_v1::Event,
        (): &(),
        _connection: &Connection,
        _handle: &QueueHandle<Self>,
    ) {
        let wp_fractional_scale_v1::Event::PreferredScale { scale } = event;
        told.preferred_scale = Some(scale);
    }
}

impl Dispatch<xdg_activation_token_v1::XdgActivationTokenV1, ()> for Told {
    fn event(
        told: &mut Self,
        _token: &xdg_activation_token_v1::XdgActivationTokenV1,
        event: xdg_activation_token_v1::Event,
        (): &(),
        _connection: &Connection,
        _handle: &QueueHandle<Self>,
    ) {
        let xdg_activation_token_v1::Event::Done { token } = event;
        told.tokens.push(String::from(token));
    }
}

delegate_noop!(Told: ext_session_lock_manager_v1::ExtSessionLockManagerV1);
delegate_noop!(Told: wp_viewporter::WpViewporter);
delegate_noop!(Told: wp_viewport::WpViewport);
delegate_noop!(Told: wp_fractional_scale_manager_v1::WpFractionalScaleManagerV1);
delegate_noop!(Told: xdg_activation_v1::XdgActivationV1);
delegate_noop!(Told: wp_security_context_manager_v1::WpSecurityContextManagerV1);
delegate_noop!(Told: wp_security_context_v1::WpSecurityContextV1);
delegate_noop!(Told: wp_fifo_manager_v1::WpFifoManagerV1);
delegate_noop!(Told: wp_fifo_v1::WpFifoV1);
delegate_noop!(Told: wp_commit_timing_manager_v1::WpCommitTimingManagerV1);
delegate_noop!(Told: wp_commit_timer_v1::WpCommitTimerV1);
delegate_noop!(Told: wp_tearing_control_manager_v1::WpTearingControlManagerV1);
delegate_noop!(Told: wp_tearing_control_v1::WpTearingControlV1);

/// `atomos_desktop_shell_v1`'s events, a line each in what the seat's devices are
/// heard in, `shell ` before each: what a component of the shell is told.
impl Dispatch<atomos_desktop_shell_v1::AtomosDesktopShellV1, ()> for Told {
    fn event(
        told: &mut Self,
        _shell: &atomos_desktop_shell_v1::AtomosDesktopShellV1,
        event: atomos_desktop_shell_v1::Event,
        _data: &(),
        _connection: &Connection,
        _handle: &QueueHandle<Self>,
    ) {
        let line = match event {
            atomos_desktop_shell_v1::Event::Window {
                window,
                app_id,
                title,
                workspace,
                attention,
                program,
            } => {
                let wanting = if attention == 1 { " attention" } else { "" };
                let of = if program == 0 {
                    String::new()
                } else {
                    format!(" program {program}")
                };
                format!("window {window} {app_id:?} {title:?} {workspace}{wanting}{of}")
            }
            atomos_desktop_shell_v1::Event::WindowClosed { window } => format!("closed {window}"),
            atomos_desktop_shell_v1::Event::Focus { window } => format!("focus {window}"),
            atomos_desktop_shell_v1::Event::Overview { shown, progress } => {
                format!("overview {shown} {progress}")
            }
            atomos_desktop_shell_v1::Event::Workspaces {
                count,
                active,
                position,
            } => {
                format!("workspaces {count} {active} {position}")
            }
            atomos_desktop_shell_v1::Event::Switcher { windows, chosen } => {
                let windows: Vec<u32> = windows
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .map(|entry| u32::from_ne_bytes(*entry))
                    .collect();
                format!("switcher {windows:?} {chosen}")
            }
            atomos_desktop_shell_v1::Event::CloseDialog { window } => {
                format!("close dialog {window}")
            }
            atomos_desktop_shell_v1::Event::Captions { windows } => {
                let pairs: Vec<(u32, u32)> = windows
                    .as_chunks::<8>()
                    .0
                    .iter()
                    .map(|pair| {
                        (
                            u32::from_ne_bytes([pair[0], pair[1], pair[2], pair[3]]),
                            u32::from_ne_bytes([pair[4], pair[5], pair[6], pair[7]]),
                        )
                    })
                    .collect();
                format!("captions {pairs:?}")
            }
            atomos_desktop_shell_v1::Event::Done => "done".to_owned(),
        };
        told.heard.push(format!("shell {line}"));
    }
}
