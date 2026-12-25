// SPDX-License-Identifier: Apache-2.0

//! The reference compositor's layer-shell: every layer surface arranged on
//! the output as [`crate::layer_shell::arrange`] places it, configured with
//! the size it is given, and closed where it is given no place or the
//! compositor dismisses what it shows.

use crate::harness::Harness;
use crate::layer_shell::{LayerShellHandler, LayerShellState, LayerSurface, arrange};

impl Harness {
    /// Every layer surface arranged, and each not yet configured sent the
    /// size it is given; one its margins leave no room is closed.
    pub(super) fn configure_layers(&mut self) {
        let surfaces: Vec<LayerSurface> = self.layer_shell.surfaces().to_vec();
        let arrangements: Vec<_> = surfaces
            .iter()
            .map(|surface| surface.current().arrangement())
            .collect();
        let arranged = arrange(self.output.state().logical_size(), &arrangements);
        for (surface, placement) in surfaces.iter().zip(arranged.placements) {
            match placement {
                Some(_) if surface.is_configure_sent() => {}
                Some(placement) => {
                    let _serial = surface.send_configure(placement.size);
                }
                None => surface.send_closed(),
            }
        }
    }

    /// Every layer surface closed.
    pub(super) fn close_layers(&self) {
        for surface in self.layer_shell.surfaces() {
            surface.send_closed();
        }
    }
}

impl LayerShellHandler for Harness {
    fn layer_shell_state(&mut self) -> &mut LayerShellState {
        &mut self.layer_shell
    }

    fn new_layer_surface(&mut self, surface: LayerSurface) {
        let _ = surface;
    }
}

crate::delegate_layer_shell!(Harness);

#[cfg(test)]
mod tests {
    use atomos_wayland_protocols::role::ShellRole;

    use crate::access::Access;
    use crate::geometry::Size;
    use crate::harness::wire::{ACT_BASE, Driver, Ending};

    /// A bar made and configured by the panel's client: the objects are
    /// the compositor (0), the shell (1), layer-shell (2), the surface (3)
    /// and its layer surface (4).
    const BAR: [u8; 36] = [
        0, 0, // wl_compositor.create_surface
        2, 0, 3, 0, 0, 2, 0, 0, 0, 5, b'p', b'a', b'n', b'e', b'l', // get_layer_surface, top
        4, 1, 0, 13, 0, 0, 0, // set_anchor: top, left and right
        4, 0, 0, 0, 0, 0, 0, 0, 32, 0, 0, 0, // set_size 0 by 32
    ];

    #[test]
    fn a_panel_s_bar_is_arranged_configured_and_acknowledged() {
        let mut driver = Driver::new(
            Access::Shell(ShellRole::Panel),
            &["wl_compositor", "xdg_wm_base", "zwlr_layer_shell_v1"],
        )
        .expect("the harness");
        let mut input = BAR.to_vec();
        // wl_surface.commit, the compositor configures, and the latest
        // serial is acknowledged.
        input.extend([3, 6, ACT_BASE, 4, 6, 1]);
        assert_eq!(driver.run(&input), Ending::Served);
        let surface = driver.harness().layer_shell.surfaces()[0].clone();
        assert_eq!(surface.acknowledged(), Some(Size::new(1280, 32)));
        assert!(driver.is_still_serving());
    }

    #[test]
    fn a_public_client_holds_no_layer_shell_to_ask() {
        let mut driver = Driver::new(
            Access::Public,
            &["wl_compositor", "xdg_wm_base", "zwlr_layer_shell_v1"],
        )
        .expect("the harness");
        // The global was never shown, so never bound: what the bytes ask
        // goes to the other objects, and makes no layer surface.
        let _ending = driver.run(&BAR);
        assert_eq!(driver.harness().layer_shell.surfaces(), []);
        assert!(driver.is_still_serving());
    }

    /// Verifies: R22.37. Technique: state-transition. Oracle: specification
    /// (wlr-layer-shell: a surface configured once until it acknowledges,
    /// closed where it has no room, and closed when dismissed).
    #[test]
    fn a_layer_surface_is_configured_once_and_closed_without_room_or_when_dismissed() {
        let panel = || {
            Driver::new(
                Access::Shell(ShellRole::Panel),
                &["wl_compositor", "xdg_wm_base", "zwlr_layer_shell_v1"],
            )
            .expect("the harness")
        };
        // Configured, configured again before it acknowledged -- nothing
        // is sent -- and dismissed.
        let mut driver = panel();
        let mut input = BAR.to_vec();
        input.extend([3, 6, ACT_BASE, ACT_BASE, ACT_BASE + 2]);
        assert_eq!(driver.run(&input), Ending::Served);
        let surface = driver.harness().layer_shell.surfaces()[0].clone();
        assert!(surface.is_configure_sent());
        assert_eq!(surface.acknowledged(), None);
        assert!(surface.is_closed());
        // A right margin wider than the output leaves the bar no room.
        let mut driver = panel();
        let mut input = BAR.to_vec();
        input.extend([4, 3, 0, 0, 0, 0, 0xD0, 0x07, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        input.extend([3, 6, ACT_BASE]);
        assert_eq!(driver.run(&input), Ending::Served);
        let surface = driver.harness().layer_shell.surfaces()[0].clone();
        assert!(!surface.is_configure_sent());
        assert!(surface.is_closed());
        assert!(driver.is_still_serving());
    }
}
