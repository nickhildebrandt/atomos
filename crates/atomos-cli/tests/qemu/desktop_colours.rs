// SPDX-License-Identifier: Apache-2.0

//! A desktop machine's wide panel, booted under QEMU: its colours mapped
//! by a pass of the composition on a GPU without a colour pipeline, every
//! pixel (decision 0430, REQ-DISPLAY-13). Kept apart from the session's
//! own tests of `desktop_session.rs`, whose start, sessions and apps fill
//! its file.

use atomos_qemu::machine::Display;
use atomos_testkit::qemu::{self, Machines, plain, workspace};

use crate::acceptance::booted::{nothing_failed_to_start, powered_off_and_judged};
use crate::acceptance::desktop::{DesktopMachine, MEMORY, a_desktop_machine_on};

#[test]
fn on_a_wide_panel_without_a_colour_pipeline_every_pixel_is_mapped_by_the_pass() {
    // Decision 0430, REQ-DISPLAY-13 (screencolour's review, finding 4): on
    // a virtio GPU, whose CRTC has no colour pipeline, the monitor's EDID
    // QEMU's -- sRGB declared, the screen shown as drawn and said so --,
    // then the kernel told a Display P3 panel's EDID for the connector by
    // `drm.edid_firmware` and the monitor plugged again: the kernel reads
    // the override, the compositor says the head is mapped by a pass with
    // the panel's figures, and every pixel of the screen, the Calculator
    // open, is the one before mapped onto P3 by the module's own matrix.
    // The breaker: the screen as drawn, held to itself, is refused.
    use crate::acceptance::panel_colours::a_wide_panel_s_colours_are_mapped_by_the_pass;
    use crate::acceptance::scaled::DENSE;

    let _machines = qemu::declared(Machines::of(1, MEMORY, Display::VirtioVga));
    let at = workspace();
    let DesktopMachine {
        mut machine,
        port,
        key,
        ..
    } = a_desktop_machine_on(&at, vec![DENSE]).session();
    a_wide_panel_s_colours_are_mapped_by_the_pass(
        &mut machine,
        port,
        (&key, &at.join("keys/ssh-root")),
    );
    nothing_failed_to_start(&plain(&machine.said()), &machine);
    powered_off_and_judged(&mut machine);
}
