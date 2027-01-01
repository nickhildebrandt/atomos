// SPDX-License-Identifier: Apache-2.0

//! The probe of archreview-r178-8 (c): what the compositor's PipeWire
//! client may reach. Not a test of record.

use atomos_testkit::qemu::workspace;

#[test]
fn the_compositor_s_pipewire_client_probed() {
    let at = workspace();
    let desktop = crate::acceptance::media::a_desktop_with_a_sound_card(&at);
    crate::acceptance::media::the_card_is_hers_by_her_seat(&desktop);
    println!("{}", crate::acceptance::media::the_card_is_the_default(&desktop));
    crate::acceptance::portal::probe_the_compositor_s_pipewire_client(&desktop);
}
