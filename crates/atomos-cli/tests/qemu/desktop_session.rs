// SPDX-License-Identifier: Apache-2.0

//! A person's desktop session, booted under QEMU: its start from power-on,
//! judged picture by picture (decision 0269, measurement 0187) -- the
//! firmware's logo held on the screen through the kernel until the
//! compositor takes it with the same picture and reveals the session
//! through it, on QEMU's standard VGA, whose mode set clears its memory,
//! and on a virtio GPU, which clears nothing; and a session that fails for
//! good giving the screen to the consoles --; a timer of the Clocks' alarm
//! service waking the suspended machine at its end (decision 0138,
//! measurement 0127); sound played and recorded through a card under the
//! sound services' confinement (decision 0220, measurement 0157); and the
//! compositor's frames drawn by their damage, each held to the same frame
//! drawn whole, and measured (roadmap M22.6, measurement 0155).

use atomos_qemu::machine::Display;
use atomos_testkit::qemu::{Machine, plain, workspace};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::booted::tail;
use crate::acceptance::desktop::{
    a_desktop_machine, a_desktop_machine_showing,
    a_session_that_cannot_start_gives_the_screen_to_the_consoles,
    a_stopped_session_leaves_its_handover_frame, from_power_on, handed_over_from_the_firmware,
    the_compositor_s_cost,
};
use crate::acceptance::frames::frames_of_a_session;

#[test]
fn a_desktop_machine_keeps_the_firmware_s_logo_until_its_session_fades_in_through_it() {
    // Decision 0269, from power-on, on QEMU's standard VGA: the firmware's
    // logo stays on the screen through the kernel -- no virtual console
    // takes it, the claim `desktop:screen/console` says so on the machine
    // -- until the compositor takes the screen with the same picture, its
    // handover frame, and reveals the session through it; no picture
    // between is black but at the mode set, which this card clears. The
    // screen is read as fast as QEMU answers, and the times and the
    // compositor's cost are said for measurement 0187. Then the session is
    // made to fail for good, and the consoles take the screen: no failure
    // leaves the logo standing.
    let at = workspace();
    let (mut machine, port, key) = a_desktop_machine(&at);
    let watched = from_power_on(&machine, std::time::Instant::now(), &at);
    handed_over_from_the_firmware(&watched, Display::Vga);
    the_screen_s_console_claimed(&machine);
    the_compositor_s_cost(&watched, port, &key);
    a_session_that_cannot_start_gives_the_screen_to_the_consoles(&machine, port, &key);
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
}

#[test]
fn on_a_gpu_that_keeps_its_buffer_the_handover_shows_no_black_picture_at_all() {
    // The same from power-on on a virtio GPU (`virtio-vga`), whose mode
    // set scans out the compositor's own buffer and clears nothing: not one
    // picture between the firmware's logo and the session is black; and
    // stopped, the session leaves its handover frame on the screen. The
    // laptop's i915, a real GPU's mode set, is stage 3's (decision 0269).
    let at = workspace();
    let (mut machine, port, key) = a_desktop_machine_showing(&at, Display::VirtioVga);
    let watched = from_power_on(&machine, std::time::Instant::now(), &at);
    handed_over_from_the_firmware(&watched, Display::VirtioVga);
    the_screen_s_console_claimed(&machine);
    the_compositor_s_cost(&watched, port, &key);
    a_stopped_session_leaves_its_handover_frame(&machine, port, &key);
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
}

/// That `machine` claimed no virtual console on its screen
/// (`desktop:screen/console`), read from its claims' summary: anywhere in
/// a line, as the serial line runs together what two writers said at once
/// -- the claim's answer after another's and the terminal's queries.
fn the_screen_s_console_claimed(machine: &Machine) {
    let said = plain(&machine.until(&["TESTD summary"], Timeout::Boot.duration()));
    let claim = "TESTD ok desktop:screen/console";
    let console = said
        .lines()
        .find_map(|line| line.find(claim).map(|at| &line[at..]))
        .unwrap_or_else(|| panic!("the screen's console was not claimed:\n{}", tail(&said)));
    println!("{console}");
}

#[test]
fn a_desktop_session_s_timer_wakes_the_suspended_machine_at_its_end() {
    // Decision 0138, and measurement 0127: `ada`, logged in, starts a timer
    // of 90 seconds through the alarm service's interface; the service asks
    // the broker to wake the machine 30 seconds before it ends; the machine
    // suspends to memory, and its real-time clock wakes it -- QEMU says
    // SUSPEND, then WAKEUP, and nothing of the host's asked for either --
    // and the timer ends. Then the breakers: a transient unit under the
    // service's name is refused while the unit is there, and the service's
    // own program run in another unit is refused by the broker, where the
    // unit's own process was held (the control).
    use crate::acceptance::alarms::{
        a_desktop_to_log_in_to, a_timer_wakes_the_machine, hardware_said, only_the_service_asks,
    };

    let at = workspace();
    let desktop = a_desktop_to_log_in_to(&at);
    hardware_said(&desktop);
    a_timer_wakes_the_machine(&desktop);
    only_the_service_asks(&desktop);
}

#[test]
fn a_desktop_session_plays_and_records_sound_through_its_card() {
    // Decision 0220, measurement 0157: `ada`, whose session the desktop
    // logs in on the first console, has the card by her seat -- in no group
    // that could give it to her. From an idle graph, the card's stream
    // closed, she plays a tone through PipeWire to the card's sink: the
    // kernel's playback stream runs and advances, and the sink's monitor
    // carries the tone at its frequency; the idle graph is then suspended
    // again, and the card's stream closed; she records from the card's
    // source; each sound service runs under its confinement, as the kernel
    // holds its process to it and scored live under its ceiling, with
    // nothing refused in its journal, and every claim the machine makes
    // holds, the media stack's among them; her session's apps autoplug none
    // of the decoders R22.18 refuses. Then the fault: PipeWire killed
    // by SIGKILL, started again as a new process, and the tone plays again.
    use crate::acceptance::media::{
        a_desktop_with_a_sound_card, a_killed_sound_server_comes_back,
        a_tone_plays_through_the_card, no_player_autoplugs_the_refused_decoders,
        the_card_is_hers_by_her_seat, the_card_is_the_default, the_card_records,
        the_idle_graph_suspends, the_sound_services_run_confined,
    };

    let at = workspace();
    let desktop = a_desktop_with_a_sound_card(&at);
    the_card_is_hers_by_her_seat(&desktop);
    the_card_is_the_default(&desktop);
    a_tone_plays_through_the_card(&desktop);
    the_idle_graph_suspends(&desktop);
    the_card_records(&desktop);
    the_sound_services_run_confined(&desktop);
    no_player_autoplugs_the_refused_decoders(&desktop);
    a_killed_sound_server_comes_back(&desktop);
}

#[test]
fn a_desktop_session_s_frames_drawn_by_their_damage_are_those_drawn_whole() {
    // Roadmap M22.6: the compositor, its check switched on, holds every
    // frame it draws by its damage to the same frame drawn whole, while the
    // session's apps draw and a sentence is typed -- and none differs.
    let at = workspace();
    let (machine, port, key) = a_desktop_machine(&at);
    frames_of_a_session(&machine, port, &key, true);
}

#[test]
#[ignore = "a measurement: run it with --ignored when measurement 0155 is taken again"]
fn a_desktop_session_s_frames_measured() {
    // Measurement 0155: the same session unchecked, its frame statistics
    // printed on lines that start with MEASURED 0155.
    let at = workspace();
    let (machine, port, key) = a_desktop_machine(&at);
    frames_of_a_session(&machine, port, &key, false);
}
