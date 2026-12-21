// SPDX-License-Identifier: Apache-2.0

//! A person's desktop session, booted under QEMU: a timer of the Clocks'
//! alarm service waking the suspended machine at its end (decision 0138,
//! measurement 0127), sound played and recorded through a card under the
//! sound services' confinement (decision 0220, measurement 0157), and the
//! compositor's frames drawn by their damage, each held to the same frame
//! drawn whole, and measured (roadmap M22.6, measurement 0155).

use atomos_testkit::qemu::workspace;

use crate::acceptance::desktop::a_desktop_machine;
use crate::acceptance::frames::frames_of_a_session;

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

    let at = workspace("built-alarms");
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

    let at = workspace("built-media");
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
    let at = workspace("frames-checked");
    let (machine, port, key) = a_desktop_machine(&at);
    frames_of_a_session(&machine, port, &key, true);
}

#[test]
#[ignore = "a measurement: run it with --ignored when measurement 0155 is taken again"]
fn a_desktop_session_s_frames_measured() {
    // Measurement 0155: the same session unchecked, its frame statistics
    // printed on lines that start with MEASURED 0155.
    let at = workspace("frames-measured");
    let (machine, port, key) = a_desktop_machine(&at);
    frames_of_a_session(&machine, port, &key, false);
}
