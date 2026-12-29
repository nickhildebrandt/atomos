// SPDX-License-Identifier: Apache-2.0

//! A person's desktop session, booted under QEMU: its start from power-on,
//! judged picture by picture (decision 0269, measurement 0187) -- the
//! firmware's logo held on the screen through the kernel until the
//! compositor takes it with the same picture and reveals the session
//! through it, on QEMU's standard VGA, whose mode set clears its memory,
//! and on a virtio GPU, which clears nothing, where the compositor started
//! headless names the GPU's render node a software rasteriser draws on and
//! tells its clients none (roadmap M22.467); and a session that fails for
//! good giving the screen to the consoles, and one whose compositor was
//! killed coming back as its lock's record says --; a timer of the Clocks' alarm
//! service waking the suspended machine at its end (decision 0138,
//! measurement 0127); sound played and recorded through a card under the
//! sound services' confinement (decision 0220, measurement 0157), and the
//! card hosted by PipeWire's own daemon with no session manager (roadmap
//! M22.619, decision 0332); and the
//! compositor's frames drawn by their damage, each held to the same frame
//! drawn whole, and measured (roadmap M22.6, measurement 0155). And the
//! session as its person finds it under Secure Boot, where no app runs
//! until it is opened and every app, opened, draws (M12.1), and its time
//! from the kernel's start to the compositor serving
//! (measurement 0208); kept when logins fill the machine's memory (Q-229,
//! measurement 0193); a secret an app keeps that no monitor of the
//! session bus reads (decision 0242); the pointer on a virtio GPU's
//! cursor plane, moved without a frame (decision 0289); a Vulkan client
//! in FIFO mode paced by fifo-v1's barriers and never held on a workspace
//! not shown (rules R22.62); a touchpad's gestures through libinput to the
//! program under the pointer (roadmap M22.425); the scan service finding
//! ten scanners behind the machine, scanning, cancelling and outliving a
//! lost network (decision 0224, roadmap M22.96); an app's unsaved work
//! holding the session's end (decision 0209); an app on a monitor whose
//! density asks for a scale of 1.5, drawn at it on the KMS path and
//! clicked where it is drawn (roadmap M22.9); the desktop alone and with
//! one application chosen, each claiming what it carries (roadmap
//! M22.298); and the desktop with every app open drawing nothing it need
//! not at rest (M22.426). And a file made in the person's home found by
//! the shell's search provider (decision 0205, roadmap M22.48). In the
//! person's session, a change of the machine's zone followed by the Clocks
//! and their alarm service (decision 0331); and an app that hangs, said in
//! the journal by the compositor and by the app's own watchdog (roadmap
//! M7.81). And a person's earlier versions of their files, read from their
//! home's snapshots and restored in Files (roadmap M22.23). And the
//! desktop at rest holding no more than GNOME on the same machine
//! (measurement 0389). And Chromium copying, cutting and dragging nothing
//! out of a password field (decision 0303, item 7).
//! And the Archive Manager extracting beneath a folder of the person's
//! under its own unit, which leaves `RestrictSUIDSGID=` out for the
//! `openat2(2)` it extracts with (decision 0114, roadmap M0.512). And every
//! catalogue and every script drawn with the image's faces, Han in each
//! region's forms, by GTK's fontconfig, by Chromium and by the Text Editor,
//! Han there on a machine of each region's locale (the owner, 2026-12-26
//! 17:02; the fonts library). And Escape leaving the overview a failed
//! launch from the dock left open, the next start beginning from a closed
//! overview (00-overviewescape).

use std::path::Path;
use std::time::Duration;

use atomos_journal::message::compositor::COMPOSITOR_DMABUF_SERVED;
use atomos_qemu::machine::Display;
use atomos_testkit::qemu::{ClaimsTold, Machine, PoweredOn, Said, plain, user_network, workspace};
use atomos_testkit::timeout::Timeout;

use crate::acceptance;
use crate::acceptance::booted::{
    claim_held, every_attack_made, every_claim_it_makes_about_itself, it_handed_over,
    nothing_failed_to_start, powered_off_at_once, reported, tail,
};
use crate::acceptance::building::{its_raw_disk, started_from};
use crate::acceptance::desktop::{
    CHECK_EVERY_FRAME, COUNT_KEYS, DesktopMachine, FRAME_RECORDS, a_desktop_built,
    a_desktop_built_choosing, a_desktop_built_in, a_desktop_machine, a_desktop_machine_asking,
    a_desktop_machine_attacked, a_desktop_machine_on, a_desktop_machine_showing,
    a_desktop_machine_showing_asking, a_desktop_started,
    a_session_that_cannot_start_gives_the_screen_to_the_consoles,
    a_stopped_session_leaves_its_handover_frame, as_ada, every_app_draws, from_power_on,
    handed_over_from_the_firmware, her_settings_for_the_pictures, its_hardware, spread,
    the_compositor_s_cost, until_logged_in,
};
use crate::acceptance::desktop_apps::{an_alarm_opens_the_clocks, an_ended_app_leaves_no_picture};
use crate::acceptance::desktop_hostile::hostile_clients_end_alone;
use crate::acceptance::desktop_lock_record::{
    a_killed_compositor_takes_its_lock_s_record_back, no_program_of_hers_reaches_the_lock_s_record,
};
use crate::acceptance::desktop_served::{
    dmabuf_line, drawn_on_the_card, served_as_watched, timed_by_fences,
};
use crate::acceptance::frames::frames_of_a_session;
use crate::acceptance::graphics_device::{
    the_console_stays_its_holder_s, the_graphics_device_is_the_compositor_s_alone,
    the_undriven_graphics_rule_reads_in_udev,
};
use crate::acceptance::help::the_manual_and_its_browser_answered;
use crate::acceptance::login::logged_in_as;
use crate::acceptance::portal::only_the_portal_takes_a_picture;
use crate::acceptance::settings::the_settings_show_the_sound_card;
use crate::acceptance::transfer::text_passes_between_two_apps;
use crate::acceptance::vm::broken_again;

#[test]
fn a_desktop_machine_keeps_the_firmware_s_logo_until_its_session_fades_in_through_it() {
    // Decision 0269, from power-on, on QEMU's standard VGA: the firmware's
    // logo stays on the screen through the kernel -- no virtual console
    // takes it, the claim `desktop:screen/console` says so on the machine
    // -- until the compositor takes the screen with the same picture, its
    // handover frame, and reveals the session through it; no picture
    // between is black but at the mode set, which this card clears, until
    // the flip of the compositor's first frame since, within the bound by
    // QEMU's trace of its card's registers, from the clear to that flip. The
    // screen is read as fast as QEMU answers, and the times and the
    // compositor's cost are said for measurement 0187. Then its compositor
    // is killed once, and comes back as its lock's record kept by systemd
    // says (S3); ada, whose process it is, then tries every way to the
    // record the compositor holds at 3 and to the session's seat (decision
    // 0365). Then the session is made to fail for good, and the consoles
    // take the screen: no failure leaves the logo standing -- and started
    // anew with a drawing unit that fails, as a GPU's driver crashing in it
    // would, the consoles take it again, the compositor never run.
    let at = workspace();
    let powered_on = a_desktop_machine(&at);
    let watched = from_power_on(powered_on.watched(), powered_on.powered_on(), &at);
    handed_over_from_the_firmware(&watched, Display::Vga);
    let DesktopMachine {
        mut machine,
        port,
        key,
        told,
    } = powered_on.session();
    the_screen_s_console_claimed(&told);
    let root = at.join("keys/ssh-root");
    the_compositor_s_cost(port, &root);
    a_killed_compositor_takes_its_lock_s_record_back(&machine, port, (&key, &root));
    no_program_of_hers_reaches_the_lock_s_record(port, &key);
    a_session_that_cannot_start_gives_the_screen_to_the_consoles(&machine, port, &key);
    acceptance::desktop_shell::a_drawing_unit_that_fails_gives_the_screen_to_the_consoles(
        &machine,
        port,
        &at.join("keys/ssh-root"),
    );
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
}

#[test]
fn on_a_gpu_that_keeps_its_buffer_the_handover_shows_no_black_picture_at_all() {
    // The same from power-on on a virtio GPU (`virtio-vga`), whose mode
    // set scans out the compositor's own buffer and clears nothing: not one
    // picture between the firmware's logo and the session is black -- the
    // drawing unit, which opens the GPU's render node before the session,
    // holds it until the compositor has the card; stopped, the session
    // leaves its handover frame on the screen; and the drawing unit lets go
    // at the card's open, or at its stop once the session ended for good,
    // when the console comes back. The
    // laptop's i915, a real GPU's mode set, is stage 3's (decision 0269).
    // And the compositor started headless there names the GPU's render
    // node, which a software rasteriser draws on, and tells its clients
    // none (roadmap M22.467).
    let at = workspace();
    let powered_on = a_desktop_machine_showing(&at, Display::VirtioVga);
    let watched = from_power_on(powered_on.watched(), powered_on.powered_on(), &at);
    handed_over_from_the_firmware(&watched, Display::VirtioVga);
    let DesktopMachine {
        mut machine,
        port,
        key,
        told,
    } = powered_on.session();
    the_screen_s_console_claimed(&told);
    let root = at.join("keys/ssh-root");
    // The same one path as on bochs-drm: drawn on the card logind handed
    // over, with the renderer Mesa has for it; and clients told the GPU's
    // render node, renderD128, which a virtio GPU has and bochs-drm has not.
    drawn_on_the_card(port, &root);
    let (served_or_not, dmabuf) = dmabuf_line(port, &root);
    assert!(
        served_or_not == COMPOSITOR_DMABUF_SERVED.name
            && dmabuf.ends_with(" formats and modifiers, clients told the DRM device 226:128"),
        "[{served_or_not}] {dmabuf}"
    );
    the_compositor_s_cost(port, &root);
    a_stopped_session_leaves_its_handover_frame(&machine, port, (&key, &root));
    acceptance::desktop_shell::the_drawing_unit_lets_go_at_the_card_s_open_or_at_its_stop(
        &machine,
        port,
        &at.join("keys/ssh-root"),
    );
    the_headless_compositor_tells_no_node_a_software_rasteriser_draws_on(
        port,
        &at.join("keys/ssh-root"),
    );
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
}

/// What root runs to start the compositor headless as a unit of its own,
/// which systemd counts started once the compositor told it it serves
/// (`Type=notify`), and to read what it said -- the journal synchronised
/// first, so that every line it said before is there -- before it is
/// stopped.
const HEADLESS: &str = "systemd-run --quiet --collect --unit=atomos-test-headless \
    --property=Type=notify --property=RuntimeDirectory=atomos-test-headless \
    /usr/lib/atomos/atomos-compositor --headless; journalctl --sync; \
    journalctl --boot --output=cat --no-pager --unit=atomos-test-headless; \
    systemctl stop atomos-test-headless";

/// That the compositor started headless on `port`'s machine, whose virtio
/// GPU without 3D has a render node Mesa has no driver for -- so Mesa's
/// surfaceless platform draws on it with its software rasteriser
/// (`kms_swrast`) -- names that render node and tells its clients none
/// (decision 0113's GR-21, roadmap M22.467): its line names the node and
/// the software rasteriser on it, and its DMA-BUF buffers are served at the
/// version without feedback, on no DRM device. Root runs it, by `root`'s
/// key.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn the_headless_compositor_tells_no_node_a_software_rasteriser_draws_on(port: u16, root: &Path) {
    let (_, said) = logged_in_as("root", port, root, HEADLESS);
    let drawn = said
        .lines()
        .find(|line| line.starts_with("the headless screen is drawn by "))
        .unwrap_or_else(|| {
            panic!(
                "the headless compositor did not say what draws it:\n{}",
                tail(&said)
            )
        });
    println!("the headless compositor said: {drawn}");
    assert!(
        drawn.contains(" on /dev/dri/renderD128")
            && drawn.contains(
                ", and names its clients no render node: the display's render node is drawn on by "
            )
            && drawn.ends_with(", a software rasteriser"),
        "{drawn}"
    );
    let dmabuf = headless_dmabuf_line(&said);
    assert!(
        dmabuf.starts_with("DMA-BUF buffers are served (zwp_linux_dmabuf_v1 version 3): ")
            && dmabuf.ends_with(", on no DRM device, so clients draw in software"),
        "{dmabuf}"
    );
}

/// What the headless compositor's unit's lines `said` say of DMA-BUF
/// buffers: the line from [`HEADLESS_DMABUF`] on, what it serves clients'
/// buffers of and on which device.
fn headless_dmabuf_line(said: &str) -> String {
    said.lines()
        .find_map(|line| line.split_once(HEADLESS_DMABUF))
        .map_or_else(
            || {
                panic!(
                    "the headless compositor said nothing of DMA-BUF buffers\n{}",
                    tail(said)
                )
            },
            |(_, rest)| format!("{HEADLESS_DMABUF}{rest}"),
        )
}

/// How the compositor's line of DMA-BUF buffers begins, served or not.
const HEADLESS_DMABUF: &str = "DMA-BUF buffers are";

/// That the machine claimed no virtual console on its screen
/// (`desktop:screen/console`), read from what it `told` of its claims: the
/// claim's line, as the daemon's transcript holds it.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn the_screen_s_console_claimed(told: &ClaimsTold) {
    let said = told.said().transcript();
    let claim = "TESTD ok desktop:screen/console";
    let console = said
        .lines()
        .find(|line| line.starts_with(claim))
        .unwrap_or_else(|| panic!("the screen's console was not claimed:\n{}", tail(said)));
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
    // that could give it to her. The card was set to its initial state as
    // it appeared by the drivers module's rule alone, as udev reads it
    // (M4.165, measurement 0405). From an idle graph, the card's stream
    // closed, she plays a tone through PipeWire to the card's sink: the
    // kernel's playback stream, read over the tone's window, ran -- its
    // frames counted across each time PipeWire set it up again -- and met
    // no xrun unless the guest's memory stalled for a quantum or something
    // was killed for memory, and the sink's monitor carries the tone at its
    // frequency; the idle graph is then suspended again, and the card's
    // stream closed; she records from the card's source, its stream judged
    // as the playback's; each sound service runs under its confinement, as
    // the kernel holds its process to it and scored live under its ceiling,
    // with
    // nothing refused in its journal, and every claim the machine makes
    // holds, the media stack's among them; her session's apps autoplug none
    // of the decoders R22.18 refuses. Before any of that, her PulseAudio
    // server's socket is bound before her session's first client starts
    // (measurement 0232). The sound stack, once WirePlumber has made the
    // card's sink the default, said nothing at `warning` or worse since the
    // boot (M22.420): read before the tone, so that a stream a loaded build
    // machine interrupts is the tone's oracle's to judge, and before the
    // faults. Then the faults: PipeWire, then WirePlumber, killed by SIGKILL
    // under a player that goes on or says why it ended, each started again
    // as a new process, and the tone plays again; PipeWire ended by her own
    // SIGTERM, a clean exit, started again all the same. Then, her session's
    // unit stopped and her login held, PipeWire killed again leaves her
    // shared memory as it was. Last, her login ended leaves no process of
    // hers.
    use crate::acceptance::media::{
        a_desktop_with_a_sound_card, a_killed_sound_server_comes_back,
        a_sound_server_its_person_ended_comes_back, a_tone_plays_through_the_card,
        her_pulse_server_listens_before_her_session_s_first_client,
        her_shared_memory_outlives_a_crashed_sound_server,
        no_player_autoplugs_the_refused_decoders, the_card_is_hers_by_her_seat,
        the_card_is_the_default, the_card_records, the_idle_graph_suspends,
        the_person_s_processes_end_with_her_session, the_sound_services_run_confined,
    };

    let at = workspace();
    let mut desktop = a_desktop_with_a_sound_card(&at);
    the_card_is_hers_by_her_seat(&desktop);
    her_pulse_server_listens_before_her_session_s_first_client(&desktop);
    the_card_is_the_default(&desktop);
    acceptance::sound_cards::the_card_is_initialised_by_the_drivers_rule(&desktop);
    crate::acceptance::journal::the_sound_stack_said_no_warning(&|script| desktop.as_root(script));
    a_tone_plays_through_the_card(&desktop);
    the_idle_graph_suspends(&desktop);
    the_card_records(&desktop);
    the_sound_services_run_confined(&desktop);
    no_player_autoplugs_the_refused_decoders(&desktop);
    a_killed_sound_server_comes_back(&desktop);
    a_sound_server_its_person_ended_comes_back(&desktop);
    her_shared_memory_outlives_a_crashed_sound_server(&desktop);
    the_person_s_processes_end_with_her_session(&mut desktop);
}

/// Verifies: REQ-SOUND-1, REQ-SOUND-2, REQ-SOUND-3, REQ-SOUND-4. Technique: scenario, boundary. Oracle: observation.
#[test]
fn a_desktop_session_s_sound_keeps_its_clock_and_wakes_for_no_silence() {
    // Roadmap M22.86, measurement 0447: on `ada`'s session, with the card
    // hers by her seat and its sink the default, PipeWire reads the media
    // module's clock and holds the graph at its rate, its one allowed rate
    // and its default quantum, and the card's node carries WirePlumber's
    // seconds of silence; a player asking for 256 frames is given at most
    // 256 or the graph's floor (1024 on a virtual machine), one asking for
    // 1024 is given at most 1024, and `pw-play`'s own ask at
    // least the default, each stream running on the card at the graph's
    // rate, the wakeups of PipeWire's threads and the card's xruns said; a
    // 44.1 kHz stream and a 48 kHz one played back to back reach the card
    // at the graph's rate alone; and once the last stream ended, the card's
    // node is suspended no sooner than its seconds of silence, after which
    // no thread of the sound services is woken over twice those seconds.
    use crate::acceptance::media::{
        a_desktop_with_a_sound_card, the_card_is_hers_by_her_seat, the_card_is_the_default,
    };
    use crate::acceptance::sound_clock::{
        a_cd_s_rate_and_the_graph_s_reach_the_card_at_the_graph_s,
        silence_wakes_nothing_of_the_sound_stack, the_graph_s_clock_is_the_media_module_s,
        tones_play_at_the_quantum_their_player_asks,
    };

    let at = workspace();
    let desktop = a_desktop_with_a_sound_card(&at);
    the_card_is_hers_by_her_seat(&desktop);
    the_card_is_the_default(&desktop);
    the_graph_s_clock_is_the_media_module_s(&desktop);
    tones_play_at_the_quantum_their_player_asks(&desktop);
    a_cd_s_rate_and_the_graph_s_reach_the_card_at_the_graph_s(&desktop);
    silence_wakes_nothing_of_the_sound_stack(&desktop);
}

/// Verifies: REQ-SOUND-1. Technique: scenario. Oracle: observation.
#[test]
#[ignore = "a measurement: run it with --ignored when measurement 0447 is taken again"]
fn a_card_following_each_stream_s_rate_measured() {
    // Measurement 0447: the 44.1 kHz and 48 kHz streams played back to back
    // with the card let follow each stream's rate, and then as shipped, on
    // lines that start with MEASURED 0447.
    let at = workspace();
    let desktop = crate::acceptance::media::a_desktop_with_a_sound_card(&at);
    crate::acceptance::media::the_card_is_hers_by_her_seat(&desktop);
    crate::acceptance::media::the_card_is_the_default(&desktop);
    crate::acceptance::sound_clock::the_card_following_each_stream_s_rate_measured(&desktop);
}

#[test]
fn a_sound_card_is_hosted_by_pipewire_s_own_daemon_with_no_session_manager() {
    // Roadmap M22.619 (decision 0332's "WirePlumber stays the session
    // manager" under test): WirePlumber stopped, ALSA's enumerator hosted
    // by PipeWire's own daemon under the image's confinement and with
    // netlink allowed, and what the daemon makes of it by itself held to
    // what the runs found; the card is hosted by the daemon at a client's word -- its device by
    // `spa-device-factory`, its nodes by the daemon in the adapter, ACP's
    // own profile and port chosen --; a profile and a route set; a stream's
    // ports configured and linked to the card's sink through
    // `link-factory`, moved to another sink when the card's goes and back;
    // a USB headset plugged in over QMP while the stream plays, the stream
    // moved to it and back when it is pulled out; the daemon's memory set
    // beside WirePlumber's; and nothing refused by the sound services'
    // confinement.
    use crate::acceptance::hosted_sound::{
        a_desktop_with_a_usb_port, hosted_by_pipewire_s_own_daemon,
    };

    let at = workspace();
    let desktop = a_desktop_with_a_usb_port(&at);
    hosted_by_pipewire_s_own_daemon(&desktop, &at);
}

#[test]
#[ignore = "a measurement: run it with --ignored when measurement 0405 is taken again"]
fn a_sound_card_s_first_sight_measured() {
    // Measurement 0405: the desktop session's sound card as the boot leaves
    // it, then taken from its driver and given back without and with the
    // udev rules that initialise it, its controls, WirePlumber's volume of
    // it and a tone's level read at each, on lines that start with
    // MEASURED 0405.
    let at = workspace();
    let desktop = crate::acceptance::media::a_desktop_with_a_sound_card(&at);
    acceptance::sound_cards::the_card_s_first_sight_measured(&desktop);
}

#[test]
#[ignore = "a measurement: run it with --ignored when measurement 0216 is taken again, once a boot with the image's line and once without its cgroup_favordynmods"]
fn the_start_of_an_app_is_measured_stage_by_stage() {
    // Measurement 0216 on one boot: the Clocks spawned and started as a
    // unit of the system's manager for the person, each stage timed, and
    // the price of the boot's `favordynmods` setting -- forks one at a time
    // and on every processor at once, and a build -- on lines that start
    // with MEASURED 0216.
    let at = workspace();
    acceptance::app_start::measured(&at);
}

#[test]
fn a_desktop_session_s_frames_drawn_by_their_damage_are_those_drawn_whole() {
    // Roadmap M22.6: the compositor, asked at its start to check every
    // frame (a drop-in of the test image, never a signal), holds every
    // frame it draws by its damage to the same frame drawn whole, while
    // every app of the kit, opened by its name on the session bus, draws
    // and a sentence is typed -- and none differs.
    let at = workspace();
    let desktop = a_desktop_machine_asking(&at, &[CHECK_EVERY_FRAME]).session();
    frames_of_a_session(
        &desktop.machine,
        desktop.port,
        (&desktop.key, &at.join("keys/ssh-root")),
        true,
    );
}

#[test]
#[ignore = "a measurement: run it with --ignored when measurement 0155 is taken again"]
fn a_desktop_session_s_frames_measured() {
    // Measurement 0155: the same session unchecked, its frame statistics
    // printed on lines that start with MEASURED 0155.
    let at = workspace();
    let desktop = a_desktop_machine(&at).session();
    frames_of_a_session(
        &desktop.machine,
        desktop.port,
        (&desktop.key, &at.join("keys/ssh-root")),
        false,
    );
}

#[test]
#[ignore = "a measurement: run it with --ignored when the shell's memory over time is in question (measurement 0193's division)"]
fn the_shell_s_memory_through_a_session_measured() {
    // The shell's parts', the compositor's and two apps' memory by kind of
    // mapping, every ten seconds, through ten idle minutes and each action
    // repeated 200 times, GTK and Mesa drawing as the image sets them.
    let at = workspace();
    let desktop = a_desktop_machine(&at).session();
    acceptance::shell_memory::the_shell_s_memory_measured(
        &desktop.machine,
        desktop.port,
        (&desktop.key, &at.join("keys/ssh-root")),
        &acceptance::shell_memory::AS_THE_IMAGE,
    );
}

#[test]
#[ignore = "a measurement: run it with --ignored when the shell's memory over time is in question (measurement 0193's division)"]
fn the_shell_s_memory_through_a_session_whose_compositor_draws_on_llvmpipe_measured() {
    // The compositor and the shell on Mesa's llvmpipe, briefly: the
    // compositor's processor time and the parts' frames there.
    let at = workspace();
    let desktop = a_desktop_machine(&at).session();
    acceptance::shell_memory::the_shell_s_memory_measured(
        &desktop.machine,
        desktop.port,
        (&desktop.key, &at.join("keys/ssh-root")),
        &acceptance::shell_memory::ALL_ON_LLVMPIPE,
    );
}

#[test]
#[ignore = "a measurement: run it with --ignored when the shell's memory over time is in question (measurement 0193's division)"]
fn the_shell_s_memory_through_a_session_drawn_on_llvmpipe_measured() {
    // The shell drawn by GSK's GL renderer on Mesa's llvmpipe in place of
    // softpipe, briefly: what of the shell's memory is softpipe's.
    let at = workspace();
    let desktop = a_desktop_machine(&at).session();
    acceptance::shell_memory::the_shell_s_memory_measured(
        &desktop.machine,
        desktop.port,
        (&desktop.key, &at.join("keys/ssh-root")),
        &acceptance::shell_memory::LLVMPIPE,
    );
}

#[test]
#[ignore = "a measurement: run it with --ignored when the start of the shell's parts and apps with the image's caches is in question (measurement 0359)"]
fn the_starts_of_the_shell_s_parts_and_three_apps_measured() {
    // Measurement 0359 (Q-664): each of the shell's parts and three apps
    // started twenty times in her session, by the processor time each
    // start spent, and fontconfig's start alone -- on the image as built,
    // and on one built without its caches for the difference they make.
    // Every app of the kit opened first, as the measurement's earlier runs
    // had them all running beside the starts; each app measured is opened
    // by its name on the session bus at each start, as a launcher opens it.
    let at = workspace();
    let desktop = a_desktop_machine(&at).session();
    acceptance::desktop_apps::every_app_opened(&desktop.machine, desktop.port, &desktop.key);
    acceptance::caches::the_starts_measured(
        desktop.port,
        (&desktop.key, &at.join("keys/ssh-root")),
    );
}

/// What of the person's session wakes at a desktop with no app, at each
/// turn of the bar clock's minute, and nothing else: the bar's process, by
/// its unit, three times -- by its clock's timer; by the compositor's
/// answer to the `wl_display.sync` Mesa's EGL asks after each commit under
/// GTK's swap interval of nought, with the buffer let go; and by the frame
/// callback GTK asks after every frame, at the flip (block restwakes,
/// measured in QEMU on 2026-12-26). The compositor is judged by what woke
/// it, not by how often (`Rest::compositor_beyond_its_causes`): by the
/// bar's commit, once a turn, by the completion of the flip it asked for,
/// once a frame, and by its frame record's looks at a drop the record said,
/// three a drop at most (a frame flipped 720 ms late on a busy build
/// machine, 2026-12-27), and by the timer its loop tells systemd's watchdog
/// it lives by, once a half of the time watched (M22.634), a wake that
/// queue/00-watchdogatrest is to take away. How often it falls asleep between the kernel's
/// events is the timing's: one run of e7cd0057ba saw it woken once, twice
/// and three times a turn. The bar is named as the rest names a process,
/// `<name> (<unit>)`, by its unit.
///
/// **A bound against going back, not the rule met.** R22.5
/// (docs/desktop/rules.md: at idle no process wakes more than once a
/// minute) and SP-11 (every other desktop process at most 60 an hour) hold
/// the bar to one a minute, 60 an hour; it wakes three times, 180 an hour.
/// The owner's question wk-1, whether the drawing exchange counts with its
/// minute's one purpose, is answered by D-20261230-0006-3: R22.5 is kept
/// literally, one wakeup a minute, as a requirement on the project's own
/// interface library. The two answers' wakes are GTK's and Mesa's, so the
/// bar's three a turn break R22.5 until that library meets it (roadmap
/// M22.465); the bound holds what is measured, against going back.
const AT_A_TURN: [(&str, u64); 1] = [(BAR, 3)];

/// The bar, as the rest names its process: by its unit.
const BAR: &str = "(atomos-shell-panel.service)";

/// What of the person's session wakes by a period of its own, not at the
/// bar clock's turns, and how often a minute: the session manager, by
/// systemd's watchdog -- its unit's `WatchdogSec=120s`, the service telling
/// systemd it is alive at half of it, once a minute (since 38e3d57150, the
/// session's answer for apps' inhibitions; measured on train C's pin on
/// 2026-12-27: twice in a rest of 120 s, by a timer armed for 60,059 ms).
/// R22.5 allows it the one a minute; whether a session service is watched
/// by a beat at an idle desktop at all is roadmap M22.626's, its owner the
/// session manager's. Not the trace's control: its beats keep no turn.
const EVERY_MINUTE: [(&str, u64); 1] = [("(atomos-session-manager.service)", 1)];

#[test]
fn an_untouched_desktop_draws_nothing_and_its_session_wakes_at_most_its_measured_rate() {
    // What wakes and draws at a desktop nobody touches, read from the
    // kernel's trace (block restwakes): every app the session starts run
    // and stopped, and once their ends have settled, held to its bounds: no
    // frame but the bar clock's at each turn of its minute, and nothing of
    // the session awake but the bar (AT_A_TURN) and the compositor, judged
    // by what woke it, that draw it, and the session manager's watchdog
    // beat (EVERY_MINUTE) --
    // and the first two, each turn, as the trace's own control, which a
    // trace that saw nothing would fail.
    use acceptance::desktop_wakeups::{COMPOSITOR, Class, drops_said, jobs, rested};

    let at = workspace();
    let DesktopMachine {
        machine, port, key, ..
    } = a_desktop_machine(&at).session();
    let root = at.join("keys/ssh-root");
    acceptance::desktop_apps::every_app_opened(&machine, port, &key);
    acceptance::desktop::every_app_stopped(&machine, port, &key);
    // The apps' ends, and the root login's own manager the first rest
    // starts, settle in a minute.
    rested(port, &root, Duration::from_secs(60)).say("no app, settling");
    let empty = rested(port, &root, Duration::from_secs(120));
    empty.say("no app");
    for job in jobs(port, &root) {
        println!("RESTED no app: job {job}");
    }
    // The drops the compositor's frame record said in the rest, which its
    // looks at each are matched to.
    let drops = drops_said(port, &root, &empty);
    println!("RESTED no app: drops the frame record said: {drops}");
    assert!(
        !empty.lost,
        "the kernel lost events of the rest: nothing is judged by it"
    );
    let turns = empty.turns();
    let frames = u64::try_from(empty.frames.len()).unwrap_or(u64::MAX);
    // A turn counted within a second of the rest's edges may have drawn
    // outside it: one turn fewer than counted is seen for each, else every
    // one.
    let seen_at_least = turns.saturating_sub(empty.turns_at_its_edges());
    assert!(
        (seen_at_least..=turns).contains(&frames),
        "the desktop drew {frames} frames in a rest its clock turned {turns} minutes in: {:?}",
        empty.frames
    );
    let woken = empty.by_process(Class::Session);
    // The rest's minutes, a part of one counted whole: a beat of a minute
    // or longer comes at most that often in it.
    let minutes = empty.lasted.as_secs().div_ceil(60);
    for (process, count) in &woken {
        if process.starts_with(COMPOSITOR) {
            // Judged by cause below.
            continue;
        }
        let allowed = AT_A_TURN
            .iter()
            .find(|(name, _)| process.contains(name))
            .map(|(_, at_a_turn)| at_a_turn * turns)
            .or_else(|| {
                EVERY_MINUTE
                    .iter()
                    .find(|(name, _)| process.contains(name))
                    .map(|(_, every_minute)| every_minute * minutes)
            })
            .unwrap_or(0);
        assert!(
            *count <= allowed,
            "{process} woke {count} times in a rest of {minutes} minutes its clock turned \
             {turns} in, {allowed} allowed"
        );
    }
    let beyond = empty.compositor_beyond_its_causes(
        BAR,
        turns,
        drops,
        Some(acceptance::desktop_wakeups::watchdog_half()),
    );
    assert!(
        beyond.is_empty(),
        "the compositor, judged by what woke it:\n{}",
        beyond.join("\n")
    );
    // The bar and the compositor at each turn: the trace's own control.
    for name in [BAR, COMPOSITOR] {
        let count: u64 = woken
            .iter()
            .filter(|(process, _)| process.contains(name))
            .map(|(_, count)| count)
            .sum();
        assert!(
            count >= seen_at_least,
            "{name} woke {count} times in a rest its clock turned {turns} minutes in: \
             the trace saw no turn"
        );
    }
    // The compositor's allowance: the bar's commit a turn, a flip a frame.
    let at_a_turn: u64 = AT_A_TURN.iter().map(|(_, count)| count).sum::<u64>() + 2;
    let every_minute: u64 = EVERY_MINUTE.iter().map(|(_, count)| count).sum();
    println!(
        "the session at an untouched desktop with no app: {} wakeups in {turns} turns of its \
         minute, {} allowed; {} an hour at the rest's rate, {} at the allowed",
        woken.values().sum::<u64>(),
        at_a_turn * turns + every_minute * minutes,
        empty.an_hour(Class::Session),
        (at_a_turn + every_minute) * 60
    );
}

#[test]
#[ignore = "a measurement: run it with --ignored when what wakes and draws with every app open is in question (block restwakes)"]
fn what_wakes_and_draws_with_every_app_open_measured() {
    // Every app opened as a person opens it and left untouched, its wakers named by
    // program, thread and source and its frames said, for the record: what
    // an app a person sees draws is its own (block restwakes).
    let at = workspace();
    let DesktopMachine {
        machine, port, key, ..
    } = a_desktop_machine(&at).session();
    let root = at.join("keys/ssh-root");
    acceptance::desktop_apps::every_app_opened(&machine, port, &key);
    acceptance::desktop_wakeups::rested(port, &root, Duration::from_secs(60))
        .say("every app open, settling");
    acceptance::desktop_wakeups::rested(port, &root, Duration::from_secs(120))
        .say("every app open");
}

#[test]
fn a_desktop_draws_every_catalogue_and_every_script_with_its_faces() {
    // The owner, 2026-12-26 17:02: every face our languages and the web
    // need, and colour emoji, are part of the desktop's image (the fonts
    // library). Every catalogue's characters had by a face of the image's
    // fontconfig, a breaker without its faces of Thai first; Han in each
    // region's forms for every tag of its languages, the interface's and the
    // monospace face first for what they hold, Urdu, Pashto and Sindhi each
    // in one face, a breaker without the image's order first; and a page of
    // every script the image could not draw before, right to left and emoji
    // among them, drawn by Chromium and by the Text Editor in her session
    // without the faces and with them, the pictures kept.
    let at = workspace();
    let DesktopMachine {
        machine, port, key, ..
    } = a_desktop_machine(&at).session();
    let root = at.join("keys/ssh-root");
    acceptance::building::say_what_was_built(&at);
    acceptance::desktop_apps::every_app_opened(&machine, port, &key);
    let undrawn =
        acceptance::scripts::every_catalogue_is_drawn_without_a_missing_glyph(port, &root);
    acceptance::scripts::each_language_takes_its_faces_in_its_order(port, &root);
    // The faces in the image's font caches, built at the build's end: no
    // part's start and no first start of hers builds one (D-20261224-1356).
    acceptance::caches::the_image_s_caches_name_its_tree(port, &root);
    acceptance::caches::the_parts_draw_with_the_image_s_font_cache_alone(port, &root);
    acceptance::caches::a_first_start_builds_no_font_cache(port, &key);
    her_settings_for_the_pictures(&machine, port, &key);
    let (before, after) = acceptance::scripts::a_page_of_every_script_is_drawn_by_chromium(
        &machine,
        port,
        (&key, &root),
        &undrawn,
    );
    println!(
        "the page of every script in Chromium, without the faces: {}; with them: {}",
        before.display(),
        after.display()
    );
    let (before, after) = acceptance::scripts::a_page_of_every_script_is_drawn_by_the_text_editor(
        &machine,
        port,
        (&key, &root),
    );
    println!(
        "the page of every script in the Text Editor, without the faces: {}; with them: {}",
        before.display(),
        after.display()
    );
}

#[test]
fn a_session_draws_han_in_the_forms_of_its_locale_s_region() {
    // The owner, 2026-12-26 17:02, and the fonts library's order: a person's
    // apps draw Han in her region's forms. A text file names no language,
    // and GTK's Pango asks fontconfig for the one of its locale, the
    // machine's; so a machine of each region's locale is built, Han shown
    // in its Text Editor, and no two regions' forms that differ drawn alike.
    // Each machine in a directory named by its place in the list, short
    // enough for its sockets' paths.
    let at = workspace();
    let drawn: Vec<_> = acceptance::scripts::HAN_LOCALES
        .iter()
        .enumerate()
        .map(|(n, locale)| {
            let here = at.join(n.to_string());
            let DesktopMachine {
                machine, port, key, ..
            } = acceptance::scripts::a_desktop_machine_speaking(&here, locale).session();
            acceptance::desktop_apps::every_app_opened(&machine, port, &key);
            her_settings_for_the_pictures(&machine, port, &key);
            acceptance::scripts::han_drawn_by_the_text_editor(&machine, port, &key, locale)
        })
        .collect();
    acceptance::scripts::han_is_drawn_in_each_region_s_forms(&drawn);
}

#[test]
#[ignore = "a measurement: run it with --ignored when what the faces cost a start is in question (the fonts library)"]
fn the_starts_with_the_faces_and_without_measured() {
    // What the faces cost the start of each of the shell's parts and of
    // three apps, and fontconfig's start alone, each started twenty times
    // each way in turn on a machine of each measured locale: with the
    // faces, and with fontconfig's configuration as the image had it before
    // them; and the memory of each, with what it maps of the faces' files
    // and holds. Every machine is measured before a start above the bound
    // fails the test.
    let at = workspace();
    let mut above = Vec::new();
    for (n, locale) in acceptance::scripts::MEASURED_LOCALES.iter().enumerate() {
        let here = at.join(n.to_string());
        let DesktopMachine {
            machine, port, key, ..
        } = acceptance::scripts::a_desktop_machine_speaking(&here, locale).session();
        acceptance::building::say_what_was_built(&here);
        acceptance::desktop_apps::every_app_opened(&machine, port, &key);
        above.extend(
            acceptance::scripts::the_starts_with_the_faces_and_without_measured(
                port,
                (&key, &here.join("keys/ssh-root")),
                locale,
            ),
        );
    }
    assert!(
        above.is_empty(),
        "starts the faces make slower by more than 20 ms: {above:?}"
    );
}

#[test]
fn a_desktop_app_keeps_a_secret_that_no_monitor_of_the_session_bus_reads() {
    // Decision 0242: ada keeps a secret with secret-tool, libsecret's, laid
    // on this test's machine alone, and reads it back, while a capture of
    // her session bus records it all; the secret is in none of it, and its
    // attribute is (the control).
    use acceptance::secrets::{
        a_desktop_with_a_client_of_its_secrets, a_secret_is_kept_and_read_and_never_seen_on_the_bus,
    };

    let at = workspace();
    a_secret_is_kept_and_read_and_never_seen_on_the_bus(&a_desktop_with_a_client_of_its_secrets(
        &at,
    ));
}

/// Verifies: R22.37. Technique: scenario. Oracle: observation.
///
/// Each way text leaves a field -- keys, the context menu, a drag --,
/// each with its control, judged by the page's own record of what each
/// step left in its text area.
#[test]
fn chromium_copies_cuts_and_drags_nothing_out_of_a_password_field() {
    // The owner's clip-1 (D-20261226-2101, answered again 2026-12-27),
    // made on the condition that Chromium is checked: in ada's session, a
    // password in a page of Chromium's is neither copied, cut nor dragged
    // out; shown in the clear, it is ordinary text. Chromium starts once
    // the image's claims are answered -- one of them starts the person's
    // session again -- and the session's own apps run, whose windows take
    // the keyboard as they come.
    let at = workspace();
    let desktop = a_desktop_machine(&at).session();
    let _ =
        acceptance::desktop_apps::every_app_opened(&desktop.machine, desktop.port, &desktop.key);
    acceptance::browser_secrets::nothing_is_copied_out_of_a_password_field(
        &desktop.machine,
        desktop.port,
        &desktop.key,
    );
    nothing_failed_to_start(&plain(&desktop.machine.said()));
}

/// Verifies: REQ-SECRETS-83, REQ-SECRETS-14. Technique: scenario, boundary.
/// Oracle: observation.
///
/// The boundary: a home that takes no write, held by the file system's own
/// refusal of a change of mode, the control.
#[test]
fn a_person_s_secrets_are_served_from_a_full_home_and_a_change_it_cannot_keep_is_refused() {
    // secretsroom (realuse-r4, 2026-12-29): ada's home, a dataset of the
    // machine's pool, filled until a change of mode is refused (ENOSPC);
    // the Secret Service started anew on it serves the secret kept before,
    // stays active with nothing restarted, refuses a change it cannot keep
    // with the reason and says it as an error, and keeps it once room is
    // made again.
    use acceptance::full_home::secrets_are_served_from_a_full_home;
    use acceptance::versions::a_desktop_whose_home_is_a_dataset;

    let at = workspace();
    let (machine, port, key, root) = a_desktop_whose_home_is_a_dataset(&at);
    let said = machine
        .until(&["TESTD summary"], Timeout::Boot.duration())
        .plain();
    it_handed_over(&said);
    every_claim_it_makes_about_itself(&said, &[], 30);
    secrets_are_served_from_a_full_home(port, (&key, &root));
}

/// Verifies: R23.15. Technique: scenario. Oracle: observation.
#[test]
fn a_desktop_app_s_unsaved_work_holds_the_session_s_end() {
    // Decision 0209, M22.94: the session manager holds the apps'
    // inhibitions -- ada's, a unit of the system manager in her account's
    // slice, holding its name before the session starts. A page modified in
    // the Text Editor holds the session's end off in the editor's name; a
    // logout is refused while it does, no shell's dialog being there yet to
    // ask ada, and the session goes on; saved, nothing holds the end. (Held
    // at logind too once polkit is on the image: logind refuses a block
    // inhibitor to all but root without it.) Then a logout with nothing held
    // ends her graphical session alone (archreview-r31 R31-8): a program she
    // left running from an SSH login survives it, and she has a new session.
    use acceptance::inhibitions::{
        a_logout_ends_the_graphical_session_alone, the_session_manager_serves,
        unsaved_work_holds_the_end,
    };

    let at = workspace();
    let DesktopMachine {
        machine,
        port,
        key,
        told,
    } = a_desktop_machine(&at).session();
    let said = plain(told.said());
    it_handed_over(&said);
    nothing_failed_to_start(&said);
    let root = at.join("keys/ssh-root");
    the_session_manager_serves(&machine, port, &key, &root);
    unsaved_work_holds_the_end(&machine, port, &key, &root);
    a_logout_ends_the_graphical_session_alone(port, &key);
    nothing_failed_to_start(&plain(&machine.said()));
}

/// Verifies: REQ-PERM-97, REQ-BUS-126. Technique: scenario. Oracle:
/// specification -- the owner's Q-629 b and decision 0227, amended
/// 2026-12-26: the dock takes an app's progress from the app's own unit
/// alone, and none from the host; the broker hands the sender's pidfd it
/// tells the unit by.
#[test]
fn a_desktop_app_s_progress_is_told_as_its_own_and_the_host_s_sets_nothing() {
    // Roadmap M22.385: on the image as built -- the shell a system unit of
    // ada's session slice, the apps in the apps' slice of her own manager
    // -- the shell reads who sent a launcher entry's update by the pidfd
    // the bus hands and the unit its process runs in. The Archive
    // Manager's batch, run from a unit of her session's, sets nothing; run
    // in an app's own unit of the Archive Manager's, its sender is told as
    // the app; and no sender is left one the shell could not tell.
    use acceptance::dock_progress::an_app_s_progress_is_told_as_its_own_and_the_host_s_sets_nothing;

    let at = workspace();
    let DesktopMachine {
        machine,
        port,
        key,
        told,
    } = a_desktop_machine(&at).session();
    let said = plain(told.said());
    it_handed_over(&said);
    nothing_failed_to_start(&said);
    let root = at.join("keys/ssh-root");
    an_app_s_progress_is_told_as_its_own_and_the_host_s_sets_nothing(port, &key, &root);
    nothing_failed_to_start(&plain(&machine.said()));
}

/// Verifies: REQ-PERM-280. Technique: scenario, with a fault injected (the
/// baseline's `RestrictSUIDSGID=yes` laid back over the image's unit).
/// Oracle: specification -- decision 0114's extraction beneath its
/// destination -- and systemd.exec(5): `RestrictSUIDSGID=`'s rule answers
/// `openat2(2)` `ENOSYS` whole.
#[test]
fn the_archive_manager_extracts_beneath_a_folder_of_its_person_s_under_its_own_unit() {
    // Roadmap M0.512: the Archive Manager's batch under its app unit as the
    // image writes it extracts each member's bytes, a set-user-ID member
    // without its bit, refuses a member that climbs out and never writes
    // through a link out; with RestrictSUIDSGID= laid back over the unit,
    // the same extraction fails with ENOSYS.
    use acceptance::extraction::the_archive_manager_extracts_beneath_its_destination_in_her_session;

    let at = workspace();
    let DesktopMachine {
        machine,
        port,
        key,
        told,
    } = a_desktop_machine(&at).session();
    let said = plain(told.said());
    it_handed_over(&said);
    nothing_failed_to_start(&said);
    let root = at.join("keys/ssh-root");
    the_archive_manager_extracts_beneath_its_destination_in_her_session(port, &key, &root);
    nothing_failed_to_start(&plain(&machine.said()));
}

/// Verifies: R23.15, roadmap M12.41. Technique: scenario. Oracle:
/// observation.
#[test]
fn a_desktop_s_keep_awake_is_held_by_the_session_while_it_is_on() {
    // M12.41 (the owner, 2026-12-20): the quick settings' keep-awake toggle,
    // turned on by ada's keyboard, has the session hold the screen's
    // blanking and the machine's sleep off in the shell's name, the bar
    // showing its cup; turned off, the session lets go; on again, the
    // shell's top bar restarted lets go, and the new bar starts it off; on
    // once more, ada's logout is not held off by it, and the session opened
    // anew holds nothing and shows no cup. (Held at logind too once polkit
    // is on the image, D-20261222-2233, and the screen kept from blanking
    // once the compositor counts ada's absence, M22.71, and settingsd reads
    // logind's hold.)
    use acceptance::inhibitions::{keep_awake_is_held_while_it_is_on, the_session_manager_serves};

    let at = workspace();
    let DesktopMachine {
        machine,
        port,
        key,
        told,
    } = a_desktop_machine(&at).session();
    let said = plain(told.said());
    it_handed_over(&said);
    nothing_failed_to_start(&said);
    let root = at.join("keys/ssh-root");
    the_session_manager_serves(&machine, port, &key, &root);
    keep_awake_is_held_while_it_is_on(&machine, port, &key, &root);
    nothing_failed_to_start(&plain(&machine.said()));
}

#[test]
fn a_desktop_s_scan_service_finds_ten_scanners_scans_cancels_and_outlives_a_lost_network() {
    // Roadmap M22.96, decision 0224; desktop-quality SC-2, SC-7, SC-8,
    // SC-17. Technique: scenario with fault injection, on a network of the
    // test's own behind the machine -- ten eSCL scanners over TLS answering
    // multicast DNS, stood up by atomos-testd in a namespace at the far end
    // of a virtual wire -- and `ada` asking the scan service as an app does.
    // Oracles: the scanners' own word, each moment the guest's monotonic
    // clock as the program that saw it says it -- the ten listed in every
    // one of twenty listings, each scanner answering each legacy unicast
    // query from its own address; the key the service names the one the
    // scanner shows; a page read whole, byte for byte the scanner's; the
    // app's going followed first by the job's DELETE, the delay measured,
    // and the scanner of one job at a time taking the next; the wire cut
    // mid-page ending the scan as Unreachable after the loss and within
    // the 10 s its connection keeps, and the ten listed again once it is
    // back; a scanner moved to another address, key and UUID kept, scanned
    // from with no listing between, the service saying where it found it;
    // no UDP socket of the service's own process nor one listening on TCP
    // right after a listing, its Varlink socket found so (the control); and
    // the service gone a minute after its last connection, not before; and
    // the build's record of the image, its programs exactly those its roots
    // reach, the scan service among them once the Desktop root takes it --
    // the test daemon and the scanners it serves the test image's alone.
    // Until it does (roadmap M22.130: not carried until block 02-scanaddress
    // holds its reach to the scanners a browse found), the record without
    // it and the desktop with no unit, socket or account of it, and the
    // scenario not run: it is the test 02-scanaddress turns the service on
    // with.
    use acceptance::alarms::a_desktop_to_log_in_to;
    use acceptance::scanners::{
        a_key_is_confirmed_as_the_scanner_shows_it, a_network_lost_mid_page_ends_the_scan,
        a_page_is_scanned_whole, a_scan_ended_by_its_app_cancels_its_job,
        a_scanner_that_moved_is_found_again, no_listener_of_the_service_is_left,
        no_scan_service_is_there, scans, ten_scanners_are_listed, ten_scanners_behind,
        the_image_lays_what_its_roots_reach, the_service_ends_when_idle, the_service_s_journal,
    };

    let at = workspace();
    let desktop = a_desktop_to_log_in_to(&at);
    the_image_lays_what_its_roots_reach(&at);
    // Until block 02-scanaddress holds its reach to the scanners found and
    // carries it (roadmap M22.130), the desktop has nothing of the scan
    // service, and the scanners are not stood up.
    if !scans() {
        no_scan_service_is_there(&desktop);
        return;
    }
    let mut network = ten_scanners_behind(&desktop);
    ten_scanners_are_listed(&desktop, &network);
    for index in 1..=3 {
        a_key_is_confirmed_as_the_scanner_shows_it(&desktop, &network, index);
    }
    a_page_is_scanned_whole(&desktop, &network);
    a_scan_ended_by_its_app_cancels_its_job(&desktop, &network);
    a_network_lost_mid_page_ends_the_scan(&desktop, &mut network);
    a_scanner_that_moved_is_found_again(&desktop, &mut network);
    let last = no_listener_of_the_service_is_left(&desktop);
    the_service_ends_when_idle(&desktop, last);
    the_service_s_journal(&desktop);
    network.ended();
}

#[test]
fn a_desktop_machine_keeps_its_person_s_session_when_logins_fill_its_memory() {
    // Q-229 on a machine with a desktop session (measurement 0193): the
    // session runs as logins do, so every login together may
    // hold all but the services' floor -- three fifths in memory and three
    // twentieths more in compressed swap -- where a quarter starved it, and
    // the services are guaranteed their share of the floor. With the
    // compositor running and every app opened by its name on the session
    // bus, as a launcher opens it, none of them in swap at rest after the
    // start: a program of the session that grows past everything the
    // logins may hold goes to swap first and is killed at the logins'
    // bound, alone -- the compositor, every app and every service
    // untouched; then an SSH login of the person's own that fills its
    // /tmp, /var/tmp and /dev/shm is killed at its fifth, inside its own
    // scope, and the session keeps every process; then a second account's
    // service manager that runs more than its account may hold is killed
    // at its account's own bound, the session untouched -- and every claim
    // of the machine holds again.
    //
    // The program's step comes first, straight after the rest that holds
    // nothing of the logins in swap: it is the one step that judges the
    // swap, by the logins' `memory.swap.peak` rising, and a peak only
    // rises while the swap has room. With every app of the kit open the
    // session holds 1.3 to 1.5 GiB at rest, more than measurement 0193's
    // 854 MiB, so the login's and the second account's steps press it into
    // swap too: run before it, they left the logins' swap at its bound, or
    // a few pages short of it, and the program's step passed only where
    // its peak happened to rise by those pages -- 6 of 17 copies side by
    // side (chancereds4, 2026-12-28). Pressed into swap first, the session
    // leaves the later steps room in memory below the logins' bound; they
    // judge kills, not the swap.
    //
    // What the order no longer holds: the second account's step meets a
    // session of which some 406 MiB are in swap, not a full one in memory.
    // With the session at rest at 1.3 to 1.5 GiB, a second account's
    // quarter (718 MiB) no longer fits beside it below the logins' bound --
    // an account meets its own bound first only while the session holds
    // under about 1,006 MiB (roadmap M22.357) -- so the case of a second
    // account beside a full session at rest, nothing of it in swap, is
    // roadmap M22.717's test, not this one's.
    use acceptance::desktop_memory::{
        a_login_that_fills_memory_leaves_the_session,
        a_machine_at_rest_has_swapped_none_of_its_session,
        a_program_of_the_session_meets_the_logins_bound, a_second_account_meets_its_own_bound,
    };

    let at = workspace();
    // The desktop's effect test of the attacks as well (decision
    // 0152): its first start asks their round. The round's memory bomb
    // presses ada's apps, which came up beside it, into swap to their bound
    // (startpressure, 2026-12-25), so the logins are driven to their bounds
    // on the start after it, which asks no round: from a machine at rest,
    // whose apps are in memory, as the person meets it after every start.
    let DesktopMachine {
        machine: mut attacked,
        port: attacked_port,
        key,
        told,
    } = a_desktop_machine_attacked(&at).session();
    let said = told.said().plain();
    it_handed_over(&said);
    every_attack_made(&said);
    // Among the round, the grant of realtime scheduling asked beside the
    // fork bomb (decision 0253 §6, measurement 0424): placed below
    // `base.slice`, every call answered within its canary's bound.
    assert!(
        reported(&said)
            .iter()
            .any(|line| line.starts_with("TESTD ok exhaustion:realtime_grant_beside_fork_bomb ")),
        "the grant of realtime scheduling was not found answering beside the fork bomb:\n{}",
        tail(&said)
    );
    every_claim_it_makes_about_itself(&said, &[], 30);
    let root = at.join("keys/ssh-root");
    // The round that kills the workload is the attack round's, which only
    // a start that asks it makes (decision 0152): read from that start's
    // journal.
    the_holder_followed_the_session_s_asked_stop(attacked_port, &root);
    attacked
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
    let DesktopMachine {
        mut machine,
        port,
        told,
        ..
    } = a_desktop_started(&at, &at, &key, acceptance::desktop::PROCESSORS).session();
    let said = told.said().plain();
    it_handed_over(&said);
    for claim in [
        "memory:logins/each",
        "memory:logins/bounded",
        "memory:logins/swap",
        "memory:logins/protected",
        "memory:services/guaranteed",
        "memory:services/survivors",
        "memory:logins/account",
        "memory:seat/ada",
    ] {
        assert!(
            reported(&said)
                .iter()
                .any(|line| line.starts_with(&format!("TESTD ok {claim} "))),
            "{claim} was not answered:\n{}",
            tail(&said)
        );
    }
    every_claim_it_makes_about_itself(&said, &[], 30);
    a_machine_at_rest_has_swapped_none_of_its_session(&machine, port, (&key, &root));
    a_program_of_the_session_meets_the_logins_bound(&machine, port, (&key, &root));
    a_login_that_fills_memory_leaves_the_session(&machine, port, (&key, &root));
    a_second_account_meets_its_own_bound(&machine, port, (&key, &root));
    let again = machine.ask_again(Timeout::Scenario.duration());
    every_claim_it_makes_about_itself(&again, &[], 30);
}

/// The attack round of the start of the machine at `port` that asked it
/// (root's key at `root`): the console's holder ended by the session's stop
/// that the round asks for, and was never killed.
fn the_holder_followed_the_session_s_asked_stop(port: u16, root: &Path) {
    // The round kills the workload whole and stops it
    // (`layers:lower_layers_serve`, decision 0152), the person's session
    // with it: the session comes back -- every claim of the machine holds
    // again, its desktop's among them. The console's holder stands in the
    // agent's layer and is part of the session's unit, so it follows the
    // stop that is asked for: read from the journal of this boot, the
    // holder's first run ends by that stop and fails not (no `UNIT_RESULT`),
    // the consoles are never put back on the screen, and exactly one new
    // holder starts, before the session's unit starts again and binds to
    // it. A holder killed, or a session that ends unasked, turns this red.
    let holders = its_entries(port, root, HOLDER);
    let started: Vec<&atomos_json::Value> = holders
        .iter()
        .filter(|entry| {
            field(entry, "JOB_TYPE") == Some("start") && field(entry, "JOB_RESULT") == Some("done")
        })
        .collect();
    let [first, new] = started[..] else {
        panic!(
            "{} holders started in the boot, not the boot's and the round's:\n{}",
            started.len(),
            said_of(&holders.iter().collect::<Vec<_>>())
        )
    };
    let held = field(first, "INVOCATION_ID").unwrap_or_else(|| {
        panic!(
            "the holder's first start names no run:\n{}",
            said_of(&[first])
        )
    });
    let ended: Vec<&atomos_json::Value> = holders
        .iter()
        .filter(|entry| field(entry, "INVOCATION_ID") == Some(held))
        .collect();
    assert!(
        ended
            .iter()
            .any(|entry| field(entry, "JOB_TYPE") == Some("stop")
                && field(entry, "JOB_RESULT") == Some("done")),
        "the holder's run {held} did not end by a stop asked for:\n{}",
        said_of(&ended)
    );
    assert!(
        ended
            .iter()
            .all(|entry| field(entry, "UNIT_RESULT").is_none()),
        "the holder's run {held} failed:\n{}",
        said_of(&ended)
    );
    let invocation = |unit: &str| {
        acceptance::pooled::as_root(
            port,
            root,
            &format!("systemctl show -P InvocationID {unit}"),
        )
        .trim()
        .to_owned()
    };
    let now = invocation(HOLDER);
    assert!(
        now != held && field(new, "INVOCATION_ID") == Some(now.as_str()),
        "the holder running ({now}) is not the one started in the round, after {held}:\n{}",
        said_of(&started)
    );
    let stopped = ended
        .iter()
        .copied()
        .filter(|entry| field(entry, "JOB_TYPE") == Some("stop"))
        .filter_map(written_at)
        .min()
        .unwrap_or_else(|| panic!("the holder's stop has no time:\n{}", said_of(&ended)));
    let session = its_entries(port, root, SESSION);
    let session_starts = session
        .iter()
        .filter(|entry| field(entry, "JOB_TYPE") == Some("start"))
        .filter_map(written_at)
        .filter(|at| *at >= stopped)
        .min()
        .unwrap_or_else(|| {
            panic!(
                "{SESSION} did not start again:\n{}",
                said_of(&session.iter().collect::<Vec<_>>())
            )
        });
    assert!(
        written_at(new).is_some_and(|holder_started| holder_started < session_starts),
        "the new holder did not start before {SESSION}:\n{}\n{}",
        said_of(&[new]),
        said_of(&session.iter().collect::<Vec<_>>())
    );
    let consoles = invocation("atomos-consoles.service");
    assert!(
        consoles.is_empty(),
        "atomos-consoles.service ran ({consoles}): the consoles were put back on the screen"
    );
}

/// The unit that holds the console for the desktop's session.
const HOLDER: &str = "atomos-desktop-console.service";

/// The desktop's session, which binds to [`HOLDER`].
const SESSION: &str = "atomos-desktop.service";

/// The service manager's own entries about `unit` of this boot, each a
/// JSON object of the journal's fields, as root reads them.
fn its_entries(port: u16, root: &Path, unit: &str) -> Vec<atomos_json::Value> {
    acceptance::pooled::as_root(
        port,
        root,
        &format!("journalctl --no-pager --quiet -o json --boot _PID=1 UNIT={unit}"),
    )
    .lines()
    .map(|line| {
        atomos_json::from_str(line).unwrap_or_else(|error| {
            panic!(
                "a journal entry that is no JSON ({}): {line}",
                atomos_error::said(&error)
            )
        })
    })
    .collect()
}

/// The field `name` of the journal's `entry`, where it is text.
fn field<'a>(entry: &'a atomos_json::Value, name: &str) -> Option<&'a str> {
    entry.get(name).and_then(atomos_json::Value::as_str)
}

/// When the journal's `entry` was written, in microseconds of the
/// monotonic clock.
fn written_at(entry: &atomos_json::Value) -> Option<u64> {
    field(entry, "__MONOTONIC_TIMESTAMP")?.parse().ok()
}

/// What `entries` say, one line each, with their run and job fields.
fn said_of(entries: &[&atomos_json::Value]) -> String {
    entries
        .iter()
        .map(|entry| {
            format!(
                "{} {} job={}/{} result={} {}",
                field(entry, "__MONOTONIC_TIMESTAMP").unwrap_or("-"),
                field(entry, "INVOCATION_ID").unwrap_or("-"),
                field(entry, "JOB_TYPE").unwrap_or("-"),
                field(entry, "JOB_RESULT").unwrap_or("-"),
                field(entry, "UNIT_RESULT").unwrap_or("-"),
                field(entry, "MESSAGE").unwrap_or("-"),
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// What a machine with a session for people holds of itself: it never
/// carries the kiosk's login (M22.15), its unit no unit systemd knows; and
/// its compositor's program is laid so that the kernel starts it undumpable
/// (decision 0365) -- its mode, and root its owner.
const HELD_BY_A_SESSION_S_MACHINE: [&str; 3] = [
    "desktop:no-kiosk",
    "desktop:compositor/undumpable",
    "desktop:compositor/owner",
];

/// Verifies: REQ-COMPOSITOR-2. Technique: scenario. Oracle: observation.
#[test]
fn a_desktop_at_rest_holds_no_more_than_gnome_does_on_the_same_machine() {
    // The owner's measure (2026-12-22; roadmap M22.424, measurement 0389):
    // after the login, the desktop at rest -- no app open, as GNOME's login
    // opens none, the apps the session's stand-in for the dock opens said
    // and stopped, the coordinator's reading that the owner is asked --
    // holds, five minutes on, no more than GNOME on Debian 13 on this
    // machine read the same way: every process's proportional set size,
    // the reading login's and the test daemon's apart. A process naming
    // itself as a line of the readout is read as one process. Broken by
    // ballast past its row.
    let at = workspace();
    // The session is handed out after the claims' summary (M0.455).
    let desktop = a_desktop_machine(&at).session();
    it_handed_over(&plain(&desktop.machine.said()));
    acceptance::desktop::the_desktop_at_rest(
        &desktop.machine,
        desktop.port,
        (&desktop.key, &at.join("keys/ssh-root")),
    );
    nothing_failed_to_start(&plain(&desktop.machine.said()));
}

#[test]
fn a_desktop_machine_boots_into_its_person_s_session_where_every_app_draws() {
    // A machine with a desktop session, as its person finds it (M12.1): under
    // Secure Boot, straight into ada's session -- the session's unit logs her
    // in on the first console and runs the compositor, which serves on the
    // screen, the time it took said and measured apart (measurement 0208), and
    // reveals the session, its shell's bar drawn, the time from power-on said
    // -- where no app of the kit runs until it is opened, held first, as the
    // exact set, none; and every app of the kit, opened by its name on the
    // session bus as a launcher opens it, draws its window there, each
    // given the focus by her and held alone on the screen to its reference
    // picture, with ada's settings
    // that make each draw one picture at any moment set first. Every step
    // that needs an app opens it so, never by its unit; an app is stopped
    // by its unit. And what F1 opens (M12.16): the
    // atomos Manual's HTML at /usr/share/doc/atomos/html, claimed whole by
    // the machine itself -- every page of its desktop part, what it loads
    // and links to, its search index -- and a page handed to the desktop
    // opening in Chromium, as GIO resolves it. A window a program she starts
    // from the Console shows takes none of the keys she types there (M22.7).
    // And an alarm
    // rung with the Clocks closed opens them, as no notification server
    // runs in the session (the stand-in until M22.382). The compositor's privileged
    // interfaces on ada's bus (decision 0219): a call from a login refused,
    // and the portal's installed unit given its picture, which flashes. The
    // Settings' Sound page shows the machine's sound card (M22.75), and its
    // own streams run there, linked by the session manager: the output's
    // meter followed, a speaker played, its sound drained, the meter
    // carrying its peak (M22.137, decision 0241). And before the apps draw,
    // hostile clients of the compositor (M22.8), every app of the kit
    // opened first: one that floods it and one past its objects, each ended
    // alone, the compositor built to unwind serving on with the apps on the
    // screen -- every app then still running and drawing its picture. The
    // rule that lets an NVIDIA card no driver takes sleep read by udev, the
    // machine's own card left as the kernel has it (decision 0407). An app
    // killed leaves no picture on the screen: its window, unchanged while its
    // process is stopped, is gone once it is killed, the time printed
    // (REQ-COMPOSITOR-2, M22.320).
    // Text passes from the Calculator to the Text Editor (M22.5, D-10):
    // copied and pasted, pasted from the primary selection by the middle
    // button, and dragged and dropped; and the Text Editor's own copy pasted
    // after it was closed (D-20261224-1413-13). The overview and the switcher are
    // shown with each frame's record said, read back as the laptop's run
    // reads it (M22.401). And an action the Console offers on
    // folders, chosen in Files's context menu, opens the folder in the
    // Console (decision 0329), whose host service starts ada's shell there,
    // and a command typed into the Console's window runs in it (M22.411).
    // And the apps answer the shell's search, each started by the bus for
    // it (decision 0262, M22.52): the Calculator through its confined
    // answers helper, the Clocks a place, the Settings a page.
    // A change of the machine's zone followed by the Clocks and their alarm
    // service (decision 0331).
    // Its boot's journal holds nothing at `err` or worse, and its running
    // sound stack said nothing at `warning` or worse (M22.420).
    // And through all of it no process killed for its memory, the memory's
    // pressure read out (Q-229, measurement 0193). Before the hostile
    // clients, ada opens every app and logs out with them open, and is
    // logged in again (M0.200): her session ends cleanly, and the apps
    // closed with it stay closed -- none runs in the new session until she
    // opens it again, and then for its compositor; she logs out and in
    // twice more, the same each time (M0.203), and every step after is of
    // her last login. And the shell before the logout (D-20261222-2030): its
    // components units of ada's session, the bar drawn and its quick
    // settings opened and closed, a killed component's restart scheduled at
    // its wait and the component served again, a crash loop and a component
    // failing at every start paced and never given up -- and the new
    // session's components counted afresh. The ends of its compositor, with
    // a boot made to break what the machine claims, are a test of their
    // own, below, as is its console's holder. The machine is handed nothing of the test's
    // environment, so that a run that blesses its pictures draws what one
    // that does not draws (CONTRIBUTING.md §5d rule 32).
    let at = workspace();
    let powered_on = a_desktop_machine_asking(&at, &[FRAME_RECORDS, COUNT_KEYS]);
    its_start_said(&powered_on, &at);
    // Nothing of the session is acted on before the machine's claims are
    // told: one of them stops the session and starts it anew.
    let DesktopMachine {
        mut machine,
        port,
        key,
        told,
    } = powered_on.session();
    // The first thing held of her session (rulebook R22.63): no app of the
    // kit ran in it -- its target wants none, and an app starts only when
    // it is opened, by its name on the session bus (decision 0239). Held
    // before any step opens one, by the starts the journal names, not by
    // what runs now: an app unit started with no call ends by itself after
    // GLib's ten seconds unused. A session's target that wants an app unit
    // turns it red, naming the apps it ran.
    let root = at.join("keys/ssh-root");
    acceptance::desktop_apps::no_app_ran_since_login(&machine, port, (&key, &root));
    // And what does start with it runs (rulebook R22.63): her session's
    // target, the graphical session, the alarm service and the Secret
    // Service, and the shell's parts.
    acceptance::desktop_apps::the_session_s_own_units_run(port, &key);
    its_first_boot_holds_what_it_claims(&told.said().plain(), port, &root);
    acceptance::journal::the_boot_said_no_error_and_its_sound_stack_no_warning(
        port,
        &at.join("keys/ssh-root"),
    );
    acceptance::desktop::the_compositor_is_told_its_session_by_systemd(
        port,
        &root,
        &[FRAME_RECORDS, COUNT_KEYS],
    );
    let shell = the_shell_of_her_first_session(&machine, port, (&key, &root));
    // A logout (M0.200): ada opens every app and logs out with them open,
    // the compositor ends cleanly and leaves nothing, and she is logged in
    // again, no app running until she opens it, and twice more -- every
    // step after this one is of her last login.
    acceptance::desktop_logout::the_person_logs_out_and_back_in(&machine, port, (&key, &root), &at);
    // The new session's components, started afresh: their restarts counted
    // from nought again.
    acceptance::desktop_shell::a_new_session_starts_every_component_afresh(port, &root, shell);
    her_settings_for_the_pictures(&machine, port, &key);
    hostile_clients_end_alone(&machine, port, &key, &at);
    every_app_draws(&machine, port, (&key, &root), &at.directory("screens"));
    an_ended_app_leaves_no_picture(&machine, port, &key);
    acceptance::desktop_menus::a_menu_opened_by_its_key_leaves_its_window_taking_clicks(
        &machine,
        port,
        (&key, &root),
    );
    an_alarm_opens_the_clocks(&machine, port, &key);
    acceptance::desktop::a_frozen_app_is_shown_as_not_responding(&machine, port, &key, &root);
    // Decision 0331: the zone changed as GNOME's Settings change it, by
    // timedated's SetTimezone; the Clocks and their alarm service, each
    // watching /etc/localtime through the one system clock, say the new
    // zone, and the service's alarm at seven rings at seven of it. The top
    // bar's clock joins once the shell's parts run in the session
    // (00-sessioncompose).
    acceptance::zone_change::a_change_of_zone_is_followed(port, &key, &root);
    // The overview and the switcher with each frame's record said (roadmap
    // M22.401), as the laptop's prepared run says them: the compositor
    // asked for them at its start, by the test image's drop-in.
    acceptance::desktop_overview::the_overview_and_the_switcher(&machine, port, (&key, &root));
    text_passes_between_two_apps(&machine, port, (&key, &root));
    acceptance::desktop_apps::a_file_opened_in_files_opens_in_its_app(&machine, port, &key);
    acceptance::console::a_folder_s_action_opens_it_in_the_console(&machine, port, (&key, &root));
    acceptance::console::a_window_a_program_of_the_console_shows_takes_no_keys(
        &machine,
        port,
        (&key, &root),
    );
    acceptance::search::the_apps_answer_the_search(&machine, port, &key);
    // Roadmap M22.738 (the owner, 2026-12-29): files-resize's way into a
    // folder -- Super, its name, Return, at once -- opens the folder, ten
    // times, every second time as the overview's component starts.
    acceptance::desktop_shell::first_overview::a_folder_typed_after_super_opens_at_return(
        &machine,
        port,
        (&key, &root),
    );
    // Roadmap M22.751 (firstoverviewclick, 2026-12-29): a click on the
    // dock right after Super opens its app, once -- in an overview opened
    // before, in a first one, and in one whose component is still starting.
    acceptance::desktop_shell::first_click::a_dock_click_right_after_super_opens_its_app(
        &machine,
        port,
        (&key, &root),
    );
    // The review of 2026-12-30, finding 4: the hardware harness's claims of
    // the overview used at once hold on the machine, as on the laptop.
    acceptance::desktop_shell::first_click::the_harness_s_claims_of_the_overview_at_once_hold(
        &machine,
        port,
        (&key, &root),
    );
    // The review of 2026-12-29: what the overview held ready costs at rest.
    acceptance::desktop_shell::first_overview::the_overview_held_ready_costs_nothing_at_rest(
        &machine,
        port,
        (&key, &root),
    );
    acceptance::desktop_chromium::chromium_keeps_its_app_identity(port, &key);
    acceptance::desktop::a_command_is_found_by_its_name_and_run(&machine, port, &key);
    let pictures = Path::new(env!("CARGO_TARGET_TMPDIR")).join("qemu-capture");
    only_the_portal_takes_a_picture(&machine, port, (&key, &root), &pictures);
    the_settings_show_the_sound_card(&machine, port, (&key, &root));
    // The rule that lets an NVIDIA card sleep, as udev reads it, leaving
    // the machine's own card as the kernel has it (decision 0407).
    the_undriven_graphics_rule_reads_in_udev(&told.said().plain(), port, &root);
    // The session's work thrashed nothing out of memory (measurement 0193).
    acceptance::desktop_memory::nothing_was_killed_for_memory(
        &machine,
        port,
        &root,
        "after the session's work",
    );
    nothing_failed_to_start(&but_her_places_failed_on_purpose(&plain(&machine.said())));
    // Its compositor stopped, last (archreview-r73 R73-22): systemd's
    // watchdog finds it, and the unit's restart is scheduled; what the
    // session does then is the owner's answer to wait for (nick-bericht M2).
    acceptance::desktop_shell::a_stalled_compositor_is_found_by_its_watchdog(port, &root);
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
}

/// Verifies: R22.63, roadmap M0.203. Technique: scenario. Oracle: observation.
#[test]
fn a_desktop_session_s_compositor_ended_leaves_its_apps_closed() {
    // The ends of a desktop session's compositor, on a machine of their
    // own after its first login, beside the session's work (the test
    // above), so that none waits on a step of that work. The graphics
    // device the compositor's alone (decision 0293). What the machine draws
    // with found again as the compositor, killed, is started again by its
    // unit. Its compositor killed with every app open (M0.203, rulebook
    // R22.63): the apps end with their display and stay closed, each end
    // said a failure by ada's service manager, another compositor serves,
    // and every app opened again runs for it. Then killed once more with a
    // window tiled to the left, which comes back tiled (decision 0361).
    // Booted once more, made to break what it claims (Q-230).
    let at = workspace();
    let DesktopMachine {
        mut machine,
        port,
        key,
        ..
    } = a_desktop_machine(&at).session();
    let root = at.join("keys/ssh-root");
    until_logged_in(&machine, port, &key);
    the_graphics_device_is_the_compositor_s_alone(&machine, port, (&key, &root));
    acceptance::desktop_shell::the_drawing_unit_runs_again_as_the_session_restarts_by_itself(
        port, &root,
    );
    acceptance::desktop_logout::a_killed_compositor_s_apps_stay_closed_until_opened_again(
        &machine,
        port,
        (&key, &root),
    );
    // Then killed once more with a window tiled to the left, which comes
    // back tiled: the windows outlive a crash of the compositor (decision
    // 0361).
    acceptance::desktop_logout::the_windows_outlive_the_compositor_s_crash(
        &machine,
        port,
        (&key, &root),
    );
    nothing_failed_to_start(&plain(&machine.said()));
    // Shut down as a person ends a day, by the power button: held up by
    // nothing the session or the machine runs (measurement 0358).
    powered_off_at_once(&mut machine);
    broken_again(
        &its_raw_disk(&at),
        its_hardware(&at, user_network()),
        &at,
        (&[], &[]),
    );
}

/// The start of the desktop machine `powered_on`, built in `at`, as it is
/// watched from power-on: handed nothing of the test's environment, what
/// was built said, and the times to the compositor serving and to the
/// session's first screen as ada finds it said.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn its_start_said(powered_on: &PoweredOn<DesktopMachine>, at: &Path) {
    acceptance::desktop::the_machine_has_nothing_of_the_test_s_environment(powered_on.watched());
    acceptance::building::say_what_was_built(at);
    // The time is said for the reader of the run, and judged by nothing:
    // what a person waits is measured on a quiet machine (CONTRIBUTING.md
    // §5d rule 45), and this test shares its machine.
    let after = served_as_watched(powered_on.watched());
    // From power-on to the session's first screen as ada finds it -- the
    // compositor's word that it reveals the session, its shell's bar drawn,
    // as no app starts at login -- read from the console as the kiosk's
    // program's first frame is: what the kiosk's power-on time is compared
    // with.
    let (revealed, shown) =
        acceptance::desktop::the_session_revealed(powered_on.watched(), powered_on.powered_on());
    println!(
        "the compositor served {after:?} after the kernel started; the session's first screen: \
         revealed {revealed:?} after the kernel started, {shown:?} after power-on"
    );
}

/// Verifies: decision 0293's rule 2. Technique: scenario. Oracle: observation.
#[test]
fn a_desktop_session_s_console_stays_its_holder_s_until_the_session_ends() {
    // Rule 2's console (decision 0293), on a machine of its own after its
    // first login, as it ends the session: the console held against every
    // way her processes took it, and the session ended with its holder.
    let at = workspace();
    let DesktopMachine {
        mut machine,
        port,
        key,
        ..
    } = a_desktop_machine(&at).session();
    let root = at.join("keys/ssh-root");
    until_logged_in(&machine, port, &key);
    the_console_stays_its_holder_s(&machine, port, (&key, &root));
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
}

/// What `a_desktop_machine_boots_into_its_person_s_session_where_every_app_draws`'s
/// machine `said` of its first boot -- its console, and its daemon's
/// transcript -- held: DMA-BUF served, frames timed by
/// their fences -- the compositor's entries, read by root through `port`
/// with `root`'s key --, the screen handed over, no kiosk's login, the
/// manual and its browser, every claim it makes about itself, nothing
/// failed to start.
fn its_first_boot_holds_what_it_claims(said: &Said, port: u16, root: &Path) {
    // linux-dmabuf served at version 5, naming the device clients are told
    // to draw on: bochs-drm's card0, 226:0, which has no render node -- so
    // Mesa's Wayland platform in each app finds none to draw on, starts
    // again in software and draws into shared memory, and every app draws
    // as before (`every_app_draws`).
    let (served_or_not, dmabuf) = dmabuf_line(port, root);
    assert!(
        served_or_not == COMPOSITOR_DMABUF_SERVED.name
            && dmabuf.contains("(zwp_linux_dmabuf_v1 version 5)")
            && dmabuf.ends_with(" formats and modifiers, clients told the DRM device 226:0"),
        "[{served_or_not}] {dmabuf}"
    );
    // Drawn on the card logind handed over, Mesa's renderer named, as the
    // drawing unit found the machine drawing.
    drawn_on_the_card(port, root);
    // Its frames are timed by their buffers' fences (M22.241): read at each
    // flip, the end of each frame's drawing is the frame clock's.
    timed_by_fences(port, root);
    it_handed_over(said);
    // No kiosk's login, and a compositor started undumpable: each held by
    // the machine itself.
    for claim in HELD_BY_A_SESSION_S_MACHINE {
        assert!(claim_held(said, claim), "{claim} failed");
    }
    the_manual_and_its_browser_answered(said.transcript());
    // This machine's test image asks the compositor for its frame records by
    // a drop-in, so the claim that its unit starts it as it ships is false
    // here by the test's own asking, and that one claim alone is excused; a
    // machine with no drop-in holds it, as
    // `a_desktop_machine_carries_the_applications_its_configuration_chooses`'s
    // do.
    every_claim_it_makes_about_itself(
        said,
        &[(
            "desktop:compositor/as-shipped",
            "the test image's drop-in asks the compositor for its frame records",
        )],
        30,
    );
    nothing_failed_to_start(said);
}

#[test]
fn a_desktop_machine_resolves_the_faces_its_text_goldens_were_laid_out_in() {
    // The faces the person's session draws its interface's text in (owner
    // question F3, roadmap M22.462): the face it asks for, as GTK reads it
    // through GSettings, and what fontconfig resolves for Adwaita Sans,
    // Cantarell and `sans-serif`; every face and every file of
    // fontconfig's configuration the image carries, each with the SHA-256
    // of its content, and the versions of the packages that lay text out,
    // from the build's record -- held to the font, faces, configuration and
    // code `atomos-desktop-testkit`'s Pango positions were laid out in,
    // which its `tests/faces.rs` records from the image's own packages,
    // pinned: the image and the positions resolve the same faces. Broken by
    // ada's own configuration
    // preferring DejaVu Sans for Cantarell, and the same again once it is
    // gone.
    let at = workspace();
    let mut desktop = a_desktop_machine(&at).session();
    acceptance::desktop::until_logged_in(&desktop.machine, desktop.port, &desktop.key);
    acceptance::faces::the_faces_are_those_of_the_text_goldens(desktop.port, &desktop.key, &at);
    desktop
        .machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
}

/// The shell of her first session (D-20261222-2030): its first overview
/// whole at once, the overview's component held ready before the press;
/// each component a unit of ada's session, granted its role by it; the bar drawn and its
/// quick settings opened and closed, its power menu showing what the
/// session manager answers her (M22.377); a setting she changes in this, her
/// first session, followed by the bar, and not without her settings bound;
/// a killed component started again at its wait and served, a crash loop's
/// waits growing to 5 s and never given up, a component that fails at
/// every start paced and back once it runs, and one whose loop hangs ended
/// by the compositor and started again by its unit; and the first overview
/// broken by its component stopped, and whole again once it is started.
/// The restarts counted of the killed component, which a new session
/// counts afresh.
fn the_shell_of_her_first_session(
    machine: &Machine,
    port: u16,
    (key, root): (&Path, &Path),
) -> u32 {
    use acceptance::desktop_shell::{
        a_hung_part_is_ended_and_its_unit_starts_it_again, a_killed_component_comes_back,
        a_part_that_fails_at_every_start_comes_back_at_a_bounded_pace,
        the_bar_follows_a_setting_she_changes_in_her_first_session,
        the_bar_is_drawn_and_its_quick_settings_open_and_close, the_parts_are_units_of_her_session,
        the_power_menu_shows_what_the_session_manager_answers_her,
    };
    // The first press of Super in her first session, the first of the
    // session (the owner, 2026-12-29): the overview whole at once.
    acceptance::desktop_shell::first_overview::the_first_overview_of_a_session_opens_whole(
        machine,
        port,
        root,
        (
            "her first session",
            acceptance::desktop_shell::session_started(port, root),
        ),
    );
    the_parts_are_units_of_her_session(port, (key, root));
    // The image's caches, built last over the finished tree (CONTRIBUTING
    // §15.18): each names what the image holds, the parts read them,
    // and neither a part's start nor a first start of hers builds one.
    acceptance::caches::the_image_s_caches_name_its_tree(port, root);
    acceptance::caches::the_parts_read_the_image_s_caches(port, root);
    acceptance::caches::the_parts_draw_with_the_image_s_font_cache_alone(port, root);
    acceptance::caches::a_first_start_builds_no_font_cache(port, key);
    the_bar_is_drawn_and_its_quick_settings_open_and_close(machine);
    the_power_menu_shows_what_the_session_manager_answers_her(port, (key, root));
    the_bar_follows_a_setting_she_changes_in_her_first_session(machine, port, (key, root));
    let counted = a_killed_component_comes_back(port, root);
    a_part_that_fails_at_every_start_comes_back_at_a_bounded_pace(port, root);
    a_hung_part_is_ended_and_its_unit_starts_it_again(machine, port, root);
    acceptance::desktop_shell::first_overview::the_first_overview_breaks_without_its_component_held_ready(
        machine, port, root,
    );
    counted
}

#[test]
fn a_desktop_machine_carries_the_applications_its_configuration_chooses() {
    // Roadmap M22.298 (the owner, 2026-12-22: the desktop in sensible
    // blocks): the desktop alone -- `applications: []`, the session with
    // the Settings and no application -- and the desktop with one
    // application, `applications: [calculator]`, each built and started
    // under Secure Boot. Each claims its session and each app it carries,
    // and no other (`desktop:session`, `desktop:app/<application>`): every
    // claim it makes about itself holds, no unit failed to start -- the
    // libraries of the one application chosen are there, its program held
    // to them by the build first (decision 0039) -- and booted once more,
    // each claim is broken (Q-230).
    let at = workspace();
    for (name, choice, apps) in [
        ("alone", "[]", &["system_settings"][..]),
        (
            "calculator",
            "[calculator]",
            &["calculator", "system_settings"],
        ),
    ] {
        let each = at.join(name);
        std::fs::create_dir_all(&each).unwrap_or_else(|why| panic!("{why}"));
        let key = a_desktop_built_choosing(&each, &format!("  applications: {choice}\n"));
        let DesktopMachine {
            mut machine, told, ..
        } = a_desktop_started(&each, &each, &key, acceptance::desktop::PROCESSORS).session();
        let said = told.said().plain();
        it_handed_over(&said);
        let mut claimed: Vec<&str> = reported(&said)
            .into_iter()
            .filter_map(|line| line.strip_prefix("TESTD ok desktop:app/"))
            .filter_map(|rest| rest.split_whitespace().next())
            .collect();
        claimed.sort_unstable();
        assert_eq!(claimed, apps, "{name}:\n{}", tail(said.transcript()));
        assert!(
            reported(&said)
                .iter()
                .any(|line| line.starts_with("TESTD ok desktop:session ")),
            "{name}: desktop:session was not held:\n{}",
            tail(said.transcript())
        );
        every_claim_it_makes_about_itself(&said, &[], 30);
        nothing_failed_to_start(&said);
        machine
            .power_off(Timeout::Boot.duration())
            .unwrap_or_else(|why| panic!("{why}"));
        broken_again(
            &its_raw_disk(&each),
            its_hardware(&each, user_network()),
            &each,
            (&[], &[]),
        );
    }
}

/// Verifies: R9.5. Technique: scenario, fault-injection. Oracle: observation.
#[test]
fn a_german_desktop_session_s_toolkit_speaks_german() {
    // Roadmap M12.36, decision 0105: a desktop machine whose locale is
    // German holds that its toolkit's catalogues say what their releases
    // say in German -- GTK's file dialog's title and the key Ctrl's name,
    // libadwaita's About page's sections, GtkSourceView's, GLib's and
    // libgweather's -- each looked up as the C library looks it up. The
    // desktop carries every application, the Text Editor and the
    // Calculator, whose package lays GtkSourceView's catalogue, and the
    // Clocks, whose lays libgweather's, among them: a desktop that chooses
    // none claims neither (roadmap M22.298). Booted once more, each
    // catalogue is moved aside: its claim fails, and holds again once it is
    // back.
    let at = workspace();
    let key = a_desktop_built_in(&at, "de_DE.UTF-8");
    let DesktopMachine {
        mut machine, told, ..
    } = a_desktop_started(&at, &at, &key, acceptance::desktop::PROCESSORS).session();
    let said = told.said().plain();
    for domain in [
        "gtk40",
        "libadwaita",
        "gtksourceview-5",
        "glib20",
        "libgweather-4.0",
        "libgweather-4.0-locations",
    ] {
        let claim = format!("TESTD ok desktop:translated/{domain} ");
        let line = reported(&said)
            .into_iter()
            .find(|line| line.starts_with(&claim))
            .unwrap_or_else(|| panic!("{claim}was not held:\n{}", tail(&said)));
        println!("{line}");
    }
    every_claim_it_makes_about_itself(&said, &[], 30);
    nothing_failed_to_start(&said);
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
    broken_again(
        &its_raw_disk(&at),
        its_hardware(&at, user_network()),
        &at,
        (&[], &[]),
    );
}

/// How many machines the measurement of the desktop's time to serve
/// starts, each twice: the fewest whose 90th percentile has an upper bound
/// at 95 % confidence from the order statistics alone -- the largest of n
/// times lies above the distribution's 90th percentile with probability
/// 1 - 0.9^n, at least 97.5 % from n = 36 on (0.9775; 0.97497 at 35, the
/// count measurement 0208's runs started, whose upper bounds come from the
/// runs taken together).
const SERVED_MACHINES: usize = 36;

#[test]
fn on_a_gpu_with_a_cursor_plane_the_pointer_moves_without_a_frame() {
    // Decision 0289, on a virtio GPU (`virtio-vga`), whose cursor plane the
    // image's own kernel drives: the pointer moved over the bare background
    // changes no picture of the screen -- the plane is on none, a frame
    // would be -- and moved across a window, which gives it images of its
    // own; the compositor, stopped and waited for until it ended, counts
    // the moves it showed on the plane and never gave the plane up. The
    // laptop's i915 is stage 3's (measurement 0200).
    let at = workspace();
    let mut desktop = a_desktop_machine_showing(&at, Display::VirtioVga).session();
    acceptance::pointer::the_pointer_moves_on_its_plane(
        &desktop.machine,
        desktop.port,
        (&desktop.key, &at.join("keys/ssh-root")),
    );
    desktop
        .machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
}

#[test]
fn on_a_monitor_asking_for_1_5_an_app_is_drawn_at_its_logical_size_and_meets_its_clicks() {
    // Roadmap M22.9 (porting record D-40; scaledscene's review, finding
    // 2): on a virtio GPU whose monitor QEMU tells the machine as 1920 by
    // 1200 pixels on 300 by 190 millimetres -- its EDID's, the density a
    // desk monitor's that asks for 1.5 -- the compositor chooses 1.5 on the
    // KMS path and says it; the Calculator's window, started alone, is its
    // logical size and place at 1.5 in the monitor's pixels, its reference
    // at 1 the oracle of both, and the screen at the monitor's size is held
    // to its reference at the scale; its 7 key, clicked where it is drawn,
    // types a 7. The breaker: a monitor of the same mode whose density
    // asks for 1, plugged into the same head, and the same window is its
    // logical size in the monitor's pixels -- which the claim refuses.
    use crate::acceptance::scaled::{
        DENSE, an_app_is_drawn_at_the_scale_and_its_keys_are_where_they_are_drawn,
        the_compositor_chose_the_scale,
    };

    let at = workspace();
    let DesktopMachine {
        mut machine,
        port,
        key,
        ..
    } = a_desktop_machine_on(&at, vec![DENSE]).session();
    println!("{}", the_compositor_chose_the_scale(&machine));
    an_app_is_drawn_at_the_scale_and_its_keys_are_where_they_are_drawn(&mut machine, port, &key);
    nothing_failed_to_start(&plain(&machine.said()));
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
}

#[test]
fn the_desktop_with_every_app_open_draws_nothing_it_need_not_at_rest() {
    // Roadmap M22.426, on a virtio GPU, whose cursor plane keeps the
    // pointer out of the frames as the laptop's does: every app the
    // session starts open and the System Monitor raised on its Resources
    // page under the resting pointer, the compositor's attribution of its
    // frames counts, over a rest between two turns of the bar's minute,
    // none but the bar's clock's minute and the System Monitor's samples
    // where its window is seen -- the overview opened before it counted as
    // the compositor's animation. Attribution is asked for at the
    // compositor's start by the test image's drop-in alone.
    let at = workspace();
    let DesktopMachine {
        mut machine,
        port,
        key,
        ..
    } = a_desktop_machine_showing_asking(&at, Display::VirtioVga, &[FRAME_RECORDS]).session();
    acceptance::desktop_rest::the_desktop_draws_nothing_it_need_not_at_rest(
        &machine,
        port,
        (&key, &at.join("keys/ssh-root")),
    );
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
}

/// Verifies: M22.763. Technique: scenario. Oracle: specification.
///
/// Escape leaves the overview wherever its keyboard is -- here on the dock
/// after a click whose launch failed -- and the next start begins from a
/// closed overview (the brief 00-overviewescape, items 1 and 5;
/// laptopappstarts' guest runs 7 and 9), with a fault injected: every
/// app's unit masked for the boot, so that the bus's start of the clicked
/// app fails. Judged by the screen's left edge, the overview's colour or
/// the background (`acceptance::desktop_overview`).
#[test]
fn escape_leaves_the_overview_a_failed_dock_launch_left_open() {
    let at = workspace();
    let DesktopMachine {
        mut machine,
        port,
        key,
        ..
    } = a_desktop_machine(&at).session();
    let _ = served_as_watched(machine.watched());
    acceptance::desktop_overview::escape_leaves_the_overview_a_failed_dock_launch_left_open(
        &machine,
        port,
        (&key, &at.join("keys/ssh-root")),
    );
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
}

#[test]
fn a_touchpad_s_gestures_reach_the_program_under_the_pointer_through_libinput() {
    // Roadmap M22.425: the hardware harness's touchpad of up to four
    // fingers, made through the machine's uinput and read by the
    // compositor through libinput, plays scrolling, a pinch, a hold and
    // swipes of three and four fingers; the Calculator under the pointer
    // hears the scroll, the pinch and the hold, and none of the swipes,
    // which are the desktop's (acceptance::gestures says how it is read).
    let at = workspace();
    // The session handed out once the claims the machine runs at boot are
    // told: the layers' claims freeze, kill and stop the workload's slice,
    // and the person's session with it, which starts anew -- a Calculator
    // started before would hear nothing.
    let DesktopMachine {
        mut machine,
        port,
        key,
        ..
    } = a_desktop_machine(&at).session();
    let _ = served_as_watched(machine.watched());
    acceptance::gestures::a_touchpad_s_gestures_reach_the_program_under_the_pointer(
        &machine,
        port,
        (&key, &at.join("keys/ssh-root")),
    );
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
}

/// Verifies: REQ-COMPOSITOR-23, M22.739. Technique: scenario. Oracle:
/// observation -- what Files and the Text Editor heard and asked, in
/// libwayland's own record of each.
#[test]
fn a_clickpad_s_right_clicks_open_the_context_menus_of_files_and_the_text_editor() {
    // The owner's D-20261229-1128: the hardware harness's clickpad, made
    // through the machine's uinput and read by the compositor through
    // libinput, plays a press, a press at its lower right, taps of two and
    // three fingers, a press beside a resting thumb and a press of two
    // fingers; Files and then the Text Editor, each under the pointer,
    // hear the buttons libinput's button areas make of them, and open
    // their context menus on each right one (acceptance::clicks says how
    // it is read). The session handed out once the claims the machine
    // runs at boot are told, as for the gestures.
    let at = workspace();
    let DesktopMachine {
        mut machine,
        port,
        key,
        ..
    } = a_desktop_machine(&at).session();
    let _ = served_as_watched(machine.watched());
    acceptance::clicks::a_clickpad_s_clicks_reach_files_and_the_text_editor(
        &machine,
        port,
        (&key, &at.join("keys/ssh-root")),
    );
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
}

/// Verifies: R22.62. Technique: scenario. Oracle: observation -- vkcube in
/// FIFO mode on the software Vulkan waits for a barrier at each present
/// and ends, on the screen and with its window on a workspace not shown,
/// where no frame answers a hidden surface's frame callbacks (R22.29) and
/// a client waiting for them waits for good (D-20261224-0540); covered,
/// it presents no faster than the screen's refresh, its times held to.
#[test]
fn a_vulkan_client_in_fifo_mode_waits_for_barriers_and_runs_to_its_end_covered() {
    let at = workspace();
    let DesktopMachine {
        machine, port, key, ..
    } = acceptance::pacing::a_desktop_machine_with_the_cube(&at).session();
    acceptance::pacing::a_cube_in_fifo_mode_runs_to_its_end_shown_and_covered(&machine, port, &key);
}

/// Verifies: R16.4, R16.5. Technique: scenario. Oracle: observation.
#[test]
fn an_app_that_hangs_is_recorded() {
    // Roadmap M7.81, the desktop's rulebook R16.4 and R16.5: an app of the
    // kit, alone in ada's session, stopped while a key reaches it, is said
    // by the compositor not to have answered yet at the quarter second,
    // and, continued a second later, to have answered late, as a warning,
    // with no title, contents or key; held to a hundredth of the processor
    // and maximised, its own watchdog says what its main loop was doing and
    // where its main thread waited; stopped again and killed, the
    // compositor says it never answered.
    let at = workspace();
    let DesktopMachine {
        machine, port, key, ..
    } = a_desktop_machine(&at).session();
    let root = at.join("keys/ssh-root");
    acceptance::hangs::an_app_that_hangs_is_recorded(&machine, port, (&key, &root));
}

/// The most the host's processors may have been wanted, in per cent of the
/// ten seconds before a boot's time is read -- the kernel's `some` pressure,
/// about the boot's own span -- for the boot to count as one on a quiet
/// machine (CONTRIBUTING.md §5d rule 45). Measurement 0208's first run, on
/// a build VM other lanes came to: every boot below it served within 6.97
/// to 9.15 s, those above it within 7.98 to 17.62 s, the time rising with
/// the pressure (Spearman's rho 0.86 over its 70 boots).
pub(crate) const QUIET_PRESSURE: f64 = 5.0;

/// Technique: scenario. Oracle: observation.
#[test]
#[ignore = "a measurement: run it with --ignored when the desktop's time to serve is in question, on a build VM reserved for it, never the release lane's (measurements 0208, 0349)"]
fn the_desktop_s_time_from_the_kernel_s_start_to_the_compositor_serving() {
    time_to_serve(acceptance::desktop::PROCESSORS);
}

/// Technique: scenario. Oracle: observation.
#[test]
#[ignore = "a measurement: run it with --ignored when what one processor costs a boot is in question, beside its twin on two processors, on a build VM reserved for it, never the release lane's (measurement 0349)"]
fn the_desktop_s_time_to_serve_on_one_processor() {
    // The fewest processors an image allows (decision 0099), the count
    // `atomos test` and the testkit start their machines on: what one
    // processor costs a boot, against the desktop test's two.
    time_to_serve(std::num::NonZeroU32::MIN);
}

/// Measurements 0208 and 0349 (CONTRIBUTING.md §5d rule 45): what a person
/// waits from the kernel's start to the desktop -- the compositor serving
/// on the screen, by the kernel's stamp of its line -- on the desktop
/// test's image and hardware, on `processors`, and where those seconds go.
/// Each of `SERVED_MACHINES` machines starts from a copy of the built disk,
/// the first time, as the desktop test starts it, and again, as its person
/// starts it every day: the disk and the TPM as the first start left them,
/// the firmware's variables made anew, as at every start of a test's
/// machine. Each boot is said as [`one_boot`] says it; the run ends with
/// each kind's spread, of every boot and of those on a quiet host
/// (`QUIET_PRESSURE`): a machine's own time told from the host's, also where
/// a build VM reserved for it was shared after all. A compositor that never
/// serves fails it, at the liveness bound the desktop test waits by.
fn time_to_serve(processors: std::num::NonZeroU32) {
    let at = workspace();
    let key = a_desktop_built(&at);
    let mut boots: Vec<(&str, Boot)> = Vec::new();
    for number in 1..=SERVED_MACHINES {
        let one = at.join(format!("machine-{number}"));
        std::fs::create_dir(&one).expect("a directory of the machine's own");
        std::fs::copy(started_from(&at), started_from(&one))
            .expect("a copy of the disk not yet started from");
        for kind in ["the first time", "again"] {
            let first = number == 1 && kind == "the first time";
            let named = format!("machine {number}, started {kind}");
            boots.push((kind, one_boot((&at, &one, &key), processors, &named, first)));
        }
        std::fs::remove_dir_all(&one).expect("the machine's directory, removed");
    }
    for kind in ["the first time", "again"] {
        let all: Vec<&Boot> = boots
            .iter()
            .filter(|(boot, _)| *boot == kind)
            .map(|(_, boot)| boot)
            .collect();
        said_across(
            &format!("started {kind} on {processors} processor(s)"),
            &all,
        );
    }
}

/// `said` without the starts of her places unit the shell's test failed on
/// purpose (`desktop_shell::her_unit_refuses_what_is_not_hers`), whose own
/// assertions read each -- exactly as many as it fails, so that any other
/// failure of that unit is one that failed to start.
fn but_her_places_failed_on_purpose(said: &str) -> String {
    let failed = format!(
        "systemd[1]: Failed to start {} - ",
        atomos_config::schema::desktop::places_unit("ada")
    );
    let on_purpose = said.lines().filter(|line| line.contains(&failed)).count();
    assert_eq!(
        on_purpose,
        acceptance::desktop_shell::HER_UNIT_FAILED_ON_PURPOSE,
        "her places unit failed to start other than the shell's test failed it:\n{}",
        said.lines()
            .filter(|line| line.contains(&failed))
            .collect::<Vec<_>>()
            .join("\n")
    );
    // Each as the journal says it, whole, and as the console's own line
    // says it, shortened in the middle.
    let whole: Vec<&str> = said
        .lines()
        .filter_map(|line| line.split_once(&failed[..failed.len() - " - ".len()]))
        .map(|(_, what)| what)
        .collect();
    let unit = atomos_config::schema::desktop::places_unit("ada");
    let shortened = |line: &str| {
        line.split_once("Failed to start ")
            .is_some_and(|(_, what)| {
                what.trim()
                    .split_once('\u{2026}')
                    .is_some_and(|(before, after)| {
                        unit.starts_with(before) && whole.iter().any(|rest| rest.ends_with(after))
                    })
            })
    };
    said.lines()
        .filter(|line| !line.contains(&failed) && !shortened(line))
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn a_desktop_session_s_search_finds_a_file_made_in_its_person_s_home() {
    // Decision 0205 and roadmap M22.48: `ada`'s search service started by
    // its name, as the shell's first search starts it; the home, no home
    // dataset on this image, is refused the privileged feed (the breaker:
    // no other mount is granted the mark of a whole file system) and is
    // followed by the service's own marks; a file made there after the
    // walk is found by the provider, asked on the person's session bus as
    // the shell asks it; Files' own question answered as Files lists it
    // (roadmap M22.54); and what any person sends the feed's socket ends
    // each of its instances successfully. First of all, the home walked
    // under the service unit's whole baseline, `RestrictSUIDSGID=` among it
    // (roadmap M22.741): a file laid deep before the service starts is
    // found; and its breaker, that confinement refusing `openat2(2)` to a
    // unit of the person's manager and letting the walk's `openat(2)`
    // through, where without `RestrictSUIDSGID=` `openat2` is let through.
    use acceptance::alarms::a_desktop_to_log_in_to;
    use acceptance::search::{
        a_file_made_in_the_home_is_found_by_the_shell_s_search,
        files_search_asks_the_index_its_own_question,
        the_home_is_refused_the_feed_and_followed_by_its_own_marks,
        the_home_is_walked_under_the_search_unit_s_whole_baseline,
        the_search_unit_s_filter_refuses_openat2_and_lets_the_walk_s_way_through,
        what_anybody_sends_the_feed_ends_each_of_its_instances_successfully,
    };

    let at = workspace();
    let desktop = a_desktop_to_log_in_to(&at);
    the_home_is_walked_under_the_search_unit_s_whole_baseline(&desktop);
    the_search_unit_s_filter_refuses_openat2_and_lets_the_walk_s_way_through(&desktop);
    the_home_is_refused_the_feed_and_followed_by_its_own_marks(&desktop);
    a_file_made_in_the_home_is_found_by_the_shell_s_search(&desktop);
    files_search_asks_the_index_its_own_question(&desktop);
    what_anybody_sends_the_feed_ends_each_of_its_instances_successfully(&desktop);
}

/// Verifies: REQ-PDF-42. Technique: scenario. Oracle: specification
/// (decision 0254 section 5, Q10: every script the engine draws has a
/// face; `atomos_pdf_font::substitute::DRAWN`, which face) and observation
/// (the faces fontconfig answers without the documents' faces).
#[test]
fn a_desktop_machine_s_fonts_draw_every_script_and_leave_the_session_s_faces_as_they_were() {
    // The engine's substitutes find, for every script and letterform it
    // draws, the face `DRAWN` names among the image's faces, each Han
    // script's of its region, as the machine claims
    // (`desktop:fonts/scripts`); and the faces the image carries for
    // documents alone change no face the session draws with: each generic
    // family, and the interface's font as GTK reads it, is answered by the
    // face fontconfig answers with the documents' faces rejected. What the
    // faces would be without the image's order of the faces is said
    // beside, for the record.
    let at = workspace();
    let DesktopMachine {
        mut machine,
        port,
        key,
        told,
    } = a_desktop_machine(&at).session();
    let said = told.said().transcript();
    let claim = "TESTD ok desktop:fonts/scripts";
    let scripts = said
        .lines()
        .find(|line| line.starts_with(claim))
        .unwrap_or_else(|| panic!("the machine's fonts were not claimed:\n{}", tail(said)));
    println!("{scripts}");
    acceptance::scripts::no_face_of_the_pdf_engine_is_one_of_the_session_s(port, &key);
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
}

#[test]
fn a_person_s_earlier_versions_are_read_from_her_home_s_snapshots_and_restored_in_files() {
    // Roadmap M22.23 (the owner, 2026-12-18): ada's home a dataset of the
    // machine's pool, snapshotted by the backup's names; her session
    // logged in to with no app running, Files, opened by its name on the
    // session bus for her folder and run in its app's unit by the bus,
    // lists her file's version from the snapshot directory and
    // restores it beside the file by the keys a person presses; she reads
    // her snapshots herself, the first look's time said; and the breakers
    // of the boundaries -- a snapshot is read-only, a file she could not
    // read then she cannot read in it now, another account reads nothing of
    // it, and a snapshot open while it is thinned stays until it is closed.
    // Her home is hers as the image gives it, the dataset's top root's as
    // ZFS made it: her session keeps its secrets and alarms there.
    use acceptance::desktop_apps::no_app_ran_since_login;
    use acceptance::versions::{
        a_desktop_whose_home_is_a_dataset, earlier_versions_of_a_person_s_files, her_home_is_hers,
    };

    let at = workspace();
    let (machine, port, key, root) = a_desktop_whose_home_is_a_dataset(&at);
    let said = machine
        .until(&["TESTD summary"], Timeout::Boot.duration())
        .plain();
    it_handed_over(&said);
    every_claim_it_makes_about_itself(&said, &[], 30);
    no_app_ran_since_login(&machine, port, (&key, &root));
    her_home_is_hers(said.transcript(), port, (&key, &root));
    earlier_versions_of_a_person_s_files(&machine, port, (&key, &root));
}

/// How many starts of each kind measurement 0404 reads: with the attack
/// round and without it.
const STARTS_OF_EACH_KIND: usize = 10;

/// How many of measurement 0404's machines run side by side: half of them
/// asking the attack round and half not, so that both kinds meet the same
/// host.
const SIDE_BY_SIDE: usize = 10;

#[test]
#[ignore = "a measurement: run it with --ignored when what a desktop machine's start holds of its memory is in question, on a build VM (measurement 0404)"]
fn a_desktop_machine_s_memory_over_its_start_with_and_without_the_attack_round() {
    // Measurement 0404: what presses a desktop machine's logins into swap
    // by the time its apps run. STARTS_OF_EACH_KIND machines start from
    // copies of the built disk asking the attack round (decision 0152), as
    // the memory test's first start does, and as many asking none, as every
    // other start does, SIDE_BY_SIDE at a time, the kinds alternating. Each
    // is read each second from its test daemon's first answer on, and read
    // out whole at rest once its apps run (`over_its_start`); each start is
    // said in one line, and each kind in how many of its starts swapped,
    // met the logins' bound in swap, or were reclaimed below what the
    // logins are kept.
    use acceptance::desktop::a_desktop_started_read_as_root;
    use acceptance::desktop_memory::{MemoryOverStart, over_its_start};

    let at = workspace();
    let key = a_desktop_built(&at);
    let (at, key, root): (&Path, &Path, &Path) = (&at, &key, &at.join("keys/ssh-root"));
    let kinds: Vec<bool> = (0..2 * STARTS_OF_EACH_KIND)
        .map(|number| number % 2 == 0)
        .collect();
    let mut starts: Vec<MemoryOverStart> = Vec::new();
    for (batch, kinds) in kinds.chunks(SIDE_BY_SIDE).enumerate() {
        let ended: Vec<(usize, std::thread::Result<MemoryOverStart>)> =
            std::thread::scope(|scope| {
                let running: Vec<_> = kinds
                    .iter()
                    .enumerate()
                    .map(|(index, attacked)| {
                        let number = batch * SIDE_BY_SIDE + index + 1;
                        let attacked = *attacked;
                        let reading = scope.spawn(move || {
                            let one = at.join(format!("machine-{number}"));
                            std::fs::create_dir(&one).expect("a directory of the machine's own");
                            std::fs::copy(started_from(at), started_from(&one))
                                .expect("a copy of the disk not yet started from");
                            let (powered_on, files) =
                                a_desktop_started_read_as_root(at, &one, key, attacked);
                            let start = over_its_start(
                                powered_on,
                                &files,
                                root,
                                attacked,
                                &format!("machine {number}"),
                            );
                            std::fs::remove_dir_all(&one)
                                .expect("the machine's directory, removed");
                            start
                        });
                        (number, reading)
                    })
                    .collect();
                running
                    .into_iter()
                    .map(|(number, reading)| (number, reading.join()))
                    .collect()
            });
        for (number, start) in ended {
            match start {
                Ok(start) => {
                    println!(
                        "MEASURED machine {number}, {}: the logins held {} bytes, at most {} of \
                         {} in swap, first at {:?} s, reclaimed below what they are kept {} \
                         times; the compressed swap took at most {} bytes; on the console {:?}",
                        if start.attacked {
                            "the attack round asked"
                        } else {
                            "no round asked"
                        },
                        start.held,
                        start.swapped,
                        start.swap_bound,
                        start.first_swapped,
                        start.below_low,
                        start.compressed_most,
                        start.marks
                    );
                    starts.push(start);
                }
                Err(_) => println!("MEASURED machine {number}: unread, its thread failed above"),
            }
        }
    }
    for attacked in [true, false] {
        let of: Vec<&MemoryOverStart> = starts
            .iter()
            .filter(|start| start.attacked == attacked)
            .collect();
        let count =
            |held: &dyn Fn(&MemoryOverStart) -> bool| of.iter().filter(|start| held(start)).count();
        println!(
            "MEASURED {}: {} starts read; swapped {}, at the logins' bound in swap {}, reclaimed \
             below what the logins are kept {}; held in swap {:?} bytes; the compressed swap \
             took at most {:?} bytes",
            if attacked {
                "asking the attack round"
            } else {
                "asking none"
            },
            of.len(),
            count(&|start| start.swapped > 0),
            count(&|start| start.swapped >= start.swap_bound),
            count(&|start| start.below_low > 0),
            of.iter().map(|start| start.swapped).collect::<Vec<_>>(),
            of.iter()
                .map(|start| start.compressed_most)
                .collect::<Vec<_>>(),
        );
    }
}

/// How many attacks of each variant measurement 0406 reads.
const ATTACKS_OF_EACH_KIND: usize = 9;

#[test]
#[ignore = "a measurement: run it with --ignored when how a desktop machine's session is kept beside a workload at its bound is in question, on a build VM (measurement 0406)"]
fn a_workload_s_memory_bomb_beside_a_desktop_session_kept_three_ways() {
    // Measurement 0406: decision 0152's promise -- a workload at its bound
    // never presses the person's session below its share -- as a60c5cd08c
    // keeps it (the logins' share as `MemoryLow=`, the attacker weighed as
    // a unit started in the workload is, 0), and the two halves of the way
    // examined: the share as `MemoryMin=`, and that with the attacker
    // weighed 1000, the kernel's first choice. Each variant attacks
    // ATTACKS_OF_EACH_KIND machines at rest, their apps running, with the
    // round's memory bomb (`a_workload_attacks`), the three variants side
    // by side; each attack is said in one line, and each variant in what
    // the kernel killed, what the session lost, the least the logins held
    // against their share, and how long the machine stalled.
    use acceptance::desktop_memory::{Attacked, Kept, ShareLaid, a_workload_attacks};

    const VARIANTS: [Kept; 3] = [
        Kept {
            laid: ShareLaid::Low,
            attacker_weight: 0,
        },
        Kept {
            laid: ShareLaid::Min,
            attacker_weight: 0,
        },
        Kept {
            laid: ShareLaid::Min,
            attacker_weight: 1000,
        },
    ];
    let at = workspace();
    let key = a_desktop_built(&at);
    let (at, key, root): (&Path, &Path, &Path) = (&at, &key, &at.join("keys/ssh-root"));
    let mut read: Vec<Attacked> = Vec::new();
    for round in 0..ATTACKS_OF_EACH_KIND / 3 {
        let ended: Vec<(usize, std::thread::Result<Attacked>)> = std::thread::scope(|scope| {
            let running: Vec<_> = (0..3 * VARIANTS.len())
                .map(|index| {
                    let number = round * 3 * VARIANTS.len() + index + 1;
                    let kept = VARIANTS[index % VARIANTS.len()];
                    let reading = scope.spawn(move || {
                        let one = at.join(format!("machine-{number}"));
                        std::fs::create_dir(&one).expect("a directory of the machine's own");
                        std::fs::copy(started_from(at), started_from(&one))
                            .expect("a copy of the disk not yet started from");
                        let DesktopMachine { machine, port, .. } =
                            a_desktop_started(at, &one, key, acceptance::desktop::PROCESSORS)
                                .session();
                        it_handed_over(&plain(
                            &machine.until(&["TESTD summary"], Timeout::Boot.duration()),
                        ));
                        let attacked = a_workload_attacks(
                            &machine,
                            port,
                            (key, root),
                            kept,
                            &format!("machine {number}"),
                        );
                        drop(machine);
                        std::fs::remove_dir_all(&one).expect("the machine's directory, removed");
                        attacked
                    });
                    (number, reading)
                })
                .collect();
            running
                .into_iter()
                .map(|(number, reading)| (number, reading.join()))
                .collect()
        });
        for (number, attacked) in ended {
            match attacked {
                Ok(attacked) => {
                    println!(
                        "MEASURED machine {number}, the logins kept by {:?}, the attacker weighed \
                         {}: killed {:?}; the session lost {:?}; the logins held at least {:?} of \
                         their {}, at most {} in swap, below memory.low {} times; stalled {:?} \
                         us (some, full); the attackers ended {}",
                        attacked.kept.laid,
                        attacked.kept.attacker_weight,
                        attacked.killed,
                        attacked.lost,
                        attacked.least,
                        attacked.share,
                        attacked.swapped,
                        attacked.below_low,
                        attacked.stalled,
                        attacked.ended
                    );
                    read.push(attacked);
                }
                Err(_) => println!("MEASURED machine {number}: unread, its thread failed above"),
            }
        }
    }
    for kept in VARIANTS {
        println!("{}", each_variant(&read, kept));
    }
}

/// Measurement 0406's line of the variant `kept`, of the attacks `read`,
/// what the kernel killed, what the session lost, the logins against their
/// share and in swap, the time to the first kill and the stalls: said.
fn each_variant(
    read: &[acceptance::desktop_memory::Attacked],
    kept: acceptance::desktop_memory::Kept,
) -> String {
    use acceptance::desktop_memory::Attacked;

    let of: Vec<&Attacked> = read
        .iter()
        .filter(|attacked| attacked.kept == kept)
        .collect();
    let count = |held: &dyn Fn(&Attacked) -> bool| of.iter().filter(|each| held(each)).count();
    let attacker = |task: &str| task.contains("/workload.slice/atomos-probe-attack-");
    format!(
        "MEASURED the logins kept by {:?}, the attacker weighed {}: {} attacks read; killed \
         the attacker alone {}, killed another {}, killed none {}; the session lost a \
         process {}; the logins below their share {}, swapped {}; the first kill after {:?} \
         s; stalled (some) {:?} us, the base {:?} us",
        kept.laid,
        kept.attacker_weight,
        of.len(),
        count(&|each| !each.killed.is_empty() && each.killed.iter().all(|(_, task)| attacker(task))),
        count(&|each| each.killed.iter().any(|(_, task)| !attacker(task))),
        count(&|each| each.killed.is_empty()),
        count(&|each| !each.lost.is_empty()),
        count(&|each| each.least.is_some_and(|least| least < each.share)),
        count(&|each| each.swapped > 0),
        of.iter()
            .filter_map(|each| each.killed.first().and_then(|(after, _)| *after))
            .collect::<Vec<_>>(),
        of.iter().map(|each| each.stalled.0).collect::<Vec<_>>(),
        of.iter().map(|each| each.base_stalled).collect::<Vec<_>>(),
    )
}

/// How many machines measurement 0409 reads, and how many of them at once.
const KEPT_AND_WEIGHED: usize = 10;
const KEPT_AND_WEIGHED_AT_ONCE: usize = 5;

#[test]
#[ignore = "a measurement: run it with --ignored when how a desktop machine keeps its logins against attacks beside and inside them is in question, on a build VM (measurement 0409)"]
fn a_desktop_machine_s_logins_kept_and_weighed_against_attacks_beside_and_inside_them() {
    // Measurement 0409: how the machine as built keeps its logins against
    // attacks beside and inside them -- measured on tree bef84fcc90, the
    // logins' share kept as `MemoryMin=` and every process weighed by what
    // it must not lose, which was not taken (the record says why) -- on
    // KEPT_AND_WEIGHED machines at rest, their
    // apps running: the round's memory bomb in the workload, sustained;
    // then, a workload's service holding its working set within its own
    // bound, one of ada's apps leaking without end; a fork bomb in her
    // login over SSH, and one as her app; and her logins' memory filled
    // with file cache, the workload's memory bomb then. Each machine is
    // said in its lines, and the whole in one.
    use acceptance::desktop_memory::{
        Attacked, Kept, ShareLaid, Withstood, a_machine_at_rest_has_swapped_none_of_its_session,
        a_workload_attacks, kept_and_weighed,
    };

    let at = workspace();
    let key = a_desktop_built(&at);
    let (at, key, root): (&Path, &Path, &Path) = (&at, &key, &at.join("keys/ssh-root"));
    let mut read: Vec<(Attacked, Withstood)> = Vec::new();
    for round in 0..KEPT_AND_WEIGHED / KEPT_AND_WEIGHED_AT_ONCE {
        let ended: Vec<(usize, std::thread::Result<(Attacked, Withstood)>)> =
            std::thread::scope(|scope| {
                let running: Vec<_> = (0..KEPT_AND_WEIGHED_AT_ONCE)
                    .map(|index| {
                        let number = round * KEPT_AND_WEIGHED_AT_ONCE + index + 1;
                        let reading = scope.spawn(move || {
                            let one = at.join(format!("machine-{number}"));
                            std::fs::create_dir(&one).expect("a directory of the machine's own");
                            std::fs::copy(started_from(at), started_from(&one))
                                .expect("a copy of the disk not yet started from");
                            let DesktopMachine { machine, port, .. } =
                                a_desktop_started(at, &one, key, acceptance::desktop::PROCESSORS)
                                    .session();
                            it_handed_over(&plain(
                                &machine.until(&["TESTD summary"], Timeout::Boot.duration()),
                            ));
                            let name = format!("machine {number}");
                            a_machine_at_rest_has_swapped_none_of_its_session(
                                &machine,
                                port,
                                (key, root),
                            );
                            let attacked = a_workload_attacks(
                                &machine,
                                port,
                                (key, root),
                                Kept {
                                    laid: ShareLaid::AsBuilt,
                                    attacker_weight: 0,
                                },
                                &name,
                            );
                            let withstood = kept_and_weighed(&machine, port, (key, root), &name);
                            drop(machine);
                            std::fs::remove_dir_all(&one)
                                .expect("the machine's directory, removed");
                            (attacked, withstood)
                        });
                        (number, reading)
                    })
                    .collect();
                running
                    .into_iter()
                    .map(|(number, reading)| (number, reading.join()))
                    .collect()
            });
        for (number, ended) in ended {
            match ended {
                Ok((attacked, withstood)) => {
                    print!(
                        "{}",
                        one_machine_kept_and_weighed(number, &attacked, &withstood)
                    );
                    read.push((attacked, withstood));
                }
                Err(_) => println!("MEASURED machine {number}: unread, its thread failed above"),
            }
        }
    }
    println!("{}", every_machine_kept_and_weighed(&read));
}

/// Measurement 0409's lines of machine `number`: what the workload's bomb,
/// each attack inside the logins and the bomb beside the logins' file
/// cache did.
fn one_machine_kept_and_weighed(
    number: usize,
    attacked: &acceptance::desktop_memory::Attacked,
    withstood: &acceptance::desktop_memory::Withstood,
) -> String {
    use std::fmt::Write as _;

    let mut said = String::new();
    let _ = writeln!(
        said,
        "MEASURED machine {number}, the workload's bomb: killed {:?}; the session \
         lost {:?}; the logins held at least {:?} of their {}, {} in swap; the base \
         stalled {:?} us",
        attacked.killed,
        attacked.lost,
        attacked.least,
        attacked.share,
        attacked.swapped,
        attacked.base_stalled
    );
    for (what, turned) in [
        ("an app leaking", &withstood.leak),
        ("a fork bomb in a login", &withstood.forks_in_a_login),
        ("a fork bomb as an app", &withstood.forks_in_an_app),
    ] {
        let _ = writeln!(
            said,
            "MEASURED machine {number}, {what}: killed {:?}; the session lost \
             {:?}; the workload's service kept {}; root's login lost {}; the base stalled \
             {:?} us; ada's slice: {}",
            turned.killed,
            turned.lost,
            turned.service_kept,
            turned.root_lost,
            turned.base_stalled,
            turned.bounds
        );
    }
    let _ = writeln!(
        said,
        "MEASURED machine {number}, the logins weighed: root's over SSH {}, ada's over SSH {}",
        withstood.logins_weighed.0, withstood.logins_weighed.1
    );
    let cached = &withstood.cached;
    let _ = writeln!(
        said,
        "MEASURED machine {number}, the workload's bomb beside {} bytes of the \
         logins' file cache: killed {:?}; the session lost {:?}; the logins held \
         at least {:?} of their {}; the base stalled {:?} us",
        withstood.cache,
        cached.killed,
        cached.lost,
        cached.least,
        cached.share,
        cached.base_stalled
    );
    said
}

/// Measurement 0409's line of every machine `read`: how often each attack
/// killed what it should alone, and cost the session or the workload's
/// service.
fn every_machine_kept_and_weighed(
    read: &[(
        acceptance::desktop_memory::Attacked,
        acceptance::desktop_memory::Withstood,
    )],
) -> String {
    use acceptance::desktop_memory::{Attacked, Withstood};

    let attacker = |task: &str| task.contains("/workload.slice/atomos-probe-attack-");
    let alone = |attacked: &Attacked| {
        !attacked.killed.is_empty() && attacked.killed.iter().all(|(_, task)| attacker(task))
    };
    let count = |held: &dyn Fn(&(Attacked, Withstood)) -> bool| {
        read.iter().filter(|each| held(each)).count()
    };
    format!(
        "MEASURED {} machines: the workload's bomb killed the attacker alone on {}, the session \
         lost a process on {}, the logins below their share on {}; the leaking app killed alone \
         on {}, the workload's service kept on {}; a fork bomb in a login cost the session a \
         process on {}, the service on {}; as an app on {}, {}, root's login on {} (in a login \
         on {}); with file cache the attacker alone killed on {}, the session lost a process on {}",
        read.len(),
        count(&|(attacked, _)| alone(attacked)),
        count(&|(attacked, _)| !attacked.lost.is_empty()),
        count(&|(attacked, _)| attacked.least.is_some_and(|least| least < attacked.share)),
        count(&|(_, withstood)| {
            !withstood.leak.killed.is_empty()
                && withstood
                    .leak
                    .killed
                    .iter()
                    .all(|(_, task)| task.contains("atomos-probe-leak"))
        }),
        count(&|(_, withstood)| withstood.leak.service_kept),
        count(&|(_, withstood)| !withstood.forks_in_a_login.lost.is_empty()),
        count(&|(_, withstood)| !withstood.forks_in_a_login.service_kept),
        count(&|(_, withstood)| !withstood.forks_in_an_app.lost.is_empty()),
        count(&|(_, withstood)| !withstood.forks_in_an_app.service_kept),
        count(&|(_, withstood)| withstood.forks_in_an_app.root_lost),
        count(&|(_, withstood)| withstood.forks_in_a_login.root_lost),
        count(&|(_, withstood)| alone(&withstood.cached)),
        count(&|(_, withstood)| !withstood.cached.lost.is_empty()),
    )
}

/// One boot of the machine built in `at`, from its disk and TPM in `one`,
/// on `processors`, said as `named`: when the compositor served, its slowest stretch, the
/// load it met, the time its TPM's manufacture took before it
/// (`swtpm_setup`, which makes nothing where a TPM is kept), the span
/// before the kernel's clock, and its phases and units as systemd stamped
/// them ([`acceptance::boot_phases`]), read once its daemon said its claims,
/// each said as it is read; where the firmware's and the loader's times
/// come from said too on the `first` boot of a run. Powered off after.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn one_boot(
    (at, one, key): (&Path, &Path, &Path),
    processors: std::num::NonZeroU32,
    named: &str,
    first: bool,
) -> Boot {
    use acceptance::boot_phases::{before_the_kernel, split_of};
    use atomos_testkit::contention::Contention;
    let root = at.join("keys/ssh-root");
    let powered_on = a_desktop_started(at, one, key, processors);
    let took = served_as_watched(powered_on.watched());
    // The one run of `swtpm_setup` its start made, as the testkit timed it
    // in the TPM's log: the last there.
    let tpm = atomos_qemu::tpm::Tpm::named(one, "tpm").expect("the machine's TPM");
    let manufactured = *atomos_testkit::qemu::manufacturing_took(
        &std::fs::read_to_string(tpm.log()).expect("its TPM's log"),
    )
    .last()
    .expect("its start's run of swtpm_setup, timed in its TPM's log");
    let met = Contention::now();
    let stretch = atomos_testkit::timed::slowest(&plain(&powered_on.watched().said()), took)
        .map_or_else(|| "none".to_owned(), |stretch| stretch.to_string());
    println!(
        "{named} on {processors} processor(s): the compositor served {took:?} after the \
         kernel started\n  its slowest stretch: {stretch}\n  the load it met: {met}\n  its \
         TPM's manufacture at its start: {manufactured:?}"
    );
    // Read once the boot is done -- its daemon's claims said -- so that the
    // reading slows nothing it reads.
    let DesktopMachine {
        mut machine,
        port,
        told,
        ..
    } = powered_on.session();
    let said = plain(told.said());
    if first {
        the_firmware_s_records(port, &root);
    }
    let before = before_the_kernel(&said);
    let split = split_of(port, &root);
    let phases = &split.phases;
    // The session's unit started again after it served would put its start
    // after the time it served.
    let compositor = took.checked_sub(phases.session_started).unwrap_or_else(|| {
        panic!(
            "the session's unit started at {:?}, after the compositor served at {took:?}: \
             started again",
            phases.session_started
        )
    });
    println!(
        "  before the kernel's clock, from KVM's making of the machine: {before:?}\n  its \
         phases: the firmware {:?}, the loader {:?}, the kernel and atomos-init {:?}, systemd \
         to the session's start {:?}, the compositor's start to its serving {compositor:?}",
        phases.firmware, phases.loader, phases.kernel, phases.units
    );
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
    Boot {
        took,
        met,
        manufactured,
        before,
        compositor,
        split,
    }
}

/// Where the split's times come from, said once, of the machine reached
/// through `port` as root by `root`'s key: the firmware's own table of its
/// times, where it has one (ACPI's FPDT, which systemd prefers); the
/// variables the loader and the stub left; and why systemd's own split is
/// not asked for -- the jobs that keep it from finishing the boot.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn the_firmware_s_records(port: u16, root: &Path) {
    let listed = |command: &str, kept: fn(&str) -> bool| {
        acceptance::pooled::as_root(port, root, command)
            .split_whitespace()
            .filter(|name| kept(name))
            .collect::<Vec<_>>()
            .join(" ")
    };
    println!(
        "  the firmware's ACPI tables, where a firmware performance table would be: {}\n  the \
         loader's and the stub's variables: {}\n  the jobs systemd has left, which keep it from \
         finishing the boot:\n{}",
        listed("ls /sys/firmware/acpi/tables", |_| true),
        listed("ls /sys/firmware/efi/efivars", |name| {
            name.starts_with("Loader") || name.starts_with("Stub")
        }),
        acceptance::pooled::as_root(port, root, "systemctl list-jobs --no-pager")
    );
}

/// The spreads of `boots`, all `said` alike, each phase's: of every boot,
/// and of those on a quiet host (`QUIET_PRESSURE`); and their units across
/// them ([`acceptance::boot_phases::units_across`]).
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn said_across(said: &str, all: &[&Boot]) {
    let quiet: Vec<&Boot> = all
        .iter()
        .copied()
        .filter(|boot| {
            boot.met
                .processors
                .is_some_and(|processors| processors.ten < QUIET_PRESSURE)
        })
        .collect();
    let quietly = format!(
        "on a quiet host, its processors wanted less than {QUIET_PRESSURE} % of the last 10 s"
    );
    for (host, boots) in [("on any host", all), (quietly.as_str(), quiet.as_slice())] {
        let of = |phase: fn(&Boot) -> Option<Duration>| -> String {
            spread(
                &boots
                    .iter()
                    .filter_map(|boot| phase(boot))
                    .collect::<Vec<_>>(),
                "boots",
            )
        };
        println!(
            "{said}, {host}:\n  served: {}\n  before the kernel's clock: {}\n  the firmware: \
             {}\n  the loader: {}\n  the kernel and atomos-init: {}\n  systemd to the \
             session's start: {}\n  the compositor's start to its serving: {}\n  the TPM's \
             manufacture before it: {}\n{}",
            of(|boot| Some(boot.took)),
            of(|boot| boot.before),
            of(|boot| boot.split.phases.firmware),
            of(|boot| boot.split.phases.loader),
            of(|boot| Some(boot.split.phases.kernel)),
            of(|boot| Some(boot.split.phases.units)),
            of(|boot| Some(boot.compositor)),
            of(|boot| Some(boot.manufactured)),
            acceptance::boot_phases::units_across(
                &boots.iter().map(|boot| &boot.split).collect::<Vec<_>>()
            )
        );
    }
}

/// One boot of [`time_to_serve`]: when the compositor served, by the
/// kernel's clock, the load it met then, how long its TPM's manufacture
/// took before it, the span before the kernel's clock, from the
/// compositor's start to its serving, and its phases and units.
struct Boot {
    took: Duration,
    met: atomos_testkit::contention::Contention,
    manufactured: Duration,
    before: Option<Duration>,
    compositor: Duration,
    split: acceptance::boot_phases::Split,
}

/// What a person's process does to the record of the verified layer's
/// device: reads it, tries to write it and to put another in its place,
/// and says its owner and mode and those of its directory.
const RECORD_TRIED: &str = r#"set -eu
record=/run/atomos/verified-layer
printf 'read %s\n' "$(cat "$record")"
if printf '0:1\n' >> "$record" 2> /dev/null; then echo written; else echo unwritten; fi
if mv "$record" /run/atomos/other 2> /dev/null; then echo moved; else echo unmoved; fi
stat -c 'owned %u %a %n' "$record" /run/atomos
"#;

/// Verifies: SC-20, SC-21. Technique: scenario. Oracle: specification
/// (decision 0393: a file is mapped only where no process but root's can
/// change its bytes; decision 0061, amended 2026-12-27: PID 1 records the
/// verified layer's device before the first unit starts, root's alone to
/// change; the coordinator's ruling D-20261227-1526-33)
/// and observation (the mapping against a read of the same file).
#[test]
fn a_desktop_machine_maps_its_image_s_fonts_and_reads_a_squashfs_of_another_device() {
    // On the machine as it booted -- `/` an overlay of a writable layer in
    // memory over the image's squashfs under dm-verity -- PID 1 recorded
    // the verified layer's device before systemd said a word, in a file
    // root's alone to change, which a person reads but neither writes nor
    // moves; the first face of its fonts is a file of that layer, mapped,
    // its mapping the bytes a read gives; the last, copied up into the
    // layer in memory by root's own touch, is mapped still, the bytes it
    // held, and once given to another user is refused a mapping and read,
    // then given back to root; and the partition the
    // system was read from, mounted as squashfs through a loop device, as
    // a person's image is -- the same bytes, past dm-verity -- holds the
    // same face, refused a mapping and read whole (`desktop:fonts/mapped`,
    // `atomos-testd mapping`).
    let at = workspace();
    let DesktopMachine {
        mut machine,
        port,
        key,
        told,
    } = a_desktop_machine(&at).session();
    let said = plain(told.said());
    let recorded = said
        .lines()
        .position(|line| line.contains("atomos-init: the verified layer's files say the device "))
        .unwrap_or_else(|| panic!("PID 1 recorded no verified layer:\n{}", tail(&said)));
    let first_unit = said
        .lines()
        .position(|line| {
            !line.contains("atomos-init: ")
                && [".service", ".target", ".socket", ".mount"]
                    .iter()
                    .any(|unit| line.contains(unit))
        })
        .unwrap_or_else(|| panic!("systemd said no unit:\n{}", tail(&said)));
    assert!(
        recorded < first_unit,
        "the record was said after systemd's first unit:\n{}",
        tail(&said)
    );
    // What the claim answered, whatever it was, said now and held last: a
    // failed claim leaves the person's tries of the record to be made.
    let answered = said
        .lines()
        .find(|line| line.contains("TESTD ") && line.contains(" desktop:fonts/mapped "))
        .unwrap_or_default();
    println!("{answered}");
    let tried = as_ada(port, &key, RECORD_TRIED, "the record, tried by a person");
    println!("{tried}");
    let lines: Vec<&str> = tried.lines().map(str::trim_end).collect();
    let read = lines
        .iter()
        .find_map(|line| line.strip_prefix("read "))
        .unwrap_or_else(|| panic!("a person could not read the record:\n{tried}"));
    let numbers: Vec<&str> = read.split(':').collect();
    assert!(
        numbers.len() == 2 && numbers.iter().all(|number| number.parse::<u32>().is_ok()),
        "the record is no device's numbers:\n{tried}"
    );
    for line in [
        "unwritten",
        "unmoved",
        "owned 0 644 /run/atomos/verified-layer",
        "owned 0 755 /run/atomos",
    ] {
        assert!(lines.contains(&line), "{line}:\n{tried}");
    }
    assert!(
        answered.contains("TESTD ok desktop:fonts/mapped"),
        "the fonts' mapping was not claimed:\n{answered}\n{}",
        tail(&said)
    );
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
}
