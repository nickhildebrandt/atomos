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
//! drawn whole, and measured (roadmap M22.6, measurement 0155). And the
//! session as its person finds it under Secure Boot, where every app draws
//! (M12.1), and its time from the kernel's start to the compositor serving
//! (measurement 0208); kept when logins fill the machine's memory (Q-229,
//! measurement 0193); and a secret an app keeps that no monitor of the
//! session bus reads (decision 0242).

use std::path::Path;
use std::time::Duration;

use atomos_qemu::machine::{Display, Network};
use atomos_testkit::qemu::{Machine, plain, workspace};
use atomos_testkit::timeout::Timeout;

use crate::acceptance;
use crate::acceptance::booted::{
    every_claim_it_makes_about_itself, it_handed_over, nothing_failed_to_start, reported, tail,
};
use crate::acceptance::building::{its_raw_disk, started_from};
use crate::acceptance::desktop::{
    a_desktop_built, a_desktop_machine, a_desktop_machine_showing, a_desktop_started,
    a_session_that_cannot_start_gives_the_screen_to_the_consoles,
    a_stopped_session_leaves_its_handover_frame, an_alarm_opens_the_clocks, dmabuf_line,
    every_app_draws, from_power_on, handed_over_from_the_firmware, her_settings_for_the_pictures,
    hostile_clients_end_alone, its_hardware, served, spread, the_compositor_s_cost,
    timed_by_fences,
};
use crate::acceptance::frames::frames_of_a_session;
use crate::acceptance::help::the_manual_and_its_browser_answered;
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
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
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

#[test]
fn a_desktop_app_keeps_a_secret_that_no_monitor_of_the_session_bus_reads() {
    // Decision 0242: ada keeps a secret with secret-tool, libsecret's, and
    // reads it back, while a capture of her session bus records it all;
    // the secret is in none of it, and its attribute is (the control).
    use acceptance::alarms::a_desktop_to_log_in_to;
    use acceptance::secrets::a_secret_is_kept_and_read_and_never_seen_on_the_bus;

    let at = workspace();
    a_secret_is_kept_and_read_and_never_seen_on_the_bus(&a_desktop_to_log_in_to(&at));
}

#[test]
fn a_desktop_machine_keeps_its_person_s_session_when_logins_fill_its_memory() {
    // Q-229 on a machine with a desktop session (measurement 0193): the
    // person's session is the machine's work, so every login together may
    // hold all but the services' floor -- three fifths in memory and three
    // twentieths more in compressed swap -- where a quarter starved it, and
    // the services are guaranteed their share of the floor. With the
    // compositor and every app running: an SSH login of the person's own
    // that fills its /tmp, /var/tmp and /dev/shm is killed at its fifth,
    // inside its own scope, and the session keeps every process; a second
    // account's service manager that runs more than its account may hold is
    // killed at its account's own bound, the session untouched; then a
    // program of the session that grows past everything the logins may hold
    // goes to swap first and is killed at the logins' bound, alone -- the
    // compositor, every app and every service untouched -- and every claim
    // of the machine holds again.
    use acceptance::desktop_memory::{
        a_login_that_fills_memory_leaves_the_session,
        a_program_of_the_session_meets_the_logins_bound, a_second_account_meets_its_own_bound,
    };

    let at = workspace();
    let (mut machine, port, key) = a_desktop_machine(&at);
    let said = plain(&machine.until(&["TESTD summary"], Timeout::Boot.duration()));
    it_handed_over(&said);
    for claim in [
        "memory:logins/each",
        "memory:logins/bounded",
        "memory:logins/swap",
        "memory:logins/protected",
        "memory:services/guaranteed",
        "memory:services/survivors",
        "memory:logins/account",
        "memory:desktop/ada",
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
    let root = at.join("keys/ssh-root");
    a_login_that_fills_memory_leaves_the_session(&machine, port, (&key, &root));
    a_second_account_meets_its_own_bound(&machine, port, (&key, &root));
    a_program_of_the_session_meets_the_logins_bound(&machine, port, (&key, &root));
    let again = plain(&machine.ask_again(Timeout::Scenario.duration()));
    every_claim_it_makes_about_itself(&again, &[], 30);
}

#[test]
fn a_desktop_machine_boots_into_its_person_s_session_where_every_app_draws() {
    // A desktop machine as its person finds it (M12.1): under Secure Boot,
    // straight into ada's session -- the session's unit logs her in on the
    // first console and runs the compositor, which serves on the screen, the
    // time it took said and measured apart (measurement 0208) -- and every
    // app of the kit draws its window there, each held alone on the screen
    // to its reference picture, with ada's settings that make each draw one
    // picture at any moment set first. And what F1 opens (M12.16): the
    // atomos Manual's HTML at /usr/share/doc/atomos/html, claimed whole by
    // the machine itself -- every page of its desktop part, what it loads
    // and links to, its search index -- and a page handed to the desktop
    // opening in Chromium, as GIO resolves it. And an alarm
    // rung with the Clocks closed opens them, as no notification server
    // runs yet (the stand-in for M22.12). The compositor's privileged
    // interfaces on ada's bus (decision 0219): a call from a login refused,
    // and the portal's installed unit given its picture, which flashes. The
    // Settings' Sound page shows the machine's sound card (M22.75). Booted
    // once more, each claim is broken: a page moved aside, the browser's
    // program moved aside. And before the apps draw, hostile clients of the
    // compositor (M22.8): one that floods it and one past its objects, each
    // ended alone, the compositor built to unwind serving on with the apps
    // on the screen -- every app then still running and drawing its picture.
    // Text passes from the Calculator to the Text Editor (M22.5, D-10):
    // copied and pasted, pasted from the primary selection by the middle
    // button, and dragged and dropped.
    // And through all of it no process killed for its memory, the memory's
    // pressure read out (Q-229, measurement 0193). Before the hostile
    // clients, ada logs out with every app open and is logged in again
    // (M0.200): her session ends cleanly, and every step after is of the
    // second login.
    let at = workspace();
    let (mut machine, port, key) = a_desktop_machine(&at);
    let powered_on = std::time::Instant::now();
    acceptance::building::say_what_was_built(&at);
    // The time is said for the reader of the run, and judged by nothing:
    // what a person waits is measured on a quiet machine (CONTRIBUTING.md
    // §5d rule 45), and this test shares its machine.
    let after = served(&machine);
    // From power-on to the first app's window, read from the screen only
    // once the compositor serves, so as not to slow the start measured
    // above: what the kiosk's power-on time is compared with.
    let first_app = acceptance::desktop::first_app_frame(&machine, powered_on, after);
    println!("the compositor served {after:?} after the kernel started");
    println!("the first app's window: {first_app:?} after power-on");
    let said = plain(&machine.until(&["TESTD summary"], Timeout::Boot.duration()));
    // linux-dmabuf served at version 5, naming the device the compositor
    // draws on: bochs-drm's card0, 226:0, which has no render node -- so
    // Mesa's Wayland platform in each app finds none to draw on, starts
    // again in software and draws into shared memory, and every app draws
    // as before (`every_app_draws`).
    let dmabuf = dmabuf_line(&said);
    assert!(
        dmabuf.starts_with("DMA-BUF buffers are served (zwp_linux_dmabuf_v1 version 5): ")
            && dmabuf.ends_with(" formats and modifiers, sampled on the DRM device 226:0"),
        "{dmabuf}"
    );
    // Its frames are timed by their buffers' fences (M22.241): read at each
    // flip, the end of each frame's drawing is the frame clock's.
    timed_by_fences(&said);
    it_handed_over(&said);
    // A machine with a session for people never carries the kiosk's login
    // (M22.15): its unit is no unit systemd knows, held by the machine itself.
    let no_kiosk = reported(&said)
        .into_iter()
        .find(|line| line.starts_with("TESTD ok desktop:no-kiosk "))
        .unwrap_or_else(|| panic!("desktop:no-kiosk was not held:\n{}", tail(&said)));
    println!("{no_kiosk}");
    the_manual_and_its_browser_answered(&said);
    every_claim_it_makes_about_itself(&said, &[], 30);
    nothing_failed_to_start(&said);
    // A logout (M0.200): ada logs out with every app open, the compositor
    // ends cleanly and leaves nothing, and she is logged in again -- every
    // step after this one is of that second login.
    acceptance::desktop_logout::the_person_logs_out_and_back_in(
        &machine,
        port,
        (&key, &at.join("keys/ssh-root")),
        &at,
    );
    her_settings_for_the_pictures(&machine, port, &key);
    hostile_clients_end_alone(&machine, port, &key, &at);
    every_app_draws(&machine, port, &key);
    an_alarm_opens_the_clocks(&machine, port, &key);
    acceptance::desktop::the_overview_and_the_switcher(&machine, port, &key);
    text_passes_between_two_apps(&machine, port, &key);
    acceptance::desktop::a_file_opened_in_files_opens_in_its_app(&machine, port, &key);
    let pictures = Path::new(env!("CARGO_TARGET_TMPDIR")).join("qemu-capture");
    only_the_portal_takes_a_picture(&machine, port, (&key, &at.join("keys/ssh-root")), &pictures);
    the_settings_show_the_sound_card(&machine, port, &key);
    // The session's work thrashed nothing out of memory (measurement 0193).
    acceptance::desktop_memory::nothing_was_killed_for_memory(
        &machine,
        port,
        &at.join("keys/ssh-root"),
        "after the session's work",
    );
    nothing_failed_to_start(&plain(&machine.said()));
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));

    // Booted once more, made to break what it claims (Q-230).
    broken_again(
        &its_raw_disk(&at),
        its_hardware(&at, Network::User { forwards: vec![] }),
        &at,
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
    a_desktop_built(&at);
    let mut boots: Vec<(&str, Boot)> = Vec::new();
    for number in 1..=SERVED_MACHINES {
        let one = at.join(format!("machine-{number}"));
        std::fs::create_dir(&one).expect("a directory of the machine's own");
        std::fs::copy(started_from(&at), started_from(&one))
            .expect("a copy of the disk not yet started from");
        for kind in ["the first time", "again"] {
            let first = number == 1 && kind == "the first time";
            let named = format!("machine {number}, started {kind}");
            boots.push((kind, one_boot((&at, &one), processors, &named, first)));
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
    (at, one): (&Path, &Path),
    processors: std::num::NonZeroU32,
    named: &str,
    first: bool,
) -> Boot {
    use acceptance::boot_phases::{before_the_kernel, split_of};
    use atomos_testkit::contention::Contention;
    let root = at.join("keys/ssh-root");
    let (mut machine, port) = a_desktop_started(at, one, processors);
    let took = served(&machine);
    // The one run of `swtpm_setup` its start made, as the testkit timed it
    // in the TPM's log: the last there.
    let tpm = atomos_qemu::tpm::Tpm::named(one, "tpm").expect("the machine's TPM");
    let manufactured = *atomos_testkit::qemu::manufacturing_took(
        &std::fs::read_to_string(tpm.log()).expect("its TPM's log"),
    )
    .last()
    .expect("its start's run of swtpm_setup, timed in its TPM's log");
    let met = Contention::now();
    let stretch = atomos_testkit::timed::slowest(&plain(&machine.said()), took)
        .map_or_else(|| "none".to_owned(), |stretch| stretch.to_string());
    println!(
        "{named} on {processors} processor(s): the compositor served {took:?} after the \
         kernel started\n  its slowest stretch: {stretch}\n  the load it met: {met}\n  its \
         TPM's manufacture at its start: {manufactured:?}"
    );
    // Read once the boot is done -- its daemon's claims said -- so that the
    // reading slows nothing it reads.
    let said = plain(&machine.until(&["TESTD summary"], Timeout::Boot.duration()));
    assert!(
        said.contains("TESTD summary"),
        "its daemon said no summary:\n{}",
        tail(&said)
    );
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
