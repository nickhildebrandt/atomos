// SPDX-License-Identifier: Apache-2.0

//! What a booted desktop machine's sound stack says of its boot: nothing
//! at `warning` or worse from PipeWire, its server of PulseAudio's protocol
//! and WirePlumber, whose session manager is told what the image has
//! (decision 0220): no portal's permission store (decision 0274), and no
//! Bluetooth where the image lays no Bluetooth plugin of PipeWire's. The
//! whole start at `warning` and worse, every program's, is
//! `start_said`'s, which holds it to its list (roadmap M22.420).
//!
//! Where the image lays Bluetooth's plugin, WirePlumber's Bluetooth runs as
//! upstream ships it, which the Bluetooth tests hold.
//!
//! Every line of the sound stack's is printed under a line that starts
//! with [`READ`].
//!
//! The media test asks it too, on a machine with a sound card: there
//! WirePlumber's ALSA monitor, its card profiles and PipeWire's realtime
//! module on the card's nodes run, which a machine without one never
//! reaches.

/// What starts every line that names a part of the readout.
pub(crate) const READ: &str = "READ journal";

/// The sound stack's programs, as their processes are named (`_COMM`):
/// WirePlumber and PipeWire write to the journal themselves, with no name
/// of their own.
const SOUND_STACK: [&str; 3] = ["pipewire", "pipewire-pulse", "wireplumber"];

/// The sound stack's programs that run from the session's start: PipeWire's
/// server of PulseAudio's protocol starts when its socket is first asked.
const STARTED: [&str; 2] = ["pipewire", "wireplumber"];

/// The sound stack of the machine `as_root` runs a script on as root,
/// running since its boot -- PipeWire and WirePlumber, whose start is read
/// in the journal -- said nothing at `warning` or worse.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
pub(crate) fn the_sound_stack_said_no_warning(as_root: &dyn Fn(&str) -> String) {
    let processes: Vec<String> = SOUND_STACK
        .iter()
        .map(|program| format!("_COMM={program}"))
        .collect();
    let processes = processes.join(" ");
    let stack = as_root(&format!(
        "journalctl --boot --no-pager --quiet -o short-monotonic {processes}; \
         echo '-- running:'; ps -o pid=,comm= -C {} || true",
        SOUND_STACK.join(",")
    ));
    println!("{READ}: the sound stack, every line\n{stack}");
    // The stack's lines are read where they are: WirePlumber names the
    // profile it loads at every start, at notice.
    assert!(
        stack
            .lines()
            .any(|line| line.contains(" wireplumber[") && line.contains("Loading profile 'main'")),
        "no line of WirePlumber's was read:\n{stack}"
    );
    // PipeWire and WirePlumber run, so that their silence is their own.
    let running: Vec<&str> = stack
        .lines()
        .skip_while(|line| *line != "-- running:")
        .filter_map(|line| line.split_whitespace().nth(1))
        .collect();
    for program in STARTED {
        assert!(
            running.contains(&program),
            "{program} does not run:\n{stack}"
        );
    }
    let stack_warned = as_root(&format!(
        "journalctl --boot --no-pager --quiet -o short-monotonic --priority=warning {processes}"
    ));
    assert_eq!(
        stack_warned, "",
        "the sound stack said warnings:\n{stack_warned}"
    );
}
