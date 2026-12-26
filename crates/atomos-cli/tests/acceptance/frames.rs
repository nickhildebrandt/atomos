// SPDX-License-Identifier: Apache-2.0

//! A desktop session's frames on the machine's screen (roadmap M22.6): the
//! compositor drawing each frame only where it changed, and a frame that
//! changed nothing not at all -- checked against the same frames drawn
//! whole, and measured (measurement 0155).
//!
//! The machine is the desktop machine of [`super::desktop`]. The session's
//! apps draw by themselves as the session starts them, and the test types a
//! sentence on the machine's keyboard; the compositor's frame statistics,
//! which it says as it stops ([`COMPOSITOR_FRAME_STATISTICS`]), are read
//! from the journal by their message, by its program -- the session's PAM
//! login moves the compositor into the person's session scope, so its
//! entries are not the unit's -- and printed on lines that start with
//! [`MEASURED`].
//!
//! **The check.** The compositor's [`CHECK_SIGNAL`] switches on its check
//! of every frame: each, drawn by its damage, is read back before it is
//! shown and held to the same frame drawn whole over it, and a pixel they
//! differ in is said at error priority, with where it lies
//! ([`COMPOSITOR_DAMAGE_DIFFERS`]). A checked session must say none, and
//! count none differing.

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::path::Path;
use std::time::{Duration, Instant};

use atomos_journal::message::compositor::{
    COMPOSITOR_DAMAGE_CHECK, COMPOSITOR_DAMAGE_DIFFERS, COMPOSITOR_FRAME_STATISTICS,
};
use atomos_testkit::qemu::Machine;
use atomos_testkit::timeout::Timeout;

use super::compositor;
use super::desktop::{as_ada, served};
use super::pooled::as_root;

/// What starts every line of the measurement.
pub(crate) const MEASURED: &str = "MEASURED 0155";

/// The compositor's process name, as the kernel cuts it to 15 bytes.
pub(crate) const COMMAND: &str = "atomos-composit";

/// The compositor's signal that switches its check on
/// (`atomos_compositor::session::CHECK_SIGNAL`, written again here: this
/// crate depends on none of the desktop's).
const CHECK_SIGNAL: &str = "USR1";

/// The sentence typed, word by word, a key every [`KEY_GAP`].
const TYPED: [&str; 9] = [
    "the", "quick", "brown", "fox", "jumps", "over", "the", "lazy", "dog",
];

/// The time between two keys: a person typing fast.
const KEY_GAP: Duration = Duration::from_millis(120);

/// How many frame statistics the compositors of this boot said
/// ([`COMPOSITOR_FRAME_STATISTICS`]), as root reads them.
pub(crate) fn statistics_said(port: u16, root: &Path) -> usize {
    compositor::read_through(
        &|script| as_root(port, root, script),
        &[&COMPOSITOR_FRAME_STATISTICS],
    )
    .len()
}

/// The text of the compositor's frame statistics said after the `before`
/// the boot held ([`statistics_said`]) -- an earlier compositor of the boot,
/// stopped as a claim killed the workload, said its own -- read again as
/// the compositor's lines come on the console, within the answer's bound.
pub(crate) fn statistics_after(
    machine: &Machine,
    (port, root): (u16, &Path),
    before: usize,
) -> String {
    let said = compositor::awaited(
        machine,
        (port, root),
        &[&COMPOSITOR_FRAME_STATISTICS],
        Timeout::Answer.duration(),
        |entries| entries.len() > before,
    );
    said.get(before).map_or_else(
        || panic!("the compositor said no frame statistics after {before}"),
        |entry| entry.text.clone(),
    )
}

/// `signal` sent to the compositor by `ada`, whose session it is, logged in
/// over SSH at `port` with `key`.
fn signalled(port: u16, key: &Path, signal: &str) {
    as_ada(
        port,
        key,
        &format!(
            "for process in /proc/[0-9]*; do \
               if [ \"$(cat $process/comm 2>/dev/null)\" = {COMMAND} ]; then \
                 kill -{signal} ${{process#/proc/}}; fi; done"
        ),
        &format!("the compositor could not be sent SIG{signal}"),
    );
}

/// The session's frames on `machine` while its apps draw and a sentence is
/// typed, the check switched on where `checked`: the compositor's
/// statistics, printed, once it stopped. Where checked, no frame may
/// differ from it drawn whole.
pub(crate) fn frames_of_a_session(
    machine: &Machine,
    port: u16,
    (key, root): (&Path, &Path),
    checked: bool,
) -> String {
    let _served = served(machine, port, root);
    if checked {
        let before = compositor::read_through(
            &|script| as_root(port, root, script),
            &[&COMPOSITOR_DAMAGE_CHECK],
        )
        .len();
        signalled(port, key, CHECK_SIGNAL);
        // Its entry of the check switched, saying it is on.
        let said = compositor::awaited(
            machine,
            (port, root),
            &[&COMPOSITOR_DAMAGE_CHECK],
            Timeout::Answer.duration(),
            |entries| entries.len() > before,
        );
        assert!(
            said.get(before)
                .is_some_and(|entry| entry.text.ends_with(" is on")),
            "the compositor did not say its check is on:\n{}",
            compositor::Listing(&said)
        );
    }
    // The apps the session started, drawn and still.
    #[expect(
        clippy::disallowed_methods,
        reason = "debt (ci/pauses.tsv): the apps the session started given ten seconds to draw and hold still; the event it should wait on instead: the compositor's line of each app's first frame, watched on the serial console as said_times waits"
    )]
    std::thread::sleep(Duration::from_secs(10));
    let started = Instant::now();
    for word in TYPED {
        for letter in word.chars() {
            machine
                .press(&[&letter.to_string()])
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            #[expect(
                clippy::disallowed_methods,
                reason = "typing's pace: a person's gap between two keys, part of what the frames are measured under"
            )]
            std::thread::sleep(KEY_GAP);
        }
        machine
            .press(&["spc"])
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        #[expect(
            clippy::disallowed_methods,
            reason = "typing's pace: a person's gap between two keys, part of what the frames are measured under"
        )]
        std::thread::sleep(KEY_GAP);
    }
    println!("{MEASURED}: typed in {:?}", started.elapsed());
    #[expect(
        clippy::disallowed_methods,
        reason = "debt (ci/pauses.tsv): the session given three seconds to draw what was typed; the event it should wait on instead: the compositor's line of the frame after the last key, watched on the serial console as said_times waits"
    )]
    std::thread::sleep(Duration::from_secs(3));
    // The screen as the session left it, kept in the workspace.
    let _ = machine.screen();
    let before = statistics_said(port, root);
    signalled(port, key, "TERM");
    let statistics = statistics_after(machine, (port, root), before);
    println!("{MEASURED}: checked {checked}: {statistics}");
    if checked {
        let differed = compositor::read_through(
            &|script| as_root(port, root, script),
            &[&COMPOSITOR_DAMAGE_DIFFERS],
        );
        assert!(
            differed.is_empty(),
            "a frame drawn by its damage differed from it drawn whole:\n{}",
            compositor::Listing(&differed)
        );
        assert!(
            statistics.contains(" 0 differing;"),
            "frames differed: {statistics}"
        );
        assert!(
            !statistics.contains(" 0 checked against them drawn whole"),
            "no frame was checked: {statistics}"
        );
    }
    statistics
}
