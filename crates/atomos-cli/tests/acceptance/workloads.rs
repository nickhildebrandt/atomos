// SPDX-License-Identifier: Apache-2.0

//! The desktop's measured workloads live on a desktop machine (roadmap
//! M22.750): the hardware harness's `typing` and `scrolling`, put on the
//! machine's `/run` and run as root, each lay out its scratch in ada's
//! home, open it as a person does -- the overview's search, the file in
//! the Text Editor, the folder in Files --, play their keys and scrolls
//! through the machine's uinput for a short time, close what they opened
//! and take the scratch away. No energy is judged here: a virtual
//! machine's power says nothing of a laptop's; what is held is that each
//! workload opened its scene, played whole -- the text editor saved as
//! many characters as keys were typed, or the record would not be
//! `recorded` -- and left nothing behind. The figures are the lab's
//! machines', where the claims run as steps of the CI.

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::path::Path;

use atomos_hardware_harness::claims::workload::Workload;
use atomos_testkit::qemu::Machine;

use super::desktop::every_app_stopped;
use super::gestures::the_harness_ran;
use super::pooled::as_root;

/// How long each workload plays here, in seconds: a typed sentence's
/// worth, and three scrolls.
const PLAYED: [(Workload, u32, &str); 2] = [
    (Workload::Typing, 30, "keys-typed"),
    (Workload::Scrolling, 9, "scrolls-played"),
];

/// Each workload run on the desktop machine reached through `port` with
/// ada's `key` and root's `root` key, as the module says.
pub(crate) fn the_measured_workloads_open_their_scene_play_and_leave_nothing(
    machine: &Machine,
    port: u16,
    (key, root): (&Path, &Path),
) {
    for (workload, seconds, unit) in PLAYED {
        // The apps the session started stopped, so that the scratch's
        // window is the one in front.
        let _ = every_app_stopped(machine, port, key);
        let started_before = editor_starts(port, root);
        let record = the_harness_ran(
            port,
            root,
            &format!("{} --seconds {seconds}", workload.word()),
        );
        let played = format!("{} played for {seconds} s: ", workload.word());
        assert!(
            record.evidence.iter().any(|said| said.starts_with(&played)),
            "{}: not played whole: {:?}",
            workload.word(),
            record.evidence
        );
        let done = record
            .measures
            .iter()
            .find(|measure| measure.name == unit)
            .map_or(0, |measure| measure.value);
        assert!(done > 0, "{}: nothing played: {record:?}", workload.word());
        let scratch = format!("/home/ada/{}", workload.scratch());
        let left = as_root(
            port,
            root,
            &format!("test -e '{scratch}' && echo left || echo gone"),
        );
        println!("{}: the scratch {scratch} {}", workload.word(), left.trim());
        assert_eq!(
            left.trim(),
            "gone",
            "{}: its scratch stayed",
            workload.word()
        );
        // The editor was started by the opening: the claim's wait heard
        // the file read, which Files' look at a file it hands on does as
        // well; the editor's own start proves the keys went to it. Files
        // may run already when the search asks it, so its start proves
        // nothing and is not looked for.
        if workload == Workload::Typing {
            assert!(
                editor_starts(port, root) > started_before,
                "{EDITOR} was not started by the search's Return"
            );
        }
    }
}

/// The Text Editor's unit.
const EDITOR: &str = "app-de.ts13.atomos.TextEditor.service";

/// How often ada's service manager said it started the Text Editor, as
/// its journal holds it.
fn editor_starts(port: u16, root: &Path) -> usize {
    as_root(
        port,
        root,
        &format!("journalctl --quiet --output=cat USER_UNIT={EDITOR} | grep -c '^Started' || true"),
    )
    .trim()
    .parse()
    .unwrap_or(0)
}
