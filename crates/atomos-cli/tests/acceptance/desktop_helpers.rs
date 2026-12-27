// SPDX-License-Identifier: Apache-2.0

//! The desktop's helpers held to their own oracles: a unit's name as a
//! command line carries it, a setting's change as GLib serialises it, the
//! apps that came up for the compositor serving, a console's rest after
//! a byte, and the compositor's own count of its mode set's black.

use std::time::Duration;

use super::desktop::{
    FOR_THE_PICTURES, Setting, after, came_up_after_the_compositor, changeset, quoted,
    shown_after_the_mode_set,
};

/// Verifies: R22.35. Technique: example. Oracle: the shell itself --
/// each name `words` gives a command line reaches the program as the one
/// writer of an app's unit wrote it, its `\x2d` whole.
#[test]
fn a_unit_s_name_reaches_a_command_as_written() {
    let names = [
        atomos_peer::unit::app_unit("org.example.Sound-Recorder"),
        atomos_peer::unit::app_unit("org.gnome.Maps"),
    ];
    let said = atomos_testkit::run::command("sh")
        .args(["-c", &format!("printf '%s\\n' {}", quoted(&names))])
        .output()
        .unwrap();
    assert!(said.status.success(), "{said:?}");
    assert_eq!(
        String::from_utf8(said.stdout).unwrap(),
        "app-org.example.Sound\\x2dRecorder.service\napp-org.gnome.Maps.service\n"
    );
}

#[test]
fn a_change_of_a_setting_is_serialised_as_glib_serialises_it() {
    // GLib 2.84's own bytes of each `a{smv}` (`g_variant_get_data`), the
    // independent oracle: `{'/org/gnome/desktop/interface/cursor-blink':
    // <false>}`, the same with `true`, whose one byte differs, and
    // `{'/de/ts13/atomos/Clocks/panel': <'alarm'>}`.
    let caret = "/org/gnome/desktop/interface/cursor-blink";
    let mut caret_off = caret.as_bytes().to_vec();
    caret_off.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 98, 0, 42, 53]);
    assert_eq!(changeset(caret, Setting::Boolean(false)), caret_off);
    let mut caret_on = caret_off.clone();
    caret_on[48] = 1;
    assert_eq!(changeset(caret, Setting::Boolean(true)), caret_on);
    let panel = "/de/ts13/atomos/Clocks/panel";
    let mut alarms = panel.as_bytes().to_vec();
    alarms.extend_from_slice(&[0, 0, 0, 0, 97, 108, 97, 114, 109, 0, 0, 115, 0, 29, 42]);
    assert_eq!(changeset(panel, Setting::String("alarm")), alarms);
    let page = "/de/ts13/atomos/SystemMonitor/current-tab";
    let mut disks = page.as_bytes().to_vec();
    disks.extend_from_slice(&[
        0, 0, 0, 0, 0, 0, 0, 100, 105, 115, 107, 115, 0, 0, 115, 0, 42, 58,
    ]);
    assert_eq!(changeset(page, Setting::String("disks")), disks);
    // What the test sends is those bytes: the caret off, the Alarms page,
    // the File Systems.
    assert_eq!(
        FOR_THE_PICTURES.map(|(key, value)| changeset(key, value)),
        [caret_off, alarms, disks]
    );
}

#[test]
fn an_app_runs_for_the_compositor_that_serves_where_it_came_up_after_it_started() {
    // As the two managers say it: the compositor's process started at 5 s,
    // the Calculator came up after it, the Clocks before it (a compositor
    // before this one served them), the Files are still starting.
    let said = "ExecMainStartTimestampMonotonic=5000000\n\
                Id=app-de.ts13.atomos.Calculator.service\n\
                ActiveState=active\n\
                ActiveEnterTimestampMonotonic=5300000\n\
                \n\
                Id=app-de.ts13.atomos.Clocks.service\n\
                ActiveState=active\n\
                ActiveEnterTimestampMonotonic=4900000\n\
                \n\
                Id=app-de.ts13.atomos.Files.service\n\
                ActiveState=activating\n\
                ActiveEnterTimestampMonotonic=0\n";
    assert_eq!(
        came_up_after_the_compositor(said),
        ["app-de.ts13.atomos.Calculator.service"]
    );
    // Without the compositor's start, nothing is known to run for it.
    assert_eq!(
        came_up_after_the_compositor(
            &said.replace("ExecMainStartTimestampMonotonic=5000000\n", "")
        ),
        Vec::<&str>::new()
    );
}

/// Verifies: STD-TEST-12. Technique: boundary. Oracle: specification.
#[test]
fn a_console_s_rest_after_a_byte_begins_at_a_whole_character() {
    // A two-byte character at bytes 2 and 3: a rest from its second byte
    // begins with it whole, and one past the end is empty.
    let said = "ab\u{e9}c\n";
    assert_eq!(after(said, 0), said);
    assert_eq!(after(said, 2), "\u{e9}c\n");
    assert_eq!(after(said, 3), "\u{e9}c\n");
    assert_eq!(after(said, 4), "c\n");
    assert_eq!(after(said, said.len()), "");
    assert_eq!(after(said, said.len() + 1), "");
}

/// Technique: example over a recorded line -- develop's red run of
/// 2026-12-25 (clocktwomodes, dev21-03, QEMU's standard VGA), whose
/// compositor flipped 412 ms after its mode set's commit returned, the
/// commit taking 190 ms. Oracle: the compositor's own words, as
/// `atomos_compositor::kms` writes them: both times read back to the
/// millisecond, said beside the pictures and never judged (CONTRIBUTING
/// rule 45); none where the compositor said nothing of a mode set.
#[test]
fn the_compositor_s_count_of_its_mode_set_s_black_is_read_back() {
    let said = "serving wayland-1\n\
                [   14.700000] atomos-compositor[573]: Virtual-1 flipped to its first frame \
                since its mode set 412 ms after the mode set's commit returned, which took \
                190 ms\n";
    assert_eq!(
        shown_after_the_mode_set(said),
        Some((Duration::from_millis(412), Duration::from_millis(190)))
    );
    assert_eq!(shown_after_the_mode_set("serving wayland-1\n"), None);
}
