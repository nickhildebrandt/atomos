// SPDX-License-Identifier: Apache-2.0

//! A pad's facts: its mode groups as libinput 1.33.1 makes them of a
//! description (`pad_init_leds_from_libwacom`, `pad_init_fallback_group`),
//! the mode after a button (`pad_button_update_mode`), its status LEDs'
//! names (`pad_led_new`), its buttons' kernel order
//! (`pad_init_buttons_from_kernel`) and its buttons by code and place.

use super::{Group, Groups, groups, kernel_order, status_led};
use crate::database::carried;
use crate::identity::{Bus, WACOM};
use crate::tablet::{Position, Tablet, Target, read};

/// The tablet of a description whose `[Features]` are `features` and whose
/// `[Buttons]` are `buttons`.
fn tablet(features: &str, buttons: &str) -> Tablet {
    let text = format!(
        "[Device]\nName=T\nDeviceMatch=usb|056a|0001\n[Features]\n{features}[Buttons]\n{buttons}"
    );
    read("t.tablet", &text).expect("read").tablet().clone()
}

/// A group of `index` stepping through `modes`, its toggles, buttons,
/// rings, strips and dials, and whether a status LED shows its mode.
fn group(
    index: u8,
    modes: u8,
    toggles: &[(u8, Target)],
    buttons: &[u8],
    controls: [&[u8]; 3],
    status_led: bool,
) -> Group {
    let [rings, strips, dials] = controls;
    Group {
        index,
        modes,
        toggles: toggles.to_vec(),
        buttons: buttons.to_vec(),
        rings: rings.to_vec(),
        strips: strips.to_vec(),
        dials: dials.to_vec(),
        status_led,
    }
}

/// Verifies: REQ-COMPOSITOR-15. Technique: decision-table (a ring's switch
/// with a status LED; two rings' switches; two strips'; a dial's; several
/// buttons switching one ring to a mode each; a switch and a button of no
/// place; status LEDs given in the other order; a button beside a switch
/// of one mode whose index another group has). Oracle: specification
/// (libinput 1.33.1's `pad_init_leds_from_libwacom`,
/// `pad_fetch_group_index` and `pad_find_button_group`).
#[test]
fn a_pad_s_groups_are_libinput_s_of_its_description() {
    let next = Target::Next;
    let none: &[u8] = &[];
    assert_eq!(
        groups(&tablet(
            "NumRings=1\nStatusLEDs=Ring\n",
            "Left=A;B;C;D;E;F;G;H;I\nRing=E\nRingNumModes=4\n"
        )),
        Groups::Described(vec![group(
            0,
            4,
            &[(4, next)],
            &[0, 1, 2, 3, 4, 5, 6, 7, 8],
            [&[0], none, none],
            true
        )])
    );
    let two_rings = "Left=A;B;C\nRight=D;E;F\nRing=A\nRing2=D\nRingNumModes=3\nRing2NumModes=2\n";
    assert_eq!(
        groups(&tablet("NumRings=2\n", two_rings)),
        Groups::Described(vec![
            group(0, 3, &[(0, next)], &[0, 1, 2], [&[0], none, none], false),
            group(1, 2, &[(3, next)], &[3, 4, 5], [&[1], none, none], false),
        ])
    );
    assert_eq!(
        groups(&tablet("NumRings=2\nStatusLEDs=Ring2;Ring\n", two_rings)),
        Groups::Described(vec![
            group(0, 2, &[(3, next)], &[3, 4, 5], [&[1], none, none], true),
            group(1, 3, &[(0, next)], &[0, 1, 2], [&[0], none, none], true),
        ]),
        "a group's index its status LED's place"
    );
    assert_eq!(
        groups(&tablet(
            "NumStrips=2\n",
            "Left=A;B\nRight=C;D\nStrip=A\nStrip2=C\nStripsNumModes=4\n"
        )),
        Groups::Described(vec![
            group(0, 4, &[(0, next)], &[0, 1], [none, &[0], none], false),
            group(1, 4, &[(2, next)], &[2, 3], [none, &[1], none], false),
        ]),
        "the second strip steps through the strips' modes"
    );
    assert_eq!(
        groups(&tablet("NumDials=1\n", "Top=A;B\nDial=A\nDialNumModes=3\n")),
        Groups::Described(vec![group(
            0,
            3,
            &[(0, next)],
            &[0, 1],
            [none, none, &[0]],
            false
        )])
    );
    assert_eq!(
        groups(&tablet("NumRings=1\n", "Left=A;B;C;D\nRing=A;B;C\n")),
        Groups::Described(vec![group(
            0,
            3,
            &[
                (0, Target::Mode(0)),
                (1, Target::Mode(1)),
                (2, Target::Mode(2))
            ],
            &[0, 1, 2, 3],
            [&[0], none, none],
            false
        )]),
        "a mode for each switch, as many modes as switches"
    );
    assert_eq!(
        groups(&tablet("NumRings=1\n", "OLEDs=B\nRing=A\nRingNumModes=2\n")),
        Groups::Described(vec![group(
            0,
            2,
            &[(0, next)],
            &[0, 1],
            [&[0], none, none],
            false
        )]),
        "a button of no place beside a switch of none"
    );
    assert_eq!(
        groups(&tablet(
            "NumRings=1\nNumStrips=1\n",
            "Left=A;B\nRight=C;D\nRing=A\nRingNumModes=4\nStrip=C\nStripsNumModes=1\n"
        )),
        Groups::Described(vec![group(
            0,
            4,
            &[(0, next)],
            &[0, 1, 3],
            [&[0], none, none],
            false
        )]),
        "a button beside a switch of one mode in the group of the index that switch would have, \
         the switch in none"
    );
}

/// Verifies: REQ-COMPOSITOR-15. Technique: decision-table (no switch; a
/// switch of one mode; a button with no switch beside it; a button beside
/// a switch of one mode whose index no group has; a button of a place
/// beside a switch of none).
/// Oracle: specification (libinput 1.33.1's `pad_init_leds`, which gives
/// `pad_init_fallback_group`'s one group where libwacom's makes none).
#[test]
fn a_pad_whose_description_makes_no_groups_has_libinput_s_one() {
    for (features, buttons) in [
        ("", "Left=A;B\n"),
        ("NumRings=1\n", "Left=A;B\nRing=A\n"),
        (
            "NumRings=1\n",
            "Left=A;B\nRight=C\nRing=A\nRingNumModes=4\n",
        ),
        (
            "NumRings=2\n",
            "Left=A;B\nRight=C;D\nRing=A\nRingNumModes=4\nRing2=C\nRing2NumModes=1\n",
        ),
        ("NumRings=1\n", "Left=B\nRing=A\nRingNumModes=2\n"),
    ] {
        assert_eq!(
            groups(&tablet(features, buttons)),
            Groups::Single,
            "{buttons}"
        );
    }
}

/// Verifies: REQ-COMPOSITOR-15. Technique: scenario (the carried Cintiq
/// 24HD: two rings, three switches each, status LEDs of the second ring
/// first). Oracle: reference (libwacom 2.20.1's
/// `wacom-cintiq-24hd.tablet`, grouped by libinput 1.33.1's
/// `pad_init_leds_from_libwacom`).
#[test]
fn the_carried_cintiq_24hd_has_two_groups_of_three_modes() {
    let tablet = carried()
        .tablet(Some(Bus::Usb), WACOM, 0x00f4, None, None)
        .expect("the Cintiq 24HD");
    let none: &[u8] = &[];
    let modes = |first: u8| [0, 1, 2].map(|mode| (first + mode, Target::Mode(mode)));
    assert_eq!(
        groups(tablet),
        Groups::Described(vec![
            group(
                0,
                3,
                &modes(8),
                &[8, 9, 10, 11, 12, 13, 14, 15],
                [&[1], none, none],
                true
            ),
            group(
                1,
                3,
                &modes(0),
                &[0, 1, 2, 3, 4, 5, 6, 7],
                [&[0], none, none],
                true
            ),
        ])
    );
}

/// Verifies: REQ-COMPOSITOR-15. Technique: decision-table (a button
/// switching to the next mode, from the last and from another; a button
/// switching to its own mode; a button switching none). Oracle:
/// specification (libinput 1.33.1's `pad_button_update_mode`).
#[test]
fn a_group_s_mode_after_a_button_is_libinput_s() {
    let next = group(0, 4, &[(4, Target::Next)], &[0, 4], [&[0], &[], &[]], false);
    assert_eq!(next.after(1, 4), 2);
    assert_eq!(next.after(3, 4), 0, "the last's next is the first");
    assert_eq!(next.after(3, 0), 3, "a button that switches no mode");
    let own = group(
        0,
        3,
        &[(0, Target::Mode(0)), (2, Target::Mode(2))],
        &[0, 1, 2],
        [&[0], &[], &[]],
        true,
    );
    assert_eq!(own.after(1, 2), 2);
    assert_eq!(own.after(2, 0), 0);
    assert_eq!(own.after(2, 1), 2);
    assert_eq!(
        (
            own.index(),
            own.modes(),
            own.toggles().len(),
            own.buttons(),
            own.rings(),
            own.status_led()
        ),
        (0, 3, 2, &[0, 1, 2][..], &[0][..], true)
    );
    assert_eq!((own.strips(), own.dials()), (&[][..], &[][..]));
}

/// Verifies: REQ-COMPOSITOR-15. Technique: scenario (a status LED's name;
/// a pad's buttons in the kernel's order, each range in its place and one
/// past them left out; a button by its code and the buttons at a place).
/// Oracle: specification (libinput 1.33.1's `pad_led_get_sysfs_base_path`
/// and `pad_init_buttons_from_kernel`).
#[test]
fn a_pad_s_leds_and_buttons_are_named_and_numbered_as_libinput_names_them() {
    assert_eq!(status_led("input12", 1, 3), "input12::wacom-1.3");
    let has = [0x100, 0x101, 0x110, 0x116, 0x117, 0x126, 0x130, 0x135];
    assert_eq!(
        kernel_order(|code| has.contains(&code)),
        [0x100, 0x101, 0x126, 0x130, 0x135, 0x110, 0x116],
        "BTN_TASK past the mouse's seven"
    );
    let tablet = tablet("", "Left=A;B\nRight=C\n");
    assert_eq!(tablet.button_of_code(0x102), Some(2));
    assert_eq!(tablet.button_of_code(0x110), None);
    let twice = self::tablet("", "Left=A;B\nEvdevCodes=BTN_0;BTN_0\n");
    assert_eq!(twice.button_of_code(0x100), Some(1), "the last of a code's");
    assert_eq!(tablet.buttons_at(Position::Left), [0, 1]);
    assert_eq!(tablet.buttons_at(Position::Bottom), [] as [u8; 0]);
}
