// SPDX-License-Identifier: GPL-3.0-or-later

//! A person's layouts: a set never arranged, one remembered, the same
//! monitors on other connectors, a set reduced, a mode no longer offered, a
//! refusal, and the file they are kept in -- of the one form the machine's
//! last used are kept in too.

mod common;

use atomos_display_scale::Scale;
use atomos_monitor::arrangement::{Alignment, Arrangement, Attachment, Rectangle, Side};
use atomos_monitor::configuration::configure;
use atomos_monitor::layout::{
    Adjusted, Error, Layout, Layouts, MOST_SETS, Mode, Rotation, Shown, Source, Whose, read,
};
use atomos_monitor::offered_scales;
use atomos_monitor::set::Recognised;
use proptest::prelude::{Just, Strategy, any, prop, proptest};

use common::{
    Plugged, any_set, desk, held_to_golden, own, panel, place_of, recognised, scale, television,
};

/// The person's own, remembered.
const REMEMBERED: Source = Source::Remembered(Whose::Person);

fn shown(monitor: usize, width: u16, height: u16, rotation: Rotation) -> Shown {
    Shown {
        monitor,
        mode: Mode {
            width,
            height,
            refresh_millihertz: 60_000,
            interlaced: false,
        },
        rotation,
        scale: Scale::ONE,
    }
}

fn beside(anchor: usize, side: Side, alignment: Alignment) -> Attachment {
    Attachment::Beside {
        anchor,
        side,
        alignment,
    }
}

/// The areas `layout` gives its monitors at scale 1.
fn areas(layout: &Layout) -> Vec<Rectangle> {
    let sizes: Vec<(u32, u32)> = layout
        .shown()
        .iter()
        .map(|shown| {
            shown
                .rotation
                .turned((u32::from(shown.mode.width), u32::from(shown.mode.height)))
        })
        .collect();
    layout.arrangement().lay_out(&sizes).expect("laid out")
}

/// The connector of each monitor `layout` shows, in its order.
fn connectors(layout: &Layout, plugged: &[Plugged]) -> Vec<String> {
    let (_, facts) = recognised(plugged);
    layout
        .shown()
        .iter()
        .map(|shown| facts[shown.monitor].connector.clone())
        .collect()
}

/// Verifies: REQ-DISPLAY-2. Technique: partition. Oracle: specification.
#[test]
fn a_set_never_arranged_stands_in_a_row_the_panel_first_then_the_connectors_order() {
    let plugged = [desk("DP-10", 1, None), panel(), desk("DP-9", 2, Some("B"))];
    let (recognised, facts) = recognised(&plugged);
    let chosen = own(&Layouts::default())
        .choose(&recognised.set, &facts, &[])
        .expect("a layout");
    assert_eq!(chosen.source, Source::Automatic);
    assert_eq!(
        connectors(&chosen.layout, &plugged),
        ["eDP-1", "DP-9", "DP-10"]
    );
    assert_eq!(
        areas(&chosen.layout),
        [
            Rectangle {
                x: 0,
                y: 0,
                width: 1920,
                height: 1200
            },
            Rectangle {
                x: 1920,
                y: 0,
                width: 2560,
                height: 1440
            },
            Rectangle {
                x: 4480,
                y: 0,
                width: 2560,
                height: 1440
            },
        ]
    );
    assert_eq!(chosen.adjusted, []);
    // No monitor with a mode: nothing to show.
    let mut blind = facts.clone();
    for found in &mut blind {
        found.modes.clear();
    }
    assert_eq!(Layout::automatic(&blind, &[]), None);
    assert_eq!(
        own(&Layouts::default()).choose(&recognised.set, &blind, &[]),
        None
    );
}

/// Verifies: REQ-DISPLAY-2. Technique: partition. Oracle: specification.
#[test]
fn a_set_arranged_by_hand_is_shown_as_it_was_arranged() {
    let plugged = [panel(), desk("DP-5", 1, Some("A"))];
    let (recognised, facts) = recognised(&plugged);
    let (laptop, monitor) = (
        place_of(&recognised, &plugged, "eDP-1"),
        place_of(&recognised, &plugged, "DP-5"),
    );
    // The monitor above, the panel centred below it.
    let layout = Layout::of(
        vec![
            shown(monitor, 2560, 1440, Rotation::Normal),
            shown(laptop, 1920, 1200, Rotation::Normal),
        ],
        Arrangement::of(vec![
            Attachment::Origin,
            beside(0, Side::Below, Alignment::Centre),
        ])
        .expect("an arrangement"),
    )
    .expect("a layout");
    let mut layouts = Layouts::default();
    layouts.remember(recognised.set.clone(), layout.clone());
    let chosen = own(&layouts)
        .choose(&recognised.set, &facts, &[])
        .expect("a layout");
    assert_eq!((chosen.source, &chosen.layout), (REMEMBERED, &layout));
    // Remembered again: one entry, the newest first.
    let (other, _) = common::recognised(&[panel(), desk("DP-1", 2, Some("B"))]);
    layouts.remember(other.set, layout.clone());
    layouts.remember(recognised.set.clone(), layout.clone());
    assert_eq!(layouts.remembered().len(), 2);
    assert_eq!(layouts.remembered()[0].set, recognised.set);
    assert_eq!(
        REMEMBERED.said(&recognised.set),
        "BOE 0x0a3e, DEL 0x0001 (A) is shown as it was arranged"
    );
}

/// Verifies: REQ-DISPLAY-2. Technique: partition. Oracle: specification.
#[test]
fn the_same_monitors_behind_a_dock_on_other_connectors_take_their_layout() {
    // Two monitors of one model without serials: DP-6 stands left of DP-5.
    let before = [desk("DP-5", 7, None), desk("DP-6", 7, None)];
    let (was, facts_before) = recognised(&before);
    let (five, six) = (
        place_of(&was, &before, "DP-5"),
        place_of(&was, &before, "DP-6"),
    );
    let layout = Layout::of(
        vec![
            shown(six, 2560, 1440, Rotation::Normal),
            shown(five, 1920, 1080, Rotation::Normal),
        ],
        Arrangement::in_a_row(2),
    )
    .expect("a layout");
    let mut layouts = Layouts::default();
    layouts.remember(was.set.clone(), layout);
    assert_eq!(
        own(&layouts)
            .choose(&was.set, &facts_before, &[])
            .map(|chosen| chosen.source),
        Some(REMEMBERED)
    );
    // The dock on another port: DP-8 and DP-9, in the same order.
    let after = [desk("DP-9", 7, None), desk("DP-8", 7, None)];
    let (now, facts) = recognised(&after);
    let chosen = own(&layouts)
        .choose(&now.set, &facts, &[])
        .expect("a layout");
    assert_eq!(chosen.source, Source::Renumbered(Whose::Person));
    assert_eq!(connectors(&chosen.layout, &after), ["DP-9", "DP-8"]);
    assert_eq!(chosen.layout.shown()[1].mode.width, 1920);
    assert_eq!(
        Source::Renumbered(Whose::Person).said(&now.set),
        "DEL 0x0007 on DP-8, DEL 0x0007 on DP-9 is shown as it was arranged on other connectors"
    );
}

/// Verifies: REQ-DISPLAY-2. Technique: partition. Oracle: specification.
#[test]
fn a_closed_lid_leaves_the_desk_where_it_stood() {
    // The panel left of monitor A, monitor B right of A.
    let plugged = [
        panel(),
        desk("DP-1", 1, Some("A")),
        desk("DP-2", 2, Some("B")),
    ];
    let (all, _) = recognised(&plugged);
    let place = |connector| place_of(&all, &plugged, connector);
    let layout = Layout::of(
        vec![
            shown(place("DP-1"), 2560, 1440, Rotation::Normal),
            shown(place("eDP-1"), 1920, 1200, Rotation::Normal),
            shown(place("DP-2"), 1920, 1080, Rotation::Rotated90),
        ],
        Arrangement::of(vec![
            Attachment::Origin,
            beside(0, Side::Left, Alignment::End),
            beside(0, Side::Right, Alignment::Start),
        ])
        .expect("an arrangement"),
    )
    .expect("a layout");
    let mut layouts = Layouts::default();
    layouts.remember(all.set.clone(), layout);
    let docked = [desk("DP-1", 1, Some("A")), desk("DP-2", 2, Some("B"))];
    let (lid_closed, facts) = recognised(&docked);
    let chosen = own(&layouts)
        .choose(&lid_closed.set, &facts, &[])
        .expect("a layout");
    assert_eq!(chosen.source, Source::Reduced(Whose::Person));
    assert_eq!(connectors(&chosen.layout, &docked), ["DP-1", "DP-2"]);
    assert_eq!(chosen.layout.shown()[1].rotation, Rotation::Rotated90);
    assert_eq!(
        areas(&chosen.layout),
        [
            Rectangle {
                x: 0,
                y: 0,
                width: 2560,
                height: 1440
            },
            Rectangle {
                x: 2560,
                y: 0,
                width: 1080,
                height: 1920
            },
        ]
    );
    assert!(
        Source::Reduced(Whose::Person)
            .said(&lid_closed.set)
            .ends_with("in a larger set arranged before")
    );
    // Monitor A unplugged instead: the panel and B no longer touch, and the
    // two stand in a row, as no one arranged them, each keeping its mode.
    let apart = [panel(), desk("DP-2", 2, Some("B"))];
    let (parted, facts) = recognised(&apart);
    let chosen = own(&layouts)
        .choose(&parted.set, &facts, &[])
        .expect("a layout");
    assert_eq!(chosen.source, Source::Automatic);
    assert_eq!(connectors(&chosen.layout, &apart), ["eDP-1", "DP-2"]);
    assert_eq!(
        (
            chosen.layout.shown()[1].mode.width,
            chosen.layout.shown()[1].rotation
        ),
        (1920, Rotation::Rotated90)
    );
    assert!(
        Source::Automatic
            .said(&parted.set)
            .ends_with("its monitors stand in a row")
    );
}

/// Verifies: REQ-DISPLAY-3, REQ-DISPLAY-2. Technique: scenario, decision-table. Oracle: specification.
#[test]
fn the_primary_follows_its_monitor_to_other_connectors_and_into_a_smaller_set() {
    // The panel and two monitors of one model without serials, the one on
    // DP-6 the primary.
    let docked = [panel(), desk("DP-5", 7, None), desk("DP-6", 7, None)];
    let (was, facts) = recognised(&docked);
    let six = place_of(&was, &docked, "DP-6");
    let arranged = own(&Layouts::default())
        .choose(&was.set, &facts, &[])
        .expect("a layout")
        .layout
        .with_primary(six)
        .expect("shown");
    let mut layouts = Layouts::default();
    layouts.remember(was.set.clone(), arranged.clone());
    // The dock on another port: the same twin is on DP-8 now, and primary.
    let moved = [panel(), desk("DP-7", 7, None), desk("DP-8", 7, None)];
    let (now, now_facts) = recognised(&moved);
    let chosen = own(&layouts)
        .choose(&now.set, &now_facts, &[])
        .expect("a layout");
    assert_eq!(chosen.source, Source::Renumbered(Whose::Person));
    assert_eq!(
        chosen.layout.primary(),
        Some(place_of(&now, &moved, "DP-8"))
    );
    let configuration = configure(&now.set, &chosen.layout, &now_facts).expect("configured");
    let primary = configuration.outputs()[configuration.primary()].monitor;
    assert_eq!(now_facts[primary].connector, "DP-8");
    // The lid closed: the panel leaves the set, the primary stays -- on
    // the same port, and with the dock on the other, its twin on DP-8.
    for (closed, primary) in [
        ([desk("DP-5", 7, None), desk("DP-6", 7, None)], "DP-6"),
        ([desk("DP-7", 7, None), desk("DP-8", 7, None)], "DP-8"),
    ] {
        let (lid, lid_facts) = recognised(&closed);
        let chosen = own(&layouts)
            .choose(&lid.set, &lid_facts, &[])
            .expect("a layout");
        assert_eq!(chosen.source, Source::Reduced(Whose::Person));
        assert_eq!(
            chosen.layout.primary(),
            Some(place_of(&lid, &closed, primary))
        );
        let configuration = configure(&lid.set, &chosen.layout, &lid_facts).expect("configured");
        let shown = configuration.outputs()[configuration.primary()].monitor;
        assert_eq!(lid_facts[shown].connector, primary);
    }
    // The primary unplugged: none is chosen for what is left, and the
    // built-in panel is the primary.
    let left = [panel(), desk("DP-5", 7, None)];
    let (smaller, smaller_facts) = recognised(&left);
    let chosen = own(&layouts)
        .choose(&smaller.set, &smaller_facts, &[])
        .expect("a layout");
    assert_eq!(chosen.source, Source::Reduced(Whose::Person));
    assert_eq!(chosen.layout.primary(), None);
    let configuration =
        configure(&smaller.set, &chosen.layout, &smaller_facts).expect("configured");
    let primary = configuration.outputs()[configuration.primary()].monitor;
    assert_eq!(smaller_facts[primary].connector, "eDP-1");
    // DP-5's twin the primary instead, still shown beside the panel: no
    // one chose a primary beside the panel for what is left, and the panel
    // is it.
    let five = place_of(&was, &docked, "DP-5");
    layouts.remember(was.set.clone(), arranged.with_primary(five).expect("shown"));
    let chosen = own(&layouts)
        .choose(&smaller.set, &smaller_facts, &[])
        .expect("a layout");
    assert_eq!(chosen.source, Source::Reduced(Whose::Person));
    assert_eq!(chosen.layout.primary(), None);
    let configuration =
        configure(&smaller.set, &chosen.layout, &smaller_facts).expect("configured");
    let primary = configuration.outputs()[configuration.primary()].monitor;
    assert_eq!(smaller_facts[primary].connector, "eDP-1");
}

/// Verifies: REQ-DISPLAY-2. Technique: partition. Oracle: specification.
#[test]
fn a_twin_left_alone_is_found_in_the_set_it_was_arranged_in() {
    // Two of one model, DP-2 left of DP-1; DP-2 unplugged leaves one that
    // needs no connector to be told apart any more.
    let pair = [desk("DP-1", 7, None), desk("DP-2", 7, None)];
    let (both, _) = recognised(&pair);
    let layout = Layout::of(
        vec![
            shown(place_of(&both, &pair, "DP-2"), 2560, 1440, Rotation::Normal),
            shown(place_of(&both, &pair, "DP-1"), 1280, 720, Rotation::Normal),
        ],
        Arrangement::in_a_row(2),
    )
    .expect("a layout");
    let mut layouts = Layouts::default();
    layouts.remember(both.set.clone(), layout);
    let one = [desk("DP-1", 7, None)];
    let (alone, facts) = recognised(&one);
    let chosen = own(&layouts)
        .choose(&alone.set, &facts, &[])
        .expect("a layout");
    assert_eq!(chosen.source, Source::Reduced(Whose::Person));
    assert_eq!(chosen.layout.shown().len(), 1);
}

/// Verifies: REQ-DISPLAY-2, REQ-DISPLAY-5. Technique: partition. Oracle: relation.
/// The desk arranged with the lid open, the dock's twins DP-6 left of DP-5;
/// the lid closed, the twins on DP-5 and DP-6 or the dock on the other port,
/// DP-7 and DP-8: one desk, reduced alike, each twin where its connector's
/// natural order puts it (decision 0341 point 2). Before, the reduction
/// asked for the same connectors, and the moved desk stood in a row
/// (dock.rs's kept case of 2026-12-26 and 2026-12-27).
#[test]
fn the_desk_with_the_lid_closed_is_one_desk_with_the_dock_on_another_port() {
    let open = [
        panel(),
        desk("HDMI-A-1", 3, Some("P")),
        desk("DP-5", 7, None),
        desk("DP-6", 7, None),
    ];
    let (all, _) = recognised(&open);
    let place = |connector| place_of(&all, &open, connector);
    let layout = Layout::of(
        vec![
            shown(place("DP-6"), 2560, 1440, Rotation::Normal),
            shown(place("DP-5"), 2560, 1440, Rotation::Normal),
            shown(place("HDMI-A-1"), 2560, 1440, Rotation::Normal),
            shown(place("eDP-1"), 1920, 1200, Rotation::Normal),
        ],
        Arrangement::of(vec![
            Attachment::Origin,
            beside(0, Side::Left, Alignment::Start),
            beside(0, Side::Right, Alignment::Start),
            beside(1, Side::Left, Alignment::Start),
        ])
        .expect("an arrangement"),
    )
    .expect("a layout");
    let mut layouts = Layouts::default();
    layouts.remember(all.set.clone(), layout);
    let closed = [
        desk("HDMI-A-1", 3, Some("P")),
        desk("DP-5", 7, None),
        desk("DP-6", 7, None),
    ];
    let moved = [
        desk("HDMI-A-1", 3, Some("P")),
        desk("DP-7", 7, None),
        desk("DP-8", 7, None),
    ];
    let mut reduced = Vec::new();
    for plugged in [&closed, &moved] {
        let (set, facts) = recognised(plugged);
        assert!(own(&layouts).knows(&set.set, &facts));
        let chosen = own(&layouts)
            .choose(&set.set, &facts, &[])
            .expect("a layout");
        assert_eq!(chosen.source, Source::Reduced(Whose::Person));
        reduced.push((connectors(&chosen.layout, plugged), areas(&chosen.layout)));
    }
    let row = |x| Rectangle {
        x,
        y: 0,
        width: 2560,
        height: 1440,
    };
    assert_eq!(
        reduced,
        [
            (
                vec!["DP-6".to_owned(), "DP-5".to_owned(), "HDMI-A-1".to_owned()],
                vec![row(2560), row(0), row(5120)]
            ),
            (
                vec!["DP-8".to_owned(), "DP-7".to_owned(), "HDMI-A-1".to_owned()],
                vec![row(2560), row(0), row(5120)]
            ),
        ]
    );
}

/// Verifies: REQ-DISPLAY-9. Technique: partition. Oracle: specification.
#[test]
fn a_mode_the_monitor_no_longer_offers_is_replaced_by_its_own_and_said() {
    let plugged = [desk("DP-1", 1, Some("A"))];
    let (recognised, mut facts) = recognised(&plugged);
    let layout = Layout::of(
        vec![shown(0, 1920, 1080, Rotation::Normal)],
        Arrangement::in_a_row(1),
    )
    .expect("a layout");
    let mut layouts = Layouts::default();
    layouts.remember(recognised.set.clone(), layout);
    // Behind the dock the monitor offers 2560x1440 alone.
    facts[0].modes.retain(|candidate| candidate.size.0 == 2560);
    let chosen = own(&layouts)
        .choose(&recognised.set, &facts, &[])
        .expect("a layout");
    assert_eq!(chosen.source, REMEMBERED);
    assert_eq!(chosen.layout.shown()[0].mode.width, 2560);
    assert_eq!(
        chosen.adjusted,
        [Adjusted {
            monitor: recognised.set.keys()[0].clone(),
            remembered: shown(0, 1920, 1080, Rotation::Normal).mode,
            shown: shown(0, 2560, 1440, Rotation::Normal).mode,
        }]
    );
    assert_eq!(
        chosen.adjusted[0].said(),
        "DEL 0x0001 (A) no longer offers 1920x1080 at 60 Hz, remembered for it; \
         2560x1440 at 60 Hz is shown instead"
    );
    // A monitor that offers no mode at all: the remembered layout cannot be
    // shown, and the automatic one has nothing either.
    facts[0].modes.clear();
    assert_eq!(own(&layouts).choose(&recognised.set, &facts, &[]), None);
}

/// Verifies: REQ-DISPLAY-9. Technique: boundary. Oracle: specification.
#[test]
fn a_monitor_whose_only_mode_is_of_nought_is_never_shown() {
    let plugged = [panel(), desk("DP-1", 1, Some("A"))];
    let (recognised, mut facts) = recognised(&plugged);
    let monitor = place_of(&recognised, &plugged, "DP-1");
    let layout = Layout::of(
        vec![shown(monitor, 1920, 1080, Rotation::Normal)],
        Arrangement::in_a_row(1),
    )
    .expect("a layout");
    let mut layouts = Layouts::default();
    layouts.remember(recognised.set.clone(), layout);
    // The monitor offers one mode, of nought hertz: the remembered layout
    // cannot be fitted, and the row shows the panel alone.
    facts[monitor].modes = vec![common::mode(1920, 1080, 0, true)];
    let chosen = own(&layouts)
        .choose(&recognised.set, &facts, &[])
        .expect("a layout");
    assert_eq!(chosen.source, Source::Automatic);
    assert_eq!(connectors(&chosen.layout, &plugged), ["eDP-1"]);
}

/// Verifies: REQ-DISPLAY-9. Technique: state-transition. Oracle: specification.
#[test]
fn a_layout_the_kernel_refused_falls_back_to_the_next_in_order() {
    let plugged = [panel(), desk("DP-1", 1, Some("A"))];
    let (recognised, facts) = recognised(&plugged);
    let layout = Layout::of(
        vec![
            shown(0, 1280, 800, Rotation::Normal),
            shown(1, 2560, 1440, Rotation::Rotated180),
        ],
        Arrangement::in_a_row(2),
    )
    .expect("a layout");
    let mut layouts = Layouts::default();
    layouts.remember(recognised.set.clone(), layout.clone());
    let automatic = own(&layouts)
        .choose(&recognised.set, &facts, std::slice::from_ref(&layout))
        .expect("a layout");
    assert_eq!(automatic.source, Source::Automatic);
    assert_eq!(
        own(&layouts).choose(&recognised.set, &facts, &[layout, automatic.layout.clone()]),
        None
    );
}

/// Verifies: REQ-DISPLAY-2. Technique: partition. Oracle: specification.
#[test]
fn a_monitor_joining_a_set_no_one_arranged_keeps_its_mode_and_rotation() {
    let plugged = [panel(), desk("DP-1", 1, Some("A"))];
    let (with_panel, _) = recognised(&plugged);
    let a = place_of(&with_panel, &plugged, "DP-1");
    let layout = Layout::of(
        vec![
            shown(a, 1920, 1080, Rotation::Rotated270),
            shown(1 - a, 1920, 1200, Rotation::Normal),
        ],
        Arrangement::in_a_row(2),
    )
    .expect("a layout");
    let mut layouts = Layouts::default();
    layouts.remember(with_panel.set.clone(), layout);
    // Monitor A at another desk, beside a monitor never met.
    let elsewhere = [desk("HDMI-A-1", 1, Some("A")), desk("DP-3", 9, Some("Z"))];
    let (new, facts) = recognised(&elsewhere);
    let chosen = own(&layouts)
        .choose(&new.set, &facts, &[])
        .expect("a layout");
    assert_eq!(chosen.source, Source::Automatic);
    let a_now = place_of(&new, &elsewhere, "HDMI-A-1");
    let kept = chosen
        .layout
        .shown()
        .iter()
        .find(|shown| shown.monitor == a_now)
        .expect("shown");
    assert_eq!(
        (kept.mode.width, kept.rotation),
        (1920, Rotation::Rotated270)
    );
}

/// Verifies: REQ-DISPLAY-10. Technique: boundary. Oracle: relation, approved.
#[test]
fn the_layouts_are_written_and_read_back_the_newest_first_and_bounded() {
    let mut layouts = Layouts::default();
    for product in 0..=u16::try_from(MOST_SETS).expect("small") {
        let plugged = [desk("DP-1", product, None)];
        let (recognised, facts) = recognised(&plugged);
        let chosen = own(&layouts)
            .choose(&recognised.set, &facts, &[])
            .expect("a layout");
        layouts.remember(recognised.set, chosen.layout);
    }
    assert_eq!(layouts.remembered().len(), MOST_SETS);
    assert_eq!(
        layouts.remembered()[0].set.keys()[0].product(),
        Some(u16::try_from(MOST_SETS).expect("small"))
    );
    let written = layouts.write();
    assert_eq!(read(&written).expect("read back"), layouts);
    let mut one = Layouts::default();
    let (recognised, facts) = recognised(&[panel(), desk("DP-1", 1, Some("A"))]);
    let chosen = own(&one)
        .choose(&recognised.set, &facts, &[])
        .expect("a layout");
    // The panel at the 1.2 its density asks, the monitor at 1 and the
    // primary.
    let monitor = recognised
        .set
        .position(&recognised.keys[1])
        .expect("in the set");
    one.remember(
        recognised.set,
        chosen.layout.with_primary(monitor).expect("shown"),
    );
    held_to_golden(&one.write(), "layouts/one-set.txt");
}

/// Verifies: REQ-DISPLAY-10. Technique: syntax, boundary. Oracle: specification.
#[test]
fn layouts_out_of_their_rules_are_refused_with_why() {
    let one = "set\t0\nmonitor\t\t1\t\t\nshown\t0\t1\t1\t1\tprogressive\tnormal\t120\torigin\n";
    let two = "set\t0\nmonitor\t\t1\t\t\nmonitor\t\t2\t\t\n";
    let cases: Vec<(String, &str)> = vec![
        (
            String::from("monitor\t\t1\t\t\n"),
            "line 1 of the monitor layouts: a line where a set begins",
        ),
        (
            String::from("set\t0\nmonitor\t\t1\t\n"),
            "line 2 of the monitor layouts: a line of another number of fields",
        ),
        (
            one.replace("progressive", "sideways"),
            "line 3 of the monitor layouts: no scan of that word",
        ),
        (
            one.replace("normal", "sideways"),
            "line 3 of the monitor layouts: no rotation of that word",
        ),
        (
            one.replace("origin", "beyond"),
            "line 3 of the monitor layouts: no side or origin of that word",
        ),
        (
            one.replace("origin", "origin\tmore"),
            "line 3 of the monitor layouts: a line of another number of fields",
        ),
        (
            one.replace("\t1\tprogressive", "\t+1\tprogressive"),
            "line 3 of the monitor layouts: a number that is not one, or not in its range",
        ),
        (
            one.replace("shown\t0", "shown\t5"),
            "a layout of 0x0001 shows monitor 5, which the set does not have",
        ),
        (
            one.replace("\t1\tprogressive", "\t0\tprogressive"),
            "a layout shows monitor 0 in a mode of nought",
        ),
        (
            String::from("set\t0\nmonitor\t\t1\t\t\n"),
            "an arrangement holds from one to 16 monitors, not 0",
        ),
        (format!("{one}{one}"), "the layouts remember 0x0001 twice"),
        (
            "set\t0\nmonitor\t\t2\t\t\nmonitor\t\t1\t\t\nshown\t0\t1\t1\t1\tprogressive\tnormal\t120\torigin\n"
                .to_owned(),
            "the monitors of the set at line 1 are out of their order or one is named twice",
        ),
        (
            format!(
                "{two}shown\t0\t1\t1\t1\tprogressive\tnormal\t120\torigin\nshown\t1\t1\t1\t1\tprogressive\tnormal\t120\tleft\t1\tstart\n"
            ),
            "monitor 1 stands beside no monitor before it",
        ),
        (
            format!(
                "{two}shown\t0\t1\t1\t1\tprogressive\tnormal\t120\torigin\nshown\t1\t1\t1\t1\tprogressive\tnormal\t120\tleft\t0\tsideways\n"
            ),
            "line 5 of the monitor layouts: no alignment of that word",
        ),
        (
            format!(
                "{two}shown\t0\t1\t1\t1\tprogressive\tnormal\t120\torigin\nshown\t1\t1\t1\t1\tprogressive\tnormal\t120\tleft\t0\toffset\t3\n"
            ),
            "line 5 of the monitor layouts: a number that is not one, or not in its range",
        ),
        (
            format!(
                "{two}shown\t0\t1\t1\t1\tprogressive\tnormal\t120\torigin\nshown\t1\t1\t1\t1\tprogressive\tnormal\t120\tleft\t0\tstart\t3\n"
            ),
            "line 5 of the monitor layouts: a line of another number of fields",
        ),
        (
            format!(
                "{two}shown\t0\t1\t1\t1\tprogressive\tnormal\t120\torigin\nshown\t0\t1\t1\t1\tprogressive\tnormal\t120\tleft\t0\tend\n"
            ),
            "a layout shows monitor 0 twice",
        ),
    ];
    for (bytes, said) in cases {
        let refused = read(bytes.as_bytes()).expect_err(&bytes);
        assert_eq!(refused.to_string(), said, "{bytes:?}");
    }
}

/// Verifies: REQ-DISPLAY-10. Technique: syntax, boundary. Oracle: specification.
#[test]
fn a_scale_or_a_primary_out_of_their_rules_is_refused_with_why() {
    let one = "set\t0\nmonitor\t\t1\t\t\nshown\t0\t1\t1\t1\tprogressive\tnormal\t120\torigin\n";
    let cases: Vec<(String, &str)> = vec![
        (
            one.replace("normal\t120", "normal\t119"),
            "line 3 of the monitor layouts: a scale not from 120 to 480 120ths",
        ),
        (
            one.replace("normal\t120", "normal\t481"),
            "line 3 of the monitor layouts: a scale not from 120 to 480 120ths",
        ),
        (
            one.replace("normal\t120", "normal\t150"),
            "a layout shows monitor 0 at 1.25, which its mode does not allow",
        ),
        (
            format!("{one}primary\t1\n"),
            "a layout's primary, monitor 1, is not shown",
        ),
        (
            format!("{one}primary\t0\t0\n"),
            "line 4 of the monitor layouts: a line of another number of fields",
        ),
        (
            format!("{one}primary\t0\nprimary\t0\n"),
            "line 5 of the monitor layouts: a line where a set begins",
        ),
        (
            format!("{one}primary\tx\n"),
            "line 4 of the monitor layouts: a number that is not one, or not in its range",
        ),
    ];
    for (bytes, said) in cases {
        let refused = read(bytes.as_bytes()).expect_err(&bytes);
        assert_eq!(refused.to_string(), said, "{bytes:?}");
    }
    // A scale at its upper bound, 4, which 3840x2160 allows, read back as
    // it was written: never clamped.
    let largest = one.replace(
        "\t1\t1\t1\tprogressive\tnormal\t120",
        "\t3840\t2160\t60000\tprogressive\tnormal\t480",
    );
    let layouts = read(largest.as_bytes()).expect("a scale of 4");
    assert_eq!(
        layouts.remembered()[0].layout.shown()[0].scale.in_120ths(),
        480
    );
    assert_eq!(layouts.write(), largest.into_bytes());
    // A primary read back where it is shown.
    let primary = format!("{one}primary\t0\n");
    let layouts = read(primary.as_bytes()).expect("a primary shown");
    assert_eq!(layouts.remembered()[0].layout.primary(), Some(0));
    assert_eq!(layouts.write(), primary.into_bytes());
}

/// Verifies: REQ-DISPLAY-10. Technique: syntax, partition. Oracle: relation.
#[test]
fn every_word_and_offset_of_a_layout_is_written_and_read_back() {
    let two = "set\t0\nmonitor\t\t1\t\t\nmonitor\t\t2\t\t\n";
    // An offset is read with its two numbers, a share before the anchor's
    // start among them.
    let offset = format!(
        "{two}shown\t0\t1\t1\t1\tprogressive\tnormal\t120\torigin\nshown\t1\t1\t1\t1\tprogressive\tnormal\t120\tbelow\t0\toffset\t-3\t4\n"
    );
    let layouts = read(offset.as_bytes()).expect("an offset");
    assert_eq!(
        layouts.remembered()[0].layout.arrangement().attachments()[1],
        beside(0, Side::Below, Alignment::Offset { along: -3, of: 4 })
    );
    assert_eq!(layouts.write(), offset.into_bytes());
    // Every rotation and side is written and read back by its word.
    for (rotation, side) in Rotation::ALL.into_iter().zip(Side::ALL) {
        let written = format!(
            "{two}shown\t0\t1\t1\t1\tprogressive\t{}\t120\torigin\nshown\t1\t1\t1\t1\tprogressive\tnormal\t120\t{}\t0\tcentre\n",
            rotation.word(),
            side.word()
        );
        assert_eq!(
            read(written.as_bytes()).expect("read").write(),
            written.into_bytes()
        );
    }
}

/// Verifies: REQ-DISPLAY-10. Technique: boundary. Oracle: specification.
#[test]
fn a_layout_out_of_its_rules_and_too_many_sets_are_refused_with_why() {
    // The rules a layout is made by, each said.
    let arrangement = Arrangement::in_a_row(1);
    let mode = shown(0, 1, 1, Rotation::Normal);
    assert!(matches!(
        Layout::of(vec![mode, mode], arrangement.clone()),
        Err(Error::Unmatched {
            shown: 2,
            arranged: 1
        })
    ));
    assert!(matches!(
        Layout::of(vec![mode, mode], Arrangement::in_a_row(2)),
        Err(Error::Twice(0))
    ));
    let nought = Shown {
        mode: Mode {
            refresh_millihertz: 0,
            ..mode.mode
        },
        ..mode
    };
    assert_eq!(
        Layout::of(vec![nought], arrangement)
            .expect_err("nought")
            .to_string(),
        "a layout shows monitor 0 in a mode of nought"
    );
    let many = (0..=MOST_SETS)
        .map(|product| {
            format!(
                "set\t{product}\nmonitor\t\t{product}\t\t\nshown\t0\t1\t1\t1\tprogressive\tnormal\t120\torigin\n"
            )
        })
        .collect::<Vec<_>>()
        .concat();
    assert_eq!(
        read(many.as_bytes()).expect_err("too many").to_string(),
        format!(
            "the layouts remember {} sets, more than {MOST_SETS}",
            MOST_SETS + 1
        )
    );
}

/// Verifies: REQ-DISPLAY-9. Technique: partition. Oracle: specification.
#[test]
fn a_mode_reads_as_a_person_reads_it() {
    let mode = |refresh_millihertz| Mode {
        width: 2560,
        height: 1440,
        refresh_millihertz,
        interlaced: false,
    };
    assert_eq!(mode(59_951).to_string(), "2560x1440 at 59.951 Hz");
    assert_eq!(mode(144_000).to_string(), "2560x1440 at 144 Hz");
    assert_eq!(mode(59_940).to_string(), "2560x1440 at 59.94 Hz");
}

/// Verifies: REQ-DISPLAY-10, REQ-DISPLAY-2. Technique: state-transition. Oracle: specification.
#[test]
fn the_sets_a_machine_is_used_in_are_the_last_let_go() {
    let mut layouts = Layouts::default();
    let at_home = [panel(), desk("DP-5", 1, Some("A"))];
    let (home, facts) = recognised(&at_home);
    let chosen = own(&layouts)
        .choose(&home.set, &facts, &[])
        .expect("a layout");
    layouts.remember(home.set.clone(), chosen.layout.clone());
    // Many sets arranged after it, the home desk used all along.
    for product in 100..100 + u16::try_from(MOST_SETS).expect("small") {
        let (one, one_facts) = recognised(&[desk("DP-1", product, None)]);
        let layout = own(&layouts)
            .choose(&one.set, &one_facts, &[])
            .expect("a layout")
            .layout;
        layouts.remember(one.set, layout);
        layouts.used(&home.set);
    }
    assert_eq!(layouts.remembered()[0].set, home.set);
    // The set let go was arranged after the home desk: the ranks close up
    // behind it, the home desk the earliest arranged, and read back.
    assert_eq!(layouts.remembered()[0].arranged, MOST_SETS - 1);
    assert_eq!(read(&layouts.write()).expect("ranked one each"), layouts);
    // The desk on another port is the home desk's layout used; a set never
    // arranged changes nothing.
    let (moved, _) = recognised(&[panel(), desk("DP-9", 1, Some("A"))]);
    let before = layouts.clone();
    layouts.used(&moved.set);
    assert_eq!(layouts, before);
    let (unknown, _) = recognised(&[desk("HDMI-A-1", 9, None)]);
    layouts.used(&unknown.set);
    assert_eq!(layouts, before);
    // A layout showing a monitor its set does not have is not remembered:
    // the file could not be read back.
    let stray = Layout::of(
        vec![shown(5, 1, 1, Rotation::Normal)],
        Arrangement::in_a_row(1),
    )
    .expect("a layout of its own");
    layouts.remember(unknown.set, stray);
    assert_eq!(layouts, before);
}

/// The scale `layout` shows the monitor on `connector` at.
fn scale_on(layout: &Layout, set: &Recognised, plugged: &[Plugged], connector: &str) -> u32 {
    let place = place_of(set, plugged, connector);
    layout
        .shown()
        .iter()
        .find(|shown| shown.monitor == place)
        .map(|shown| shown.scale.in_120ths())
        .expect("shown")
}

/// Verifies: REQ-DISPLAY-2, REQ-DISPLAY-5. Technique: state-transition. Oracle: specification.
#[test]
fn a_set_no_one_arranged_is_shown_the_same_whichever_set_was_shown_since() {
    // Monitor A arranged at 2 beside the panel and B, then at 1.25 beside
    // the panel and C: both sets reduce to the panel and A, and both show
    // A.
    let mut layouts = Layouts::default();
    let mut arranged = Vec::new();
    for (other, a) in [
        (desk("DP-2", 2, Some("B")), 240),
        (desk("DP-3", 3, Some("C")), 150),
    ] {
        let connector = other.identity.connector.clone();
        let plugged = [panel(), desk("DP-1", 1, Some("A")), other];
        let (all, _) = recognised(&plugged);
        let place = |connector: &str| place_of(&all, &plugged, connector);
        let layout = Layout::of(
            vec![
                shown(place("eDP-1"), 1920, 1200, Rotation::Normal),
                Shown {
                    scale: scale(a),
                    ..shown(place("DP-1"), 2560, 1440, Rotation::Normal)
                },
                shown(place(&connector), 2560, 1440, Rotation::Normal),
            ],
            Arrangement::in_a_row(3),
        )
        .expect("a layout");
        layouts.remember(all.set.clone(), layout);
        arranged.push(all.set);
    }
    // The lid open with A alone, and A at another desk beside a monitor
    // never met: neither set was arranged.
    let lid = [panel(), desk("DP-1", 1, Some("A"))];
    let (smaller, smaller_facts) = recognised(&lid);
    let elsewhere = [desk("HDMI-A-1", 1, Some("A")), desk("DP-4", 9, Some("Z"))];
    let (new, new_facts) = recognised(&elsewhere);
    let shown_as = |layouts: &Layouts| {
        let reduced = own(layouts)
            .choose(&smaller.set, &smaller_facts, &[])
            .expect("a layout");
        let automatic = own(layouts)
            .choose(&new.set, &new_facts, &[])
            .expect("a layout");
        (reduced, automatic)
    };
    // As the set with C, arranged last, shows A: at 1.25.
    let (reduced, automatic) = shown_as(&layouts);
    assert_eq!(reduced.source, Source::Reduced(Whose::Person));
    assert_eq!(scale_on(&reduced.layout, &smaller, &lid, "DP-1"), 150);
    assert_eq!(automatic.source, Source::Automatic);
    assert_eq!(
        scale_on(&automatic.layout, &new, &elsewhere, "HDMI-A-1"),
        150
    );
    // The set with B shown again, then the one with C, then B, and the file
    // read back: the two are shown the same, each time.
    let before = (reduced, automatic);
    for set in [&arranged[0], &arranged[1], &arranged[0]] {
        layouts.used(set);
        assert_eq!(shown_as(&layouts), before);
        let read_back = read(&layouts.write()).expect("read back");
        assert_eq!(shown_as(&read_back), before);
    }
    assert_eq!(layouts.remembered()[0].set, arranged[0]);
    assert_eq!(layouts.remembered()[0].arranged, 1);
    // The set with B arranged again, at 2: now it is the one taken.
    let again = layouts.remembered()[0].layout.clone();
    layouts.remember(arranged[0].clone(), again);
    let (reduced, automatic) = shown_as(&layouts);
    assert_eq!(scale_on(&reduced.layout, &smaller, &lid, "DP-1"), 240);
    assert_eq!(
        scale_on(&automatic.layout, &new, &elsewhere, "HDMI-A-1"),
        240
    );
}

/// Verifies: REQ-DISPLAY-10. Technique: syntax, boundary. Oracle: specification.
#[test]
fn the_order_of_arrangement_is_written_and_refused_out_of_its_rules() {
    let one = "set\t0\nmonitor\t\t1\t\t\nshown\t0\t1\t1\t1\tprogressive\tnormal\t120\torigin\n";
    let other = one.replace("monitor\t\t1", "monitor\t\t2");
    let cases: Vec<(String, &str)> = vec![
        (
            one.replace("set\t0", "set"),
            "line 1 of the monitor layouts: a line of another number of fields",
        ),
        (
            one.replace("set\t0", "set\t0\t0"),
            "line 1 of the monitor layouts: a line of another number of fields",
        ),
        (
            one.replace("set\t0", "set\t-1"),
            "line 1 of the monitor layouts: a number that is not one, or not in its range",
        ),
        (
            one.replace("set\t0", "set\t1"),
            "the layouts' ranks of arrangement are not each of 0 to 0 once",
        ),
        (
            format!("{one}{other}"),
            "the layouts' ranks of arrangement are not each of 0 to 1 once",
        ),
        (
            format!("{one}{}", other.replace("set\t0", "set\t2")),
            "the layouts' ranks of arrangement are not each of 0 to 1 once",
        ),
    ];
    for (bytes, said) in cases {
        let refused = read(bytes.as_bytes()).expect_err(&bytes);
        assert_eq!(refused.to_string(), said, "{bytes:?}");
    }
    // The most recently used first, each with its rank: the set used last
    // was arranged before the other.
    let written = format!("{}{one}", other.replace("set\t0", "set\t1"));
    let layouts = read(written.as_bytes()).expect("ranked");
    let ranks: Vec<usize> = layouts
        .remembered()
        .iter()
        .map(|one| one.arranged)
        .collect();
    assert_eq!(ranks, [1, 0]);
    assert_eq!(layouts.write(), written.into_bytes());
}

/// Any layout of `count` monitors: any modes and rotations, each at any
/// scale its mode allows, each monitor after the first beside any before
/// it, on any side, at any alignment, and any primary or none.
fn any_layout(count: usize) -> impl Strategy<Value = Layout> {
    let mode = (
        1_u16..9000,
        1_u16..9000,
        1_u32..500_000,
        any::<bool>(),
        0_usize..4,
        any::<prop::sample::Index>(),
    );
    let attachment = (
        any::<prop::sample::Index>(),
        0_usize..4,
        0_usize..4,
        -9000_i32..9000,
        1_u32..9000,
    );
    (
        prop::collection::vec(mode, count),
        prop::collection::vec(attachment, count - 1),
        prop::option::of(any::<prop::sample::Index>()),
    )
        .prop_map(move |(modes, attachments, primary)| {
            let shown = modes
                .into_iter()
                .enumerate()
                .map(
                    |(
                        monitor,
                        (width, height, refresh_millihertz, interlaced, rotation, scale),
                    )| {
                        let mode = Mode {
                            width,
                            height,
                            refresh_millihertz,
                            interlaced,
                        };
                        let rotation = Rotation::ALL[rotation];
                        let offered = offered_scales(mode.turned(rotation));
                        Shown {
                            monitor,
                            mode,
                            rotation,
                            scale: offered[scale.index(offered.len())],
                        }
                    },
                )
                .collect();
            let attachments = std::iter::once(Attachment::Origin)
                .chain(attachments.into_iter().enumerate().map(
                    |(before, (anchor, side, alignment, along, of))| {
                        let alignment = [
                            Alignment::Start,
                            Alignment::Centre,
                            Alignment::End,
                            Alignment::Offset { along, of },
                        ][alignment];
                        beside(anchor.index(before + 1), Side::ALL[side], alignment)
                    },
                ))
                .collect();
            let layout = Layout::of(shown, Arrangement::of(attachments).expect("an arrangement"))
                .expect("a layout");
            match primary {
                Some(primary) => layout
                    .with_primary(primary.index(count))
                    .expect("a monitor shown"),
                None => layout,
            }
        })
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-DISPLAY-10. Technique: property, round trip. Oracle: relation.
    #[test]
    fn any_layouts_written_are_read_back_as_themselves(
        sets in prop::collection::vec(
            any_set().prop_flat_map(|set| {
                let count = set.len();
                (Just(set), any_layout(count))
            }),
            0..6,
        ),
        uses in prop::collection::vec(any::<prop::sample::Index>(), 0..6),
    ) {
        let mut layouts = Layouts::default();
        let mut remembered = Vec::new();
        for (set, layout) in sets {
            remembered.push(set.clone());
            layouts.remember(set, layout);
        }
        // Sets shown since, out of the order they were arranged in.
        for used in uses {
            if !remembered.is_empty() {
                layouts.used(&remembered[used.index(remembered.len())]);
            }
        }
        let written = layouts.write();
        let read = read(&written).expect("what is written reads");
        assert_eq!(&read, &layouts);
        assert_eq!(read.write(), written);
    }
}

/// Verifies: REQ-DISPLAY-9, REQ-DISPLAY-10. Technique: partition. Oracle: specification.
#[test]
fn a_television_offering_only_an_interlaced_mode_keeps_it_unadjusted() {
    let plugged = [panel(), television("HDMI-A-1")];
    let (recognised, facts) = recognised(&plugged);
    let tv = place_of(&recognised, &plugged, "HDMI-A-1");
    let mut layouts = Layouts::default();
    let first = own(&layouts)
        .choose(&recognised.set, &facts, &[])
        .expect("a layout");
    let shown_mode = |layout: &Layout| {
        layout
            .shown()
            .iter()
            .find(|shown| shown.monitor == tv)
            .expect("the television shown")
            .mode
    };
    let interlaced = shown_mode(&first.layout);
    assert!(interlaced.interlaced);
    assert_eq!(interlaced.to_string(), "1920x1080 interlaced at 60 Hz");
    layouts.remember(recognised.set.clone(), first.layout.clone());
    // Remembered, it is shown as it was, nothing adjusted or said.
    let again = own(&layouts)
        .choose(&recognised.set, &facts, &[])
        .expect("a layout");
    assert_eq!(
        (again.source, again.adjusted.as_slice(), &again.layout),
        (REMEMBERED, &[][..], &first.layout)
    );
    // Written and read back with its scan.
    let written = layouts.write();
    assert!(String::from_utf8_lossy(&written).contains("\t60000\tinterlaced\t"));
    assert_eq!(read(&written).expect("read back"), layouts);
}

/// Verifies: REQ-DISPLAY-5, REQ-DISPLAY-2. Technique: decision-table. Oracle: specification.
#[test]
fn the_machine_knows_a_set_it_remembers_on_any_connectors_or_reduces_to() {
    let mut layouts = Layouts::default();
    let at_desk = [
        panel(),
        desk("DP-5", 1, Some("A")),
        desk("DP-6", 2, Some("B")),
    ];
    let (desk_set, facts) = recognised(&at_desk);
    assert!(!layouts.knows(&desk_set.set, &facts));
    let layout = own(&layouts)
        .choose(&desk_set.set, &facts, &[])
        .expect("a layout")
        .layout;
    layouts.remember(desk_set.set.clone(), layout);
    // Its own; the same on other connectors; what is left of it with the
    // lid closed.
    assert!(layouts.knows(&desk_set.set, &facts));
    let (moved, moved_facts) = recognised(&[
        panel(),
        desk("DP-7", 1, Some("A")),
        desk("DP-8", 2, Some("B")),
    ]);
    assert!(layouts.knows(&moved.set, &moved_facts));
    let (closed, closed_facts) =
        recognised(&[desk("DP-5", 1, Some("A")), desk("DP-6", 2, Some("B"))]);
    assert!(layouts.knows(&closed.set, &closed_facts));
    // A projector never met.
    let (projector, projector_facts) = recognised(&[panel(), desk("HDMI-A-1", 9, None)]);
    assert!(!layouts.knows(&projector.set, &projector_facts));
}
