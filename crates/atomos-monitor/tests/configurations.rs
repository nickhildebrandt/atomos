// SPDX-License-Identifier: GPL-3.0-or-later

//! The machine's layout and a person's preferences joined into what is
//! shown, and a configuration asked for parted into them again.

mod common;

use atomos_display_scale::Scale;
use atomos_monitor::arrangement::{Rectangle, Unarranged};
use atomos_monitor::configuration::{Output, Refused, configure, requested};
use atomos_monitor::layout::{Layouts, Mode, Rotation};
use atomos_monitor::preference::Preferences;
use proptest::prelude::{prop, proptest};

use common::{area, desk, panel, place_of, recognised, scale, television};

/// Verifies: REQ-DISPLAY-3, REQ-DISPLAY-11. Technique: decision-table. Oracle: specification.
#[test]
fn each_monitor_is_shown_at_its_person_s_scale_and_the_panel_is_primary_by_default() {
    let plugged = [panel(), desk("DP-1", 1, Some("A"))];
    let (recognised, facts) = recognised(&plugged);
    let chosen = Layouts::default()
        .choose(&recognised.set, &facts, &[])
        .expect("a layout");
    let mut preferences = Preferences::default();
    // Nobody set a scale: each chosen from its density -- the 14-inch
    // panel's 161 dpi 1.2, the 27-inch monitor's 109 dpi 1.
    let configuration =
        configure(&recognised.set, &chosen.layout, &preferences, &facts).expect("configured");
    let laptop = place_of(&recognised, &plugged, "eDP-1");
    assert_eq!(configuration.outputs[0].monitor, laptop);
    assert_eq!(configuration.outputs[0].scale, scale(144));
    assert_eq!(configuration.outputs[1].scale, Scale::ONE);
    assert_eq!(configuration.primary, 0);
    assert_eq!(configuration.outputs[0].area, area(0, 0, 1600, 1000));
    assert_eq!(configuration.outputs[1].area, area(1600, 0, 2560, 1440));
    // The person's: the panel at 1.25, the monitor primary.
    preferences.remember_scale(&recognised.set.keys()[laptop], scale(150));
    preferences.remember_primary(recognised.set.clone(), 1 - laptop);
    let configuration =
        configure(&recognised.set, &chosen.layout, &preferences, &facts).expect("configured");
    assert_eq!(configuration.outputs[0].area, area(0, 0, 1536, 960));
    assert_eq!(configuration.primary, 1);
    // A scale the mode does not allow -- 1.4 leaves 1920x1200 no whole
    // logical size -- falls back to the one chosen.
    preferences.remember_scale(&recognised.set.keys()[laptop], scale(168));
    let configuration =
        configure(&recognised.set, &chosen.layout, &preferences, &facts).expect("configured");
    assert_eq!(configuration.outputs[0].scale, scale(144));
    // Facts that do not hold the layout's monitors: nothing.
    assert_eq!(
        configure(&recognised.set, &chosen.layout, &preferences, &facts[..1]),
        None
    );
}

/// Verifies: REQ-DISPLAY-3, REQ-DISPLAY-7. Technique: partition. Oracle: specification, relation.
#[test]
fn a_configuration_asked_for_is_parted_into_the_machine_s_and_the_person_s() {
    let plugged = [panel(), desk("DP-1", 1, Some("A"))];
    let (recognised, facts) = recognised(&plugged);
    let (laptop, monitor) = (
        place_of(&recognised, &plugged, "eDP-1"),
        place_of(&recognised, &plugged, "DP-1"),
    );
    let mode = |width, height| Mode {
        width,
        height,
        refresh_millihertz: 60_000,
        interlaced: false,
    };
    // The monitor turned upright on the left, the panel at 1.5 right of it,
    // level with its bottom.
    let outputs = [
        Output {
            monitor,
            mode: mode(2560, 1440),
            rotation: Rotation::Rotated90,
            scale: Scale::ONE,
            area: area(0, 0, 1440, 2560),
        },
        Output {
            monitor: laptop,
            mode: mode(1920, 1200),
            rotation: Rotation::Normal,
            scale: scale(180),
            area: area(1440, 1760, 1280, 800),
        },
    ];
    let parted = requested(&recognised.set, &outputs, laptop, &facts).expect("parted");
    assert_eq!(parted.primary, laptop);
    assert_eq!(parted.scales, [(laptop, scale(180)), (monitor, Scale::ONE)]);
    assert_eq!(parted.layout.shown()[0].monitor, laptop);
    // Joined again with those preferences, the same areas, moved to start
    // at nought.
    let mut preferences = Preferences::default();
    for (place, scale) in &parted.scales {
        preferences.remember_scale(&recognised.set.keys()[*place], *scale);
    }
    preferences.remember_primary(recognised.set.clone(), parted.primary);
    let configuration =
        configure(&recognised.set, &parted.layout, &preferences, &facts).expect("configured");
    let mut areas: Vec<(usize, Rectangle)> = configuration
        .outputs
        .iter()
        .map(|output| (output.monitor, output.area))
        .collect();
    areas.sort_by_key(|(monitor, _)| *monitor);
    let mut asked: Vec<(usize, Rectangle)> = outputs
        .iter()
        .map(|output| (output.monitor, output.area))
        .collect();
    asked.sort_by_key(|(monitor, _)| *monitor);
    assert_eq!(areas, asked);
    assert_eq!(configuration.outputs[configuration.primary].monitor, laptop);
}

/// Verifies: REQ-DISPLAY-7. Technique: partition. Oracle: specification.
#[test]
fn a_configuration_out_of_the_rules_is_refused_whole_with_why() {
    let plugged = [panel(), desk("DP-1", 1, Some("A"))];
    let (recognised, facts) = recognised(&plugged);
    let laptop = place_of(&recognised, &plugged, "eDP-1");
    let good = Output {
        monitor: laptop,
        mode: Mode {
            width: 1920,
            height: 1200,
            refresh_millihertz: 60_000,
            interlaced: false,
        },
        rotation: Rotation::Normal,
        scale: Scale::ONE,
        area: area(0, 0, 1920, 1200),
    };
    let other = Output {
        monitor: 1 - laptop,
        mode: Mode {
            width: 1280,
            height: 720,
            refresh_millihertz: 60_000,
            interlaced: false,
        },
        area: area(1920, 0, 1280, 720),
        ..good
    };
    let ask = |outputs: &[Output], primary| requested(&recognised.set, outputs, primary, &facts);
    assert!(ask(&[good, other], laptop).is_ok());
    assert_eq!(
        ask(&[Output { monitor: 2, ..good }], 2),
        Err(Refused::Unknown(2))
    );
    assert_eq!(ask(&[good, good], laptop), Err(Refused::Twice(laptop)));
    let unoffered = Mode {
        refresh_millihertz: 75_000,
        ..good.mode
    };
    assert_eq!(
        ask(
            &[Output {
                mode: unoffered,
                ..good
            }],
            laptop
        ),
        Err(Refused::Mode {
            monitor: laptop,
            mode: unoffered
        })
    );
    let nought = Mode {
        refresh_millihertz: 0,
        ..good.mode
    };
    assert!(matches!(
        ask(
            &[Output {
                mode: nought,
                ..good
            }],
            laptop
        ),
        Err(Refused::Mode { .. })
    ));
    assert_eq!(
        ask(
            &[Output {
                scale: scale(168),
                ..good
            }],
            laptop
        )
        .expect_err("a scale 1920x1200 does not allow")
        .to_string(),
        format!("monitor {laptop} cannot be shown at 1.4 in 1920x1200 at 60 Hz")
    );
    assert_eq!(
        ask(
            &[Output {
                area: area(0, 0, 1920, 1080),
                ..good
            }],
            laptop
        ),
        Err(Refused::Size(laptop))
    );
    assert_eq!(ask(&[good], 1 - laptop), Err(Refused::Primary(1 - laptop)));
    let apart = Output {
        area: area(1921, 0, 1280, 720),
        ..other
    };
    assert_eq!(
        ask(&[good, apart], laptop),
        Err(Refused::Unarranged(Unarranged::Apart(1)))
    );
    assert_eq!(
        Refused::Unarranged(Unarranged::Apart(1)).to_string(),
        "monitor 1 touches none of the others"
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-DISPLAY-4. Technique: property. Oracle: invariant.
    #[test]
    fn whatever_the_scales_the_outputs_are_one_piece_without_overlaps(
        scales in prop::collection::vec(120_u32..=480, 3),
    ) {
        let plugged = [panel(), desk("DP-1", 1, Some("A")), desk("DP-2", 2, Some("B"))];
        let (recognised, facts) = recognised(&plugged);
        let mut layouts = Layouts::default();
        let chosen = layouts.choose(&recognised.set, &facts, &[]).expect("a layout");
        layouts.remember(recognised.set.clone(), chosen.layout.clone());
        let mut preferences = Preferences::default();
        for (key, &hundred_twentieths) in recognised.set.keys().iter().zip(&scales) {
            preferences.remember_scale(key, scale(hundred_twentieths));
        }
        let configuration =
            configure(&recognised.set, &chosen.layout, &preferences, &facts).expect("configured");
        let areas: Vec<Rectangle> = configuration.outputs.iter().map(|output| output.area).collect();
        let (_, arrangement) = atomos_monitor::arrangement::arrange(&areas, 0).expect("one piece");
        assert_eq!(arrangement.len(), 3);
        for output in &configuration.outputs {
            let size = output.rotation.turned((u32::from(output.mode.width), u32::from(output.mode.height)));
            assert_eq!(output.scale.logical(size), Some((output.area.width, output.area.height)));
        }
    }
}

/// Verifies: REQ-DISPLAY-7. Technique: partition. Oracle: specification.
#[test]
fn a_television_s_only_mode_interlaced_can_be_asked_for() {
    let plugged = [television("HDMI-A-1")];
    let (recognised, facts) = recognised(&plugged);
    let interlaced = Mode {
        width: 1920,
        height: 1080,
        refresh_millihertz: 60_000,
        interlaced: true,
    };
    let output = Output {
        monitor: 0,
        mode: interlaced,
        rotation: Rotation::Normal,
        scale: Scale::ONE,
        area: area(0, 0, 1920, 1080),
    };
    let parted = requested(&recognised.set, &[output], 0, &facts).expect("parted");
    assert_eq!(parted.layout.shown()[0].mode, interlaced);
    // The same size and rate progressive is not what it offers.
    let progressive = Output {
        mode: Mode {
            interlaced: false,
            ..interlaced
        },
        ..output
    };
    assert_eq!(
        requested(&recognised.set, &[progressive], 0, &facts),
        Err(Refused::Mode {
            monitor: 0,
            mode: progressive.mode
        })
    );
}
