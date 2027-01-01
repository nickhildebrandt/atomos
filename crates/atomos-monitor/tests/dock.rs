// SPDX-License-Identifier: GPL-3.0-or-later

//! The whole of decision 0341 driven as the compositor drives it, over any
//! sequence of arrivals, departures, lids, sleeps, the dock moved to
//! another port, changes by hand and windows opened and closed: a dock with
//! two monitors of one model and no serials, a projector, and the laptop's
//! panel. A change by hand goes as the Displays page's will: a monitor's
//! scale and the primary asked for whole (`configuration::requested`),
//! shown on trial, and confirmed -- kept as the person's own and the
//! machine's last --, left to expire, or departed from by a change of the
//! set.
//!
//! What must hold after every step: the set applied once the monitors
//! settle is the set connected; every configuration shown is one piece
//! without overlaps, each output of the size its mode and scale make; no
//! window is off every screen; a set shown again -- on the same connectors
//! or the dock's twins on others -- with nothing changed by hand meanwhile
//! shows exactly what it showed before (each monitor's mode, rotation, scale
//! and area, and the primary), whichever sets were shown since; every
//! window that was there when it was left is back in the area it had; a
//! confirmed change is shown again as it was tried; and a change that
//! expired or was departed from leaves nothing remembered.

mod common;

use std::collections::BTreeMap;

use atomos_display_scale::Scale;
use atomos_monitor::arrangement::{Rectangle, arrange};
use atomos_monitor::configuration::{Configuration, Output, configure, requested};
use atomos_monitor::layout::{Facts, Known, Layout, Layouts};
use atomos_monitor::places::{Place, Places, Screen};
use atomos_monitor::set::{Set, correspondence, counted, recognise};
use atomos_monitor::settling::{LONGEST, QUIET_UNKNOWN, Settling};
use atomos_monitor::trial::{Ending, Then, Trial};
use atomos_monitor::{Identity, offered_scales};
use proptest::prelude::{Just, Strategy, prop, prop_oneof, proptest};

use common::{Plugged, desk, panel};

/// What happens at the desk.
#[derive(Debug, Clone)]
enum Step {
    /// A monitor of the pool plugged in or unplugged.
    Toggle(usize),
    /// The lid closed or opened.
    Lid,
    /// The screens asleep or awake.
    Sleep,
    /// The dock moved to the other port: its twins on other connectors.
    Move,
    /// Time passing, in milliseconds.
    Wait(i64),
    /// The person asks for a monitor's scale and the primary, on trial.
    ByHand(usize, u32),
    /// The person confirms the change on trial.
    Confirm,
    /// A window opened at an area.
    Open(i32, i32, u32, u32),
    /// A window closed.
    Close(usize),
}

fn steps() -> impl Strategy<Value = Vec<Step>> {
    prop::collection::vec(
        prop_oneof![
            (0_usize..4).prop_map(Step::Toggle),
            Just(Step::Lid),
            Just(Step::Sleep),
            Just(Step::Move),
            (0_i64..3000).prop_map(Step::Wait),
            (0_usize..4, 120_u32..=240).prop_map(|(monitor, scale)| Step::ByHand(monitor, scale)),
            Just(Step::Confirm),
            (20_000_i64..25_000).prop_map(Step::Wait),
            (-500_i32..5000, -500_i32..3000, 1_u32..3000, 1_u32..2000)
                .prop_map(|(x, y, width, height)| Step::Open(x, y, width, height)),
            (0_usize..8).prop_map(Step::Close),
        ],
        1..40,
    )
}

/// The laptop's panel, the dock's twins, and a projector.
fn pool() -> Vec<Plugged> {
    vec![
        panel(),
        desk("DP-5", 7, None),
        desk("DP-6", 7, None),
        desk("HDMI-A-1", 3, Some("P")),
    ]
}

/// The compositor, as far as the monitors and the windows' places go.
struct Desk {
    pool: Vec<Plugged>,
    plugged: Vec<bool>,
    lid_closed: bool,
    /// Whether the dock is on the other port.
    moved: bool,
    awake: bool,
    now: i64,
    settling: Settling,
    /// The person's own layouts.
    layouts: Layouts,
    /// The machine's last used.
    machine: Layouts,
    places: Places<usize>,
    applied: Set,
    facts: Vec<Facts>,
    configuration: Configuration,
    screens: Vec<Screen>,
    windows: Vec<(usize, Place)>,
    next_window: usize,
    /// How many changes by hand were made.
    changes: usize,
    /// How many sets were applied.
    applications: usize,
    /// Each set as it was last left.
    left: BTreeMap<Set, Left>,
    /// The change by hand on trial: what was shown before it.
    trial: Option<Trial<Shown>>,
    /// What was shown on trial, and the person's and the machine's files
    /// as they were when it began.
    trying: Option<(Configuration, Vec<u8>, Vec<u8>)>,
}

/// A configuration shown and its screens.
type Shown = (Configuration, Vec<Screen>);

/// A set as it was left: its configuration, the windows' areas, how many
/// changes by hand there had been, and when it was left.
struct Left {
    configuration: Configuration,
    areas: Vec<(usize, Rectangle)>,
    changes: usize,
    order: usize,
}

impl Desk {
    /// The set counted now, each monitor's facts in its order, and the
    /// identities in the pool's order of those counted.
    fn counted(&self) -> (Set, Vec<Facts>) {
        let plugged: Vec<&Plugged> = self
            .pool
            .iter()
            .zip(&self.plugged)
            .filter_map(|(one, &plugged)| plugged.then_some(one))
            .collect();
        let built_in: Vec<bool> = plugged.iter().map(|one| one.facts.built_in).collect();
        let counted: Vec<&Plugged> = plugged
            .into_iter()
            .zip(counted(&built_in, self.lid_closed))
            .filter_map(|(one, counted)| counted.then_some(one))
            .collect();
        let identities: Vec<Identity> = counted.iter().map(|one| one.identity.clone()).collect();
        let recognised = recognise(&identities).expect("connectors apart");
        let mut facts = vec![panel().facts; recognised.set.len()];
        for (key, one) in recognised.keys.iter().zip(&counted) {
            if let Some(place) = recognised.set.position(key) {
                facts[place] = one.facts.clone();
            }
        }
        (recognised.set, facts)
    }

    /// What is known: the person's own layouts and the machine's.
    const fn known(&self) -> Known<'_> {
        Known {
            person: &self.layouts,
            machine: &self.machine,
        }
    }

    /// The configuration `set` is shown in now, and its screens.
    fn configured(&self, set: &Set, facts: &[Facts]) -> Option<(Configuration, Vec<Screen>)> {
        let chosen = self.known().choose(set, facts, &[])?;
        let configuration = configure(set, &chosen.layout, facts)?;
        let screens = configuration
            .outputs()
            .iter()
            .map(|output| Screen {
                monitor: set.keys()[output.monitor].clone(),
                area: output.area,
            })
            .collect();
        Some((configuration, screens))
    }

    /// The windows' areas of the logical space now, where they are.
    fn areas(&self) -> Vec<(usize, Rectangle)> {
        let placed = Places::default().restore(
            &self.applied,
            &self.screens,
            self.configuration.primary(),
            4,
            &self.windows,
        );
        placed
            .into_iter()
            .map(|(window, placed)| (window, placed.area))
            .collect()
    }

    /// The files as they are: the person's layouts and the machine's.
    fn files(&self) -> (Vec<u8>, Vec<u8>) {
        (self.layouts.write(), self.machine.write())
    }

    /// The trial ended by `ending`: kept and remembered, or what was shown
    /// before it shown again with nothing remembered.
    fn end_trial(&mut self, ending: Ending) {
        let (Some(trial), Some((tried, layouts, machine))) =
            (self.trial.take(), self.trying.take())
        else {
            return;
        };
        match trial.end(ending) {
            Then::Keep { set, asked } => {
                assert_eq!(set, self.applied);
                // The person's own, and the machine's last.
                self.layouts.remember(set.clone(), asked.clone());
                self.machine.remember(set, asked);
                self.changes += 1;
                self.show_again();
                // Shown from what was remembered, as it was tried.
                assert_eq!(laid(&self.configuration), laid(&tried));
            }
            Then::Restore((configuration, screens)) => {
                assert_eq!(
                    self.files(),
                    (layouts, machine),
                    "a change taken back is remembered"
                );
                self.show(configuration, screens);
            }
            Then::Abandon => {
                assert_eq!(
                    self.files(),
                    (layouts, machine),
                    "a change departed from is remembered"
                );
            }
        }
    }

    /// Applies `set`: the places of the set left kept, the new set's
    /// configuration shown, every window put.
    fn apply(&mut self, set: Set) {
        let (counted, facts) = self.counted();
        assert_eq!(set, counted, "a set applied that is not the one connected");
        let Some((configuration, screens)) = self.configured(&set, &facts) else {
            // No monitor with a mode: nothing is shown and nothing moves.
            return;
        };
        // A change on trial is departed from: what was shown before it is
        // what the set is left as.
        if let Some(trial) = &self.trial {
            let (before, before_screens) = trial.previous().clone();
            self.configuration = before;
            self.screens = before_screens;
            self.end_trial(Ending::Departed);
        }
        let leaving = Left {
            configuration: self.configuration.clone(),
            areas: self.areas(),
            changes: self.changes,
            order: self.applications,
        };
        self.applications += 1;
        self.left.insert(self.applied.clone(), leaving);
        self.places.remember(&self.applied, self.windows.clone());
        let placed = self
            .places
            .restore(&set, &screens, configuration.primary(), 4, &self.windows);
        self.windows = placed
            .iter()
            .filter_map(|(window, placed)| {
                Some((*window, Place::of(placed.area, placed.workspace, &screens)?))
            })
            .collect();
        // What must hold of every configuration shown.
        let areas: Vec<Rectangle> = configuration
            .outputs()
            .iter()
            .map(|output| output.area)
            .collect();
        assert!(arrange(&areas, 0).is_ok(), "{areas:?}");
        for output in configuration.outputs() {
            let size = output
                .rotation
                .turned((u32::from(output.mode.width), u32::from(output.mode.height)));
            assert_eq!(
                output.scale.logical(size),
                Some((output.area.width, output.area.height))
            );
        }
        for (window, placed) in &placed {
            let screen = screens[placed.screen].area;
            assert!(
                placed.area.x >= screen.x
                    && placed.area.y >= screen.y
                    && i64::from(placed.area.x) + i64::from(placed.area.width)
                        <= i64::from(screen.x) + i64::from(screen.width)
                    && i64::from(placed.area.y) + i64::from(placed.area.height)
                        <= i64::from(screen.y) + i64::from(screen.height),
                "window {window} at {:?} off {screen:?}",
                placed.area
            );
        }
        // A set shown again with nothing changed by hand -- the same, or
        // the same monitors on other connectors: as before, and every
        // window that was there back in its area, the sets shown meanwhile
        // never mind -- a set no one arranged too, whose fallback takes the
        // layouts in the order they were arranged in.
        if let Some((
            Left {
                configuration: before,
                areas,
                changes,
                ..
            },
            places,
        )) = self.left_as(&set)
            && *changes == self.changes
        {
            let (outputs, primary) = renamed(before, &places);
            assert_eq!(configuration.outputs(), outputs.as_slice());
            assert_eq!(
                configuration.outputs()[configuration.primary()].monitor,
                primary
            );
            for (window, area) in areas {
                if let Some((_, now)) = placed.iter().find(|(placed, _)| placed == window) {
                    assert_eq!(&now.area, area, "window {window}");
                }
            }
        }
        let shown = configuration
            .outputs()
            .iter()
            .map(|output| set.keys()[output.monitor].clone())
            .collect();
        self.settling.applied(set.clone(), shown);
        self.layouts.used(&set);
        self.machine.used(&set);
        self.applied = set;
        self.facts = facts;
        self.configuration = configuration;
        self.screens = screens;
    }

    /// `set` as it was last left, or the same monitors on other
    /// connectors, the more recently left of the two.
    ///
    /// Each monitor of the set left found at its place in `set`.
    fn left_as(&self, set: &Set) -> Option<(&Left, Vec<usize>)> {
        self.left
            .iter()
            .filter_map(|(left, how)| Some((how, correspondence(left, set)?)))
            .max_by_key(|(how, _)| how.order)
    }

    /// The set shown anew from what is remembered, every window put again.
    fn show_again(&mut self) {
        let Some((configuration, screens)) = self.configured(&self.applied, &self.facts) else {
            return;
        };
        self.show(configuration, screens);
    }

    /// `configuration` shown on `screens` within the set shown, every
    /// window put again.
    fn show(&mut self, configuration: Configuration, screens: Vec<Screen>) {
        // Within one set the windows stay where they are: no place kept
        // for the set is asked.
        let placed = Places::default().restore(
            &self.applied,
            &screens,
            configuration.primary(),
            4,
            &self.windows,
        );
        self.windows = placed
            .iter()
            .filter_map(|(window, placed)| {
                Some((*window, Place::of(placed.area, placed.workspace, &screens)?))
            })
            .collect();
        self.configuration = configuration;
        self.screens = screens;
    }

    /// What the device says now, and whatever has settled applied.
    fn report(&mut self) {
        let (set, _) = self.counted();
        let (_, facts) = self.counted();
        let known = self.known().knows(&set, &facts) || set == self.applied;
        self.settling.observe(self.now, set, known);
        self.settle();
    }

    /// Whatever has settled by now, applied.
    fn settle(&mut self) {
        while let Some(set) = self.settling.due(self.now) {
            self.apply(set);
        }
    }

    /// The person asks for the scale of `scale` 120ths for the monitor
    /// shown at `monitor`, and makes it the primary: the configuration
    /// asked for whole, then shown on trial. One change at a time.
    fn by_hand(&mut self, monitor: usize, scale: u32) {
        if self.trial.is_some() {
            return;
        }
        let Some(output) = self
            .configuration
            .outputs()
            .get(monitor % self.configuration.outputs().len().max(1))
        else {
            return;
        };
        let place = output.monitor;
        // What the page shows for it: the layout shown, the monitor's scale
        // and the primary changed.
        let Some(chosen) = self.known().choose(&self.applied, &self.facts, &[]) else {
            return;
        };
        let shown = chosen
            .layout
            .shown()
            .iter()
            .map(|shown| {
                let mut shown = *shown;
                if let Some(scale) = Scale::from_120ths(scale)
                    && shown.monitor == place
                    && offered_scales(shown.mode.turned(shown.rotation)).contains(&scale)
                {
                    shown.scale = scale;
                }
                shown
            })
            .collect();
        let Ok(layout) = Layout::of(shown, chosen.layout.arrangement().clone())
            .and_then(|layout| layout.with_primary(place))
        else {
            return;
        };
        let Some(asked) = configure(&self.applied, &layout, &self.facts) else {
            return;
        };
        let primary = asked.outputs()[asked.primary()].monitor;
        let asked_for = requested(&self.applied, asked.outputs(), primary, &self.facts)
            .expect("what the page shows is asked for whole");
        let screens: Vec<Screen> = asked
            .outputs()
            .iter()
            .map(|output| Screen {
                monitor: self.applied.keys()[output.monitor].clone(),
                area: output.area,
            })
            .collect();
        let (layouts, machine) = self.files();
        let before = (self.configuration.clone(), self.screens.clone());
        self.trial = Some(Trial::begin(
            self.applied.clone(),
            asked_for,
            before,
            self.now,
        ));
        self.trying = Some((asked.clone(), layouts, machine));
        self.show(asked, screens);
    }

    fn step(&mut self, step: &Step) {
        match *step {
            Step::Toggle(monitor) => {
                self.plugged[monitor] = !self.plugged[monitor];
                self.report();
            }
            Step::Move => {
                self.moved = !self.moved;
                // The other port's connectors number past nine, so that their
                // names sort the other way round from their numbers (`DP-10`
                // before `DP-9`): the twins' places in the set swap, and
                // only who they are and their connectors' natural order
                // tell which is which.
                let (first, second) = if self.moved {
                    ("DP-9", "DP-10")
                } else {
                    ("DP-5", "DP-6")
                };
                self.pool[1] = desk(first, 7, None);
                self.pool[2] = desk(second, 7, None);
                self.report();
            }
            Step::Lid => {
                self.lid_closed = !self.lid_closed;
                self.report();
            }
            Step::Sleep => {
                self.awake = !self.awake;
                self.settling.set_awake(self.now, self.awake);
                self.settle();
            }
            Step::Wait(milliseconds) => {
                self.now += milliseconds * 1000;
                if self
                    .trial
                    .as_ref()
                    .is_some_and(|trial| trial.expired(self.now))
                {
                    self.end_trial(Ending::Expired);
                }
                self.settle();
            }
            Step::Confirm => self.end_trial(Ending::Confirmed),
            Step::ByHand(monitor, scale) => self.by_hand(monitor, scale),
            Step::Open(x, y, width, height) => {
                let area = Rectangle {
                    x,
                    y,
                    width,
                    height,
                };
                if let Some(place) = Place::of(area, 0, &self.screens) {
                    self.windows.push((self.next_window, place));
                    self.next_window += 1;
                }
            }
            Step::Close(window) => {
                if window < self.windows.len() {
                    let (closed, _) = self.windows.remove(window);
                    self.places.forget(closed);
                }
            }
        }
    }
}

/// The desk from the laptop's panel alone, every step of `steps` taken,
/// then left awake and quiet long enough: what must hold after each step
/// asserted as it is taken, and the set connected the set shown at the end.
fn played(steps: &[Step]) {
    let pool = pool();
    let identities = vec![pool[0].identity.clone()];
    let start = recognise(&identities).expect("connectors apart").set;
    let (layouts, machine) = (Layouts::default(), Layouts::default());
    let facts = vec![pool[0].facts.clone()];
    let chosen = Known {
        person: &layouts,
        machine: &machine,
    }
    .choose(&start, &facts, &[])
    .expect("the panel");
    let configuration = configure(&start, &chosen.layout, &facts).expect("shown");
    let screens = vec![Screen {
        monitor: start.keys()[0].clone(),
        area: configuration.outputs()[0].area,
    }];
    let mut desk = Desk {
        pool,
        plugged: vec![true, false, false, false],
        lid_closed: false,
        moved: false,
        awake: true,
        now: 0,
        settling: Settling::new(start.clone(), start.keys().to_vec()),
        layouts,
        machine,
        places: Places::default(),
        applied: start,
        facts,
        configuration,
        screens,
        windows: Vec::new(),
        next_window: 0,
        changes: 0,
        applications: 0,
        left: BTreeMap::new(),
        trial: None,
        trying: None,
    };
    for step in steps {
        desk.step(step);
    }
    // Awake and quiet long enough: the set connected is the set shown.
    if !desk.awake {
        desk.step(&Step::Sleep);
    }
    desk.now += LONGEST + QUIET_UNKNOWN;
    desk.settle();
    let (set, facts) = desk.counted();
    if desk.configured(&set, &facts).is_some() {
        assert_eq!(desk.applied, set);
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-DISPLAY-2, REQ-DISPLAY-5, REQ-DISPLAY-6, REQ-DISPLAY-4. Technique: scenario, property. Oracle: invariant, relation.
    #[test]
    fn whatever_the_dock_does_the_desk_settles_whole_and_every_window_comes_back(
        steps in steps(),
    ) {
        played(&steps);
    }
}

/// Verifies: REQ-DISPLAY-2, REQ-DISPLAY-5. Technique: scenario. Oracle: relation.
/// The case the property kept on 2026-12-26 and 2026-12-27 (forcequitunit's
/// and proberlink's stage 2, "cc 3d9538f3..."): the dock's twins and the
/// projector with the lid closed, a scale and the primary changed by hand and
/// confirmed, the lid opened and closed again, and the dock moved to the
/// other port. The desk with the lid closed was shown reduced from the
/// set arranged by hand, and on the other port it stood in a row: the
/// reduction asked for the same connectors, where decision 0341 point 2
/// makes the same monitors one desk on any.
#[test]
fn the_dock_moved_after_a_confirmed_change_shows_the_set_as_it_was_left() {
    played(&[
        Step::Toggle(1),
        Step::Lid,
        Step::Toggle(2),
        Step::Lid,
        Step::Lid,
        Step::Lid,
        Step::Toggle(3),
        Step::Wait(20_000),
        Step::Lid,
        Step::ByHand(2, 120),
        Step::Confirm,
        Step::Wait(2_000),
        Step::Lid,
        Step::Lid,
        Step::Move,
    ]);
}

/// Verifies: REQ-DISPLAY-2. Technique: scenario. Oracle: relation.
/// A case the property found (2026-12-28, 10 of 200 runs, on the mended tree
/// and its base alike): the twins arranged by hand and confirmed, then one
/// twin left alone, on DP-6 and later on DP-5 -- one set, its lone twin's
/// key without a connector. Beside the panel, DP-6's twin is no piece of
/// what is left of the pair's layout and stands in a row; DP-5's is, and is
/// reduced: the panel left of it either way, the same primary, the two
/// layouts arranged in another order. What is shown is the same, and so is
/// the configuration.
#[test]
fn one_twin_left_of_two_is_shown_alike_on_either_connector() {
    played(&[
        Step::Toggle(2),
        Step::Sleep,
        Step::Toggle(1),
        Step::Sleep,
        Step::Wait(20_000),
        Step::ByHand(1, 120),
        Step::Move,
        Step::Confirm,
        Step::Toggle(1),
        Step::Move,
        Step::Wait(20_000),
        Step::Toggle(2),
        Step::Wait(20_000),
        Step::Toggle(1),
    ]);
}

/// The case the property found and shrank (its seed is kept in
/// `dock.proptest-regressions`): the twins at the desk, the right one made
/// primary at 1 by hand and confirmed, the screens asleep through the lid
/// closing, the projector come and gone, then -- the lid open and closed
/// again -- the twins alone shown, and the dock moved to its other port.
/// The twins alone are shown again on the other connectors exactly as they
/// were left, each twin where it stood, with the same primary.
///
/// Verifies: REQ-DISPLAY-2, REQ-DISPLAY-3. Technique: scenario. Oracle: relation.
#[test]
fn twins_left_alone_after_a_projector_came_and_went_come_back_so_on_the_dock_s_other_port() {
    played(&[
        Step::Toggle(2),
        Step::Toggle(1),
        Step::Wait(2000),
        Step::Toggle(3),
        Step::ByHand(2, 120),
        Step::Confirm,
        Step::Sleep,
        Step::Lid,
        Step::Sleep,
        Step::Toggle(3),
        Step::Lid,
        Step::Lid,
        Step::Wait(20_000),
        Step::Move,
        Step::Wait(0),
    ]);
}

/// The same monitors on other connectors, by the shortest way there: the
/// twins at the desk, the right one made primary by hand, the lid closed --
/// the twins shown as what is left of the desk's layout --, then the dock
/// moved to its other port, where nothing is remembered for them. Shown
/// there, they stand as they stood, with the same primary: no layout's
/// order reaches the configuration.
///
/// Verifies: REQ-DISPLAY-2, REQ-DISPLAY-3. Technique: scenario. Oracle: relation.
#[test]
fn twins_shown_without_the_panel_come_back_so_on_the_dock_s_other_port() {
    played(&[
        Step::Toggle(1),
        Step::Toggle(2),
        Step::Wait(2000),
        Step::ByHand(2, 120),
        Step::Confirm,
        Step::Lid,
        Step::Wait(20_000),
        Step::Move,
    ]);
}

/// What `configuration` showed, each monitor named by its place in another
/// set, which `places` gives: its outputs, listed by those places as every
/// configuration lists its own, and its primary monitor's place.
fn renamed(configuration: &Configuration, places: &[usize]) -> (Vec<Output>, usize) {
    let mut outputs: Vec<Output> = configuration
        .outputs()
        .iter()
        .map(|output| Output {
            monitor: places[output.monitor],
            ..*output
        })
        .collect();
    outputs.sort_by_key(|output| output.monitor);
    let primary = places[configuration.outputs()[configuration.primary()].monitor];
    (outputs, primary)
}

/// A configuration's outputs, the areas moved to start at nought, and its
/// primary.
fn laid(configuration: &Configuration) -> (Vec<Output>, usize) {
    let (left, top) = configuration
        .outputs()
        .iter()
        .fold((i32::MAX, i32::MAX), |(x, y), output| {
            (x.min(output.area.x), y.min(output.area.y))
        });
    let outputs = configuration
        .outputs()
        .iter()
        .map(|output| Output {
            area: Rectangle {
                x: output.area.x - left,
                y: output.area.y - top,
                ..output.area
            },
            ..*output
        })
        .collect();
    (outputs, configuration.primary())
}
