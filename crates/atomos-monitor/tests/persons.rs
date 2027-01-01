// SPDX-License-Identifier: GPL-3.0-or-later

//! Each person's own layouts beside the machine's last used (decision 0341
//! as the owner's D-20261224-1344 amends it): which one a set is shown in,
//! what the greeter shows, what a switch of person costs each monitor, and
//! the whole driven over persons, sets and machines, their stores full or
//! read-only.

mod common;

use std::collections::BTreeMap;

use atomos_display_scale::Scale;
use atomos_monitor::arrangement::Arrangement;
use atomos_monitor::configuration::{Configuration, Output, configure, requested};
use atomos_monitor::handover::{Change, Handed, handed};
use atomos_monitor::layout::{Facts, Known, Layout, Layouts, Rotation, Shown, Source, Whose, read};
use atomos_monitor::offered_scales;
use atomos_monitor::set::Set;
use atomos_monitor::trial::{Ending, Then, Trial};
use proptest::prelude::{Strategy, any, prop, prop_oneof, proptest};

use common::{Plugged, area, desk, own, panel, place_of, recognised, scale};

/// The layout `chosen` with the monitor at `place` of its set at `scale`
/// and the primary.
fn rescaled(chosen: &Layout, place: usize, scale: Scale) -> Layout {
    let shown = chosen
        .shown()
        .iter()
        .map(|shown| {
            let mut shown = *shown;
            if shown.monitor == place {
                shown.scale = scale;
            }
            shown
        })
        .collect();
    Layout::of(shown, chosen.arrangement().clone())
        .expect("a layout")
        .with_primary(place)
        .expect("shown")
}

/// Verifies: REQ-DISPLAY-2, REQ-DISPLAY-16. Technique: decision-table. Oracle: specification.
#[test]
fn a_person_s_own_comes_first_then_the_machine_s_then_what_is_left_of_a_larger_set() {
    let desk_three = [
        panel(),
        desk("DP-1", 1, Some("A")),
        desk("DP-2", 2, Some("B")),
    ];
    let (all, all_facts) = recognised(&desk_three);
    let at_desk = [panel(), desk("DP-1", 1, Some("A"))];
    let (two, two_facts) = recognised(&at_desk);
    let laptop = place_of(&two, &at_desk, "eDP-1");
    let automatic = |set: &Set, facts: &[Facts]| {
        own(&Layouts::default())
            .choose(set, facts, &[])
            .expect("a layout")
            .layout
    };
    let mine = rescaled(&automatic(&two.set, &two_facts), laptop, scale(150));
    let theirs = rescaled(&automatic(&two.set, &two_facts), laptop, scale(240));
    let (mut person, mut machine) = (Layouts::default(), Layouts::default());
    // Neither knows a thing: the row no one made.
    let source = |person: &Layouts, machine: &Layouts| {
        Known { person, machine }
            .choose(&two.set, &two_facts, &[])
            .map(|chosen| (chosen.source, chosen.layout))
    };
    assert_eq!(
        source(&person, &machine).map(|(source, _)| source),
        Some(Source::Automatic)
    );
    // The larger desk arranged: what is left of it -- the machine's, then
    // the person's above it.
    let large = automatic(&all.set, &all_facts);
    machine.remember(all.set.clone(), large.clone());
    assert_eq!(
        source(&person, &machine).map(|(source, _)| source),
        Some(Source::Reduced(Whose::Machine))
    );
    person.remember(all.set.clone(), large);
    assert_eq!(
        source(&person, &machine).map(|(source, _)| source),
        Some(Source::Reduced(Whose::Person))
    );
    // The machine's last for the set itself, above what is left of a
    // larger set: the person never arranged it.
    machine.remember(two.set.clone(), theirs.clone());
    assert_eq!(
        source(&person, &machine),
        Some((Source::Remembered(Whose::Machine), theirs.clone()))
    );
    // The person's own above all.
    person.remember(two.set.clone(), mine.clone());
    assert_eq!(
        source(&person, &machine),
        Some((Source::Remembered(Whose::Person), mine.clone()))
    );
    // The greeter knows the machine's alone.
    assert_eq!(
        Known::machine_alone(&machine)
            .choose(&two.set, &two_facts, &[])
            .map(|chosen| (chosen.source, chosen.layout)),
        Some((Source::Remembered(Whose::Machine), theirs))
    );
    assert!(Known::machine_alone(&machine).knows(&two.set, &two_facts));
    assert!(!Known::machine_alone(&Layouts::default()).knows(&two.set, &two_facts));
    // Refused by the kernel, each falls back to the next.
    let refused = [mine];
    assert_eq!(
        Known {
            person: &person,
            machine: &machine
        }
        .choose(&two.set, &two_facts, &refused)
        .map(|chosen| chosen.source),
        Some(Source::Remembered(Whose::Machine))
    );
}

/// Verifies: REQ-DISPLAY-16, REQ-DISPLAY-2. Technique: partition. Oracle: specification.
#[test]
fn the_journal_names_whose_layout_and_never_a_person() {
    let (two, _) = recognised(&[panel(), desk("DP-1", 1, Some("A"))]);
    let said: Vec<String> = [
        Source::Remembered(Whose::Person),
        Source::Remembered(Whose::Machine),
        Source::Renumbered(Whose::Machine),
        Source::Reduced(Whose::Machine),
        Source::Automatic,
    ]
    .into_iter()
    .map(|source| source.said(&two.set))
    .collect();
    assert_eq!(
        said,
        [
            "BOE 0x0a3e, DEL 0x0001 (A) is shown as it was arranged",
            "BOE 0x0a3e, DEL 0x0001 (A) is shown as it was last shown at this machine",
            "BOE 0x0a3e, DEL 0x0001 (A) is shown as it was last shown at this machine on other connectors",
            "BOE 0x0a3e, DEL 0x0001 (A) is shown as its monitors stood in a larger set last shown at this machine",
            "BOE 0x0a3e, DEL 0x0001 (A) was never arranged; its monitors stand in a row",
        ]
    );
}

/// Verifies: REQ-DISPLAY-16, REQ-DISPLAY-10. Technique: metamorphic. Oracle: relation.
#[test]
fn the_machine_s_file_is_the_same_whichever_person_left_the_layout() {
    let (two, facts) = recognised(&[panel(), desk("DP-1", 1, Some("A"))]);
    let chosen = own(&Layouts::default())
        .choose(&two.set, &facts, &[])
        .expect("a layout")
        .layout;
    // Two persons, each with layouts of their own, leave the machine the
    // same layout: its file is the same bytes, and holds no more than the
    // set and the layout.
    let mut ada = Layouts::default();
    let mut grace = Layouts::default();
    let (elsewhere, elsewhere_facts) = recognised(&[desk("HDMI-A-1", 9, None)]);
    grace.remember(
        elsewhere.set.clone(),
        own(&Layouts::default())
            .choose(&elsewhere.set, &elsewhere_facts, &[])
            .expect("a layout")
            .layout,
    );
    ada.remember(two.set.clone(), chosen.clone());
    grace.remember(two.set.clone(), chosen.clone());
    let left_by = |person: &Layouts| {
        let mut machine = Layouts::default();
        let shown = Known {
            person,
            machine: &Layouts::default(),
        }
        .choose(&two.set, &facts, &[])
        .expect("a layout");
        machine.remember(two.set.clone(), shown.layout);
        machine.write()
    };
    assert_eq!(left_by(&ada), left_by(&grace));
    let mut alone = Layouts::default();
    alone.remember(two.set.clone(), chosen);
    assert_eq!(left_by(&ada), alone.write());
}

/// Verifies: REQ-DISPLAY-2. Technique: partition. Oracle: specification.
#[test]
fn a_monitor_joining_a_new_set_keeps_the_scale_it_was_last_shown_at() {
    let at_desk = [panel(), desk("DP-1", 1, Some("A"))];
    let (two, facts) = recognised(&at_desk);
    let a = place_of(&two, &at_desk, "DP-1");
    let automatic = own(&Layouts::default())
        .choose(&two.set, &facts, &[])
        .expect("a layout")
        .layout;
    // The machine's last showed monitor A at 1.25; the person's at 2.
    let mut machine = Layouts::default();
    machine.remember(two.set.clone(), rescaled(&automatic, a, scale(150)));
    let elsewhere = [desk("HDMI-A-1", 1, Some("A")), desk("DP-3", 9, Some("Z"))];
    let (new, new_facts) = recognised(&elsewhere);
    let a_now = place_of(&new, &elsewhere, "HDMI-A-1");
    let scale_of_a = |person: &Layouts| {
        let chosen = Known {
            person,
            machine: &machine,
        }
        .choose(&new.set, &new_facts, &[])
        .expect("a layout");
        assert_eq!(chosen.source, Source::Automatic);
        chosen
            .layout
            .shown()
            .iter()
            .find(|shown| shown.monitor == a_now)
            .map(|shown| shown.scale)
    };
    assert_eq!(scale_of_a(&Layouts::default()), Some(scale(150)));
    let mut person = Layouts::default();
    person.remember(two.set.clone(), rescaled(&automatic, a, scale(240)));
    assert_eq!(scale_of_a(&person), Some(scale(240)));
}

/// Verifies: REQ-DISPLAY-9. Technique: boundary. Oracle: specification.
#[test]
fn a_mode_chosen_anew_keeps_its_scale_where_the_mode_allows_it() {
    let plugged = [desk("DP-1", 1, Some("A"))];
    let (one, mut facts) = recognised(&plugged);
    let automatic = own(&Layouts::default())
        .choose(&one.set, &facts, &[])
        .expect("a layout")
        .layout;
    // 2560x1440 at 1.25 (2048x1152) and at 1.6 (1600x900).
    for (kept, behind_the_dock, shown_at) in [
        (scale(150), 1920, scale(150)),
        (scale(192), 1280, Scale::ONE),
    ] {
        let mut person = Layouts::default();
        person.remember(one.set.clone(), rescaled(&automatic, 0, kept));
        let mut offered = facts.clone();
        offered[0]
            .modes
            .retain(|candidate| candidate.size.0 == behind_the_dock);
        let chosen = own(&person)
            .choose(&one.set, &offered, &[])
            .expect("a layout");
        assert_eq!(chosen.adjusted.len(), 1);
        // 1920x1080 allows 1.25 (1536x864); 1280x720 allows no 1.6, and
        // the 27-inch monitor's 54 dpi there asks for 1.
        assert_eq!(chosen.layout.shown()[0].scale, shown_at);
    }
    facts[0].modes.clear();
    assert_eq!(own(&Layouts::default()).choose(&one.set, &facts, &[]), None);
}

/// Two persons' configurations of the laptop at the desk: the panel at
/// `panel_scale` and the monitor in `width` by its height.
fn at_the_desk(panel_scale: u32, width: u16) -> Configuration {
    let (two, facts) = recognised(&[panel(), desk("DP-1", 1, Some("A"))]);
    let automatic = own(&Layouts::default())
        .choose(&two.set, &facts, &[])
        .expect("a layout")
        .layout;
    let height = if width == 2560 { 1440 } else { 1080 };
    let shown = automatic
        .shown()
        .iter()
        .map(|shown| {
            let mut shown = *shown;
            if facts[shown.monitor].built_in {
                shown.scale = scale(panel_scale);
            } else {
                shown.mode.width = width;
                shown.mode.height = height;
            }
            shown
        })
        .collect();
    let layout = Layout::of(shown, automatic.arrangement().clone()).expect("a layout");
    configure(&two.set, &layout, &facts).expect("configured")
}

/// What a person in front of a monitor sees it go through at the
/// hand-over: the test's words, as the brief asks them named.
const fn seen_of(change: Change) -> &'static str {
    match change {
        Change::Kept => "stays lit, in the same mode, scale, rotation and place",
        Change::Redrawn => {
            "stays lit in the same mode; the next frame is drawn at the other scale, \
             rotation or place"
        }
        Change::ModeSet => "goes dark while its other mode is set, then shows the next frame",
        Change::Lit => "lights up in its mode with the next frame",
        Change::Darkened => "goes dark, turned off",
    }
}

/// Verifies: REQ-DISPLAY-15. Technique: decision-table, scenario. Oracle: specification.
#[test]
fn a_switch_of_person_sets_a_mode_only_where_a_mode_differs() {
    let seen = |from: &Configuration, to: &Configuration| -> Vec<(usize, &'static str)> {
        handed(from, to)
            .into_iter()
            .map(|handed| (handed.monitor, seen_of(handed.change)))
            .collect()
    };
    let (two, facts) = recognised(&[panel(), desk("DP-1", 1, Some("A"))]);
    let laptop = two.set.position(&two.keys[0]).expect("in the set");
    let in_place = |laptop_seen, monitor_seen| by_place(laptop, laptop_seen, monitor_seen);
    // Ada and Grace arranged the desk alike: both monitors stay lit, the
    // same picture's place, nothing set.
    let ada = at_the_desk(144, 2560);
    let grace = at_the_desk(144, 2560);
    assert_eq!(
        seen(&ada, &grace),
        in_place(
            "stays lit, in the same mode, scale, rotation and place",
            "stays lit, in the same mode, scale, rotation and place"
        )
    );
    // Grace keeps the panel at 2: the panel stays lit and her frame is
    // drawn at 2; the monitor, moved left by the panel's narrower area,
    // stays lit too. No mode is set.
    let grace = at_the_desk(240, 2560);
    let drawn = "stays lit in the same mode; the next frame is drawn at the other scale, \
                 rotation or place";
    assert_eq!(seen(&ada, &grace), in_place(drawn, drawn));
    assert!(
        handed(&ada, &grace)
            .iter()
            .all(|handed| !handed.change.sets_a_mode())
    );
    // Grace shows the monitor at 1920x1080: it alone goes dark while its
    // mode is set; the panel stays lit.
    let grace = at_the_desk(144, 1920);
    assert_eq!(
        seen(&ada, &grace),
        in_place(
            "stays lit, in the same mode, scale, rotation and place",
            "goes dark while its other mode is set, then shows the next frame"
        )
    );
    let mode_sets = handed(&ada, &grace)
        .iter()
        .filter(|handed| handed.change.sets_a_mode())
        .count();
    assert_eq!(mode_sets, 1);
    // Grace shows the panel alone: the monitor goes dark; back to Ada, it
    // lights up again.
    let panel_mode = ada
        .outputs()
        .iter()
        .find(|output| output.monitor == laptop)
        .expect("the panel shown")
        .mode;
    let panel_alone = Layout::of(
        vec![Shown {
            monitor: laptop,
            mode: panel_mode,
            rotation: Rotation::Normal,
            scale: scale(144),
        }],
        Arrangement::in_a_row(1),
    )
    .expect("a layout");
    let alone = configure(&two.set, &panel_alone, &facts).expect("configured");
    assert_eq!(
        alone.outputs(),
        [Output {
            monitor: laptop,
            mode: panel_mode,
            rotation: Rotation::Normal,
            scale: scale(144),
            area: area(0, 0, 1600, 1000),
        }]
    );
    assert_eq!(alone.primary(), 0);
    assert_eq!(
        handed(&ada, &alone),
        by_place(laptop, Change::Kept, Change::Darkened)
            .into_iter()
            .map(|(monitor, change)| Handed { monitor, change })
            .collect::<Vec<_>>()
    );
    assert_eq!(
        seen(&alone, &ada),
        in_place(
            "stays lit, in the same mode, scale, rotation and place",
            "lights up in its mode with the next frame"
        )
    );
    assert_eq!(seen_of(Change::Darkened), "goes dark, turned off");
    assert!(Change::Lit.sets_a_mode() && Change::Darkened.sets_a_mode());
}

/// The two monitors of the laptop at the desk, the panel at `laptop` and
/// the monitor at the other place, each with what it goes through, in the
/// order of their places.
fn by_place<T>(laptop: usize, at_laptop: T, at_monitor: T) -> Vec<(usize, T)> {
    let mut placed = vec![(laptop, at_laptop), (1 - laptop, at_monitor)];
    placed.sort_by_key(|(place, _)| *place);
    placed
}

// The whole, over persons, sets and machines.

/// What a person or a machine does.
#[derive(Debug, Clone)]
enum Act {
    /// The monitors plugged into a machine: the panel, A and B by the bits.
    Plug { machine: usize, plugged: u8 },
    /// A person logs in at a machine, from the greeter or by a switch at
    /// the lock.
    LogIn { person: usize, machine: usize },
    /// The person in front at a machine changes a monitor's mode, scale
    /// and the primary, and confirms it.
    Change {
        machine: usize,
        output: prop::sample::Index,
        mode: prop::sample::Index,
        scale: prop::sample::Index,
    },
    /// The person in front at a machine changes it and lets it expire.
    Expire {
        machine: usize,
        output: prop::sample::Index,
    },
    /// The person in front at a machine logs out to the greeter.
    LogOut { machine: usize },
    /// A person's store, or a machine's, becomes full or read-only, or
    /// writable again.
    Store {
        person: Option<usize>,
        machine: usize,
    },
    /// A machine starts again: what it kept in memory is read back from its
    /// store.
    Restart { machine: usize },
}

const PERSONS: usize = 3;
const MACHINES: usize = 2;

fn acts() -> impl Strategy<Value = Vec<Act>> {
    let machine = 0..MACHINES;
    prop::collection::vec(
        prop_oneof![
            (machine.clone(), 1_u8..8)
                .prop_map(|(machine, plugged)| Act::Plug { machine, plugged }),
            (0..PERSONS, machine.clone())
                .prop_map(|(person, machine)| Act::LogIn { person, machine }),
            (
                machine.clone(),
                any::<prop::sample::Index>(),
                any::<prop::sample::Index>(),
                any::<prop::sample::Index>()
            )
                .prop_map(|(machine, output, mode, scale)| Act::Change {
                    machine,
                    output,
                    mode,
                    scale
                }),
            (machine.clone(), any::<prop::sample::Index>())
                .prop_map(|(machine, output)| Act::Expire { machine, output }),
            machine.clone().prop_map(|machine| Act::LogOut { machine }),
            (prop::option::of(0..PERSONS), machine.clone())
                .prop_map(|(person, machine)| Act::Store { person, machine }),
            machine.prop_map(|machine| Act::Restart { machine }),
        ],
        1..60,
    )
}

/// A store on a disk: the bytes it holds, and whether a write reaches it.
#[derive(Debug, Clone)]
struct Store {
    bytes: Vec<u8>,
    writable: bool,
}

impl Store {
    /// `layouts` written, where a write reaches the disk; on a full or
    /// read-only store the bytes stay as they were, whole.
    fn write(&mut self, layouts: &Layouts) {
        if self.writable {
            self.bytes = layouts.write();
        }
    }

    /// What it holds, read back: never half of a write.
    fn read(&self) -> Layouts {
        read(&self.bytes).expect("a store holds what was written, whole")
    }
}

/// A session at a machine: the person, their layouts as their compositor
/// holds them, and what it shows.
struct Session {
    person: usize,
    layouts: Layouts,
}

/// A machine: its monitors, its store, what it keeps in memory, the
/// session in front and what is shown.
struct Machine {
    pool: Vec<Plugged>,
    plugged: u8,
    store: Store,
    layouts: Layouts,
    session: Option<Session>,
    shown: Option<(Layout, Configuration)>,
}

/// What the model says a person or a machine remembers: each set's
/// layout, as a confirmed change left it.
type Remembered = BTreeMap<Set, Layout>;

/// The persons, the machines, and what the model says each remembers --
/// in the session's memory, and on its store.
struct World {
    machines: Vec<Machine>,
    persons: Vec<Store>,
    /// Each person's, as their session holds it.
    held: Vec<Remembered>,
    /// Each person's, on their store.
    kept: Vec<Remembered>,
    /// Each machine's, in its memory.
    machine_held: Vec<Remembered>,
    /// Each machine's, on its store.
    machine_kept: Vec<Remembered>,
}

impl World {
    fn new() -> Self {
        let empty = Store {
            bytes: Vec::new(),
            writable: true,
        };
        let machines = (0..MACHINES)
            .map(|machine| {
                let mut built_in = panel();
                let product = 0x0a3e + u16::try_from(machine).expect("small");
                built_in.identity.product = Some(product);
                Machine {
                    pool: vec![
                        built_in,
                        desk("DP-1", 1, Some("A")),
                        desk("DP-2", 2, Some("B")),
                    ],
                    plugged: 1,
                    store: empty.clone(),
                    layouts: Layouts::default(),
                    session: None,
                    shown: None,
                }
            })
            .collect();
        let mut world = Self {
            machines,
            persons: vec![empty; PERSONS],
            held: vec![Remembered::new(); PERSONS],
            kept: vec![Remembered::new(); PERSONS],
            machine_held: vec![Remembered::new(); MACHINES],
            machine_kept: vec![Remembered::new(); MACHINES],
        };
        for machine in 0..MACHINES {
            world.show(machine);
        }
        world
    }

    /// The set of a machine's monitors plugged, and their facts.
    fn counted(&self, machine: usize) -> (Set, Vec<Facts>) {
        let at = &self.machines[machine];
        let plugged: Vec<Plugged> = at
            .pool
            .iter()
            .enumerate()
            .filter(|(bit, _)| at.plugged & (1 << bit) != 0)
            .map(|(_, one)| one.clone())
            .collect();
        let (recognised, facts) = recognised(&plugged);
        (recognised.set, facts)
    }

    /// The machine shows its set: the person's in front, else the
    /// greeter's; what the model says it must be held to it; and what each
    /// monitor goes through, held to what differs.
    fn show(&mut self, machine: usize) {
        let (set, facts) = self.counted(machine);
        let at = &self.machines[machine];
        let (known, own) = match &at.session {
            Some(session) => (
                Known {
                    person: &session.layouts,
                    machine: &at.layouts,
                },
                self.held[session.person].get(&set),
            ),
            None => (Known::machine_alone(&at.layouts), None),
        };
        let chosen = known.choose(&set, &facts, &[]).expect("a layout");
        match (own, self.machine_held[machine].get(&set)) {
            (Some(own), _) => assert_eq!(
                (chosen.source, &chosen.layout),
                (Source::Remembered(Whose::Person), own)
            ),
            (None, Some(last)) => assert_eq!(
                (chosen.source, &chosen.layout),
                (Source::Remembered(Whose::Machine), last)
            ),
            (None, None) => assert!(
                !matches!(chosen.source, Source::Remembered(_)),
                "{:?}",
                chosen.source
            ),
        }
        let configuration = configure(&set, &chosen.layout, &facts).expect("configured");
        if let Some((_, before)) = &at.shown {
            held_to_what_differs(before, &configuration);
        }
        self.machines[machine].shown = Some((chosen.layout, configuration));
    }

    /// The layout shown at a machine left as its last: at a log out, a
    /// switch at the lock and a change.
    fn leave(&mut self, machine: usize) {
        let (set, _) = self.counted(machine);
        let at = &mut self.machines[machine];
        if at.session.is_none() {
            return;
        }
        if let Some((layout, _)) = &at.shown {
            at.layouts.remember(set.clone(), layout.clone());
            at.store.write(&at.layouts);
            self.machine_held[machine].insert(set, layout.clone());
            if at.store.writable {
                self.machine_kept[machine].clone_from(&self.machine_held[machine]);
            }
        }
    }

    /// A change asked for at a machine: one monitor in another of its
    /// modes, at one of the scales that mode allows, and the primary.
    fn asked(
        &self,
        machine: usize,
        output: prop::sample::Index,
        mode: prop::sample::Index,
        scale: prop::sample::Index,
    ) -> Option<Layout> {
        let (set, facts) = self.counted(machine);
        let (layout, _) = self.machines[machine].shown.as_ref()?;
        let place = layout.shown()[output.index(layout.shown().len())].monitor;
        let candidate = facts[place].modes[mode.index(facts[place].modes.len())];
        let shown = layout
            .shown()
            .iter()
            .map(|shown| {
                let mut shown = *shown;
                if shown.monitor == place {
                    shown.mode = atomos_monitor::layout::Mode::of(&candidate);
                    let offered = offered_scales(shown.mode.turned(shown.rotation));
                    shown.scale = offered[scale.index(offered.len())];
                }
                shown
            })
            .collect();
        let trying = Layout::of(shown, layout.arrangement().clone())
            .ok()?
            .with_primary(place)
            .ok()?;
        let configuration = configure(&set, &trying, &facts)?;
        let primary = configuration.outputs()[configuration.primary()].monitor;
        Some(
            requested(&set, configuration.outputs(), primary, &facts)
                .expect("what the page shows is asked for whole"),
        )
    }

    fn act(&mut self, act: &Act) {
        match *act {
            Act::Plug { machine, plugged } => {
                self.machines[machine].plugged = plugged;
                // The new set's configuration: what each monitor goes
                // through is no switch of person, so only the model's
                // choice is held.
                self.machines[machine].shown = None;
                self.show(machine);
            }
            Act::LogIn { person, machine } => {
                let elsewhere = self.machines.iter().enumerate().any(|(other, at)| {
                    other != machine && at.session.as_ref().is_some_and(|s| s.person == person)
                });
                if elsewhere {
                    return;
                }
                // A switch at the lock leaves the last person's layout as
                // the machine's.
                self.leave(machine);
                let layouts = self.persons[person].read();
                self.held[person].clone_from(&self.kept[person]);
                self.machines[machine].session = Some(Session { person, layouts });
                self.show(machine);
            }
            Act::Change {
                machine,
                output,
                mode,
                scale,
            } => {
                let Some(person) = self.machines[machine]
                    .session
                    .as_ref()
                    .map(|session| session.person)
                else {
                    return;
                };
                let Some(asked) = self.asked(machine, output, mode, scale) else {
                    return;
                };
                let (set, _) = self.counted(machine);
                // Confirmed: the person's own, written to their store
                // where it can be; the session keeps it all the same.
                if let Some(session) = &mut self.machines[machine].session {
                    session.layouts.remember(set.clone(), asked.clone());
                    self.persons[person].write(&session.layouts);
                }
                self.held[person].insert(set, asked.clone());
                if self.persons[person].writable {
                    self.kept[person].clone_from(&self.held[person]);
                }
                let (set, facts) = self.counted(machine);
                let configuration = configure(&set, &asked, &facts).expect("configured");
                self.machines[machine].shown = Some((asked, configuration));
                // The machine's last, too.
                self.leave(machine);
                self.show(machine);
            }
            Act::Expire { machine, output } => {
                if self.machines[machine].session.is_none() {
                    return;
                }
                let Some(asked) = self.asked(machine, output, output, output) else {
                    return;
                };
                let (set, _) = self.counted(machine);
                let Some((_, before)) = self.machines[machine].shown.clone() else {
                    return;
                };
                // Not confirmed: what was shown before is shown again, and
                // nothing is remembered -- the next choice is the one
                // before, every monitor kept.
                match Trial::begin(set, asked, before.clone(), 0).end(Ending::Expired) {
                    Then::Restore(again) => assert_eq!(again, before),
                    other => panic!("an expired change is taken back: {other:?}"),
                }
                self.show(machine);
            }
            Act::LogOut { machine } => {
                self.leave(machine);
                self.machines[machine].session = None;
                self.show(machine);
            }
            Act::Store { person, machine } => {
                if let Some(person) = person {
                    self.persons[person].writable = !self.persons[person].writable;
                } else {
                    let store = &mut self.machines[machine].store;
                    store.writable = !store.writable;
                }
            }
            Act::Restart { machine } => {
                self.leave(machine);
                let at = &mut self.machines[machine];
                at.session = None;
                at.layouts = at.store.read();
                self.machine_held[machine] = self.machine_kept[machine].clone();
                at.shown = None;
                self.show(machine);
            }
        }
    }
}

/// What each monitor goes through from `before` to `after`, held to what
/// differs between them: a mode set where the mode differs or one of them
/// alone shows it, nothing where all is the same.
fn held_to_what_differs(before: &Configuration, after: &Configuration) {
    let output = |configuration: &Configuration, monitor| {
        configuration
            .outputs()
            .iter()
            .find(|output: &&Output| output.monitor == monitor)
            .copied()
    };
    let handed = handed(before, after);
    let mut monitors: Vec<usize> = before
        .outputs()
        .iter()
        .chain(after.outputs())
        .map(|output| output.monitor)
        .collect();
    monitors.sort_unstable();
    monitors.dedup();
    assert_eq!(
        handed
            .iter()
            .map(|handed| handed.monitor)
            .collect::<Vec<_>>(),
        monitors
    );
    for one in handed {
        let was = output(before, one.monitor);
        let will = output(after, one.monitor);
        let mode_differs = was.map(|was| was.mode) != will.map(|will| will.mode);
        assert_eq!(one.change.sets_a_mode(), mode_differs, "{one:?}");
        assert_eq!(one.change == Change::Kept, was == will, "{one:?}");
    }
}

/// The layouts `store` holds, held to `kept`, what the model says reached
/// it: each set's layout, and no other set.
fn held_to_the_model(store: &Store, kept: &Remembered) {
    let read = store.read();
    for (set, layout) in kept {
        let found = read
            .remembered()
            .iter()
            .find(|remembered| &remembered.set == set)
            .map(|remembered| &remembered.layout);
        assert_eq!(found, Some(layout));
    }
    assert_eq!(read.remembered().len(), kept.len());
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-DISPLAY-2, REQ-DISPLAY-3, REQ-DISPLAY-10, REQ-DISPLAY-15, REQ-DISPLAY-16. Technique: model-based, state-transition, property. Oracle: model.
    #[test]
    fn every_person_meets_their_own_else_the_machine_s_last_whatever_the_stores_do(
        acts in acts(),
    ) {
        let mut world = World::new();
        for act in &acts {
            world.act(act);
        }
        // What each store holds reads back as what the model says reached
        // it: a full or read-only store kept the last write that did, whole.
        for (store, kept) in world.persons.iter().zip(&world.kept) {
            held_to_the_model(store, kept);
        }
        for (at, kept) in world.machines.iter().zip(&world.machine_kept) {
            held_to_the_model(&at.store, kept);
        }
    }
}
