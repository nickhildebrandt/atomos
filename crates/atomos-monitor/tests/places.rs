// SPDX-License-Identifier: GPL-3.0-or-later

//! Every window's place, kept per set and returned when the set returns.

mod common;

use atomos_monitor::places::{MOST_SETS, Place, Placed, Places, Screen};
use atomos_monitor::set::Set;
use proptest::prelude::{any, prop, proptest};

use common::{area, desk, panel, recognised};

/// The laptop at the desk: the panel at 1.2 left of a 27-inch monitor;
/// and the laptop alone.
fn desk_and_alone() -> ((Set, Vec<Screen>), (Set, Vec<Screen>)) {
    let (docked, _) = recognised(&[panel(), desk("DP-5", 1, Some("A"))]);
    let docked_screens = vec![
        Screen {
            monitor: docked.keys[0].clone(),
            area: area(0, 0, 1600, 1000),
        },
        Screen {
            monitor: docked.keys[1].clone(),
            area: area(1600, 0, 2560, 1440),
        },
    ];
    let (alone, _) = recognised(&[panel()]);
    let alone_screens = vec![Screen {
        monitor: alone.keys[0].clone(),
        area: area(0, 0, 1600, 1000),
    }];
    ((docked.set, docked_screens), (alone.set, alone_screens))
}

/// Verifies: REQ-DISPLAY-6. Technique: decision-table. Oracle: specification.
#[test]
fn a_window_is_placed_on_the_screen_it_covers_most_and_the_nearest_where_none() {
    let ((_, screens), _) = desk_and_alone();
    let place = Place::of(area(1500, 100, 400, 300), 2, &screens).expect("a place");
    assert_eq!(place.monitor, screens[1].monitor);
    assert_eq!(
        (place.workspace, place.area),
        (2, area(-100, 100, 400, 300))
    );
    let lost = Place::of(area(-900, 2000, 100, 100), 0, &screens).expect("a place");
    assert_eq!(lost.monitor, screens[0].monitor);
    assert_eq!(Place::of(area(0, 0, 1, 1), 0, &[]), None);
}

/// Verifies: REQ-DISPLAY-6. Technique: scenario. Oracle: specification.
#[test]
fn undocked_and_docked_again_every_window_returns_to_its_monitor_workspace_and_area() {
    let ((docked, docked_screens), (alone, alone_screens)) = desk_and_alone();
    let mut places: Places<u32> = Places::default();
    // At the desk: the editor on the monitor, workspace 2; the mail on the
    // panel.
    let editor = Place::of(area(2000, 200, 1200, 900), 2, &docked_screens).expect("a place");
    let mail = Place::of(area(100, 100, 800, 600), 0, &docked_screens).expect("a place");
    let at_desk = vec![(1, editor.clone()), (2, mail.clone())];
    // Undocked: kept for the desk, then put on the panel alone.
    places.remember(&docked, at_desk.clone());
    let moved = places.restore(&alone, &alone_screens, 0, 4, &at_desk);
    assert_eq!(
        moved,
        [
            (
                1,
                Placed {
                    screen: 0,
                    workspace: 2,
                    area: area(400, 100, 1200, 900)
                }
            ),
            (
                2,
                Placed {
                    screen: 0,
                    workspace: 0,
                    area: area(100, 100, 800, 600)
                }
            ),
        ]
    );
    // On the train the person moves the editor; docked again, it returns.
    let on_train: Vec<(u32, Place)> = moved
        .iter()
        .map(|(window, placed)| {
            (
                *window,
                Place::of(area(0, 0, 640, 480), placed.workspace, &alone_screens).expect("a place"),
            )
        })
        .collect();
    places.remember(&alone, on_train.clone());
    let back = places.restore(&docked, &docked_screens, 0, 4, &on_train);
    assert_eq!(back[0].1.area, area(2000, 200, 1200, 900));
    assert_eq!(back[0].1.screen, 1);
    assert_eq!(back[1].1.area, area(100, 100, 800, 600));
    assert_eq!(places.kept(&docked, 1).as_ref(), Some(&editor));
}

/// Verifies: REQ-DISPLAY-6. Technique: decision-table. Oracle: specification.
#[test]
fn a_window_never_seen_in_a_set_stays_on_its_monitor_or_goes_to_the_primary() {
    let ((docked, docked_screens), (alone, alone_screens)) = desk_and_alone();
    let places: Places<u32> = Places::default();
    let on_panel = Place::of(area(10, 10, 300, 200), 9, &alone_screens).expect("a place");
    let restored = places.restore(&docked, &docked_screens, 1, 3, &[(7, on_panel)]);
    // Its monitor is shown: it stays, on the last workspace there is.
    assert_eq!(
        restored,
        [(
            7,
            Placed {
                screen: 0,
                workspace: 2,
                area: area(10, 10, 300, 200)
            }
        )]
    );
    let on_monitor = Place::of(area(4000, 1300, 3000, 300), 0, &docked_screens).expect("a place");
    let restored = places.restore(&alone, &alone_screens, 5, 0, &[(8, on_monitor)]);
    assert_eq!(
        restored,
        [(
            8,
            Placed {
                screen: 0,
                workspace: 0,
                area: area(0, 700, 1600, 300)
            }
        )]
    );
    // No screen at all: nothing is placed.
    let anywhere = Place::of(area(0, 0, 1, 1), 0, &alone_screens).expect("a place");
    assert_eq!(places.restore(&alone, &[], 0, 1, &[(9, anywhere)]), []);
}

/// Verifies: REQ-DISPLAY-6. Technique: partition. Oracle: specification.
#[test]
fn a_window_on_one_of_two_twins_returns_to_that_twin_and_stays_on_the_last_one_left() {
    // Two monitors of one model without serials, side by side.
    let (pair, _) = recognised(&[desk("DP-1", 7, None), desk("DP-2", 7, None)]);
    let screens = vec![
        Screen {
            monitor: pair.keys[0].clone(),
            area: area(0, 0, 2560, 1440),
        },
        Screen {
            monitor: pair.keys[1].clone(),
            area: area(2560, 0, 2560, 1440),
        },
    ];
    let mut places: Places<u32> = Places::default();
    let on_second = Place::of(area(3000, 100, 800, 600), 0, &screens).expect("a place");
    assert_eq!(on_second.monitor.connector(), Some("DP-2"));
    places.remember(&pair.set, vec![(1, on_second.clone())]);
    // The screens swapped places in the logical space: the window follows
    // its twin, not its place.
    let swapped = vec![
        Screen {
            area: screens[1].area,
            ..screens[0].clone()
        },
        Screen {
            area: screens[0].area,
            ..screens[1].clone()
        },
    ];
    let back = places.restore(&pair.set, &swapped, 0, 1, &[(1, on_second.clone())]);
    assert_eq!(
        (back[0].1.screen, back[0].1.area),
        (1, area(440, 100, 800, 600))
    );
    // DP-1 unplugged: the twin left needs no connector, and the window
    // stays on it.
    let (alone, _) = recognised(&[desk("DP-2", 7, None)]);
    let left = vec![Screen {
        monitor: alone.keys[0].clone(),
        area: area(0, 0, 2560, 1440),
    }];
    let stayed = Places::<u32>::default().restore(&alone.set, &left, 0, 1, &[(1, on_second)]);
    assert_eq!(stayed[0].1.area, area(440, 100, 800, 600));
}

/// Verifies: REQ-DISPLAY-6. Technique: decision-table. Oracle: specification.
#[test]
fn a_closed_window_is_forgotten_and_old_sets_let_go() {
    let ((docked, docked_screens), _) = desk_and_alone();
    let mut places: Places<u32> = Places::default();
    let place = Place::of(area(0, 0, 10, 10), 0, &docked_screens).expect("a place");
    places.remember(&docked, vec![(1, place.clone()), (2, place)]);
    places.forget(1);
    assert_eq!(places.kept(&docked, 1), None);
    assert!(places.kept(&docked, 2).is_some());
    for product in 0..=u16::try_from(MOST_SETS).expect("small") {
        let (set, _) = recognised(&[desk("DP-1", product + 100, None)]);
        places.remember(&set.set, Vec::new());
    }
    assert_eq!(places.kept(&docked, 2), None);
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-DISPLAY-6. Technique: property. Oracle: invariant.
    #[test]
    fn no_window_is_ever_off_every_screen(
        windows in prop::collection::vec(
            (-5000_i32..9000, -5000_i32..9000, 1_u32..6000, 1_u32..6000, 0_usize..6),
            0..12,
        ),
        docked_first in any::<bool>(),
        primary in 0_usize..3,
    ) {
        let ((docked, docked_screens), (alone, alone_screens)) = desk_and_alone();
        let (from, to) = if docked_first {
            ((&docked, &docked_screens), (&alone, &alone_screens))
        } else {
            ((&alone, &alone_screens), (&docked, &docked_screens))
        };
        let mut places: Places<usize> = Places::default();
        let now: Vec<(usize, Place)> = windows
            .iter()
            .enumerate()
            .map(|(window, &(x, y, width, height, workspace))| {
                (window, Place::of(area(x, y, width, height), workspace, from.1).expect("a place"))
            })
            .collect();
        places.remember(from.0, now.clone());
        for (_, placed) in places.restore(to.0, to.1, primary, 4, &now) {
            let screen = to.1[placed.screen].area;
            let inside = placed.area.x >= screen.x
                && placed.area.y >= screen.y
                && i64::from(placed.area.x) + i64::from(placed.area.width)
                    <= i64::from(screen.x) + i64::from(screen.width)
                && i64::from(placed.area.y) + i64::from(placed.area.height)
                    <= i64::from(screen.y) + i64::from(screen.height);
            assert!(inside, "{placed:?} off {screen:?}");
            assert!(placed.workspace < 4);
        }
    }
}

/// Verifies: REQ-DISPLAY-6, REQ-DISPLAY-2. Technique: scenario. Oracle: specification.
#[test]
fn the_dock_on_another_port_gives_each_twin_its_windows_back() {
    let (pair, _) = recognised(&[desk("DP-5", 7, None), desk("DP-6", 7, None)]);
    let screens_of = |keys: &[atomos_monitor::set::Key]| {
        vec![
            Screen {
                monitor: keys[0].clone(),
                area: area(0, 0, 2560, 1440),
            },
            Screen {
                monitor: keys[1].clone(),
                area: area(2560, 0, 2560, 1440),
            },
        ]
    };
    let screens = screens_of(&pair.keys);
    let on_first = Place::of(area(100, 100, 800, 600), 1, &screens).expect("a place");
    let on_second = Place::of(area(3000, 200, 800, 600), 2, &screens).expect("a place");
    let mut places: Places<u32> = Places::default();
    places.remember(
        &pair.set,
        vec![(1, on_first.clone()), (2, on_second.clone())],
    );
    // Undocked in between, every window on the panel.
    let (alone, _) = recognised(&[panel()]);
    let panel_screen = vec![Screen {
        monitor: alone.keys[0].clone(),
        area: area(0, 0, 1536, 960),
    }];
    let now: Vec<(u32, Place)> = [1, 2]
        .into_iter()
        .map(|window| {
            let place = Place::of(area(10, 10, 500, 400), 0, &panel_screen).expect("a place");
            (window, place)
        })
        .collect();
    // Docked again, the dock now on DP-7 and DP-8.
    let (moved, _) = recognised(&[desk("DP-7", 7, None), desk("DP-8", 7, None)]);
    let kept = places
        .kept(&moved.set, 2)
        .expect("kept by the same monitors");
    assert_eq!(kept.monitor.connector(), Some("DP-8"));
    let back = places.restore(&moved.set, &screens_of(&moved.keys), 0, 4, &now);
    assert_eq!(
        back.iter()
            .map(|(window, placed)| (*window, placed.screen, placed.workspace, placed.area))
            .collect::<Vec<_>>(),
        [
            (1, 0, 1, area(100, 100, 800, 600)),
            (2, 1, 2, area(3000, 200, 800, 600))
        ]
    );
    // A place kept on a monitor its set does not have is no place.
    let mut stray: Places<u32> = Places::default();
    stray.remember(&pair.set, vec![(3, now[0].1.clone())]);
    assert_eq!(stray.kept(&pair.set, 3), None);
}

/// Verifies: REQ-DISPLAY-6. Technique: boundary. Oracle: invariant.
#[test]
fn a_screen_of_no_size_still_takes_its_windows_without_a_fault() {
    let (alone, _) = recognised(&[panel()]);
    let screens = vec![Screen {
        monitor: alone.keys[0].clone(),
        area: area(10, 20, 0, 0),
    }];
    let place = Place {
        monitor: alone.keys[0].clone(),
        workspace: 0,
        area: area(50, 50, 300, 200),
    };
    let placed = Places::<u32>::default().restore(&alone.set, &screens, 0, 1, &[(1, place)]);
    assert_eq!(placed[0].1.area, area(10, 20, 1, 1));
}
