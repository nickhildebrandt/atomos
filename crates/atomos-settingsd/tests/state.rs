// SPDX-License-Identifier: GPL-3.0-or-later

//! The daemon's reactions (decision 0215), event by event, as GNOME's
//! power plugin reacts -- and where it departs, as decision 0215 says.

mod common;

use atomos_settingsd::backlight::{Backlight, Kind, Scale};
use atomos_settingsd::idle::{Conditions, Phase, Timings};
use atomos_settingsd::power::{Power, Saver};
use atomos_settingsd::state::{Asked, Effect, Notice, Slot, State};
use atomos_settingsd_interface::power::{Display, Warning};

use common::plain;

/// A raw backlight of 1,000 levels, floor 10, mapped linearly.
fn panel() -> Backlight {
    Backlight::new("intel_backlight", Kind::Raw, 1_000, Scale::Unknown).expect("usable")
}

/// The panel set to `level`.
fn level(level: u32) -> Effect {
    Effect::Level {
        backlight: "intel_backlight".to_owned(),
        level,
    }
}

/// A laptop's state at `level`, with GNOME's timings.
fn laptop(level: u32) -> State {
    State::new(Timings::GNOME, plain(), Some((panel(), level)))
}

/// A laptop's power on its battery at `percent`.
fn on_battery(percent: u8) -> Power {
    Power {
        mains: false,
        percent: Some(percent),
        charging: false,
        ..Power::default()
    }
}

/// `power`, the power service powering the machine off.
fn powering_off(power: Power) -> Power {
    Power {
        powering_off: true,
        ..power
    }
}

/// The same laptop on mains, charging.
fn on_mains(percent: u8) -> Power {
    Power {
        mains: true,
        percent: Some(percent),
        charging: true,
        ..Power::default()
    }
}

#[test]
fn an_absence_dims_locks_blanks_warns_and_suspends_in_turn() {
    let mut state = laptop(800);
    assert_eq!(state.brightness(), Some(80));
    assert_eq!(
        state.idled(Phase::Dim),
        [level(307), Effect::Display(Display::Dimmed)]
    );
    // The brightness published stays the person's, not the dimmed one.
    assert_eq!(state.brightness(), Some(80));
    assert_eq!(
        state.idled(Phase::Lock),
        [Effect::Lock, Effect::IdleHint(true)]
    );
    assert_eq!(state.idled(Phase::Blank), [Effect::Display(Display::Off)]);
    assert_eq!(state.display(), Display::Off);
    assert_eq!(
        state.idled(Phase::Warning),
        [Effect::Notify(Notice::Suspending)]
    );
    assert_eq!(state.idled(Phase::Suspend), [Effect::Suspend]);
    // A phase reached twice does nothing the second time.
    assert_eq!(state.idled(Phase::Suspend), []);
}

#[test]
fn the_person_back_undoes_everything_but_the_lock() {
    let mut state = laptop(800);
    for phase in [Phase::Dim, Phase::Lock, Phase::Blank, Phase::Warning] {
        let _ = state.idled(phase);
    }
    assert_eq!(
        state.resumed(),
        [
            level(800),
            Effect::Display(Display::On),
            Effect::Withdraw(Slot::Suspend),
            Effect::IdleHint(false),
        ]
    );
    assert_eq!(state.resumed(), []);
}

#[test]
fn a_dim_never_brightens_a_panel_darker_than_the_idle_brightness() {
    let mut state = laptop(100);
    assert_eq!(state.idled(Phase::Dim), [Effect::Display(Display::Dimmed)]);
    assert_eq!(state.resumed(), [Effect::Display(Display::On)]);
}

#[test]
fn a_phase_held_back_does_nothing_and_an_inhibitor_taken_while_dimmed_undims() {
    let mut state = laptop(800);
    let _ = state.idled(Phase::Dim);
    let effects = state.conditions_changed(Conditions {
        idle_inhibited: true,
        ..plain()
    });
    assert_eq!(effects[..2], [level(800), Effect::Display(Display::On)]);
    assert!(matches!(effects[2], Effect::Delays(delays) if delays.due().count() == 0));
    assert_eq!(state.idled(Phase::Lock), []);
}

#[test]
fn a_lock_keeps_the_dim_and_restarts_only_the_blank() {
    let mut state = laptop(800);
    let _ = state.idled(Phase::Dim);
    let _ = state.idled(Phase::Lock);
    let effects = state.conditions_changed(Conditions {
        locked: true,
        ..plain()
    });
    // Still dimmed: no level set back.
    assert_eq!(effects.len(), 1, "{effects:?}");
    let Effect::Delays(delays) = effects[0] else {
        panic!("the delays changed, not {effects:?}");
    };
    assert_eq!(delays.of(Phase::Dim), None);
    assert_eq!(
        delays.of(Phase::Blank),
        Some(atomos_settingsd::idle::BLANK_AFTER_LOCK)
    );
    assert_eq!(delays.of(Phase::Suspend), Timings::GNOME.suspend_on_mains);
    assert_eq!(state.display(), Display::Dimmed);
    // Conditions that leave the delays as they were change nothing.
    assert_eq!(
        state.conditions_changed(Conditions {
            locked: true,
            ..plain()
        }),
        []
    );
}

#[test]
fn plugging_in_mains_while_away_shows_the_panel_for_a_while() {
    let mut state = laptop(800);
    let _ = state.power_changed(on_battery(60));
    let _ = state.idled(Phase::Dim);
    let _ = state.idled(Phase::Lock);
    let _ = state.idled(Phase::Blank);
    let effects = state.power_changed(on_mains(60));
    assert_eq!(
        effects,
        [level(800), Effect::Display(Display::On), Effect::Showing]
    );
    assert_eq!(state.shown(), [level(307), Effect::Display(Display::Off)]);
    assert_eq!(state.shown(), []);
}

#[test]
fn plugging_in_mains_while_present_shows_nothing() {
    let mut state = laptop(800);
    let _ = state.power_changed(on_battery(60));
    assert_eq!(state.power_changed(on_mains(60)), []);
}

#[test]
fn the_person_back_during_the_showing_ends_it() {
    let mut state = laptop(800);
    let _ = state.power_changed(on_battery(60));
    let _ = state.idled(Phase::Dim);
    let _ = state.power_changed(on_mains(60));
    let _ = state.resumed();
    assert_eq!(state.shown(), []);
}

#[test]
fn the_battery_warns_at_each_lower_level_and_is_withdrawn_on_mains() {
    let mut state = laptop(800);
    assert_eq!(state.power_changed(on_battery(21)), []);
    assert_eq!(
        state.power_changed(on_battery(20)),
        [Effect::Notify(Notice::Low {
            percent: 20,
            saver: false
        })]
    );
    assert_eq!(state.power_changed(on_battery(19)), []);
    // What is known of the battery, and the warning, for the interface.
    assert_eq!(state.power(), Some(&on_battery(19)));
    assert_eq!(state.warning(), Warning::Low);
    assert_eq!(
        state.power_changed(on_battery(5)),
        [Effect::Notify(Notice::Critical)]
    );
    // Empty by the charge, and nothing powering off: critical still.
    assert_eq!(state.power_changed(on_battery(2)), []);
    assert_eq!(
        state.power_changed(powering_off(on_battery(2))),
        [Effect::Notify(Notice::Empty)]
    );
    assert_eq!(state.warning(), Warning::Action);
    assert_eq!(
        state.power_changed(on_mains(2)),
        [Effect::Withdraw(Slot::Battery)]
    );
    assert_eq!(state.power_changed(on_mains(3)), []);
}

#[test]
fn a_power_off_called_off_is_no_longer_announced() {
    let mut state = laptop(800);
    let _ = state.power_changed(on_battery(5));
    assert_eq!(
        state.power_changed(powering_off(on_battery(2))),
        [Effect::Notify(Notice::Empty)]
    );
    // The gauge says 3 % for a moment, and the power service calls the
    // power-off off: the notice says the level again, in its place.
    assert_eq!(
        state.power_changed(on_battery(3)),
        [Effect::Notify(Notice::Critical)]
    );
    assert_eq!(state.warning(), Warning::Critical);
    assert_eq!(state.power_changed(on_battery(3)), []);
    // Held again: the power-off announced again.
    assert_eq!(
        state.power_changed(powering_off(on_battery(2))),
        [Effect::Notify(Notice::Empty)]
    );
    // Called off by a reading far above: the low battery's, with its
    // charge.
    assert_eq!(
        state.power_changed(on_battery(20)),
        [Effect::Notify(Notice::Low {
            percent: 20,
            saver: false
        })]
    );
}

#[test]
fn power_saver_placed_for_the_low_battery_is_said_in_its_one_notice() {
    let saver = |percent| Power {
        saver: Saver::ForTheBattery,
        ..on_battery(percent)
    };
    // Placed with the notice: said in it.
    let mut state = laptop(800);
    let effects = state.power_changed(saver(20));
    assert!(
        effects.contains(&Effect::Notify(Notice::Low {
            percent: 20,
            saver: true
        })),
        "{effects:?}"
    );
    assert_eq!(state.power_changed(saver(19)), []);
    // Placed after it: the notice shown again, in its place, saying it --
    // once.
    let mut state = laptop(800);
    let _ = state.power_changed(on_battery(20));
    let effects = state.power_changed(saver(19));
    assert!(
        effects.contains(&Effect::Notify(Notice::Low {
            percent: 19,
            saver: true
        })),
        "{effects:?}"
    );
    assert!(
        !state
            .power_changed(saver(18))
            .iter()
            .any(|effect| matches!(effect, Effect::Notify(_)))
    );
    // Gone and back: nothing said is remembered.
    let _ = state.power_lost();
    assert_eq!(state.power(), None);
    assert_eq!(state.warning(), Warning::None);
    let effects = state.power_changed(saver(18));
    assert!(
        effects.contains(&Effect::Notify(Notice::Low {
            percent: 18,
            saver: true
        })),
        "{effects:?}"
    );
}

#[test]
fn a_level_another_moved_is_the_person_s_and_a_dim_never_brightens_it() {
    let mut state = laptop(800);
    assert_eq!(state.brightness(), Some(80));
    // The firmware's keys moved the panel to 100: taken and published.
    assert_eq!(state.level_read(Some(100)), [Effect::Brightness(9)]);
    assert_eq!(state.level_read(Some(100)), []);
    assert_eq!(state.level_read(None), []);
    // The dim never brightens it, and the return brings back 100.
    assert_eq!(state.idled(Phase::Dim), [Effect::Display(Display::Dimmed)]);
    // Read while dimmed: passed over.
    assert_eq!(state.level_read(Some(40)), []);
    assert_eq!(state.resumed(), [Effect::Display(Display::On)]);
    assert_eq!(state.brightness(), Some(9));
    // Without a backlight there is no level to take.
    let mut dark = State::new(Timings::GNOME, plain(), None);
    assert_eq!(dark.level_read(Some(100)), []);
    assert_eq!(dark.brightness(), None);
}

#[test]
fn a_battery_already_empty_at_the_start_says_so_at_once() {
    let mut state = laptop(800);
    assert_eq!(
        state.power_changed(powering_off(on_battery(1))),
        [Effect::Notify(Notice::Empty)]
    );
    assert_eq!(Notice::Empty.slot(), Slot::Battery);
    assert_eq!(Notice::Suspending.slot(), Slot::Suspend);
}

#[test]
fn power_saver_and_the_battery_change_the_delays() {
    let mut state = laptop(800);
    let effects = state.power_changed(Power {
        saver: Saver::On,
        ..on_battery(50)
    });
    let [Effect::Delays(delays)] = effects[..] else {
        panic!("the delays changed, not {effects:?}");
    };
    assert_eq!(
        delays.of(Phase::Dim),
        Some(atomos_settingsd::idle::BLANK_AFTER_LOCK)
    );
    assert!(state.conditions().on_battery);
    assert!(state.conditions().power_saver);
}

#[test]
fn the_lid_closed_locks_the_session_unless_docked_or_locked() {
    let mut state = laptop(800);
    assert_eq!(state.lid(true, false), [Effect::Lock]);
    assert_eq!(state.lid(true, true), []);
    assert_eq!(state.lid(false, false), []);
    let _ = state.conditions_changed(Conditions {
        locked: true,
        ..plain()
    });
    assert_eq!(state.lid(true, false), []);
}

#[test]
fn waking_reads_the_level_firmware_left_and_brings_the_person_back() {
    let mut state = laptop(800);
    let _ = state.idled(Phase::Lock);
    assert_eq!(
        state.woke(Some(505)),
        [Effect::IdleHint(false), Effect::Brightness(50)]
    );
    assert_eq!(state.brightness(), Some(50));
    assert_eq!(state.woke(None), []);
}

#[test]
fn a_brightness_asked_is_a_step_or_a_share_and_none_without_a_backlight() {
    let mut state = laptop(505);
    assert_eq!(state.asked(505, Asked::Up), Some(555));
    assert_eq!(state.asked(505, Asked::Down), Some(456));
    assert_eq!(state.asked(505, Asked::Percent(100)), Some(1_000));
    assert_eq!(state.level_set(555), [Effect::Brightness(55)]);
    assert_eq!(state.brightness(), Some(55));
    let none = State::new(Timings::GNOME, plain(), None);
    assert_eq!(none.asked(505, Asked::Up), None);
    assert_eq!(none.brightness(), None);
    assert!(none.backlight().is_none());
}

#[test]
fn a_brightness_set_while_dimmed_is_the_one_kept() {
    let mut state = laptop(800);
    let _ = state.idled(Phase::Dim);
    assert_eq!(state.level_set(600), [Effect::Brightness(60)]);
    assert_eq!(state.resumed(), [Effect::Display(Display::On)]);
}

#[test]
fn without_a_backlight_the_display_still_dims_and_goes_dark() {
    let mut state = State::new(Timings::GNOME, plain(), None);
    assert_eq!(state.idled(Phase::Dim), [Effect::Display(Display::Dimmed)]);
    assert_eq!(state.idled(Phase::Blank), [Effect::Display(Display::Off)]);
    let words: Vec<&str> = [Display::On, Display::Dimmed, Display::Off]
        .iter()
        .map(|display| display.word())
        .collect();
    assert_eq!(words, ["on", "dimmed", "off"]);
}

#[test]
fn a_lock_reached_again_before_the_return_hints_idle_once() {
    let mut state = laptop(800);
    let _ = state.idled(Phase::Lock);
    // An inhibitor taken and let go while away: the lock is due again,
    // and reached again -- the idle hint already given.
    let _ = state.conditions_changed(Conditions {
        idle_inhibited: true,
        ..plain()
    });
    let _ = state.conditions_changed(plain());
    assert_eq!(state.idled(Phase::Lock), [Effect::Lock]);
    assert_eq!(state.resumed(), [Effect::IdleHint(false)]);
}

#[test]
fn a_wake_after_a_dim_keeps_the_person_s_level_and_not_the_dimmed_one() {
    let mut state = laptop(800);
    assert_eq!(
        state.idled(Phase::Dim),
        [level(307), Effect::Display(Display::Dimmed)]
    );
    // The level read at the wake is the dimmed one the panel still shows.
    assert_eq!(
        state.woke(Some(307)),
        [level(800), Effect::Display(Display::On)]
    );
    assert_eq!(state.brightness(), Some(80));
    // The next dim dims from the person's level.
    assert_eq!(
        state.idled(Phase::Dim),
        [level(307), Effect::Display(Display::Dimmed)]
    );
}

#[test]
fn a_step_while_dimmed_is_taken_from_the_person_s_level() {
    let mut state = laptop(505);
    let _ = state.idled(Phase::Dim);
    // The panel shows the dimmed level; the step is from 505.
    assert_eq!(state.asked(307, Asked::Up), Some(555));
    assert_eq!(state.asked(307, Asked::Down), Some(456));
}

#[test]
fn a_warning_whose_suspend_is_held_back_is_withdrawn() {
    let mut state = laptop(800);
    assert_eq!(
        state.idled(Phase::Warning),
        [Effect::Notify(Notice::Suspending)]
    );
    let effects = state.conditions_changed(Conditions {
        sleep_inhibited: true,
        ..plain()
    });
    assert!(
        effects.contains(&Effect::Withdraw(Slot::Suspend)),
        "{effects:?}"
    );
    // Withdrawn once: the return finds no warning left.
    assert!(!state.resumed().contains(&Effect::Withdraw(Slot::Suspend)));
}

#[test]
fn the_power_service_lost_forgets_the_battery() {
    let mut state = laptop(800);
    let _ = state.power_changed(on_battery(15));
    assert!(state.conditions().on_battery);
    assert_eq!(state.power_lost(), [Effect::Withdraw(Slot::Battery)]);
    assert!(!state.conditions().on_battery);
    assert_eq!(state.power_lost(), []);
}
