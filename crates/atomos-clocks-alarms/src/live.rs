// SPDX-License-Identifier: GPL-3.0-or-later

//! The service's live items, which the shell shows in its top bar
//! (decision 0262): every alarm that rings, every timer that runs or is
//! paused, and the next alarm, in that order, said whole after every change
//! of the schedule.
//!
//! The next alarm -- the one that is on, not ringing, and rings soonest,
//! a snoozed one included -- says the moment it rings on the wall clock,
//! which the shell shows as a time of day in the person's zone and format;
//! it has no buttons.
//!
//! A running timer's item says the moment its countdown ends, on the boot
//! clock the schedule counts by (`CLOCK_BOOTTIME`, decision 0110), and the
//! shell counts down to it by itself: the service is woken by nothing
//! while it runs. A paused timer's says what remains. A timer without a
//! name is titled by its whole duration, as its row shows it; an alarm
//! without one by "Alarm", as its notification is. Each item carries the
//! label colour the person gave its timer or alarm, where they gave one
//! (decision 0267), so that the shell marks it as the Clocks' row is
//! marked; its title -- the bar's tooltip, its menu's heading and its
//! accessible name -- stays what says which it is.
//!
//! The buttons are the service's own actions, each taking the timer's or
//! the alarm's identifier: a timer is paused, started again or reset
//! ([`PAUSE_ACTION`], [`START_ACTION`], [`RESET_ACTION`]); a ringing alarm
//! stopped or snoozed, as its notification's buttons do
//! ([`engine::STOP_ACTION`], [`engine::SNOOZE_ACTION`]).

use std::time::Duration;

use atomos_clocks_interface::messages::{ALARM, PAUSE, RESET, SNOOZE, START, STOP};
use atomos_clocks_model::alarm::State;
use atomos_clocks_model::schedule::Schedule;
use atomos_clocks_model::timer::{Progress, Timer};
use atomos_gettext::Message;
use atomos_shell_model::provided::{self, Action, Button, Item, Time};
use atomos_time_notation::duration::{self, Precision};

use crate::engine;
use crate::messages::translated;

/// The application's action that pauses a timer, by its identifier.
pub const PAUSE_ACTION: &str = "pause-timer";

/// The application's action that starts a timer, or starts it again where
/// it was paused, by its identifier.
pub const START_ACTION: &str = "start-timer";

/// The application's action that resets a timer, by its identifier.
pub const RESET_ACTION: &str = "reset-timer";

/// The themed icon of a timer's item, the Clocks' timer page's.
pub const TIMER_ICON: &str = "timer-symbolic";

/// The themed icon of an alarm's item, the Clocks' alarm page's.
pub const ALARM_ICON: &str = "alarm-symbolic";

/// The live items of `schedule`: the ringing alarms, then the timers that
/// run or are paused, in the schedule's order, at most as many as a
/// provider's list holds ([`provided::ITEMS`]).
#[must_use]
pub fn items(schedule: &Schedule) -> Vec<Item> {
    let ringing = schedule
        .alarms()
        .iter()
        .filter(|alarm| alarm.state() == State::Ringing)
        .map(|alarm| Item {
            id: format!("alarm-{}", alarm.id),
            title: if alarm.name.is_empty() {
                translated(ALARM)
            } else {
                alarm.name.clone()
            },
            icon: Some(ALARM_ICON.to_owned()),
            colour: alarm.colour,
            urgent: true,
            buttons: vec![
                button(STOP, engine::STOP_ACTION, &alarm.id),
                button(SNOOZE, engine::SNOOZE_ACTION, &alarm.id),
            ],
            ..Item::default()
        });
    let timers = schedule.timers().iter().filter_map(timer_item);
    let next = schedule
        .alarms()
        .iter()
        .filter(|alarm| alarm.state() != State::Ringing)
        .filter_map(|alarm| Some((alarm.ring_time()?, alarm)))
        .min_by_key(|(at, _)| *at)
        .map(|(at, alarm)| Item {
            id: format!("next-alarm-{}", alarm.id),
            title: if alarm.name.is_empty() {
                translated(ALARM)
            } else {
                alarm.name.clone()
            },
            icon: Some(ALARM_ICON.to_owned()),
            time: Some(Time::At(at.as_second())),
            colour: alarm.colour,
            ..Item::default()
        });
    ringing
        .chain(timers)
        .chain(next)
        .take(provided::ITEMS)
        .collect()
}

/// The item of `timer`, where it runs or is paused.
fn timer_item(timer: &Timer) -> Option<Item> {
    let (time, first, primary) = match timer.progress {
        Progress::Running { deadline } => (
            Time::CountsDownTo(nanoseconds(deadline)),
            PAUSE,
            PAUSE_ACTION,
        ),
        Progress::Paused { remaining } => {
            (Time::StandsAt(nanoseconds(remaining)), START, START_ACTION)
        }
        Progress::Stopped => return None,
    };
    Some(Item {
        id: format!("timer-{}", timer.id),
        title: if timer.name.is_empty() {
            duration::running(
                Duration::from_secs(u64::from(timer.duration)),
                Precision::Seconds,
                '.',
            )
        } else {
            timer.name.clone()
        },
        icon: Some(TIMER_ICON.to_owned()),
        time: Some(time),
        colour: timer.colour,
        buttons: vec![
            button(first, primary, &timer.id),
            button(RESET, RESET_ACTION, &timer.id),
        ],
        ..Item::default()
    })
}

/// A button saying `label` that runs the application's action `action` on
/// the identifier `id`.
fn button(label: Message, action: &str, id: &str) -> Button {
    Button {
        label: translated(label),
        action: Action {
            name: action.to_owned(),
            target: Some(id.to_owned()),
        },
    }
}

/// The nanoseconds of `duration`, as an item says a time; a duration past
/// `i64`'s, some 292 years, at its largest.
fn nanoseconds(duration: Duration) -> i64 {
    i64::try_from(duration.as_nanos()).unwrap_or(i64::MAX)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use atomos_clocks_model::Timestamp;
    use atomos_clocks_model::alarm::{Alarm, State};
    use atomos_clocks_model::schedule::Schedule;
    use atomos_clocks_model::timer::{Progress, Timer};
    use atomos_palette::Accent;
    use atomos_shell_model::provided::{ITEMS, Time};

    use super::{PAUSE_ACTION, RESET_ACTION, START_ACTION, items};

    /// A timer of `duration` seconds named `name`, where `progress` says.
    fn timer(id: &str, name: &str, progress: Progress) -> Timer {
        Timer {
            id: id.to_owned(),
            duration: 300,
            name: name.to_owned(),
            colour: None,
            progress,
        }
    }

    #[test]
    fn a_running_timer_counts_down_to_its_deadline_on_the_boot_clock() {
        let schedule = Schedule::new(
            Vec::new(),
            vec![timer(
                "a",
                "Tea",
                Progress::Running {
                    deadline: Duration::new(90, 5),
                },
            )],
        );
        let listed = items(&schedule);
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, "timer-a");
        assert_eq!(listed[0].title, "Tea");
        assert_eq!(listed[0].time, Some(Time::CountsDownTo(90_000_000_005)));
        assert!(!listed[0].urgent);
        let actions: Vec<(String, Option<String>)> = listed[0]
            .buttons
            .iter()
            .map(|button| (button.action.name.clone(), button.action.target.clone()))
            .collect();
        assert_eq!(
            actions,
            [
                (PAUSE_ACTION.to_owned(), Some("a".to_owned())),
                (RESET_ACTION.to_owned(), Some("a".to_owned())),
            ]
        );
        assert_eq!(listed[0].buttons[0].label, "Pause");
        assert_eq!(listed[0].buttons[1].label, "Reset");
    }

    #[test]
    fn a_paused_timer_stands_at_what_remains_and_offers_a_start() {
        let schedule = Schedule::new(
            Vec::new(),
            vec![timer(
                "b",
                "",
                Progress::Paused {
                    remaining: Duration::from_secs(42),
                },
            )],
        );
        let listed = items(&schedule);
        assert_eq!(listed[0].time, Some(Time::StandsAt(42_000_000_000)));
        assert_eq!(
            listed[0].title, "5\u{2236}00",
            "an unnamed timer is its duration"
        );
        assert_eq!(listed[0].buttons[0].action.name, START_ACTION);
        assert_eq!(listed[0].buttons[0].label, "Start");
    }

    #[test]
    fn a_timer_s_item_carries_its_colour_and_one_without_a_colour_none() {
        let mut coloured = timer(
            "a",
            "Tea",
            Progress::Paused {
                remaining: Duration::from_secs(42),
            },
        );
        coloured.colour = Some(Accent::Teal);
        let plain = timer(
            "b",
            "Bread",
            Progress::Running {
                deadline: Duration::new(90, 5),
            },
        );
        let listed = items(&Schedule::new(Vec::new(), vec![coloured, plain]));
        let colours: Vec<(&str, Option<Accent>)> = listed
            .iter()
            .map(|item| (item.title.as_str(), item.colour))
            .collect();
        assert_eq!(colours, [("Tea", Some(Accent::Teal)), ("Bread", None)]);
    }

    #[test]
    fn a_ringing_and_the_next_alarm_carry_their_alarm_s_colour() {
        let at = Timestamp::from_second(1_798_794_000).unwrap_or(Timestamp::UNIX_EPOCH);
        let mut ringing = Alarm::new("r".to_owned(), 6, 0);
        ringing.colour = Some(Accent::Red);
        ringing.restore(Some(at), State::Ringing);
        let mut next = Alarm::new("n".to_owned(), 9, 0);
        next.colour = Some(Accent::Purple);
        next.restore(Some(at), State::Ready);
        let listed = items(&Schedule::new(vec![ringing, next], Vec::new()));
        let colours: Vec<(&str, Option<Accent>)> = listed
            .iter()
            .map(|item| (item.id.as_str(), item.colour))
            .collect();
        assert_eq!(
            colours,
            [
                ("alarm-r", Some(Accent::Red)),
                ("next-alarm-n", Some(Accent::Purple))
            ]
        );
    }

    #[test]
    fn a_stopped_timer_is_no_live_item() {
        let schedule = Schedule::new(Vec::new(), vec![timer("c", "", Progress::Stopped)]);
        assert_eq!(items(&schedule), Vec::new());
    }

    #[test]
    fn a_ringing_alarm_comes_first_urgent_with_stop_and_snooze() {
        let mut ringing = Alarm::new("d".to_owned(), 7, 0);
        ringing.restore(Some(Timestamp::UNIX_EPOCH), State::Ringing);
        let mut named = Alarm::new("e".to_owned(), 8, 0);
        named.name = "Up".to_owned();
        named.restore(Some(Timestamp::UNIX_EPOCH), State::Ringing);
        let waiting = Alarm::new("f".to_owned(), 9, 0);
        let schedule = Schedule::new(
            vec![ringing, named, waiting],
            vec![timer(
                "g",
                "",
                Progress::Paused {
                    remaining: Duration::ZERO,
                },
            )],
        );
        let listed = items(&schedule);
        let ids: Vec<&str> = listed.iter().map(|item| item.id.as_str()).collect();
        assert_eq!(ids, ["alarm-d", "alarm-e", "timer-g"]);
        assert_eq!(listed[0].title, "Alarm");
        assert_eq!(listed[1].title, "Up");
        assert!(listed[0].urgent && listed[1].urgent && !listed[2].urgent);
        assert_eq!(listed[0].time, None);
        let labels: Vec<&str> = listed[0]
            .buttons
            .iter()
            .map(|button| button.label.as_str())
            .collect();
        assert_eq!(labels, ["Stop", "Snooze"]);
        assert_eq!(
            listed[0].buttons[1].action.detailed(),
            "app.snooze-alarm::d"
        );
    }

    #[test]
    fn the_next_alarm_is_the_soonest_on_and_not_ringing_and_comes_last() {
        let at = |second: i64| Timestamp::from_second(second).unwrap_or(Timestamp::UNIX_EPOCH);
        let mut later = Alarm::new("a".to_owned(), 9, 0);
        later.restore(Some(at(1_798_794_000)), State::Ready);
        let mut snoozed = Alarm::new("b".to_owned(), 7, 0);
        snoozed.name = "Gym".to_owned();
        snoozed.restore(Some(at(1_798_786_800)), State::Snoozing);
        let mut ringing = Alarm::new("c".to_owned(), 6, 0);
        ringing.restore(Some(at(1_798_780_000)), State::Ringing);
        let off = Alarm::new("d".to_owned(), 5, 0);
        let schedule = Schedule::new(vec![later, snoozed, ringing, off], Vec::new());
        let listed = items(&schedule);
        let ids: Vec<&str> = listed.iter().map(|item| item.id.as_str()).collect();
        assert_eq!(ids, ["alarm-c", "next-alarm-b"]);
        assert_eq!(listed[1].title, "Gym");
        assert_eq!(listed[1].time, Some(Time::At(1_798_786_800)));
        assert!(!listed[1].urgent);
        assert_eq!(listed[1].buttons, []);
        let unnamed = Schedule::new(listed_alarm(at(1_798_794_000)), Vec::new());
        assert_eq!(items(&unnamed)[0].title, "Alarm");
    }

    /// One alarm, on, ringing at `at`.
    fn listed_alarm(at: Timestamp) -> Vec<Alarm> {
        let mut alarm = Alarm::new("e".to_owned(), 9, 0);
        alarm.restore(Some(at), State::Ready);
        vec![alarm]
    }

    #[test]
    fn no_more_items_are_said_than_a_list_holds() {
        let timers = (0..ITEMS + 3)
            .map(|index| {
                timer(
                    &format!("t{index}"),
                    "",
                    Progress::Paused {
                        remaining: Duration::from_secs(1),
                    },
                )
            })
            .collect();
        assert_eq!(items(&Schedule::new(Vec::new(), timers)).len(), ITEMS);
    }

    #[test]
    fn a_deadline_past_the_nanoseconds_an_item_holds_is_their_largest() {
        let schedule = Schedule::new(
            Vec::new(),
            vec![timer(
                "h",
                "",
                Progress::Running {
                    deadline: Duration::MAX,
                },
            )],
        );
        assert_eq!(items(&schedule)[0].time, Some(Time::CountsDownTo(i64::MAX)));
    }
}
