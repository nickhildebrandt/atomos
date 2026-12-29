// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-settings-daemon`: `plugins/power/gsd-power-manager.c`; `gnome-shell`:
//! `js/misc/brightnessManager.js`; ported to Rust as pure reactions, the lid closed locking at
//! once, the panel's level read again before each use.
//!
//! The settings daemon's state (decision 0215): what it knows of the
//! session, the machine's power and the panel, and what each event that
//! reaches it makes it do -- pure, so that every reaction is a test; the
//! program ([`crate::program`]) does the I/O the [`Effect`]s name.
//!
//! What it does, by event:
//!
//! - **A phase of absence reached** ([`crate::idle`]): dim the panel to the
//!   idle brightness, remembering the level it had; lock the session and
//!   tell logind it is idle; turn the display off; warn that the machine
//!   suspends; suspend it. A phase that came while held back -- an
//!   inhibitor taken meanwhile -- does nothing.
//! - **The person back**: everything undone in one step -- the level the
//!   panel had, logind told the session is no longer idle, the display on,
//!   the warning withdrawn. The lock stays: only the lock screen unlocks.
//! - **Mains plugged in while away**: the panel shown at its level for
//!   [`crate::idle::SHOWN_ON_MAINS`], then dimmed and dark again where the
//!   person is still away (GNOME's `set_temporary_unidle_on_ac`).
//! - **The lid closed, the machine not docked**: the session locked.
//!   GNOME locks where the suspend is held back (`do_lid_closed_action`)
//!   and leaves the lock to the suspend otherwise; but whether logind
//!   suspends is its own configuration's -- `LidSwitchIgnoreInhibited`,
//!   a `handle-lid-switch` inhibitor, `HandleLidSwitch=` -- which the
//!   daemon cannot see whole. Locking at once is right in every case: a
//!   suspend that follows finds the session locked, and one that does not
//!   leaves the person's work behind the lock. Docked -- an external
//!   display in use (logind's `Docked`) -- the lid closing is no absence,
//!   as GNOME treats it (`suspend_on_lid_close`).
//! - **The battery lower** ([`crate::power::Warning`]): a notification at
//!   each level it falls to, critical ones never expiring; withdrawn once
//!   the machine is on mains again. The low battery's says power-saver
//!   placed for it (`lowBattery`), shown again where it is placed after.
//! - **A brightness asked for** (the interface): the level set through
//!   logind, and the new value published.
//! - **The panel's level read** before a phase is acted on and before a
//!   call is answered: a level moved by another -- keys the firmware
//!   handles, another of logind's clients -- is the person's, so that a dim
//!   never brightens the panel and the return never restores a stale level.

use std::collections::BTreeSet;

use crate::backlight::Backlight;
use crate::idle::{self, Conditions, Delays, Phase, Timings};
use crate::power::{Power, Saver, Warning};

/// What the display shows, as the interface publishes it and the
/// compositor follows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Display {
    /// On, at the person's brightness.
    #[default]
    On,
    /// On, dimmed.
    Dimmed,
    /// Off.
    Off,
}

impl Display {
    /// The word the interface publishes it by.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::On => "on",
            Self::Dimmed => "dimmed",
            Self::Off => "off",
        }
    }
}

/// A notification the daemon shows, by what it is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Notice {
    /// The battery is low.
    Low {
        /// Its charge, in percent.
        percent: u8,
        /// Whether the power service placed power-saver for it.
        saver: bool,
    },
    /// The battery is critically low.
    Critical,
    /// The machine is about to be powered off for its battery.
    Empty,
    /// The machine suspends soon, as nobody uses it.
    Suspending,
}

/// The two places a notice is shown in, each replaced by the next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Slot {
    /// The battery's notice.
    Battery,
    /// The suspend's warning.
    Suspend,
}

impl Notice {
    /// The place it is shown in.
    #[must_use]
    pub const fn slot(self) -> Slot {
        match self {
            Self::Low { .. } | Self::Critical | Self::Empty => Slot::Battery,
            Self::Suspending => Slot::Suspend,
        }
    }
}

/// What the program is to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Effect {
    /// Set the panel's backlight to a level, through logind.
    Level {
        /// The backlight's name, as the kernel lists it.
        backlight: String,
        /// The level.
        level: u32,
    },
    /// Lock the session, through logind.
    Lock,
    /// Tell logind whether the session is idle.
    IdleHint(bool),
    /// Suspend the machine, through logind.
    Suspend,
    /// Show a notification, in place of its slot's last.
    Notify(Notice),
    /// Withdraw the notification of a slot.
    Withdraw(Slot),
    /// Publish what the display shows.
    Display(Display),
    /// Publish the panel's brightness, in percent.
    Brightness(u8),
    /// Ask the compositor for these phases' notifications anew -- those
    /// whose delay changed, or which are new.
    Delays(Delays),
    /// Wake the program after [`idle::SHOWN_ON_MAINS`].
    Showing,
}

/// The daemon's state.
#[derive(Debug, Clone)]
pub struct State {
    timings: Timings,
    conditions: Conditions,
    delays: Delays,
    backlight: Option<Backlight>,
    /// The panel's level, as last read or set.
    level: Option<u32>,
    /// The level the panel had before it was dimmed.
    undimmed: Option<u32>,
    /// The phases reached since the person was last seen.
    reached: BTreeSet<Phase>,
    /// Whether the panel is shown for a while, mains just plugged in.
    showing: bool,
    display: Display,
    warned: Warning,
    /// Whether the low battery's notice shown said power-saver placed.
    saver_said: bool,
    /// The machine's power as the power service last said it; `None` while
    /// it is not known.
    power: Option<Power>,
    idle_hinted: bool,
}

impl State {
    /// The state at the start: `timings`, the conditions as first read,
    /// and the panel's `backlight` with its `level`, where it has one.
    #[must_use]
    pub fn new(
        timings: Timings,
        conditions: Conditions,
        backlight: Option<(Backlight, u32)>,
    ) -> Self {
        let (backlight, level) = backlight.map_or((None, None), |(backlight, level)| {
            (Some(backlight), Some(level))
        });
        Self {
            timings,
            conditions,
            delays: idle::delays(&timings, &conditions),
            backlight,
            level,
            undimmed: None,
            reached: BTreeSet::new(),
            showing: false,
            display: Display::On,
            warned: Warning::None,
            saver_said: false,
            power: None,
            idle_hinted: false,
        }
    }

    /// The phases due now, with their delays.
    #[must_use]
    pub const fn delays(&self) -> &Delays {
        &self.delays
    }

    /// The conditions as last told.
    #[must_use]
    pub const fn conditions(&self) -> &Conditions {
        &self.conditions
    }

    /// What the display shows.
    #[must_use]
    pub const fn display(&self) -> Display {
        self.display
    }

    /// The panel's backlight, where it has one.
    #[must_use]
    pub const fn backlight(&self) -> Option<&Backlight> {
        self.backlight.as_ref()
    }

    /// The machine's power as the power service last said it; `None` while
    /// it is not known.
    #[must_use]
    pub const fn power(&self) -> Option<&Power> {
        self.power.as_ref()
    }

    /// How low the battery is, as last warned of.
    #[must_use]
    pub const fn warning(&self) -> Warning {
        self.warned
    }

    /// The panel's brightness in percent, where it has a backlight.
    #[must_use]
    pub fn brightness(&self) -> Option<u8> {
        self.backlight
            .as_ref()
            .zip(self.undimmed.or(self.level))
            .map(|(backlight, level)| backlight.percent(level))
    }

    /// The conditions changed to `conditions`: the phases due again, and
    /// what a newly held-back phase undoes.
    pub fn conditions_changed(&mut self, conditions: Conditions) -> Vec<Effect> {
        self.conditions = conditions;
        let delays = idle::delays(&self.timings, &conditions);
        let mut effects = Vec::new();
        // A phase now held back is no longer reached: an inhibitor taken
        // while dimmed brings the panel back. The lock holds none back --
        // a session locked while dimmed stays dimmed until it goes dark.
        let unlocked = idle::delays(
            &self.timings,
            &Conditions {
                locked: false,
                ..conditions
            },
        );
        let held: Vec<Phase> = self
            .reached
            .iter()
            .copied()
            .filter(|phase| unlocked.of(*phase).is_none() && delays.of(*phase).is_none())
            .collect();
        for phase in held {
            self.reached.remove(&phase);
            // The suspend it warned of is held back: the warning goes too
            // (GNOME's `idle_configure`).
            if phase == Phase::Warning {
                effects.push(Effect::Withdraw(Slot::Suspend));
            }
        }
        self.settle(&mut effects);
        if delays != self.delays {
            self.delays = delays;
            effects.push(Effect::Delays(delays));
        }
        effects
    }

    /// The phase `phase` was reached.
    pub fn idled(&mut self, phase: Phase) -> Vec<Effect> {
        let mut effects = Vec::new();
        if self.delays.of(phase).is_none() || !self.reached.insert(phase) {
            return effects;
        }
        match phase {
            Phase::Lock => {
                effects.push(Effect::Lock);
                if !self.idle_hinted {
                    self.idle_hinted = true;
                    effects.push(Effect::IdleHint(true));
                }
            }
            Phase::Warning => effects.push(Effect::Notify(Notice::Suspending)),
            Phase::Suspend => effects.push(Effect::Suspend),
            Phase::Dim | Phase::Blank => {}
        }
        self.settle(&mut effects);
        effects
    }

    /// The person was seen again: everything the absence did undone but
    /// the lock.
    pub fn resumed(&mut self) -> Vec<Effect> {
        let mut effects = Vec::new();
        let warned = self.reached.contains(&Phase::Warning);
        self.reached.clear();
        self.showing = false;
        self.settle(&mut effects);
        if warned {
            effects.push(Effect::Withdraw(Slot::Suspend));
        }
        if self.idle_hinted {
            self.idle_hinted = false;
            effects.push(Effect::IdleHint(false));
        }
        effects
    }

    /// The machine woke from sleep: the person is back, and the panel's
    /// level -- which firmware may have set anew -- is `level`.
    pub fn woke(&mut self, level: Option<u32>) -> Vec<Effect> {
        // A panel dimmed when the machine slept is brought back to the
        // person's level by the return; the level read is the dimmed one,
        // and not the person's.
        let level = level.filter(|_| self.undimmed.is_none());
        let mut effects = self.resumed();
        // Back from the absence, the panel is not dimmed: its level is the
        // person's.
        if let Some((backlight, level)) = self.backlight.as_ref().zip(level) {
            effects.push(Effect::Brightness(backlight.percent(level)));
            self.level = Some(level);
        }
        effects
    }

    /// The power service said `power`.
    pub fn power_changed(&mut self, power: Power) -> Vec<Effect> {
        let mains_plugged = power.mains && self.conditions.on_battery;
        let conditions = Conditions {
            on_battery: power.on_battery(),
            power_saver: power.saver.on(),
            ..self.conditions
        };
        let mut effects = self.conditions_changed(conditions);
        if mains_plugged && !self.reached.is_empty() && self.display != Display::On {
            self.showing = true;
            self.settle(&mut effects);
            effects.push(Effect::Showing);
        }
        let warning = power.warning();
        let percent = power.percent.unwrap_or_default();
        // Higher than the last; or a level's, after the power-off's that
        // the power service called off: its notice no longer true, the
        // level's said in its place.
        let called_off =
            self.warned == Warning::Action && !matches!(warning, Warning::Action | Warning::None);
        if warning > self.warned || called_off {
            let saver = power.saver == Saver::ForTheBattery;
            self.saver_said = saver;
            effects.push(Effect::Notify(match warning {
                Warning::Low => Notice::Low { percent, saver },
                Warning::Critical => Notice::Critical,
                // The action's, higher than the last: none is never higher
                // than another, and a call-off is a level's.
                Warning::Action | Warning::None => Notice::Empty,
            }));
        } else if warning == Warning::Low && power.saver == Saver::ForTheBattery && !self.saver_said
        {
            // Power-saver placed after the notice was shown: said in its
            // place, so that the one notification at 20 % says both.
            self.saver_said = true;
            effects.push(Effect::Notify(Notice::Low {
                percent,
                saver: true,
            }));
        } else if warning == Warning::None && self.warned != Warning::None {
            effects.push(Effect::Withdraw(Slot::Battery));
        }
        self.warned = warning;
        self.power = Some(power);
        effects
    }

    /// The power service is gone: the battery is not known, which warns of
    /// nothing -- a warning shown withdrawn -- and the policy is that of a
    /// machine on mains, as GNOME's is without `UPower`.
    pub fn power_lost(&mut self) -> Vec<Effect> {
        let mut effects = self.conditions_changed(Conditions {
            on_battery: false,
            power_saver: false,
            ..self.conditions
        });
        if self.warned != Warning::None {
            self.warned = Warning::None;
            effects.push(Effect::Withdraw(Slot::Battery));
        }
        self.saver_said = false;
        self.power = None;
        effects
    }

    /// The panel was shown long enough, mains plugged in: what the absence
    /// did comes back.
    pub fn shown(&mut self) -> Vec<Effect> {
        let mut effects = Vec::new();
        if self.showing {
            self.showing = false;
            self.settle(&mut effects);
        }
        effects
    }

    /// The lid closed, or opened, the machine `docked` or not.
    #[must_use]
    pub fn lid(&self, closed: bool, docked: bool) -> Vec<Effect> {
        if closed && !docked && !self.conditions.locked {
            vec![Effect::Lock]
        } else {
            Vec::new()
        }
    }

    /// The panel's level read now, `level`: where the daemon has not dimmed
    /// it, the person's -- moved meanwhile by keys the firmware handles or
    /// by another of logind's clients -- and published where its percent
    /// changed. A level read while dimmed is passed over: the return brings
    /// back the level the panel was dimmed from, as after a wake.
    pub fn level_read(&mut self, level: Option<u32>) -> Vec<Effect> {
        let Some(level) = level.filter(|_| self.undimmed.is_none() && self.backlight.is_some())
        else {
            return Vec::new();
        };
        let before = self.brightness();
        self.level = Some(level);
        self.brightness()
            .filter(|now| Some(*now) != before)
            .map(Effect::Brightness)
            .into_iter()
            .collect()
    }

    /// The level a brightness step or a setting asks for, from the panel's
    /// level `level` read now -- or, where the panel is dimmed, from the
    /// person's level it was dimmed from: `None` without a backlight.
    #[must_use]
    pub fn asked(&self, level: u32, asked: Asked) -> Option<u32> {
        let backlight = self.backlight.as_ref()?;
        let level = self.undimmed.unwrap_or(level);
        Some(match asked {
            Asked::Up => backlight.step_up(level),
            Asked::Down => backlight.step_down(level),
            Asked::Percent(percent) => backlight.level(percent),
        })
    }

    /// The panel's level is now `level`, set as the person asked.
    pub fn level_set(&mut self, level: u32) -> Vec<Effect> {
        self.level = Some(level);
        self.undimmed = None;
        self.brightness()
            .map(Effect::Brightness)
            .into_iter()
            .collect()
    }

    /// The display and the panel brought to what the phases reached ask:
    /// dimmed from the dim, dark from the blank, both undone without them
    /// or while the panel is shown.
    fn settle(&mut self, effects: &mut Vec<Effect>) {
        let away = !self.showing;
        let dim =
            away && (self.reached.contains(&Phase::Dim) || self.reached.contains(&Phase::Blank));
        let display = if away && self.reached.contains(&Phase::Blank) {
            Display::Off
        } else if dim {
            Display::Dimmed
        } else {
            Display::On
        };
        if let (Some(backlight), Some(level)) = (&self.backlight, self.level) {
            match (dim, self.undimmed) {
                (true, None) => {
                    let dimmed = backlight.dimmed(level, self.timings.idle_brightness);
                    self.undimmed = Some(level);
                    self.level = Some(dimmed);
                    if dimmed != level {
                        effects.push(Effect::Level {
                            backlight: backlight.name().to_owned(),
                            level: dimmed,
                        });
                    }
                }
                (false, Some(undimmed)) => {
                    self.undimmed = None;
                    if self.level != Some(undimmed) {
                        effects.push(Effect::Level {
                            backlight: backlight.name().to_owned(),
                            level: undimmed,
                        });
                    }
                    self.level = Some(undimmed);
                }
                _ => {}
            }
        }
        if display != self.display {
            self.display = display;
            effects.push(Effect::Display(display));
        }
    }
}

/// A brightness the person asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Asked {
    /// A step up.
    Up,
    /// A step down.
    Down,
    /// This share, in percent.
    Percent(u8),
}
