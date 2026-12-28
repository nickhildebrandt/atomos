// SPDX-License-Identifier: Apache-2.0

//! What a pad is to the session, as libinput makes it of libwacom's
//! description and the compositor now makes it of the database: its
//! buttons' numbers, its mode groups -- which buttons, rings, strips and
//! dials each holds, how many modes it steps through, which buttons switch
//! them and to what, and whether a status LED shows its mode -- the mode a
//! group is in after a button, and the LED that shows it.
//!
//! libinput built without libwacom numbers a pad's buttons in the kernel's
//! order ([`kernel_order`]) and gives one group of one mode holding every
//! button, ring, strip and dial ([`Groups::Single`]); with libwacom it
//! numbers them as the description letters them and builds the groups of
//! `pad_init_leds_from_libwacom` ([`groups`]). The compositor, holding the
//! description, gives the second where libinput gives the first: a button
//! libinput numbers in the kernel's order is the description's by its code
//! ([`Tablet::button_of_code`]).

use crate::code;
use crate::tablet::{Button, Control, Position, Tablet, Target};

/// A pad's mode groups.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Groups {
    /// The groups the description makes, by their indices.
    Described(Vec<Group>),
    /// libinput's one group, where the description makes none: every
    /// button, ring, strip and dial in it, and one mode.
    Single,
}

/// A mode group: the controls one mode switch steps through modes
/// together, and the buttons beside them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Group {
    /// Its index: 0 for the first ring's, strip's or dial's, 1 for the
    /// second's, or its status LEDs' place in the description.
    pub(crate) index: u8,
    /// How many modes it steps through.
    pub(crate) modes: u8,
    /// The buttons that switch its mode, by their numbers, with the mode
    /// each switches to.
    pub(crate) toggles: Vec<(u8, Target)>,
    /// Its buttons, by their numbers: its toggles and those beside its
    /// controls.
    pub(crate) buttons: Vec<u8>,
    /// Its rings: 0 for the first, 1 for the second.
    pub(crate) rings: Vec<u8>,
    /// Its strips.
    pub(crate) strips: Vec<u8>,
    /// Its dials.
    pub(crate) dials: Vec<u8>,
    /// Whether a status LED shows its mode.
    pub(crate) status_led: bool,
}

/// The mode groups of `tablet`'s pad, as libinput makes them of its
/// description (`pad_init_leds`): a group for each control whose switch
/// steps through more than one mode, the switch's buttons its toggles,
/// every other button in the group of the switch beside it; libinput's one
/// group where no switch steps through more than one mode, a button has no
/// switch beside it, or the switch beside it has no group. A pad of more
/// than 32 buttons, which libinput's masks do not hold and which it gives
/// no group at all, is none a description makes: it letters 26 at most.
///
/// The groups are the description's whole. libinput keeps a group whose
/// switch has a status LED only where it can open the LED
/// (`pad_led_new`), and in atomos it cannot: the compositor's
/// `open_restricted` opens device nodes alone, through logind. The
/// compositor reads the LEDs itself ([`status_led`]), so it gives these
/// groups where libinput, today, gives its one.
#[must_use]
pub fn groups(tablet: &Tablet) -> Groups {
    let buttons = tablet.buttons();
    let mut groups: Vec<Group> = Vec::new();
    for (number, button) in numbered(buttons) {
        let Some(control) = button.switches else {
            continue;
        };
        let modes = tablet.modes().of(control);
        if modes <= 1 {
            continue;
        }
        let index = group_index(tablet, control);
        if let Some(group) = groups.iter_mut().find(|group| group.index == index) {
            group.toggles.push((number, button.target));
            group.buttons.push(number);
            continue;
        }
        let place = u8::from(matches!(
            control,
            Control::Ring2 | Control::Strip2 | Control::Dial2
        ));
        groups.push(Group {
            index,
            modes,
            toggles: vec![(number, button.target)],
            buttons: vec![number],
            rings: matches!(control, Control::Ring | Control::Ring2)
                .then_some(place)
                .into_iter()
                .collect(),
            strips: matches!(control, Control::Strip | Control::Strip2)
                .then_some(place)
                .into_iter()
                .collect(),
            dials: matches!(control, Control::Dial | Control::Dial2)
                .then_some(place)
                .into_iter()
                .collect(),
            status_led: tablet.status_leds().contains(&control),
        });
    }
    if groups.is_empty() {
        return Groups::Single;
    }
    for (number, button) in numbered(buttons) {
        if button.switches.is_some() {
            continue;
        }
        let beside = numbered(buttons).find(|(other, switch)| {
            *other != number && switch.switches.is_some() && switch.position == button.position
        });
        let Some(group) = beside
            .and_then(|(_, switch)| switch.switches)
            .map(|control| group_index(tablet, control))
            .and_then(|index| groups.iter_mut().find(|group| group.index == index))
        else {
            return Groups::Single;
        };
        group.buttons.push(number);
    }
    for group in &mut groups {
        group.buttons.sort_unstable();
    }
    groups.sort_by_key(|group| group.index);
    Groups::Described(groups)
}

/// Every button of `buttons` with its number.
fn numbered(buttons: &[Button]) -> impl Iterator<Item = (u8, Button)> + '_ {
    (0..=u8::MAX).zip(buttons.iter().copied())
}

/// The index of the group `control`'s switch steps, as libinput gives it
/// (`pad_fetch_group_index`): the place of its status LED in the
/// description, else 0 for a first ring, strip or dial and 1 for a
/// second.
fn group_index(tablet: &Tablet, control: Control) -> u8 {
    tablet
        .status_leds()
        .iter()
        .position(|led| *led == control)
        .and_then(|place| u8::try_from(place).ok())
        .unwrap_or_else(|| {
            u8::from(matches!(
                control,
                Control::Ring2 | Control::Strip2 | Control::Dial2
            ))
        })
}

impl Group {
    /// Its index.
    #[must_use]
    pub const fn index(&self) -> u8 {
        self.index
    }

    /// How many modes it steps through.
    #[must_use]
    pub const fn modes(&self) -> u8 {
        self.modes
    }

    /// The buttons that switch its mode, with the mode each switches to.
    #[must_use]
    pub fn toggles(&self) -> &[(u8, Target)] {
        &self.toggles
    }

    /// Its buttons, by their numbers.
    #[must_use]
    pub fn buttons(&self) -> &[u8] {
        &self.buttons
    }

    /// Its rings.
    #[must_use]
    pub fn rings(&self) -> &[u8] {
        &self.rings
    }

    /// Its strips.
    #[must_use]
    pub fn strips(&self) -> &[u8] {
        &self.strips
    }

    /// Its dials.
    #[must_use]
    pub fn dials(&self) -> &[u8] {
        &self.dials
    }

    /// Whether a status LED shows its mode: the session reads its mode
    /// from the LED the kernel lights ([`status_led`]) rather than counting
    /// it.
    #[must_use]
    pub const fn status_led(&self) -> bool {
        self.status_led
    }

    /// The mode the group is in after the button `number` is pressed in
    /// the mode `current`, as libinput counts it where no LED shows it
    /// (`pad_button_update_mode`): the next after a button that switches to
    /// the next, the last's next the first; a button's own mode after one
    /// that switches to it; `current` after a button that switches no
    /// mode of this group.
    #[must_use]
    pub fn after(&self, current: u8, number: u8) -> u8 {
        match self.toggles.iter().find(|(toggle, _)| *toggle == number) {
            Some((_, Target::Next)) => current.saturating_add(1) % self.modes.max(1),
            Some((_, Target::Mode(mode))) => *mode,
            None => current,
        }
    }
}

/// The name of the kernel's LED that shows the mode `mode` of the group
/// `group` of the input device `input` (its sysfs name, `inputN`), as the
/// Wacom driver names it beneath the device's `leds/` and libinput reads
/// it (`pad_led_new`): `inputN::wacom-<group>.<mode>`; lit, its
/// `brightness` is not 0.
#[must_use]
pub fn status_led(input: &str, group: u8, mode: u8) -> String {
    format!("{input}::wacom-{group}.{mode}")
}

/// The codes of a pad's buttons in the order libinput numbers them where it
/// holds no description (`pad_init_buttons_from_kernel`), as the kernel's
/// Wacom driver reports them: `BTN_0` to `BTN_9`, `BTN_BASE` and
/// `BTN_BASE2`, `BTN_A` to `BTN_Z`, then the mouse's seven, each that the
/// device has (`has`, its `EV_KEY` bits).
#[must_use]
pub fn kernel_order(has: impl Fn(u16) -> bool) -> Vec<u16> {
    let ranges = [
        (code::BUTTON_0, 10),
        (code::BUTTON_BASE, 2),
        (code::BUTTON_A, 6),
        (code::BUTTON_LEFT, 7),
    ];
    ranges
        .into_iter()
        .flat_map(|(first, count)| first..first + count)
        .filter(|code| has(*code))
        .collect()
}

impl Tablet {
    /// The number the description gives the pad's button of `code`, as
    /// libinput numbers it with libwacom: its letter's place, the last
    /// letter's where two give one code, as libinput's map keeps the last
    /// (`pad_init_buttons_from_libwacom`).
    #[must_use]
    pub fn button_of_code(&self, code: u16) -> Option<u8> {
        self.buttons()
            .iter()
            .rposition(|button| button.code == code)
            .and_then(|place| u8::try_from(place).ok())
    }

    /// The buttons at `position`, by their numbers.
    #[must_use]
    pub fn buttons_at(&self, position: Position) -> Vec<u8> {
        numbered(self.buttons())
            .filter(|(_, button)| button.position == Some(position))
            .map(|(number, _)| number)
            .collect()
    }
}

#[cfg(test)]
mod tests;
