// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! Each person's part of the monitors' configuration (decisions 0294 point
//! 5 and 0341): what costs no mode set and so may differ from person to
//! person -- each monitor's scale, and which monitor of a set is the
//! primary one, where the top bar and new windows are.
//!
//! **A scale is the monitor's, not the set's.** A person who set the
//! laptop's panel to 1.25 sees it at 1.25 at the desk, on the train and in
//! a meeting room never met before: the scale is remembered by the monitor
//! ([`crate::set::Key::monitor`]) and holds in every set it joins. Mutter
//! keeps the scale inside each set's configuration, and every new set
//! falls back to a default scale (Mutter's issues 347 and 2589, KDE's
//! 485353); `KWin` keeps it per output, as here.
//!
//! **The primary is the set's.** Which monitor is primary is a choice about
//! the monitors together: at the desk the large monitor, alone the panel. A
//! set never given one has the built-in panel, as Mutter has it
//! ([`crate::primary`]); a lid closed and opened again gives each set its
//! own back (KDE's 528875).
//!
//! [`Preferences`] is the person's file, [`read`] its reader and
//! [`Preferences::write`] its writer, each list the most recently used
//! first and bounded.

use atomos_display_scale::Scale;

use crate::file::{self, Unread};
use crate::set::{Key, Set, correspondence};

/// The most monitors a person's scales are remembered for, and the most
/// sets a primary is remembered for; the least recently used goes first.
pub const MOST_REMEMBERED: usize = 64;

/// A monitor's scale, as a person set it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Scaled {
    /// The monitor, wherever it is plugged.
    pub monitor: Key,
    /// Its scale.
    pub scale: Scale,
}

/// A set's primary monitor, as a person chose it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Primary {
    /// The set.
    pub set: Set,
    /// The primary monitor, by its place in the set.
    pub monitor: usize,
}

/// A person's scales and primaries, the most recently used first.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Preferences {
    scales: Vec<Scaled>,
    primaries: Vec<Primary>,
}

/// Why a person's preferences were refused.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A line that does not read.
    #[error("line {line} of the monitor preferences: {why}")]
    Unread {
        /// The line's number, from 1.
        line: usize,
        /// What is wrong with it.
        why: &'static str,
    },
    /// A set's monitors out of their order, or one twice.
    #[error("the monitors of the set at line {0} are out of their order or one is named twice")]
    Unordered(usize),
    /// A monitor's scale remembered twice.
    #[error("the preferences remember the scale of {0} twice")]
    Repeated(Key),
    /// A scale remembered by a connector its monitor's EDID makes needless.
    #[error("the preferences remember the scale of {0} by a connector its EDID makes needless")]
    Plugged(Key),
    /// A set's primary remembered twice.
    #[error("the preferences remember the primary of {0} twice")]
    Twice(Set),
    /// A primary its set does not have.
    #[error("the primary of {set} is monitor {monitor}, which the set does not have")]
    Unknown {
        /// The set.
        set: Set,
        /// The monitor's place.
        monitor: usize,
    },
    /// A list longer than [`MOST_REMEMBERED`].
    #[error("the preferences remember {0} entries in one list, more than {MOST_REMEMBERED}")]
    Many(usize),
}

impl Preferences {
    /// The scale the person set for the monitor of `key`, in any set.
    #[must_use]
    pub fn scale_of(&self, key: &Key) -> Option<Scale> {
        let monitor = key.monitor();
        self.scales
            .iter()
            .find(|scaled| scaled.monitor == monitor)
            .map(|scaled| scaled.scale)
    }

    /// The primary the person chose for `set`'s monitors, on these
    /// connectors or others -- a dock on another port --, by its place.
    #[must_use]
    pub fn primary_of(&self, set: &Set) -> Option<usize> {
        self.primaries.iter().find_map(|primary| {
            let places = correspondence(&primary.set, set)?;
            places.get(primary.monitor).copied()
        })
    }

    /// `set` shown: its monitors' scales and the primary of its monitors, on
    /// these connectors or others, become the most recently used, so that
    /// what a person uses is the last let go.
    pub fn used(&mut self, set: &Set) {
        for key in set.keys().iter().rev() {
            let monitor = key.monitor();
            let at = self
                .scales
                .iter()
                .position(|scaled| scaled.monitor == monitor);
            crate::to_front(&mut self.scales, at);
        }
        let at = self
            .primaries
            .iter()
            .position(|primary| correspondence(&primary.set, set).is_some());
        crate::to_front(&mut self.primaries, at);
    }

    /// Remembers `scale` for the monitor of `key`, wherever it is plugged.
    pub fn remember_scale(&mut self, key: &Key, scale: Scale) {
        let monitor = key.monitor();
        self.scales.retain(|scaled| scaled.monitor != monitor);
        self.scales.insert(0, Scaled { monitor, scale });
        self.scales.truncate(MOST_REMEMBERED);
    }

    /// Remembers the monitor at `monitor` of `set` as its primary, in place
    /// of the one remembered for its monitors on these connectors or others;
    /// nothing where the set has no such monitor.
    pub fn remember_primary(&mut self, set: Set, monitor: usize) {
        if monitor >= set.len() {
            return;
        }
        self.primaries
            .retain(|primary| correspondence(&primary.set, &set).is_none());
        self.primaries.insert(0, Primary { set, monitor });
        self.primaries.truncate(MOST_REMEMBERED);
    }

    /// The preferences written, as [`read`] reads them: a line `scale`
    /// for each monitor's scale, the most recently set first -- its 120ths,
    /// then the monitor's maker, product, serial and connector --, then for
    /// each set's primary a line `primary` with its place in the set,
    /// followed by a line `monitor` for each of the set's monitors in their
    /// order.
    #[must_use]
    pub fn write(&self) -> Vec<u8> {
        let mut written = String::new();
        for scaled in &self.scales {
            let [manufacturer, product, serial, connector] = file::key_fields(&scaled.monitor);
            let scale = scaled.scale.in_120ths().to_string();
            file::write_line(
                &mut written,
                &[
                    "scale",
                    &scale,
                    &manufacturer,
                    &product,
                    &serial,
                    &connector,
                ],
            );
        }
        for primary in &self.primaries {
            file::write_line(&mut written, &["primary", &primary.monitor.to_string()]);
            for key in primary.set.keys() {
                let [manufacturer, product, serial, connector] = file::key_fields(key);
                file::write_line(
                    &mut written,
                    &["monitor", &manufacturer, &product, &serial, &connector],
                );
            }
        }
        written.into_bytes()
    }
}

/// The preferences `bytes` hold, as [`Preferences::write`] writes them.
///
/// # Errors
///
/// [`Error`]: a line that does not read, in its place or of its form; a
/// scale out of its range; a set out of its order; a monitor's scale or a
/// set's primary remembered twice; a scale remembered by a needless
/// connector; a primary its set does not have; or a list longer than
/// [`MOST_REMEMBERED`].
pub fn read(bytes: &[u8]) -> Result<Preferences, Error> {
    let mut preferences = Preferences::default();
    let mut lines = file::lines(bytes)?.into_iter().peekable();
    while let Some(line) = lines.next() {
        match line.fields.first().copied() {
            Some("scale") if preferences.primaries.is_empty() => {
                line.after_its_word(5)?;
                let scale = Scale::from_120ths(line.number(1)?)
                    .ok_or_else(|| line.unread("a scale not from 120 to 480 120ths"))?;
                let monitor = line.key(2)?;
                if monitor != monitor.monitor() {
                    return Err(Error::Plugged(monitor));
                }
                if preferences.scale_of(&monitor).is_some() {
                    return Err(Error::Repeated(monitor));
                }
                preferences.scales.push(Scaled { monitor, scale });
                if preferences.scales.len() > MOST_REMEMBERED {
                    return Err(Error::Many(preferences.scales.len()));
                }
            }
            Some("primary") => {
                line.after_its_word(1)?;
                let monitor: usize = line.number(1)?;
                let mut keys = Vec::new();
                while let Some(line) = lines.next_if(|line| line.fields.first() == Some(&"monitor"))
                {
                    line.after_its_word(4)?;
                    keys.push(line.key(1)?);
                }
                let set = Set::in_order(keys).ok_or(Error::Unordered(line.number))?;
                if preferences
                    .primaries
                    .iter()
                    .any(|primary| primary.set == set)
                {
                    return Err(Error::Twice(set));
                }
                if monitor >= set.len() {
                    return Err(Error::Unknown { set, monitor });
                }
                preferences.primaries.push(Primary { set, monitor });
                if preferences.primaries.len() > MOST_REMEMBERED {
                    return Err(Error::Many(preferences.primaries.len()));
                }
            }
            _ => {
                return Err(line
                    .unread("a line where a scale or a primary begins")
                    .into());
            }
        }
    }
    Ok(preferences)
}

impl From<Unread> for Error {
    fn from(unread: Unread) -> Self {
        Self::Unread {
            line: unread.line,
            why: unread.why,
        }
    }
}
