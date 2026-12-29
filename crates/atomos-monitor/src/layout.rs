// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `mutter`: `src/backends/meta-monitor-config-manager.c`,
//! `src/backends/meta-monitor-config-store.c`, `src/backends/meta-monitor-manager.c`; `kwin`:
//! `src/outputconfigurationstore.cpp`; read in behaviour and not translated, every set's layout
//! remembered as the machine's own and chosen in one order of fallbacks.
//!
//! The machine's part of a set's configuration, remembered per set
//! (decisions 0294 point 5 and 0341).
//!
//! What the hardware changes only by blanking -- which monitors are shown,
//! each one's mode -- and where the monitors stand -- their arrangement and
//! rotation, a fact of the desk -- are the machine's, alike for every
//! person, so that a switch of person never sets a mode. A [`Layout`] holds
//! them for one [`Set`]; [`Layouts`] holds one for every set the machine
//! was arranged for by hand, the most recently used first, and is the file
//! [`read`] reads and [`Layouts::write`] writes.
//!
//! [`Layouts::choose`] answers the layout a set is shown in, in the order a
//! refusal falls back through:
//!
//! 1. the layout remembered for the set's monitors: on these connectors
//!    ([`Source::Remembered`]), or on others -- a dock on another port, or
//!    numbering its connectors anew ([`Source::Renumbered`],
//!    [`crate::set::correspondence`]). The same monitors are one desk
//!    whatever their connectors, with one layout, the newer replacing the
//!    older;
//! 2. what is left of a larger set's layout, its other monitors taken away,
//!    where that is still one piece ([`Source::Reduced`]): the desk with
//!    the lid closed, one monitor of three unplugged;
//! 3. the layout no one made ([`Source::Automatic`]): every monitor with a
//!    mode shown, the built-in panel first and the others to its right in
//!    their connectors' order, as Mutter's linear configuration lays them
//!    -- each in the mode and rotation it was last shown in, in any set,
//!    where it still offers that mode, and in the one
//!    [`crate::choose_mode`] chooses otherwise: a monitor joining a new set
//!    keeps what it was set to (Mutter's scale and mode jump, issues 347
//!    and 2589, came from keeping them only per set).
//!
//! A remembered mode a monitor no longer offers -- the dock's link carries
//! less than the cable did -- is replaced by the one chosen for it, and
//! said ([`Adjusted`]). A layout the kernel refused is passed to the next
//! call as refused, and the next in the order is answered.

use crate::arrangement::{Alignment, Arrangement, Attachment, Side, Unarranged};
use crate::file::{self, Line, Unread};
use crate::set::{Key, Set, correspondence, natural};
use crate::{Candidate, choose_mode, edid};

/// The most sets the machine's layouts remember; the least recently used
/// goes first. Mutter keeps every set for ever: a machine that met a
/// hundred projectors keeps a hundred configurations it will not need.
pub const MOST_SETS: usize = 64;

/// A monitor's rotation, counter-clockwise, as `wl_output.transform` says
/// it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Rotation {
    /// Upright.
    #[default]
    Normal,
    /// A quarter turn.
    Rotated90,
    /// Upside down.
    Rotated180,
    /// Three quarters of a turn.
    Rotated270,
}

impl Rotation {
    /// Every rotation.
    pub const ALL: [Self; 4] = [
        Self::Normal,
        Self::Rotated90,
        Self::Rotated180,
        Self::Rotated270,
    ];

    /// The word it is written with in the machine's layouts.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::Rotated90 => "rotated-90",
            Self::Rotated180 => "rotated-180",
            Self::Rotated270 => "rotated-270",
        }
    }

    /// The size a picture of `size` takes once turned so.
    #[must_use]
    pub const fn turned(self, size: (u32, u32)) -> (u32, u32) {
        match self {
            Self::Normal | Self::Rotated180 => size,
            Self::Rotated90 | Self::Rotated270 => (size.1, size.0),
        }
    }
}

/// A mode: its pixels across and down, its refresh rate, and whether a
/// frame is two interlaced fields -- a television's 1080i, which some
/// offer alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Mode {
    /// The pixels across.
    pub width: u16,
    /// The pixels down.
    pub height: u16,
    /// The refresh rate, in millihertz.
    pub refresh_millihertz: u32,
    /// Whether it is interlaced.
    pub interlaced: bool,
}

impl Mode {
    /// The mode a candidate is.
    #[must_use]
    pub const fn of(candidate: &Candidate) -> Self {
        Self {
            width: candidate.size.0,
            height: candidate.size.1,
            refresh_millihertz: candidate.refresh_millihertz,
            interlaced: candidate.interlaced,
        }
    }

    /// Whether `candidate` is this mode: its size, its refresh rate and its
    /// scan.
    pub(crate) fn is(self, candidate: &Candidate) -> bool {
        Self::of(candidate) == self
    }

    /// The word its scan is written with in the machine's layouts.
    const fn scan(self) -> &'static str {
        if self.interlaced {
            "interlaced"
        } else {
            "progressive"
        }
    }

    /// Whether it is of nought pixels or nought hertz, which no layout
    /// shows.
    const fn is_nought(self) -> bool {
        self.width == 0 || self.height == 0 || self.refresh_millihertz == 0
    }
}

impl std::fmt::Display for Mode {
    /// `2560x1440 at 59.951 Hz`, `1920x1080 interlaced at 60 Hz`.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (hertz, thousandths) = (
            self.refresh_millihertz / 1000,
            self.refresh_millihertz % 1000,
        );
        write!(formatter, "{}x{}", self.width, self.height)?;
        if self.interlaced {
            formatter.write_str(" interlaced")?;
        }
        write!(formatter, " at {hertz}")?;
        if thousandths != 0 {
            let digits = format!("{thousandths:03}");
            write!(formatter, ".{}", digits.trim_end_matches('0'))?;
        }
        formatter.write_str(" Hz")
    }
}

/// A monitor shown, as the machine shows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Shown {
    /// The monitor, by its place in its set.
    pub monitor: usize,
    /// Its mode.
    pub mode: Mode,
    /// Its rotation.
    pub rotation: Rotation,
}

/// What the machine shows of a set: the monitors shown, each with its mode
/// and rotation, and their arrangement in the same order; a monitor of the
/// set that is not among them is off.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Layout {
    shown: Vec<Shown>,
    arrangement: Arrangement,
}

/// Why a layout or the machine's layouts were refused.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A line that does not read.
    #[error("line {line} of the machine's monitor layouts: {why}")]
    Unread {
        /// The line's number, from 1.
        line: usize,
        /// What is wrong with it.
        why: &'static str,
    },
    /// A set's monitors out of their order, or one twice.
    #[error("the monitors of the set at line {0} are out of their order or one is named twice")]
    Unordered(usize),
    /// A layout names a monitor its set does not have.
    #[error("a layout of {set} shows monitor {monitor}, which the set does not have")]
    Unknown {
        /// The set.
        set: Set,
        /// The monitor's place.
        monitor: usize,
    },
    /// A layout shows a monitor twice.
    #[error("a layout shows monitor {0} twice")]
    Twice(usize),
    /// A layout's arrangement places another number of monitors than it
    /// shows.
    #[error("a layout shows {shown} monitors and arranges {arranged}")]
    Unmatched {
        /// How many it shows.
        shown: usize,
        /// How many its arrangement places.
        arranged: usize,
    },
    /// A mode of nought pixels or nought hertz.
    #[error("a layout shows monitor {0} in a mode of nought")]
    Nought(usize),
    /// A set remembered twice.
    #[error("the layouts remember {0} twice")]
    Repeated(Set),
    /// More sets than [`MOST_SETS`].
    #[error("the layouts remember {0} sets, more than {MOST_SETS}")]
    Many(usize),
    /// The arrangement does not hold.
    #[error(transparent)]
    Unarranged(#[from] Unarranged),
}

impl Layout {
    /// The layout that shows `shown`, arranged by `arrangement` in the same
    /// order.
    ///
    /// # Errors
    ///
    /// [`Error::Unmatched`] where the arrangement places another number of
    /// monitors, [`Error::Twice`] for a monitor shown twice,
    /// [`Error::Nought`] for a mode of nought.
    pub fn of(shown: Vec<Shown>, arrangement: Arrangement) -> Result<Self, Error> {
        if shown.len() != arrangement.len() {
            return Err(Error::Unmatched {
                shown: shown.len(),
                arranged: arrangement.len(),
            });
        }
        for (place, one) in shown.iter().enumerate() {
            if shown[..place]
                .iter()
                .any(|other| other.monitor == one.monitor)
            {
                return Err(Error::Twice(one.monitor));
            }
            if one.mode.is_nought() {
                return Err(Error::Nought(one.monitor));
            }
        }
        Ok(Self { shown, arrangement })
    }

    /// The layout that shows `shown`, arranged by `arrangement`, which its
    /// caller has held to every rule [`Layout::of`] checks.
    pub(crate) const fn arranged(shown: Vec<Shown>, arrangement: Arrangement) -> Self {
        Self { shown, arrangement }
    }

    /// The monitors shown, in the arrangement's order.
    #[must_use]
    pub fn shown(&self) -> &[Shown] {
        &self.shown
    }

    /// Their arrangement.
    #[must_use]
    pub const fn arrangement(&self) -> &Arrangement {
        &self.arrangement
    }

    /// The layout no one made for monitors of `facts`, in their set's
    /// order: every monitor with a mode shown, the built-in panel first and
    /// the others to its right in their connectors' natural order -- each in
    /// the mode and rotation `known` gives for it where its monitor offers
    /// that mode, in the one chosen for it and upright otherwise. None
    /// where no monitor has a mode.
    #[must_use]
    pub fn automatic(facts: &[Facts], known: &[Option<(Mode, Rotation)>]) -> Option<Self> {
        let mut order: Vec<usize> = (0..facts.len())
            .filter(|&place| !facts[place].modes.is_empty())
            .collect();
        order.sort_by_key(|&place| {
            let found = &facts[place];
            (!found.built_in, crate::set::natural(Some(&found.connector)))
        });
        let shown: Vec<Shown> = order
            .into_iter()
            .take(crate::arrangement::MOST_MONITORS)
            .filter_map(|place| {
                let found = &facts[place];
                let kept = known
                    .get(place)
                    .copied()
                    .flatten()
                    .filter(|(mode, _)| found.modes.iter().any(|candidate| mode.is(candidate)));
                let (mode, rotation) = match kept {
                    Some(kept) => kept,
                    None => (found.chosen()?, Rotation::Normal),
                };
                Some(Shown {
                    monitor: place,
                    mode,
                    rotation,
                })
            })
            .collect();
        if shown.is_empty() {
            return None;
        }
        let arrangement = Arrangement::in_a_row(shown.len());
        Some(Self { shown, arrangement })
    }

    /// The layout with its monitors renamed by `places`: the monitor at
    /// place `p` of its set becomes the one at `places[p]`.
    fn renumbered(&self, places: &[usize]) -> Self {
        Self {
            shown: self
                .shown
                .iter()
                .map(|shown| Shown {
                    monitor: places.get(shown.monitor).copied().unwrap_or(shown.monitor),
                    ..*shown
                })
                .collect(),
            arrangement: self.arrangement.clone(),
        }
    }

    /// The layout held to what the monitors of `facts` offer now: a mode
    /// one no longer offers replaced by the one chosen for it, and said.
    /// None where a monitor shown is not in `facts` or offers no mode.
    fn fitted(&self, set: &Set, facts: &[Facts]) -> Option<(Self, Vec<Adjusted>)> {
        let mut adjusted = Vec::new();
        let mut shown = Vec::with_capacity(self.shown.len());
        for one in &self.shown {
            let found = facts.get(one.monitor)?;
            if found.modes.iter().any(|candidate| one.mode.is(candidate)) {
                shown.push(*one);
                continue;
            }
            let chosen = found.chosen()?;
            adjusted.push(Adjusted {
                monitor: set.keys().get(one.monitor)?.clone(),
                remembered: one.mode,
                shown: chosen,
            });
            shown.push(Shown {
                mode: chosen,
                ..*one
            });
        }
        Some((
            Self {
                shown,
                arrangement: self.arrangement.clone(),
            },
            adjusted,
        ))
    }
}

/// What the compositor knows of a connected monitor, beside its key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Facts {
    /// Its connector's name.
    pub connector: String,
    /// Whether it is the machine's own panel.
    pub built_in: bool,
    /// Its modes, in the kernel's order.
    pub modes: Vec<Candidate>,
    /// The timing its EDID prefers.
    pub preferred: Option<edid::Timing>,
    /// Its size in millimetres, where it can be trusted.
    pub size_millimetres: Option<(u32, u32)>,
}

impl Facts {
    /// The mode [`choose_mode`] chooses of its modes; none where it has
    /// none, or the one chosen is of nought, which no layout may show.
    fn chosen(&self) -> Option<Mode> {
        let mode = Mode::of(
            self.modes
                .get(choose_mode(&self.modes, self.preferred.as_ref())?)?,
        );
        (!mode.is_nought()).then_some(mode)
    }
}

/// A remembered mode a monitor no longer offers, and the one shown in its
/// place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Adjusted {
    /// The monitor.
    pub monitor: Key,
    /// The mode remembered.
    pub remembered: Mode,
    /// The mode shown instead.
    pub shown: Mode,
}

impl Adjusted {
    /// The sentence the journal is given.
    #[must_use]
    pub fn said(&self) -> String {
        format!(
            "{} no longer offers {}, remembered for it; {} is shown instead",
            self.monitor, self.remembered, self.shown
        )
    }
}

/// Where a layout chosen comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// The set's own, remembered.
    Remembered,
    /// The same monitors', remembered under other connectors.
    Renumbered,
    /// What is left of a larger set's, its other monitors taken away.
    Reduced,
    /// The layout no one made.
    Automatic,
}

impl Source {
    /// The sentence the journal is given for a layout of `set` from here.
    #[must_use]
    pub fn said(self, set: &Set) -> String {
        match self {
            Self::Remembered => format!("{set} is shown as it was arranged"),
            Self::Renumbered => {
                format!("{set} is shown as it was arranged on other connectors")
            }
            Self::Reduced => {
                format!("{set} is shown as its monitors stood in a larger set arranged before")
            }
            Self::Automatic => format!("{set} was never arranged; its monitors stand in a row"),
        }
    }
}

/// A layout chosen for a set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chosen {
    /// The layout.
    pub layout: Layout,
    /// Where it comes from.
    pub source: Source,
    /// The modes it changed from what was remembered.
    pub adjusted: Vec<Adjusted>,
}

/// One set's layout, remembered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Remembered {
    /// The set.
    pub set: Set,
    /// Its layout.
    pub layout: Layout,
}

impl Remembered {
    /// Its layout with only the monitors of `smaller` -- a set of fewer
    /// monitors, all of them this one's, on these connectors or others --
    /// each where it stood, at scale 1, arranged again; none where `smaller`
    /// is no such set, none of its monitors was shown, or what is left is
    /// not one piece. A closed lid takes the panel out of the set of the
    /// desk (`KWin`'s lid-closed configuration, made the same way), a
    /// monitor unplugged of three leaves the other two where they stood,
    /// and either of them with the dock on another port is the same desk
    /// (decision 0341 point 2).
    fn reduced_to(&self, smaller: &Set, facts: &[Facts]) -> Option<Layout> {
        if smaller.len() >= self.set.len() {
            return None;
        }
        // Where each monitor of this set is in `smaller`: where `smaller`
        // holds as many monitors of its make as this set, the one at the
        // same place in their connectors' natural order -- itself on the
        // same connectors, its twin's renumbering on others, as
        // `correspondence` matches a whole set --; else the same key, or
        // the twin left on the same connector, which no longer needs it to
        // be told apart.
        let alike = |set: &Set, monitor: &Key| -> Vec<usize> {
            let mut places: Vec<usize> = (0..set.len())
                .filter(|&place| set.keys()[place].monitor() == *monitor)
                .collect();
            places.sort_by_key(|&place| natural(set.keys()[place].connector()));
            places
        };
        let places: Vec<Option<usize>> = self
            .set
            .keys()
            .iter()
            .enumerate()
            .map(|(place, key)| {
                let monitor = key.monitor();
                let (was, now) = (alike(&self.set, &monitor), alike(smaller, &monitor));
                if was.len() == now.len() {
                    return was
                        .iter()
                        .position(|&at| at == place)
                        .and_then(|rank| now.get(rank).copied());
                }
                smaller.position(key).or_else(|| {
                    smaller.keys().iter().enumerate().position(|(place, now)| {
                        now.connector().is_none()
                            && now.monitor() == key.monitor()
                            && key.connector().is_some_and(|connector| {
                                facts
                                    .get(place)
                                    .is_some_and(|found| found.connector == connector)
                            })
                    })
                })
            })
            .collect();
        let mut found: Vec<usize> = places.iter().flatten().copied().collect();
        found.sort_unstable();
        found.dedup();
        if found.len() != smaller.len() {
            return None;
        }
        let sizes: Vec<(u32, u32)> = self
            .layout
            .shown
            .iter()
            .map(|shown| {
                shown
                    .rotation
                    .turned((u32::from(shown.mode.width), u32::from(shown.mode.height)))
            })
            .collect();
        let areas = self.layout.arrangement.lay_out(&sizes)?;
        let (kept, kept_areas): (Vec<Shown>, Vec<_>) = self
            .layout
            .shown
            .iter()
            .zip(areas)
            .filter_map(|(shown, area)| {
                let monitor = (*places.get(shown.monitor)?)?;
                Some((Shown { monitor, ..*shown }, area))
            })
            .unzip();
        let (order, arrangement) = crate::arrangement::arrange(&kept_areas, 0).ok()?;
        let shown = order.into_iter().map(|place| kept[place]).collect();
        Some(Layout { shown, arrangement })
    }
}

/// The machine's layouts: one for every set it was arranged for, the most
/// recently used first, at most [`MOST_SETS`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Layouts {
    remembered: Vec<Remembered>,
}

impl Layouts {
    /// The layouts remembered, the most recently used first.
    #[must_use]
    pub fn remembered(&self) -> &[Remembered] {
        &self.remembered
    }

    /// Remembers `layout` for `set`, as the most recently used: in place of
    /// the one remembered for its monitors, on these connectors or others --
    /// one desk, one layout --, the least recently used of others let go
    /// past [`MOST_SETS`]. Nothing where the layout shows a monitor the set
    /// does not have, which the file could not be read back with.
    pub fn remember(&mut self, set: Set, layout: Layout) {
        if layout.shown.iter().any(|shown| shown.monitor >= set.len()) {
            return;
        }
        self.remembered
            .retain(|remembered| correspondence(&remembered.set, &set).is_none());
        self.remembered.insert(0, Remembered { set, layout });
        self.remembered.truncate(MOST_SETS);
    }

    /// `set` shown: the layout remembered for its monitors, on these
    /// connectors or others, becomes the most recently used, so that the
    /// sets a machine is used in are the last let go, however long ago
    /// they were arranged.
    pub fn used(&mut self, set: &Set) {
        let at = self
            .remembered
            .iter()
            .position(|remembered| correspondence(&remembered.set, set).is_some());
        crate::to_front(&mut self.remembered, at);
    }

    /// Whether the machine knows `set`, of monitors of `facts` in its order:
    /// a layout is remembered for its monitors, on these connectors or
    /// others, or a larger set remembered reduces to it -- what the
    /// settling waits the short quiet for.
    #[must_use]
    pub fn knows(&self, set: &Set, facts: &[Facts]) -> bool {
        self.remembered.iter().any(|remembered| {
            correspondence(&remembered.set, set).is_some()
                || remembered.reduced_to(set, facts).is_some()
        })
    }

    /// The layout `set` is shown in, for monitors of `facts` in the set's
    /// order, passing over each layout of `refused`: the one remembered for
    /// its monitors -- on these connectors, or others --, else what is left
    /// of a larger set's where that is still one piece, else the automatic
    /// one. None where every one of them was refused or no monitor has a
    /// mode.
    #[must_use]
    pub fn choose(&self, set: &Set, facts: &[Facts], refused: &[Layout]) -> Option<Chosen> {
        let remembered = self.remembered.iter().find_map(|remembered| {
            let places = correspondence(&remembered.set, set)?;
            Some(if &remembered.set == set {
                (remembered.layout.clone(), Source::Remembered)
            } else {
                (remembered.layout.renumbered(&places), Source::Renumbered)
            })
        });
        let reduced = self
            .remembered
            .iter()
            .find_map(|remembered| remembered.reduced_to(set, facts))
            .map(|layout| (layout, Source::Reduced));
        let candidates = remembered
            .into_iter()
            .chain(reduced)
            .filter_map(|(layout, source)| {
                let (layout, adjusted) = layout.fitted(set, facts)?;
                Some(Chosen {
                    layout,
                    source,
                    adjusted,
                })
            });
        // Each monitor as it was last shown, then -- a refusal of that
        // too -- each in its own mode, upright.
        let known: Vec<Option<(Mode, Rotation)>> =
            set.keys().iter().map(|key| self.last_shown(key)).collect();
        let automatic = [known.as_slice(), &[]]
            .into_iter()
            .filter_map(|known| Layout::automatic(facts, known))
            .map(|layout| Chosen {
                layout,
                source: Source::Automatic,
                adjusted: Vec::new(),
            });
        candidates
            .chain(automatic)
            .find(|chosen| !refused.contains(&chosen.layout))
    }

    /// The mode and rotation the monitor of `key` was last shown in, in any
    /// set: what a monitor keeps when it joins a set no one has arranged,
    /// so that a new set takes no monitor back to its defaults.
    fn last_shown(&self, key: &Key) -> Option<(Mode, Rotation)> {
        let monitor = key.monitor();
        self.remembered.iter().find_map(|remembered| {
            remembered.layout.shown.iter().find_map(|shown| {
                let was = remembered.set.keys().get(shown.monitor)?;
                (was.monitor() == monitor).then_some((shown.mode, shown.rotation))
            })
        })
    }

    /// The layouts written, as [`read`] reads them: for each set, the
    /// most recently used first, a line `set`, a line `monitor` for each
    /// of its monitors in their order -- maker, product, serial,
    /// connector --, and a line `shown` for each monitor shown in its
    /// layout's order -- its place, its mode's width, height, refresh in
    /// millihertz and scan, `progressive` or `interlaced`, its rotation,
    /// and where it stands: `origin`, or a
    /// side, the anchor's place and an alignment, an offset's two numbers
    /// after it.
    #[must_use]
    pub fn write(&self) -> Vec<u8> {
        let mut written = String::new();
        for remembered in &self.remembered {
            file::write_line(&mut written, &["set"]);
            for key in remembered.set.keys() {
                let [manufacturer, product, serial, connector] = file::key_fields(key);
                file::write_line(
                    &mut written,
                    &["monitor", &manufacturer, &product, &serial, &connector],
                );
            }
            let layout = &remembered.layout;
            for (shown, attachment) in layout.shown.iter().zip(layout.arrangement.attachments()) {
                let mut fields = vec![
                    String::from("shown"),
                    shown.monitor.to_string(),
                    shown.mode.width.to_string(),
                    shown.mode.height.to_string(),
                    shown.mode.refresh_millihertz.to_string(),
                    String::from(shown.mode.scan()),
                    String::from(shown.rotation.word()),
                ];
                match *attachment {
                    Attachment::Origin => fields.push(String::from("origin")),
                    Attachment::Beside {
                        anchor,
                        side,
                        alignment,
                    } => {
                        fields.extend([
                            String::from(side.word()),
                            anchor.to_string(),
                            String::from(alignment.word()),
                        ]);
                        if let Alignment::Offset { along, of } = alignment {
                            fields.extend([along.to_string(), of.to_string()]);
                        }
                    }
                }
                let fields: Vec<&str> = fields.iter().map(String::as_str).collect();
                file::write_line(&mut written, &fields);
            }
        }
        written.into_bytes()
    }
}

/// The machine's layouts `bytes` hold, as [`Layouts::write`] writes them.
///
/// # Errors
///
/// [`Error`]: a line that does not read, in its place or of its form; a
/// set out of its order; a layout out of its rules or naming a monitor its
/// set does not have; a set remembered twice; or more than [`MOST_SETS`].
pub fn read(bytes: &[u8]) -> Result<Layouts, Error> {
    let mut remembered: Vec<Remembered> = Vec::new();
    let mut lines = file::lines(bytes)?.into_iter().peekable();
    while let Some(line) = lines.next() {
        if line.fields != ["set"] {
            return Err(line.unread("a line where a set begins").into());
        }
        let mut keys = Vec::new();
        while let Some(line) = lines.next_if(|line| line.fields.first() == Some(&"monitor")) {
            line.after_its_word(4)?;
            keys.push(line.key(1)?);
        }
        let mut shown = Vec::new();
        let mut attachments = Vec::new();
        while let Some(line) = lines.next_if(|line| line.fields.first() == Some(&"shown")) {
            let (one, attachment) = shown_of(&line)?;
            shown.push(one);
            attachments.push(attachment);
        }
        let set = Set::in_order(keys).ok_or(Error::Unordered(line.number))?;
        let layout = Layout::of(shown, Arrangement::of(attachments)?)?;
        if let Some(shown) = layout.shown.iter().find(|shown| shown.monitor >= set.len()) {
            return Err(Error::Unknown {
                set,
                monitor: shown.monitor,
            });
        }
        if remembered.iter().any(|other| other.set == set) {
            return Err(Error::Repeated(set));
        }
        remembered.push(Remembered { set, layout });
        if remembered.len() > MOST_SETS {
            return Err(Error::Many(remembered.len()));
        }
    }
    Ok(Layouts { remembered })
}

/// The monitor a line `shown` shows, and where it stands.
fn shown_of(line: &Line<'_>) -> Result<(Shown, Attachment), Unread> {
    let word = |place: usize| line.fields.get(place).copied().unwrap_or_default();
    let shown = Shown {
        monitor: line.number(1)?,
        mode: Mode {
            width: line.number(2)?,
            height: line.number(3)?,
            refresh_millihertz: line.number(4)?,
            interlaced: match word(5) {
                "progressive" => false,
                "interlaced" => true,
                _ => return Err(line.unread("no scan of that word")),
            },
        },
        rotation: Rotation::ALL
            .into_iter()
            .find(|rotation| rotation.word() == word(6))
            .ok_or_else(|| line.unread("no rotation of that word"))?,
    };
    if word(7) == "origin" {
        line.after_its_word(7)?;
        return Ok((shown, Attachment::Origin));
    }
    let side = Side::ALL
        .into_iter()
        .find(|side| side.word() == word(7))
        .ok_or_else(|| line.unread("no side or origin of that word"))?;
    let alignment = match word(9) {
        "start" => Alignment::Start,
        "centre" => Alignment::Centre,
        "end" => Alignment::End,
        "offset" => Alignment::Offset {
            along: line.number(10)?,
            of: line.number(11)?,
        },
        _ => return Err(line.unread("no alignment of that word")),
    };
    let fields = if matches!(alignment, Alignment::Offset { .. }) {
        11
    } else {
        9
    };
    line.after_its_word(fields)?;
    Ok((
        shown,
        Attachment::Beside {
            anchor: line.number(8)?,
            side,
            alignment,
        },
    ))
}

impl From<Unread> for Error {
    fn from(unread: Unread) -> Self {
        Self::Unread {
            line: unread.line,
            why: unread.why,
        }
    }
}
