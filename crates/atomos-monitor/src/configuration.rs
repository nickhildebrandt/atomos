// SPDX-License-Identifier: GPL-3.0-or-later

//! The configuration a set is shown in: the machine's layout and a person's
//! preferences joined, each monitor shown with its mode, rotation, scale and
//! logical area, and the primary among them -- what the compositor applies
//! in one atomic commit and what the Displays page shows (decision 0341).
//!
//! [`configure`] joins them: each monitor at the scale its person set for
//! it where its mode allows that scale, at the one
//! [`crate::choose_scale`] chooses otherwise; the arrangement laid out at
//! those scales; the monitors shown in the order of who they are, whatever
//! order the layout arranged them in; the primary the person chose for the
//! set where it is shown, the built-in panel otherwise, the first monitor
//! shown, in that order, where there is none.
//!
//! [`requested`] is the other way: a configuration a person asks for on the
//! Displays page, as Mutter's `ApplyMonitorsConfig` takes it -- each
//! monitor's mode, rotation, scale and logical area, and the primary --
//! checked whole and parted into the machine's [`Layout`] and the person's
//! scales and primary. A configuration with a mode the monitor does not
//! offer, a scale its mode does not allow, an area not of the size the mode
//! and scale make, a gap or an overlap is refused before anything is
//! changed, with why.

use atomos_display_scale::Scale;

use crate::arrangement::{Rectangle, Unarranged, arrange};
use crate::layout::{Facts, Layout, Layouts, Mode, Rotation, Shown};
use crate::preference::Preferences;
use crate::set::Set;
use crate::{choose_scale, offered_scales};

/// A monitor shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Output {
    /// The monitor, by its place in its set.
    pub monitor: usize,
    /// Its mode.
    pub mode: Mode,
    /// Its rotation.
    pub rotation: Rotation,
    /// Its scale.
    pub scale: Scale,
    /// Its area of the logical space.
    pub area: Rectangle,
}

/// A set's configuration: the monitors shown, and the primary one.
///
/// The monitors shown stand in the order of who they are
/// ([`Set::natural_order`]), never in the order a layout arranged them in:
/// the order of a layout's monitors is its arrangement's -- each placed
/// beside one placed before it, a layout asked for by hand laid out from
/// its primary -- and says nothing of what is shown. So two configurations
/// that show the same are equal, the same monitors on other connectors
/// are shown monitor for monitor in the same order, and the primary where
/// no one chose it is the same monitor whichever layout the set is shown
/// in. [`configure`] alone makes one.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Configuration {
    outputs: Vec<Output>,
    primary: usize,
}

impl Configuration {
    /// The monitors shown, in the order of who they are.
    #[must_use]
    pub fn outputs(&self) -> &[Output] {
        &self.outputs
    }

    /// The primary monitor, by its place among [`Configuration::outputs`].
    #[must_use]
    pub const fn primary(&self) -> usize {
        self.primary
    }
}

/// The size a monitor shown in `mode` turned by `rotation` shows, in
/// pixels.
fn turned(mode: Mode, rotation: Rotation) -> (u32, u32) {
    rotation.turned((u32::from(mode.width), u32::from(mode.height)))
}

/// The configuration `set` is shown in by `layout` and `preferences`, for
/// monitors of `facts` in the set's order; none where the layout shows a
/// monitor `set` or `facts` does not hold.
#[must_use]
pub fn configure(
    set: &Set,
    layout: &Layout,
    preferences: &Preferences,
    facts: &[Facts],
) -> Option<Configuration> {
    let mut scales = Vec::with_capacity(layout.shown().len());
    let mut sizes = Vec::with_capacity(layout.shown().len());
    for shown in layout.shown() {
        let found = facts.get(shown.monitor)?;
        let key = set.keys().get(shown.monitor)?;
        let size = turned(shown.mode, shown.rotation);
        let scale = preferences
            .scale_of(key)
            .filter(|scale| offered_scales(size).contains(scale))
            .unwrap_or_else(|| {
                choose_scale(
                    (shown.mode.width, shown.mode.height),
                    found.size_millimetres,
                    found.built_in,
                )
            });
        sizes.push(scale.logical(size)?);
        scales.push(scale);
    }
    let areas = layout.arrangement().lay_out(&sizes)?;
    let arranged: Vec<Output> = layout
        .shown()
        .iter()
        .zip(scales)
        .zip(areas)
        .map(|((shown, scale), area)| Output {
            monitor: shown.monitor,
            mode: shown.mode,
            rotation: shown.rotation,
            scale,
            area,
        })
        .collect();
    // The arrangement's order left behind: each monitor shown in the order
    // of who they are.
    let outputs: Vec<Output> = set
        .natural_order()
        .into_iter()
        .filter_map(|place| {
            arranged
                .iter()
                .find(|output| output.monitor == place)
                .copied()
        })
        .collect();
    let chosen = preferences
        .primary_of(set)
        .and_then(|monitor| outputs.iter().position(|output| output.monitor == monitor));
    let built_in: Vec<bool> = outputs
        .iter()
        .map(|output| {
            facts
                .get(output.monitor)
                .is_some_and(|found| found.built_in)
        })
        .collect();
    let primary = chosen.or_else(|| crate::primary(&built_in))?;
    Some(Configuration { outputs, primary })
}

/// Why a configuration asked for was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refused {
    /// A monitor the set does not have.
    #[error("monitor {0} is not connected")]
    Unknown(usize),
    /// A monitor asked for twice.
    #[error("monitor {0} is asked for twice")]
    Twice(usize),
    /// A mode the monitor does not offer, or one of nought.
    #[error("monitor {monitor} does not offer {mode}")]
    Mode {
        /// The monitor.
        monitor: usize,
        /// The mode.
        mode: Mode,
    },
    /// A scale the mode does not allow.
    #[error("monitor {monitor} cannot be shown at {scale} in {mode}")]
    Scale {
        /// The monitor.
        monitor: usize,
        /// The scale.
        scale: Scale,
        /// The mode.
        mode: Mode,
    },
    /// An area not of the size the mode and scale make.
    #[error("monitor {0}'s area is not the size its mode and scale make")]
    Size(usize),
    /// A primary that is not shown.
    #[error("the primary monitor {0} is not shown")]
    Primary(usize),
    /// The areas are no arrangement: none, a gap, an overlap.
    #[error(transparent)]
    Unarranged(#[from] Unarranged),
}

/// A configuration a person asked for, parted: the machine's layout, the
/// scale of each monitor shown, by its place in the set, and the primary,
/// by its place in the set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Parted {
    /// The machine's layout.
    pub layout: Layout,
    /// The person's scales, by the monitors' places in the set.
    pub scales: Vec<(usize, Scale)>,
    /// The person's primary, by its place in the set.
    pub primary: usize,
}

impl Parted {
    /// Remembered for `set`: the layout as the machine's, each scale and the
    /// primary as the person's -- what a confirmed change by hand keeps.
    pub fn remember(self, set: &Set, layouts: &mut Layouts, preferences: &mut Preferences) {
        for (place, scale) in self.scales {
            if let Some(key) = set.keys().get(place) {
                preferences.remember_scale(key, scale);
            }
        }
        preferences.remember_primary(set.clone(), self.primary);
        layouts.remember(set.clone(), self.layout);
    }
}

/// `outputs` and the primary, the monitor at `primary` in the set -- not a
/// place among the outputs --, asked for `set` of
/// monitors of `facts`, checked whole and parted into the machine's layout
/// and the person's scales and primary; the layout arranged from the
/// primary.
///
/// # Errors
///
/// [`Refused`]: a monitor not in the set or asked for twice, a mode it does
/// not offer, a scale its mode does not allow, an area not of the size they
/// make, a primary not among the outputs, areas with a gap or an overlap.
pub fn requested(
    set: &Set,
    outputs: &[Output],
    primary: usize,
    facts: &[Facts],
) -> Result<Parted, Refused> {
    for (place, output) in outputs.iter().enumerate() {
        let monitor = output.monitor;
        let found = facts
            .get(monitor)
            .filter(|_| monitor < set.len())
            .ok_or(Refused::Unknown(monitor))?;
        if outputs[..place]
            .iter()
            .any(|other| other.monitor == monitor)
        {
            return Err(Refused::Twice(monitor));
        }
        let mode = output.mode;
        let nought = mode.width == 0 || mode.height == 0 || mode.refresh_millihertz == 0;
        if nought || !found.modes.iter().any(|candidate| mode.is(candidate)) {
            return Err(Refused::Mode {
                monitor,
                mode: output.mode,
            });
        }
        let size = turned(output.mode, output.rotation);
        if !offered_scales(size).contains(&output.scale) {
            return Err(Refused::Scale {
                monitor,
                scale: output.scale,
                mode: output.mode,
            });
        }
        if output.scale.logical(size) != Some((output.area.width, output.area.height)) {
            return Err(Refused::Size(monitor));
        }
    }
    let first = outputs
        .iter()
        .position(|output| output.monitor == primary)
        .ok_or(Refused::Primary(primary))?;
    let areas: Vec<Rectangle> = outputs.iter().map(|output| output.area).collect();
    let (order, arrangement) = arrange(&areas, first)?;
    let shown = order
        .iter()
        .map(|&place| Shown {
            monitor: outputs[place].monitor,
            mode: outputs[place].mode,
            rotation: outputs[place].rotation,
        })
        .collect();
    Ok(Parted {
        // Every check `Layout::of` makes was made above: one place in the
        // arrangement for each output, no monitor twice, no mode of nought.
        layout: Layout::arranged(shown, arrangement),
        scales: order
            .iter()
            .map(|&place| (outputs[place].monitor, outputs[place].scale))
            .collect(),
        primary,
    })
}
