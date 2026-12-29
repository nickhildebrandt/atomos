// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `mutter`: `src/backends/meta-monitor-config-manager.c`,
//! `src/backends/meta-monitor-config-store.c`; read in behaviour and not translated, a set's
//! layout laid out as the configuration shown.
//!
//! The configuration a set is shown in: its layout laid out, each monitor
//! shown with its mode, rotation, scale and logical area, and the primary
//! among them -- what the compositor applies in one atomic commit and what
//! the Displays page shows (decision 0341).
//!
//! [`configure`] lays a layout out: the arrangement at the monitors'
//! scales; the primary the layout names where it is shown, the built-in
//! panel otherwise, and where there is none the first monitor shown in the
//! order of who they are -- by maker, product and serial, twins in their
//! connectors' natural order --, so that the same twin is primary
//! whichever connectors the dock numbers them on.
//!
//! [`requested`] is the other way: a configuration a person asks for on the
//! Displays page, as Mutter's `ApplyMonitorsConfig` takes it -- each
//! monitor's mode, rotation, scale and logical area, and the primary --
//! checked whole and made into the person's [`Layout`] of the set. A
//! configuration with a mode the monitor does not offer, a scale its mode
//! does not allow, an area not of the size the mode and scale make, a gap
//! or an overlap is refused before anything is changed, with why.

use atomos_display_scale::Scale;

use crate::arrangement::{Rectangle, Unarranged, arrange};
use crate::layout::{Facts, Layout, Mode, Rotation, Shown};
use crate::offered_scales;
use crate::set::Set;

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
/// Its monitors are listed by their places in the set, whatever order a
/// layout arranged them in: a layout's order is its arrangement's steps --
/// each monitor placed beside one placed before it, a layout asked for by
/// hand laid out from its primary -- and shows nothing. So two
/// configurations that show the same are equal. [`configure`] alone makes
/// one.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Configuration {
    outputs: Vec<Output>,
    primary: usize,
}

impl Configuration {
    /// `outputs`, listed by their monitors' places in the set, with the one
    /// of the monitor at `primary` in the set primary; none where that
    /// monitor is not among them.
    fn of(mut outputs: Vec<Output>, primary: usize) -> Option<Self> {
        outputs.sort_by_key(|output| output.monitor);
        let primary = outputs
            .iter()
            .position(|output| output.monitor == primary)?;
        Some(Self { outputs, primary })
    }

    /// The monitors shown, by their places in the set.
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

/// The configuration `layout` shows `set` in, for monitors of `facts` in
/// the set's order: each monitor at its mode, rotation and scale, the
/// arrangement laid out at those scales, and the primary the layout names,
/// the built-in panel where it names none, the first monitor shown in the
/// order of who they are ([`Set::natural_order`]) where there is no panel;
/// none where the layout shows a monitor `set` or `facts` does not hold.
#[must_use]
pub fn configure(set: &Set, layout: &Layout, facts: &[Facts]) -> Option<Configuration> {
    let mut sizes = Vec::with_capacity(layout.shown().len());
    for shown in layout.shown() {
        facts.get(shown.monitor)?;
        set.keys().get(shown.monitor)?;
        sizes.push(shown.logical()?);
    }
    let areas = layout.arrangement().lay_out(&sizes)?;
    let outputs: Vec<Output> = layout
        .shown()
        .iter()
        .zip(areas)
        .map(|(shown, area)| Output {
            monitor: shown.monitor,
            mode: shown.mode,
            rotation: shown.rotation,
            scale: shown.scale,
            area,
        })
        .collect();
    // The monitors shown in the order of who they are, where no one chose
    // the primary: never the layout's order, which would make the first
    // twin of one arrangement primary and of another the other.
    let shown: Vec<usize> = set
        .natural_order()
        .into_iter()
        .filter(|&place| outputs.iter().any(|output| output.monitor == place))
        .collect();
    let built_in: Vec<bool> = shown
        .iter()
        .map(|&place| facts.get(place).is_some_and(|found| found.built_in))
        .collect();
    let primary = layout
        .primary()
        .filter(|monitor| shown.contains(monitor))
        .or_else(|| crate::primary(&built_in).and_then(|at| shown.get(at).copied()))?;
    Configuration::of(outputs, primary)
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

/// `outputs` and the primary, the monitor at `primary` in the set -- not a
/// place among the outputs --, asked for `set` of monitors of `facts`,
/// checked whole and made into the layout a confirmation keeps as the
/// person's: each monitor's mode, rotation and scale, the arrangement found
/// from the areas, arranged from the primary, and the primary.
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
) -> Result<Layout, Refused> {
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
        if output.mode.is_nought() || !found.offers(output.mode) {
            return Err(Refused::Mode {
                monitor,
                mode: output.mode,
            });
        }
        let size = output.mode.turned(output.rotation);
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
            scale: outputs[place].scale,
        })
        .collect();
    // Every check `Layout::of` and `Layout::with_primary` make was made
    // above: one place in the arrangement for each output, no monitor
    // twice, no mode of nought, each scale one its mode allows, the primary
    // shown.
    Ok(Layout::arranged(shown, arrangement, Some(primary)))
}
