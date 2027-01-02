// SPDX-License-Identifier: Apache-2.0

//! The network plan's bus layout (decision 0314 section 7, roadmap M14.52
//! part 2): how an administrator draws a network -- each site a cluster,
//! each network a bus labelled with its name, VLAN and prefixes, the
//! routers as bars the buses end on, every machine in a box on a stub.
//!
//! - **Buses in the order that costs least.** A site's provider lines come
//!   first, for their lines rise to the Internet above; its own networks
//!   follow in the order that makes its machines' lines pass the fewest
//!   buses and its bars' columns the fewest gaps (the module `order`):
//!   every order tried up to eight networks, a deterministic local search
//!   beyond.
//! - **Routers as bars.** A site's two routers that join the most of its
//!   networks -- those on a network between sites first, for only a bar's
//!   stub leaves the site -- are bars at its left and right, each spanning
//!   the buses it joins; a bus a bar does not join ends short of it. A site
//!   may have none, one or two; a further router is a box like any machine
//!   -- but not on a network between sites: only a bar's stub leaves the
//!   site, so at most two routers of a site are on networks between sites
//!   (decided by the coordinator, 2026-12-29), and a plan with any other
//!   machine on such a network is refused naming the machine, the network
//!   and the site ([`Undrawable::Unreached`]).
//! - **Machines on stubs.** A machine on one network stands on its bus: in
//!   the row below it first, then in the row above, then in rows on wraps
//!   of the bus, each read left to right. A machine on two networks next to
//!   each other stands between them, in a row below the first that wraps
//!   like any other, its line down ending on the second bus's rise; on
//!   more, or on networks apart, it hangs from the topmost of its buses in
//!   such a row and sends a line down to each other bus, by a lane of its
//!   own at the right of the rows, jumping the buses between -- never
//!   silently on one bus alone.
//! - **Between the sites.** The provider lines rise to the Internet, the
//!   sites' clusters side by side where they fit the width and in rows
//!   where they do not, each line in a track of its own; a network between
//!   sites is a dashed bus in the channel below the topmost of its routers'
//!   sites, their stubs down or up to it -- or along a riser at the left
//!   to sites further down --, labelled where no line crosses it; where
//!   the rows leave a label no such place, every site and row ends short
//!   by the widest label's room.
//! - **Crossings chosen.** Only lines that leave a bus's own row cross
//!   anything -- a line up to the Internet, a machine's line down to a
//!   further bus, a stub to a network between sites -- and each of them
//!   jumps what it crosses; a bus never jumps. The plan of two routers both
//!   on two provider lines and a site link holds K3,3, so one such crossing
//!   is the least any drawing of it has.
//! - **Aggregated.** With [`Options::aggregate`], the machines of a site on
//!   the same networks with the same role and meanings are one box,
//!   `ws01\u{2013}ws12 (12)`; the role is part of the key, so the backup hub
//!   stands apart from the Management Plane's machines. A router is never
//!   aggregated.
//!
//! What it lays out is a [`Drawing`], which its caller holds to the check
//! ([`Drawing::check`]) before anything is written.

mod figure;
mod order;
mod plan;
mod site;

use crate::drawing::{Drawing, Duplicate, ElementId, NoId};
use crate::geometry::Length;
use crate::text::Unmeasurable;

pub use plan::{Inconsistent, LONGEST_NAME, Machine, Network, Plan, Reach, Site};

/// How a plan is drawn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Options {
    /// The width the figure may take at most.
    pub bound: Length,
    /// Whether the machines of a site alike in their networks, role and
    /// meanings are drawn as one box.
    pub aggregate: bool,
}

/// What keeps a plan from being drawn.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Undrawable {
    /// A text of the plan's that cannot be measured.
    #[error("a text of the plan cannot be drawn as measured")]
    Unmeasurable(#[from] Unmeasurable),
    /// An id made of a name and a number that is no element's id.
    #[error("an element of the figure cannot be named")]
    Unnamed(#[from] NoId),
    /// An id made twice.
    #[error("an element of the figure is named twice")]
    Duplicate(#[from] Duplicate),
    /// A machine on a network between sites that is not one of its site's
    /// bars, from which alone a stub leaves a site's cluster: at most two
    /// routers of a site are on networks between sites (decided by the
    /// coordinator, 2026-12-29).
    #[error(
        "the machine {machine:?} of the site {site:?} is on the network between sites \
         {network:?} but is not one of its site's two routers drawn as bars, from which alone a \
         line leaves the site: at most two routers of a site are on networks between sites"
    )]
    Unreached {
        /// The machine.
        machine: String,
        /// The network between sites.
        network: String,
        /// The machine's site.
        site: String,
    },
}

/// `id` as an element's id.
fn element(id: &str) -> Result<ElementId, Undrawable> {
    Ok(ElementId::new(id)?)
}

/// `plan` laid out as the figure `figure`, which the page's element
/// `caption` names, by `options`.
///
/// # Errors
///
/// [`Undrawable`] where a text cannot be measured or a machine on a network
/// between sites is not one of its site's bars.
pub fn layout(
    plan: &Plan,
    figure: ElementId,
    caption: ElementId,
    options: &Options,
) -> Result<Drawing, Undrawable> {
    figure::layout(plan, Drawing::new(figure, caption, options.bound), *options)
}
