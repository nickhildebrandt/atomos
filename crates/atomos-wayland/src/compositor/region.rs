// SPDX-License-Identifier: Apache-2.0

//! Follows `smithay`: `src/wayland/compositor/handlers.rs`,
//! `src/wayland/compositor/mod.rs`; changed for atomos.
//!
//! `wl_region`: a set of rectangles a client adds and subtracts in order,
//! then hands to a surface as its opaque or its input region. A region is
//! bounded by [`quota::REGION_RECTANGLES`]; a client that adds more is ended
//! with `wl_display.no_memory`, where Smithay grew the list for as long as
//! the client sent. Its rectangles are kept counted against its client's
//! [`quota::RETAINED_BYTES`] ([`crate::retained::Kept`]).
//!
//! A surface takes a region as it stands when it is handed over, and the
//! client may change the region afterwards: Smithay copied it at every
//! `set_opaque_region` and `set_input_region`, and as ported every commit
//! copied the surface's regions again, and the compositor's desktop once
//! more. Here the region is shared -- the object's, each
//! surface state's that took it, each commit's -- and copied only where the
//! client changes it while a surface still holds it, once for that change
//! (copy on write). A request that hands over a region of a thousand
//! rectangles cost the compositor's dispatch 4.8 us of processor time, its
//! copy all but 0.4 us of it; it now costs what one of a single rectangle
//! does, 0.37 us (medians of eight paired rounds, a release build,
//! atomos-build18, 2026-12-30: `tests/surface.rs`'s
//! `what_handing_a_region_to_a_surface_costs`).

use std::sync::{Arc, Mutex};

use atomos_wayland_protocols::wayland::server::wl_region::{self, WlRegion};
use atomos_wayland_server::{Client, DataInit, Dispatch, DisplayHandle};

use crate::compositor::{CompositorHandler, CompositorState};
use crate::geometry::{Logical, Point, Rectangle, Size};
use crate::locking::locked;
use crate::quota::{self, Bound};
use crate::retained::{Footprint, Kept, RetainedHandler};

/// The rectangles one region may hold.
const RECTANGLES: Bound = Bound::new(quota::REGION_RECTANGLES, "rectangles of one region");

/// Whether a rectangle adds to a region or takes from it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    /// The rectangle is part of the region.
    Add,
    /// The rectangle is not, whatever came before it.
    Subtract,
}

/// The bytes a rectangle of a region holds, which its client is charged.
pub(crate) const RECTANGLE_BYTES: usize = size_of::<(Operation, Rectangle<Logical>)>();

/// A region: its rectangles, applied in the order they came.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Region {
    /// Each rectangle with what it does, oldest first.
    pub rectangles: Vec<(Operation, Rectangle<Logical>)>,
}

impl Footprint for Region {
    fn footprint(&self) -> usize {
        self.rectangles.len() * RECTANGLE_BYTES
    }
}

impl Region {
    /// Whether `point` is in the region: the last rectangle holding it
    /// decides.
    #[must_use]
    pub fn contains(&self, point: Point<Logical>) -> bool {
        self.rectangles
            .iter()
            .rev()
            .find(|(_, rectangle)| rectangle.contains(point))
            .is_some_and(|(operation, _)| *operation == Operation::Add)
    }
}

/// What a `wl_region` holds while the client builds it: its rectangles,
/// kept from the first.
#[derive(Debug, Default)]
pub struct RegionData {
    /// The region as it stands, kept from the first, shared with every
    /// surface state that took it since it last changed.
    region: Mutex<Option<Kept<Arc<Region>>>>,
}

impl RegionData {
    /// The region as it stands now: what a surface takes when the region is
    /// handed to it, which the client may go on changing afterwards -- a
    /// change then copies it, and what the surface took stays as it was.
    #[must_use]
    pub fn snapshot(&self) -> Arc<Region> {
        locked(&self.region)
            .as_deref()
            .map_or_else(|| Arc::new(Region::default()), Arc::clone)
    }
}

impl<D> Dispatch<WlRegion, RegionData, D> for CompositorState
where
    D: Dispatch<WlRegion, RegionData> + CompositorHandler + RetainedHandler + 'static,
{
    fn request(
        state: &mut D,
        client: &Client,
        _region: &WlRegion,
        request: wl_region::Request,
        data: &RegionData,
        handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        let (operation, x, y, width, height) = match request {
            wl_region::Request::Add {
                x,
                y,
                width,
                height,
            } => (Operation::Add, x, y, width, height),
            wl_region::Request::Subtract {
                x,
                y,
                width,
                height,
            } => (Operation::Subtract, x, y, width, height),
            // The object is gone; what a surface took stays its own.
            wl_region::Request::Destroy => return,
        };
        // An empty rectangle changes nothing, as the protocol says.
        if width <= 0 || height <= 0 {
            return;
        }
        let mut region = locked(&data.region);
        let held = region.as_ref().map_or(0, |kept| kept.rectangles.len());
        if !RECTANGLES.admits(held) {
            drop(region);
            quota::end(client, handle, RECTANGLES);
            return;
        }
        let rectangle = (
            operation,
            Rectangle::new(Point::new(x, y), Size::new(width, height)),
        );
        // Counted with the rectangle in it; past the bound, the client is
        // ended.
        if let Some(kept) = region.as_mut() {
            // Copied first where a surface holds it as it stands.
            kept.change(client, handle, |held| {
                Arc::make_mut(held).rectangles.push(rectangle);
            });
        } else {
            let first = Arc::new(Region {
                rectangles: vec![rectangle],
            });
            *region = state.retained().keep(client, handle, first);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Operation, Region};
    use crate::geometry::{Point, Rectangle, Size};

    fn square(x: i32, y: i32, side: i32) -> Rectangle<crate::geometry::Logical> {
        Rectangle::new(Point::new(x, y), Size::new(side, side))
    }

    #[test]
    fn an_empty_region_holds_no_point() {
        assert!(!Region::default().contains(Point::new(0, 0)));
    }

    #[test]
    fn the_last_rectangle_that_holds_a_point_decides() {
        let region = Region {
            rectangles: vec![
                (Operation::Add, square(0, 0, 10)),
                (Operation::Subtract, square(0, 0, 5)),
                (Operation::Add, square(2, 2, 2)),
            ],
        };
        assert!(!region.contains(Point::new(0, 0)));
        assert!(region.contains(Point::new(5, 5)));
        assert!(region.contains(Point::new(2, 2)));
        assert!(!region.contains(Point::new(4, 4)));
        assert!(!region.contains(Point::new(10, 10)));
    }
}
