// SPDX-License-Identifier: Apache-2.0
//
// From Smithay (commit c1328901) by Victor Berger, Victoria Brekenfeld and
// the Smithay contributors, under the MIT licence, whose notice is in this
// crate's ATTRIBUTION.md; changed for atomos as decision 0112 records.

//! `wl_region`: a set of rectangles a client adds and subtracts in order,
//! then hands to a surface as its opaque or its input region. A region is
//! bounded by [`quota::REGION_RECTANGLES`]; a client that adds more is ended
//! with `wl_display.no_memory`, where Smithay grew the list for as long as
//! the client sent.

use std::sync::Mutex;

use atomos_wayland_protocols::wayland::server::wl_region::{self, WlRegion};
use wayland_server::{Client, DataInit, Dispatch, DisplayHandle};

use crate::compositor::{CompositorHandler, CompositorState, exhausted};
use crate::geometry::{Logical, Point, Rectangle, Size};
use crate::locking::locked;
use crate::quota;

/// Whether a rectangle adds to a region or takes from it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    /// The rectangle is part of the region.
    Add,
    /// The rectangle is not, whatever came before it.
    Subtract,
}

/// A region: its rectangles, applied in the order they came.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Region {
    /// Each rectangle with what it does, oldest first.
    pub rectangles: Vec<(Operation, Rectangle<Logical>)>,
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

/// What a `wl_region` holds while the client builds it.
#[derive(Debug, Default)]
pub struct RegionData {
    region: Mutex<Region>,
}

impl RegionData {
    /// The region as it stands now: what a surface takes when the region is
    /// handed to it, which the client may go on changing afterwards.
    #[must_use]
    pub fn snapshot(&self) -> Region {
        locked(&self.region).clone()
    }
}

impl<D> Dispatch<WlRegion, RegionData, D> for CompositorState
where
    D: Dispatch<WlRegion, RegionData> + CompositorHandler + 'static,
{
    fn request(
        _state: &mut D,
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
        let mut held = locked(&data.region);
        if held.rectangles.len() >= quota::REGION_RECTANGLES {
            drop(held);
            exhausted(
                client,
                handle,
                &format!("a region may hold {} rectangles", quota::REGION_RECTANGLES),
            );
            return;
        }
        held.rectangles.push((
            operation,
            Rectangle::new(Point::new(x, y), Size::new(width, height)),
        ));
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
