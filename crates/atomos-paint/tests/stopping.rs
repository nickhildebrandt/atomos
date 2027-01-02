// SPDX-License-Identifier: Apache-2.0

//! Work that stops: a request whose generation went stale stops at its
//! next item and before its next block (REQ-PAINT-3); a buffer the budget
//! refuses stops the tile with the budget's refusal, never an abort
//! (REQ-PAINT-11); a panic while a block is drawn reaches the caller.

mod common;

use std::num::NonZeroUsize;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use atomos_budget::{Budget, Cancellation, Limits, Resource, Stop, Store};
use atomos_paint::kurbo::{Affine, Point, Rect};
use atomos_paint::list::colour::{Colour, ColourSpace};
use atomos_paint::list::image::{Image, Source};
use atomos_paint::list::paint::{Paint, Shading};
use atomos_paint::list::{FillRule, Kind};
use atomos_paint::pool::Pool;
use atomos_paint::raster::{BLOCK, Rasteriser};
use atomos_raster::Raster;

use common::{filled, item, list, rasteriser, request, rgb};

/// A shading that makes its document's generation stale once it has been
/// asked for `after` colours.
#[derive(Debug)]
struct Staling {
    cancellation: Cancellation,
    asked: AtomicUsize,
    after: usize,
}

impl Shading for Staling {
    fn colour(&self, _point: Point) -> Option<Colour> {
        if self.asked.fetch_add(1, Ordering::SeqCst) + 1 == self.after {
            let _generation = self.cancellation.advance();
        }
        Some(rgb(0.5, 0.5, 0.5))
    }

    fn bounds(&self) -> Option<Rect> {
        None
    }
}

/// Verifies: REQ-PAINT-3. Technique: state transition (a ticket current, then stale). Oracle: specification (the work stops with the stale generation named).
#[test]
fn a_stale_request_stops_at_its_next_item_and_draws_no_further_block() {
    let cancellation = Cancellation::new();
    let document = Budget::new(Limits {
        bytes: 1 << 30,
        work: 1 << 30,
    });
    let store = Store::new(&document);
    let ticket = cancellation.ticket();
    let request_budget = document.with_ticket(ticket);
    let rasteriser =
        Rasteriser::new(document.clone(), Arc::clone(&store)).with_budget(request_budget.clone());
    assert_eq!(rasteriser.budget().check(), Ok(()));
    let shading = Arc::new(Staling {
        cancellation: cancellation.clone(),
        asked: AtomicUsize::new(0),
        after: 10,
    });
    let list = list(vec![
        item(
            Kind::Fill {
                path: atomos_paint::kurbo::Shape::to_path(&Rect::new(0.0, 0.0, 600.0, 600.0), 0.1),
                rule: FillRule::NonZero,
                paint: Paint::Shading(shading.clone()),
                transform: Affine::IDENTITY,
            },
            1,
        ),
        filled(Rect::new(0.0, 0.0, 600.0, 600.0), rgb(0.0, 0.0, 0.0)),
    ]);
    let stopped = rasteriser.draw(&list, &request(0, 0, 600, 600));
    assert!(
        matches!(stopped, Err(Stop::Cancelled(cancelled)) if cancelled.generation == 0 && cancelled.current == 1)
    );
    // The shading stopped within its first row: one row of a block, not
    // nine blocks of rows.
    assert!(
        shading.asked.load(Ordering::SeqCst) <= BLOCK as usize,
        "{}",
        shading.asked.load(Ordering::SeqCst)
    );
    // A current request of the same document draws.
    let current = Rasteriser::new(document.clone(), store)
        .with_budget(document.with_ticket(cancellation.ticket()));
    let simple = list_of_one();
    assert!(current.draw(&simple, &request(0, 0, 4, 4)).is_ok());
    // Stale before it starts: no block is drawn on any thread.
    let stale = current.clone();
    let _generation = cancellation.advance();
    let pool = Pool::new(NonZeroUsize::new(3).expect("three"));
    for tile in pool.draw(
        &stale,
        &[
            (&simple, request(0, 0, 600, 600)),
            (&simple, request(0, 0, 4, 4)),
        ],
    ) {
        assert!(matches!(tile, Err(Stop::Cancelled(_))));
    }
}

/// A list of one small square.
fn list_of_one() -> atomos_paint::list::DisplayList {
    list(vec![filled(
        Rect::new(1.0, 1.0, 3.0, 3.0),
        rgb(0.0, 0.0, 0.0),
    )])
}

/// Verifies: REQ-PAINT-11. Technique: boundary value analysis (a budget a byte short of a block's pixels, a byte short of them and the tile's, and one that holds both). Oracle: specification (the tile's bytes reserved first, then the block's; the budget's refusal, named with the bytes asked).
#[test]
fn a_block_the_budget_cannot_hold_stops_the_tile_with_the_refusal() {
    let block = u64::from(BLOCK) * u64::from(BLOCK) * 4;
    let short = rasteriser(block - 1).draw(&list_of_one(), &request(0, 0, 4, 4));
    match short {
        Err(Stop::Exhausted(exhausted)) => {
            assert_eq!(exhausted.resource, Resource::Bytes);
            assert_eq!(exhausted.asked, block);
        }
        other => panic!("not refused: {other:?}"),
    }
    // The tile of four by four pixels held first, then the block it is
    // laid from: a byte short of both, the block is refused.
    let tile = 4 * 4 * 4;
    let a_byte_short = rasteriser(block + tile - 1).draw(&list_of_one(), &request(0, 0, 4, 4));
    match a_byte_short {
        Err(Stop::Exhausted(exhausted)) => {
            assert_eq!(exhausted.asked, block);
            assert_eq!(exhausted.available, block - 1);
        }
        other => panic!("not refused: {other:?}"),
    }
    assert!(
        rasteriser(block + tile)
            .draw(&list_of_one(), &request(0, 0, 4, 4))
            .is_ok()
    );
    // A group with a mask asks for its mask's scene beside the block's.
    let masked = list(vec![item(
        Kind::Group(atomos_paint::list::Group {
            mask: Some(atomos_paint::list::SoftMask {
                kind: atomos_paint::list::MaskKind::Alpha,
                group: Arc::new(list_of_one()),
                backdrop: None,
                transfer: atomos_paint::list::Transfer::Identity,
            }),
            ..common::group(
                list_of_one().items,
                atomos_paint::list::Blend::Normal,
                true,
                false,
            )
        }),
        1,
    )]);
    assert!(matches!(
        rasteriser(block + 100).draw(&masked, &request(0, 0, 4, 4)),
        Err(Stop::Exhausted(_))
    ));
    // Work is budgeted too: a unit an item.
    let budget = Budget::new(Limits {
        bytes: 1 << 30,
        work: 1,
    });
    let working = Rasteriser::new(budget.clone(), Store::new(&budget));
    let two = list(vec![
        filled(Rect::new(1.0, 1.0, 3.0, 3.0), rgb(0.0, 0.0, 0.0)),
        filled(Rect::new(1.0, 1.0, 2.0, 2.0), rgb(1.0, 0.0, 0.0)),
    ]);
    assert!(matches!(
        working.draw(&two, &request(0, 0, 4, 4)),
        Err(Stop::Exhausted(exhausted)) if exhausted.resource == Resource::Work
    ));
}

/// An image source whose decoding panics.
#[derive(Debug)]
struct Panicking;

impl Source for Panicking {
    fn identity(&self) -> u64 {
        1
    }

    fn size(&self) -> (u32, u32) {
        (4, 4)
    }

    fn decoded(
        &self,
        _width: u32,
        _height: u32,
        _budget: &Budget,
    ) -> Result<Option<Raster<'static>>, Stop> {
        panic!("the codec broke");
    }
}

/// Verifies: REQ-PAINT-12. Technique: fault injection (a producer's panic on a thread of the pool). Oracle: specification (a panic reaches the caller, as it would drawn on its own thread).
#[test]
fn a_panic_on_a_thread_of_the_pool_reaches_the_caller() {
    let list = list(vec![item(
        Kind::Image(Image {
            source: Arc::new(Panicking),
            space: ColourSpace::Rgb,
            transform: common::onto(Rect::new(300.0, 300.0, 304.0, 304.0)),
            interpolate: false,
            stencil: None,
        }),
        1,
    )]);
    let pool = Pool::new(NonZeroUsize::new(4).expect("four"));
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        pool.draw(&common::ample(), &[(&list, request(0, 0, 600, 600))])
    }));
    let payload = caught.expect_err("the panic reached the caller");
    assert_eq!(payload.downcast_ref::<&str>(), Some(&"the codec broke"));
}
