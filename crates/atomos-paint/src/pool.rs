// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The renderer's threads, as decision 0247 has a helper's (decision 0254
//! §4; one model for every helper): a fixed count of the standard
//! library's scoped threads, made by the helper after it has confined
//! itself -- each by `clone` with a thread's flags alone, which the C
//! library uses once `clone3` is answered `ENOSYS` -- sharing its
//! confinement, and ended before the tiles are handed over. The blocks of
//! a page's regions, and of several pages, are spread over them: each
//! thread takes the next block not yet taken until none is left.
//!
//! The threads are the helper's, not `vello_cpu`'s: `vello_cpu`'s
//! `multithreading` feature makes a rayon pool of its own when a context
//! is made, at a time and a count the helper does not choose, and splits
//! one scene's work rather than the blocks of a page. A block's pixels do
//! not depend on the thread that drew it (REQ-PAINT-2).

use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicUsize, Ordering};

use atomos_budget::{Reservation, Stop};

use crate::list::DisplayList;
use crate::raster::{self, Block, Rasteriser, Request, Tile};

/// A count of threads that draw blocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pool {
    threads: NonZeroUsize,
}

impl Pool {
    /// A pool of `threads` threads.
    #[must_use]
    pub fn new(threads: NonZeroUsize) -> Self {
        Self { threads }
    }

    /// Each page's region, its list drawn by `rasteriser` for its request,
    /// on the pool's threads, block by block: the same tiles as
    /// [`Rasteriser::draw`] makes one after the other. Each tile's bytes
    /// are reserved before any of its blocks is drawn, so that a region
    /// larger than the budget is refused before its places are counted.
    /// The calling thread is the first of the threads; one the system will
    /// not make (an address space at its limit) is gone without, and the
    /// blocks are drawn by those that were made.
    ///
    /// # Panics
    ///
    /// Where drawing a block panicked: the scope carries the panic to the
    /// caller, as it would be had the caller drawn the block.
    #[must_use]
    pub fn draw(
        &self,
        rasteriser: &Rasteriser,
        pages: &[(&DisplayList, Request)],
    ) -> Vec<Result<Tile, Stop>> {
        let rooms: Vec<Result<Reservation, Stop>> = pages
            .iter()
            .map(|(_, request)| raster::tile_room(request.region, rasteriser.budget()))
            .collect();
        let work: Vec<(usize, (i64, i64))> = pages
            .iter()
            .zip(&rooms)
            .enumerate()
            .filter(|(_, (_, room))| room.is_ok())
            .flat_map(|(index, ((_, request), _))| {
                raster::places(request.region).map(move |place| (index, place))
            })
            .collect();
        let next = AtomicUsize::new(0);
        let drawn = || {
            let mut taken: Vec<(usize, Result<Block, Stop>)> = Vec::new();
            loop {
                // Ordering: Relaxed -- a counter that hands out distinct block indices; the
                // read-modify-write alone makes them unique, `work` and `pages` are shared
                // read-only, and the blocks return through `join`, which synchronises.
                let at = next.fetch_add(1, Ordering::Relaxed);
                let Some(&(index, place)) = work.get(at) else {
                    return taken;
                };
                let (list, request) = &pages[index];
                taken.push((at, rasteriser.block(list, request, place)));
            }
        };
        let mut outcomes: Vec<(usize, Result<Block, Stop>)> = std::thread::scope(|scope| {
            let others: Vec<_> = (1..self.threads.get())
                .map_while(|_| std::thread::Builder::new().spawn_scoped(scope, drawn).ok())
                .collect();
            let mut taken = drawn();
            for other in others {
                match other.join() {
                    Ok(theirs) => taken.extend(theirs),
                    Err(panic) => std::panic::resume_unwind(panic),
                }
            }
            taken
        });
        outcomes.sort_by_key(|(at, _)| *at);
        let mut outcomes = outcomes.into_iter().map(|(_, outcome)| outcome);
        pages
            .iter()
            .zip(rooms)
            .map(|((_, request), room)| {
                let room = room?;
                // Every block of the page taken, so that the next page's
                // begin where this one's end, whatever failed.
                let blocks: Vec<Result<Block, Stop>> = outcomes
                    .by_ref()
                    .take(raster::places(request.region).count())
                    .collect();
                let blocks = blocks.into_iter().collect::<Result<Vec<Block>, Stop>>()?;
                Ok(raster::assembled(request.region, &blocks, room))
            })
            .collect()
    }
}
