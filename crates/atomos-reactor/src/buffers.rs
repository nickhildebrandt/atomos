// SPDX-License-Identifier: Apache-2.0

//! The buffers of one thread's connections: blocks of one size lent from a
//! pool of the thread's own, a bounded number of them at once, and given
//! back as soon as a connection holds nothing in them -- so that an idle
//! connection holds no buffer, a busy one holds what it needs, and a
//! thread never holds more than its bound however its connections behave.
//!
//! A block given back is kept for the next lending, the one given back
//! last lent first -- the one still in the processor's cache -- up to as
//! many as the pool keeps; past that it is let go. A connection holds at
//! most one block of what it read and not yet used, and a bounded number
//! of bytes waiting to be sent, in blocks or in shared bodies
//! ([`crate::Bounds`]).

/// A buffer of the pool's size, lent to one connection.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Block {
    bytes: Box<[u8]>,
}

impl Block {
    /// Its bytes.
    #[must_use]
    pub(crate) fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Its bytes, to write into.
    pub(crate) fn bytes_mut(&mut self) -> &mut [u8] {
        &mut self.bytes
    }

    /// How many bytes it holds.
    #[must_use]
    pub(crate) fn len(&self) -> usize {
        self.bytes.len()
    }
}

/// One thread's pool of blocks.
#[derive(Debug)]
pub(crate) struct Pool {
    /// The size of every block, at least one byte.
    size: usize,
    /// How many blocks may be lent at once.
    most: usize,
    /// How many blocks given back are kept for the next lending.
    kept: usize,
    /// Blocks given back and kept, the last given back last.
    free: Vec<Block>,
    /// How many are lent now.
    lent: usize,
}

impl Pool {
    /// A pool of blocks of `size` bytes -- at least one -- `most` of them
    /// lent at once at the most, `kept` of those given back kept for the
    /// next lending.
    #[must_use]
    pub(crate) fn new(size: usize, most: usize, kept: usize) -> Self {
        Self {
            size: size.max(1),
            most,
            kept: kept.min(most),
            free: Vec::new(),
            lent: 0,
        }
    }

    /// A block lent, or none where `most` are lent already.
    pub(crate) fn take(&mut self) -> Option<Block> {
        if self.lent >= self.most {
            return None;
        }
        self.lent += 1;
        Some(self.free.pop().unwrap_or_else(|| Block {
            bytes: vec![0; self.size].into_boxed_slice(),
        }))
    }

    /// `block` given back: kept for the next lending, or let go where the
    /// pool keeps enough. A block of another size is let go.
    pub(crate) fn give(&mut self, block: Block) {
        self.lent = self.lent.saturating_sub(1);
        if self.free.len() < self.kept && block.len() == self.size {
            self.free.push(block);
        }
    }

    /// The size of its blocks.
    #[must_use]
    pub(crate) const fn size(&self) -> usize {
        self.size
    }

    /// How many more blocks may be lent before the bound.
    #[must_use]
    pub(crate) const fn available(&self) -> usize {
        self.most.saturating_sub(self.lent)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{any, prop, prop_assert, prop_assert_eq, proptest};

    use super::{Block, Pool};

    #[test]
    fn a_pool_lends_up_to_its_bound_and_refuses_past_it() {
        let mut pool = Pool::new(16, 2, 1);
        let first = pool.take().expect("one");
        let second = pool.take().expect("two");
        assert_eq!(pool.take(), None);
        assert_eq!(pool.lent, 2);
        assert_eq!(first.len(), 16);
        pool.give(first);
        pool.give(second);
        // One kept, the other let go.
        assert_eq!((pool.lent, pool.free.len()), (0, 1));
        assert!(pool.take().is_some());
    }

    #[test]
    fn the_block_given_back_last_is_lent_first() {
        let mut pool = Pool::new(4, 3, 3);
        let mut marked = pool.take().expect("a block");
        marked.bytes_mut()[0] = 7;
        let other = pool.take().expect("a block");
        pool.give(other);
        pool.give(marked);
        assert_eq!(pool.take().expect("a block").bytes()[0], 7);
    }

    #[test]
    fn a_block_of_another_size_is_let_go_and_the_size_is_one_at_least() {
        let mut pool = Pool::new(0, 2, 2);
        assert_eq!(pool.size(), 1);
        pool.take().expect("a block");
        pool.give(Block {
            bytes: vec![0; 9].into_boxed_slice(),
        });
        assert_eq!((pool.lent, pool.free.len()), (0, 0));
        assert_eq!(pool.take().expect("a block").len(), 1);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Whatever the order of lendings and givings back, no more than
        /// the bound are lent at once, a lending is refused only at the
        /// bound, and the pool keeps no more than it says.
        #[test]
        fn a_pool_never_lends_past_its_bound(steps in prop::collection::vec(any::<bool>(), 1..200), most in 0_usize..8, kept in 0_usize..8) {
            let mut pool = Pool::new(8, most, kept);
            let mut held = Vec::new();
            for take in steps {
                if take {
                    let full = held.len() == most;
                    match pool.take() {
                        Some(block) => held.push(block),
                        None => prop_assert!(full),
                    }
                } else if let Some(block) = held.pop() {
                    pool.give(block);
                }
                prop_assert!(pool.lent <= most);
                prop_assert_eq!(pool.lent, held.len());
                prop_assert_eq!(pool.available(), most - held.len());
                prop_assert!(pool.free.len() <= kept.min(most));
            }
        }
    }
}
