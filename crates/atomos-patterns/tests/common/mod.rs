// SPDX-License-Identifier: Apache-2.0

//! What the crate's integration tests share: the workspace's one seeded
//! stream, drawn in the shapes the tests ask for, so that a generated set
//! or text is the same in every run.

use atomos_syscall_process::random::Seeded;

/// Numbers drawn from the workspace's one seeded stream.
pub(crate) struct Numbers(Seeded);

impl Numbers {
    /// The numbers that begin at `seed`.
    pub(crate) const fn new(seed: u64) -> Self {
        Self(Seeded::new(seed))
    }

    /// A number below `bound`.
    pub(crate) fn below(&mut self, bound: u64) -> u64 {
        self.0.up_to(bound.max(1) - 1)
    }

    /// A place in a sequence of `length` items.
    pub(crate) fn index(&mut self, length: usize) -> usize {
        usize::try_from(self.below(u64::try_from(length).unwrap_or(u64::MAX))).unwrap_or(0)
    }
}
