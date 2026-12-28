// SPDX-License-Identifier: Apache-2.0

//! What the crate's integration tests share: a small generator of
//! pseudo-random numbers, so that a generated set or text is the same in
//! every run.

/// A generator of pseudo-random numbers, seeded by its number: the
/// workspace's one seeded stream.
pub(crate) struct Numbers(atomos_syscall_process::random::Seeded);

impl Numbers {
    /// The stream that begins at `seed`.
    pub(crate) fn new(seed: u64) -> Self {
        Self(atomos_syscall_process::random::Seeded::new(seed))
    }

    /// The next number.
    pub(crate) fn next(&mut self) -> u64 {
        self.0.draw()
    }

    /// A number below `bound`.
    pub(crate) fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound.max(1)
    }

    /// A place in a sequence of `length` items.
    pub(crate) fn index(&mut self, length: usize) -> usize {
        usize::try_from(self.below(u64::try_from(length).unwrap_or(u64::MAX))).unwrap_or(0)
    }
}
