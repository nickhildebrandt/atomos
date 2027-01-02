// SPDX-License-Identifier: Apache-2.0

//! The initrd the stub hands the kernel (REQ-BOOT-275): the UKI's own
//! `.initrd`, then the archive of the signed PCR policy the stub wrote, and
//! nothing else -- no initrd another program registered, which the stub
//! refuses to start beside (REQ-BOOT-272).
//!
//! The kernel asks for it through the firmware's `LoadFile2` protocol on a
//! handle of its own (UEFI 2.11 section 13.2; the Linux kernel's
//! `LINUX_EFI_INITRD_MEDIA_GUID`): first how large it is, then the whole
//! of it into a buffer of that size. Each part after the first starts at a
//! multiple of four bytes from the start, where the kernel's unpacker
//! looks for an archive's header after the one before it, with noughts
//! between, which it passes over.

use alloc::vec::Vec;

/// Where each archive after the first starts: a multiple of four bytes,
/// where newc's headers are.
const ALIGNMENT: usize = 4;

/// The archives handed to the kernel as one initrd, in their order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Initrd<'a> {
    parts: Vec<&'a [u8]>,
}

impl<'a> Initrd<'a> {
    /// The initrd of `parts`, in their order; an empty part is passed over.
    #[must_use]
    pub fn of(parts: &[&'a [u8]]) -> Self {
        Self {
            parts: parts
                .iter()
                .copied()
                .filter(|part| !part.is_empty())
                .collect(),
        }
    }

    /// How many bytes it is, each part after the first at a multiple of
    /// four from the start.
    #[must_use]
    pub fn size(&self) -> usize {
        self.parts.iter().fold(0, |size, part| {
            size.next_multiple_of(ALIGNMENT) + part.len()
        })
    }

    /// Whether there is nothing to hand.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.parts.is_empty()
    }

    /// Writes the whole initrd into `buffer`, which is [`Initrd::size`]
    /// bytes long, noughts between the parts; a shorter buffer is written
    /// as far as it reaches.
    pub fn fill(&self, buffer: &mut [u8]) {
        let mut at = 0usize;
        for part in &self.parts {
            let start = at.next_multiple_of(ALIGNMENT);
            if let Some(gap) = buffer.get_mut(at..start.min(buffer.len())) {
                gap.fill(0);
            }
            if let Some(into) = buffer.get_mut(start..start + part.len()) {
                into.copy_from_slice(part);
            }
            at = start + part.len();
        }
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::Initrd;

    /// Verifies: REQ-BOOT-275. Technique: partition -- parts of lengths
    /// that end on four and that do not, an empty one. Oracle: the kernel's
    /// rule -- each archive on a multiple of four, noughts between.
    #[test]
    fn the_parts_follow_each_other_on_multiples_of_four_with_noughts_between() {
        let initrd = Initrd::of(&[b"abcde", b"", b"fgh", b"ijkl"]);
        assert_eq!(initrd.size(), 8 + 4 + 4);
        let mut buffer = vec![0xAA; initrd.size()];
        initrd.fill(&mut buffer);
        assert_eq!(buffer, b"abcde\0\0\0fgh\0ijkl");
        assert!(!initrd.is_empty());
        assert!(Initrd::of(&[b""]).is_empty());
        assert_eq!(Initrd::of(&[]).size(), 0);
        // A buffer too short is written as far as it reaches.
        let mut short = vec![0xAA; 6];
        initrd.fill(&mut short);
        assert_eq!(short, b"abcde\0");
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-BOOT-275. Technique: property. Oracle: invariant
        /// -- every part is found whole at its multiple of four, and the
        /// size is where the last one ends.
        #[test]
        fn every_part_is_whole_at_its_place(
            parts in prop::collection::vec(prop::collection::vec(any::<u8>(), 1..20), 0..5)
        ) {
            let borrowed: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
            let initrd = Initrd::of(&borrowed);
            let mut buffer = vec![0xAA; initrd.size()];
            initrd.fill(&mut buffer);
            let mut at = 0usize;
            for part in &parts {
                let start = at.next_multiple_of(4);
                prop_assert!(buffer[at..start].iter().all(|byte| *byte == 0));
                prop_assert_eq!(&buffer[start..start + part.len()], part.as_slice());
                at = start + part.len();
            }
            prop_assert_eq!(at, initrd.size());
        }
    }
}
