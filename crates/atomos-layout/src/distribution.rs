// SPDX-License-Identifier: Apache-2.0

//! How a line's room is shared among its items: the rules GTK's box, grid
//! and flow box share, and the weights of a box with weights. Every share
//! is a whole pixel, and the pixels a division leaves are given one each
//! to the first items, so that the shares always add up to the room.

use crate::Extent;
use crate::content::total;

/// Shares `room` among items of `extents`, GTK's way
/// (`gtk_distribute_natural_allocation` and the box's expansion): each item
/// first gets its minimum; the room left brings the items towards their
/// natural lengths, the smallest gap first, so that as many as possible
/// reach theirs and a pixel more of room never moves a share by more than
/// a pixel; what is left after every item reached its natural length goes
/// in equal shares to the items `expanding`. Where the room is less than
/// the minimums, the items are squeezed below them in proportion to them.
pub(crate) fn natural(room: i32, extents: &[Extent], expanding: &[bool]) -> Vec<i32> {
    let minimum: i32 = total(extents.iter().map(|extent| extent.minimum));
    if room < minimum {
        return squeezed(room, extents);
    }
    let mut shares: Vec<i32> = extents.iter().map(|extent| extent.minimum).collect();
    let mut left = room - minimum;
    let mut order: Vec<usize> = (0..extents.len()).collect();
    let gap = |index: usize| {
        extents
            .get(index)
            .map_or(0, |extent| extent.natural - extent.minimum)
    };
    // GTK sorts by the gap, the largest first, ties by the place, the
    // later first, and gives from the end of that order.
    order.sort_by(|&first, &second| gap(second).cmp(&gap(first)).then(second.cmp(&first)));
    for (remaining, &index) in order.iter().enumerate().rev() {
        if left <= 0 {
            break;
        }
        let count = i32::try_from(remaining + 1).unwrap_or(i32::MAX);
        let glue = (left + count - 1) / count;
        let extra = glue.min(gap(index));
        // An index of `order`, so of `shares`.
        shares[index] += extra;
        left -= extra;
    }
    let count = expanding.iter().filter(|&&expands| expands).count();
    if let Ok(count) = i32::try_from(count)
        && count > 0
    {
        let each = left / count;
        let mut extra = left % count;
        for (share, _) in shares
            .iter_mut()
            .zip(expanding)
            .filter(|(_, expands)| **expands)
        {
            *share += each;
            if extra > 0 {
                *share += 1;
                extra -= 1;
            }
        }
    }
    shares
}

/// Shares `room` in `count` equal shares, the pixels left over one each to
/// the first: GTK's homogeneous box and grid.
pub(crate) fn equal(room: i32, count: usize) -> Vec<i32> {
    let divisor = i32::try_from(count).unwrap_or(i32::MAX);
    if divisor == 0 {
        return Vec::new();
    }
    let room = room.max(0);
    let each = room / divisor;
    let extra = room % divisor;
    (0..divisor)
        .map(|index| each + i32::from(index < extra))
        .collect()
}

/// Shares `room`, which is less than the items' minimums, in proportion to
/// their minimums: no item is given more than its minimum, and the shares
/// add up to the room.
pub(crate) fn squeezed(room: i32, extents: &[Extent]) -> Vec<i32> {
    let weights: Vec<i64> = extents
        .iter()
        .map(|extent| i64::from(extent.minimum))
        .collect();
    proportional(room.max(0), &weights)
}

/// Shares `room` in proportion to `weights`: each share rounded down, the
/// pixels left over one each to the items with the largest remainders,
/// the first among equals first. Where every weight is nothing, nothing
/// is given.
pub(crate) fn proportional(room: i32, weights: &[i64]) -> Vec<i32> {
    let total: i64 = weights.iter().copied().fold(0, i64::saturating_add);
    if total <= 0 || room <= 0 {
        return vec![0; weights.len()];
    }
    // In i128: a room of i32 times a weight of i64 never overflows it.
    let (room, total) = (i128::from(room), i128::from(total));
    let mut shares: Vec<i128> = weights
        .iter()
        .map(|&weight| room * i128::from(weight) / total)
        .collect();
    let mut remainders: Vec<(i128, usize)> = weights
        .iter()
        .enumerate()
        .map(|(index, &weight)| (room * i128::from(weight) % total, index))
        .collect();
    remainders.sort_by(|first, second| second.0.cmp(&first.0).then(first.1.cmp(&second.1)));
    let given: i128 = shares.iter().sum();
    let left = usize::try_from(room - given).unwrap_or(0);
    for &(_, index) in remainders.iter().take(left) {
        // An index of `weights`, so of `shares`.
        shares[index] += 1;
    }
    shares
        .into_iter()
        .map(|share| i32::try_from(share).unwrap_or(i32::MAX))
        .collect()
}

/// Shares `room` among items of `extents` by weights, as CSS's flexible
/// box resolves flexible lengths: each item starts at its natural length;
/// room beyond the naturals is shared by the weights to `grow`, and a lack
/// of it is taken by the weights to `shrink`, each times the item's
/// natural length, no item below its minimum: an item that reaches its
/// minimum is frozen there and the rest is shared again among the others.
/// Where the minimums alone exceed the room, the items are squeezed below
/// them in proportion to them.
pub(crate) fn weighted(room: i32, extents: &[Extent], grow: &[u32], shrink: &[u32]) -> Vec<i32> {
    let natural: i32 = total(extents.iter().map(|extent| extent.natural));
    let mut shares: Vec<i32> = extents.iter().map(|extent| extent.natural).collect();
    if room >= natural {
        let weights: Vec<i64> = grow.iter().map(|&weight| i64::from(weight)).collect();
        for (share, extra) in shares
            .iter_mut()
            .zip(proportional(room - natural, &weights))
        {
            *share += extra;
        }
        return shares;
    }
    let minimum: i32 = total(extents.iter().map(|extent| extent.minimum));
    if room <= minimum {
        return squeezed(room, extents);
    }
    let mut frozen = vec![false; extents.len()];
    loop {
        let lack = total(shares.iter().copied()).saturating_sub(room);
        if lack <= 0 {
            return shares;
        }
        let weights: Vec<i64> = extents
            .iter()
            .zip(shrink)
            .zip(&frozen)
            .map(|((extent, &weight), &frozen)| {
                if frozen {
                    0
                } else {
                    i64::from(weight) * i64::from(extent.natural)
                }
            })
            .collect();
        if weights.iter().all(|&weight| weight == 0) {
            // Nothing may shrink by its weight: the lack is taken from
            // what lies above the minimums, in proportion to it.
            let above: Vec<i64> = shares
                .iter()
                .zip(extents)
                .map(|(share, extent)| i64::from(share - extent.minimum))
                .collect();
            for (share, taken) in shares.iter_mut().zip(proportional(lack, &above)) {
                *share -= taken;
            }
            return shares;
        }
        let taken = proportional(lack, &weights);
        let mut reached = false;
        for (((share, extent), taken), frozen) in shares
            .iter_mut()
            .zip(extents)
            .zip(taken)
            .zip(frozen.iter_mut())
        {
            if *share - taken <= extent.minimum && taken > 0 {
                *share = extent.minimum;
                *frozen = true;
                reached = true;
            } else {
                *share -= taken;
            }
        }
        if !reached {
            return shares;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{equal, natural, proportional, squeezed, weighted};
    use crate::Extent;

    fn extents(pairs: &[(i32, i32)]) -> Vec<Extent> {
        pairs
            .iter()
            .map(|&(minimum, natural)| Extent::new(minimum, natural))
            .collect()
    }

    #[test]
    fn the_room_brings_the_smallest_gaps_to_their_natural_length_first() {
        let items = extents(&[(10, 20), (10, 50), (10, 12)]);
        // Minimums 30, 15 left: 2 to the third, whose gap is smallest, then
        // 13 shared by the other two, the smaller gap served first and
        // taking the rounded-up half.
        assert_eq!(natural(45, &items, &[false; 3]), [17, 16, 12]);
        assert_eq!(natural(82, &items, &[false; 3]), [20, 50, 12]);
    }

    #[test]
    fn what_is_left_beyond_the_naturals_goes_to_the_expanding_items() {
        let items = extents(&[(10, 20), (10, 20), (10, 20)]);
        assert_eq!(natural(65, &items, &[true, false, true]), [23, 20, 22]);
        assert_eq!(natural(65, &items, &[false, false, false]), [20, 20, 20]);
    }

    #[test]
    fn too_little_room_squeezes_the_items_in_proportion_to_their_minimums() {
        let items = extents(&[(10, 20), (30, 40)]);
        assert_eq!(natural(20, &items, &[true, true]), [5, 15]);
        assert_eq!(squeezed(-3, &items), [0, 0]);
        assert_eq!(squeezed(39, &items).iter().sum::<i32>(), 39);
    }

    #[test]
    fn equal_shares_give_the_leftover_pixels_to_the_first() {
        assert_eq!(equal(10, 3), [4, 3, 3]);
        assert_eq!(equal(-5, 2), [0, 0]);
        assert_eq!(equal(10, 0), Vec::<i32>::new());
    }

    #[test]
    fn proportional_shares_add_up_to_the_room_and_follow_the_largest_remainders() {
        assert_eq!(proportional(10, &[1, 1, 1]), [4, 3, 3]);
        assert_eq!(proportional(7, &[2, 1]), [5, 2]);
        assert_eq!(proportional(7, &[0, 0]), [0, 0]);
        assert_eq!(proportional(0, &[1, 2]), [0, 0]);
    }

    #[test]
    fn weights_share_the_growth_and_the_shrinking_within_the_minimums() {
        let items = extents(&[(10, 40), (10, 20)]);
        assert_eq!(weighted(90, &items, &[1, 2], &[1, 1]), [50, 40]);
        assert_eq!(weighted(90, &items, &[0, 0], &[1, 1]), [40, 20]);
        // 12 too much, taken by shrink times natural: 40 to 20, 8 and 4.
        assert_eq!(weighted(48, &items, &[0, 0], &[1, 1]), [32, 16]);
        // The second reaches its minimum and is frozen; the first takes
        // the rest.
        assert_eq!(weighted(30, &items, &[0, 0], &[0, 1]), [20, 10]);
        assert_eq!(
            weighted(30, &items, &[0, 0], &[1, 1]).iter().sum::<i32>(),
            30
        );
        assert_eq!(weighted(15, &items, &[0, 0], &[1, 1]), [8, 7]);
    }

    #[test]
    fn items_that_may_not_shrink_by_weight_give_up_what_lies_above_their_minimums() {
        let items = extents(&[(10, 40), (10, 20)]);
        assert_eq!(weighted(50, &items, &[0, 0], &[0, 0]), [32, 18]);
    }
}
