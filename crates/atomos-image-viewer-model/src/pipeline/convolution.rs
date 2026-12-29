// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The separable convolution both the noise reduction's wavelet and the
//! sharpening's blur are: a kernel along the rows, then the same along the
//! columns, a pixel beyond the edge taken as the edge's (§5d rule 28).

/// The place of tap `tap` of a kernel of `taps` taps around `place`, the
/// taps `hole` apart and the middle one on `place`, held inside
/// `0..length`.
pub(super) fn extended(place: usize, tap: usize, taps: usize, hole: usize, length: usize) -> usize {
    (place + tap * hole)
        .saturating_sub(taps / 2 * hole)
        .min(length - 1)
}

/// `input`, a plane of `width` by `height`, convolved by `kernel` -- an
/// odd number of weights, the middle one on the pixel -- with its taps
/// `hole` pixels apart: along the rows into `across`, then along the
/// columns into `output`.
///
/// The sums run along memory: each tap adds a weighted, shifted run of a
/// row -- the pixels whose taps all lie inside it -- or a whole row, in
/// the column pass, into the sums, and only the few pixels at a row's
/// ends clamp their taps one by one. Every sum starts at minus zero, as
/// an iterator's does, and takes its taps in the kernel's order, so a
/// pixel comes out the same, bit for bit, whichever path made it -- as a
/// region and the whole render need.
pub(super) fn convolved(
    input: &[f32],
    output: &mut [f32],
    across: &mut [f32],
    (width, height): (usize, usize),
    kernel: &[f32],
    hole: usize,
) {
    let reach = kernel.len() / 2 * hole;
    // The columns whose taps all lie inside the row.
    let inner = reach.min(width)..width.saturating_sub(reach).max(reach.min(width));
    for (line, sums) in input
        .chunks_exact(width)
        .zip(across.chunks_exact_mut(width))
    {
        sums.fill(-0.0);
        // A row narrower than the kernel has no such columns.
        if !inner.is_empty() {
            for (tap, weight) in kernel.iter().enumerate() {
                let shifted = &line[inner.start + tap * hole - reach..];
                for (sum, value) in sums[inner.clone()].iter_mut().zip(shifted) {
                    *sum += weight * value;
                }
            }
        }
        for column in (0..inner.start).chain(inner.end..width) {
            sums[column] = kernel
                .iter()
                .enumerate()
                .map(|(tap, weight)| {
                    weight * line[extended(column, tap, kernel.len(), hole, width)]
                })
                .sum();
        }
    }
    for (row, sums) in output.chunks_exact_mut(width).enumerate() {
        sums.fill(-0.0);
        for (tap, weight) in kernel.iter().enumerate() {
            let near = extended(row, tap, kernel.len(), hole, height) * width;
            for (sum, value) in sums.iter_mut().zip(&across[near..near + width]) {
                *sum += weight * value;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{convolved, extended};

    /// `input` convolved by the definition: every tap clamped, rows then
    /// columns.
    fn defined(
        input: &[f32],
        (width, height): (usize, usize),
        kernel: &[f32],
        hole: usize,
    ) -> Vec<f32> {
        let mut across = vec![0.0_f32; input.len()];
        for row in 0..height {
            for column in 0..width {
                across[row * width + column] = kernel
                    .iter()
                    .enumerate()
                    .map(|(tap, weight)| {
                        weight
                            * input[row * width + extended(column, tap, kernel.len(), hole, width)]
                    })
                    .sum();
            }
        }
        let mut output = vec![0.0_f32; input.len()];
        for row in 0..height {
            for column in 0..width {
                output[row * width + column] = kernel
                    .iter()
                    .enumerate()
                    .map(|(tap, weight)| {
                        weight
                            * across
                                [extended(row, tap, kernel.len(), hole, height) * width + column]
                    })
                    .sum();
            }
        }
        output
    }

    #[test]
    fn the_strided_sums_are_the_definitions_bit_for_bit() {
        let (width, height) = (37, 23);
        let mut state = 5_u32;
        let input: Vec<f32> = (0..width * height)
            .map(|_| {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                f32::from(u16::try_from(state >> 16).expect("16 bits")) / 65_536.0
            })
            .collect();
        let spline = [1.0 / 16.0, 4.0 / 16.0, 6.0 / 16.0, 4.0 / 16.0, 1.0 / 16.0];
        let gaussian = [0.05, 0.1, 0.2, 0.3, 0.2, 0.1, 0.05];
        for (kernel, hole) in [
            (&spline[..], 1),
            (&spline[..], 4),
            (&spline[..], 8),
            // Reaches of 32 and 64: no column's taps all inside a row.
            (&spline[..], 16),
            (&spline[..], 32),
            (&gaussian[..], 1),
        ] {
            let (mut output, mut across) = (vec![0.0_f32; input.len()], vec![0.0_f32; input.len()]);
            convolved(
                &input,
                &mut output,
                &mut across,
                (width, height),
                kernel,
                hole,
            );
            let expected = defined(&input, (width, height), kernel, hole);
            assert_eq!(
                output
                    .iter()
                    .map(|value| value.to_bits())
                    .collect::<Vec<_>>(),
                expected
                    .iter()
                    .map(|value| value.to_bits())
                    .collect::<Vec<_>>(),
                "{kernel:?} with hole {hole}"
            );
        }
    }

    #[test]
    fn a_tap_beyond_the_edge_is_the_edge() {
        assert_eq!(extended(0, 0, 5, 4, 10), 0);
        assert_eq!(extended(9, 4, 5, 4, 10), 9);
        assert_eq!(extended(5, 3, 5, 1, 10), 6);
        assert_eq!(extended(5, 0, 7, 1, 10), 2);
    }

    #[test]
    fn a_kernel_moves_a_point_as_far_as_its_taps_reach() {
        // A point at (3, 2) of a 7 by 5 plane, convolved by a kernel that
        // takes the right-hand neighbour two pixels away (hole 2): the
        // point lands two to the left and two up.
        let mut plane = vec![0.0_f32; 35];
        plane[2 * 7 + 3] = 1.0;
        let (mut output, mut across) = (vec![0.0_f32; 35], vec![0.0_f32; 35]);
        convolved(
            &plane,
            &mut output,
            &mut across,
            (7, 5),
            &[0.0, 0.0, 1.0],
            2,
        );
        // Row 0, column 1.
        assert!((output[1] - 1.0).abs() < f32::EPSILON);
        assert!((output.iter().sum::<f32>() - 1.0).abs() < f32::EPSILON);
    }
}
