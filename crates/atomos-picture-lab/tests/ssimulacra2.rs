// SPDX-License-Identifier: Apache-2.0

//! The SSIMULACRA 2 port against what libjxl v0.13.0's code gives: 100 for
//! identical pictures, the refusals of its tool, a picture scored against
//! itself above any distortion of it, and four pairs against the figures
//! libjxl's own `ssimulacra2` tool prints for them -- three of 64 by 64
//! pixels and one of 257 by 263, which every one of the six scales reads
//! and whose sides are odd.

use atomos_picture_lab::ssimulacra2::{Srgb8, Unscored, score};

/// How far the port may be from libjxl's tool. The port computes in
/// upstream's order of operations with its multiply-adds fused, as libjxl's
/// tool does on AVX2, AVX-512 and Arm, so there the two should agree far
/// below this bound; it leaves room for another C library's `cbrtf`, `tan`
/// or `pow`. A tool that runs without fused multiply-adds (SSE4 and older,
/// or Highway's scalar target) rounds its blur and XYB otherwise.
const TOLERANCE: f64 = 0.01;

/// libjxl v0.13.0's `ssimulacra2 ramp.png ramp.png`, as the lab's run of
/// 2026-12-28 printed it (measurement 0486).
const LIBJXL_RAMP_RAMP: f64 = 100.0;

/// libjxl v0.13.0's `ssimulacra2 ramp.png ramp-darker.png`, likewise.
const LIBJXL_RAMP_RAMP_DARKER: f64 = 60.804_796;

/// libjxl v0.13.0's `ssimulacra2 checker.png checker-shifted.png`,
/// likewise.
const LIBJXL_CHECKER_CHECKER_SHIFTED: f64 = 3.150_586;

/// libjxl v0.13.0's `ssimulacra2 texture.png texture-noisy.png`, as the
/// lab's run of 2026-12-28 for record 0486 printed it.
const LIBJXL_TEXTURE_TEXTURE_NOISY: f64 = 93.098_811;

/// The side of the three small pairs' pictures.
const SIDE: u32 = 64;

/// The width and the height of `texture`: odd, and above 256, so that the
/// sixth scale, of 9 by 9 pixels, is read.
const TEXTURE: (u32, u32) = (257, 263);

/// A picture of `width` by `height` pixels whose pixel (x, y) is
/// `pixel(x, y)`.
fn picture(width: u32, height: u32, mut pixel: impl FnMut(u32, u32) -> [u8; 3]) -> Vec<u8> {
    let mut samples = Vec::new();
    for y in 0..height {
        for x in 0..width {
            samples.extend(pixel(x, y));
        }
    }
    samples
}

/// A sample from a number known to fit.
fn sample(value: u32) -> u8 {
    u8::try_from(value).expect("the sample fits a byte")
}

/// `ramp`: pixel (x, y) is (4x, 4y, (2x + 2y) mod 256).
fn ramp() -> Vec<u8> {
    picture(SIDE, SIDE, |x, y| {
        [sample(4 * x), sample(4 * y), sample((2 * x + 2 * y) % 256)]
    })
}

/// `ramp-darker`: each sample of `ramp` less 16, never below 0.
fn ramp_darker() -> Vec<u8> {
    ramp()
        .iter()
        .map(|value| value.saturating_sub(16))
        .collect()
}

/// `checker`'s pixel: squares of 8, (200, 60, 20) where x / 8 + y / 8 is
/// even, (20, 60, 200) where it is odd.
fn checker_pixel(x: u32, y: u32) -> [u8; 3] {
    if (x / 8 + y / 8) % 2 == 0 {
        [200, 60, 20]
    } else {
        [20, 60, 200]
    }
}

/// `checker`.
fn checker() -> Vec<u8> {
    picture(SIDE, SIDE, checker_pixel)
}

/// `checker-shifted`: `checker` with every boundary one pixel to the
/// right, pixel (x, y) that of `checker` at (x - 1, y), x - 1 at least 0.
fn checker_shifted() -> Vec<u8> {
    picture(SIDE, SIDE, |x, y| checker_pixel(x.saturating_sub(1), y))
}

/// `texture`'s pixel (x, y): ((x * x + 3y) mod 256, (7x + y * y) mod 256,
/// 5 (x xor y) mod 256).
fn texture_pixel(x: u32, y: u32) -> [u32; 3] {
    [
        (x * x + 3 * y) % 256,
        (7 * x + y * y) % 256,
        (5 * (x ^ y)) % 256,
    ]
}

/// `texture`.
fn texture() -> Vec<u8> {
    picture(TEXTURE.0, TEXTURE.1, |x, y| texture_pixel(x, y).map(sample))
}

/// `texture-noisy`: `texture` with ((x + 2y + 3k) mod 9) - 4 added to its
/// channel k, held to 0..=255.
fn texture_noisy() -> Vec<u8> {
    picture(TEXTURE.0, TEXTURE.1, |x, y| {
        let mut channel = 0;
        texture_pixel(x, y).map(|value| {
            let noisy = (value + (x + 2 * y + 3 * channel) % 9).saturating_sub(4);
            channel += 1;
            sample(noisy.min(255))
        })
    })
}

/// The score of a pair of `SIDE` by `SIDE` pictures.
fn pair_score(reference: &[u8], distorted: &[u8]) -> f64 {
    let reference = Srgb8::new(SIDE, SIDE, reference).expect("a 64x64 picture");
    let distorted = Srgb8::new(SIDE, SIDE, distorted).expect("a 64x64 picture");
    score(&reference, &distorted).expect("two pictures of one size")
}

/// The port within [`TOLERANCE`] of libjxl's figure.
fn assert_agrees(pair: &str, ours: f64, libjxl: f64) {
    assert!(
        (ours - libjxl).abs() <= TOLERANCE,
        "{pair}: the port gives {ours:.8}, libjxl {libjxl:.8}"
    );
}

/// Verifies: REQ-FORMAT-267. Technique: boundary. Oracle: reference.
/// Upstream's code: identical pictures score exactly 100: every map is
/// zero, so the sum is, and `Msssim::Score` gives 100 for a sum not above zero.
#[test]
fn identical_pictures_score_100() {
    let ramp = ramp();
    let checker = checker();
    for samples in [&ramp, &checker] {
        let ours = pair_score(samples, samples);
        assert_eq!(
            ours.to_bits(),
            100.0f64.to_bits(),
            "identical pictures scored {ours}"
        );
    }
}

/// Verifies: REQ-FORMAT-267. Technique: boundary. Oracle: specification.
/// The tool's bound: an 8 by 8 picture, the least the tool takes, is
/// scored: two scales, the second 4 by 4.
#[test]
fn the_least_picture_scores() {
    let samples = picture(8, 8, |x, y| [sample(x * 30), sample(y * 30), 128]);
    let darker: Vec<u8> = samples
        .iter()
        .map(|value| value.saturating_sub(40))
        .collect();
    let reference = Srgb8::new(8, 8, &samples).expect("an 8x8 picture");
    let distorted = Srgb8::new(8, 8, &darker).expect("an 8x8 picture");
    assert_eq!((reference.width(), reference.height()), (8, 8));
    assert_eq!(
        score(&reference, &reference).map(f64::to_bits),
        Ok(100.0f64.to_bits())
    );
    let distorted_score = score(&reference, &distorted).expect("two pictures of one size");
    assert!(
        distorted_score.is_finite() && distorted_score < 100.0,
        "{distorted_score}"
    );
}

/// Verifies: REQ-FORMAT-267. Technique: fault-injection. Oracle: specification.
/// The tool's refusals: a picture narrower or lower than 8 pixels is
/// refused, as the tool refuses it.
#[test]
fn a_picture_below_8_pixels_is_refused() {
    let samples = vec![0u8; 8 * 7 * 3];
    assert_eq!(
        Srgb8::new(8, 7, &samples).map(|picture| picture.width()),
        Err(Unscored::TooSmall {
            width: 8,
            height: 7
        })
    );
    assert_eq!(
        Srgb8::new(7, 8, &samples).map(|picture| picture.width()),
        Err(Unscored::TooSmall {
            width: 7,
            height: 8
        })
    );
}

/// Verifies: REQ-FORMAT-267. Technique: fault-injection. Oracle: specification.
/// The reader's definition: samples that are not three a pixel are
/// refused.
#[test]
fn samples_not_three_a_pixel_are_refused() {
    for length in [0, 8 * 8 * 3 - 1, 8 * 8 * 3 + 1, 8 * 8 * 4] {
        let samples = vec![0u8; length];
        assert_eq!(
            Srgb8::new(8, 8, &samples).map(|picture| picture.height()),
            Err(Unscored::SampleCount {
                width: 8,
                height: 8,
                samples: length
            })
        );
    }
}

/// Verifies: REQ-FORMAT-267. Technique: fault-injection. Oracle: specification.
/// The tool's refusals: pictures of two sizes are refused, as the tool
/// refuses them.
#[test]
fn pictures_of_two_sizes_are_refused() {
    let small = vec![0u8; 8 * 8 * 3];
    let wide = vec![0u8; 9 * 8 * 3];
    let small = Srgb8::new(8, 8, &small).expect("an 8x8 picture");
    let wide = Srgb8::new(9, 8, &wide).expect("a 9x8 picture");
    assert_eq!(
        score(&small, &wide),
        Err(Unscored::SizesDiffer {
            reference_width: 8,
            reference_height: 8,
            distorted_width: 9,
            distorted_height: 8,
        })
    );
}

/// A small xorshift generator for the property's pictures.
struct Generator(u64);

impl Generator {
    /// The next 64 bits.
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    /// A number in `low..=high`.
    fn between(&mut self, low: u32, high: u32) -> u32 {
        let span = u64::from(high - low) + 1;
        low + u32::try_from(self.next() % span).expect("below the span")
    }
}

/// The distortions the property applies, each changing every picture it is
/// given here.
fn distortions(
    samples: &[u8],
    width: u32,
    generator: &mut Generator,
) -> Vec<(&'static str, Vec<u8>)> {
    let columns = usize::try_from(width).expect("a small width") * 3;
    let amount = u8::try_from(generator.between(8, 48)).expect("below 256");
    let darker = samples
        .iter()
        .map(|value| value.saturating_sub(amount))
        .collect();
    let posterised = samples.iter().map(|value| value & 0xC0).collect();
    let swapped = samples
        .as_chunks::<3>()
        .0
        .iter()
        .flat_map(|&[red, green, blue]| [blue, green, red])
        .collect();
    let shifted = samples
        .chunks_exact(columns)
        .flat_map(|row| {
            row[..3]
                .iter()
                .chain(&row[..columns - 3])
                .copied()
                .collect::<Vec<u8>>()
        })
        .collect();
    let noisy = samples
        .iter()
        .map(|&value| {
            let noise = generator.between(0, 60);
            sample((u32::from(value) + noise).min(255))
        })
        .collect();
    vec![
        ("darker", darker),
        ("posterised", posterised),
        ("red and blue swapped", swapped),
        ("shifted right", shifted),
        ("noisy", noisy),
    ]
}

/// Verifies: REQ-FORMAT-267. Technique: metamorphic. Oracle: relation.
/// The metric's definition: a picture against itself scores 100, above
/// each of five distortions of it.
#[test]
fn a_picture_against_itself_scores_highest() {
    let mut generator = Generator(0x9E37_79B9_7F4A_7C15);
    for _ in 0..12 {
        let width = generator.between(8, 40);
        let height = generator.between(8, 40);
        let samples = noisy_gradients(&mut generator, width, height);
        let reference = Srgb8::new(width, height, &samples).expect("a picture of 8x8 or more");
        let itself = score(&reference, &reference).expect("one size");
        assert_eq!(
            itself.to_bits(),
            100.0f64.to_bits(),
            "{width}x{height} against itself"
        );
        for (name, distorted) in distortions(&samples, width, &mut generator) {
            assert_ne!(distorted, samples, "{name} changed nothing");
            let distorted = Srgb8::new(width, height, &distorted).expect("the same size");
            let distorted_score = score(&reference, &distorted).expect("one size");
            assert!(
                distorted_score.is_finite() && distorted_score < itself,
                "{width}x{height} {name}: {distorted_score} against {itself}"
            );
        }
    }
}

/// A picture of gradients with noise: neither flat nor all noise, its
/// samples between 40 and 255 so that darkening and posterising change
/// them, its red and blue apart so that swapping them does.
fn noisy_gradients(generator: &mut Generator, width: u32, height: u32) -> Vec<u8> {
    let red_step = generator.between(1, 6);
    let blue_step = generator.between(1, 6);
    picture(width, height, |x, y| {
        let grain = generator.between(0, 40);
        [
            sample((40 + red_step * x + grain).min(255)),
            sample((80 + 2 * y + grain / 2).min(255)),
            sample((20 + blue_step * (x + y)).min(255) / 2 + 60),
        ]
    })
}

/// Verifies: REQ-FORMAT-267. Technique: differential. Oracle: reference.
/// libjxl v0.13.0's own tool: `ramp` against itself, as libjxl's tool
/// scores it.
#[test]
fn ramp_against_ramp_agrees_with_libjxl() {
    let ramp = ramp();
    assert_agrees("ramp, ramp", pair_score(&ramp, &ramp), LIBJXL_RAMP_RAMP);
}

/// Verifies: REQ-FORMAT-267. Technique: differential. Oracle: reference.
/// libjxl v0.13.0's own tool: `ramp` against `ramp-darker`, as libjxl's
/// tool scores it.
#[test]
fn ramp_against_ramp_darker_agrees_with_libjxl() {
    assert_agrees(
        "ramp, ramp-darker",
        pair_score(&ramp(), &ramp_darker()),
        LIBJXL_RAMP_RAMP_DARKER,
    );
}

/// Verifies: REQ-FORMAT-267. Technique: differential. Oracle: reference.
/// libjxl v0.13.0's own tool: `checker` against `checker-shifted`, as
/// libjxl's tool scores it.
#[test]
fn checker_against_checker_shifted_agrees_with_libjxl() {
    assert_agrees(
        "checker, checker-shifted",
        pair_score(&checker(), &checker_shifted()),
        LIBJXL_CHECKER_CHECKER_SHIFTED,
    );
}

/// Verifies: REQ-FORMAT-267. Technique: differential. Oracle: reference.
/// libjxl v0.13.0's own tool: `texture` against `texture-noisy`, 257 by
/// 263 pixels -- every scale, each of odd sides -- as libjxl's tool scores
/// it.
#[test]
fn texture_against_texture_noisy_agrees_with_libjxl() {
    let (width, height) = TEXTURE;
    let (texture, texture_noisy) = (texture(), texture_noisy());
    let reference = Srgb8::new(width, height, &texture).expect("a 257x263 picture");
    let distorted = Srgb8::new(width, height, &texture_noisy).expect("a 257x263 picture");
    assert_agrees(
        "texture, texture-noisy",
        score(&reference, &distorted).expect("two pictures of one size"),
        LIBJXL_TEXTURE_TEXTURE_NOISY,
    );
}
