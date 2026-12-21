// SPDX-License-Identifier: Apache-2.0

//! Layer surfaces' committed states read from a fuzz input, and the oracle
//! their arrangement is held to: `arrange_layer_surfaces`'s reader and
//! assertions, here so that the crashes it found replay as unit tests.
//!
//! An input is read as the output's width and height, two little-endian
//! `u16`s, then up to [`SURFACES`] surfaces of [`SURFACE`] bytes each: the
//! layer and the anchors (a byte each, their low bits), the width and the
//! height, the four margins and the exclusive zone (little-endian `i32`s),
//! and the exclusive edge (a byte, nought for none). An input that is
//! shorter reads zeros for the rest.

use crate::geometry::{Logical, Rectangle, Size};
use crate::layer_shell::{Anchor, Arrangement, Layer, Margins, arrange};

/// The bytes of one surface.
pub const SURFACE: usize = 31;

/// The most surfaces one input arranges.
pub const SURFACES: usize = 16;

/// The layers, as a byte picks them.
const LAYERS: [Layer; 4] = [Layer::Background, Layer::Bottom, Layer::Top, Layer::Overlay];

/// One surface read from `bytes`.
fn surface(bytes: &[u8; SURFACE]) -> Arrangement {
    let number =
        |at: usize| i32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]]);
    let edge = Anchor::from_bits_truncate(u32::from(bytes[30]));
    Arrangement {
        layer: LAYERS[usize::from(bytes[0] % 4)],
        anchor: Anchor::from_bits_truncate(u32::from(bytes[1])),
        size: Size::new(number(2), number(6)),
        margins: Margins {
            top: number(10),
            right: number(14),
            bottom: number(18),
            left: number(22),
        },
        exclusive_zone: number(26),
        exclusive_edge: (!edge.is_empty()).then_some(edge),
    }
}

/// The output and the surfaces `data` holds.
#[must_use]
pub fn read(data: &[u8]) -> (Size<Logical>, Vec<Arrangement>) {
    let mut bytes = vec![0; 4 + SURFACE * SURFACES];
    let taken = data.len().min(bytes.len());
    bytes[..taken].copy_from_slice(&data[..taken]);
    let output = Size::new(
        i32::from(u16::from_le_bytes([bytes[0], bytes[1]])),
        i32::from(u16::from_le_bytes([bytes[2], bytes[3]])),
    );
    let count = data.len().saturating_sub(4).div_ceil(SURFACE).min(SURFACES);
    let surfaces = bytes[4..4 + SURFACE * count]
        .as_chunks::<SURFACE>()
        .0
        .iter()
        .map(surface)
        .collect();
    (output, surfaces)
}

/// The oracle: `surfaces` arranged on `output`, each prefix of them in
/// turn, places every surface or gives it none, every place has no
/// negative size, the work area lies inside the output, and one surface
/// more never leaves it wider or taller.
///
/// # Panics
///
/// Where one of these does not hold: what the fuzz target is for.
pub fn check(output: Size<Logical>, surfaces: &[Arrangement]) {
    let whole = Rectangle::from_size(output);
    let mut previous = whole;
    for end in 0..=surfaces.len() {
        let arranged = arrange(output, &surfaces[..end]);
        assert_eq!(arranged.placements.len(), end);
        for placement in arranged.placements.iter().flatten() {
            assert!(
                placement.size.width >= 0 && placement.size.height >= 0,
                "{placement:?}"
            );
        }
        let area = arranged.work_area;
        assert!(
            area.intersection(whole) == Some(area) || area.size.is_empty(),
            "{area:?} leaves the output {whole:?}"
        );
        assert!(area.location.x >= 0 && area.location.y >= 0, "{area:?}");
        assert!(
            area.size.width <= previous.size.width && area.size.height <= previous.size.height,
            "{area:?} grew from {previous:?}"
        );
        previous = area;
    }
}

#[cfg(test)]
mod tests {
    use super::{Anchor, SURFACE, check, read};
    use crate::geometry::Size;
    use crate::layer_shell::Layer;

    #[test]
    fn an_input_reads_as_the_output_and_its_surfaces() {
        let mut input = vec![0x00, 0x05, 0x20, 0x03];
        let mut bar = vec![2, 0b1101];
        for number in [0_i32, 32, 0, 21, 0, 0, 32] {
            bar.extend(number.to_le_bytes());
        }
        bar.push(0);
        input.extend(&bar);
        // A second surface cut short: the rest reads as zeros.
        input.extend([7, 0b0100]);
        let (output, surfaces) = read(&input);
        assert_eq!(output, Size::new(1280, 800));
        assert_eq!(surfaces.len(), 2);
        assert_eq!(surfaces[0].layer, Layer::Top);
        assert_eq!(
            surfaces[0].anchor,
            Anchor::Top | Anchor::Left | Anchor::Right
        );
        assert_eq!(surfaces[0].size, Size::new(0, 32));
        assert_eq!(surfaces[0].margins.right, 21);
        assert_eq!(surfaces[0].exclusive_zone, 32);
        assert_eq!(surfaces[0].exclusive_edge, None);
        assert_eq!(surfaces[1].layer, Layer::Overlay);
        assert_eq!(surfaces[1].anchor, Anchor::Left);
        assert_eq!(surfaces[1].exclusive_zone, 0);
        assert_eq!(bar.len(), SURFACE);
        // Nothing past the output's size is no surface.
        assert_eq!(read(&input[..4]).1, []);
        assert_eq!(read(&[]).1, []);
    }

    /// `arrange_layer_surfaces`'s crashes of 2026-12-21: a surface of a
    /// higher layer took the room a lower one's bar needed, the bar was
    /// given no place and gave its zone back, and the work area grew taller
    /// or wider for one surface more.
    #[test]
    fn the_crashes_found_hold_the_work_area_to_what_it_was() {
        let directory = format!(
            "{}/../../fuzz/corpus/arrange_layer_surfaces",
            env!("CARGO_MANIFEST_DIR")
        );
        let mut crashes = 0;
        for entry in std::fs::read_dir(directory).expect("the corpus") {
            let path = entry.expect("an entry").path();
            if path
                .file_name()
                .is_some_and(|name| name.to_string_lossy().starts_with("crash-"))
            {
                let (output, surfaces) = read(&std::fs::read(&path).expect("the input"));
                check(output, &surfaces);
                crashes += 1;
            }
        }
        assert_eq!(crashes, 20);
    }
}
