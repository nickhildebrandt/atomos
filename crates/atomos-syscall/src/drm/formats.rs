// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! Written from the kernel's UAPI header `drm/drm_mode.h`
//! (`struct drm_format_modifier_blob`, `struct drm_format_modifier`) and
//! its documentation of a plane's `IN_FORMATS` property (Linux 6.12).
//!
//! The formats a plane scans out, each with the modifiers -- tilings and
//! compressions -- it scans it out in: the blob of a plane's `IN_FORMATS`
//! property read. What a compositor offers its clients for direct
//! scanout (linux-dmabuf's scanout tranches) and allocates its own
//! buffers with is this list, where [`crate::drm::Plane::formats`] names
//! the formats alone.
//!
//! The blob is a header of six `__u32`s -- its version, flags, the number
//! of formats and where they begin, the number of modifier entries and
//! where they begin -- then the formats, a `__u32` fourcc each, and the
//! entries, each a modifier and a bitmask of 64 formats from an offset
//! into the format list: a modifier that applies to more than 64 formats
//! has an entry for each 64. Every number is in the machine's order, as
//! the kernel writes it.

use atomos_syscall_process::Errno;

/// `struct drm_format_modifier_blob`'s size in `__u32`s.
const HEADER: usize = 6;

/// `struct drm_format_modifier`'s size: the bitmask, the offset and its
/// padding, and the modifier.
const ENTRY: usize = 24;

/// A plane's formats, each with its modifiers.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FormatModifiers {
    formats: Vec<(u32, Vec<u64>)>,
}

impl FormatModifiers {
    /// The blob of an `IN_FORMATS` property read.
    ///
    /// # Errors
    ///
    /// [`Errno::INVAL`] where the blob is shorter than its header, says
    /// version 0, places its formats or its entries past its end, or has
    /// an entry whose bitmask names a format past the list's end.
    pub fn read(bytes: &[u8]) -> Result<Self, Errno> {
        let header: [[u8; 4]; HEADER] = *bytes
            .as_chunks::<4>()
            .0
            .first_chunk::<HEADER>()
            .ok_or(Errno::INVAL)?;
        let [
            version,
            _,
            format_count,
            format_offset,
            entry_count,
            entry_offset,
        ] = header.map(u32::from_ne_bytes);
        if version == 0 {
            return Err(Errno::INVAL);
        }
        let formats = region(bytes, format_offset, format_count, 4)?;
        let entries = region(bytes, entry_offset, entry_count, ENTRY)?;
        let mut read: Vec<(u32, Vec<u64>)> = formats
            .as_chunks::<4>()
            .0
            .iter()
            .map(|format| (u32::from_ne_bytes(*format), Vec::new()))
            .collect();
        for entry in entries.as_chunks::<ENTRY>().0 {
            let mask = u64::from_ne_bytes(eight(&entry[..8]));
            let offset = u32::from_ne_bytes([entry[8], entry[9], entry[10], entry[11]]);
            let modifier = u64::from_ne_bytes(eight(&entry[16..24]));
            // The formats from the offset on, one for each bit of the mask:
            // none where the offset is past the list, as is one no usize
            // holds.
            let from = usize::try_from(offset).unwrap_or(usize::MAX);
            let mut named = read.get_mut(from..).unwrap_or_default().iter_mut();
            for bit in 0..u64::BITS {
                let format = named.next();
                if mask & (1 << bit) == 0 {
                    continue;
                }
                let (_, modifiers) = format.ok_or(Errno::INVAL)?;
                if !modifiers.contains(&modifier) {
                    modifiers.push(modifier);
                }
            }
        }
        Ok(Self { formats: read })
    }

    /// The formats, each a DRM fourcc (`drm_fourcc.h`) with the modifiers
    /// it is scanned out in, in the blob's order.
    #[must_use]
    pub fn formats(&self) -> &[(u32, Vec<u64>)] {
        &self.formats
    }

    /// The modifiers `format` is scanned out in: none where the plane
    /// does not scan it out. Called outside this crate by the fuzz target
    /// `read_format_modifiers`.
    #[must_use]
    pub fn modifiers_of(&self, format: u32) -> &[u64] {
        self.formats
            .iter()
            .find(|(each, _)| *each == format)
            .map_or(&[], |(_, modifiers)| modifiers.as_slice())
    }
}

/// The `count` items of `size` bytes each from `offset` in `bytes`.
fn region(bytes: &[u8], offset: u32, count: u32, size: usize) -> Result<&[u8], Errno> {
    let start = usize::try_from(offset).map_err(|_| Errno::INVAL)?;
    let length = usize::try_from(count)
        .ok()
        .and_then(|count| count.checked_mul(size))
        .ok_or(Errno::INVAL)?;
    let end = start.checked_add(length).ok_or(Errno::INVAL)?;
    bytes.get(start..end).ok_or(Errno::INVAL)
}

/// Eight bytes of a slice of eight.
fn eight(bytes: &[u8]) -> [u8; 8] {
    let mut eight = [0; 8];
    eight.copy_from_slice(bytes);
    eight
}

#[cfg(test)]
mod tests {
    use atomos_syscall_process::Errno;
    use proptest::prelude::*;

    use super::FormatModifiers;

    /// `DRM_FORMAT_XRGB8888`.
    const XRGB8888: u32 = u32::from_le_bytes(*b"XR24");

    /// `DRM_FORMAT_ARGB8888`.
    const ARGB8888: u32 = u32::from_le_bytes(*b"AR24");

    /// `DRM_FORMAT_NV12`.
    const NV12: u32 = u32::from_le_bytes(*b"NV12");

    /// `DRM_FORMAT_MOD_LINEAR`.
    const LINEAR: u64 = 0;

    /// `I915_FORMAT_MOD_4_TILED`: vendor 0x01, tiling 9.
    const TILE_4: u64 = 0x0100_0000_0000_0009;

    /// A blob as the kernel writes it: `formats`, then `entries` of a
    /// bitmask, an offset and a modifier.
    fn blob(version: u32, formats: &[u32], entries: &[(u64, u32, u64)]) -> Vec<u8> {
        let count = |length: usize| u32::try_from(length).expect("small");
        let formats_offset = 24;
        let entries_offset = 24 + 4 * formats.len();
        let mut bytes = Vec::new();
        for word in [
            version,
            0,
            count(formats.len()),
            formats_offset,
            count(entries.len()),
            count(entries_offset),
        ] {
            bytes.extend(word.to_ne_bytes());
        }
        for format in formats {
            bytes.extend(format.to_ne_bytes());
        }
        for (mask, offset, modifier) in entries {
            bytes.extend(mask.to_ne_bytes());
            bytes.extend(offset.to_ne_bytes());
            bytes.extend(0_u32.to_ne_bytes());
            bytes.extend(modifier.to_ne_bytes());
        }
        bytes
    }

    #[test]
    fn the_laptop_s_planes_scan_out_what_its_i915_offers() {
        // The test laptop's IN_FORMATS (tests/fixtures/drm): Raptor Lake's
        // three kinds of plane, as its kernel wrote them.
        let fourcc = |name: &str| {
            let mut code = *b"    ";
            code[..name.len()].copy_from_slice(name.as_bytes());
            u32::from_le_bytes(code)
        };
        let codes = |names: &str| names.split(' ').map(fourcc).collect::<Vec<u32>>();
        let read = |bytes: &[u8]| FormatModifiers::read(bytes).expect("the laptop's blob");
        let wide = read(include_bytes!(
            "../../tests/fixtures/drm/in-formats-planes-1-to-3.blob"
        ));
        let narrow = read(include_bytes!(
            "../../tests/fixtures/drm/in-formats-planes-4-and-5.blob"
        ));
        let cursor = read(include_bytes!(
            "../../tests/fixtures/drm/in-formats-cursor.blob"
        ));
        let listed = |read: &FormatModifiers| {
            read.formats()
                .iter()
                .map(|(format, _)| *format)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            listed(&wide),
            codes(
                "C8 RG16 XR24 XB24 AR24 AB24 XR30 XB30 AR30 AB30 XR4H XB4H AR4H AB4H \
                 YUYV YVYU UYVY VYUY NV12 P010 P012 P016 Y210 Y212 Y216 XYUV XV30 XV36 XV48"
            )
        );
        // Planes 4 and 5: neither planar YUV nor half floats.
        assert_eq!(
            listed(&narrow),
            codes(
                "C8 RG16 XR24 XB24 AR24 AB24 XR30 XB30 AR30 AB30 \
                 YUYV YVYU UYVY VYUY Y210 Y212 Y216 XYUV XV30"
            )
        );
        // I915_FORMAT_MOD_*: X, Y, and Gen12's render and media compression
        // and render compression with a clear colour.
        let intel = |tiling: u64| 0x0100_0000_0000_0000 | tiling;
        let (x, y, render, media, clear) = (intel(1), intel(2), intel(6), intel(7), intel(8));
        let compressed = codes("XR24 XB24 AR24 AB24");
        let media_only = codes("YUYV YVYU UYVY VYUY XYUV NV12 P010 P012 P016");
        for plane in [&wide, &narrow] {
            for (format, modifiers) in plane.formats() {
                let expected = if compressed.contains(format) {
                    vec![media, render, clear, y, x, LINEAR]
                } else if media_only.contains(format) {
                    vec![media, y, x, LINEAR]
                } else {
                    vec![y, x, LINEAR]
                };
                assert_eq!(modifiers, &expected, "{format:#x}");
            }
        }
        assert_eq!(cursor.formats(), [(ARGB8888, vec![LINEAR])]);
    }

    #[test]
    fn each_format_has_the_modifiers_whose_bitmask_names_it() {
        let read = FormatModifiers::read(&blob(
            1,
            &[XRGB8888, ARGB8888, NV12],
            &[(0b111, 0, LINEAR), (0b011, 0, TILE_4), (0b001, 0, LINEAR)],
        ))
        .expect("read");
        assert_eq!(
            read.formats(),
            [
                (XRGB8888, vec![LINEAR, TILE_4]),
                (ARGB8888, vec![LINEAR, TILE_4]),
                (NV12, vec![LINEAR]),
            ]
        );
        assert_eq!(read.modifiers_of(NV12), [LINEAR]);
        assert_eq!(read.modifiers_of(u32::from_le_bytes(*b"YUYV")), [0_u64; 0]);
    }

    #[test]
    fn a_modifier_of_more_than_sixty_four_formats_has_an_entry_for_each_sixty_four() {
        let formats: Vec<u32> = (0..70).collect();
        let read = FormatModifiers::read(&blob(
            1,
            &formats,
            &[(u64::MAX, 0, TILE_4), (0b10_0000, 64, TILE_4)],
        ))
        .expect("read");
        assert_eq!(read.modifiers_of(63), [TILE_4]);
        assert_eq!(read.modifiers_of(64), [0_u64; 0]);
        assert_eq!(read.modifiers_of(69), [TILE_4]);
    }

    #[test]
    fn a_blob_that_does_not_hold_together_is_refused() {
        let good = blob(1, &[XRGB8888], &[(1, 0, LINEAR)]);
        assert_eq!(FormatModifiers::read(&good[..23]), Err(Errno::INVAL));
        assert_eq!(
            FormatModifiers::read(&good[..good.len() - 1]),
            Err(Errno::INVAL)
        );
        assert_eq!(
            FormatModifiers::read(&blob(0, &[XRGB8888], &[])),
            Err(Errno::INVAL)
        );
        // A bitmask naming the second of one format.
        assert_eq!(
            FormatModifiers::read(&blob(1, &[XRGB8888], &[(0b10, 0, LINEAR)])),
            Err(Errno::INVAL)
        );
        // Counts and offsets past any length.
        let mut huge = good.clone();
        huge[8..12].copy_from_slice(&u32::MAX.to_ne_bytes());
        assert_eq!(FormatModifiers::read(&huge), Err(Errno::INVAL));
        let mut far = good;
        far[20..24].copy_from_slice(&u32::MAX.to_ne_bytes());
        assert_eq!(FormatModifiers::read(&far), Err(Errno::INVAL));
        // A later version's blob is read by its offsets.
        assert_eq!(
            FormatModifiers::read(&blob(2, &[NV12], &[(1, 0, LINEAR)]))
                .map(|read| read.formats().to_vec()),
            Ok(vec![(NV12, vec![LINEAR])])
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        #[test]
        fn any_bytes_read_or_are_refused_and_no_format_is_read_past_their_end(
            bytes in proptest::collection::vec(any::<u8>(), 0..256),
        ) {
            if let Ok(read) = FormatModifiers::read(&bytes) {
                prop_assert!(read.formats().len() * 4 <= bytes.len());
            }
        }
    }
}
