// SPDX-License-Identifier: Apache-2.0

//! What an image dictionary says to the codec (`ImageAttributes::read`).

mod common;

use atomos_pdf_image::ImageAttributes;

use common::{file, open, stream, stream_object};

/// The attributes `ImageAttributes::read` finds in an image stream whose
/// dictionary holds `entries`.
fn read(entries: &str) -> ImageAttributes {
    let document = open(file(&[stream_object(entries, b"")]));
    ImageAttributes::read(stream(&document, 4).dictionary())
}

/// Verifies: REQ-PDF-21, REQ-PDF-19. Technique: decision-table. Oracle: specification.
/// An image's size and depth as its dictionary states them (ISO 32000-2
/// Table 87); an image mask is one bit and one component whatever
/// `/BitsPerComponent` says (section 8.9.6.2); `/SMaskInData` 1 and 2 put
/// the data's opacity to use, 0 and none do not (Table 89).
#[test]
fn an_image_dictionary_says_its_size_depth_mask_and_opacity() {
    assert_eq!(
        read("/Width 7 /Height 3 /BitsPerComponent 4"),
        ImageAttributes {
            width: 7,
            height: 3,
            bits_per_component: Some(4),
            ..ImageAttributes::default()
        }
    );
    assert_eq!(
        read("/Width 7 /Height 3 /ImageMask true /BitsPerComponent 8"),
        ImageAttributes {
            width: 7,
            height: 3,
            bits_per_component: Some(1),
            components: Some(1),
            mask: true,
            ..ImageAttributes::default()
        }
    );
    for (entry, alpha_in_data) in [
        ("/SMaskInData 1", true),
        ("/SMaskInData 2", true),
        ("/SMaskInData 0", false),
        ("", false),
    ] {
        assert_eq!(read(entry).alpha_in_data, alpha_in_data, "{entry}");
    }
    assert_eq!(read(""), ImageAttributes::default());
}
