// SPDX-License-Identifier: Apache-2.0

//! The job a client asks a scanner for, `scan:ScanSettings`, written as
//! devices read it: the version the scanner said, one region in
//! three-hundredths of an inch, the input, the colour mode, the format
//! twice -- `pwg:DocumentFormat` for devices of eSCL's first versions,
//! `scan:DocumentFormatExt` for later ones, as sane-airscan writes it --
//! the resolution across and down, duplex where the input is the feeder,
//! and the compression where one is chosen.

use std::fmt::Write as _;

use atomos_xml::escaped;

use crate::capabilities::{Input, Mode};
use crate::xml::{PWG, SCAN};

/// A region of the page, in three-hundredths of an inch from its top left
/// corner.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Region {
    /// Its left edge.
    pub x: u32,
    /// Its top edge.
    pub y: u32,
    /// Its width.
    pub width: u32,
    /// Its height.
    pub height: u32,
}

/// The settings of a job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// The version of eSCL the scanner said it speaks.
    pub version: String,
    /// Where the paper is taken from.
    pub input: Input,
    /// Whether both sides of each page are scanned: written for the feeder
    /// alone, the platen having one side.
    pub duplex: bool,
    /// The colour mode.
    pub mode: Mode,
    /// The format of each page, a media type.
    pub format: String,
    /// The resolution, across and down, in dots per inch.
    pub resolution: u32,
    /// The region scanned.
    pub region: Region,
    /// The compression factor, where one is chosen.
    pub compression: Option<u32>,
}

impl Settings {
    /// The settings as a scanner reads them, in UTF-8.
    #[must_use]
    pub fn xml(&self) -> Vec<u8> {
        let Region {
            x,
            y,
            width,
            height,
        } = self.region;
        let format = escaped(&self.format);
        let mut text = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<scan:ScanSettings xmlns:scan=\"{SCAN}\" \
             xmlns:pwg=\"{PWG}\"><pwg:Version>{version}</pwg:Version><pwg:ScanRegions>\
             <pwg:ScanRegion><pwg:Height>{height}</pwg:Height><pwg:ContentRegionUnits>\
             escl:ThreeHundredthsOfInches</pwg:ContentRegionUnits><pwg:Width>{width}</pwg:Width>\
             <pwg:XOffset>{x}</pwg:XOffset><pwg:YOffset>{y}</pwg:YOffset></pwg:ScanRegion>\
             </pwg:ScanRegions><pwg:InputSource>{input}</pwg:InputSource><scan:ColorMode>{mode}\
             </scan:ColorMode><pwg:DocumentFormat>{format}</pwg:DocumentFormat>\
             <scan:DocumentFormatExt>{format}</scan:DocumentFormatExt><scan:XResolution>\
             {resolution}</scan:XResolution><scan:YResolution>{resolution}</scan:YResolution>",
            version = escaped(&self.version),
            input = self.input.word(),
            mode = self.mode.word(),
            resolution = self.resolution,
        );
        if self.input != Input::Platen {
            let _ = write!(text, "<scan:Duplex>{}</scan:Duplex>", self.duplex);
        }
        if let Some(compression) = self.compression {
            let _ = write!(
                text,
                "<scan:CompressionFactor>{compression}</scan:CompressionFactor>"
            );
        }
        text.push_str("</scan:ScanSettings>\n");
        text.into_bytes()
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Region, Settings};
    use crate::capabilities::{Input, Mode};
    use crate::xml::{self, Space};

    /// The fields `xml` says, read back by the crate's own reader: the
    /// version, the input's word, duplex where written, the mode's word,
    /// the two formats, the two resolutions, the region and its units, and
    /// the compression where written.
    fn read_back(xml: &[u8]) -> Vec<Option<String>> {
        let root = xml::read(xml).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            (root.space, root.name.as_str()),
            (Space::Scan, "ScanSettings")
        );
        let region = root
            .child(Space::Pwg, "ScanRegions")
            .and_then(|regions| regions.child(Space::Pwg, "ScanRegion"))
            .expect("a region");
        let text =
            |parent: &xml::Element, space, name| parent.text_of(space, name).map(str::to_owned);
        vec![
            text(&root, Space::Pwg, "Version"),
            text(&root, Space::Pwg, "InputSource"),
            text(&root, Space::Scan, "Duplex"),
            text(&root, Space::Scan, "ColorMode"),
            text(&root, Space::Pwg, "DocumentFormat"),
            text(&root, Space::Scan, "DocumentFormatExt"),
            text(&root, Space::Scan, "XResolution"),
            text(&root, Space::Scan, "YResolution"),
            text(region, Space::Pwg, "XOffset"),
            text(region, Space::Pwg, "YOffset"),
            text(region, Space::Pwg, "Width"),
            text(region, Space::Pwg, "Height"),
            text(region, Space::Pwg, "ContentRegionUnits"),
            text(&root, Space::Scan, "CompressionFactor"),
        ]
    }

    /// What [`read_back`] is to find of `settings`.
    fn expected(settings: &Settings) -> Vec<Option<String>> {
        let some = |text: &str| Some(text.to_owned());
        vec![
            some(&settings.version),
            some(settings.input.word()),
            (settings.input != Input::Platen).then(|| settings.duplex.to_string()),
            some(settings.mode.word()),
            some(&settings.format),
            some(&settings.format),
            some(&settings.resolution.to_string()),
            some(&settings.resolution.to_string()),
            some(&settings.region.x.to_string()),
            some(&settings.region.y.to_string()),
            some(&settings.region.width.to_string()),
            some(&settings.region.height.to_string()),
            some("escl:ThreeHundredthsOfInches"),
            settings
                .compression
                .map(|compression| compression.to_string()),
        ]
    }

    #[test]
    fn settings_are_written_as_a_scanner_reads_them() {
        let settings = Settings {
            version: "2.63".to_owned(),
            input: Input::Platen,
            duplex: false,
            mode: Mode::Rgb24,
            format: "image/jpeg".to_owned(),
            resolution: 300,
            region: Region {
                x: 0,
                y: 0,
                width: 2550,
                height: 3508,
            },
            compression: Some(0),
        };
        let written = String::from_utf8(settings.xml()).expect("UTF-8");
        assert!(
            written.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<scan:ScanSettings "),
            "{written}"
        );
        assert!(
            written.contains(
                "<pwg:ScanRegion><pwg:Height>3508</pwg:Height><pwg:ContentRegionUnits>\
                 escl:ThreeHundredthsOfInches</pwg:ContentRegionUnits><pwg:Width>2550</pwg:Width>\
                 <pwg:XOffset>0</pwg:XOffset><pwg:YOffset>0</pwg:YOffset></pwg:ScanRegion>"
            ),
            "{written}"
        );
        assert!(
            !written.contains("Duplex"),
            "no duplex from the platen: {written}"
        );
        assert_eq!(read_back(written.as_bytes()), expected(&settings));
        let feeder = Settings {
            input: Input::FeederDuplex,
            duplex: true,
            format: "a<b&c".to_owned(),
            compression: None,
            ..settings
        };
        let written = String::from_utf8(feeder.xml()).expect("UTF-8");
        assert!(
            written.contains("<pwg:InputSource>Feeder</pwg:InputSource>"),
            "{written}"
        );
        assert!(
            written.contains("<scan:Duplex>true</scan:Duplex>"),
            "{written}"
        );
        assert!(
            written.contains("<pwg:DocumentFormat>a&lt;b&amp;c</pwg:DocumentFormat>"),
            "{written}"
        );
        assert!(!written.contains("CompressionFactor"), "{written}");
        assert_eq!(read_back(written.as_bytes()), expected(&feeder));
    }

    fn any_settings() -> impl Strategy<Value = Settings> {
        let inputs = prop_oneof![
            Just(Input::Platen),
            Just(Input::Feeder),
            Just(Input::FeederDuplex)
        ];
        let modes = prop_oneof![
            Just(Mode::BlackAndWhite1),
            Just(Mode::Greyscale8),
            Just(Mode::Greyscale16),
            Just(Mode::Rgb24),
            Just(Mode::Rgb48),
        ];
        // Text as a scanner's version and a media type may hold, markup's
        // characters among it; trimmed, as a reader trims what it reads.
        let text = "[ -~]{1,40}"
            .prop_map(|text: String| text.trim().to_owned())
            .prop_filter("not blank", |text| !text.is_empty());
        (
            text.clone(),
            inputs,
            any::<bool>(),
            modes,
            text,
            any::<u32>(),
            any::<[u32; 4]>(),
            any::<Option<u32>>(),
        )
            .prop_map(
                |(
                    version,
                    input,
                    duplex,
                    mode,
                    format,
                    resolution,
                    [x, y, width, height],
                    compression,
                )| Settings {
                    version,
                    input,
                    duplex,
                    mode,
                    format,
                    resolution,
                    region: Region {
                        x,
                        y,
                        width,
                        height,
                    },
                    compression,
                },
            )
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_settings_read_back_give_their_fields(settings in any_settings()) {
            prop_assert_eq!(read_back(&settings.xml()), expected(&settings));
        }
    }
}
