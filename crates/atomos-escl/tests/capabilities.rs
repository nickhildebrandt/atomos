// SPDX-License-Identifier: Apache-2.0

//! A scanner's capabilities, read from the `LiDE 400`'s recording and from
//! documents made by hand for each of their forms -- and refused where they
//! are no capabilities, whatever their bytes.

mod common;

use std::fmt::Write as _;

use atomos_escl::Malformed;
use atomos_escl::capabilities::{Capabilities, Compression, Input, Mode, Unknown, read};
use atomos_testkit::escl::Device;
use proptest::prelude::*;

use common::{PWG, SCAN};

/// Capabilities of version 2.0 and model "Test" holding `body`.
fn capabilities_with(body: &str) -> String {
    common::document(
        "scan",
        "pwg",
        "ScannerCapabilities",
        &format!("<pwg:Version>2.0</pwg:Version><pwg:MakeAndModel>Test</pwg:MakeAndModel>{body}"),
    )
}

/// A source's capabilities `name`, of an A4 page's size, holding `inner`.
fn caps(name: &str, inner: &str) -> String {
    format!(
        "<scan:{name}><scan:MinWidth>16</scan:MinWidth><scan:MaxWidth>2550</scan:MaxWidth>\
         <scan:MinHeight>16</scan:MinHeight><scan:MaxHeight>4200</scan:MaxHeight>{inner}\
         </scan:{name}>"
    )
}

/// A platen whose one setting profile holds `profile`.
fn platen(profile: &str) -> String {
    format!(
        "<scan:Platen>{}</scan:Platen>",
        caps(
            "PlatenInputCaps",
            &format!(
                "<scan:SettingProfiles><scan:SettingProfile>{profile}</scan:SettingProfile></scan:SettingProfiles>"
            )
        )
    )
}

fn capabilities_read(text: &str) -> Capabilities {
    read(text.as_bytes()).unwrap_or_else(|error| panic!("{text}: {}", atomos_journal::said(&error)))
}

fn refused(text: &str) -> Malformed {
    read(text.as_bytes()).expect_err("refused")
}

#[test]
fn the_lide_400s_recording_is_read_whole() {
    let read = read(Device::lide_400().capabilities())
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    assert_eq!(read.version, "2.63");
    assert_eq!(read.make_and_model, "Canon LiDE 400");
    assert_eq!(read.serial_number.as_deref(), Some("NotAvailable"));
    assert_eq!(
        read.uuid.as_deref(),
        Some("00000000-0000-1000-8000-001912000000")
    );
    assert_eq!(
        read.compression,
        Some(Compression {
            min: 0,
            max: 1,
            normal: 1,
            step: 1
        })
    );
    assert_eq!(read.sources.len(), 1);
    let platen = &read.sources[0];
    assert_eq!(platen.input, Input::Platen);
    assert_eq!(
        (
            platen.min_width,
            platen.max_width,
            platen.min_height,
            platen.max_height
        ),
        (1, 2550, 1, 3508)
    );
    assert_eq!(platen.modes, [Mode::Greyscale8, Mode::Rgb24]);
    assert_eq!(platen.formats, ["image/jpeg", "application/pdf"]);
    assert_eq!(
        platen.resolutions,
        [75, 100, 150, 200, 300, 600, 1200, 2400, 4800]
    );
    assert_eq!(
        platen.intents,
        ["Document", "Photo", "Preview", "TextAndGraphic", "Auto"]
    );
}

#[test]
fn a_feeder_is_read_as_its_one_side_and_its_two() {
    let both = capabilities_read(&capabilities_with(&format!(
        "<scan:Adf>{}{}</scan:Adf>",
        caps("AdfSimplexInputCaps", ""),
        caps("AdfDuplexInputCaps", "")
    )));
    let inputs = |read: &Capabilities| {
        read.sources
            .iter()
            .map(|source| source.input)
            .collect::<Vec<_>>()
    };
    assert_eq!(inputs(&both), [Input::Feeder, Input::FeederDuplex]);
    assert_eq!(both.compression, None);
    assert_eq!(
        (both.serial_number.as_ref(), both.uuid.as_ref()),
        (None, None)
    );
    // Duplex named among its options, with no source of its own: the one
    // side's, both sides.
    let optioned = capabilities_read(&capabilities_with(&format!(
        "<scan:Platen>{}</scan:Platen><scan:Adf>{}<scan:AdfOptions><scan:AdfOption>\
         DetectPaperLoaded</scan:AdfOption><scan:AdfOption> Duplex </scan:AdfOption>\
         </scan:AdfOptions></scan:Adf>",
        caps("PlatenInputCaps", ""),
        caps("AdfSimplexInputCaps", "")
    )));
    assert_eq!(
        inputs(&optioned),
        [Input::Platen, Input::Feeder, Input::FeederDuplex]
    );
    assert_eq!(
        optioned.sources[2].max_height,
        optioned.sources[1].max_height
    );
    for (adf, expected) in [
        (
            format!(
                "<scan:Adf>{}<scan:AdfOptions><scan:AdfOption>DetectPaperLoaded</scan:AdfOption>\
                 </scan:AdfOptions></scan:Adf>",
                caps("AdfSimplexInputCaps", "")
            ),
            vec![Input::Feeder],
        ),
        (
            format!("<scan:Adf>{}</scan:Adf>", caps("AdfSimplexInputCaps", "")),
            vec![Input::Feeder],
        ),
        (
            format!("<scan:Adf>{}</scan:Adf>", caps("AdfDuplexInputCaps", "")),
            vec![Input::FeederDuplex],
        ),
    ] {
        assert_eq!(
            inputs(&capabilities_read(&capabilities_with(&adf))),
            expected,
            "{adf}"
        );
    }
    // A feeder's side of no size is refused, as the platen's is.
    for side in ["AdfSimplexInputCaps", "AdfDuplexInputCaps"] {
        assert!(matches!(
            refused(&capabilities_with(&format!(
                "<scan:Adf><scan:{side}/></scan:Adf>"
            ))),
            Malformed::Missing {
                element: "scan:MinWidth"
            }
        ));
    }
    assert!(matches!(
        refused(&capabilities_with(
            "<scan:Adf><scan:AdfOptions/></scan:Adf><scan:Platen/>"
        )),
        Malformed::Missing {
            element: "scan:Platen or scan:Adf"
        }
    ));
}

#[test]
fn profiles_are_merged_their_formats_said_once_in_lower_case() {
    let read = capabilities_read(&capabilities_with(&format!(
        "<scan:Platen>{}</scan:Platen>",
        caps(
            "PlatenInputCaps",
            "<scan:SettingProfiles><scan:SettingProfile><scan:ColorModes><scan:ColorMode>RGB24\
             </scan:ColorMode><scan:ColorMode>CMYK32</scan:ColorMode><scan:ColorMode>RGB24\
             </scan:ColorMode></scan:ColorModes><scan:DocumentFormats><pwg:DocumentFormat>\
             Image/JPEG</pwg:DocumentFormat><scan:DocumentFormatExt>image/jpeg\
             </scan:DocumentFormatExt><scan:DocumentFormatExt> </scan:DocumentFormatExt>\
             <scan:DocumentFormat>image/gif</scan:DocumentFormat></scan:DocumentFormats>\
             </scan:SettingProfile><scan:SettingProfile><scan:ColorModes><scan:ColorMode>\
             BlackAndWhite1</scan:ColorMode></scan:ColorModes><scan:DocumentFormats>\
             <scan:DocumentFormatExt>image/png</scan:DocumentFormatExt></scan:DocumentFormats>\
             </scan:SettingProfile></scan:SettingProfiles><scan:SupportedIntents><scan:Intent>\
             Photo</scan:Intent><scan:Intent>Photo</scan:Intent><scan:Intent> </scan:Intent>\
             </scan:SupportedIntents>"
        )
    )));
    let source = &read.sources[0];
    assert_eq!(source.modes, [Mode::Rgb24, Mode::BlackAndWhite1]);
    assert_eq!(source.formats, ["image/jpeg", "image/png"]);
    assert_eq!(source.intents, ["Photo"]);
    assert_eq!(source.resolutions, [] as [u32; 0]);
}

#[test]
fn resolutions_are_read_discrete_and_from_ranges() {
    let resolutions = |supported: &str| {
        capabilities_read(&capabilities_with(&platen(&format!(
            "<scan:SupportedResolutions>{supported}</scan:SupportedResolutions>"
        ))))
        .sources[0]
            .resolutions
            .clone()
    };
    let discrete = |pairs: &[(u32, u32)]| {
        let mut listed = String::new();
        for (across, down) in pairs {
            let _ = write!(
                listed,
                "<scan:DiscreteResolution><scan:XResolution>{across}</scan:XResolution>\
                 <scan:YResolution>{down}</scan:YResolution></scan:DiscreteResolution>"
            );
        }
        format!("<scan:DiscreteResolutions>{listed}</scan:DiscreteResolutions>")
    };
    let range = |across: (u32, u32, u32), down: (u32, u32, u32)| {
        let values = |name: &str, (min, max, step): (u32, u32, u32)| {
            format!(
                "<scan:{name}><scan:Min>{min}</scan:Min><scan:Max>{max}</scan:Max><scan:Normal>\
                 {min}</scan:Normal><scan:Step>{step}</scan:Step></scan:{name}>"
            )
        };
        format!(
            "<scan:ResolutionRange>{}{}</scan:ResolutionRange>",
            values("XResolutionRange", across),
            values("YResolutionRange", down)
        )
    };
    // The same across and down alone, from the lowest, each once.
    assert_eq!(
        resolutions(&discrete(&[(600, 600), (300, 300), (300, 600), (300, 300)])),
        [300, 600]
    );
    // A range's values that are the other's too.
    assert_eq!(
        resolutions(&range((100, 600, 100), (100, 600, 50))),
        [100, 200, 300, 400, 500, 600]
    );
    assert_eq!(
        resolutions(&range((100, 600, 100), (200, 400, 200))),
        [200, 400]
    );
    // 64 values are kept whole; 65 keep the usual ones and their ends.
    assert_eq!(resolutions(&range((1, 64, 1), (1, 64, 1))).len(), 64);
    assert_eq!(
        resolutions(&range((10, 650, 10), (10, 650, 10))),
        [10, 100, 150, 200, 240, 300, 400, 600, 650]
    );
    assert_eq!(
        resolutions(&range((75, 4801, 1), (1, 9600, 1))),
        [
            75, 100, 150, 200, 240, 300, 400, 600, 1200, 2400, 4800, 4801
        ]
    );
    // A last value off the step is not one.
    assert_eq!(
        resolutions(&range((100, 350, 100), (1, 9600, 1))),
        [100, 200, 300]
    );
    assert_eq!(
        resolutions(&format!(
            "{}{}",
            discrete(&[(75, 75)]),
            range((300, 300, 1), (300, 300, 1))
        )),
        [75, 300]
    );
    // A range of no step, or upside down, or half of one, is refused.
    let refused_range = |supported: &str| {
        refused(&capabilities_with(&platen(&format!(
            "<scan:SupportedResolutions>{supported}</scan:SupportedResolutions>"
        ))))
    };
    assert!(matches!(
        refused_range(&range((100, 600, 0), (100, 600, 1))),
        Malformed::Invalid {
            element: "scan:XResolutionRange"
        }
    ));
    assert!(matches!(
        refused_range(&range((100, 600, 1), (600, 100, 1))),
        Malformed::Invalid {
            element: "scan:YResolutionRange"
        }
    ));
    assert!(matches!(
        refused_range("<scan:ResolutionRange></scan:ResolutionRange>"),
        Malformed::Missing {
            element: "scan:XResolutionRange"
        }
    ));
    assert!(matches!(
        refused_range(&discrete(&[(300, 0)]).replace("<scan:YResolution>0</scan:YResolution>", "")),
        Malformed::Missing {
            element: "scan:YResolution"
        }
    ));
}

#[test]
fn what_a_document_must_hold_and_does_not_is_refused_and_named() {
    let headless = |body: &str| {
        format!(
            "<scan:ScannerCapabilities xmlns:scan=\"{SCAN}\" xmlns:pwg=\"{PWG}\">{body}\
             </scan:ScannerCapabilities>"
        )
    };
    let missing = |text: &str| match refused(text) {
        Malformed::Missing { element } => element,
        other => panic!("{text}: {}", atomos_journal::said(&other)),
    };
    let invalid = |text: &str| match refused(text) {
        Malformed::Invalid { element } => element,
        other => panic!("{text}: {}", atomos_journal::said(&other)),
    };
    assert_eq!(
        missing(&headless("<pwg:MakeAndModel>a</pwg:MakeAndModel>")),
        "pwg:Version"
    );
    assert_eq!(
        missing(&headless(
            "<pwg:Version>2.0</pwg:Version><pwg:MakeAndModel> </pwg:MakeAndModel>"
        )),
        "pwg:MakeAndModel"
    );
    assert_eq!(missing(&capabilities_with("")), "scan:Platen or scan:Adf");
    let sized = |body: &str| {
        capabilities_with(&format!(
            "<scan:Platen><scan:PlatenInputCaps>{body}</scan:PlatenInputCaps></scan:Platen>"
        ))
    };
    assert_eq!(missing(&sized("")), "scan:MinWidth");
    assert_eq!(
        missing(&sized(
            "<scan:MinWidth>1</scan:MinWidth><scan:MaxWidth>2</scan:MaxWidth>"
        )),
        "scan:MinHeight"
    );
    assert_eq!(
        invalid(&sized("<scan:MinWidth>one</scan:MinWidth>")),
        "scan:MinWidth"
    );
    assert_eq!(
        invalid(&sized("<scan:MinWidth>-1</scan:MinWidth>")),
        "scan:MinWidth"
    );
    let bounded = |width: (u32, u32), height: (u32, u32)| {
        sized(&format!(
            "<scan:MinWidth>{}</scan:MinWidth><scan:MaxWidth>{}</scan:MaxWidth><scan:MinHeight>{}\
             </scan:MinHeight><scan:MaxHeight>{}</scan:MaxHeight>",
            width.0, width.1, height.0, height.1
        ))
    };
    assert_eq!(
        invalid(&bounded((3, 2), (1, 2))),
        "scan:MaxWidth or scan:MaxHeight"
    );
    assert_eq!(
        invalid(&bounded((1, 2), (3, 2))),
        "scan:MaxWidth or scan:MaxHeight"
    );
    assert_eq!(
        capabilities_read(&bounded((2, 2), (2, 2))).sources[0].max_width,
        2
    );
    let compressed = |values: &str| {
        capabilities_with(&format!(
            "{}<scan:CompressionFactorSupport>{values}</scan:CompressionFactorSupport>",
            platen("")
        ))
    };
    assert_eq!(
        missing(&compressed(
            "<scan:Min>0</scan:Min><scan:Max>1</scan:Max><scan:Normal>1</scan:Normal>"
        )),
        "scan:Step"
    );
    assert_eq!(
        invalid(&compressed(
            "<scan:Min>2</scan:Min><scan:Max>1</scan:Max><scan:Normal>1</scan:Normal><scan:Step>1</scan:Step>"
        )),
        "scan:CompressionFactorSupport"
    );
    assert!(matches!(
        refused(&format!("<scan:ScannerStatus xmlns:scan=\"{SCAN}\"/>")),
        Malformed::Unexpected {
            expected: "scan:ScannerCapabilities"
        }
    ));
    assert!(matches!(
        refused("<ScannerCapabilities/>"),
        Malformed::Unexpected { .. }
    ));
    assert!(matches!(refused("<!DOCTYPE a><a/>"), Malformed::Declared));
}

#[test]
fn a_colour_mode_is_its_word_and_back() {
    for (mode, word) in [
        (Mode::BlackAndWhite1, "BlackAndWhite1"),
        (Mode::Greyscale8, "Grayscale8"),
        (Mode::Greyscale16, "Grayscale16"),
        (Mode::Rgb24, "RGB24"),
        (Mode::Rgb48, "RGB48"),
    ] {
        assert_eq!(mode.word(), word);
        assert_eq!(word.parse(), Ok(mode));
    }
    assert_eq!("rgb24".parse::<Mode>(), Err(Unknown));
    assert_eq!(Unknown.to_string(), "no colour mode eSCL names");
    assert_eq!(
        [Input::Platen, Input::Feeder, Input::FeederDuplex].map(Input::word),
        ["Platen", "Feeder", "Feeder"]
    );
}

#[test]
fn every_refusal_says_what_it_refuses() {
    let syntax = refused("<a></b>");
    let said = [
        (Malformed::Oversized, "a document longer than 1 MiB"),
        (Malformed::Deep, "elements nested more than 32 deep"),
        (Malformed::Crowded, "more than 10,000 elements"),
        (Malformed::Long, "an element's text longer than 4 KiB"),
        (Malformed::Declared, "a document type declaration"),
        (
            Malformed::Entity,
            "a reference to an entity other than XML's five and a character's",
        ),
        (
            Malformed::Unended,
            "the document ends before its root element does, or has none",
        ),
        (Malformed::Roots, "a second root element"),
        (
            Malformed::Unexpected { expected: "x:Y" },
            "the document is no x:Y",
        ),
        (
            Malformed::Missing { element: "x:Y" },
            "no x:Y, which the document must hold",
        ),
        (
            Malformed::Invalid { element: "x:Y" },
            "a x:Y that is no value of its kind",
        ),
        (
            Malformed::Location,
            "a Location that is no path beginning with '/' in printable ASCII",
        ),
        (
            Malformed::Base,
            "a base address that is no http or https address",
        ),
    ];
    for (error, expected) in said {
        assert_eq!(error.to_string(), expected);
    }
    assert!(
        syntax
            .to_string()
            .starts_with("no well-formed XML at byte "),
        "{syntax}"
    );
    let whole = atomos_journal::said(&syntax);
    assert!(
        whole.len() > syntax.to_string().len(),
        "its cause said: {whole}"
    );
}

proptest! {
    #[test]
    fn reading_any_bytes_ends_in_capabilities_or_a_refusal(bytes in proptest::collection::vec(any::<u8>(), 0..2048)) {
        let _ = read(&bytes);
    }

    #[test]
    fn the_recording_with_any_byte_changed_is_read_or_refused(at in any::<prop::sample::Index>(), byte in any::<u8>()) {
        let mut recording = Device::lide_400().capabilities().to_vec();
        let at = at.index(recording.len());
        recording[at] = byte;
        let _ = read(&recording);
    }
}
