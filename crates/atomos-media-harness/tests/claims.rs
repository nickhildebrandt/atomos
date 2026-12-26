// SPDX-License-Identifier: Apache-2.0

//! The media claims asked of a build machine's GStreamer, on clips the
//! tests make: every path a claim takes on the laptop, the card's among
//! them, run with stand-in tables of the elements a build machine has --
//! a "card" that is the processor's elements under the card's name, its
//! tone-mapping switch one `videoconvertscale` takes -- since a build
//! machine has neither a graphics card nor x264 (decision 0263's seam its
//! tests replace). The machine is a laid-out directory, so RAPL and the
//! overview's devices are not there: what the claims say of their absence
//! is part of what is held.

use std::path::{Path, PathBuf};
use std::str::FromStr as _;
use std::time::Duration;

use atomos_hardware_harness::machine::Machine;
use atomos_hardware_harness::record::{Record, Verdict};
use atomos_media_harness::claims::{Bench, Clip, encoding, fluidity, hdr};
use atomos_media_harness::command::Settings;
use atomos_media_harness::encoders::{Codec, Control, Encoder, Rated, Side, TABLE, Table, Worker};
use atomos_media_harness::graph::{self, Measured};
use gstreamer::prelude::*;

/// SVT-AV1 at its fastest preset, the stand-in tables' AV1 encoder, with
/// no keyframe but its first: on the test picture, whose every frame is
/// alike, the truth is then the windows' rate over the clip.
const AV1: Control = Control::Fixed {
    quality: &[
        ("preset", "12"),
        ("crf", "40"),
        ("intra-period-length", "-1"),
    ],
    rate: Some(Rated {
        settings: &[("preset", "12")],
        kilobits: "target-bitrate",
    }),
};

/// x265 at its fastest preset, with no keyframe but its first.
const HEVC: Control = Control::Fixed {
    quality: &[
        ("speed-preset", "ultrafast"),
        ("option-string", "crf=30:keyint=-1"),
    ],
    rate: Some(Rated {
        settings: &[("speed-preset", "ultrafast")],
        kilobits: "bitrate",
    }),
};

/// An encoder set with a property it does not have.
const REFUSED: Control = Control::Fixed {
    quality: &[("no-such-property", "1")],
    rate: None,
};

/// The processor's elements under the card's name, with a switch of
/// `videoconvertscale` standing in for the card's tone mapping and BT.709
/// asked of its frames, as a mapping hands them on.
const CARD: Worker = Worker {
    side: Side::Card,
    decoders: TABLE.workers[1].decoders,
    converter: "videoconvertscale",
    frames: "video/x-raw,format=I420,colorimetry=bt709",
    tone_mapping: Some(("dither", "none")),
};

/// A build machine's table: the "card" encodes AV1 by SVT-AV1, the
/// processor HEVC by x265 and AV1 by SVT-AV1, and no H.264 encoder is
/// there; AV1 is the codec delivered.
const BUILD_MACHINE: Table = Table {
    workers: [CARD, TABLE.workers[1]],
    encoders: &[
        Encoder {
            factories: &["svtav1enc"],
            codec: Codec::Av1,
            side: Side::Card,
            control: AV1,
        },
        Encoder {
            factories: &["no-such-h264-encoder"],
            codec: Codec::H264,
            side: Side::Processor,
            control: HEVC,
        },
        Encoder {
            factories: &["x265enc"],
            codec: Codec::Hevc,
            side: Side::Processor,
            control: HEVC,
        },
        Encoder {
            factories: &["svtav1enc"],
            codec: Codec::Av1,
            side: Side::Processor,
            control: AV1,
        },
    ],
    delivered: Codec::Av1,
    budget_lines: 240,
};

/// A table whose card decodes nothing and whose processor's encoder of
/// the delivered codec refuses its settings, beside an encoder that
/// takes them.
const LACKING: Table = Table {
    workers: [
        Worker {
            decoders: [&["no-such-decoder"]; 3],
            ..CARD
        },
        TABLE.workers[1],
    ],
    encoders: &[
        Encoder {
            factories: &["svtav1enc"],
            codec: Codec::Av1,
            side: Side::Processor,
            control: REFUSED,
        },
        Encoder {
            factories: &["x265enc"],
            codec: Codec::Hevc,
            side: Side::Processor,
            control: HEVC,
        },
    ],
    delivered: Codec::Av1,
    budget_lines: 240,
};

/// A table whose "card" encodes HEVC at constant quality but refuses a
/// rate, beside the processor's HEVC and an AV1 encoder that refuses its
/// settings: HEVC is delivered.
const RIVALLED: Table = Table {
    workers: [CARD, TABLE.workers[1]],
    encoders: &[
        Encoder {
            factories: &["x265enc"],
            codec: Codec::Hevc,
            side: Side::Card,
            control: Control::Fixed {
                quality: &[("speed-preset", "ultrafast"), ("option-string", "crf=30")],
                rate: Some(Rated {
                    settings: &[("no-such-property", "1")],
                    kilobits: "bitrate",
                }),
            },
        },
        Encoder {
            factories: &["x265enc"],
            codec: Codec::Hevc,
            side: Side::Processor,
            control: HEVC,
        },
        Encoder {
            factories: &["svtav1enc"],
            codec: Codec::Av1,
            side: Side::Processor,
            control: REFUSED,
        },
    ],
    delivered: Codec::Hevc,
    budget_lines: 240,
};

/// A table whose "card" decodes by an element that is no decoder, and
/// whose processor's encoder of the delivered codec offers no
/// constant-quality mode: HEVC is delivered.
const MISBUILT: Table = Table {
    workers: [
        Worker {
            decoders: [&["videoconvert"]; 3],
            ..CARD
        },
        TABLE.workers[1],
    ],
    encoders: &[
        Encoder {
            factories: &["x265enc"],
            codec: Codec::Hevc,
            side: Side::Card,
            control: HEVC,
        },
        Encoder {
            factories: &["x265enc"],
            codec: Codec::Hevc,
            side: Side::Processor,
            control: Control::Modes { quality: &[] },
        },
    ],
    delivered: Codec::Hevc,
    budget_lines: 240,
};

/// A worker whose frames are no caps.
const UNCAPPED: Worker = Worker {
    frames: "video/x-raw,(",
    ..CARD
};

/// A table that has no encoder of the delivered codec on either side.
const UNDELIVERED: Table = Table {
    encoders: &[],
    ..BUILD_MACHINE
};

/// A clip made by GStreamer: `seconds` of a moving test picture of
/// `caps`, encoded by x265 into an MP4 file at `path`.
fn made(path: &Path, seconds: u32, caps: &str, options: &str) {
    graph::started().expect("GStreamer");
    let pipeline = gstreamer::Pipeline::new();
    let elements = [
        gstreamer::ElementFactory::make("videotestsrc")
            .property("num-buffers", i32::try_from(seconds * 24).expect("small"))
            .property_from_str("pattern", "ball")
            .build(),
        gstreamer::ElementFactory::make("capsfilter")
            .property("caps", gstreamer::Caps::from_str(caps).expect("caps"))
            .build(),
        gstreamer::ElementFactory::make("x265enc")
            .property_from_str("speed-preset", "ultrafast")
            .property("option-string", options)
            .build(),
        gstreamer::ElementFactory::make("h265parse").build(),
        gstreamer::ElementFactory::make("mp4mux").build(),
        gstreamer::ElementFactory::make("filesink")
            .property("location", path.to_string_lossy().as_ref())
            .build(),
    ]
    .map(|element| element.expect("made"));
    pipeline.add_many(&elements).expect("added");
    gstreamer::Element::link_many(&elements).expect("linked");
    graph::changed(&pipeline, gstreamer::State::Playing).expect("playing");
    let ended = pipeline
        .bus()
        .expect("a bus")
        .timed_pop_filtered(
            gstreamer::ClockTime::from_seconds(300),
            &[gstreamer::MessageType::Eos, gstreamer::MessageType::Error],
        )
        .expect("an end");
    assert_eq!(ended.type_(), gstreamer::MessageType::Eos, "{ended:?}");
    graph::changed(&pipeline, gstreamer::State::Null).expect("stopped");
}

/// A clip of one keyframe, its first: a window's seek decodes from it, as
/// from a closed group of pictures. x265's own default, groups of 250
/// frames each opened by a clean random access picture, is the case the
/// windows' frame check exists for.
const ONE_KEYFRAME: &str = "keyint=-1";

/// The 8-bit SDR caps of the encoding clips.
const SDR: &str = "video/x-raw,format=I420,width=320,height=240,framerate=24/1";

/// An HDR clip's name as a phone writes it: the date and time of a
/// person's recording, which no record may carry.
const PHONE_CLIP: &str = "PXL_20261201_183012";

/// A corpus under `root`, with an SDR clip and an HDR clip of so many
/// seconds where asked.
fn corpus(root: &Path, sdr_seconds: Option<u32>, hdr_seconds: Option<u32>) -> PathBuf {
    let corpus = root.join("corpus");
    for kind in ["sdr", "hdr"] {
        std::fs::create_dir_all(corpus.join(kind)).expect("made");
    }
    if let Some(seconds) = sdr_seconds {
        made(&corpus.join("sdr/a.mp4"), seconds, SDR, ONE_KEYFRAME);
    }
    if let Some(seconds) = hdr_seconds {
        made(
            &corpus.join(format!("hdr/{PHONE_CLIP}.mp4")),
            seconds,
            "video/x-raw,format=I420_10LE,width=640,height=360,framerate=24/1,colorimetry=bt2100-pq",
            ONE_KEYFRAME,
        );
    }
    corpus
}

/// A RAPL package under `machine`'s root whose counter stands still: every
/// graph's energy reads 0.
fn rapl(machine: &Machine) {
    let package = atomos_hardware_harness::energy::PACKAGE;
    std::fs::create_dir_all(machine.path(package)).expect("laid out");
    machine
        .write(&format!("{package}/energy_uj"), "1000\n")
        .expect("written");
    machine
        .write(&format!("{package}/max_energy_range_uj"), "262143328850\n")
        .expect("written");
}

/// Every encoder of `table`, by its first factory, as a machine that has
/// them all finds them.
fn present(table: &Table) -> Vec<(Encoder, String)> {
    table
        .encoders
        .iter()
        .map(|encoder| (*encoder, encoder.factories[0].to_owned()))
        .collect()
}

fn value(record: &Record, name: &str) -> Option<i64> {
    record
        .measures
        .iter()
        .find(|m| m.name == name)
        .map(|m| m.value)
}

fn settings(corpus: &Path, samples: Option<u32>) -> Settings {
    Settings {
        corpus: Some(corpus.to_owned()),
        samples,
    }
}

/// The encoding claim on a 26 s clip: each encoder's truth, quality and
/// estimates, the "card" read at the processor's size, an encoder the
/// machine lacks said, and the verdict the budget rule gives on the times
/// recorded (the oracle: convertdesign §11's budgets, held where the
/// slowest clip is within).
#[test]
fn encoding_measures_each_encoder_and_holds_the_estimate_budgets_as_recorded() {
    let directory = tempfile::tempdir().expect("a directory");
    let corpus = corpus(directory.path(), Some(26), None);
    let scratch = directory.path().join("scratch");
    std::fs::create_dir_all(&scratch).expect("made");
    let machine = Machine::under(directory.path());
    rapl(&machine);
    let bench = Bench {
        machine: &machine,
        table: &BUILD_MACHINE,
        scratch: &scratch,
    };
    let record = encoding::run(&bench, &settings(&corpus, None));
    assert_eq!(record.claim, "encoding");
    // The journal's line, read back as the controller reads it, names each
    // encoder measured by its side and its factory.
    let read: Record = serde_json::from_str(&record.line()).expect("a record");
    for said in [
        "av1 card: measured by svtav1enc",
        "hevc processor: measured by x265enc",
        "av1 processor: measured by svtav1enc",
    ] {
        assert!(
            read.evidence.iter().any(|line| line == said),
            "{said}: {read:?}"
        );
    }
    for prefix in ["av1-card-1", "hevc-processor-1", "av1-processor-1"] {
        assert!(
            value(&record, &format!("{prefix}-bytes")).is_some_and(|b| b > 0),
            "{prefix}: {record:?}"
        );
        let xpsnr = value(&record, &format!("{prefix}-xpsnr-y")).expect("a quality");
        assert!((20_000..80_000).contains(&xpsnr), "{prefix}: {xpsnr} mdB");
    }
    // The oracle, from the clip's specification: every frame of the test
    // picture is alike and the stand-in encoders make no keyframe but
    // their first, so the windows' rate is the clip's but for that one
    // keyframe, which no window holds (an eighth of x265's bytes here), and
    // the few per cent a 2 s warm-up costs less than a long run. Each
    // estimate lies under the truth by at most that: a doubled count
    // (+1000 per mille) or windows that lost frames (-350) lie far outside.
    for prefix in ["av1-card-1", "hevc-processor-1", "av1-processor-1"] {
        for (k, lowest) in [(12, -150), (4, -200)] {
            let off = value(&record, &format!("{prefix}-estimate-{k}-error")).expect("an estimate");
            assert!(
                (lowest..=50).contains(&off),
                "{prefix} k={k}: {off} per mille"
            );
        }
    }
    assert!(
        value(&record, "av1-card-1-xpsnr-y-at-processor-size").is_some(),
        "{record:?}"
    );
    assert!(value(&record, "av1-card-xpsnr-y-delta-at-equal-size").is_some());
    assert!(value(&record, "h264-like-estimate-12-error-max").is_some());
    assert!(value(&record, "av1-estimate-4-error-bias").is_some());
    assert_eq!(
        value(&record, "av1-card-1-energy-per-minute"),
        Some(0),
        "a counter that stands still"
    );
    assert!(
        record
            .evidence
            .iter()
            .any(|line| line.starts_with("h264 processor: not measured")),
        "{record:?}"
    );
    let slowest = (
        value(&record, "estimate-12-time-max").expect("the headline"),
        value(&record, "estimate-4-time-max").expect("the quick figure"),
    );
    assert_eq!(
        record.measures[0].name, "estimate-12-time-max",
        "led by its headline"
    );
    let within = slowest.0 <= 10_000_000_000 && slowest.1 <= 2_000_000_000;
    assert_eq!(
        record.verdict,
        if within {
            Verdict::Held
        } else {
            Verdict::Failed
        },
        "{record:?}"
    );
}

/// A case of the processor's AV1 encoder on a clip of `lines`, its
/// estimates a second each and 10 per mille off.
fn budgeted(lines: u32) -> encoding::Case {
    let estimate = encoding::Estimate {
        error: 10,
        time: 1_000_000_000,
    };
    encoding::Case {
        clip: 1,
        codec: Codec::Av1,
        side: Side::Processor,
        duration: 26_000_000_000,
        lines,
        truth: Measured {
            bytes: 10_000,
            ..Measured::default()
        },
        xpsnr: 40.0,
        full: Some(estimate),
        quick: Some(estimate),
        at_equal_size: None,
    }
}

/// The build machine's processor encoders alone, as a machine without a
/// card finds them.
fn processor_alone() -> Vec<(Encoder, String)> {
    present(&BUILD_MACHINE)
        .into_iter()
        .filter(|(encoder, _)| encoder.side == Side::Processor)
        .collect()
}

/// `cases` judged on a machine of the processor's encoders alone.
fn judged_alone(cases: &[encoding::Case]) -> Record {
    encoding::judged(
        &BUILD_MACHINE,
        &processor_alone(),
        cases,
        Vec::new(),
        Vec::new(),
    )
}

/// §11's budgets are asked of clips of the table's lines alone, and of
/// none where no such clip was estimated; held at the budgets exactly,
/// failed a nanosecond over (boundaries of the lines and of both budgets).
#[test]
fn the_budgets_ask_only_clips_of_their_lines() {
    let short = judged_alone(&[budgeted(239)]);
    assert_eq!(short.verdict, Verdict::Unmet, "{short:?}");
    assert!(short.evidence.iter().any(|line| line
        == "no av1 estimate on the processor (the default where it encodes) of a clip of at least 240 lines was made, so §11's budgets were not met"));
    let held = judged_alone(&[budgeted(240)]);
    assert_eq!(held.verdict, Verdict::Held, "{held:?}");
    let at = |full: u64, quick: u64| encoding::Case {
        full: Some(encoding::Estimate {
            error: 10,
            time: full,
        }),
        quick: Some(encoding::Estimate {
            error: 10,
            time: quick,
        }),
        ..budgeted(1080)
    };
    // The twelve windows of one clip over the 10 s budget: failed.
    let failed = judged_alone(&[budgeted(240), at(10_000_000_001, 1_000_000_000)]);
    assert_eq!(failed.verdict, Verdict::Failed, "{failed:?}");
    assert!(failed.evidence.iter().any(|line| line.starts_with(
        "estimate-12-time-max: av1 on the processor (the default where it encodes), the slowest of 2 clips 10000 ms against 10000 ms: over"
    )), "{failed:?}");
    assert_eq!(
        judged_alone(&[at(10_000_000_000, 2_000_000_000)]).verdict,
        Verdict::Held
    );
    assert_eq!(
        judged_alone(&[at(10_000_000_000, 2_000_000_001)]).verdict,
        Verdict::Failed
    );
}

/// A card that encodes the codec stays the default though none of its
/// cases was measured, so the processor's fast cases do not hold the
/// budgets in its stead; a case whose processor time was not read records
/// none and says why; every other clip runs the encoders the other way
/// round (partition of the machine's encoders; order).
#[test]
fn the_default_is_the_machine_s_and_an_unread_figure_is_said() {
    let carded = encoding::judged(
        &BUILD_MACHINE,
        &present(&BUILD_MACHINE),
        &[budgeted(1080)],
        Vec::new(),
        Vec::new(),
    );
    assert_eq!(carded.verdict, Verdict::Unmet, "{carded:?}");
    assert!(carded.evidence.iter().any(|line| line
        == "no av1 estimate on the card (the default where it encodes) of a clip of at least 240 lines was made, so §11's budgets were not met"), "{carded:?}");
    // A machine with no encoder of the delivered codec asks no budget.
    let none = encoding::judged(&BUILD_MACHINE, &[], &[], Vec::new(), Vec::new());
    assert_eq!(none.verdict, Verdict::Unmet, "{none:?}");
    assert!(
        none.evidence.contains(
            &"the machine has no av1 encoder, so §11's budgets were not asked".to_owned()
        ),
        "{none:?}"
    );
    let processor = processor_alone();
    assert_eq!(
        encoding::default_side(&present(&BUILD_MACHINE), Codec::Av1),
        Some(Side::Card)
    );
    assert_eq!(
        encoding::default_side(&processor, Codec::Av1),
        Some(Side::Processor)
    );
    assert_eq!(
        encoding::default_side(&processor, Codec::H264),
        Some(Side::Processor)
    );
    assert_eq!(encoding::default_side(&[], Codec::Av1), None);
    let unclocked = encoding::Case {
        truth: Measured {
            bytes: 10_000,
            missing: vec![graph::PROCESSOR_TIME_UNREAD.to_owned()],
            ..Measured::default()
        },
        ..budgeted(1080)
    };
    let said = judged_alone(&[unclocked]);
    assert!(
        said.measures
            .iter()
            .all(|measure| !measure.name.contains("processor-time")
                && !measure.name.contains("energy")),
        "{said:?}"
    );
    assert!(
        said.evidence
            .iter()
            .any(|line| line == "clip 1, av1 processor: the program's processor time was not read"),
        "{said:?}"
    );
    assert_eq!(encoding::ordered(&[1, 2, 3], 1), [&1, &2, &3]);
    assert_eq!(encoding::ordered(&[1, 2, 3], 2), [&3, &2, &1]);
}

/// A clip of x265's own groups of pictures, each opened by a clean
/// random access picture: a window entered at one decodes frames whose
/// timestamps run ahead of them, so it encodes fewer frames than its source
/// presents -- said as such, never recorded as an estimate (the windows'
/// frame check; the cause read from the decoder's output, measurement 0341).
#[test]
fn a_window_whose_frames_do_not_follow_its_source_is_said() {
    let directory = tempfile::tempdir().expect("a directory");
    let path = directory.path().join("open.mp4");
    made(&path, 26, SDR, "");
    let facts =
        graph::facts(&path, atomos_testkit::timeout::Timeout::Start.duration()).expect("read");
    let machine = Machine::under(directory.path());
    let bench = Bench {
        machine: &machine,
        table: &BUILD_MACHINE,
        scratch: directory.path(),
    };
    let clip = Clip {
        path: &path,
        facts: &facts,
        number: 1,
    };
    let x265 = Encoder {
        factories: &["x265enc"],
        codec: Codec::Hevc,
        side: Side::Processor,
        control: HEVC,
    };
    let why =
        atomos_error::said(&encoding::case(&bench, &clip, x265, "x265enc").expect_err("lost"));
    assert!(
        why.starts_with("the window from ")
            && why.contains(" frames where the source presents 48: "),
        "{why}"
    );
}

/// A case of an encoder the machine cannot set fails with why; a rival
/// with no processor's case is passed by; a rival that offers no rate is
/// said (partition of the comparison's inputs).
#[test]
fn what_cannot_be_encoded_or_compared_is_said() {
    let directory = tempfile::tempdir().expect("a directory");
    let corpus = corpus(directory.path(), Some(2), None);
    let path = corpus.join("sdr/a.mp4");
    let machine = Machine::under(directory.path());
    let bench = Bench {
        machine: &machine,
        table: &BUILD_MACHINE,
        scratch: directory.path(),
    };
    graph::started().expect("GStreamer");
    let facts =
        graph::facts(&path, atomos_testkit::timeout::Timeout::Start.duration()).expect("read");
    let clip = Clip {
        path: &path,
        facts: &facts,
        number: 1,
    };
    let refused = Encoder {
        factories: &["x265enc"],
        codec: Codec::Hevc,
        side: Side::Processor,
        control: REFUSED,
    };
    let why = atomos_error::said(
        &encoding::case(&bench, &clip, refused, "x265enc").expect_err("refused"),
    );
    assert!(
        why.contains("x265enc does not take no-such-property=1"),
        "{why}"
    );
    let moded = Encoder {
        factories: &["identity"],
        codec: Codec::Hevc,
        side: Side::Card,
        control: Control::Modes { quality: &[] },
    };
    let why =
        atomos_error::said(&encoding::case(&bench, &clip, moded, "identity").expect_err("no mode"));
    assert_eq!(
        why,
        "identity offers no constant-quality mode (it lists [])"
    );
    let mut cases = vec![encoding::Case {
        clip: 1,
        codec: Codec::Hevc,
        side: Side::Processor,
        duration: facts.duration,
        lines: facts.height,
        truth: Measured {
            bytes: 10_000,
            ..Measured::default()
        },
        xpsnr: 40.0,
        full: None,
        quick: None,
        at_equal_size: None,
    }];
    // The card's own HEVC case, beside which its reading would stand, and
    // the processor's AV1 case, which no AV1 case of the card's stands
    // beside: that rival is passed by.
    cases.push(encoding::Case {
        side: Side::Card,
        ..cases[0].clone()
    });
    cases.push(encoding::Case {
        codec: Codec::Av1,
        ..cases[0].clone()
    });
    let without = Encoder {
        codec: Codec::Av1,
        ..moded
    };
    // And an H.264 rival, which no processor's case stands beside.
    let unmatched = Encoder {
        codec: Codec::H264,
        ..moded
    };
    let troubles = encoding::compared(
        &bench,
        &clip,
        &mut cases,
        &[
            (unmatched, "identity".to_owned()),
            (without, "identity".to_owned()),
            (moded, "identity".to_owned()),
        ],
    );
    assert_eq!(
        troubles,
        [
            "hevc card (identity) at the processor's size: identity offers no bit-rate mode (it lists [])"
        ]
    );
    assert_eq!(cases[0].at_equal_size, None);
}

/// The HDR claim on a 10-bit PQ clip: each side decoded and made SDR, the
/// "card"'s converter switch set where it offers it and the processor
/// said to have no tone mapping; then a table whose card decodes nothing
/// and whose processor's encoder refuses, and one with no encoder of the
/// delivered codec.
#[test]
fn hdr_decodes_and_makes_sdr_on_each_side_and_says_what_it_lacks() {
    let directory = tempfile::tempdir().expect("a directory");
    let corpus = corpus(directory.path(), None, Some(2));
    let machine = Machine::under(directory.path());
    rapl(&machine);
    let bench = |table: &'static Table| Bench {
        machine: &machine,
        table,
        scratch: directory.path(),
    };
    let record = hdr::run(&bench(&BUILD_MACHINE), &settings(&corpus, Some(1)));
    assert_eq!(record.verdict, Verdict::Recorded, "{record:?}");
    assert!(
        record.evidence[0].contains("hevc 640 x 360 at 10 bits, colorimetry bt2100-pq"),
        "{record:?}"
    );
    for side in ["card", "processor"] {
        assert_eq!(
            value(&record, &format!("1-{side}-decode-frames")),
            Some(48),
            "{record:?}"
        );
        assert_eq!(value(&record, &format!("1-{side}-sdr-frames")), Some(48));
        assert!(value(&record, &format!("sdr-{side}-realtime-min")).is_some_and(|v| v > 0));
    }
    assert_eq!(value(&record, "1-card-tone-mapped"), Some(1));
    assert_eq!(value(&record, "1-processor-tone-mapped"), Some(0));
    assert!(
        record
            .evidence
            .iter()
            .any(|line| line.contains("tone-mapped by videoconvertscale's dither"))
    );

    let lacking = hdr::run(&bench(&LACKING), &settings(&corpus, None));
    assert_eq!(lacking.verdict, Verdict::Invalid, "{lacking:?}");
    assert!(
        lacking.evidence.iter().any(|line| line
            == "clip 1: not measured on the card: the machine has none of no-such-decoder")
    );
    assert!(
        lacking
            .evidence
            .iter()
            .any(|line| line.starts_with("clip 1, SDR on the processor: svtav1enc does not take"))
    );
    assert!(value(&lacking, "1-processor-decode-realtime").is_some());

    let undelivered = hdr::run(&bench(&UNDELIVERED), &settings(&corpus, None));
    assert_eq!(undelivered.verdict, Verdict::Unmet, "{undelivered:?}");
    for said in [&record, &lacking, &undelivered] {
        assert!(!said.line().contains(PHONE_CLIP), "{said:?}");
    }
    assert!(
        undelivered
            .evidence
            .iter()
            .any(|line| line == "clip 1: not measured on the processor: it has no av1 encoder")
    );
}

/// The fluidity claim on a laid-out machine: the overview is asked at
/// rest and under each software load the table has -- here its devices
/// are not there, so neither run is judged -- the load's rate is kept, and
/// a load whose encoder refuses its settings is said.
#[test]
fn encode_fluidity_asks_the_overview_at_rest_and_under_each_load() {
    let directory = tempfile::tempdir().expect("a directory");
    let corpus = corpus(directory.path(), Some(2), None);
    let machine = Machine::under(directory.path());
    let bench = Bench {
        machine: &machine,
        table: &LACKING,
        scratch: directory.path(),
    };
    let record = fluidity::run(&bench, &settings(&corpus, Some(1)));
    assert_eq!(record.claim, "encode-fluidity");
    assert!(
        record.evidence[0].starts_with("at rest the overview's claim was"),
        "{record:?}"
    );
    assert!(
        record.evidence.iter().any(|line| line.starts_with(
            "svtav1enc did not load the machine: svtav1enc does not take no-such-property=1"
        )),
        "{record:?}"
    );
    assert!(
        record
            .evidence
            .iter()
            .any(|line| line.starts_with("under x265enc at 3840 x 2160")),
        "{record:?}"
    );
    assert!(
        value(&record, "x265enc-load-frames-per-second").is_some_and(|v| v > 0),
        "{record:?}"
    );
    assert_ne!(
        record.verdict,
        Verdict::Held,
        "a machine with no devices holds nothing"
    );
}

/// A file that is no video is said, never measured, by every claim; a
/// graph not done within its time is said as such.
#[test]
fn a_file_that_is_no_video_and_a_graph_out_of_time_are_said() {
    graph::started().expect("GStreamer");
    let directory = tempfile::tempdir().expect("a directory");
    let corpus = corpus(directory.path(), None, None);
    for kind in ["sdr", "hdr"] {
        std::fs::write(
            corpus.join(kind).join(format!("{PHONE_CLIP}.mp4")),
            b"no video at all",
        )
        .expect("written");
    }
    let machine = Machine::under(directory.path());
    let bench = Bench {
        machine: &machine,
        table: &BUILD_MACHINE,
        scratch: directory.path(),
    };
    let settings = settings(&corpus, None);
    for record in [
        encoding::run(&bench, &settings),
        hdr::run(&bench, &settings),
        fluidity::run(&bench, &settings),
    ] {
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
        assert!(
            record.evidence.iter().any(|line| line.contains("not read")),
            "{record:?}"
        );
    }
    // The HDR clip's path, which the reading's error quotes, is its number.
    let unread = hdr::run(&bench, &settings);
    assert!(!unread.line().contains(PHONE_CLIP), "{unread:?}");
    assert!(
        unread
            .evidence
            .iter()
            .any(|line| line.starts_with("clip 1 not read: ")),
        "{unread:?}"
    );
    // What a graph that should still run said when it ended early.
    assert_eq!(graph::cut(None), None);
    let eos = gstreamer::message::Eos::new();
    assert_eq!(graph::cut(Some(&eos)).as_deref(), Some("its stream ended"));
    let error = gstreamer::message::Error::new(gstreamer::CoreError::Failed, "broken");
    let said = graph::cut(Some(&error)).expect("said");
    assert!(said.contains("broken"), "{said}");
    let none = graph::found(&["no-such-element"]).expect_err("none");
    assert_eq!(
        atomos_error::said(&none),
        "the machine has none of no-such-element"
    );
}

/// An element's enumerated property read by its values' names; the
/// package's counter read across its wrap; a machine without GStreamer
/// said (equivalence classes; boundary of the wrap).
#[test]
fn what_the_graphs_read_besides_frames() {
    graph::started().expect("GStreamer");
    assert!(
        graph::listed("videotestsrc", "pattern")
            .expect("made")
            .contains(&"ball".to_owned())
    );
    assert_eq!(
        graph::listed("videotestsrc", "no-such-property").expect("made"),
        Vec::<String>::new()
    );
    let at = |microjoules| atomos_hardware_harness::energy::Reading {
        at: 0,
        microjoules,
        range: 1_000,
    };
    assert_eq!(graph::consumed(&at(100), &at(300)), Some(200));
    assert_eq!(graph::consumed(&at(900), &at(100)), Some(200));
    assert_eq!(graph::consumed(&at(100), &at(100)), Some(0));
    let directory = tempfile::tempdir().expect("a directory");
    let machine = Machine::under(directory.path());
    // A figure not read is absent and said, never recorded as nought.
    assert_eq!(
        graph::spent([Some(10), Some(25)], [Ok(at(100)), Ok(at(150))]),
        (Some(15), Some(50), Vec::new())
    );
    let unread = || atomos_hardware_harness::energy::Reading::of(&machine, 0);
    assert!(unread().is_err(), "a machine without RAPL");
    let (processor, energy, missing) = graph::spent([None, Some(25)], [unread(), Ok(at(150))]);
    assert_eq!((processor, energy), (None, None));
    assert_eq!(missing[0], graph::PROCESSOR_TIME_UNREAD);
    assert!(
        missing[1].starts_with("the package's energy was not read: "),
        "{missing:?}"
    );
    assert_eq!(missing.len(), 2);
    let backwards = atomos_hardware_harness::energy::Reading {
        at: 0,
        microjoules: 100,
        range: 0,
    };
    assert_eq!(
        graph::spent([Some(1), Some(1)], [Ok(at(900)), Ok(backwards)]),
        (Some(0), None, vec![graph::ENERGY_UNCOUNTED.to_owned()])
    );
    let unstarted = atomos_media_harness::claims::run(
        atomos_media_harness::command::Claim::Hdr,
        &Bench {
            machine: &machine,
            table: &BUILD_MACHINE,
            scratch: directory.path(),
        },
        &settings(directory.path(), None),
        Err(graph::Error::Started(gstreamer::glib::Error::new(
            gstreamer::CoreError::Failed,
            "no registry",
        ))),
    );
    assert_eq!(unstarted.verdict, Verdict::Unmet);
    assert_eq!(unstarted.claim, "hdr");
    assert!(
        unstarted.evidence[0]
            .starts_with("GStreamer is not on this machine: GStreamer did not start"),
        "{unstarted:?}"
    );
}

/// The truth's graph (into Matroska) and a window's (into nothing) count
/// one stream format: the whole clip encoded either way counts the same
/// bytes, to the byte, and those are the bytes Matroska stored, read back
/// by its demuxer. x265 runs on one thread, so that its two encodes are
/// alike by construction.
#[test]
fn the_truth_and_a_window_count_one_stream_format() {
    let directory = tempfile::tempdir().expect("a directory");
    let corpus = corpus(directory.path(), Some(2), None);
    let path = corpus.join("sdr/a.mp4");
    let machine = Machine::under(directory.path());
    let limit = atomos_testkit::timeout::Timeout::Start.duration();
    let facts = graph::facts(&path, limit).expect("read");
    let counted_job = graph::Job {
        path: &path,
        facts: &facts,
        worker: &CARD,
        encoder: Some(graph::Encoding {
            factory: "x265enc".to_owned(),
            codec: Codec::Hevc,
            settings: vec![("option-string", "pools=none:frame-threads=1".to_owned())],
        }),
        size: None,
        converter: Vec::new(),
        window: None,
        output: None,
    };
    let truth_file = directory.path().join("truth.mkv");
    let filed_job = graph::Job {
        output: Some(&truth_file),
        ..counted_job.clone()
    };
    let filed = graph::measured(&machine, &filed_job, limit).expect("encoded");
    let counted = graph::measured(&machine, &counted_job, limit).expect("encoded");
    assert!(filed.bytes > 0);
    assert_eq!(
        (filed.bytes, filed.frames),
        (counted.bytes, counted.frames),
        "into Matroska {filed:?}, into nothing {counted:?}"
    );
    let stored = graph::facts(&truth_file, limit).expect("read back");
    let stored_bytes: u64 = stored.packets.iter().map(|(_, bytes)| bytes).sum();
    assert_eq!(stored_bytes, filed.bytes);
}

/// A graph asked to end within no time is out of time; a judgement of
/// two streams of other lengths, or of a file that is no stream, is said,
/// never measured.
#[test]
fn a_graph_out_of_time_or_unpaired_is_said() {
    let directory = tempfile::tempdir().expect("a directory");
    let corpus = corpus(directory.path(), Some(2), None);
    let path = corpus.join("sdr/a.mp4");
    let machine = Machine::under(directory.path());
    graph::started().expect("GStreamer");
    let facts =
        graph::facts(&path, atomos_testkit::timeout::Timeout::Start.duration()).expect("read");
    // An encode of 48 frames is not over the instant it starts: a graph
    // asked to end within no time at all is said to be out of time.
    let job = graph::Job {
        path: &path,
        facts: &facts,
        worker: &CARD,
        encoder: Some(graph::Encoding {
            factory: "x265enc".to_owned(),
            codec: Codec::Hevc,
            settings: Vec::new(),
        }),
        size: None,
        converter: Vec::new(),
        window: None,
        output: None,
    };
    let late = graph::measured(&machine, &job, Duration::from_secs(0)).expect_err("no end");
    assert_eq!(
        atomos_error::said(&late),
        "the graph did not end within 0 s"
    );
    // A judgement of two streams of other lengths, and of a file that is
    // no stream: said, never measured. The second's branch is never
    // linked, so its frame is waited for its whole time before the bus is
    // asked why.
    let longer = directory.path().join("longer.mp4");
    made(&longer, 3, SDR, ONE_KEYFRAME);
    let unpaired = graph::judged(
        &CARD,
        &path,
        &facts,
        &longer,
        Codec::Hevc,
        (320, 240),
        graph::FRAME_WAIT,
    )
    .expect_err("unpaired");
    assert!(
        matches!(
            unpaired,
            graph::Error::Unpaired {
                source_frames: 48,
                encoded: 49
            }
        ),
        "{unpaired:?}"
    );
    let garbage = directory.path().join("garbage.mkv");
    std::fs::write(&garbage, b"no stream at all").expect("written");
    let broken = graph::judged(
        &CARD,
        &path,
        &facts,
        &garbage,
        Codec::Hevc,
        (320, 240),
        atomos_testkit::timeout::Timeout::Answer.duration(),
    )
    .expect_err("no stream");
    assert!(matches!(broken, graph::Error::Stream { .. }), "{broken:?}");
}

/// A clip too short for any window, encoded by a "card" that refuses a
/// rate and an encoder that refuses its settings: each said, the clip's
/// other figures kept, no estimate and no budget asked.
#[test]
fn encoding_says_each_encoder_it_could_not_measure() {
    let directory = tempfile::tempdir().expect("a directory");
    let corpus = corpus(directory.path(), Some(2), None);
    let machine = Machine::under(directory.path());
    let record = encoding::run(
        &Bench {
            machine: &machine,
            table: &RIVALLED,
            scratch: directory.path(),
        },
        &settings(&corpus, None),
    );
    assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
    assert!(
        value(&record, "hevc-card-1-bytes").is_some_and(|bytes| bytes > 0),
        "{record:?}"
    );
    assert_eq!(value(&record, "hevc-card-1-estimate-12-error"), None);
    assert_eq!(value(&record, "hevc-card-1-energy-per-minute"), None);
    for said in [
        "clip 1, av1 processor (svtav1enc): svtav1enc does not take no-such-property=1",
        "clip 1, hevc card (x265enc) at the processor's size: x265enc does not take no-such-property=1",
        "no hevc estimate on the card (the default where it encodes) of a clip of at least 240 lines was made, so §11's budgets were not met",
    ] {
        assert!(
            record.evidence.iter().any(|line| line.starts_with(said)),
            "{said}: {record:?}"
        );
    }
}

/// A "card" whose decoder is no decoder, and a processor's encoder with no
/// constant-quality mode: each said, nothing measured of either SDR.
#[test]
fn hdr_says_a_graph_it_could_not_build() {
    let directory = tempfile::tempdir().expect("a directory");
    let corpus = corpus(directory.path(), None, Some(2));
    let machine = Machine::under(directory.path());
    let record = hdr::run(
        &Bench {
            machine: &machine,
            table: &MISBUILT,
            scratch: directory.path(),
        },
        &settings(&corpus, None),
    );
    assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
    assert!(
        value(&record, "1-processor-decode-frames").is_some(),
        "{record:?}"
    );
    assert_eq!(value(&record, "1-processor-decode-energy-per-minute"), None);
    for said in [
        "clip 1, decoding on the card: the graph was not built: ",
        "clip 1, SDR on the card: the graph was not built: ",
        "clip 1, SDR on the processor: x265enc offers no constant-quality mode (it lists [])",
        "clip 1, decoding on the processor: the package's energy was not read: ",
    ] {
        assert!(
            record.evidence.iter().any(|line| line.starts_with(said)),
            "{said}: {record:?}"
        );
    }
}

/// A file that is not there, frames that are no caps, a graph that only
/// converts, and a window of a file without video, whose demuxer never
/// gives a pad to link: each said or measured as it is.
#[test]
fn graphs_at_their_edges() {
    let directory = tempfile::tempdir().expect("a directory");
    let corpus = corpus(directory.path(), Some(2), None);
    let path = corpus.join("sdr/a.mp4");
    let machine = Machine::under(directory.path());
    graph::started().expect("GStreamer");
    let missing = graph::facts(
        &directory.path().join("missing.mp4"),
        atomos_testkit::timeout::Timeout::Start.duration(),
    )
    .expect_err("no file");
    assert!(matches!(missing, graph::Error::Built(_)), "{missing:?}");
    assert!(matches!(
        graph::rate_modes("no-such-element"),
        Err(graph::Error::Built(_))
    ));
    let facts =
        graph::facts(&path, atomos_testkit::timeout::Timeout::Start.duration()).expect("read");
    let converting = graph::Job {
        path: &path,
        facts: &facts,
        worker: &CARD,
        encoder: None,
        size: Some((160, 120)),
        converter: Vec::new(),
        window: None,
        output: None,
    };
    let converted = graph::measured(
        &machine,
        &converting,
        atomos_testkit::timeout::Timeout::Start.duration(),
    )
    .expect("converted");
    assert_eq!(converted.frames, 48);
    assert!(converted.caps.contains("width=(int)160"), "{converted:?}");
    let uncapped = graph::Job {
        worker: &UNCAPPED,
        ..converting.clone()
    };
    let refused = graph::measured(
        &machine,
        &uncapped,
        atomos_testkit::timeout::Timeout::Start.duration(),
    )
    .expect_err("no caps");
    assert!(matches!(refused, graph::Error::Built(_)), "{refused:?}");
    let soundless = directory.path().join("sound.mkv");
    sound(&soundless);
    let written = directory.path().join("unlinked.mkv");
    let unlinked = graph::Job {
        path: &soundless,
        encoder: Some(graph::Encoding {
            factory: "x265enc".to_owned(),
            codec: Codec::Hevc,
            settings: Vec::new(),
        }),
        size: None,
        window: Some(atomos_media_harness::estimate::Window {
            from: 0,
            start: 0,
            end: 1_000_000_000,
        }),
        output: Some(&written),
        ..converting
    };
    let late = graph::measured(&machine, &unlinked, Duration::from_secs(1)).expect_err("no pad");
    assert_eq!(
        atomos_error::said(&late),
        "the graph did not end within 1 s"
    );
    // The graph paused before its pad failed to come, its file sink holding
    // the output open; one that did not start is stopped, and the file
    // closed with it.
    assert!(
        written.exists(),
        "the file sink opened {}",
        written.display()
    );
    assert!(
        !held(&written),
        "a graph that did not start keeps {} open",
        written.display()
    );
}

/// Whether a descriptor of this process names `file`, as the kernel names
/// it: its path with no link in it.
fn held(file: &Path) -> bool {
    let file = std::fs::canonicalize(file).expect("the file's own path");
    std::fs::read_dir("/proc/self/fd")
        .expect("this process's descriptors")
        .filter_map(Result::ok)
        .filter_map(|entry| std::fs::read_link(entry.path()).ok())
        .any(|target| target == file)
}

/// A second of sound alone, Opus in Matroska, at `path`.
fn sound(path: &Path) {
    let pipeline = gstreamer::Pipeline::new();
    let elements = [
        gstreamer::ElementFactory::make("audiotestsrc")
            .property("num-buffers", 50)
            .build(),
        gstreamer::ElementFactory::make("audioconvert").build(),
        gstreamer::ElementFactory::make("opusenc").build(),
        gstreamer::ElementFactory::make("matroskamux").build(),
        gstreamer::ElementFactory::make("filesink")
            .property("location", path.to_string_lossy().as_ref())
            .build(),
    ]
    .map(|element| element.expect("made"));
    pipeline.add_many(&elements).expect("added");
    gstreamer::Element::link_many(&elements).expect("linked");
    graph::changed(&pipeline, gstreamer::State::Playing).expect("playing");
    let ended = pipeline
        .bus()
        .expect("a bus")
        .timed_pop_filtered(
            gstreamer::ClockTime::from_seconds(60),
            &[gstreamer::MessageType::Eos, gstreamer::MessageType::Error],
        )
        .expect("an end");
    assert_eq!(ended.type_(), gstreamer::MessageType::Eos, "{ended:?}");
    graph::changed(&pipeline, gstreamer::State::Null).expect("stopped");
}

/// Verifies: REQ-CI-6085. Technique: scenario. Oracle: observation.
/// SVT-AV1's encoders opened and closed on two threads at once, a hundred
/// times each, by the graphs' one way of changing state: every change is
/// made and the program lives. SVT-AV1 2.3.0 clears, fills and frees one
/// table of the process's for every encoder it opens and closes, unguarded,
/// and graphs changing state at once ended this program by `SIGSEGV`
/// (measurement 0413).
#[test]
fn encoders_open_and_close_on_two_threads_at_once() {
    graph::started().expect("GStreamer");
    let cycled = || {
        let encoder = gstreamer::ElementFactory::make("svtav1enc")
            .build()
            .expect("made");
        (0..100)
            .flat_map(|_| [gstreamer::State::Ready, gstreamer::State::Null])
            .filter(|state| {
                graph::changed(&encoder, *state) == Ok(gstreamer::StateChangeSuccess::Success)
            })
            .count()
    };
    let changes: usize = std::thread::scope(|scope| {
        let threads = [scope.spawn(cycled), scope.spawn(cycled)];
        threads
            .into_iter()
            .map(|thread| thread.join().expect("ended"))
            .sum()
    });
    assert_eq!(changes, 400);
}
