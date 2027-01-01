// SPDX-License-Identifier: Apache-2.0

//! The line's component lists and the FFmpeg recipes that name them
//! (decision 0399, point 4; the briefs ffmpegrecipe and ffmpegone): each
//! list read, each FFmpeg recipe read with it alone, the one build of every
//! image carrying every codec of atomos Media's playback -- those under
//! patent pools among them -- and every format Debian's GStreamer played or
//! the reason it is left out, and the corpus build its encoders.

use std::collections::BTreeSet;

use atomos_recipe::components::{self, Class, ComponentList};
use atomos_recipe::effective::Requested;
use atomos_recipe::reason::Reason;
use atomos_recipe::system::Build;
use atomos_recipe::value::Word;
use atomos_recipe::{Recipe, read, read_with};
use atomos_testkit::golden;

const HERE: &str = env!("CARGO_MANIFEST_DIR");

/// The line's FFmpeg list.
fn ffmpeg_list() -> ComponentList {
    atomos_base_line::component_lists()
        .expect("the line's lists")
        .into_iter()
        .find_map(|(name, list)| (name == "ffmpeg").then_some(list))
        .expect("the FFmpeg list")
}

/// What `recipe`'s `disable: everything` is held to.
fn whole(recipe: &Recipe) -> Requested {
    recipe
        .build
        .switches()
        .iter()
        .filter_map(|switch| switch.held().ok())
        .find(|held| held.key == "components")
        .cloned()
        .expect("the whole set held")
}

/// The components `build` of `list` carries, as `<class> <name>`.
fn carried(list: &ComponentList, build: &str) -> BTreeSet<String> {
    list.carried(build)
        .expect("a build of the list")
        .iter()
        .map(|component| format!("{} {}", component.class, component.name))
        .collect()
}

/// The components `list` leaves out, as `<class> <name>`.
fn left_out(list: &ComponentList) -> BTreeSet<String> {
    list.left_out()
        .iter()
        .map(|off| format!("{} {}", off.class, off.name))
        .collect()
}

/// Each of `more` as an owned set.
fn set_of(more: &[&str]) -> BTreeSet<String> {
    more.iter().map(|&one| one.to_owned()).collect()
}

/// Requirement: each FFmpeg recipe is held to its component list's build
/// whole: every component the list carries for it, but a selected one, is
/// one of its switches, and its `--disable-everything` is held to the
/// list's set -- one list, read by the recipes and by the binding's table
/// (the brief ffmpegrecipe, Do 6; decision 0399, point 9). Technique: each
/// of the two recipes against the list. Oracle: the list itself.
#[test]
fn each_ffmpeg_build_passes_and_holds_exactly_its_list_s_components() {
    let list = ffmpeg_list();
    assert_eq!(
        list.builds().iter().map(Word::as_str).collect::<Vec<_>>(),
        ["image", "corpus"]
    );
    let line = atomos_base_line::recipes().expect("the line's recipes");
    for (recipe, build) in [("ffmpeg", "image"), ("ffmpeg-corpus", "corpus")] {
        let recipe = line
            .iter()
            .find(|read| read.name.as_str() == recipe)
            .expect("the recipe");
        assert_eq!(
            whole(recipe).value,
            list.effective(build),
            "{}",
            recipe.name
        );
        let passed: Vec<String> = recipe
            .build
            .switches()
            .iter()
            .filter_map(|switch| switch.spelled().strip_prefix("--enable-"))
            .filter_map(|spelled| spelled.split_once('='))
            .filter(|(class, _)| Class::named(class).is_some())
            .map(|(class, name)| format!("{class} {name}"))
            .collect();
        let unselected: Vec<String> = list
            .carried(build)
            .expect("a build")
            .iter()
            .filter(|component| !component.selected)
            .map(|component| format!("{} {}", component.class, component.name))
            .collect();
        assert_eq!(passed, unselected, "{}", recipe.name);
    }
    assert!(
        !line
            .iter()
            .any(|recipe| recipe.name.as_str() == "ffmpeg-pool"),
        "one build of every image"
    );
}

/// The codecs under patent pools that decision 0399 point 4 named for the
/// pool build, now the one build's: decoders, parsers, VA-API's
/// accelerations and encoders (D-20261229-1147-10).
const POOL_CODECS: [&str; 13] = [
    "decoder aac",
    "decoder aac_latm",
    "decoder h264",
    "decoder hevc",
    "encoder aac",
    "encoder h264_vaapi",
    "encoder hevc_vaapi",
    "hwaccel h264_vaapi",
    "hwaccel hevc_vaapi",
    "parser aac",
    "parser aac_latm",
    "parser h264",
    "parser hevc",
];

/// fmt-1 (a), D-20261230-1909, with norms-r26's `mpeg1video` and
/// `mp2float` for `mp2`: the formats GStreamer played that 0399's first
/// list lacked, each the one build's.
const FMT_1: [&str; 36] = [
    "decoder ac3",
    "decoder amrnb",
    "decoder amrwb",
    "decoder dvvideo",
    "decoder eac3",
    "decoder h263",
    "decoder mp2float",
    "decoder mpeg1video",
    "decoder mpeg2video",
    "decoder mpeg4",
    "decoder pcm_alaw",
    "decoder pcm_dvd",
    "decoder pcm_mulaw",
    "decoder pcm_s16be",
    "decoder pcm_s24be",
    "decoder pcm_s32be",
    "decoder vc1",
    "decoder wmalossless",
    "decoder wmapro",
    "decoder wmav1",
    "decoder wmav2",
    "decoder wmavoice",
    "decoder wmv1",
    "decoder wmv2",
    "decoder wmv3",
    "demuxer aiff",
    "demuxer amr",
    "demuxer asf",
    "demuxer avi",
    "demuxer dv",
    "demuxer mpegps",
    "parser ac3",
    "parser h263",
    "parser mpeg4video",
    "parser mpegvideo",
    "parser vc1",
];

/// fmt-1's encoders and muxers of the corpus build (its Do 6), in 9.1's
/// names: the program stream's muxer is `mpeg1system` (`-f mpeg`), 3GP's
/// `tgp` (`-f 3gp`).
const FMT_1_CORPUS: [&str; 23] = [
    "encoder ac3",
    "encoder dvvideo",
    "encoder eac3",
    "encoder h263",
    "encoder mjpeg",
    "encoder mp2",
    "encoder mpeg1video",
    "encoder mpeg2video",
    "encoder mpeg4",
    "encoder pcm_alaw",
    "encoder pcm_mulaw",
    "encoder pcm_s16be",
    "encoder pcm_s24be",
    "encoder wmav1",
    "encoder wmav2",
    "encoder wmv1",
    "encoder wmv2",
    "muxer aiff",
    "muxer asf",
    "muxer avi",
    "muxer dv",
    "muxer mpeg1system",
    "muxer tgp",
];

/// Requirement: the one build of every image carries H.264's, HEVC's and
/// AAC's decoders, parsers, VA-API accelerations and encoders -- no
/// consent asked, no build of its own -- and fmt-1's formats; libswscale's
/// `scale` filter and the corpus's own encoders and muxers are the corpus
/// build's alone; the image library's still pictures and `WavPack` are the
/// one build's, whose filters are exactly those named (decision 0399,
/// points 4 and 8 as amended; D-20261229-1147-10; fmt-1; 0421). Technique:
/// the decisions' named components against each build. Oracle: the
/// decisions' lists.
#[test]
fn the_one_build_carries_every_codec_of_playback_and_the_corpus_its_encoders() {
    let list = ffmpeg_list();
    let image = carried(&list, "image");
    let corpus = carried(&list, "corpus");
    for named in POOL_CODECS.iter().chain(&FMT_1) {
        assert!(image.contains(*named), "{named}");
    }
    for corpus_only in FMT_1_CORPUS.iter().chain(&[
        "filter scale",
        "encoder libopenh264",
        "encoder libkvazaar",
        "encoder libtheora",
        "encoder wavpack",
    ]) {
        assert!(!image.contains(*corpus_only), "{corpus_only}");
        assert!(corpus.contains(*corpus_only), "{corpus_only}");
    }
    assert!(image.is_subset(&corpus));
    for still in [
        "gif", "qoi", "pbm", "pgm", "ppm", "pam", "pfm", "phm", "targa", "xbm", "xpm", "dds",
        "hdr", "exr",
    ] {
        assert!(image.contains(&format!("decoder {still}")), "{still}");
    }
    for named in ["decoder wavpack", "demuxer wv", "encoder flac"] {
        assert!(image.contains(named), "{named}");
    }
    // No scaling, turning or rate filter of VA-API's or software's (taken
    // out on 2026-12-27).
    let filters: BTreeSet<&str> = image
        .iter()
        .filter_map(|component| component.strip_prefix("filter "))
        .collect();
    assert_eq!(
        filters,
        [
            "bwdif",
            "deinterlace_vaapi",
            "format",
            "palettegen",
            "paletteuse"
        ]
        .into()
    );
}

/// The decoders the list leaves out, each with its reason: open departures
/// from D-20261227-0926-4 ("at least as good as GStreamer") -- the four
/// formats of pat-1, with the owner, and the twelve picture codecs of video
/// tracks the brief 05-ownframes carries (the coordinator's ruling 1 on
/// ffmpegone's review: PNG, TIFF and JPEG 2000 frames by atomos's own
/// crates in the worker, the others judged by what GStreamer played);
/// Motion JPEG, whose frames are atomos-jpeg's (0421 point 2, fmt-1); and
/// the decoders of a codec another decoder of the same codec is found
/// before, and `mp2`, which would be found before `mp2float` (0399 point 4,
/// built minimal; norms-r26).
const LEFT_OUT: [(&str, &str); 27] = [
    ("aac_fixed", "decision 0399"),
    ("ac3_fixed", "decision 0399"),
    ("amv", "open D-20261227-0926-4"),
    ("bmp", "open D-20261227-0926-4"),
    ("dca", "open D-20261227-0926-4"),
    ("jpeg2000", "open D-20261227-0926-4"),
    ("mjpeg", "decision 0421"),
    ("mjpegb", "open D-20261227-0926-4"),
    ("mlp", "open D-20261227-0926-4"),
    ("mp2", "decision 0399"),
    ("mp3", "decision 0399"),
    ("mp3adu", "decision 0399"),
    ("mp3on4", "decision 0399"),
    ("mpegvideo", "decision 0399"),
    ("msmpeg4v1", "open D-20261227-0926-4"),
    ("msmpeg4v2", "open D-20261227-0926-4"),
    ("msmpeg4v3", "open D-20261227-0926-4"),
    ("mxpeg", "open D-20261227-0926-4"),
    ("pcx", "open D-20261227-0926-4"),
    ("pgmyuv", "open D-20261227-0926-4"),
    ("png", "open D-20261227-0926-4"),
    ("prores", "open D-20261227-0926-4"),
    ("sgi", "open D-20261227-0926-4"),
    ("sp5x", "open D-20261227-0926-4"),
    ("sunrast", "open D-20261227-0926-4"),
    ("tiff", "open D-20261227-0926-4"),
    ("truehd", "open D-20261227-0926-4"),
];

/// Requirement: every decoder and demuxer Debian 13's GStreamer plugged to
/// play -- its registry read with the sets the images carried, in FFmpeg
/// 9.1's names -- is the one build's or left out with why, and what is left
/// out is exactly the open departures from D-20261227-0926-4 ("at least as
/// good as GStreamer"), each naming its carrier -- pat-1's four formats and
/// the twelve picture codecs of video tracks the brief 05-ownframes carries
/// (the coordinator's ruling 1 on ffmpegone's review) -- Motion JPEG
/// (fmt-1), and the decoders never chosen (fmt-2 (a), the coordinator's
/// ruling of 2026-12-31; norms-r26). Technique: the measurement's rows
/// against the list.
/// Oracle: the registry's rows (ffmpegone lab, atomos-build7 and
/// atomos-build11, 2027-01-01).
#[test]
fn every_format_debian_s_gstreamer_played_is_carried_or_left_out_with_why() {
    let list = ffmpeg_list();
    let image = carried(&list, "image");
    let off = left_out(&list);
    let text = std::fs::read_to_string(
        std::path::Path::new(HERE).join("tests/fixtures/gstreamer/plays.tsv"),
    )
    .expect("the measurement");
    let rows: Vec<(String, String)> = text
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| {
            let mut fields = line.split('\t');
            let class = fields.next().expect("a class");
            let name = fields.next().expect("a name");
            let by = fields.next().expect("the elements");
            assert!(!by.is_empty(), "{line}");
            (format!("{class} {name}"), line.to_owned())
        })
        .collect();
    assert_eq!(rows.len(), 298, "the registry read whole");
    for (component, line) in &rows {
        assert!(
            image.contains(component) != off.contains(component),
            "carried or left out: {line}"
        );
    }
    assert_eq!(
        list.left_out()
            .iter()
            .map(|off| {
                let reason = match &off.reason {
                    Reason::Decision(decision) => format!("decision {}", decision.as_str()),
                    Reason::Open(decision) => format!("open {}", decision.as_str()),
                    other => panic!("{}: {other:?}", off.name),
                };
                (off.class, off.name.as_str(), reason)
            })
            .collect::<Vec<_>>(),
        LEFT_OUT
            .iter()
            .map(|&(name, reason)| (Class::Decoder, name, reason.to_owned()))
            .collect::<Vec<_>>()
    );
    for off in list.left_out() {
        if matches!(off.reason, Reason::Open(_)) {
            let why = off.why.as_str();
            assert!(
                why.contains("pat-1") || (why.contains("05-ownframes") && why.contains("M22.831")),
                "{}: an open departure names its carrier: {why}",
                off.name
            );
        }
    }
}

/// The components of `file`, one of FFmpeg's generated lists of what a
/// library registers (`libavcodec/codec_list.c` and the rest), as
/// `<class> <name>`: each `&ff_<name>_<class>,` line, and of libavfilter's
/// list each `&ff_<kind>_<name>,` line, its kind `vf`, `af`, `vsrc`,
/// `asrc`, `vsink` or `asink`.
fn registered(file: &str) -> BTreeSet<String> {
    let path = std::path::Path::new(HERE)
        .join("tests/fixtures/effective/ffmpeg")
        .join(file);
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("{file}: {}", atomos_error::said(&error)));
    let filters = file.ends_with("filter_list");
    text.lines()
        .filter_map(|line| line.trim().strip_prefix("&ff_"))
        .filter_map(|entry| entry.strip_suffix(','))
        .map(|entry| {
            if filters {
                let (_, name) = entry.split_once('_').expect("ff_<kind>_<name>");
                format!("{} {name}", Class::Filter)
            } else {
                let (name, class) = entry.rsplit_once('_').expect("ff_<name>_<class>");
                let class = Class::named(class).unwrap_or_else(|| panic!("{file}: {class}"));
                format!("{class} {name}")
            }
        })
        .collect()
}

/// `set`'s components of `class`.
fn of_class(set: &BTreeSet<String>, class: Class) -> BTreeSet<String> {
    let prefix = format!("{class} ");
    set.iter()
        .filter(|component| component.starts_with(&prefix))
        .cloned()
        .collect()
}

/// Requirement: the libraries each build made register exactly the
/// components its list carries -- libavcodec's codec and parser lists,
/// libavformat's demuxer, muxer and protocol lists, and libavcodec's
/// bitstream filters and libavfilter's filters beside their own, which are
/// no component -- so that the one build's libavcodec finds H.264's, HEVC's
/// and AAC's decoders and no Motion JPEG decoder (the brief ffmpegone's
/// tests; decision 0399, points 4 and 9). Technique: the lists FFmpeg
/// 9.1's configure generated from each recipe's switches, read. Oracle:
/// the lists, against the component list (ffmpegone lab, atomos-build17,
/// 2027-01-01).
#[test]
fn each_build_s_libraries_register_exactly_its_list_s_components() {
    let list = ffmpeg_list();
    for (build, lists) in [("image", "image-lists"), ("corpus", "corpus-lists")] {
        let listed = carried(&list, build);
        let codecs = registered(&format!("{lists}/libavcodec-codec_list"));
        assert_eq!(
            of_class(&codecs, Class::Decoder)
                .union(&of_class(&codecs, Class::Encoder))
                .cloned()
                .collect::<BTreeSet<_>>(),
            codecs,
            "{build}: codecs alone"
        );
        for class in [Class::Decoder, Class::Encoder] {
            assert_eq!(
                of_class(&codecs, class),
                of_class(&listed, class),
                "{build}"
            );
        }
        for (file, class) in [
            ("libavcodec-parser_list", Class::Parser),
            ("libavformat-demuxer_list", Class::Demuxer),
            ("libavformat-muxer_list", Class::Muxer),
            ("libavformat-protocol_list", Class::Protocol),
        ] {
            assert_eq!(
                registered(&format!("{lists}/{file}")),
                of_class(&listed, class),
                "{build} {file}"
            );
        }
        // libavfilter's own four filters (`configure:8804-8808@n9.1`), its
        // sources and sinks, whose symbols `ff_asrc_abuffer` and
        // `ff_asink_abuffer`, `ff_vsrc_buffer` and `ff_vsink_buffer` read as
        // two names, and libavcodec's own two bitstream filters, a filter
        // chain's source and sink (`configure:8809-8813@n9.1`): built with
        // the libraries, and no component.
        for (file, class, own) in [
            (
                "libavcodec-bsf_list",
                Class::Bsf,
                ["bsf sink", "bsf source"].as_slice(),
            ),
            (
                "libavfilter-filter_list",
                Class::Filter,
                ["filter abuffer", "filter buffer"].as_slice(),
            ),
        ] {
            let made = registered(&format!("{lists}/{file}"));
            let wanted = of_class(&listed, class);
            assert_eq!(
                made.difference(&wanted).cloned().collect::<BTreeSet<_>>(),
                set_of(own),
                "{build} {file}"
            );
            assert!(wanted.is_subset(&made), "{build} {file}");
        }
    }
    let codecs = registered("image-lists/libavcodec-codec_list");
    for named in ["decoder h264", "decoder hevc", "decoder aac"] {
        assert!(codecs.contains(named), "{named}");
    }
    assert!(!codecs.contains("decoder mjpeg"));
}

/// The switches of the line's recipe `name` that are none of its list's
/// components, as spelled, and its inputs, by recipe.
fn own_switches_and_inputs(
    line: &[Recipe],
    name: &str,
) -> (Recipe, BTreeSet<String>, BTreeSet<String>) {
    let recipe = line
        .iter()
        .find(|read| read.name.as_str() == name)
        .expect("the recipe")
        .clone();
    let switches = (recipe.build.switches().iter())
        .map(|switch| switch.spelled().to_owned())
        .filter(|spelled| {
            (spelled.strip_prefix("--enable-"))
                .and_then(|rest| rest.split_once('='))
                .is_none_or(|(class, _)| Class::named(class).is_none())
        })
        .collect();
    let inputs = (recipe.inputs.iter())
        .map(|input| input.recipe.to_string())
        .collect();
    (recipe, switches, inputs)
}

/// Requirement: FFmpeg's two builds are one release built two ways: they
/// name one source and one configure -- its records, the compilers it is
/// given and its licence -- and their own switches and inputs differ
/// exactly by the corpus's build suffix, libswscale and the `ffmpeg`
/// program, and its three encoder libraries with their inputs -- so that
/// nothing else drifts between them (decision 0399, point 4; the block
/// ffmpegrecipe's review of 2026-12-29, finding 4). Technique: the set
/// differences of the one build against the corpus build. Oracle: the
/// decision's two builds.
#[test]
fn the_two_ffmpeg_builds_differ_by_the_corpus_s_suffix_program_and_libraries_alone() {
    let line = atomos_base_line::recipes().expect("the line's recipes");
    let (image, image_switches, image_inputs) = own_switches_and_inputs(&line, "ffmpeg");
    let (corpus, corpus_switches, corpus_inputs) = own_switches_and_inputs(&line, "ffmpeg-corpus");
    assert_eq!(corpus.source, image.source);
    // One configure's records, compilers given as its options -- held to
    // what its make fragment says it took -- and licence.
    let configure = |recipe: &Recipe| {
        let Build::Configure(own) = &recipe.build else {
            panic!("{}: a configure build", recipe.name);
        };
        (
            own.records().to_vec(),
            own.compiler().cloned(),
            own.licence().cloned(),
        )
    };
    assert!(
        configure(&image).1.is_some(),
        "FFmpeg is given the compilers"
    );
    assert_eq!(configure(&corpus), configure(&image));
    assert!(
        !image_switches
            .iter()
            .any(|switch| switch.starts_with("--build-suffix")),
        "FFmpeg's own library names"
    );
    assert_eq!(
        corpus_switches
            .difference(&image_switches)
            .cloned()
            .collect::<BTreeSet<_>>(),
        set_of(&[
            "--build-suffix=_corpus",
            "--enable-swscale",
            "--enable-ffmpeg",
            "--enable-libopenh264",
            "--enable-libkvazaar",
            "--enable-libtheora",
        ])
    );
    assert_eq!(
        image_switches
            .difference(&corpus_switches)
            .cloned()
            .collect::<BTreeSet<_>>(),
        set_of(&["--disable-swscale", "--disable-ffmpeg"])
    );
    assert_eq!(
        corpus_inputs
            .difference(&image_inputs)
            .cloned()
            .collect::<BTreeSet<_>>(),
        set_of(&["openh264", "kvazaar", "libtheora"])
    );
    assert!(image_inputs.is_subset(&corpus_inputs));
}

/// Requirement: an FFmpeg recipe is read with its component list and no
/// other way: read alone it is refused naming the list, and read with a
/// list that lacks its build it is refused naming the build (decision 0399,
/// point 9: nothing built that the list does not name). Technique: one
/// reading of each kind. Oracle: the refusals' sentences.
#[test]
fn an_ffmpeg_recipe_is_read_with_its_component_list_alone() {
    let text = std::fs::read_to_string(std::path::Path::new(HERE).join("data/recipes/ffmpeg.yaml"))
        .expect("the recipe");
    let refused = read("ffmpeg", &text).expect_err("unlisted");
    assert!(
        atomos_error::said(&refused)
            .contains("names the component list ffmpeg, which it is not read with"),
        "{}",
        atomos_error::said(&refused)
    );
    let small = components::read("small", "builds: [corpus]\ncomponents: []\n").expect("a list");
    let refused = read_with("ffmpeg", &text, &[("ffmpeg", &small)]).expect_err("no image");
    assert!(
        atomos_error::said(&refused).contains("image: no build of the component list"),
        "{}",
        atomos_error::said(&refused)
    );
    let list = ffmpeg_list();
    let recipe = read_with("ffmpeg", &text, &[("ffmpeg", &list)]).expect("read");
    assert_eq!(whole(&recipe).value, list.effective("image"));
    let refused = components::read("broken", "builds: []\n").expect_err("no list");
    let refused = atomos_recipe::Refused::from(refused);
    assert!(atomos_error::said(&refused).contains("the component list broken is refused"));
}

/// Requirement: `read_component_list`'s seed is the line's list, so that
/// the fuzzer starts from what the reader must take (CONTRIBUTING section
/// 7: a fuzz target for every parser). Technique: the corpus held to the
/// data, blessed with `ATOMOS_BLESS=1`. Oracle: the data file.
#[test]
fn the_component_list_fuzz_target_s_seed_is_the_line_s_list() {
    let file = std::path::Path::new(HERE).join("data/components/ffmpeg.yaml");
    let text = std::fs::read_to_string(&file).expect("the list");
    golden::held(
        std::path::Path::new(HERE).join("../../fuzz/corpus/read_component_list/ffmpeg.yaml"),
        &text,
    );
}
