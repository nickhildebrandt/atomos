// SPDX-License-Identifier: Apache-2.0

//! The line's component lists and the FFmpeg recipes that name them
//! (decision 0399, point 4; the brief ffmpegrecipe): each list read, each
//! FFmpeg recipe read with it alone, and each build carrying what its
//! decision says -- the royalty-free build no codec under patent, the pool
//! build those, the corpus build its encoders.

use std::collections::BTreeSet;

use atomos_recipe::components::{self, Class, ComponentList};
use atomos_recipe::effective::Requested;
use atomos_recipe::system::Build;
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
fn carried(list: &ComponentList, build: &str) -> Vec<String> {
    list.carried(build)
        .expect("a build of the list")
        .iter()
        .map(|component| format!("{} {}", component.class, component.name))
        .collect()
}

/// Requirement: each FFmpeg recipe is held to its component list's build
/// whole: every component the list carries for it, but a selected one, is
/// one of its switches, and its `--disable-everything` is held to the
/// list's set -- one list, read by the recipes and by the binding's table
/// (the brief ffmpegrecipe, Do 6; decision 0399, point 9). Technique: each
/// of the three recipes against the list. Oracle: the list itself.
#[test]
fn each_ffmpeg_build_passes_and_holds_exactly_its_list_s_components() {
    let list = ffmpeg_list();
    let line = atomos_base_line::recipes().expect("the line's recipes");
    for (recipe, build) in [
        ("ffmpeg", "royalty-free"),
        ("ffmpeg-pool", "pool"),
        ("ffmpeg-corpus", "corpus"),
    ] {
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
}

/// The royalty-free build's decoders: decision 0399's playback and 0421's
/// still pictures, with VP3's, which Theora's selects
/// (`configure:3284@n9.1`).
const ROYALTY_FREE_DECODERS: [&str; 37] = [
    "alac",
    "ass",
    "av1",
    "dds",
    "exr",
    "flac",
    "gif",
    "hdr",
    "libdav1d",
    "movtext",
    "mp3",
    "mp3float",
    "opus",
    "pam",
    "pbm",
    "pcm_f32le",
    "pcm_s16le",
    "pcm_s24le",
    "pcm_s32le",
    "pcm_u8",
    "pfm",
    "pgm",
    "phm",
    "ppm",
    "qoi",
    "ssa",
    "subrip",
    "targa",
    "theora",
    "vorbis",
    "vp3",
    "vp8",
    "vp9",
    "wavpack",
    "webvtt",
    "xbm",
    "xpm",
];

/// Requirement: the royalty-free build carries no decoder, encoder or
/// parser of H.264, HEVC or AAC, and no library of the pool's; the pool
/// build adds those and their VA-API accelerations; libswscale's `scale`
/// filter and the corpus's own encoders are the corpus build's alone; and
/// the image library's still pictures are the royalty-free build's, whose
/// filters and decoders are exactly those named (decision 0399, points 4
/// and 8; 0421; the brief's tests; the block's review of 2026-12-29,
/// finding 5). Technique: the decisions' named components against each
/// build. Oracle: the decisions' lists.
#[test]
fn each_build_carries_what_its_decision_says_and_nothing_under_patent_without_the_consent() {
    let list = ffmpeg_list();
    let free = carried(&list, "royalty-free");
    let pool = carried(&list, "pool");
    let corpus = carried(&list, "corpus");
    // The codecs under patent, not the containers: the `aac` demuxer reads
    // ADTS framing, and the `mp4` muxer's `aac_adtstoasc` rewrites a header.
    for patented in [
        "decoder h264",
        "decoder hevc",
        "decoder aac",
        "decoder aac_latm",
        "encoder aac",
        "encoder h264_vaapi",
        "encoder hevc_vaapi",
        "parser h264",
        "parser hevc",
        "parser aac",
        "parser aac_latm",
        "hwaccel h264_vaapi",
        "hwaccel hevc_vaapi",
    ] {
        assert!(
            !free.iter().any(|component| component == patented),
            "{patented}"
        );
    }
    for added in [
        "decoder h264",
        "decoder hevc",
        "decoder aac",
        "parser h264",
        "parser hevc",
        "encoder aac",
        "hwaccel h264_vaapi",
        "hwaccel hevc_vaapi",
    ] {
        assert!(pool.iter().any(|component| component == added), "{added}");
    }
    for corpus_only in [
        "filter scale",
        "encoder libopenh264",
        "encoder libkvazaar",
        "encoder libtheora",
        "encoder wavpack",
    ] {
        assert!(!pool.iter().any(|component| component == corpus_only));
        assert!(corpus.iter().any(|component| component == corpus_only));
    }
    for still in [
        "gif", "qoi", "pbm", "pgm", "ppm", "pam", "pfm", "phm", "targa", "xbm", "xpm", "dds",
        "hdr", "exr",
    ] {
        assert!(free.contains(&format!("decoder {still}")), "{still}");
    }
    assert!(free.contains(&"decoder wavpack".to_owned()));
    assert!(free.contains(&"demuxer wv".to_owned()));
    assert!(free.contains(&"encoder flac".to_owned()));
    // The royalty-free build's filters and decoders, exactly: no scaling,
    // turning or rate filter of VA-API's or software's (taken out on
    // 2026-12-27), no PNG or Motion JPEG (decision 0421, point 2).
    let of_class = |class: &str| -> Vec<String> {
        let mut named: Vec<String> = free
            .iter()
            .filter_map(|component| component.strip_prefix(class))
            .map(str::to_owned)
            .collect();
        named.sort();
        named
    };
    assert_eq!(
        of_class("filter "),
        [
            "bwdif",
            "deinterlace_vaapi",
            "format",
            "palettegen",
            "paletteuse"
        ]
    );
    assert_eq!(of_class("decoder "), ROYALTY_FREE_DECODERS);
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

/// Each of `more` as an owned set.
fn set_of(more: &[&str]) -> BTreeSet<String> {
    more.iter().map(|&one| one.to_owned()).collect()
}

/// Requirement: FFmpeg's three builds are one release built three ways:
/// they name one source and one configure -- its records, the compilers
/// it is given and its licence -- and their own switches and inputs differ exactly
/// by the build suffix, libswscale and the `ffmpeg` program, and the
/// corpus's three encoder libraries with their inputs -- so that nothing
/// else drifts between them (decision 0399, point 4; the block's review of
/// 2026-12-29, finding 4). Technique: the set differences of the royalty-
/// free build against each other. Oracle: the decision's three builds.
#[test]
fn the_three_ffmpeg_builds_differ_by_their_suffix_programs_and_corpus_libraries_alone() {
    let line = atomos_base_line::recipes().expect("the line's recipes");
    let (free, free_switches, free_inputs) = own_switches_and_inputs(&line, "ffmpeg");
    let (pool, pool_switches, pool_inputs) = own_switches_and_inputs(&line, "ffmpeg-pool");
    let (corpus, corpus_switches, corpus_inputs) = own_switches_and_inputs(&line, "ffmpeg-corpus");
    assert_eq!(pool.source, free.source);
    assert_eq!(corpus.source, free.source);
    // One configure's records, compilers given as its options -- held to
    // what its make fragment says it took -- and licence (finding 2).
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
        configure(&free).1.is_some(),
        "FFmpeg is given the compilers"
    );
    assert_eq!(configure(&pool), configure(&free));
    assert_eq!(configure(&corpus), configure(&free));
    assert_eq!(
        pool_switches.difference(&free_switches).collect::<Vec<_>>(),
        ["--build-suffix=_pool"]
    );
    assert!(free_switches.is_subset(&pool_switches));
    assert_eq!(pool_inputs, free_inputs);
    assert_eq!(
        corpus_switches
            .difference(&free_switches)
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
        free_switches
            .difference(&corpus_switches)
            .cloned()
            .collect::<BTreeSet<_>>(),
        set_of(&["--disable-swscale", "--disable-ffmpeg"])
    );
    assert_eq!(
        corpus_inputs
            .difference(&free_inputs)
            .cloned()
            .collect::<BTreeSet<_>>(),
        set_of(&["openh264", "kvazaar", "libtheora"])
    );
    assert!(free_inputs.is_subset(&corpus_inputs));
}

/// Requirement: an FFmpeg recipe is read with its component list and no
/// other way: read alone it is refused naming the list, and read with a
/// list that lacks its build it is refused naming the build (decision 0399,
/// point 9: nothing built that the list does not name). Technique: one
/// reading of each kind. Oracle: the refusals' sentences.
#[test]
fn an_ffmpeg_recipe_is_read_with_its_component_list_alone() {
    let text =
        std::fs::read_to_string(std::path::Path::new(HERE).join("data/recipes/ffmpeg-pool.yaml"))
            .expect("the recipe");
    let refused = read("ffmpeg-pool", &text).expect_err("unlisted");
    assert!(
        atomos_error::said(&refused)
            .contains("names the component list ffmpeg, which it is not read with"),
        "{}",
        atomos_error::said(&refused)
    );
    let small =
        components::read("small", "builds: [royalty-free]\ncomponents: []\n").expect("a list");
    let refused = read_with("ffmpeg-pool", &text, &[("ffmpeg", &small)]).expect_err("no pool");
    assert!(
        atomos_error::said(&refused).contains("pool: no build of the component list"),
        "{}",
        atomos_error::said(&refused)
    );
    let list = ffmpeg_list();
    let recipe = read_with("ffmpeg-pool", &text, &[("ffmpeg", &list)]).expect("read");
    assert_eq!(whole(&recipe).value, list.effective("pool"));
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
