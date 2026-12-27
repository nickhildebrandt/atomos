// SPDX-License-Identifier: Apache-2.0

//! The line's Mesa and its chain: the drivers and the codecs Mesa builds,
//! the signature libva is taken by, libglvnd's entry points left
//! unpatched, and no foreign suite built or run anywhere in the chain.

use super::recipe;

/// Requirement: the line's Mesa builds the drivers of the hardware atomos
/// supports and no other, for Wayland alone, without LLVM and without a
/// software rasteriser, and makes its internal shaders with the mesa-clc
/// recipe's tools, which ship nothing (D-20261223-0556: graphics before
/// about 2014 left out; D-20261227-1051: no NVIDIA graphics in 1.0, so no
/// NVK, no Gallium nouveau and no zink, which draws on no other hardware
/// atomos supports; D-20261226-1715-2: no processor rendering in anything
/// atomos ships; Q-301: Wayland only). Technique: example of the line's
/// own recipes. Oracle: those decisions' words, as the drivers Mesa 26.3.3
/// names them (meson.options:82-95, 191-202): the exact lists, and no
/// output of a driver they leave out.
#[test]
fn mesa_builds_the_supported_hardware_s_drivers_for_wayland_without_llvm() {
    let mesa = recipe("mesa");
    let spelled: Vec<&str> = mesa
        .build
        .switches()
        .iter()
        .map(atomos_recipe::system::Switch::spelled)
        .collect();
    let drivers: Vec<&str> = spelled
        .iter()
        .copied()
        .filter(|switch| switch.contains("-drivers="))
        .collect();
    assert_eq!(
        drivers,
        [
            "-Dgallium-drivers=iris,radeonsi,virgl",
            "-Dvulkan-drivers=intel,amd"
        ]
    );
    let left_out: Vec<String> = (mesa.outputs.runtime.iter())
        .map(|output| output.path.to_string())
        .filter(|path| path.contains("nouveau") || path.contains("zink"))
        .collect();
    assert_eq!(left_out, Vec::<String>::new());
    for wanted in [
        "-Dplatforms=wayland",
        "-Dllvm=disabled",
        "-Damd-use-llvm=false",
        "-Dmesa-clc=system",
        "-Dglx=disabled",
    ] {
        assert!(spelled.contains(&wanted), "{wanted}");
    }
    let run: Vec<&str> = mesa
        .inputs
        .iter()
        .filter(|input| input.used == atomos_recipe::input::Use::Run)
        .map(|input| input.recipe.as_str())
        .collect();
    assert_eq!(run, ["wayland", "mesa-clc"]);
    let clc = recipe("mesa-clc");
    assert_eq!(clc.source, mesa.source, "the same release");
    assert!(clc.outputs.runtime.is_empty(), "a build tool ships nothing");
}

/// Requirement: the line's Mesa builds today's four video codecs, each
/// named -- AV1 and VP9 (D-20261222-2338) and JPEG -- and no codec of a
/// patent pool yet (the coordinator's ruling of 2026-12-27 on mesarecipe's
/// review). The set is current, not policy: every image carries the codecs
/// its hardware decodes (D-20261229-1147-10), and H.264, H.265, VC-1 and
/// MPEG-2 come with `video-codecs=all` by roadmap M24.17 (the brief
/// 05-mesarecipe), which changes this test with the recipe. Technique:
/// example of the line's own recipe, and error guessing -- Mesa's default
/// `all_free`, which brings MPEG-2.
/// Oracle: those words, as Mesa 26.3.3 names its codecs
/// (meson.build:457-458): the exact list, and none of its patent list.
#[test]
fn mesa_builds_the_codecs_outside_a_patent_pool_each_named() {
    let mesa = recipe("mesa");
    let codecs: Vec<&str> = (mesa.build.switches().iter())
        .map(atomos_recipe::system::Switch::spelled)
        .filter_map(|switch| switch.strip_prefix("-Dvideo-codecs="))
        .collect();
    assert_eq!(codecs, ["av1dec,av1enc,vp9dec,jpegdec"]);
    let named: Vec<&str> = codecs.iter().flat_map(|list| list.split(',')).collect();
    for left_out in [
        "all",
        "all_free",
        "mpeg12dec",
        "vc1dec",
        "h264dec",
        "h264enc",
        "h265dec",
        "h265enc",
    ] {
        assert!(!named.contains(&left_out), "{left_out}");
    }
}

/// Requirement: a release its project signs is taken by that signature,
/// never as unsigned (brief: signatures checked; mesarecipe's review,
/// finding 1). Technique: example of the line's own recipe, libva, whose
/// signing key's first self-signature had expired before the release was
/// signed. Oracle: the key's renewal, self-signed on 2025-12-23 and lasting
/// to 2028-12-23 (keyserver.ubuntu.com, 2026-12-28), under which gpg
/// verified `libva-2.24.1.tar.bz2.asc` good and valid; the pin is the
/// SHA-256 of its primary key packet, whose version-4 fingerprint is
/// 421E5C3C1148E3DB9372378E8B99990502A81421.
#[test]
fn libva_is_taken_by_its_project_s_signature() {
    let libva = recipe("libva");
    match &libva.source.authentication {
        atomos_recipe::source::Authentication::Signature { key, .. } => assert_eq!(
            (key.file.as_str(), key.sha256.to_string()),
            (
                "libva.asc",
                "0da2aff5c76bec79ff637247bf7db938d23533be9d056d5e924074f43a061df0".to_owned()
            )
        ),
        other => panic!("libva is not taken by its signature: {other:?}"),
    }
}

/// Requirement: no write-and-execute path ships without a user -- the
/// dispatch's entry points are not patched at run time, which only a
/// vendor library that registers patch callbacks asks for (mesarecipe's
/// review, finding 4). Technique: example of the line's own recipe, and
/// error guessing -- the release's own default turns patching on.
/// Oracle: Mesa, the one vendor, whose `__egl_Main` sets no patch callbacks
/// (src/egl/main/eglglvnd.c:83-101@mesa-26.3.3), and libglvnd's option
/// (meson_options.txt:87-91@v1.7.1).
#[test]
fn libglvnd_patches_no_entry_point_and_keeps_its_assembly_stubs() {
    let libglvnd = recipe("libglvnd");
    let spelled: Vec<&str> = (libglvnd.build.switches().iter())
        .map(atomos_recipe::system::Switch::spelled)
        .collect();
    assert!(
        spelled.contains(&"-Dentrypoint-patching=disabled"),
        "{spelled:?}"
    );
    assert!(spelled.contains(&"-Dasm=enabled"), "{spelled:?}");
}

/// Requirement: no recipe of Mesa's chain builds its project's own suite
/// where the release has a switch for it, and none runs it, which a recipe
/// cannot ask for (M24.91) -- foreign projects' own test suites are neither
/// built nor run (D-20261225-0414-8; the coordinator's r93 note,
/// 2026-12-28). Technique: every recipe of the chain, and error guessing --
/// each switched-off suite is its release's default. Oracle: the releases'
/// own options, read at their pinned tags
/// (libdrm's, Wayland's and wayland-protocols' `tests`, the Khronos
/// headers' `*_ENABLE_TESTS`, Mesa's `build-tests` off by its default).
#[test]
fn mesa_s_chain_neither_builds_nor_runs_a_foreign_suite() {
    let chain = [
        "elfutils",
        "libdrm",
        "libglvnd",
        "libva",
        "mesa",
        "mesa-clc",
        "spirv-headers",
        "spirv-llvm-translator",
        "spirv-tools",
        "vulkan-headers",
        "vulkan-loader",
        "wayland",
        "wayland-protocols",
    ];
    let mut spelled = Vec::new();
    for name in chain {
        let recipe = recipe(name);
        spelled.extend(
            (recipe.build.switches().iter())
                .map(|switch| format!("{name} {}", switch.spelled()))
                .filter(|switch| switch.to_lowercase().contains("test")),
        );
    }
    assert_eq!(
        spelled,
        [
            "libdrm -Dtests=false",
            "spirv-headers -DSPIRV_HEADERS_ENABLE_TESTS=OFF",
            "vulkan-headers -DVULKAN_HEADERS_ENABLE_TESTS=OFF",
            "wayland -Dtests=false",
            "wayland-protocols -Dtests=false",
        ]
    );
}
