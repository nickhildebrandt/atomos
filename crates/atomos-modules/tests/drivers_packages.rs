// SPDX-License-Identifier: Apache-2.0

//! Every package a driver category names is one Debian has, and none of them
//! binds the machine to the X server: asked of Debian's own index.
//!
//! Behind the `network` feature: it fetches the index from Debian's archive.

#![cfg(feature = "network")]

mod common;

use std::fmt::Write as _;

use atomos_config::proprietary::{Parts, patent_pool};

use common::index::{ARCHIVE, Index};

/// The one thing this file cannot answer on its own: a name in a list is a name
/// somebody typed, and a typo in one is a build that fails after it has already
/// laid a root and installed half of a system. So the names are
/// asked of a real package index — §7's rule, and the same reason `nft --check`
/// is asked about a ruleset.
///
/// The index is fetched for this test alone, of the release every image is
/// built from (§12c), and checked against Debian's archive keyring, which
/// the engine keeps in its `data/` (§5d rule 7): never the build machine's own, which is whatever release it
/// runs and whatever it last fetched -- the test laptop had fetched nothing,
/// and every name read as missing.
#[test]
#[ignore = "an oracle: needs apt and the network, and the mechanism stage runs it"]
fn every_package_a_category_names_is_a_package_debian_has() {
    use atomos_config::schema::hardware::Hardware;

    let suite = atomos_config::debian::RELEASE;
    let index = Index::fetched(ARCHIVE, suite);

    let every = [
        Hardware::AmdGraphics,
        Hardware::IntelGraphics,
        Hardware::NvidiaGraphics,
        Hardware::Audio,
        Hardware::Wifi,
        Hardware::Bluetooth,
    ];
    let names = atomos_modules::drivers::packages(&every, TAKEN);
    assert!(names.len() > 20, "the categories name more than {names:?}");

    let mut missing = Vec::new();
    for name in &names {
        let found = index.ask(&["show", name]);
        // A record with a version in it, rather than only a successful exit:
        // `apt-cache show` is content to print a virtual package's record, and
        // a virtual package is not something apt can install.
        let record = String::from_utf8_lossy(&found.stdout);
        if !found.status.success() || !record.contains("\nVersion: ") {
            missing.push(name.clone());
        }
    }
    assert!(
        missing.is_empty(),
        "on {suite}, these are not packages: {missing:?}"
    );

    // And none of them pulls in the X server, which is §12c's rule asked of
    // Debian's own dependency graph rather than of our list: a Mesa package
    // that started depending on it would be found here rather than shipped.
    let mut binding = Vec::new();
    for name in &names {
        let graph = index.ask(&[
            "depends",
            "--recurse",
            "--no-recommends",
            "--no-suggests",
            "--no-conflicts",
            "--no-breaks",
            "--no-replaces",
            "--no-enhances",
            name,
        ]);
        let graph = String::from_utf8_lossy(&graph.stdout);
        if graph
            .lines()
            .any(|line| line.trim().trim_start_matches("Depends: ") == "xserver-xorg-core")
        {
            binding.push(name.clone());
        }
    }
    assert!(
        binding.is_empty(),
        "on {suite}, these bind the machine to the X server: {binding:?}"
    );
}

/// Every part of what is proprietary taken.
const TAKEN: Parts = Parts {
    microcode_and_firmware: true,
    firmware: true,
    codecs: true,
};

/// The line between what a category takes in a project that takes nothing
/// proprietary and what it takes in one that consents (Q-521) is Debian's
/// own: asked of Debian's index, nothing of the first is of a non-free
/// component -- whose packages main never depends on -- what the firmware
/// adds is all of `non-free-firmware`, and what the codecs add is each a
/// package the build refuses without consent, by its source or its own
/// name -- but for `vainfo`, the program that says whether decoding works.
#[test]
#[ignore = "an oracle: needs apt and the network, and the mechanism stage runs it"]
fn what_a_project_without_consent_takes_is_free_by_debian_s_own_sections() {
    use atomos_config::schema::hardware::Hardware;

    let index = Index::fetched(ARCHIVE, atomos_config::debian::RELEASE);
    let every = [
        Hardware::AmdGraphics,
        Hardware::IntelGraphics,
        Hardware::NvidiaGraphics,
        Hardware::Audio,
        Hardware::Wifi,
        Hardware::Bluetooth,
    ];
    let section = |name: &str| {
        let record = index.ask(&["show", "--no-all-versions", name]);
        String::from_utf8_lossy(&record.stdout)
            .lines()
            .find_map(|line| line.strip_prefix("Section: ").map(str::to_owned))
            .unwrap_or_else(|| panic!("{name} has a section"))
    };
    let source = |name: &str| {
        let record = index.ask(&["show", "--no-all-versions", name]);
        String::from_utf8_lossy(&record.stdout)
            .lines()
            .find_map(|line| line.strip_prefix("Source: "))
            .and_then(|source| source.split(' ').next())
            .map_or_else(|| name.to_owned(), str::to_owned)
    };
    let with = |firmware: bool, codecs: bool| {
        atomos_modules::drivers::packages(
            &every,
            Parts {
                microcode_and_firmware: false,
                firmware,
                codecs,
            },
        )
    };
    let free = with(false, false);
    let non_free: Vec<String> = free
        .iter()
        .filter(|name| section(name).starts_with("non-free"))
        .cloned()
        .collect();
    assert!(
        non_free.is_empty(),
        "non-free without consent: {non_free:?}"
    );

    let firmware: Vec<String> = with(true, false)
        .into_iter()
        .filter(|name| !free.contains(name))
        .filter(|name| !section(name).starts_with("non-free-firmware/"))
        .collect();
    assert!(
        firmware.is_empty(),
        "taken as firmware, and not of non-free-firmware: {firmware:?}"
    );
    let unrefused: Vec<String> = with(false, true)
        .into_iter()
        .filter(|name| !free.contains(name))
        .filter(|name| name != "vainfo")
        .filter(|name| patent_pool(name, &source(name)).is_none())
        .collect();
    assert!(
        unrefused.is_empty(),
        "taken as codecs, and refused by neither list without consent: {unrefused:?}"
    );
}

/// What `validate` says of a kiosk in a project that takes nothing
/// proprietary (Q-521) is Debian's own: a page is Chromium's, a source the
/// build refuses without consent; and what the atomos Desktop's compositor
/// runs on -- all a graphical kiosk installs of the desktop -- carries
/// nothing under a patent pool, by the records of every package it needs,
/// so that an application on a graphical display is allowed without it
/// (Weston, which needed `libavcodec` through its VNC backend, left every
/// image with M22.15).
#[test]
#[ignore = "an oracle: needs apt and the network, and the mechanism stage runs it"]
fn a_kiosk_carries_codecs_under_patent_pools_only_for_its_page_by_debian_s_own_records() {
    let index = Index::fetched(ARCHIVE, atomos_config::debian::RELEASE);
    let mut asked = vec![
        "depends",
        "--recurse",
        "--no-recommends",
        "--no-suggests",
        "--no-conflicts",
        "--no-breaks",
        "--no-replaces",
        "--no-enhances",
    ];
    asked.extend(atomos_modules::desktop::COMPOSITOR_PACKAGES);
    let needed = index.ask(&asked);
    let needed = String::from_utf8_lossy(&needed.stdout);
    let names: Vec<&str> = needed
        .lines()
        .filter(|line| !line.starts_with(' ') && !line.starts_with('<'))
        .collect();
    assert!(
        names.contains(&"libgl1-mesa-dri"),
        "the compositor's closure, as apt answers it: {names:?}"
    );
    let built_from = |name: &str| {
        let record = index.ask(&["show", "--no-all-versions", name]);
        let record = String::from_utf8_lossy(&record.stdout).into_owned();
        record
            .lines()
            .find_map(|line| line.strip_prefix("Source: "))
            .and_then(|source| source.split(' ').next())
            .unwrap_or(name)
            .to_owned()
    };
    let pooled: Vec<&str> = names
        .iter()
        .copied()
        .filter(|name| patent_pool(name, &built_from(name)).is_some())
        .collect();
    assert!(
        pooled.is_empty(),
        "the compositor needs what carries a codec under a patent pool, and \
         coherence/kiosk.rs lets an application's kiosk take it without consent: {pooled:?}"
    );
    assert_eq!(built_from("chromium"), "chromium");
    assert!(patent_pool("chromium", "chromium").is_some());
}

/// An index apt could not fetch whole fails as one it could not fetch, with
/// apt's own reason -- never as names missing from it, which is what an
/// index apt ignored part of reads as: a mirror that refuses every
/// connection is the index cut short with no network asked at all.
#[test]
#[ignore = "an oracle: needs apt, and the mechanism stage runs it"]
#[should_panic(expected = "apt could not fetch trixie's index: ")]
fn an_index_apt_could_not_fetch_whole_fails_as_unfetched() {
    // Port 9, discard, which nothing on a test machine listens on.
    let _ = Index::fetched("http://127.0.0.1:9/debian", atomos_config::debian::RELEASE);
}

// --- what of X11 an image carries ---------------------------------------------

/// The Debian sources that build nothing but the X Window System's: X.Org's
/// client libraries -- `libxcb` and its utility libraries among them --
/// its programs and servers, Xwayland, NVIDIA's `NV-CONTROL` client library,
/// and VDPAU's library and its `vdpauinfo`, whose one way to make a device
/// takes an X display. A package built from one of them is an X11 member of
/// an image.
const X_SOURCES: &[&str] = &[
    "libfontenc",
    "libice",
    "libsm",
    "libvdpau",
    "libx11",
    "libxau",
    "libxaw",
    "libxcb",
    "libxcomposite",
    "libxcursor",
    "libxcvt",
    "libxdamage",
    "libxdmcp",
    "libxext",
    "libxfixes",
    "libxfont",
    "libxi",
    "libxinerama",
    "libxkbfile",
    "libxmu",
    "libxnvctrl",
    "libxpm",
    "libxpresent",
    "libxrandr",
    "libxrender",
    "libxres",
    "libxshmfence",
    "libxss",
    "libxt",
    "libxtst",
    "libxv",
    "libxvmc",
    "libxxf86dga",
    "libxxf86vm",
    "vdpauinfo",
    "x11-apps",
    "x11-utils",
    "x11-xkb-utils",
    "x11-xserver-utils",
    "xauth",
    "xcb-util",
    "xcb-util-cursor",
    "xcb-util-errors",
    "xcb-util-image",
    "xcb-util-keysyms",
    "xcb-util-renderutil",
    "xcb-util-wm",
    "xcb-util-xrm",
    "xft",
    "xorg",
    "xorg-server",
    "xwayland",
];

/// The X11 members of sources that build more than X11, by their own
/// names: OpenGL's GLX, through libglvnd's dispatch (`libgl1`, `libglx0`)
/// and Mesa's (`libglx-mesa0`); Mesa's VDPAU drivers; libva's X11 and GLX
/// backends; and xkbcommon's X11 keymaps.
const X_BINARIES: &[&str] = &[
    "libgl1",
    "libglx-mesa0",
    "libglx0",
    "libva-glx2",
    "libva-x11-2",
    "libxkbcommon-x11-0",
    "mesa-vdpau-drivers",
];

/// The X11 members of the atomos Desktop's image -- the laptop's, Chromium
/// and the media stack among it -- each with a package of the image that
/// depends on it directly: the library that needs it. The same for every
/// graphics kind.
const DESKTOP_X11: &[(&str, &[&str])] = &[
    // GLX: GStreamer's GL library and Chromium's `x11-utils` depend on
    // libglvnd's `libgl1`, which depends on GLX and so on Mesa's half.
    ("libgl1", &["libgstreamer-gl1.0-0", "x11-utils"]),
    ("libglx-mesa0", &["libglx0"]),
    ("libglx0", &["libgl1"]),
    ("libxcb-glx0", &["libglx-mesa0"]),
    ("libxxf86vm1", &["libglx-mesa0"]),
    // Mesa's own X11 platform, which Debian builds into every Mesa library.
    ("libx11-xcb1", &["mesa-libgallium"]),
    ("libxcb-dri3-0", &["mesa-libgallium"]),
    ("libxcb-present0", &["mesa-libgallium"]),
    ("libxcb-randr0", &["mesa-libgallium"]),
    ("libxcb-sync1", &["mesa-libgallium"]),
    ("libxcb-xfixes0", &["mesa-libgallium"]),
    ("libxcb1", &["mesa-libgallium"]),
    ("libxshmfence1", &["mesa-libgallium"]),
    ("libxau6", &["libxcb1"]),
    ("libxdmcp6", &["libxcb1"]),
    // GTK 4's X11 backend, which Debian builds.
    ("libx11-6", &["libgtk-4-1"]),
    ("libx11-data", &["libx11-6"]),
    ("libxcursor1", &["libgtk-4-1"]),
    ("libxdamage1", &["libgtk-4-1"]),
    ("libxext6", &["libgtk-4-1"]),
    ("libxfixes3", &["libgtk-4-1"]),
    ("libxi6", &["libgtk-4-1"]),
    ("libxinerama1", &["libgtk-4-1"]),
    ("libxrandr2", &["libgtk-4-1"]),
    // cairo's X11 surfaces.
    ("libxcb-render0", &["libcairo2"]),
    ("libxcb-shm0", &["libcairo2"]),
    ("libxrender1", &["libcairo2"]),
    // Chromium's, and its `x11-utils`' (`xdpyinfo`, `xprop` and the rest).
    ("libxcomposite1", &["chromium"]),
    ("libxnvctrl0", &["chromium"]),
    ("x11-utils", &["chromium-common"]),
    ("libice6", &["libsm6"]),
    ("libsm6", &["libxt6t64"]),
    ("libxaw7", &["x11-utils"]),
    ("libxcb-shape0", &["x11-utils"]),
    ("libxft2", &["x11-utils"]),
    ("libxkbfile1", &["x11-utils"]),
    ("libxmu6", &["x11-utils"]),
    ("libxmuu1", &["x11-utils"]),
    ("libxpm4", &["libxaw7"]),
    ("libxt6t64", &["x11-utils"]),
    ("libxv1", &["x11-utils"]),
    ("libxxf86dga1", &["x11-utils"]),
    // The media stack's: GStreamer's good and bad sets, FFmpeg's utility
    // library (VDPAU's and libva's X11 halves) and SDL, which the bad set's
    // FluidSynth links.
    ("libxtst6", &["gstreamer1.0-plugins-good"]),
    ("x11-common", &["libxtst6"]),
    ("libxcb-xkb1", &["libxkbcommon-x11-0"]),
    ("libxkbcommon-x11-0", &["libgstreamer-plugins-bad1.0-0"]),
    ("libvdpau1", &["libavutil59"]),
    ("libxss1", &["libsdl2-2.0-0"]),
    // `vainfo`'s X11 display, beside its DRM one.
    ("libva-x11-2", &["vainfo"]),
];

/// The X11 members of a machine with a graphics card and no desktop
/// session, each with the packages of the image that depend on it directly
/// -- every one of them where a console diagnostic is among them, so that
/// the table says what Mesa holds and what `vulkan-tools` and `vainfo`
/// hold: ten of the sixteen are a diagnostic's, and stay with them when
/// Mesa no longer needs X11. The same for every graphics kind.
const HEADLESS_X11: &[(&str, &[&str])] = &[
    // Mesa's own X11 platform, which Debian builds into every Mesa library.
    ("libxcb-present0", &["mesa-libgallium"]),
    ("libxcb-randr0", &["mesa-libgallium"]),
    ("libxcb-sync1", &["mesa-libgallium"]),
    ("libxcb-xfixes0", &["mesa-libgallium"]),
    ("libxshmfence1", &["mesa-libgallium"]),
    ("libxcb-shm0", &["mesa-vulkan-drivers"]),
    // Mesa's, and a console diagnostic's: `vulkaninfo`'s X11 surface, and
    // `vainfo`'s X11 display beside its DRM one.
    ("libx11-xcb1", &["mesa-libgallium", "libva-x11-2"]),
    ("libxcb-dri3-0", &["mesa-libgallium", "libva-x11-2"]),
    (
        "libxcb1",
        &["mesa-libgallium", "vulkan-tools", "libva-x11-2"],
    ),
    ("libx11-6", &["libx11-xcb1", "vulkan-tools", "vainfo"]),
    ("libx11-data", &["libx11-6"]),
    ("libxau6", &["libxcb1"]),
    ("libxdmcp6", &["libxcb1"]),
    // A console diagnostic's alone: `vainfo`'s X11 display.
    ("libva-x11-2", &["vainfo"]),
    ("libxext6", &["libva-x11-2"]),
    ("libxfixes3", &["libva-x11-2"]),
];

/// What the plan of `config` installs, beside Debian's required packages
/// its root is laid from (Q-375): every name its steps declare.
fn planned_packages(
    config: &atomos_config::schema::Config,
    sources: &atomos_modulekit::sources::Sources,
) -> Vec<String> {
    let registry = atomos_modules::registry().expect("it registers");
    let asked = atomos_engine::plan::Answers::of(
        config,
        &registry,
        &atomos_modulekit::material::Generated::default(),
    )
    .expect("its steps");
    let auxiliary = asked.gather(sources).expect("what the steps read");
    let plan = asked.derive(&registry, &auxiliary).expect("a plan");
    let mut names: Vec<String> = plan
        .steps
        .iter()
        .flat_map(|planned| planned.step.installs.iter().cloned())
        .chain(std::iter::once("?priority(required)".to_owned()))
        .collect();
    names.sort_unstable();
    names.dedup();
    names
}

/// The X11 members of the image apt installs for `names`, each with every
/// package of the image that depends on it directly; and their installed
/// size in KiB.
fn x11_members(
    index: &Index,
    names: &[String],
) -> (
    std::collections::BTreeMap<String, std::collections::BTreeSet<String>>,
    u64,
) {
    let asked: Vec<&str> = names.iter().map(String::as_str).collect();
    let installed: Vec<String> = index.installed(&asked).into_iter().collect();
    let installed_names: Vec<&str> = installed.iter().map(String::as_str).collect();
    let sources = index.fields(&installed_names, "Source");
    let depends = index.fields(&installed_names, "Depends");
    let pre_depends = index.fields(&installed_names, "Pre-Depends");
    let sizes = index.fields(&installed_names, "Installed-Size");
    // Each alternative of each relation, by its name alone.
    let needs = |name: &str| -> std::collections::BTreeSet<String> {
        [depends.get(name), pre_depends.get(name)]
            .into_iter()
            .flatten()
            .flat_map(|relations| relations.split([',', '|']))
            .filter_map(|relation| relation.split_whitespace().next())
            .map(|word| word.split(':').next().unwrap_or(word).to_owned())
            .collect()
    };
    let member = |name: &str| {
        let source = sources
            .get(name)
            .and_then(|source| source.split(' ').next())
            .unwrap_or(name);
        X_SOURCES.contains(&source) || X_BINARIES.contains(&name)
    };
    let mut members = std::collections::BTreeMap::new();
    let mut kib = 0;
    for name in installed.iter().filter(|name| member(name)) {
        let needed_by = installed
            .iter()
            .filter(|other| needs(other).contains(name))
            .cloned()
            .collect();
        members.insert(name.clone(), needed_by);
        kib += sizes
            .get(name)
            .and_then(|size| size.parse::<u64>().ok())
            .unwrap_or_else(|| panic!("{name} has a size"));
    }
    (members, kib)
}

/// That `members` are `table`'s, each needed by the library the table names,
/// and that every chain of such needs ends at a package that is no X11
/// member: nothing of X11 is there for X11's sake alone.
fn justified(
    image: &str,
    members: &std::collections::BTreeMap<String, std::collections::BTreeSet<String>>,
    table: &[(&str, &[&str])],
) {
    let shown = members
        .iter()
        .fold(String::new(), |mut shown, (member, needed_by)| {
            let by: Vec<&str> = needed_by.iter().map(String::as_str).collect();
            let _ = writeln!(
                shown,
                "    (\"{member}\", ...), // needed by {}",
                by.join(", ")
            );
            shown
        });
    let mut named: Vec<&str> = table.iter().map(|(member, _)| *member).collect();
    named.sort_unstable();
    let found: Vec<&str> = members.keys().map(String::as_str).collect();
    assert_eq!(
        found, named,
        "{image}'s X11 members, as apt installs them:\n{shown}"
    );
    for (member, libraries) in table {
        assert!(
            !libraries.is_empty(),
            "{image}: {member} names who needs it"
        );
        for library in *libraries {
            assert!(
                members[*member].contains(*library),
                "{image}: {member} is needed by {:?}, the table says {library}",
                members[*member]
            );
        }
        // Along the first package each member names.
        let mut at = libraries[0];
        for _ in 0..=table.len() {
            match table.iter().find(|(listed, _)| *listed == at) {
                Some((_, next)) => at = next[0],
                None => break,
            }
        }
        assert!(
            !members.contains_key(at),
            "{image}: {member}'s needs circle among X11 members alone"
        );
    }
}

/// What X11 a Wayland-only image carries (Q-301, amended 2026-12-20: no X11
/// in 1.0) is what a library it needs depends on, never something the
/// modules name for X11's sake: for each graphics kind, the laptop's
/// desktop -- its hardware with that kind in place of Intel's -- and a
/// machine with that card alone, both consenting to what is proprietary,
/// carry exactly the X11 members their tables name, each with the library
/// of the image that needs it, every chain of needs ending at one that is
/// no X11 member. So a machine with a card alone holds no GLX and no VDPAU,
/// and the desktop GLX only through the `libgl1` of Chromium and GStreamer,
/// and VDPAU's library only through FFmpeg's: no module names them for
/// X11's sake (roadmap M3.255).
#[test]
#[ignore = "an oracle: needs apt and the network, and the mechanism stage runs it"]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn every_x11_member_of_an_image_is_needed_by_a_library_of_it() {
    use atomos_config::schema::hardware::Hardware;

    let index = Index::fetched(ARCHIVE, atomos_config::debian::RELEASE);
    for kind in [
        Hardware::AmdGraphics,
        Hardware::IntelGraphics,
        Hardware::NvidiaGraphics,
    ] {
        let (mut desktop, sources) = common::assembled("laptop-desktop/kq7zvx.atomos.yaml");
        for category in &mut desktop.hardware {
            if category.value.is_graphics() {
                category.value = kind;
            }
        }
        let (members, kib) = x11_members(&index, &planned_packages(&desktop, &sources));
        eprintln!(
            "MEASURED desktop {}: {} X11 members, {kib} KiB",
            kind.word(),
            members.len()
        );
        justified(
            &format!("the desktop with {}", kind.word()),
            &members,
            DESKTOP_X11,
        );

        let headless = common::on(
            "proprietary: true\n",
            &format!("hardware: [{}]\n", kind.word()),
        );
        let (members, kib) = x11_members(&index, &planned_packages(&headless, &sources));
        eprintln!(
            "MEASURED headless {}: {} X11 members, {kib} KiB",
            kind.word(),
            members.len()
        );
        justified(
            &format!("a machine with {}", kind.word()),
            &members,
            HEADLESS_X11,
        );
    }
}
