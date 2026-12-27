// SPDX-License-Identifier: Apache-2.0

//! The media stack's packages asked of Debian's own index (decision 0220,
//! measurement 0157): each name a package, the free set's closure free of
//! what the consent's guard refuses, and the whole closure measured and
//! free of RTKit and polkit. Its size is never gated (the owner, 2026-12-22):
//! the oracle says it, as the build's summary says an image's packages and
//! size. And every other sound server the build refuses is one Debian has.
//!
//! Behind the `network` feature: it fetches the index from Debian's archive.

#![cfg(feature = "network")]

mod common;

use atomos_config::media::{OTHER_SERVERS, other_server};
use atomos_config::proprietary::patent_pool;
use atomos_modules::media::packages;

use common::index::{ARCHIVE, Index};

/// What the desktop session installs without the media stack, beside
/// Debian's required packages: the browser, the desktop's own libraries and
/// the alarm service -- but for what the stack installs, which the alarm
/// service asks for too and which is the stack's to count, so that the
/// measure is all it brings.
fn the_desktop_without_the_stack() -> Vec<&'static str> {
    let stack = packages(true, true);
    let mut names = vec!["?priority(required)"];
    names.extend_from_slice(&atomos_modules::browser::PACKAGES);
    names.extend(
        atomos_modules::desktop::PACKAGES
            .iter()
            .chain(&atomos_modules::desktop::ALARMS_PACKAGES)
            .copied()
            .filter(|name| !stack.contains(name)),
    );
    names
}

#[test]
#[ignore = "an oracle: needs apt and the network, and the mechanism stage runs it"]
fn every_package_of_the_media_stack_is_one_debian_has() {
    let index = Index::fetched(ARCHIVE, atomos_config::debian::RELEASE);
    let missing: Vec<&str> = packages(true, true)
        .into_iter()
        .filter(|name| index.field(name, "Version").is_none())
        .collect();
    assert!(missing.is_empty(), "not packages: {missing:?}");
}

#[test]
#[ignore = "an oracle: needs apt and the network, and the mechanism stage runs it"]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn what_a_project_without_consent_takes_holds_nothing_the_guard_refuses() {
    // Debian's bad set depends on x265, OpenH264, FAAD2, libde265 and
    // VisualOn's AAC encoder: that is why it is the consent's. The free set
    // pulls in none of what the build refuses without the consent, by its
    // source or its own name, nor anything of a non-free component.
    let index = Index::fetched(ARCHIVE, atomos_config::debian::RELEASE);
    let refused = |names: &[&str]| -> Vec<String> {
        let installed: Vec<String> = index.installed(names).into_iter().collect();
        let asked: Vec<&str> = installed.iter().map(String::as_str).collect();
        let sources = index.fields(&asked, "Source");
        let sections = index.fields(&asked, "Section");
        installed
            .iter()
            .filter(|name| {
                let source = sources
                    .get(*name)
                    .and_then(|source| source.split(' ').next())
                    .unwrap_or(name);
                patent_pool(name, source).is_some()
                    || sections
                        .get(*name)
                        .is_some_and(|section| section.starts_with("non-free"))
            })
            .cloned()
            .collect()
    };
    let free = refused(&packages(true, false));
    assert!(free.is_empty(), "refused without consent: {free:?}");
    let bad = refused(&["gstreamer1.0-plugins-bad"]);
    assert!(
        !bad.is_empty(),
        "the bad set no longer needs a codec under a patent pool: it may leave the consent"
    );
    eprintln!("the bad set needs, of what the consent's guard refuses: {bad:?}");
}

#[test]
#[ignore = "an oracle: needs apt and the network, and the mechanism stage runs it"]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn the_media_stack_s_closure_is_measured_and_holds_neither_rtkit_nor_polkit() {
    let index = Index::fetched(ARCHIVE, atomos_config::debian::RELEASE);
    let without = index.installed(&the_desktop_without_the_stack());
    let mut asked = the_desktop_without_the_stack();
    asked.extend(packages(true, true));
    let with = index.installed(&asked);
    let added: Vec<&str> = with.difference(&without).map(String::as_str).collect();
    let sizes = index.fields(&added, "Installed-Size");
    let kib: u64 = added
        .iter()
        .map(|name| {
            sizes
                .get(*name)
                .and_then(|size| size.parse::<u64>().ok())
                .unwrap_or_else(|| panic!("{name} has a size"))
        })
        .sum();
    eprintln!(
        "MEASURED 0157 desktop {} packages; the media stack adds {} packages, {kib} KiB",
        without.len(),
        added.len()
    );
    // Realtime is `atomos-realtime`'s grant alone (decision 0253), with no
    // RTKit and no polkit: nothing the stack pulls in brings either.
    for name in ["rtkit", "polkitd"] {
        assert!(!added.contains(&name), "{name} among {added:?}");
    }
}

/// The packages of the release's `sound` section that call themselves a
/// server or a daemon and are no sound server beside PipeWire, by kind,
/// each judged from its record (2026-12-25): what serves its programs is
/// PipeWire, or a server [`OTHER_SERVERS`] names and the build refuses with
/// whatever needs it.
const NO_SOUND_SERVER: &[(&str, &[&str])] = &[
    (
        "a client, a part or a module of a sound server, which brings the \
         server it needs where it needs one",
        &[
            "a2jmidid",
            "libpipewire-0.3-modules-xrdp",
            "meterbridge",
            "osspd-alsa",
            "osspd-pulseaudio",
            "pulseaudio-equalizer",
            "pulseaudio-module-bluetooth",
            "pulseaudio-module-gsettings",
            "pulseaudio-module-jack",
            "pulseaudio-module-lirc",
            "pulseaudio-module-raop",
            "pulseaudio-module-zeroconf",
            "pulseaudio-utils",
            "qjackctl",
            "qjackrcd",
        ],
    ),
    (
        "a player, a synthesiser or a call that plays through a sound server, \
         served over a network or a bus rather than serving other programs' sound",
        &[
            "alsaplayer-daemon",
            "ample",
            "jamulus",
            "mopidy",
            "mpd",
            "mumble-server",
            "shairplay",
            "snapserver",
            "sonic-pi-server",
            "supercollider-server",
            "supercollider-supernova",
            "tone-generator",
            "xmms2",
        ],
    ),
    (
        "a client of a player, a stream or a media server, or what it plays over",
        &[
            "ario",
            "ario-common",
            "cantata",
            "ezstream",
            "icecast2",
            "mopidy-dleyna",
            "ncmpcpp",
            "plattenalbum",
            "sonata",
            "supysonic",
            "xmms2-plugin-smb",
            "ymuse",
        ],
    ),
    (
        "a speech server, a MIDI link or a FireWire mixer's control",
        &[
            "dsmidiwifi",
            "eflite",
            "ffado-dbus-server",
            "multispeech",
            "multispeech-common",
        ],
    ),
];

/// Verifies: R18.7. Technique: partition. Oracle: reference.
///
/// Every sound server atomos refuses is a package of the release, and so
/// is each layer of PipeWire's a refusal names instead; every package of
/// the release's `sound` section whose description calls it a server or a
/// daemon is one of them or judged none ([`NO_SOUND_SERVER`]), so that a
/// server the release adds fails here until it is judged; PipeWire with all
/// its layers installs none of the servers, while a package that needs one
/// -- JACK's control panel, PulseAudio's Bluetooth module -- installs one
/// of them, which is why the build holds what a package needs to the list
/// and `validate` alone does not suffice.
#[test]
#[ignore = "an oracle: needs apt and the network, and the mechanism stage runs it"]
fn every_other_sound_server_is_one_debian_has() {
    let index = Index::fetched(ARCHIVE, atomos_config::debian::RELEASE);
    let layers = ["pipewire-jack", "libspa-0.2-bluetooth"];
    let named: Vec<&str> = OTHER_SERVERS
        .iter()
        .map(|server| server.package)
        .chain(layers)
        .collect();
    let missing: Vec<&&str> = named
        .iter()
        .filter(|name| index.field(name, "Version").is_none())
        .collect();
    assert!(missing.is_empty(), "not packages: {missing:?}");
    let available = index.ask(&["dumpavail"]);
    assert!(available.status.success(), "apt-cache dumpavail");
    let judged = |name: &str| {
        other_server(name).is_some()
            || NO_SOUND_SERVER
                .iter()
                .any(|(_, names)| names.contains(&name))
    };
    let unjudged: std::collections::BTreeSet<String> = String::from_utf8_lossy(&available.stdout)
        .split("\n\n")
        .filter_map(|record| {
            let field = |key: &str| {
                record
                    .lines()
                    .find_map(|line| line.strip_prefix(&format!("{key}: ")))
            };
            let described = field("Description")?.to_lowercase();
            let sound = field("Section").is_some_and(|section| section.ends_with("sound"));
            let serving = described.contains("server") || described.contains("daemon");
            let name = field("Package")?;
            (sound && serving && !judged(name)).then(|| name.to_owned())
        })
        .collect();
    assert!(
        unjudged.is_empty(),
        "sound packages that call themselves a server or a daemon, neither refused nor judged \
         none: {unjudged:?}"
    );
    let mut pipewire = packages(true, false);
    pipewire.extend(layers);
    let with_layers = index.installed(&pipewire);
    let servers: Vec<&String> = with_layers
        .iter()
        .filter(|name| other_server(name).is_some())
        .collect();
    assert!(servers.is_empty(), "PipeWire's layers bring {servers:?}");
    for needing in ["qjackctl", "pulseaudio-module-bluetooth"] {
        let installed = index.installed(&[needing]);
        assert!(
            installed.iter().any(|name| other_server(name).is_some()),
            "{needing} needs no server of the list: {installed:?}"
        );
    }
}
