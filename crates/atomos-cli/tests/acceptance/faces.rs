// SPDX-License-Identifier: Apache-2.0

//! The faces a desktop machine draws its interface's text in, as its
//! person's session resolves them (design of the UI library, owner question
//! F3; roadmap M22.462): the face the session asks for, as GTK reads it
//! through GSettings -- `Cantarell 11`, Debian's override of the schema's
//! `Adwaita Sans 11` --; the face fontconfig resolves for Adwaita Sans, for
//! Cantarell and for `sans-serif`; every face the image carries; and the
//! configuration fontconfig reads.
//!
//! The answers are held to what `atomos-desktop-testkit`'s Pango
//! positions (`tests/positions.rs`) were laid out in, as that target
//! records it from the image's own packages, pinned and laid out as every
//! oracle's are: its font is the one asked for, its faces are the
//! packages' and its configuration theirs and the image's own, so that the
//! goldens it freezes are the text this image draws. A change of the font
//! asked for, of the image's faces or of their configuration -- by name or
//! by content -- or of the version of a package that lays text out, on
//! either side, fails here; the positions are then laid out and blessed
//! again from the packages. The same queries, run in a person's session on
//! the test laptop, are QA's claim of the same (the lane's report names
//! them).
//!
//! The check is broken on the running machine as a person's own
//! configuration breaks it: a `fonts.conf` of `ada`'s, which fontconfig
//! reads after the system's (Debian's `50-user.conf`), preferring `DejaVu
//! Sans` for Cantarell. The answer then differs, and is the same again once
//! the file is gone.

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use super::desktop::as_ada;

/// What the positions were laid out in, the record the machine's answers
/// are held to, each section after a line naming it. What it says, as
/// recorded on 2026-12-27:
///
/// - `asked`: the face the session asks for, `org.gnome.desktop.interface`'s
///   `font-name`. The image lays no settings portal yet (roadmap M22.107),
///   so GTK reads the key through GSettings itself
///   (`gdk/wayland/gdkdisplay-wayland.c`): the schema's default of Debian's
///   `gsettings-desktop-schemas` 48, `Adwaita Sans 11`, which Debian's own
///   override sets to `Cantarell 11`; no site database of the image changes
///   it -- a line `site` each, of which the record has none -- and the
///   person has set none. The compiled schemas are not asked: the image has
///   no `gsettings` to ask them, and their bytes cannot tell which key holds
///   a value (the same override sets `document-font-name` to `Cantarell 11`
///   too).
/// - `resolved`: each family asked of fontconfig -- Adwaita Sans, Cantarell
///   and `sans-serif` -- with the family, the style and the file of the
///   first face it sorts.
/// - `faces`: every face the image carries, by its file, in byte order,
///   with its family and the SHA-256 of its content: the packages'
///   `atomos_modules::desktop::PACKAGES` names, and the fonts library's.
/// - `configuration`: the files of fontconfig's configuration the image
///   carries in `/etc/fonts/conf.d`, by name, in byte order, each with the
///   SHA-256 of its content: the packages' and the image's own order of the
///   faces (`atomos_modules::fonts::ORDER`).
/// - `packages`: the packages that lay the text out besides the faces, each
///   with its version: the positions' machine's, and here the image's, as
///   the build's own record of every package in the image has it
///   (`image.manifest.json`): the image keeps no database of dpkg's.
///
/// It is `atomos-desktop-testkit`'s data, which its `tests/positions.rs`
/// writes: one record two crates hold to (CONTRIBUTING §5d rule 7).
fn positions_record() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../atomos-desktop-testkit/data/desktop-image-faces.txt")
}

/// What `ada` runs: each section after a line naming it.
const QUERIES: &str = "echo '== asked'; \
    grep -A1 'name=\"font-name\"' /usr/share/glib-2.0/schemas/org.gnome.desktop.interface.gschema.xml \
    | sed -n 's/^ *<default>\\(.*\\)<\\/default>$/schema \\1/p'; \
    grep -H '^font-name' /usr/share/glib-2.0/schemas/*.gschema.override | sed 's/^/override /'; \
    ls /etc/dconf/db | sed 's/^/site /'; \
    echo '== resolved'; \
    for family in 'Adwaita Sans' Cantarell sans-serif; do \
    fc-match --format=\"$family\\t%{family[0]}\\t%{style[0]}\\t%{file}\\n\" \"$family\"; done; \
    echo '== faces'; \
    fc-list --format='%{file}\\t%{family[0]}\\n' | LC_ALL=C sort -u \
    | while IFS=\"$(printf '\\t')\" read -r file family; do \
    printf '%s\\t%s\\t%s\\n' \"$file\" \"$family\" \"$(sha256sum < \"$file\" | cut -d ' ' -f 1)\"; done; \
    echo '== configuration'; \
    for file in $(LC_ALL=C ls /etc/fonts/conf.d | grep '\\.conf$'); do \
    printf '%s\\t%s\\n' \"$file\" \"$(sha256sum < \"/etc/fonts/conf.d/$file\" | cut -d ' ' -f 1)\"; done";

/// The section of the answers naming each package of `recorded`'s own
/// section `packages` with its version, as the build's own record of every
/// package in the image in `at` has it: the image keeps no database of
/// dpkg's.
fn versions_laying_out(at: &Path, recorded: &str) -> String {
    let laying_out = recorded
        .lines()
        .skip_while(|line| *line != "== packages")
        .skip(1)
        .take_while(|line| !line.starts_with("== "))
        .filter_map(|line| line.split_once('\t').map(|(name, _)| name));
    let path = at.join("image.manifest.json");
    let written = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("{}: {}", path.display(), atomos_error::said(&error)));
    let record: atomos_json::Value = atomos_json::from_str(&written)
        .unwrap_or_else(|error| panic!("{}: {}", path.display(), atomos_error::said(&error)));
    let packages = record["packages"]
        .as_array()
        .unwrap_or_else(|| panic!("{}: no packages", path.display()));
    let mut section = String::from("== packages");
    for name in laying_out {
        let version = packages
            .iter()
            .find(|package| package["name"] == name)
            .and_then(|package| package["version"].as_str())
            .unwrap_or_else(|| panic!("{}: no {name} installed", path.display()));
        let _ = write!(section, "\n{name}\t{version}");
    }
    section
}

/// Where `ada`'s own configuration of fontconfig is read from.
const HERS: &str = "$HOME/.config/fontconfig/fonts.conf";

/// `ada`'s configuration that breaks the check: `DejaVu Sans` preferred for
/// the face the session asks for, Cantarell.
const PREFERRING_DEJAVU: &str = "<?xml version=\"1.0\"?><!DOCTYPE fontconfig SYSTEM \
    \"urn:fontconfig:fonts.dtd\"><fontconfig><alias binding=\"same\"><family>Cantarell\
    </family><prefer><family>DejaVu Sans</family></prefer></alias></fontconfig>";

/// What the machine answers `ada`'s queries, each line without its end's
/// blanks, and `packages`, the section of the packages laying text out.
fn faces_said(port: u16, key: &Path, packages: &str) -> String {
    let said = as_ada(port, key, QUERIES, "ada's faces could not be asked for");
    let mut lines: Vec<&str> = said.lines().map(str::trim_end).collect();
    lines.push(packages);
    lines.join("\n")
}

/// That the machine reached through `port`, built in `at`, resolves its
/// faces as the Pango positions' goldens were laid out in, and that a
/// person's configuration preferring another face is told apart.
pub(crate) fn the_faces_are_those_of_the_text_goldens(port: u16, key: &Path, at: &Path) {
    let path = positions_record();
    let recorded = std::fs::read_to_string(&path).unwrap_or_else(|error| {
        panic!(
            "{}: {}; atomos-desktop-testkit's positions write it with ATOMOS_BLESS=1",
            path.display(),
            atomos_error::said(&error)
        )
    });
    let expected = recorded.trim_end();
    let packages = versions_laying_out(at, expected);
    let said = faces_said(port, key, &packages);
    println!("the desktop's faces, as ada's session asks for and resolves them:\n{said}");
    assert_eq!(
        said, expected,
        "the image resolves other faces than the positions were laid out in"
    );
    // Broken: ada's own configuration prefers DejaVu Sans for the face the
    // session asks for.
    as_ada(
        port,
        key,
        &format!(
            "mkdir -p \"$HOME/.config/fontconfig\" && printf '%s' '{PREFERRING_DEJAVU}' > \"{HERS}\""
        ),
        "ada's configuration of fontconfig could not be laid",
    );
    let broken = faces_said(port, key, &packages);
    println!("with ada's configuration preferring DejaVu Sans:\n{broken}");
    let preferred = "Cantarell\tDejaVu Sans\tBook\t/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf";
    assert!(
        broken.lines().any(|line| line == preferred),
        "ada's configuration did not change the face resolved:\n{broken}"
    );
    as_ada(
        port,
        key,
        &format!("rm \"{HERS}\""),
        "ada's configuration of fontconfig could not be taken away",
    );
    assert_eq!(
        faces_said(port, key, &packages),
        expected,
        "the faces differ once ada's configuration is gone"
    );
}
