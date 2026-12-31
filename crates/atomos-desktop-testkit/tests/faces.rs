// SPDX-License-Identifier: Apache-2.0

//! What the Pango positions (`tests/positions.rs`, roadmap M22.462) are
//! laid out in, recorded from the desktop image's own packages, pinned as
//! every oracle's are, and its faces and order of the fonts library's,
//! each laid out by `cargo xtask build oracles` where the image has it
//! (decision 0077): this crate's `data/desktop-image-faces.txt`, blessed with
//! `ATOMOS_BLESS=1`, in the form `atomos-cli`'s QEMU test
//! `desktop_session::a_desktop_machine_resolves_the_faces_its_text_goldens_were_laid_out_in`
//! reads a booted desktop machine's answers in, and holds them to.
//!
//! The record's sections, each after a line naming it:
//!
//! - `asked`: the font the session asks for, `org.gnome.desktop.interface`'s
//!   `font-name`: the schema's default, `schema '<font>'`, and each override
//!   of it, `override <file>:<line>`, as the image's schema package has
//!   them.
//! - `resolved`: what fontconfig resolves for each of [`ASKED`] -- the
//!   family, the style and the file of the first face it sorts --, as the
//!   pinned `fc-match` says it under the positions' configuration.
//! - `faces`: every face, by its file, with its family and the SHA-256 of
//!   its content, in byte order, as the pinned `fc-list` lists them.
//! - `configuration`: every file of fontconfig's configuration the image
//!   carries in `/etc/fonts/conf.d`, by name, with the SHA-256 of its
//!   content, in byte order: the packages' and the image's own.
//! - `packages`: the packages that lay text out besides the faces
//!   ([`LAYING_OUT`]), each with its version: the machine's own, whose
//!   Pango, `HarfBuzz` and fontconfig the layout runs on, as dpkg's database
//!   has them -- which the QEMU test holds the image's to.
//!
//! Every path is said as the image has it: the laid-out environment's own
//! place is taken off.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use atomos_testkit::golden::{self, Judged};

#[path = "positions/fonts.rs"]
mod fonts;

/// Where GSettings' schemas and their overrides are.
const SCHEMAS: &str = "/usr/share/glib-2.0/schemas";

/// The schema whose `font-name` is the interface's font.
const INTERFACE: &str = "org.gnome.desktop.interface.gschema.xml";

/// The families asked of fontconfig, as the QEMU test asks the image: GNOME
/// 48's interface font, Debian's, and the generic family either falls back
/// to.
const ASKED: [&str; 3] = ["Adwaita Sans", "Cantarell", "sans-serif"];

/// The packages that lay the text out besides its faces: fontconfig's
/// configuration and library, the shaper and Pango, here the machine's own,
/// which the layout runs on. A version of the image's other than these
/// would lay out other text than the goldens hold.
const LAYING_OUT: [&str; 4] = [
    "fontconfig-config",
    "libfontconfig1",
    "libharfbuzz0b",
    "libpango-1.0-0",
];

/// dpkg's database of what the machine the tests run on has installed.
const DATABASE: &str = "/var/lib/dpkg/status";

/// fonts-cantarell's directory of faces, as the image has it: the package
/// the breaker leaves out.
const CANTARELL: &str = "/usr/share/fonts/opentype/cantarell";

/// The pinned environment's root, where the image's packages are laid out.
fn laid_root() -> PathBuf {
    atomos_testkit_oracles::oracle::path("/")
}

/// A configuration of fontconfig for the packages laid out beneath `root`,
/// `left_out` rejected, in `directory`, and where it is.
fn configured(root: &Path, directory: &Path, left_out: &[&str]) -> PathBuf {
    let path = directory.join("fonts.conf");
    std::fs::write(
        &path,
        fonts::configuration(root, &directory.join("cache"), left_out),
    )
    .unwrap_or_else(|error| panic!("{}: {}", path.display(), atomos_error::said(&error)));
    path
}

/// A directory of the test's own (§5d rule 31).
fn own_directory() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("faces-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// The SHA-256 of the file at `path`, in lowercase hex, as `sha256sum`
/// writes it.
fn digest(path: &Path) -> String {
    let content = std::fs::read(path)
        .unwrap_or_else(|error| panic!("{}: {}", path.display(), atomos_error::said(&error)));
    atomos_hexadecimal::encode(atomos_cryptography::digest::content(&content))
}

/// What the pinned `program` prints, asked with `arguments` under the
/// configuration `configuration`, each path beneath `root` said as the
/// image has it.
fn pinned_said(root: &Path, configuration: &Path, program: &str, arguments: &[&str]) -> String {
    let out = atomos_testkit_oracles::oracle::pinned(program)
        .args(arguments)
        .env("FONTCONFIG_FILE", configuration)
        .output()
        .unwrap_or_else(|error| panic!("{program}: {}", atomos_error::said(&error)));
    let said = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{program} {arguments:?}: {}{said}",
        String::from_utf8_lossy(&out.stderr)
    );
    let laid = root.display().to_string();
    said.replace(laid.trim_end_matches('/'), "")
}

/// The record's section `asked`, from the image's schema and its overrides
/// laid out beneath `root`: the default the line after the key's names, as
/// the QEMU test reads it.
fn asked_section(root: &Path) -> String {
    let schemas = root.join(SCHEMAS.trim_start_matches('/'));
    let path = schemas.join(INTERFACE);
    let written = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("{}: {}", path.display(), atomos_error::said(&error)));
    let lines: Vec<&str> = written.lines().collect();
    let default = lines
        .windows(2)
        .find(|pair| pair[0].contains("name=\"font-name\""))
        .and_then(|pair| {
            pair[1]
                .trim_start()
                .strip_prefix("<default>")?
                .strip_suffix("</default>")
        })
        .unwrap_or_else(|| panic!("{}: no default of font-name", path.display()));
    let mut section = format!("== asked\nschema {default}\n");
    let mut overrides: Vec<String> = std::fs::read_dir(&schemas)
        .unwrap_or_else(|error| panic!("{}: {}", schemas.display(), atomos_error::said(&error)))
        .map(|entry| {
            entry
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .filter(|name| name.ends_with(".gschema.override"))
        .collect();
    overrides.sort();
    for name in overrides {
        let text = std::fs::read_to_string(schemas.join(&name))
            .unwrap_or_else(|error| panic!("{name}: {}", atomos_error::said(&error)));
        for line in text.lines().filter(|line| line.starts_with("font-name")) {
            let _ = writeln!(section, "override {SCHEMAS}/{name}:{line}");
        }
    }
    section
}

/// The machine's packages of [`LAYING_OUT`], each with its version, as
/// dpkg's database has them: the record's section `packages`.
fn packages_section() -> String {
    let written = std::fs::read_to_string(DATABASE)
        .unwrap_or_else(|error| panic!("{DATABASE}: {}", atomos_error::said(&error)));
    let packages = atomos_debian::status::read(&written)
        .unwrap_or_else(|error| panic!("{DATABASE}: {}", atomos_error::said(&error)));
    let mut section = String::from("== packages\n");
    for name in LAYING_OUT {
        let version = packages
            .iter()
            .find(|package| package.name == name)
            .and_then(atomos_debian::status::Package::version)
            .unwrap_or_else(|| panic!("{DATABASE}: no {name} installed"));
        let _ = writeln!(section, "{name}\t{version}");
    }
    section
}

/// The record of what the packages laid out beneath `root` lay text out
/// in, under the configuration `configuration`.
fn record(root: &Path, configuration: &Path) -> String {
    let mut written = asked_section(root);
    written.push_str("== resolved\n");
    for family in ASKED {
        let format = format!("--format={family}\\t%{{family[0]}}\\t%{{style[0]}}\\t%{{file}}\\n");
        written.push_str(&pinned_said(
            root,
            configuration,
            "fc-match",
            &[&format, family],
        ));
    }
    written.push_str("== faces\n");
    let listed = pinned_said(
        root,
        configuration,
        "fc-list",
        &["--format=%{file}\\t%{family[0]}\\n"],
    );
    let faces: BTreeSet<&str> = listed.lines().collect();
    for face in faces {
        let (file, _) = face.split_once('\t').unwrap_or((face, ""));
        let _ = writeln!(written, "{face}\t{}", digest(&fonts::within(root, file)));
    }
    written.push_str("== configuration\n");
    for (name, path) in fonts::configuration_files(root) {
        let _ = writeln!(written, "{name}\t{}", digest(&path));
    }
    written.push_str(&packages_section());
    written
}

/// What the record of the image's faces holds, as written.
fn faces_recorded() -> String {
    let path = fonts::recorded();
    std::fs::read_to_string(&path).unwrap_or_else(|error| {
        panic!(
            "{}: {}; write it with ATOMOS_BLESS=1 and read it",
            path.display(),
            atomos_error::said(&error)
        )
    })
}

/// Verifies: the positions are laid out in the desktop image's own faces
/// and configuration (roadmap M22.462). Technique: golden. Oracle: Debian's
/// fontconfig, pinned as the image installs it, over the image's packages
/// and the fonts library's faces.
#[test]
#[ignore = "an oracle: needs pinned fc-match fc-list unshare, and the mechanism stage runs it"]
fn the_faces_laid_out_are_the_image_s_packages_as_recorded() {
    let root = laid_root();
    let directory = own_directory();
    let record = record(&root, &configured(&root, directory.path(), &[]));
    let path = fonts::recorded();
    golden::held_by(&path, &record, |kept| {
        Some(Judged::Differs(format!(
            "the image's packages lay out other faces than the record says: bless it, and \
             the positions' goldens with it\n{}",
            golden::difference(&path, kept, record.as_bytes())
        )))
    });
}

/// Verifies: a package of the image's left out of what is laid out is told
/// (roadmap M22.462). Technique: fault injection, fonts-cantarell's faces
/// rejected. Oracle: Debian's fontconfig, pinned: the interface's font
/// falls back to `sans-serif`, and the record differs from the one kept.
#[test]
#[ignore = "an oracle: needs pinned fc-match fc-list unshare, and the mechanism stage runs it"]
fn a_font_package_left_out_changes_what_is_laid_out() {
    let root = laid_root();
    let directory = own_directory();
    let record = record(&root, &configured(&root, directory.path(), &[CANTARELL]));
    assert_ne!(
        record,
        faces_recorded(),
        "a package left out changed nothing"
    );
    assert!(
        record
            .lines()
            .any(|line| line.starts_with("Cantarell\tDejaVu Sans\t")),
        "{record}"
    );
}
