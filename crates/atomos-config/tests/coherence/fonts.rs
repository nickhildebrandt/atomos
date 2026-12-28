// SPDX-License-Identifier: Apache-2.0

//! A project's own fonts against each other and the screen that shows them
//! (D-20261227-1526-29): each laid under a name of its own that fontconfig
//! reads, on a desktop or a graphical kiosk.

use super::accepts;
use crate::common::refusals::{expect_contradiction, expect_invalid};

/// An entry for each of `files`, under OFL-1.1 and installable.
fn entries(files: &[&str]) -> String {
    files.iter().fold(String::new(), |mut out, file| {
        out.push_str("    - file: ");
        out.push_str(file);
        out.push_str("\n      licence: OFL-1.1\n      embedding: installable\n");
        out
    })
}

/// A desktop for `ada` with `fonts`, each line an entry's body.
fn desktop_laying(fonts: &[&str]) -> String {
    let entries = entries(fonts);
    format!(
        "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\ndesktop:\n  users: [ada]\n  \
         fonts:\n{entries}"
    )
}

/// A graphical kiosk's page with `fonts`.
fn kiosk_laying(fonts: &[&str]) -> String {
    let entries = entries(fonts);
    format!(
        "users:\n  - name: kiosk\n    service: true\nkiosk:\n  user: kiosk\n  url: \
         https://example.com/\n  fonts:\n{entries}"
    )
}

/// Verifies: REQ-IMAGE-358. Technique: partition. Oracle: specification.
#[test]
fn each_font_is_laid_under_a_name_of_its_own() {
    let accepted = accepts(&desktop_laying(&[
        "fonts/Acme-Regular.otf",
        "fonts/bold/Acme-Bold.otf",
    ]));
    let fonts = &accepted
        .desktop
        .as_ref()
        .map(|desktop| &desktop.value.fonts);
    assert_eq!(
        fonts
            .iter()
            .flat_map(|fonts| fonts.iter().map(atomos_config::schema::fonts::Font::path))
            .collect::<Vec<_>>(),
        [
            "/usr/share/fonts/project/Acme-Regular.otf",
            "/usr/share/fonts/project/Acme-Bold.otf"
        ]
    );
    accepts(&kiosk_laying(&["Acme-Regular.otf"]));

    // Two files of one name, from two directories: the second would take
    // the first one's place.
    for source in [
        desktop_laying(&["fonts/Acme.otf", "other/Acme.otf"]),
        kiosk_laying(&["Acme.otf", "fonts/Acme.otf"]),
    ] {
        let error = expect_contradiction(&source);
        assert!(
            error.problem.contains("two fonts are laid as Acme.otf"),
            "{}",
            atomos_error::said(&error)
        );
        assert!(
            error.primary.field.ends_with("fonts.file"),
            "{}",
            error.primary.field
        );
        assert!(
            error
                .primary
                .note
                .contains("is laid as /usr/share/fonts/project/Acme.otf"),
            "{}",
            error.primary.note
        );
        assert_eq!(error.related.len(), 1);
    }
}

/// Verifies: REQ-IMAGE-358. Technique: boundary. Oracle: specification
/// (fontconfig passes over a hidden file as it scans a directory; the PDF
/// engine's index reads `.ttf`, `.otf`, `.ttc` and `.otc` alone).
#[test]
fn a_font_s_name_is_one_fontconfig_and_the_pdf_engine_read() {
    for file in [
        "fonts/.Acme.otf",
        ".Acme.otf",
        "fonts/",
        "\"fonts/.\"",
        "fonts/Acme",
        "fonts/Acme.woff2",
        "fonts/Acme.ttf.txt",
        "fonts/.ttf",
    ] {
        let error = expect_invalid(&desktop_laying(&[file]));
        assert_eq!(error.field, "desktop.fonts.file", "{file}");
        assert!(
            error.problem.contains("would not find under its name"),
            "{file}: {}",
            error.problem
        );
    }
    let error = expect_invalid(&kiosk_laying(&[".hidden.ttf"]));
    assert_eq!(error.field, "kiosk.fonts.file");
    // Each ending, in any case.
    accepts(&desktop_laying(&[
        "fonts/A.ttf",
        "fonts/B.OTF",
        "fonts/C.Ttc",
        "fonts/D.otc",
    ]));
}

/// Verifies: REQ-IMAGE-358. Technique: partition. Oracle: specification.
#[test]
fn a_font_s_file_does_not_climb_out_of_the_configuration_s_directory() {
    let error = expect_invalid(&desktop_laying(&["../fonts/Acme.otf"]));
    assert_eq!(error.field, "desktop.fonts.file");
    assert!(
        error
            .problem
            .contains("climbs out of the configuration's directory"),
        "{}",
        error.problem
    );
    let error = expect_invalid(&kiosk_laying(&["\"\""]));
    assert_eq!(error.field, "kiosk.fonts.file");
    assert!(
        error.problem.contains("no source path"),
        "{}",
        error.problem
    );
    // An absolute path names a file of the build machine, which no
    // configuration takes: refused as every source's is.
    let error = expect_invalid(&desktop_laying(&["/srv/fonts/Acme.otf"]));
    assert_eq!(error.field, "desktop.fonts.file");
    assert!(
        error
            .problem
            .contains("a source on the build machine, outside the project"),
        "{}",
        error.problem
    );
}
