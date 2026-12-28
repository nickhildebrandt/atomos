// SPDX-License-Identifier: Apache-2.0

//! A project's own fonts (D-20261227-1526-29): each a file, the licence
//! the project has it under as an SPDX licence expression, and its
//! embedding right in OpenType's words -- read into their types, and every
//! other spelling refused as it is read.

use atomos_config::schema::fonts::{Embedding, Licence};
use atomos_font::Permission;

use super::expect_unreadable;
use crate::common::projects::alone;

/// A desktop for `ada` whose one font names `licence` and `embedding`.
fn desktop_naming(licence: &str, embedding: &str) -> String {
    format!(
        "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\ndesktop:\n  users: \
         [ada]\n  fonts:\n    - file: fonts/Acme.otf\n      licence: {licence}\n      embedding: \
         {embedding}\n"
    )
}

/// Verifies: REQ-IMAGE-358. Technique: partition. Oracle: specification
/// (OpenType's fsType; the SPDX licence expression grammar).
#[test]
fn a_font_names_its_licence_and_its_embedding_right_in_their_one_spelling() {
    for (licence, embedding, permission) in [
        ("OFL-1.1", "installable", Permission::Installable),
        ("Apache-2.0", "editable", Permission::Editable),
        (
            "LicenseRef-Acme-Font-EULA",
            "preview_and_print",
            Permission::PreviewAndPrint,
        ),
        (
            "\"(OFL-1.1 OR GPL-3.0-or-later WITH Font-exception-2.0)\"",
            "restricted",
            Permission::Restricted,
        ),
    ] {
        let config = alone(&desktop_naming(licence, embedding))
            .unwrap_or_else(|error| panic!("{licence}: {}", atomos_error::said(&error)));
        let fonts = &config.desktop.as_ref().expect("a desktop").value.fonts;
        let [font] = fonts.as_slice() else {
            panic!("one font: {fonts:?}");
        };
        assert_eq!(font.embedding.value, Embedding(permission));
        assert_eq!(font.licence.value.0.as_str(), licence.trim_matches('"'));
        assert_eq!(font.name(), "Acme.otf");
    }
    // The words are the font reader's own, and nothing else.
    for permission in Permission::ALL {
        assert_eq!(
            permission.word().parse::<Embedding>(),
            Ok(Embedding(permission))
        );
    }
    // The licence is the one type of it, read by the one grammar: what the
    // recipe's reader reads, the configuration reads.
    assert_eq!(
        "OFL-1.1".parse::<Licence>(),
        "OFL-1.1"
            .parse::<atomos_cargo::licence::Licence>()
            .map(Licence)
    );
    // The grammar alone: an identifier off the SPDX License List of an
    // identifier's shape reads as written (roadmap M22.720's Left).
    assert_eq!(
        "Proprietary"
            .parse::<Licence>()
            .map(|licence| licence.0.to_string()),
        Ok("Proprietary".to_owned())
    );
    assert_eq!(
        "OFL and GPL".parse::<Licence>(),
        Err(atomos_cargo::licence::NoExpression(
            "OFL and GPL".to_owned()
        ))
    );
}

/// Verifies: REQ-IMAGE-358. Technique: syntax. Oracle:
/// specification.
#[test]
fn a_licence_that_is_no_spdx_expression_and_a_right_that_is_no_word_are_refused() {
    for licence in ["\"OFL and GPL\"", "\"MIT,\"", "\"(OFL-1.1\"", "\"\""] {
        let said = expect_unreadable(&desktop_naming(licence, "installable"));
        assert!(
            said.contains("an SPDX licence expression"),
            "{licence}: {said}"
        );
    }
    for embedding in [
        "installable_embedding",
        "Installable",
        "preview-and-print",
        "none",
        "0",
    ] {
        let said = expect_unreadable(&desktop_naming("OFL-1.1", embedding));
        assert!(
            said.contains("installable, editable, preview_and_print or restricted"),
            "{embedding}: {said}"
        );
    }
    let said = expect_unreadable(
        "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\ndesktop:\n  users: \
         [ada]\n  fonts:\n    - file: Acme.otf\n      licence: OFL-1.1\n",
    );
    assert!(said.contains("embedding"), "{said}");
}
