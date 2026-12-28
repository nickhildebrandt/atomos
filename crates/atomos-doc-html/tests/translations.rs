// SPDX-License-Identifier: Apache-2.0

//! The first page's translations (the desktop's rulebook, R9.4 and R9.5):
//! the template `po/atomos-doc-html.pot` made from the crate's messages,
//! every language's catalogue `po/<language>.po` holding exactly the
//! template's messages, the messages a language does not translate yet
//! listed in `po/untranslated.tsv`, and `po/LINGUAS` naming the desktop's
//! languages, `atomos_gettext::languages`, each translating all the
//! others -- as every crate with messages keeps them.
//!
//! The template is made from one source, the first page's messages in
//! their order ([`atomos_doc_html::messages`]), with their notes
//! ([`atomos_doc_html::note`]).
//!
//! `ATOMOS_BLESS=1 cargo test -p atomos-doc-html --test translations`
//! writes the template, merges every catalogue with it and writes
//! `LINGUAS`; the list of untranslated messages is written by hand: it
//! only shrinks. The checks are the desktop's test kit's,
//! [`atomos_desktop_testkit::translations`].

use std::path::Path;
use std::sync::OnceLock;

use atomos_desktop_testkit::translations::{Catalogues, Error, Template};
use atomos_doc_html::{DOMAIN, messages, note};

/// The catalogues hold to every check of the desktop's test kit
/// ([`Catalogues::findings`]): the template, each catalogue's messages and
/// form, the untranslated list, `LINGUAS` and the plural rules.
/// Verifies: R9.4, R9.5. Technique: property over every shipped catalogue
/// of the crate. Oracle: the test kit's checks, each finding named.
#[test]
fn the_catalogues_keep_the_rulebook() {
    assert_eq!(catalogues().findings(), Vec::<String>::new());
}

/// The crate's `po/` directory, read against the template its messages
/// make once, before any test reads it -- and under blessing written then.
fn catalogues() -> &'static Catalogues {
    static CATALOGUES: OnceLock<Catalogues> = OnceLock::new();
    CATALOGUES.get_or_init(|| {
        read_against_the_messages().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    })
}

/// The template made from the crate's messages, and the `po/` directory
/// read against it.
fn read_against_the_messages() -> Result<Catalogues, Error> {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut template = Template::new(DOMAIN);
    template.messages("the first page's messages", messages(), note)?;
    Catalogues::load(&directory.join("po"), &template)
}
