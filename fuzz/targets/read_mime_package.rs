// SPDX-License-Identifier: Apache-2.0

//! Verifies: decision 0393. Technique: fuzz. Oracle: invariant.
//!
//! A package's definitions of MIME types, `packages/*.xml`, compiled by
//! `atomos-mime` into the shared MIME database as the image's build
//! compiles every package's (§7: every parser boundary). A definition is
//! a foreign package's file: the compiling ends in the database's files or
//! a refusal naming the package, never in a panic, and the cache written
//! reads back, naming every type the package defines, each type's document
//! readable for its description.
//!
//! Its seeds are a package of every element the compiler reads -- a
//! comment in two languages, an alias, a parent, globs of each kind, magic
//! with a mask, a range and a host value, a root element -- under an
//! internal subset; one as shared-mime-info writes its own, the namespace
//! fixed by the subset and written by the root, and one whose root leaves
//! it to the subset, refused; and the XML reader's refusals past each
//! bound the compiler reads under but its bytes and its elements, which no
//! seed reaches -- depth, attributes, namespace declarations in scope,
//! text, distinct namespaces, the subset's attribute definitions -- and of
//! an attribute given twice. Its input comes from: a Debian package the
//! image installs.
//!
//! Checksums: none.

/// The package's file name: definitions are compiled in the order of
/// their names, and only these, an override, go last.
const PACKAGE: &str = "package.xml";

/// One run: the bytes compiled as a package's definitions; the cache
/// written read back, and every type's document read for its description.
fn exercise(data: &[u8]) {
    let Ok(files) = atomos_mime::compiled(&[(PACKAGE, data)]) else {
        return;
    };
    let database = atomos_mime::read(&files["mime.cache"])
        .unwrap_or_else(|unread| panic!("a cache written reads back: {unread}"));
    for mime_type in database.types() {
        let document = files
            .get(&atomos_mime::document(mime_type))
            .unwrap_or_else(|| panic!("{mime_type} has its document"));
        atomos_mime::comment(document, &["de_DE.UTF-8"])
            .unwrap_or_else(|undescribed| panic!("{mime_type}'s document reads: {undescribed}"));
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
