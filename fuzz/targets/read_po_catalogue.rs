// SPDX-License-Identifier: Apache-2.0

//! A PO file, read by `atomos-gettext` for every app of the atomos Desktop
//! whose translations a test or the build compiles (§7: every parser
//! boundary). A catalogue is text a translator wrote, and an escape can
//! make bytes of anything: the reading ends in a catalogue or a message,
//! never in a panic, and a catalogue read is written as an MO file, held
//! against its own template, and written as a PO file that reads back whole.

/// One run: the catalogue read, its MO file written, what it leaves
/// untranslated against itself -- nothing, or only what is fuzzy or empty
/// -- and its PO file read back.
fn exercise(data: &[u8]) {
    if let Ok(catalogue) = atomos_gettext::read(data) {
        let file = catalogue.mo();
        assert!(file.len() >= 28, "an MO file has its header");
        let missing = catalogue.untranslated(&catalogue);
        assert!(
            missing
                .iter()
                .all(|message| !message.translated() || message.plural.is_some())
        );
        let _ = catalogue.plural_forms();
        if let Some(Ok(rule)) = catalogue.plural_rule() {
            assert_eq!(catalogue.plural_forms(), Some(rule.forms()));
        }
        let again = atomos_gettext::read(&catalogue.po());
        assert_eq!(
            again.as_ref(),
            Ok(&catalogue),
            "a catalogue written reads back whole"
        );
    }
}

/// Under AFL — `cargo afl build` sets this — the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("read_po_catalogue: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
