// SPDX-License-Identifier: Apache-2.0

//! The order of the fonts: the image's fontconfig rule [`FONT_ORDER`],
//! which keeps the `DejaVu` faces before the Noto faces the PDF engine
//! brings.

use super::FONT_ORDER;
use crate::systemfile::SystemFile;

/// The rule [`FONT_ORDER`] holds: `DejaVu Sans` before every other face
/// for `sans-serif`, `DejaVu Serif` for `serif`. fontconfig's `<prefer>`
/// puts its families before the generic one, after those an earlier rule
/// put there, so a rule read before `60-latin.conf` ranks the `DejaVu`
/// faces before the Noto faces that file names first; `monospace`, whose
/// first there is `DejaVu Sans Mono` already, is left as it is. XML, its
/// header the comment every system file starts with, after the
/// declaration: the file [`FONT_ORDER_WRITTEN`], which the Pango positions
/// of `atomos-desktop-testkit` lay the desktop's strings out with, as the
/// image's own configuration of fontconfig.
pub(super) fn font_order() -> SystemFile {
    SystemFile {
        path: FONT_ORDER.to_owned(),
        contents: FONT_ORDER_WRITTEN.to_owned(),
        because: FONT_ORDER_BECAUSE.to_owned(),
    }
}

/// Why the image holds [`FONT_ORDER`], as its header says.
const FONT_ORDER_BECAUSE: &str =
    "the session's fonts as they were before the PDF engine's Noto faces (desktop)";

/// What [`FONT_ORDER`] holds, byte for byte: this crate's data, which
/// another crate's test reads as the image's file.
const FONT_ORDER_WRITTEN: &str = include_str!("../../data/desktop/59-atomos-desktop.conf");

#[cfg(test)]
mod tests {
    //! The file the order is read from, as the module writes it.

    use super::{FONT_ORDER_BECAUSE, font_order};

    #[test]
    fn the_order_of_the_fonts_says_why_it_is_there_as_every_system_file_does() {
        // Requirement: the file the image's order of the families is read
        // from -- this crate's data, which another crate's test reads as
        // the image's -- opens as every system file atomos writes does: the
        // XML declaration, then a comment naming atomos and the reason the
        // module gives. Technique: example. Oracle: the module's own reason.
        let written = font_order();
        assert!(
            written.contents.starts_with(&format!(
                "<?xml version=\"1.0\"?>\n<!DOCTYPE fontconfig SYSTEM \
                 \"urn:fontconfig:fonts.dtd\">\n<!-- Written by atomos: {FONT_ORDER_BECAUSE}.\n"
            )),
            "{}",
            written.contents
        );
        assert_eq!(written.because, FONT_ORDER_BECAUSE);
    }
}
