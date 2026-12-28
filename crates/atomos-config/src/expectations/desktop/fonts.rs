// SPDX-License-Identifier: Apache-2.0

//! A project's own fonts, claimed on the running machine
//! (D-20261227-1526-29).
//!
//! Two claims per font: the file laid holds what the project's file holds,
//! and fontconfig -- which the session's apps, the browser and every
//! program that asks for a font by its family read the image's fonts
//! through, from the cache the build made last over the finished tree --
//! names it among the image's fonts. That the font's faces are what its
//! entry names them is the build's to hold, which reads them (`validate`
//! does too); a derivation, pure, reads no font.

use crate::expectations::{Breaker, Check, Expectation, Level, Origin, Outcome};
use crate::schema::Config;
use crate::schema::fonts::{DIRECTORY, Font};

/// fontconfig's program that lists the fonts it finds, each face by its
/// file: the one a machine's fonts are asked of as every program finds
/// them, installed with them (`atomos_modules::project_fonts`).
const LIST: &str = "fc-list";

/// The claims of the fonts a desktop or a kiosk carries, each block's
/// written out with its field's whole path, which the claims' test of every
/// field reads from this source.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let desktop = config
        .desktop
        .iter()
        .flat_map(|desktop| claims(&desktop.value.fonts, ("desktop", "desktop.fonts.file")));
    let kiosk = config
        .kiosk
        .iter()
        .flat_map(|kiosk| claims(&kiosk.value.fonts, ("kiosk", "kiosk.fonts.file")));
    desktop.chain(kiosk).collect()
}

/// The claims of `fonts`, `block`'s, written under `field`: two each.
fn claims<'a>(
    fonts: &'a [Font],
    (block, field): (&'a str, &'a str),
) -> impl Iterator<Item = Expectation> + 'a {
    fonts
        .iter()
        .flat_map(move |font| claimed(font, (block, field)))
}

/// The two claims of `font`, a font of `block`'s written under `field`.
fn claimed(font: &Font, (block, field): (&str, &str)) -> [Expectation; 2] {
    let path = font.path();
    let origin = Origin::placed(field, &font.file);
    [
        Expectation {
            breaker: Breaker::OfItsKind,
            id: format!("{block}:font/{}", font.name()),
            level: Level::One,
            origin: origin.clone(),
            check: Check::FileMatchesSource {
                path: path.clone(),
                source: font.file.value.clone(),
            },
        },
        // The project's fonts hidden under an empty directory, for as long
        // as the breaker holds: fontconfig finds the directory changed and
        // the font gone.
        Expectation {
            breaker: Breaker::Commands {
                breaks: format!(
                    "mount -t tmpfs -o mode=0755 atomos-broken-project-fonts {DIRECTORY}"
                ),
                mends: format!("umount {DIRECTORY}"),
                outcome: Outcome::Otherwise,
            },
            id: format!("{block}:font_found/{}", font.name()),
            level: Level::Three,
            origin,
            check: Check::CommandOutputContains {
                argv: vec![LIST.to_owned(), "--format=%{file}\\n".to_owned()],
                needle: format!("{path}\n"),
            },
        },
    ]
}
