// SPDX-License-Identifier: Apache-2.0

//! The flags a GN build gives a target's link, held to those its recipe
//! names ([`crate::system::Linked`]).
//!
//! GN's record of the arguments shows what each argument is, not what the
//! build files make of it: an argument that holds -- Chromium's
//! `thin_lto_enable_optimizations` -- reaches `chrome`'s link as
//! `-Wl,--lto-O2` only through a configuration its `BUILD.gn` names
//! (`chrome/BUILD.gn:165-166@159.0.8154.112`), and a point release that
//! drops that line keeps the argument and loses the flag. So the plan
//! captures what `gn desc <directory> <label> ldflags` prints -- every
//! flag GN gives the target's link, one a line (measured on Chromium
//! 159's build: 51 lines, `-Wl,--lto-O2` the last) -- and holds each flag
//! the recipe names to being one of those lines ([`held`]).

use crate::plan::Linked;

atomos_error::error! {
    /// Why the flags GN gives a target's link do not hold.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Refused {
        /// GN printed no flag at all for the target.
        #[error(
            "gn gives {label}'s link no flag at all: gn desc names a target it does not know, or one \
             with no link, by printing nothing"
        )]
        Nothing {
            /// The target, by its GN label.
            label: String,
        },
        /// A flag the recipe names is not among those GN gives the link.
        #[error(
            "gn gives {label}'s link no {flag}: the build files no longer give the target the flag \
             the recipe holds it to"
        )]
        Missing {
            /// The target, by its GN label.
            label: String,
            /// The flag.
            flag: String,
        },
    }
}

/// Whether `printed`, what `gn desc` printed of `linked`'s target's link
/// flags, holds each flag `linked` names: one of its lines, as GN gives
/// it.
///
/// # Errors
///
/// [`Refused::Nothing`] where it printed no flag, else
/// [`Refused::Missing`] for the first flag named that is not among them.
pub fn held(linked: &Linked, printed: &str) -> Result<(), Refused> {
    let given: Vec<&str> = printed
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    if given.is_empty() {
        return Err(Refused::Nothing {
            label: linked.label.clone(),
        });
    }
    match (linked.flags.iter()).find(|flag| !given.contains(&flag.as_str())) {
        Some(flag) => Err(Refused::Missing {
            label: linked.label.clone(),
            flag: flag.clone(),
        }),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::{Linked, Refused, held};

    /// What Chromium 159's build gave `chrome`'s link, its first lines and
    /// its last, as `gn desc out/A //chrome:chrome_initial ldflags`
    /// printed them on a build VM (2026-12-29).
    const PRINTED: &str = "-Wl,--version-script=../../build/linux/chrome.map\n\
                           -Wl,-mllvm,-enable-ext-tsp-block-placement=1\n\
                           -fPIC\n\
                           -Wl,--lto-O2\n";

    fn linked(flags: &[&str]) -> Linked {
        Linked {
            path: "/effective/gn-ldflags".to_owned(),
            label: "//chrome:chrome_initial".to_owned(),
            flags: flags.iter().map(|flag| (*flag).to_owned()).collect(),
        }
    }

    /// Requirement: a link that takes every flag named holds, whatever
    /// else GN gives it; one that lacks a flag is refused naming the
    /// target and the flag, the first lacking; GN printing nothing is
    /// refused as such (the coordinator's check of `--lto-O2`, 2026-12-27;
    /// the review of chromiumbuild, finding 4). Technique: equivalence
    /// partitioning -- every flag there, the last line's flag, a flag
    /// lacking, a flag that is only part of a line, nothing printed.
    /// Oracle: `gn desc`'s output, a flag a line, as measured.
    #[test]
    fn a_link_holds_each_flag_named_or_is_refused_naming_it() {
        assert_eq!(held(&linked(&["-Wl,--lto-O2", "-fPIC"]), PRINTED), Ok(()));
        assert_eq!(
            held(
                &linked(&["-fPIC", "-Wl,--lto-O3", "-Wl,--icf=all"]),
                PRINTED
            ),
            Err(Refused::Missing {
                label: "//chrome:chrome_initial".to_owned(),
                flag: "-Wl,--lto-O3".to_owned(),
            })
        );
        assert!(matches!(
            held(&linked(&["-Wl,--lto"]), PRINTED),
            Err(Refused::Missing { flag, .. }) if flag == "-Wl,--lto"
        ));
        assert_eq!(
            held(&linked(&["-Wl,--lto-O2"]), "\n  \n"),
            Err(Refused::Nothing {
                label: "//chrome:chrome_initial".to_owned(),
            })
        );
        let said = [
            held(&linked(&["-Wl,--lto-O3"]), PRINTED),
            held(&linked(&["-fPIC"]), ""),
        ]
        .map(|refused| refused.map_err(|refused| atomos_error::said(&refused)));
        assert_eq!(
            said,
            [
                Err(
                    "gn gives //chrome:chrome_initial's link no -Wl,--lto-O3: the build files no \
                     longer give the target the flag the recipe holds it to"
                        .to_owned()
                ),
                Err(
                    "gn gives //chrome:chrome_initial's link no flag at all: gn desc names a \
                     target it does not know, or one with no link, by printing nothing"
                        .to_owned()
                ),
            ]
        );
    }
}
