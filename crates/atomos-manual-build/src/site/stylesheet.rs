// SPDX-License-Identifier: Apache-2.0

//! The site's style sheet, `assets/site.css`, held to what it promises
//! (CONTRIBUTING §8b): a page's change crossfades only where the reader
//! has not asked for less motion.

use crate::manual::theme::uncommented;

/// The style sheet, beneath the site's assets.
pub(super) const FILE: &str = "site.css";

/// The query a view transition is to be within.
const MOTION: &str = "prefers-reduced-motion: no-preference";

/// Every `@view-transition` rule of `sheet` that is not within a block
/// whose query asks for [`MOTION`].
fn unbounded_transitions(sheet: &str) -> usize {
    let mut open: Vec<&str> = Vec::new();
    let (mut found, mut start) = (0, 0);
    for (at, character) in sheet.char_indices() {
        match character {
            '{' => {
                let prelude = sheet[start..at].trim();
                if prelude.starts_with("@view-transition")
                    && !open.iter().any(|query| query.contains(MOTION))
                {
                    found += 1;
                }
                open.push(prelude);
                start = at + 1;
            }
            '}' | ';' => {
                if character == '}' {
                    open.pop();
                }
                start = at + 1;
            }
            _ => {}
        }
    }
    found
}

/// What `sheet`, the site's style sheet, breaks of its rules, a line each.
pub(super) fn faults(sheet: &str) -> Vec<String> {
    let transitions = unbounded_transitions(&uncommented(sheet));
    if transitions == 0 {
        return Vec::new();
    }
    vec![format!(
        "{FILE} has {transitions} `@view-transition` rule(s) outside `@media ({MOTION})`: a \
         page's change would move for a reader who asked for less motion"
    )]
}

#[cfg(test)]
mod tests {
    use super::{FILE, faults, unbounded_transitions};

    /// The repository's own style sheet.
    const SITE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../site/assets/site.css");

    #[test]
    fn the_sites_own_style_sheet_holds_every_rule() {
        let site = std::fs::read_to_string(SITE).expect("the repository's");
        assert_eq!(faults(&site), Vec::<String>::new());
    }

    #[test]
    fn a_view_transition_moves_only_where_less_motion_is_not_asked() {
        assert_eq!(
            unbounded_transitions("@view-transition { navigation: auto; }"),
            1
        );
        assert_eq!(
            unbounded_transitions(
                "@media (prefers-reduced-motion: no-preference) { @view-transition { \
                 navigation: auto; } }\n@media print { @view-transition { navigation: none; } }"
            ),
            1
        );
        let found = faults("@view-transition { navigation: auto; }");
        assert_eq!(
            found,
            [format!(
                "{FILE} has 1 `@view-transition` rule(s) outside `@media (prefers-reduced-motion: \
                 no-preference)`: a page's change would move for a reader who asked for less \
                 motion"
            )]
        );
    }
}
