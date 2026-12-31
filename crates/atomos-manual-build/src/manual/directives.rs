// SPDX-License-Identifier: Apache-2.0

//! The lines a page names what the build draws into it with --
//! `{{#diagram <name>}}`, `{{#picture <id>}}`, `{{#card <name>}}`,
//! `{{#release checks}}` -- read by one reader: a line of its own, outside
//! any fenced code block, each made what it names, and each named once on a
//! page.

use std::collections::BTreeSet;

/// The fence a line of Markdown opens or closes a fenced code block with,
/// as `CommonMark` reads one: three or more backticks or tildes, indented
/// by three spaces at most; its character and its length.
fn fence(line: &str) -> Option<(char, usize)> {
    let indented = line.len() - line.trim_start_matches(' ').len();
    let line = line.trim_start_matches(' ');
    let mark = line.chars().next().filter(|c| matches!(c, '`' | '~'))?;
    let length = line.chars().take_while(|&c| c == mark).count();
    (indented <= 3 && length >= 3).then_some((mark, length))
}

/// The page `content`, at `at`, with each line `{{#<kind> <name>}}` made
/// what `made` makes of its name, each name put into `used`; and every
/// name `made` refuses, with what it says, or that the page names twice,
/// whose figures would share their anchors -- its line left out, as it is
/// said here. The line is the directive where it begins the line and is no
/// part of a fenced code block: a page that shows the directive shows it as
/// it is.
pub(super) fn replaced(
    at: &str,
    content: &str,
    kind: &str,
    used: &mut BTreeSet<String>,
    mut made: impl FnMut(&str) -> Result<String, Vec<String>>,
) -> (String, Vec<String>) {
    let opening = format!("{{{{#{kind} ");
    let mut faults = Vec::new();
    let mut named = BTreeSet::new();
    let mut page = String::with_capacity(content.len());
    let mut fenced: Option<(char, usize)> = None;
    for line in content.split_inclusive('\n') {
        let opened_or_closed = fence(line);
        match (fenced, opened_or_closed) {
            // A closing fence is of the opening's character, as long or
            // longer, and says nothing after it.
            (Some((mark, length)), Some((closing, at_least)))
                if closing == mark
                    && at_least >= length
                    && line.trim().chars().all(|c| c == mark) =>
            {
                fenced = None;
            }
            (None, Some(opening)) => fenced = Some(opening),
            _ => {}
        }
        let directive = (fenced.is_none() && opened_or_closed.is_none())
            .then(|| line.trim_end())
            .and_then(|line| line.strip_prefix(opening.as_str()))
            .and_then(|rest| rest.strip_suffix("}}"))
            .map(str::trim);
        let Some(name) = directive else {
            page.push_str(line);
            continue;
        };
        if !named.insert(name.to_owned()) {
            faults.push(format!(
                "{at}: it shows the {kind} {name} twice; a page shows a {kind} once"
            ));
            continue;
        }
        used.insert(name.to_owned());
        match made(name) {
            Ok(figure) => page.push_str(&figure),
            Err(found) => faults.extend(found.into_iter().map(|fault| format!("{at}: {fault}"))),
        }
    }
    (page, faults)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::{fence, replaced};

    /// What a test's directive makes: its name in a figure, or, for
    /// `absent`, a refusal.
    fn made(name: &str) -> Result<String, Vec<String>> {
        if name == "absent" {
            Err(vec![format!("{name} is not there")])
        } else {
            Ok(format!("<figure>{name}</figure>\n"))
        }
    }

    #[test]
    fn a_fence_is_three_backticks_or_tildes_indented_three_spaces_at_most() {
        assert_eq!(fence("```markdown\n"), Some(('`', 3)));
        assert_eq!(fence("   ~~~~\n"), Some(('~', 4)));
        assert_eq!(
            fence("    ```\n"),
            None,
            "indented four: a code block's line"
        );
        assert_eq!(fence("``\n"), None);
        assert_eq!(fence("text\n"), None);
        assert_eq!(fence(""), None);
    }

    #[test]
    fn a_directive_of_another_kind_is_left_for_its_own_reader() {
        let shown = "{{#diagram vault}}\n{{#picture}}\n{{#pictures a}}\n";
        let mut used = BTreeSet::new();
        let (page, found) = replaced("x.md", shown, "picture", &mut used, made);
        assert_eq!(page, shown);
        assert!(found.is_empty(), "{found:?}");
        assert!(used.is_empty(), "{used:?}");
    }

    #[test]
    fn each_directive_is_what_its_kind_makes_of_it_once_and_a_refusal_names_the_page() {
        let mut used = BTreeSet::new();
        let (page, found) = replaced(
            "desktop/x.md",
            "# A page\n\n{{#picture  one  }}\n{{#picture one}}\n{{#picture absent}}\nAfter.\n",
            "picture",
            &mut used,
            made,
        );
        assert_eq!(page, "# A page\n\n<figure>one</figure>\nAfter.\n");
        assert_eq!(
            found,
            [
                "desktop/x.md: it shows the picture one twice; a page shows a picture once",
                "desktop/x.md: absent is not there",
            ]
        );
        assert_eq!(
            used,
            BTreeSet::from(["one".to_owned(), "absent".to_owned()]),
            "a name the page uses, there or not"
        );
    }
}
