// SPDX-License-Identifier: GPL-3.0-or-later

//! A path written short for a person, the home directory as `~`, and back:
//! src/editor-path.c's `_editor_path_collapse` and `_editor_path_expand` of
//! GNOME Text Editor 51.0, which the open popover, a page's subtitle and
//! the save-changes dialog show a directory with. The home directory is
//! handed in, so that both are pure.
//!
//! Upstream expanded a path by quoting it for the shell and handing it to
//! `wordexp` (editor-path.c:50), which therefore never expanded the `~` the
//! quotes protected: `~/notes` became `$HOME/~/notes`. And it collapsed a
//! path that merely began with the home directory's characters
//! (`g_str_has_prefix`, editor-path.c:83), so with a home of `/home/ann`
//! the directory `/home/anna/notes` was shown as `~/a/notes`. Here `~` is
//! expanded, and the home directory is a prefix of a path only where a
//! separator follows it. Paths are joined as GLib's `g_build_filename`
//! joins them, which upstream called and whose rules this module ports.

/// The separator of a path's components.
const SEPARATOR: char = '/';

/// A path with the home directory written as `~`: the home directory
/// itself as `~/`, a path below it as `~/` and the rest, any other path as
/// it is. A relative path is taken as one below the home directory, and a
/// path that starts with `~` is expanded first, as [`expand`] does. An
/// empty home directory is no directory, and collapses nothing.
#[must_use]
pub fn collapse(path: &str, home: &str) -> String {
    let expanded = expand(path, home);
    if home.is_empty() {
        return expanded;
    }
    if expanded == home {
        return "~/".to_owned();
    }
    match below(&expanded, home) {
        Some(rest) => build_filename(&["~", rest]),
        None => expanded,
    }
}

/// A path made absolute: an absolute path as it is, `~` as the home
/// directory, `~/` and the rest as the rest below it, and any other path as
/// one below the home directory.
#[must_use]
pub fn expand(path: &str, home: &str) -> String {
    if path.starts_with(SEPARATOR) {
        return path.to_owned();
    }
    let below_home = match path.strip_prefix('~') {
        Some("") => "",
        Some(rest) if rest.starts_with(SEPARATOR) => rest,
        _ => path,
    };
    build_filename(&[home, below_home])
}

/// What follows the home directory in a path below it: the path without
/// the home directory, where the home directory ends in a separator or a
/// separator follows it in the path.
fn below<'p>(path: &'p str, home: &str) -> Option<&'p str> {
    let rest = path.strip_prefix(home)?;
    (home.ends_with(SEPARATOR) || rest.starts_with(SEPARATOR)).then_some(rest)
}

/// Joins the elements of a path as `g_build_filename` does (GLib's
/// `g_build_path_va`, glib/gfileutils.c): empty elements are skipped; one
/// separator stands between two elements, whatever separators they end or
/// start with; the first element keeps the separators it starts with, and
/// the last those it ends with; and a path of one element that is all
/// separators is that element.
fn build_filename(elements: &[&str]) -> String {
    let mut joined = String::new();
    let mut leading_written = false;
    let mut joined_any = false;
    let mut only_element: Option<&str> = None;
    let mut trailing = "";
    for element in elements.iter().filter(|element| !element.is_empty()) {
        let start = element.trim_start_matches(SEPARATOR);
        let inner = start.trim_end_matches(SEPARATOR);
        trailing = &element[element.trim_end_matches(SEPARATOR).len()..];
        if leading_written {
            only_element = None;
        } else {
            joined.push_str(&element[..element.len() - start.len()]);
            leading_written = true;
            if inner.is_empty() {
                only_element = Some(element);
            }
        }
        if inner.is_empty() {
            continue;
        }
        if joined_any {
            joined.push(SEPARATOR);
        }
        joined.push_str(inner);
        joined_any = true;
    }
    if let Some(element) = only_element {
        return element.to_owned();
    }
    joined.push_str(trailing);
    joined
}

#[cfg(test)]
mod tests {
    use super::build_filename;

    #[test]
    fn joining_keeps_one_separator_between_elements() {
        assert_eq!(build_filename(&["~", "/a/b"]), "~/a/b");
        assert_eq!(
            build_filename(&["/home/ann/", "/notes/"]),
            "/home/ann/notes/"
        );
        assert_eq!(build_filename(&["//x//", "//y"]), "//x/y");
    }

    #[test]
    fn joining_skips_empty_elements() {
        assert_eq!(build_filename(&["/home/ann", ""]), "/home/ann");
        assert_eq!(build_filename(&["", "a"]), "a");
        assert_eq!(build_filename(&[]), "");
    }

    #[test]
    fn an_element_of_separators_alone_is_kept_whole() {
        // Each answer is GLib 2.84's g_build_filename of the same elements.
        assert_eq!(build_filename(&["//"]), "//");
        assert_eq!(build_filename(&["~", "/"]), "~/");
        assert_eq!(build_filename(&["/", "/"]), "//");
        assert_eq!(build_filename(&["//", "//"]), "////");
        assert_eq!(build_filename(&["/a/", "//"]), "/a//");
        assert_eq!(build_filename(&["x//", "/"]), "x/");
        assert_eq!(build_filename(&["/", "//x"]), "/x");
    }
}
