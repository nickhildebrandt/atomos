// SPDX-License-Identifier: Apache-2.0

//! A key file as the freedesktop specifications write one -- a desktop entry
//! (Desktop Entry Specification 1.5) or a `mimeapps.list` (MIME Applications
//! Associations 1.0.1) -- read as GLib's `GKeyFile` reads it for GIO, which
//! decides what a page handed to the desktop opens in.
//!
//! Groups in brackets, `Key=Value` lines in them, `#` comments and blank
//! lines between. A key may carry a locale, `Name[de]`, which is kept apart
//! from the key itself: GIO's choice of a default reads none. A value's
//! escapes -- `\s`, `\n`, `\t`, `\r`, `\\` -- are taken out when it is read,
//! and a list is split at each `;` that is not escaped, as GLib splits it.
//! What GLib refuses -- a key before any group, a line that is neither a
//! group, a key nor a comment, a group never closed -- is refused here too:
//! GIO passes over a file it cannot read, and so must whoever answers for it.

/// A key file, read.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct KeyFile {
    /// Each group, in the file's order, with its entries in theirs.
    groups: Vec<(String, Vec<(String, String)>)>,
}

/// Why a key file could not be read: the line, counted from one, and what
/// is wrong with it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A key before the first group.
    #[error("line {0}: a key before any group")]
    Ungrouped(usize),
    /// A group's name not closed by `]`, or with nothing after it.
    #[error("line {0}: a group whose name is not closed")]
    Unclosed(usize),
    /// A line that is no group, no key and no comment.
    #[error("line {0}: neither a group, a key nor a comment")]
    Unreadable(usize),
}

/// The key file `text`.
///
/// # Errors
///
/// [`Error`] at the first line `GKeyFile` would refuse.
pub fn read(text: &str) -> Result<KeyFile, Error> {
    let mut file = KeyFile::default();
    for (index, line) in text.lines().enumerate() {
        let number = index + 1;
        let line = line.trim_start();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix('[') {
            let name = rest
                .trim_end()
                .strip_suffix(']')
                .filter(|name| !name.is_empty() && !name.contains(['[', ']']))
                .ok_or(Error::Unclosed(number))?;
            file.groups.push((name.to_owned(), Vec::new()));
            continue;
        }
        let (key, value) = line.split_once('=').ok_or(Error::Unreadable(number))?;
        let key = key.trim_end();
        if key.is_empty() {
            return Err(Error::Unreadable(number));
        }
        let (_, entries) = file.groups.last_mut().ok_or(Error::Ungrouped(number))?;
        entries.push((key.to_owned(), value.trim_start().to_owned()));
    }
    Ok(file)
}

impl KeyFile {
    /// The value of `key` in `group`, its escapes taken out: the first
    /// group of that name that has the key, where a file names a group
    /// twice, as `GKeyFile` merges them, and the key without a locale.
    #[must_use]
    pub fn value(&self, group: &str, key: &str) -> Option<String> {
        self.raw(group, key)
            .map(|raw| unescaped(raw, false).concat())
    }

    /// The list `key` holds in `group`: each element between unescaped
    /// `;`, its escapes taken out, and none empty.
    #[must_use]
    pub fn list(&self, group: &str, key: &str) -> Vec<String> {
        self.raw(group, key).map_or_default(|raw| {
            unescaped(raw, true)
                .into_iter()
                .filter(|element| !element.is_empty())
                .collect()
        })
    }

    /// Every key of `group` that has no locale, in the file's order: the
    /// media types of a `mimeapps.list` group.
    #[must_use]
    pub fn keys(&self, group: &str) -> Vec<&str> {
        self.groups
            .iter()
            .filter(|(name, _)| name == group)
            .flat_map(|(_, entries)| entries.iter().map(|(key, _)| key.as_str()))
            .filter(|key| !key.contains('['))
            .collect()
    }

    /// The value of `key` in `group` as written.
    fn raw(&self, group: &str, key: &str) -> Option<&str> {
        self.groups
            .iter()
            .filter(|(name, _)| name == group)
            .flat_map(|(_, entries)| entries.iter())
            .find(|(name, _)| name == key)
            .map(|(_, value)| value.as_str())
    }
}

/// `raw`'s escapes taken out, as one element, or as a list's elements where
/// `listed`: an escaped `;` is a `;` within an element.
fn unescaped(raw: &str, listed: bool) -> Vec<String> {
    let mut elements = Vec::new();
    let mut element = String::new();
    let mut characters = raw.chars();
    while let Some(character) = characters.next() {
        let taken = match character {
            '\\' => match characters.next() {
                Some('s') => ' ',
                Some('n') => '\n',
                Some('t') => '\t',
                Some('r') => '\r',
                Some(other) => other,
                None => '\\',
            },
            ';' if listed => {
                elements.push(std::mem::take(&mut element));
                continue;
            }
            other => other,
        };
        element.push(taken);
    }
    elements.push(element);
    elements
}

#[cfg(test)]
mod tests {
    use super::{Error, read};

    #[test]
    fn a_desktop_entry_is_its_groups_and_their_keys() {
        let entry = read(
            "# a comment\n\n[Desktop Entry]\nType = Application\nName=Chromium\nName[de]=\
             Chromium-Webbrowser\nExec=/usr/bin/chromium %U\nMimeType=text/html;x-scheme-\
             handler/http;\n\n[Desktop Action new-window]\nExec=/usr/bin/chromium --new-window\n",
        )
        .expect("read");
        assert_eq!(
            entry.value("Desktop Entry", "Type").as_deref(),
            Some("Application")
        );
        assert_eq!(
            entry.value("Desktop Entry", "Name").as_deref(),
            Some("Chromium")
        );
        assert_eq!(
            entry.list("Desktop Entry", "MimeType"),
            ["text/html", "x-scheme-handler/http"]
        );
        assert_eq!(
            entry.value("Desktop Action new-window", "Exec").as_deref(),
            Some("/usr/bin/chromium --new-window")
        );
        assert_eq!(
            entry.keys("Desktop Entry"),
            ["Type", "Name", "Exec", "MimeType"]
        );
        assert_eq!(entry.value("Desktop Entry", "Hidden"), None);
        assert_eq!(entry.list("Nowhere", "MimeType"), Vec::<String>::new());
    }

    #[test]
    fn escapes_are_taken_out_and_an_escaped_separator_stays_in_its_element() {
        let file = read("[G]\nA=a\\sb\\nc\\td\\re\\\\f\\\nL=x\\;y;z;;\n").expect("read");
        assert_eq!(file.value("G", "A").as_deref(), Some("a b\nc\td\re\\f\\"));
        assert_eq!(file.list("G", "L"), ["x;y", "z"]);
    }

    #[test]
    fn what_gkeyfile_refuses_is_refused_at_its_line() {
        assert_eq!(read("Key=value\n"), Err(Error::Ungrouped(1)));
        assert_eq!(read("[G]\n[Unclosed\n"), Err(Error::Unclosed(2)));
        assert_eq!(read("[]\n"), Err(Error::Unclosed(1)));
        assert_eq!(read("[G]\nno equals sign\n"), Err(Error::Unreadable(2)));
        assert_eq!(read("[G]\n=value\n"), Err(Error::Unreadable(2)));
        assert_eq!(
            Error::Unreadable(2).to_string(),
            "line 2: neither a group, a key nor a comment"
        );
    }
}
