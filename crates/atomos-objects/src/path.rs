// SPDX-License-Identifier: Apache-2.0

//! A path inside an artefact's tree, in its one spelling.

use std::fmt;

/// An absolute path inside a tree, in its one spelling: it starts with
/// `/`, and no component of it is empty, `.` or `..` -- no `//`, no trailing
/// `/` but the root's own. It holds no control character, so that a line
/// of text holds it whole.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TreePath(String);

/// Why a text is no [`TreePath`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("\"{text}\" is no absolute path in its one spelling: {why}")]
pub struct Unspelled {
    /// The text.
    pub text: String,
    /// What is wrong with it.
    pub why: &'static str,
}

impl TreePath {
    /// The path `text` spells.
    ///
    /// # Errors
    ///
    /// [`Unspelled`] for a text that is not absolute, has an empty, `.` or
    /// `..` component or a trailing `/`, or holds a control character.
    pub fn read(text: &str) -> Result<Self, Unspelled> {
        let refused = |why| Unspelled {
            text: text.to_owned(),
            why,
        };
        let Some(rest) = text.strip_prefix('/') else {
            return Err(refused("it does not start with /"));
        };
        if text.chars().any(char::is_control) {
            return Err(refused("it holds a control character"));
        }
        if !rest.is_empty()
            && rest
                .split('/')
                .any(|component| matches!(component, "" | "." | ".."))
        {
            return Err(refused("a component is empty, . or .."));
        }
        Ok(Self(text.to_owned()))
    }

    /// The path's text.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.0
    }

    /// The path a caller built of parts each of which holds no `/`, is
    /// neither empty, `.` nor `..` and holds no control character, joined
    /// below an absolute path in its one spelling: a path in its one
    /// spelling by construction, which the composition builds a link's or
    /// a drop-in's path of from names the vocabulary validated. A text
    /// [`TreePath::read`] would refuse breaks that contract, and a test
    /// build says so at once.
    #[must_use]
    pub fn built(text: String) -> Self {
        debug_assert!(
            Self::read(&text).is_ok(),
            "{text} is no path in its one spelling"
        );
        Self(text)
    }
}

impl fmt::Display for TreePath {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// The links of Debian's merged `/usr` (DEP 17): each a link into `/usr`,
/// so that whatever lies below one lies below `/usr` too.
const MERGED: [&str; 4] = ["/bin", "/sbin", "/lib", "/lib64"];

/// A path of the system tree as an object or an interface is keyed by: a
/// [`TreePath`] in the one spelling of Debian's merged `/usr`, so that two
/// spellings of one file are one key (the review's finding D2). A path
/// below `/bin`, `/sbin`, `/lib` or `/lib64` is held below `/usr`
/// (`/lib/x` is `/usr/lib/x`); the four links themselves stay what they
/// are, each an entry of its own.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NormalPath(TreePath);

impl NormalPath {
    /// The path `text` spells, in its normal form.
    ///
    /// # Errors
    ///
    /// [`Unspelled`] for a text that is no [`TreePath`].
    pub fn read(text: &str) -> Result<Self, Unspelled> {
        TreePath::read(text).map(Self::from)
    }

    /// The path.
    #[must_use]
    pub fn path(&self) -> &TreePath {
        &self.0
    }

    /// The path's text.
    #[must_use]
    pub fn text(&self) -> &str {
        self.0.text()
    }

    /// Whether this path is `prefix` or lies below it, component by
    /// component: `/etc/x` lies below `/etc`, `/etcetera` does not; below a
    /// link of the merged `/usr`, where every path is held below `/usr`,
    /// `/usr/lib/x` lies below `/lib`.
    #[must_use]
    pub fn within(&self, prefix: &Self) -> bool {
        let text = self.text();
        let below = |prefix: &str| {
            prefix == "/"
                || text == prefix
                || text
                    .strip_prefix(prefix)
                    .is_some_and(|rest| rest.starts_with('/'))
        };
        below(prefix.text())
            || (MERGED.contains(&prefix.text()) && below(&format!("/usr{}", prefix.text())))
    }
}

impl From<TreePath> for NormalPath {
    fn from(path: TreePath) -> Self {
        let text = path.text();
        let merged = MERGED.into_iter().find(|link| {
            text.strip_prefix(link)
                .is_some_and(|rest| rest.starts_with('/'))
        });
        match merged {
            Some(_) => Self(TreePath::built(format!("/usr{text}"))),
            None => Self(path),
        }
    }
}

impl fmt::Display for NormalPath {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

#[cfg(test)]
mod tests {
    use super::{NormalPath, TreePath, Unspelled};

    fn normal(text: &str) -> NormalPath {
        NormalPath::read(text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    /// Verifies: REQ-RESOURCE-1. Technique: metamorphic. Oracle: relation (one path).
    ///
    /// The relation: a path and its merged-`/usr` spelling.
    #[test]
    fn a_path_below_a_link_of_the_merged_usr_is_held_below_usr() {
        // `/lib/x` and `/usr/lib/x` are one file in Debian's merged
        // `/usr` (DEP 17), so one key; the links themselves, and a name that
        // merely starts like one, stay.
        for (text, held) in [
            ("/lib/x", "/usr/lib/x"),
            ("/usr/lib/x", "/usr/lib/x"),
            ("/bin/sh", "/usr/bin/sh"),
            ("/sbin/init", "/usr/sbin/init"),
            (
                "/lib64/ld-linux-x86-64.so.2",
                "/usr/lib64/ld-linux-x86-64.so.2",
            ),
            ("/lib", "/lib"),
            ("/bin", "/bin"),
            ("/library/x", "/library/x"),
            ("/etc/lib/x", "/etc/lib/x"),
            ("/", "/"),
        ] {
            let path = normal(text);
            assert_eq!(
                (path.text(), path.to_string().as_str(), path.path().text()),
                (held, held, held),
                "{text}"
            );
        }
        assert_eq!(
            NormalPath::read("lib/x"),
            Err(Unspelled {
                text: "lib/x".to_owned(),
                why: "it does not start with /"
            })
        );
    }

    /// Verifies: REQ-RESOURCE-15. Technique: partition. Oracle: specification (a path's
    /// components; the merged `/usr`'s links).
    ///
    /// The partitions: the prefix itself, below it, a sibling sharing its
    /// first characters, above it, the root, and a link of the merged `/usr`
    /// and what it leads to.
    #[test]
    fn a_path_lies_within_a_prefix_by_its_components() {
        let etc = normal("/etc");
        for (text, within) in [
            ("/etc", true),
            ("/etc/x", true),
            ("/etc/x/y", true),
            ("/etcetera", false),
            ("/", false),
            ("/usr/etc", false),
        ] {
            assert_eq!(normal(text).within(&etc), within, "{text}");
        }
        assert!(normal("/x").within(&normal("/")));
        assert!(normal("/").within(&normal("/")));
        // Below a link of the merged /usr: what it leads to, by component.
        let lib = normal("/lib");
        for (text, within) in [
            ("/lib", true),
            ("/lib/x", true),
            ("/usr/lib", true),
            ("/usr/lib/x/y", true),
            ("/usr/libexec", false),
            ("/usr/lib64/x", false),
            ("/usr", false),
        ] {
            assert_eq!(normal(text).within(&lib), within, "{text}");
        }
        assert!(!normal("/lib").within(&normal("/usr/lib")));
    }

    /// Verifies: REQ-RESOURCE-1. Technique: partition. Oracle: relation (the text read back as
    /// itself).
    #[test]
    fn an_absolute_path_in_its_one_spelling_is_read() {
        // Partition: the root, a deep path, and characters a line of text
        // holds that a shell would not.
        for text in [
            "/",
            "/usr/lib/x86_64-linux-gnu/libc.so.6",
            "/a b/#c:d",
            "/.hidden",
        ] {
            let path = TreePath::read(text)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            assert_eq!((path.text(), path.to_string().as_str()), (text, text));
        }
    }

    /// Verifies: REQ-RESOURCE-1, REQ-RESOURCE-2. Technique: partition. Oracle: specification
    /// (the one spelling: absolute, no empty, `.` or `..` component, no control character).
    #[test]
    fn a_second_spelling_or_a_relative_path_is_refused_saying_why() {
        let cases = [
            ("", "it does not start with /"),
            ("usr/bin", "it does not start with /"),
            ("/usr/bin/", "a component is empty, . or .."),
            ("//usr", "a component is empty, . or .."),
            ("/usr/./bin", "a component is empty, . or .."),
            ("/usr/../etc", "a component is empty, . or .."),
            ("/usr/bin\n", "it holds a control character"),
            ("/a\tb", "it holds a control character"),
        ];
        for (text, why) in cases {
            assert_eq!(
                TreePath::read(text),
                Err(Unspelled {
                    text: text.to_owned(),
                    why
                })
            );
        }
        assert_eq!(
            TreePath::read("x").map_err(|error| error.to_string()),
            Err(
                "\"x\" is no absolute path in its one spelling: it does not start with /"
                    .to_owned()
            )
        );
    }
}
