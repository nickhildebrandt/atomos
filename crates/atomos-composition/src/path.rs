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
}

impl fmt::Display for TreePath {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::{TreePath, Unspelled};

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
