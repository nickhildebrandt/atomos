// SPDX-License-Identifier: Apache-2.0

//! What a build script says to Cargo of a revision found: one line per
//! directive, `cargo:<key>=<value>`, which Cargo reads up to the line's end.
//!
//! Every value comes from a repository: a path of its working tree, or a
//! reason that names one. A line's end inside a value would end the directive
//! early and make the rest a directive of its own -- a path named
//! `x\ncargo:rustc-env=...` would set what the build says -- and a carriage
//! return, an escape or any other control character would reach the terminal
//! Cargo shows a warning on. So no line here holds a control character: a
//! path that has one is refused, since a path changed is another path and
//! Cargo would watch the wrong file; a reason has each escaped as Rust
//! writes it (`\n`, `\u{1b}`), since a reason is for a person to read.
//! Cargo also trims a value of the white space around it, so a path that
//! begins or ends with any is refused as well: Cargo would watch another
//! path, or -- one that is not there -- run the script on every build.

use std::path::{Path, PathBuf};

/// A path no directive can name.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unsayable {
    /// A path that is not UTF-8, which Cargo reads a directive as.
    #[error("{} is no UTF-8, and a build script cannot name it to Cargo", .0.display())]
    Encoding(PathBuf),
    /// A path that holds a control character.
    #[error("{0} holds a control character, and a build script cannot name it to Cargo")]
    Control(String),
    /// A path that begins or ends with white space, which Cargo trims.
    #[error(
        "{0:?} begins or ends with white space, which Cargo trims from a directive, and a build \
         script cannot name it to Cargo"
    )]
    Whitespace(String),
}

/// `cargo:rerun-if-changed=<path>`: Cargo runs the script again when
/// `path` changes -- a file, or a directory with everything beneath it.
///
/// # Errors
///
/// [`Unsayable`] for a path that is not UTF-8, that holds a control
/// character, or that begins or ends with white space.
pub fn rerun_if_changed(path: &Path) -> Result<String, Unsayable> {
    let text = path
        .to_str()
        .ok_or_else(|| Unsayable::Encoding(path.to_path_buf()))?;
    if text.chars().any(char::is_control) {
        return Err(Unsayable::Control(escaped(text)));
    }
    if text.trim() != text {
        return Err(Unsayable::Whitespace(text.to_owned()));
    }
    Ok(format!("cargo:rerun-if-changed={text}"))
}

/// `cargo:warning=<text>`, every control character in `text` escaped.
#[must_use]
pub fn warning(text: &str) -> String {
    format!("cargo:warning={}", escaped(text))
}

/// `text` with every control character escaped, everything else as it came.
fn escaped(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for character in text.chars() {
        if character.is_control() {
            out.extend(character.escape_default());
        } else {
            out.push(character);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use std::os::unix::ffi::OsStrExt as _;
    use std::path::Path;

    use proptest::prelude::{any, prop_assert, prop_assert_eq, proptest};

    use super::{Unsayable, rerun_if_changed, warning};

    #[test]
    fn a_path_is_named_as_it_is_written() {
        assert_eq!(
            rerun_if_changed(Path::new("/src/crate/build.rs")),
            Ok("cargo:rerun-if-changed=/src/crate/build.rs".to_owned())
        );
    }

    #[test]
    fn a_path_with_a_control_character_white_space_at_an_end_or_no_utf8_is_refused() {
        for (path, said) in [
            ("/src/two\nlines", "/src/two\\nlines"),
            ("/src/carriage\r", "/src/carriage\\r"),
            ("/src/\u{1b}[31mred", "/src/\\u{1b}[31mred"),
            ("/src/\u{9b}", "/src/\\u{9b}"),
        ] {
            let refused = rerun_if_changed(Path::new(path)).expect_err(path);
            assert_eq!(refused, Unsayable::Control(said.to_owned()));
            assert_eq!(
                refused.to_string(),
                format!(
                    "{said} holds a control character, and a build script cannot name it to Cargo"
                )
            );
        }
        for path in [
            "/src/notes ",
            " /src/notes",
            "/src/notes\u{a0}",
            "/src/notes\u{2003}",
        ] {
            let refused = rerun_if_changed(Path::new(path)).expect_err(path);
            assert_eq!(refused, Unsayable::Whitespace(path.to_owned()));
            assert_eq!(
                refused.to_string(),
                format!(
                    "{path:?} begins or ends with white space, which Cargo trims from a directive, \
                     and a build script cannot name it to Cargo"
                )
            );
        }
        // White space inside a path is the path's own.
        assert_eq!(
            rerun_if_changed(Path::new("/src/two words")),
            Ok("cargo:rerun-if-changed=/src/two words".to_owned())
        );
        let latin = Path::new(std::ffi::OsStr::from_bytes(b"/src/caf\xe9"));
        let refused = rerun_if_changed(latin).expect_err("no UTF-8");
        assert_eq!(refused, Unsayable::Encoding(latin.to_path_buf()));
        assert!(refused.to_string().contains("is no UTF-8"));
    }

    #[test]
    fn a_warning_says_every_control_character_escaped() {
        assert_eq!(
            warning("README\nhas changed\r"),
            "cargo:warning=README\\nhas changed\\r"
        );
        assert_eq!(
            warning("a\u{1b}]0;title\u{7}b\tc"),
            "cargo:warning=a\\u{1b}]0;title\\u{7}b\\tc"
        );
        assert_eq!(
            warning("plain, and caf\u{e9}"),
            "cargo:warning=plain, and caf\u{e9}"
        );
    }

    proptest! {
        #[test]
        fn no_line_said_of_any_path_or_reason_holds_a_control_character(
            bytes in proptest::collection::vec(any::<u8>(), 0..64),
            reason in any::<String>(),
        ) {
            let said = warning(&reason);
            prop_assert!(!said.chars().any(char::is_control), "{said:?}");
            prop_assert!(said.starts_with("cargo:warning="));
            match rerun_if_changed(Path::new(std::ffi::OsStr::from_bytes(&bytes))) {
                Ok(line) => {
                    // What Cargo reads of the line -- the value trimmed --
                    // is the path, byte for byte.
                    prop_assert!(!line.chars().any(char::is_control), "{line:?}");
                    prop_assert_eq!(
                        line.strip_prefix("cargo:rerun-if-changed=").map(|value| value.trim().as_bytes()),
                        Some(bytes.as_slice())
                    );
                }
                Err(refused) => {
                    let text = std::str::from_utf8(&bytes);
                    let unsayable = |text: &str| text.chars().any(char::is_control) || text.trim() != text;
                    prop_assert!(text.is_err() || text.is_ok_and(unsayable));
                    prop_assert!(!warning(&refused.to_string()).chars().any(char::is_control));
                }
            }
        }
    }
}
