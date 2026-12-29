// SPDX-License-Identifier: Apache-2.0

//! A path made lexically normal: its `.` and `..` resolved by its words
//! alone, never through the file system, so that a link on the disk
//! changes nothing -- what C++ names `path::lexically_normal`, Go
//! `path.Clean` and Python `os.path.normpath`.
//!
//! The CI's driver, its rules and the command line tool each name files
//! by a directory and a relative path joined -- a test target's file, a
//! file a module includes, a project's own directory -- and compare the
//! join with what they hold. Resolved by hand in each, the same join was
//! answered several ways where it climbs above its start: kept, or
//! dropped. Here it is answered once, the same way for every caller
//! (CONTRIBUTING §5d rule 28: a leaf, so that the CI's driver, its rules
//! and the product reach it alike).
//!
//! ```
//! use std::path::Path;
//!
//! use atomos_lexical_path::lexically_normal;
//!
//! assert_eq!(lexically_normal(Path::new("a/./b/../c/")), Path::new("a/c"));
//! assert_eq!(lexically_normal(Path::new("/../a")), Path::new("/a"));
//! assert_eq!(lexically_normal(Path::new("a/../../b")), Path::new("../b"));
//! ```

#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
use std::path::{Path, PathBuf};

/// `path` lexically normal, one answer for each case:
///
/// - an empty component and a `.` are taken out (`a//./b` is `a/b`);
/// - a `..` takes out the name before it (`a/b/../c` is `a/c`);
/// - a `..` at the root of an absolute path stays at the root, as the
///   kernel resolves it (`/../a` is `/a`);
/// - a `..` that climbs above the start of a relative path is kept, at its
///   beginning, as nothing before it can take it (`a/../../b` is `../b`);
/// - a trailing `/` is taken out (`a/b/` is `a/b`);
/// - a relative path that resolves to nothing is `.`, the place it starts
///   from, and an absolute one `/`.
#[must_use]
pub fn lexically_normal(path: &Path) -> PathBuf {
    let bytes = path.as_os_str().as_bytes();
    let rooted = bytes.first() == Some(&b'/');
    let mut names: Vec<&[u8]> = Vec::new();
    for name in bytes.split(|byte| *byte == b'/') {
        match name {
            b"" | b"." => {}
            b".." => match names.last() {
                Some(last) if *last != b".." => {
                    names.pop();
                }
                _ if rooted => {}
                _ => names.push(name),
            },
            name => names.push(name),
        }
    }
    let mut normal = Vec::with_capacity(bytes.len());
    if rooted {
        normal.push(b'/');
    }
    for (at, name) in names.iter().enumerate() {
        if at > 0 {
            normal.push(b'/');
        }
        normal.extend_from_slice(name);
    }
    if normal.is_empty() {
        normal.push(b'.');
    }
    PathBuf::from(OsString::from_vec(normal))
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use proptest::prelude::*;

    use super::lexically_normal;

    /// `path` lexically normal, as text.
    fn normal(path: &str) -> String {
        lexically_normal(Path::new(path))
            .to_string_lossy()
            .into_owned()
    }

    /// Verifies: M0.516. Technique: partition. Oracle: specification.
    /// Each case the function's document answers, a representative each,
    /// the answers those of C++'s `lexically_normal` and Python's
    /// `os.path.normpath` but for a trailing `/`.
    #[test]
    fn each_case_has_its_one_answer() {
        assert_eq!(normal("a//./b"), "a/b");
        assert_eq!(normal("a/b/../c"), "a/c");
        assert_eq!(normal("/a/./b/../c"), "/a/c");
        assert_eq!(normal("/../a"), "/a");
        assert_eq!(normal("/.."), "/");
        assert_eq!(normal("a/../../b"), "../b");
        assert_eq!(normal("../a/../../b"), "../../b");
        assert_eq!(normal("../a/./b/../c.rs"), "../a/c.rs");
        assert_eq!(normal("a/b/"), "a/b");
        assert_eq!(normal("a/.."), ".");
        assert_eq!(normal(""), ".");
        assert_eq!(normal("/"), "/");
        assert_eq!(normal("//a//"), "/a");
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: M0.516. Technique: property. Oracle: invariant.
        /// A normal path is normal: made normal again it is the same; it
        /// holds no `.`, no empty name, and a `..` only before every name.
        #[test]
        fn a_normal_path_is_its_own_normal_form(
            names in proptest::collection::vec("\\.|\\.\\.|[a-z\u{e9}]{0,3}", 0..10),
            rooted in any::<bool>(),
        ) {
            let path = format!("{}{}", if rooted { "/" } else { "" }, names.join("/"));
            let made = normal(&path);
            prop_assert_eq!(normal(&made), made.clone());
            let inner = made.strip_prefix('/').unwrap_or(&made);
            if inner != "." && !inner.is_empty() {
                let words: Vec<&str> = inner.split('/').collect();
                prop_assert!(words.iter().all(|word| !word.is_empty() && *word != "."));
                let climbed = words.iter().take_while(|word| **word == "..").count();
                prop_assert!(words[climbed..].iter().all(|word| *word != ".."));
                prop_assert!(!rooted || climbed == 0);
            }
        }
    }
}
