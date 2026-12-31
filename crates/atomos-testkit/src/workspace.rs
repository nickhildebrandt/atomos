// SPDX-License-Identifier: Apache-2.0

//! The workspace's crates as a test of the repository itself finds them in
//! its checkout: one walk, the same before the repository's move and after
//! it (roadmap M3.82), so that every such test reads a crate's folder the
//! one way, and a change of where crates lie is made once. And the files
//! a source declares for tests alone, which a test that reads the
//! repository's sources as a build compiles them leaves out
//! ([`declared_for_tests`]).

use std::path::{Path, PathBuf};

/// Every crate's folder beneath `crates`, the repository's `crates/`, in
/// the order of their paths: each outermost folder that holds a
/// `Cargo.toml`, found by descending through the folders that hold none --
/// the crates directly in `crates/` before the repository's move, beneath
/// their places after it. What a crate's folder holds -- a fixture's
/// manifest among it -- is that crate's, and is not descended into.
///
/// # Errors
///
/// A folder that could not be listed, `crates` among them.
pub fn crate_directories(crates: &Path) -> Result<Vec<PathBuf>, std::io::Error> {
    let mut found = Vec::new();
    beneath(crates, &mut found)?;
    Ok(found)
}

/// The crates beneath `directory`, into `found`, in the order of their
/// paths.
fn beneath(directory: &Path, found: &mut Vec<PathBuf>) -> Result<(), std::io::Error> {
    let mut paths = Vec::new();
    for entry in std::fs::read_dir(directory)? {
        paths.push(entry?.path());
    }
    paths.sort();
    for path in paths {
        if path.join("Cargo.toml").is_file() {
            found.push(path);
        } else if path.is_dir() {
            beneath(&path, found)?;
        }
    }
    Ok(())
}

/// The macros that compile a file into a program.
const INCLUDES: [&str; 2] = ["include_str!(", "include_bytes!("];

/// Every Rust source of the crates beneath `crates` that compiles in the
/// file at `file`, by `include_str!` or `include_bytes!` -- its path
/// written from the source's folder, or from its crate's folder by
/// `concat!(env!("CARGO_MANIFEST_DIR"), ..)` -- in the order of their
/// paths: what a test of a file of the tree that is to have one reader
/// holds it to (decision 0429), each without its `.` and `..`. A file
/// read as the program runs is no reader here.
///
/// # Errors
///
/// A folder that could not be listed, or a source that could not be read.
pub fn compiled_in(crates: &Path, file: &Path) -> Result<Vec<PathBuf>, std::io::Error> {
    let file = normal(file);
    let mut readers = Vec::new();
    for directory in crate_directories(crates)? {
        let mut sources = Vec::new();
        rust_sources(&directory, &mut sources)?;
        for source in sources {
            let text = std::fs::read_to_string(&source)?;
            let folder = source.parent().unwrap_or(&directory);
            if invocations(&text)
                .any(|call| names(call, folder, &directory).as_ref() == Some(&file))
            {
                readers.push(normal(&source));
            }
        }
    }
    Ok(readers)
}

/// The Rust sources beneath `directory`, into `found`, in the order of
/// their paths.
fn rust_sources(directory: &Path, found: &mut Vec<PathBuf>) -> Result<(), std::io::Error> {
    let mut paths = Vec::new();
    for entry in std::fs::read_dir(directory)? {
        paths.push(entry?.path());
    }
    paths.sort();
    for path in paths {
        if path.is_dir() {
            rust_sources(&path, found)?;
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            found.push(path);
        }
    }
    Ok(())
}

/// Each invocation of an include macro in `text`, from its name to its
/// closing bracket.
fn invocations(text: &str) -> impl Iterator<Item = &str> {
    INCLUDES.into_iter().flat_map(move |macro_name| {
        text.match_indices(macro_name).map(move |(start, _)| {
            let mut depth = 0_usize;
            let end = text[start..]
                .char_indices()
                .find_map(|(at, character)| match character {
                    '(' => {
                        depth += 1;
                        None
                    }
                    ')' if depth == 1 => Some(start + at + 1),
                    ')' => {
                        depth -= 1;
                        None
                    }
                    _ => None,
                })
                .unwrap_or(text.len());
            &text[start..end]
        })
    })
}

/// The file the include macro `call` in a source of `folder`, of the
/// crate at `directory`, names: its last string literal, written from the
/// crate's folder where the call names `CARGO_MANIFEST_DIR`, else from
/// the source's.
fn names(call: &str, folder: &Path, directory: &Path) -> Option<PathBuf> {
    let literal = call.split('"').skip(1).step_by(2).last()?;
    Some(if call.contains("CARGO_MANIFEST_DIR") {
        normal(&directory.join(literal.trim_start_matches('/')))
    } else {
        normal(&folder.join(literal))
    })
}

/// `path` without its `.` and with each `..` taking the folder before it.
fn normal(path: &Path) -> PathBuf {
    let mut made = PathBuf::new();
    for component in path.components() {
        match component {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                made.pop();
            }
            other => made.push(other),
        }
    }
    made
}

/// Whether `attributes` hold `#[cfg(test)]`: an item for tests alone.
#[must_use]
pub fn for_tests(attributes: &[syn::Attribute]) -> bool {
    attributes.iter().any(|attribute| {
        attribute.path().is_ident("cfg")
            && attribute
                .parse_args::<syn::Ident>()
                .is_ok_and(|ident| ident == "test")
    })
}

/// The files of the modules `file`, parsed as `parsed`, declares for tests
/// alone -- `#[cfg(test)] mod tests;`, a test module in a file of its own,
/// at either place Rust looks for it -- which no result of the build
/// compiles, as it does not an inline one.
#[must_use]
pub fn declared_for_tests(file: &Path, parsed: &syn::File) -> Vec<PathBuf> {
    let beside = file
        .file_name()
        .is_some_and(|name| name == "mod.rs" || name == "lib.rs" || name == "main.rs");
    let folder = match file.parent() {
        Some(parent) if beside => parent.to_path_buf(),
        _ => file.with_extension(""),
    };
    parsed
        .items
        .iter()
        .filter_map(|item| match item {
            syn::Item::Mod(module) if module.content.is_none() && for_tests(&module.attrs) => {
                let name = module.ident.to_string();
                Some([
                    folder.join(format!("{name}.rs")),
                    folder.join(name).join("mod.rs"),
                ])
            }
            _ => None,
        })
        .flatten()
        .collect()
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use super::{compiled_in, crate_directories, declared_for_tests, normal};

    /// `files` written beneath `root`, each with its folders.
    fn written(root: &Path, files: &[&str]) {
        for file in files {
            let path = root.join(file);
            std::fs::create_dir_all(path.parent().expect("a parent")).expect("folders made");
            std::fs::write(&path, "").expect("written");
        }
    }

    /// Verifies: roadmap M3.82 (a crate's folder read wherever it
    /// lies). Technique: partition -- a crate flat, beneath a domain, a
    /// group and a component; a folder of a place's that is no crate; a
    /// fixture's manifest within a crate. Oracle: the layout written.
    #[test]
    fn every_crate_is_found_at_any_depth_and_only_its_outermost_folder() {
        let root = tempfile::tempdir().expect("a folder");
        written(
            root.path(),
            &[
                "atomos-flat/Cargo.toml",
                "atomos-flat/tests/fixtures/inner/Cargo.toml",
                "foundation/atomos-error/Cargo.toml",
                "desktop/libraries/atomos-gtk/Cargo.toml",
                "desktop/apps/files/atomos-files/Cargo.toml",
                "desktop/apps/files/po/LINGUAS",
                "desktop/apps/files/data/x.desktop",
                "README.md",
            ],
        );
        let found: Vec<String> = crate_directories(root.path())
            .expect("listed")
            .iter()
            .map(|path| {
                path.strip_prefix(root.path())
                    .expect("beneath the root")
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        assert_eq!(
            found,
            [
                "atomos-flat",
                "desktop/apps/files/atomos-files",
                "desktop/libraries/atomos-gtk",
                "foundation/atomos-error",
            ]
        );
    }

    /// Verifies: roadmap M2.40. Technique: partition. Oracle:
    /// specification.
    ///
    /// A file compiled in from the source's folder, from the crate's by
    /// `CARGO_MANIFEST_DIR` over several lines, by `include_bytes!`; another
    /// file of the same name elsewhere, the file read as a program runs, a
    /// call that names no file, a text that is no Rust source: the sources
    /// written.
    #[test]
    fn a_file_is_compiled_in_by_the_sources_whose_include_names_it() {
        let root = tempfile::tempdir().expect("a folder");
        let crates = root.path().join("crates");
        written(
            &crates,
            &[
                "a/Cargo.toml",
                "b/Cargo.toml",
                "c/Cargo.toml",
                "d/Cargo.toml",
            ],
        );
        let source = |path: &str, text: &str| {
            let path = crates.join(path);
            std::fs::create_dir_all(path.parent().expect("a parent")).expect("folders made");
            std::fs::write(path, text).expect("written");
        };
        source(
            "a/src/name.rs",
            "const NAME: &str = include_str!(\"../../../docs/name\");\n",
        );
        source(
            "b/src/deep/key.rs",
            "const KEY: &[u8] = include_bytes!(concat!(\n    env!(\"CARGO_MANIFEST_DIR\"),\n    \"/../../docs/name\"\n));\n",
        );
        source(
            "c/src/lib.rs",
            "const OTHER: &str = include_str!(\"../docs/name\");\nconst NONE: &str = include_str!(NAMED);\n",
        );
        source(
            "d/tests/read.rs",
            "fn read() -> String { std::fs::read_to_string(\"../../docs/name\").expect(\"read\") }\n",
        );
        source("d/README.md", "include_str!(\"../../docs/name\")\n");
        let readers: Vec<String> = compiled_in(&crates, &root.path().join("docs/name"))
            .expect("read")
            .iter()
            .map(|path| {
                path.strip_prefix(&crates)
                    .expect("beneath the crates")
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        assert_eq!(readers, ["a/src/name.rs", "b/src/deep/key.rs"]);
        assert!(compiled_in(&root.path().join("gone"), &root.path().join("docs/name")).is_err());
    }

    /// Verifies: roadmap M2.40. Technique: partition. Oracle:
    /// specification.
    ///
    /// A path's `.` -- the one a relative path begins with, which the
    /// only `.` `Path::components` keeps -- goes, and each `..` takes the
    /// folder before it: `path_resolution(7)`'s reading, lexically.
    #[test]
    fn a_path_is_read_without_its_dots() {
        assert_eq!(normal(Path::new("./a/../b")), Path::new("b"));
        assert_eq!(
            normal(Path::new("/r/crates/x/../../docs/name")),
            Path::new("/r/docs/name")
        );
        assert_eq!(normal(Path::new("/r/./s")), Path::new("/r/s"));
    }

    /// Verifies: roadmap M3.82 (a test module in a file of its own read
    /// wherever its declaring file lies). Technique: partition -- a crate's
    /// root, a `mod.rs`, a leaf module; a module for tests, one for the
    /// build, an inline one, one under another `cfg`. Oracle: Rust's rule
    /// of where a module's file lies.
    #[test]
    fn the_files_a_source_declares_for_tests_alone_are_found_where_rust_looks() {
        let parsed = syn::parse_file(
            "#[cfg(test)]\nmod tests;\nmod built;\n#[cfg(test)]\nmod inline {}\n\
             #[cfg(unix)]\nmod unix;\n",
        )
        .expect("parsed");
        let paths = |file: &str| declared_for_tests(Path::new(file), &parsed);
        for (file, folder) in [
            ("crates/a/src/lib.rs", "crates/a/src"),
            ("crates/a/src/main.rs", "crates/a/src"),
            ("crates/a/src/x/mod.rs", "crates/a/src/x"),
            ("crates/a/src/x.rs", "crates/a/src/x"),
        ] {
            let folder = PathBuf::from(folder);
            assert_eq!(
                paths(file),
                [folder.join("tests.rs"), folder.join("tests").join("mod.rs")],
                "{file}"
            );
        }
    }

    /// Verifies: roadmap M3.82. Technique: fault injection. Oracle: the error of
    /// the folder that could not be listed.
    #[test]
    fn a_folder_that_cannot_be_listed_is_said() {
        let root = tempfile::tempdir().expect("a folder");
        let error = crate_directories(&root.path().join("gone")).expect_err("refused");
        assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
    }
}
