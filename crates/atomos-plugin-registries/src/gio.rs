// SPDX-License-Identifier: Apache-2.0

//! GIO's modules by the extension points they implement: the
//! `giomodule.cache` of a module directory, as `gio-querymodules` writes it
//! and GLib 2.90.3 reads it (`gio/gio-querymodules.c:117-126`,
//! `gio/giomodule.c:478-609`).
//!
//! ```text
//! libdconfsettings.so: gsettings-backend
//! libgiognutls.so: gio-tls-backend
//! ```
//!
//! One line a module, `<file>: <point>,<point>`. GIO registers a listed
//! module for its extension points and loads it when one of them is asked
//! for; a module of the directory the cache does not list, or one newer
//! than the cache, it loads at once (`:553-597`). The extension points are
//! GIO's words as GIO spells them: `gio-tls-backend`, `gsettings-backend`.

/// One module the cache lists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Module {
    /// Its file's name in the cache's directory.
    pub file: String,
    /// The extension points it implements, in the order written.
    pub extension_points: Vec<String>,
}

atomos_error::error! {
    /// Why a text is no cache GIO reads as it is written.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// A line without `:` after a module's file, which GIO passes by (C3,
        /// C4).
        #[error("line {0} names no module before a ':'")]
        NoModule(usize),
        /// A line's module is no `lib*.so` file GIO loads, or is written with
        /// blanks, so that GIO never matches it (C5, C12).
        #[error("line {line}: {file:?} is no module GIO loads")]
        NotAModule {
            /// The line, from 1.
            line: usize,
            /// The module as written.
            file: String,
        },
        /// An extension point that is empty, has blanks or a control
        /// character, which GIO registers as written (C8).
        #[error("line {line}: {point:?} is no extension point's name")]
        Point {
            /// The line, from 1.
            line: usize,
            /// The name as written.
            point: String,
        },
        /// A module listed twice, of which GIO takes the last (C6).
        #[error("line {line}: {file} is listed twice")]
        Twice {
            /// The line, from 1.
            line: usize,
            /// The module.
            file: String,
        },
    }
}

/// Whether GIO's scan takes the file named `file` in a module directory
/// for a module: `lib*.so`, `lib.so` and names with blanks among them
/// (`is_valid_module_name`, `giomodule.c:424-455`).
#[must_use]
pub fn a_module(file: &str) -> bool {
    file.starts_with("lib") && file.as_bytes().ends_with(b".so") && !file.contains('/')
}

/// A module directory's cache, `text`.
///
/// # Errors
///
/// [`Error`]: a line GIO passes by, never matches or reads otherwise than
/// it is written.
pub fn read(text: &str) -> Result<Vec<Module>, Error> {
    let mut modules: Vec<Module> = Vec::new();
    let mut files = std::collections::BTreeSet::new();
    let lines = text.strip_suffix('\n').unwrap_or(text);
    for (index, line) in lines.split('\n').enumerate() {
        let number = index + 1;
        if text.is_empty() {
            break;
        }
        if line.starts_with('#') {
            continue;
        }
        let Some((file, rest)) = line.split_once(':').filter(|(file, _)| !file.is_empty()) else {
            return Err(Error::NoModule(number));
        };
        // A blank or a control character in a cache's name is a line
        // misread, never a module the writer named.
        let printed = !file
            .bytes()
            .any(|byte| byte.is_ascii_whitespace() || byte.is_ascii_control());
        if !a_module(file) || !printed {
            return Err(Error::NotAModule {
                line: number,
                file: file.to_owned(),
            });
        }
        let rest = rest.trim_start_matches(|character: char| character.is_ascii_whitespace());
        let extension_points: Vec<String> = if rest.is_empty() {
            Vec::new()
        } else {
            rest.split(',').map(str::to_owned).collect()
        };
        if let Some(point) = extension_points.iter().find(|point| {
            point.is_empty()
                || point
                    .chars()
                    .any(|character| character.is_whitespace() || character.is_control())
        }) {
            return Err(Error::Point {
                line: number,
                point: point.clone(),
            });
        }
        if !files.insert(file) {
            return Err(Error::Twice {
                line: number,
                file: file.to_owned(),
            });
        }
        modules.push(Module {
            file: file.to_owned(),
            extension_points,
        });
    }
    Ok(modules)
}

#[cfg(test)]
mod tests {
    use super::{Error, Module, a_module, read};

    /// Verifies: REQ-IMAGE-328. Technique: partition. Oracle: specification.
    /// Each line a module and the extension points it implements, as
    /// `gio-querymodules` writes it -- several joined by commas, none for a
    /// module that implements none -- and comments passed by. Held to: GLib
    /// 2.90.3's `gio-querymodules.c:117-126` and `giomodule.c:519-548`.
    #[test]
    fn each_module_is_read_with_the_extension_points_it_implements() {
        let module = |file: &str, points: &[&str]| Module {
            file: file.to_owned(),
            extension_points: points.iter().map(|point| (*point).to_owned()).collect(),
        };
        assert_eq!(
            read(
                "libdconfsettings.so: gsettings-backend\n# a note\nlibgiognutls.so: gio-tls-backend,gio-proxy\nlibnone.so: \n"
            ),
            Ok(vec![
                module("libdconfsettings.so", &["gsettings-backend"]),
                module("libgiognutls.so", &["gio-tls-backend", "gio-proxy"]),
                module("libnone.so", &[]),
            ])
        );
        assert_eq!(read(""), Ok(Vec::new()));
        assert_eq!(
            read("libx.so:gio-vfs"),
            Ok(vec![module("libx.so", &["gio-vfs"])])
        );
        for module in ["libgiognutls.so", "lib.so", "lib x.so"] {
            assert!(a_module(module), "{module}");
        }
        for not in ["libfoo.so.1", "foo.so", "libx.so ", "dir/libx.so"] {
            assert!(!a_module(not), "{not}");
        }
    }

    /// Verifies: REQ-IMAGE-328. Technique: partition. Oracle: specification.
    /// What GIO passes by, never matches or reads otherwise than written is
    /// refused, a minimal input each (C3-C6, C8, C12). Held to:
    /// `giomodule.c:529-548`, `:424-455`.
    #[test]
    fn a_line_gio_passes_by_or_misreads_is_refused() {
        for (text, want) in [
            ("libfoo.so\n", Error::NoModule(1)),
            (": gio-vfs\n", Error::NoModule(1)),
            ("\n", Error::NoModule(1)),
            (
                " libfoo.so: gio-vfs\n",
                Error::NotAModule {
                    line: 1,
                    file: " libfoo.so".to_owned(),
                },
            ),
            (
                "libfoo.so.1: gio-vfs\n",
                Error::NotAModule {
                    line: 1,
                    file: "libfoo.so.1".to_owned(),
                },
            ),
            (
                "libfoo.so: a, b\n",
                Error::Point {
                    line: 1,
                    point: " b".to_owned(),
                },
            ),
            (
                "libfoo.so: a,\n",
                Error::Point {
                    line: 1,
                    point: String::new(),
                },
            ),
            (
                "libfoo.so: a\r\n",
                Error::Point {
                    line: 1,
                    point: "a\r".to_owned(),
                },
            ),
            (
                "libfoo.so: a\nlibfoo.so: b\n",
                Error::Twice {
                    line: 2,
                    file: "libfoo.so".to_owned(),
                },
            ),
        ] {
            assert_eq!(read(text), Err(want), "{text:?}");
        }
    }
}
