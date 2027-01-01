// SPDX-License-Identifier: Apache-2.0

//! The list of the files the way to sleep and back reads: written once, by
//! the image's build, into [`PATH`], and read by `atomos-resident` at its
//! start.
//!
//! The form is a text file: a header of lines beginning `#`, then one
//! absolute path a line, in byte order, each once. The build derives it
//! from the image's own files; nothing writes it by hand, and the reader
//! refuses what the writer never writes, by its line.

use std::fmt::Write as _;

/// Where the image holds the list.
pub const PATH: &str = "/usr/lib/atomos/resident";

/// The most the list may hold, in bytes of its files together: the
/// program's `RLIMIT_MEMLOCK`, which the kernel holds it to, and the bound
/// the build refuses a larger list by (decision 0400; the coordinator's
/// ruling of 2026-12-27, 14:05: 48 MiB, the desktop's 42.0 MiB with
/// NetworkManager and room, measurement 0451).
pub const BOUND: u64 = 48 * 1024 * 1024;

/// A program not atomos's own that takes logind's `delay` lock on sleep, so
/// that logind waits for it on the way in: by its unit, and the directories
/// it loads its plugins from by `dlopen` -- code it runs under the lock that
/// no `DT_NEEDED` of its program names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Delaying {
    /// Its unit, whose programs, as its `Exec` lines start them, are the
    /// way's.
    pub unit: &'static str,
    /// Where its build puts its plugins, absolute: every ELF file below
    /// each is the way's, with what it loads.
    pub plugins: &'static [&'static str],
}

/// The programs logind waits for on the way into sleep: their programs,
/// plugins and libraries are the way's too, wherever the image carries the
/// unit (decision 0400). Each named here once, with where its program takes
/// the lock and where its build puts its plugins; the files are derived
/// from the unit and the directories, never listed by hand. atomos's own
/// programs that take one lock their own pages instead
/// ([`crate::held::Held::of_the_process`]): atomos-hotplug (decision 0310).
pub const DELAYING: [Delaying; 1] = [Delaying {
    // NetworkManager's sleep monitor (`src/core/nm-sleep-monitor.c`) takes
    // a delay lock and lets it go once it has taken its devices down -- by
    // its device plugins' code among them (`libnm-device-plugin-wifi.so`
    // for Wi-Fi), which it loads from its plugin directory, `nm_plugindir`
    // = `<libdir>/NetworkManager/<version>` (its `meson.build`; Debian's
    // libdir is the multiarch one).
    unit: "NetworkManager.service",
    plugins: &["/usr/lib/x86_64-linux-gnu/NetworkManager"],
}];

atomos_error::error! {
    /// Why a list was not read.
    #[derive(Debug, PartialEq, Eq)]
    pub enum Unread {
        /// A line is no absolute path.
        #[error("line {line}: {said:?} is no absolute path")]
        Relative {
            /// The line's number, from one.
            line: usize,
            /// What it says.
            said: String,
        },
        /// A path is not after the one before it in byte order, or repeats it.
        #[error("line {line}: {said:?} does not follow the path before it")]
        Unordered {
            /// The line's number, from one.
            line: usize,
            /// What it says.
            said: String,
        },
        /// A path names no file by a normal form: `.` or `..` in it, a slash
        /// doubled or at its end, or a control character -- a carriage return
        /// a line's end would take for its own among them.
        #[error("line {line}: {said:?} is not a path in its normal form")]
        Unnormal {
            /// The line's number, from one.
            line: usize,
            /// What it says.
            said: String,
        },
        /// The list names no file at all.
        #[error("the list names no file")]
        Empty,
    }
}

/// The list's text: `header` as comment lines, then `paths`, which are
/// absolute, normal and in byte order, each once.
#[must_use]
pub fn written(header: &[&str], paths: &[String]) -> String {
    let mut text = String::new();
    for line in header {
        let _infallible = writeln!(text, "# {line}");
    }
    for path in paths {
        let _infallible = writeln!(text, "{path}");
    }
    text
}

/// The paths `text` lists, in its order.
///
/// # Errors
///
/// [`Unread`], at the first line that is not one [`written`] writes.
pub fn read(text: &str) -> Result<Vec<String>, Unread> {
    let mut paths: Vec<String> = Vec::new();
    for (index, said) in text.lines().enumerate() {
        let line = index + 1;
        if said.starts_with('#') {
            continue;
        }
        let owned = || said.to_owned();
        if !said.starts_with('/') {
            return Err(Unread::Relative {
                line,
                said: owned(),
            });
        }
        let normal = said.len() > 1
            && !said.ends_with('/')
            && !said.chars().any(char::is_control)
            && said[1..]
                .split('/')
                .all(|part| !part.is_empty() && part != "." && part != "..");
        if !normal {
            return Err(Unread::Unnormal {
                line,
                said: owned(),
            });
        }
        if paths.last().is_some_and(|last| last.as_str() >= said) {
            return Err(Unread::Unordered {
                line,
                said: owned(),
            });
        }
        paths.push(owned());
    }
    if paths.is_empty() {
        return Err(Unread::Empty);
    }
    Ok(paths)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Unread, read, written};

    #[test]
    fn a_written_list_is_read_back_without_its_header() {
        let paths = vec![
            "/etc/ld.so.cache".to_owned(),
            "/usr/lib/systemd/systemd-sleep".to_owned(),
        ];
        let text = written(&["Written by atomos: the way to sleep and back."], &paths);
        assert_eq!(
            text,
            "# Written by atomos: the way to sleep and back.\n/etc/ld.so.cache\n\
             /usr/lib/systemd/systemd-sleep\n"
        );
        assert_eq!(read(&text), Ok(paths));
    }

    #[test]
    fn each_line_the_writer_never_writes_is_refused_by_its_number() {
        let refused = |text: &str| read(text).expect_err("refused");
        assert_eq!(
            refused("# a\nusr/lib/x\n"),
            Unread::Relative {
                line: 2,
                said: "usr/lib/x".to_owned()
            }
        );
        assert_eq!(
            refused("\n"),
            Unread::Relative {
                line: 1,
                said: String::new()
            }
        );
        for unnormal in [
            "/",
            "/usr/",
            "/usr//lib",
            "/usr/./lib",
            "/usr/../etc",
            "/usr/l\rib",
            "/usr/\tlib",
        ] {
            assert_eq!(
                refused(&format!("{unnormal}\n")),
                Unread::Unnormal {
                    line: 1,
                    said: unnormal.to_owned()
                },
                "{unnormal}"
            );
        }
        // A carriage return at the end of the last line, which no line's
        // end takes, as `\r\n` is taken.
        assert_eq!(
            refused("/usr/lib\r"),
            Unread::Unnormal {
                line: 1,
                said: "/usr/lib\r".to_owned()
            }
        );
        assert_eq!(
            refused("/usr/b\n/usr/a\n"),
            Unread::Unordered {
                line: 2,
                said: "/usr/a".to_owned()
            }
        );
        assert_eq!(
            refused("/usr/a\n/usr/a\n"),
            Unread::Unordered {
                line: 2,
                said: "/usr/a".to_owned()
            }
        );
        assert_eq!(refused("# only a header\n"), Unread::Empty);
        assert_eq!(refused(""), Unread::Empty);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Any set of normal absolute paths, written, is read back as it
        /// was, in byte order.
        #[test]
        fn any_list_written_is_read_back(
            paths in proptest::collection::btree_set("(/[a-z0-9._+-]{1,8}){1,4}", 1..20)
        ) {
            let paths: Vec<String> = paths
                .into_iter()
                .filter(|path| path.split('/').all(|part| part != "." && part != ".."))
                .collect();
            prop_assume!(!paths.is_empty());
            prop_assert_eq!(read(&written(&["a header"], &paths)), Ok(paths));
        }
    }
}
