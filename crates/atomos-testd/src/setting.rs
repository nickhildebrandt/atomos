// SPDX-License-Identifier: Apache-2.0

//! The kernel's settings by their names, read and written under
//! `/proc/sys` by the daemon itself: what a claim of the kind
//! `kernel-setting` asks, what its breaker changes, and what the prober
//! sets in a network's namespace -- no program asked, so that no image
//! carries one for a test.
//!
//! A name is read by the one reading the build writes the claims with,
//! `atomos_objects::SysctlKey` (decision 0275): as `sysctl.d(5)` spells it,
//! its components separated by `.`, a dot within one -- a VLAN's interface,
//! `eth0.10` -- written `/`; or, where its first separator is a `/`, the path
//! under `/proc/sys` itself (`net/ipv4/conf/eth0.10/rp_filter`). A `*`
//! within a component stands for any run of characters there and never
//! crosses into the next (`net.ipv4.conf.*.accept_redirects`), as
//! `sysctl.d(5)`'s glob over the files of `/proc/sys`. A name that matches
//! no setting is an error, never an empty answer: a claim held over no
//! setting would hold over anything.

use std::path::{Path, PathBuf};

use atomos_objects::SysctlKey;

/// Where the kernel shows its settings.
pub const ROOT: &str = "/proc/sys";

atomos_error::error! {
    /// Why a setting was not named, read or written.
    #[derive(Debug)]
    pub enum Error {
        /// The text is spelled as no setting's name is.
        #[error(transparent)]
        Misspelled(#[from] atomos_objects::Invalid),
        /// A name with a `*` that matches no setting.
        #[error("{name} matches no setting under {root}")]
        Unmatched {
            /// The name, as its path.
            name: String,
            /// Where it was looked for.
            root: String,
        },
        /// A name without a `*` whose setting is not there, or is a directory.
        #[error("{root} holds no setting {name}")]
        Missing {
            /// The name, as its path.
            name: String,
            /// Where it was looked for.
            root: String,
        },
        /// A setting the kernel did not let be read.
        #[error("{path} could not be read")]
        Unread {
            /// The setting's file.
            path: String,
            /// What the kernel said.
            #[source]
            source: std::io::Error,
        },
        /// A value the kernel refused.
        #[error("{value:?} written to {path}")]
        Unwritten {
            /// The value.
            value: String,
            /// The setting's file.
            path: String,
            /// What the kernel said.
            #[source]
            source: std::io::Error,
        },
        /// `set-kernel-setting` without an assignment.
        #[error("set-kernel-setting <name>=<value>...")]
        Usage,
        /// An argument of `set-kernel-setting` that is no assignment.
        #[error("{0:?} is no <name>=<value>")]
        Unassigned(String),
    }
}

/// Every setting `name` names under `root` -- `/proc/sys`, or a tree that
/// stands for it -- in the order of their paths: one where no component
/// holds a `*`, every one each `*` matches otherwise.
///
/// # Errors
///
/// Where `name` is no setting's name, or names no setting: a name without
/// a `*` whose file is not there, or is a directory; one with a `*` that
/// matches no file.
pub fn settings(name: &str, root: &Path) -> Result<Settings, Error> {
    let components = SysctlKey::read(name)?.components();
    let mut found = vec![root.to_path_buf()];
    for component in &components {
        if !component.contains('*') {
            for path in &mut found {
                path.push(component);
            }
            continue;
        }
        let mut matched = Vec::new();
        for directory in &found {
            // A directory that is not there holds nothing a `*` matches.
            let Ok(entries) = std::fs::read_dir(directory) else {
                continue;
            };
            let mut names: Vec<String> = entries
                .filter_map(Result::ok)
                .filter_map(|entry| entry.file_name().into_string().ok())
                .filter(|entry| SysctlKey::matches(component, entry))
                .collect();
            names.sort();
            matched.extend(names.into_iter().map(|entry| directory.join(entry)));
        }
        found = matched;
    }
    found.retain(|path| path.is_file());
    let Some(last) = found.pop() else {
        let (name, root) = (components.join("/"), root.display().to_string());
        return Err(
            if components.iter().any(|component| component.contains('*')) {
                Error::Unmatched { name, root }
            } else {
                Error::Missing { name, root }
            },
        );
    };
    Ok(Settings {
        before: found,
        last,
    })
}

/// The settings a name matches: one at least.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// Each before the last, in the order of their paths.
    pub before: Vec<PathBuf>,
    /// The last.
    pub last: PathBuf,
}

impl Settings {
    /// Each of them, in the order of their paths.
    #[must_use = "an iterator does nothing unless it is used"]
    pub fn each(&self) -> impl Iterator<Item = &Path> {
        self.before
            .iter()
            .map(PathBuf::as_path)
            .chain(std::iter::once(self.last.as_path()))
    }

    /// How many.
    #[must_use]
    pub fn count(&self) -> usize {
        self.before.len() + 1
    }
}

/// The settings under `root` -- `/proc/sys`, or a tree that stands for it --
/// that the kernel writes itself as the setting at `path` changes, in the
/// order they are to be put back after it: where `path` is IPv4's
/// forwarding of every interface -- `net/ipv4/ip_forward`, or
/// `net/ipv4/conf/all/forwarding`, the same setting -- `conf/all/
/// accept_redirects`, which the kernel gives the opposite of the new value,
/// and every other interface's `forwarding`, which it gives the new value
/// itself (Linux's `inet_forward_change`, `net/ipv4/devinet.c`); where it
/// is IPv6's, `net/ipv6/conf/all/forwarding`, every other interface's
/// `forwarding` and `default`'s alike, no redirect's setting
/// (`addrconf_fixup_forwarding`, `net/ipv6/addrconf.c`); none for any other
/// setting. Forwarding put back from on to off derives
/// `all/accept_redirects` on: a claim's breaker that put forwarding back
/// alone would leave the machine taking redirects it refused before.
#[must_use]
pub fn derived(root: &Path, path: &Path) -> Vec<PathBuf> {
    let (ipv4, ipv6) = (root.join("net/ipv4/conf"), root.join("net/ipv6/conf"));
    let (conf, redirects) =
        if path == root.join("net/ipv4/ip_forward") || path == ipv4.join("all/forwarding") {
            let redirects = ipv4.join("all/accept_redirects");
            (ipv4, Some(redirects))
        } else if path == ipv6.join("all/forwarding") {
            (ipv6, None)
        } else {
            return Vec::new();
        };
    let mut interfaces: Vec<PathBuf> = std::fs::read_dir(&conf)
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .filter(|entry| entry.file_name() != "all")
        .map(|entry| entry.path().join("forwarding"))
        .filter(|setting| setting.is_file())
        .collect();
    interfaces.sort();
    redirects
        .into_iter()
        .filter(|setting| setting.is_file())
        .chain(interfaces)
        .collect()
}

/// A value as the kernel and a claim say it alike: its words, one space
/// between each -- the kernel prints a setting of several values with tabs
/// (`32768\t60999`), and a configuration writes them with spaces.
#[must_use]
pub fn words(value: &str) -> String {
    value.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// A value the kernel takes for a setting that holds `value`, and that is
/// not it: half a number above one, rounded down, nought for one, or one
/// more where it is nought or less -- every one of the counts and switches
/// a claim asks takes it -- and a word of its own for a text. Half, not one
/// less: a setting the kernel keeps in its own ticks reads back what it
/// kept, so that one millisecond less of `net.ipv4.icmp_ratelimit`'s 1000
/// reads 1000 again at 250 ticks a second (Linux's
/// `proc_dointvec_ms_jiffies`), and the claim held while broken.
#[must_use]
pub fn another(value: &str) -> String {
    match words(value).parse::<i64>() {
        Ok(number) if number > 0 => (number / 2).to_string(),
        Ok(number) => (number + 1).to_string(),
        Err(_) => "atomos-broken".to_owned(),
    }
}

/// The value `path` holds, as [`words`] says it.
///
/// # Errors
///
/// Why it could not be read.
pub fn read(path: &Path) -> Result<String, Error> {
    std::fs::read_to_string(path)
        .map(|value| words(&value))
        .map_err(|source| Error::Unread {
            path: path.display().to_string(),
            source,
        })
}

/// `value` written to the setting at `path`, as `sysctl.d(5)` writes one: a
/// line.
///
/// # Errors
///
/// Why the kernel refused it.
pub fn write(path: &Path, value: &str) -> Result<(), Error> {
    std::fs::write(path, format!("{value}\n")).map_err(|source| Error::Unwritten {
        value: value.to_owned(),
        path: path.display().to_string(),
        source,
    })
}

/// `set-kernel-setting <name>=<value>...`: each setting each name matches
/// under `root` given its value, as `sysctl.d(5)` gives a line's -- what
/// the prober runs in a network's namespace (`ip netns exec`), whose
/// settings are the ones `/proc/sys` shows a process there.
///
/// # Errors
///
/// Why one was not given its value, the first: no assignment at all, one
/// without `=`, a name that names nothing, or a value the kernel refused.
/// Those before it were given theirs.
pub fn assigned(root: &Path, arguments: &[String]) -> Result<(), Error> {
    if arguments.is_empty() {
        return Err(Error::Usage);
    }
    for assignment in arguments {
        let Some((name, value)) = assignment.split_once('=') else {
            return Err(Error::Unassigned(assignment.clone()));
        };
        for path in settings(name, root)?.each() {
            write(path, value)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_error::said;

    use super::{another, assigned, derived, read, settings, words, write};

    /// A tree that stands for `/proc/sys`: each path a file holding its
    /// value, its directories made.
    fn tree(files: &[(&str, &str)]) -> tempfile::TempDir {
        let root = tempfile::tempdir().expect("a directory");
        for (path, value) in files {
            let at = root.path().join(path);
            std::fs::create_dir_all(at.parent().expect("a parent")).expect("its directory");
            std::fs::write(&at, format!("{value}\n")).expect("written");
        }
        root
    }

    #[test]
    fn a_name_without_a_star_is_its_one_file() {
        let root = tree(&[
            ("net/ipv4/ip_forward", "1"),
            ("net/ipv4/conf/eth0.10/rp_filter", "0"),
        ]);
        let read = |text: &str| {
            settings(text, root.path())
                .map(|found| found.each().map(Path::to_path_buf).collect::<Vec<_>>())
                .map_err(|error| said(&error))
        };
        assert_eq!(
            read("net.ipv4.ip_forward"),
            Ok(vec![root.path().join("net/ipv4/ip_forward")])
        );
        assert_eq!(
            read("net.ipv4.conf.eth0/10.rp_filter"),
            Ok(vec![root.path().join("net/ipv4/conf/eth0.10/rp_filter")])
        );
        // Not there, and a directory, which holds no value: no setting.
        for text in ["net.ipv4.ip_forwarding", "net.ipv4"] {
            let why = read(text).expect_err(text);
            assert!(
                why.ends_with(&format!("holds no setting {}", text.replace('.', "/"))),
                "{why}"
            );
        }
        // No name at all, as the build's one reading refuses it: no setting
        // looked for.
        for text in ["net..ipv4", "net/../kernel/x", "net.ipv4.ip forward"] {
            let why = read(text).expect_err(text);
            assert!(why.contains("is no sysctl key"), "{why}");
        }
    }

    #[test]
    fn a_star_names_every_setting_it_matches_in_order_and_one_that_matches_none_is_an_error() {
        let root = tree(&[
            ("net/ipv4/conf/lo/accept_redirects", "0"),
            ("net/ipv4/conf/all/accept_redirects", "0"),
            ("net/ipv4/conf/eth0.10/accept_redirects", "1"),
            ("net/ipv4/conf/eth0.10/send_redirects", "1"),
            ("net/ipv4/conf/default/forwarding", "0"),
        ]);
        let read = |text: &str| {
            settings(text, root.path())
                .map(|found| found.each().map(Path::to_path_buf).collect::<Vec<_>>())
                .map_err(|error| said(&error))
        };
        // Within one part, never across a `.`; a directory without the file
        // (`default` here) is no match.
        assert_eq!(
            read("net.ipv4.conf.*.accept_redirects"),
            Ok(["all", "eth0.10", "lo"]
                .map(|card| root
                    .path()
                    .join(format!("net/ipv4/conf/{card}/accept_redirects")))
                .to_vec())
        );
        assert_eq!(
            read("net.ipv4.conf.eth0/10.*_redirects"),
            Ok(["accept", "send"]
                .map(|kind| root
                    .path()
                    .join(format!("net/ipv4/conf/eth0.10/{kind}_redirects")))
                .to_vec())
        );
        assert_eq!(
            read("net.ipv4.*.lo.accept_redirects"),
            Ok(vec![root.path().join("net/ipv4/conf/lo/accept_redirects")])
        );
        let every = settings("net.ipv4.conf.*.accept_redirects", root.path()).expect("matched");
        assert_eq!(
            (every.count(), every.last),
            (3, root.path().join("net/ipv4/conf/lo/accept_redirects"))
        );
        // A pattern over a directory that is not there, and one that
        // matches nothing: an error that says the name matched nothing.
        for text in [
            "net.ipv6.conf.*.accept_redirects",
            "net.ipv4.conf.wg*.accept_redirects",
        ] {
            let why = read(text).expect_err(text);
            assert!(why.contains("matches no setting under"), "{why}");
        }
    }

    /// Requirement: what the kernel writes itself as IPv4's forwarding of
    /// every interface changes is put back after it. Technique: equivalence
    /// partition -- IPv4's global forwarding by both its names, IPv6's, an
    /// interface's own, another setting. Oracle: Linux's `inet_forward_change`, shown
    /// on a running kernel's namespace (docs/boot/testd.md).
    #[test]
    fn a_change_of_the_global_forwarding_derives_the_redirects_and_each_interface_s() {
        let root = tree(&[
            ("net/ipv4/ip_forward", "0\n"),
            ("net/ipv4/conf/all/forwarding", "0\n"),
            ("net/ipv4/conf/all/accept_redirects", "0\n"),
            ("net/ipv4/conf/default/forwarding", "0\n"),
            ("net/ipv4/conf/eth0/forwarding", "0\n"),
            ("net/ipv4/conf/lo/forwarding", "0\n"),
            ("net/ipv6/conf/all/forwarding", "0\n"),
            ("net/ipv6/conf/all/accept_redirects", "1\n"),
            ("net/ipv6/conf/default/forwarding", "0\n"),
            ("net/ipv6/conf/eth0/forwarding", "0\n"),
        ]);
        let at = |path: &str| root.path().join(path);
        let derived_from_forwarding = [
            at("net/ipv4/conf/all/accept_redirects"),
            at("net/ipv4/conf/default/forwarding"),
            at("net/ipv4/conf/eth0/forwarding"),
            at("net/ipv4/conf/lo/forwarding"),
        ];
        assert_eq!(
            derived(root.path(), &at("net/ipv4/ip_forward")),
            derived_from_forwarding
        );
        assert_eq!(
            derived(root.path(), &at("net/ipv4/conf/all/forwarding")),
            derived_from_forwarding
        );
        // IPv6's: every interface's forwarding, no redirect's setting.
        assert_eq!(
            derived(root.path(), &at("net/ipv6/conf/all/forwarding")),
            [
                at("net/ipv6/conf/default/forwarding"),
                at("net/ipv6/conf/eth0/forwarding"),
            ]
        );
        assert_eq!(
            derived(root.path(), &at("net/ipv4/conf/eth0/forwarding")),
            Vec::<std::path::PathBuf>::new()
        );
        assert_eq!(
            derived(root.path(), &at("net/ipv4/conf/all/accept_redirects")),
            Vec::<std::path::PathBuf>::new()
        );
    }

    #[test]
    fn a_value_is_its_words_and_another_is_never_it() {
        assert_eq!(words("32768\t60999\n"), "32768 60999");
        assert_eq!(words("  1 \n"), "1");
        // Each value a claim of atomos's asks, and the value it is broken
        // to: one the kernel takes for that setting.
        for (value, other) in [
            ("0", "1"),
            ("1", "0"),
            ("2", "1"),
            ("3", "1"),
            ("10", "5"),
            ("1000", "500"),
            ("432000", "216000"),
            ("-1", "0"),
            ("|/bin/false", "atomos-broken"),
        ] {
            assert_eq!(another(value), other, "{value}");
        }
    }

    #[test]
    fn each_assignment_gives_every_setting_its_name_matches_its_value() {
        let root = tree(&[
            ("net/ipv4/ip_forward", "0"),
            ("net/ipv4/conf/defender/arp_ignore", "0"),
            ("net/ipv6/conf/defender/disable_ipv6", "0"),
            ("net/ipv6/conf/lo/disable_ipv6", "0"),
        ]);
        let held = |path: &str| read(&root.path().join(path)).expect("read");
        let words = |words: &[&str]| {
            words
                .iter()
                .map(|word| (*word).to_owned())
                .collect::<Vec<_>>()
        };
        assigned(
            root.path(),
            &words(&["net.ipv4.ip_forward=1", "net.ipv6.conf.*.disable_ipv6=1"]),
        )
        .expect("assigned");
        assert_eq!(
            [
                held("net/ipv4/ip_forward"),
                held("net/ipv6/conf/defender/disable_ipv6"),
                held("net/ipv6/conf/lo/disable_ipv6"),
                held("net/ipv4/conf/defender/arp_ignore"),
            ],
            ["1", "1", "1", "0"]
        );
        // A value may hold `=`; a name may not.
        assigned(
            root.path(),
            &words(&["net.ipv4.conf.defender.arp_ignore=2"]),
        )
        .expect("assigned");
        assert_eq!(held("net/ipv4/conf/defender/arp_ignore"), "2");
        for (arguments, expected) in [
            (words(&[]), "set-kernel-setting <name>=<value>..."),
            (words(&["net.ipv4.ip_forward"]), "is no <name>=<value>"),
            (words(&["net.ipv4.forwarding=1"]), "holds no setting"),
            (words(&["net ipv4=1"]), "is no sysctl key"),
        ] {
            let why = said(&assigned(root.path(), &arguments).expect_err(expected));
            assert!(why.contains(expected), "{arguments:?}: {why}");
        }
    }

    #[test]
    fn a_setting_is_written_as_a_line_and_read_as_its_words() {
        let root = tree(&[("net/core/rmem_max", "212992")]);
        let path = root.path().join("net/core/rmem_max");
        assert_eq!(read(&path).expect("read"), "212992");
        write(&path, "4096\t87380").expect("written");
        assert_eq!(
            std::fs::read_to_string(&path).expect("read"),
            "4096\t87380\n"
        );
        assert_eq!(read(&path).expect("read"), "4096 87380");
        let gone = root.path().join("net/core/wmem_max");
        assert!(
            said(&read(&gone).expect_err("not there"))
                .starts_with(&format!("{} could not be read: ", gone.display()))
        );
        let why = said(&write(&root.path().join("net/none/x"), "1").expect_err("no directory"));
        assert!(why.starts_with("\"1\" written to "), "{why}");
    }
}
