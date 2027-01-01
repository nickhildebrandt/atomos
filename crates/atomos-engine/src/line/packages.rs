// SPDX-License-Identifier: Apache-2.0

//! Whether the build environment holds a `CMake` package where
//! `find_package` would find it as one of a recipe's inputs: below the
//! line's prefix, in its package directories and at every other place its
//! config mode looks, at a file's own path and through links -- the line's
//! door ([`super::rooted`]) asks it before anything runs (REQ-BUILD-704;
//! the reviews of oneinputroot, decisions 1 and 2, and the interdiff
//! reviews 1-4).

use std::collections::{BTreeMap, BTreeSet};

use atomos_modulekit::rootfs::{Content, Entry, Rootfs};

use super::{MULTIARCH, Unmade};

/// Whether `environment` holds no `CMake` package where `find_package`
/// looks below the prefix of `layout` (cmake's documentation, "Config Mode
/// Search Procedure"), for a build `laid` holds the closure of. Its
/// package directories -- `lib/cmake/<name>*/`,
/// `lib/<multiarch>/cmake/<name>*/`, `share/cmake/<name>*/` -- hold none of
/// it, every entry below them a package's but a file of its own directly
/// there, which `CMake` takes for none ([`packages_elsewhere`] for its other
/// places); `CMake`'s own modules lie in `share/cmake-<version>/`. One kind
/// is the compilers': a link that resolves to a directory `own_llvm`
/// holds, the environment's own LLVM release a part of the line is built
/// and keyed with ([`super::Alone`]) -- as the line lays its own LLVM's packages
/// outside the prefix, at [`atomos_recipe::toolchain::LLVM`] -- unless the closure lays an LLVM or a
/// Clang package itself, where `CMake` could take the wrong one of two (the
/// coordinator's ruling of 2026-12-31 on the review's decision 2, (b)).
///
/// # Errors
///
/// [`Unmade::Packaged`] for the first other entry, with what it resolves to.
pub(super) fn packaged(
    environment: &Rootfs,
    layout: &atomos_recipe::Layout,
    laid: &BTreeMap<&str, (&str, &Entry)>,
    own_llvm: Option<&str>,
) -> Result<(), Unmade> {
    let top = |directory: &str| directory.trim_start_matches('/').to_owned();
    let searched = [
        format!("{}/cmake/", top(layout.libraries)),
        format!("{}/{MULTIARCH}/cmake/", top(layout.libraries)),
        format!("{}/share/cmake/", top(layout.prefix)),
    ];
    let lays_llvm = laid.keys().any(|path| {
        let named = (below_one(&searched, path).and_then(|below| below.split('/').next()))
            .map(str::to_ascii_lowercase)
            .or_else(|| path.rsplit('/').next().and_then(configured));
        named.is_some_and(|name| name.starts_with("llvm") || name.starts_with("clang"))
    });
    let release = own_llvm
        .filter(|_| !lays_llvm)
        .map(|release| format!("{}/", top(release)));
    let compilers_own = |leads_to: &str| {
        (release.as_ref()).is_some_and(|release| leads_to.starts_with(release.as_str()))
    };
    let held = environment.entries();
    for (path, entry) in held {
        let Some(below) = below_one(&searched, path) else {
            continue;
        };
        // A file of its own beside the packages is none: CMake looks for
        // a package's directory there. Debian's cmake lays one,
        // `share/cmake/debtoolchainfilegen`.
        if !below.contains('/') && matches!(entry.content, Content::File(_) | Content::HardLink(_))
        {
            continue;
        }
        let leads_to = match &entry.content {
            Content::Symlink(target) => resolved(path, target),
            _ => path.clone(),
        };
        // The link's own directory, and no further link CMake would follow
        // on out of the release.
        let own = matches!(entry.content, Content::Symlink(_))
            && compilers_own(&leads_to)
            && held
                .get(&leads_to)
                .is_some_and(|found| matches!(found.content, Content::Directory));
        if !own {
            return Err(Unmade::Packaged {
                path: path.clone(),
                leads_to,
            });
        }
    }
    packages_elsewhere(held, &top(layout.prefix), &compilers_own)
}

/// Whether `held` holds no package file -- `<Name>Config.cmake` or
/// `<name>-config.cmake` -- where `CMake`'s config mode looks below
/// `prefix` ([`LOOKED`]) -- the prefix itself, `(cmake|CMake)/`,
/// `<name>*/`, `<name>*/(cmake|CMake)/`, `<name>*/(cmake|CMake)/<name>*/`,
/// and `(lib/<multiarch>|lib*|share)/cmake/<name>*/`,
/// `(lib/<multiarch>|lib*|share)/<name>*/` and
/// `(lib/<multiarch>|lib*|share)/<name>*/(cmake|CMake)/`, each of the last
/// three also below `<name>*/` -- at its own path or at a link's to a
/// directory it lies in; but one in `compilers_own`'s release. The three
/// package directories hold no entry of it at all ([`packaged`]).
///
/// # Errors
///
/// [`Unmade::Packaged`] for the first, where `CMake` finds it and what it is.
fn packages_elsewhere(
    held: &BTreeMap<String, Entry>,
    prefix: &str,
    compilers_own: &dyn Fn(&str) -> bool,
) -> Result<(), Unmade> {
    // Each link, and the directory it leads to with every further link
    // on the way followed, as CMake's look follows them.
    let links: Vec<(&String, String)> = (held.iter())
        .filter_map(|(path, entry)| match &entry.content {
            Content::Symlink(target) => Some((path, followed(held, &resolved(path, target)))),
            _ => None,
        })
        .collect();
    for (path, entry) in held {
        let Some(name) = (path.rsplit('/').next()).and_then(configured) else {
            continue;
        };
        if matches!(entry.content, Content::Directory) || compilers_own(path) {
            continue;
        }
        // The file's own path first: where it lies at a place CMake looks,
        // the refusal names it, not a link that shows it too (the interdiff
        // review 5).
        let mut through = shown(path, &links);
        through.remove(path);
        for at in std::iter::once(path.clone()).chain(through) {
            let directory = at.rsplit_once('/').map_or("", |(directory, _)| directory);
            let below = if directory == prefix {
                Some(Vec::new())
            } else {
                (directory.strip_prefix(&format!("{prefix}/")))
                    .map(|below| below.split('/').collect())
            };
            if below.is_some_and(|below: Vec<&str>| {
                LOOKED.iter().any(|steps| looked_in(steps, &below, &name))
            }) {
                return Err(Unmade::Packaged {
                    path: at,
                    leads_to: path.clone(),
                });
            }
        }
    }
    Ok(())
}

/// Every path `path` is seen at through `links` -- each link, with the
/// directory it leads to, every further link followed: where it is, where
/// a link to a directory it lies in shows it, and again where a link to a
/// directory that path lies in shows that, until no new path comes or
/// [`HOPS`] rounds were taken (the interdiff review 3 of oneinputroot).
/// A path is shown only where what follows the link -- which no later
/// link cuts into, a link's directory being where it leads -- is no
/// deeper than the deepest place `CMake` looks and the file
/// ([`deepest`]): one deeper is at no place it looks, and neither is any
/// path shown from it, so that links that lead back above the file show
/// it at a bounded number of paths (the interdiff review 4).
fn shown(path: &str, links: &[(&String, String)]) -> BTreeSet<String> {
    let deepest = deepest();
    let mut shown = BTreeSet::from([path.to_owned()]);
    let mut last = shown.clone();
    for _ in 0..HOPS {
        let found: BTreeSet<String> = (last.iter())
            .flat_map(|at| {
                links.iter().filter_map(move |(link, to)| {
                    (at.strip_prefix(&format!("{to}/")))
                        .filter(|rest| rest.split('/').count() <= deepest)
                        .map(|rest| format!("{link}/{rest}"))
                })
            })
            .filter(|at| !shown.contains(at))
            .collect();
        if found.is_empty() {
            break;
        }
        shown.extend(found.iter().cloned());
        last = found;
    }
    shown
}

/// How many components a path below a prefix `CMake` opens a package's file
/// at has at most: its deepest place in [`LOOKED`] -- `lib/<multiarch>`
/// two of them -- and the file.
fn deepest() -> usize {
    let depth = |step: &Step| match step {
        Step::Libraries => 2,
        Step::Name | Step::Cmake | Step::Packages => 1,
    };
    (LOOKED.iter())
        .map(|steps| steps.iter().map(depth).sum::<usize>())
        .max()
        .unwrap_or(0)
        + 1
}

/// How many links a path is followed through at most: the kernel's own
/// bound (`MAXSYMLINKS`, `ELOOP` past it).
const HOPS: usize = 40;

/// Where `path`, below the root, leads in `held`: each link at it or at a
/// directory above it replaced by where it leads, again until none is
/// left or [`HOPS`] were followed.
fn followed(held: &BTreeMap<String, Entry>, path: &str) -> String {
    let mut at = path.to_owned();
    for _ in 0..HOPS {
        let components: Vec<&str> = at.split('/').collect();
        let link = (1..=components.len()).find_map(|taken| {
            let above = (components.iter().take(taken).copied())
                .collect::<Vec<_>>()
                .join("/");
            match held.get(&above).map(|entry| &entry.content) {
                Some(Content::Symlink(target)) => {
                    let rest: Vec<&str> = components.iter().skip(taken).copied().collect();
                    Some((resolved(&above, target), rest.join("/")))
                }
                _ => None,
            }
        });
        let Some((leads_to, rest)) = link else {
            return at;
        };
        at = if rest.is_empty() {
            leads_to
        } else {
            format!("{leads_to}/{rest}")
        };
    }
    at
}

/// One step of a place `CMake`'s config mode looks in below a prefix.
#[derive(Debug, Clone, Copy)]
enum Step {
    /// A directory whose name begins with the package's, in any case.
    Name,
    /// `lib/<multiarch>`, `lib`, `lib64`, `lib32`, `libx32` or `share`.
    Libraries,
    /// `cmake` or `CMake`.
    Cmake,
    /// `cmake` alone, of the package directories.
    Packages,
}

/// The places below a prefix `CMake`'s config mode looks for a package's
/// file in (cmake's documentation, "Config Mode Search Procedure"), each
/// for Windows', Unix's and Apple's trees alike.
const LOOKED: [&[Step]; 11] = [
    &[],
    &[Step::Cmake],
    &[Step::Name],
    &[Step::Name, Step::Cmake],
    &[Step::Name, Step::Cmake, Step::Name],
    &[Step::Libraries, Step::Packages, Step::Name],
    &[Step::Libraries, Step::Name],
    &[Step::Libraries, Step::Name, Step::Cmake],
    &[Step::Name, Step::Libraries, Step::Packages, Step::Name],
    &[Step::Name, Step::Libraries, Step::Name],
    &[Step::Name, Step::Libraries, Step::Name, Step::Cmake],
];

/// Whether `directory`, below a prefix, is the place `steps` names for the
/// package `name`, in lower case.
fn looked_in(steps: &[Step], directory: &[&str], name: &str) -> bool {
    let Some((step, rest)) = steps.split_first() else {
        return directory.is_empty();
    };
    let one = |fits: &dyn Fn(&str) -> bool| match directory {
        [first, after @ ..] => fits(first) && looked_in(rest, after, name),
        [] => false,
    };
    match step {
        Step::Name => one(&|component| component.to_ascii_lowercase().starts_with(name)),
        Step::Cmake => one(&|component| component == "cmake" || component == "CMake"),
        Step::Packages => one(&|component| component == "cmake"),
        Step::Libraries => {
            matches!(directory, ["lib", arch, after @ ..]
                if *arch == MULTIARCH && looked_in(rest, after, name))
                || one(&|component| {
                    ["lib", "lib64", "lib32", "libx32", "share"].contains(&component)
                })
        }
    }
}

/// The package a file named `file` configures for `CMake`, in lower case:
/// `<Name>Config.cmake`'s and `<name>-config.cmake`'s.
fn configured(file: &str) -> Option<String> {
    let name =
        (file.strip_suffix("Config.cmake")).or_else(|| file.strip_suffix("-config.cmake"))?;
    (!name.is_empty()).then(|| name.to_ascii_lowercase())
}

/// What `path` names below the first of `directories` it lies in.
fn below_one<'p>(directories: &[String], path: &'p str) -> Option<&'p str> {
    (directories.iter()).find_map(|directory| path.strip_prefix(directory.as_str()))
}

/// The path, below the root, that the link at `link` with the target
/// `target` names: an absolute target from the root, a relative one from
/// the link's directory, each `..` taking one directory off.
fn resolved(link: &str, target: &str) -> String {
    let mut parts: Vec<&str> = if target.starts_with('/') {
        Vec::new()
    } else {
        link.rsplit_once('/')
            .map_or_else(Vec::new, |(directory, _)| directory.split('/').collect())
    };
    for part in target.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            part => parts.push(part),
        }
    }
    parts.join("/")
}

#[cfg(test)]
mod tests {
    use atomos_modulekit::rootfs::{Content, Entry, Rootfs};

    use super::super::{Unmade, rooted};

    /// A tree of `files`, each a file of mode 0644.
    fn tree_of(files: &[(&str, &[u8])]) -> Rootfs {
        let mut tree = Rootfs::new();
        for (path, bytes) in files {
            tree.write(path, bytes, 0o644).expect("a file");
        }
        tree
    }

    /// The line's layout.
    const LAYOUT: atomos_recipe::Layout = atomos_recipe::BASE.layout;

    /// Verifies: REQ-BUILD-704.
    /// Requirement (the review of oneinputroot, decision 2, ruled (a)):
    /// `CMake`, searching the line's prefix, finds no package of the
    /// environment's there, as pkg-config finds none. Technique: equivalence
    /// partitioning -- a package's file in each of the three directories
    /// `find_package` looks in below the prefix, a package's directory
    /// there, the directory searched alone, and a module of `CMake`'s own, in
    /// `share/cmake-<version>`. Oracle: cmake's "Config Mode Search
    /// Procedure", and the refusal's parts.
    #[test]
    fn an_environment_holding_a_cmake_package_is_refused() {
        let ogg = tree_of(&[("/usr/include/ogg/ogg.h", b"ogg")]);
        for found in [
            "/usr/lib/cmake/ZLIB/ZLIBConfig.cmake",
            "/usr/lib/x86_64-linux-gnu/cmake/zstd/zstdConfig.cmake",
            "/usr/share/cmake/expat/expat-config.cmake",
        ] {
            let environment = tree_of(&[(found, b"cmake")]);
            let refused = rooted((&environment, None, None), &LAYOUT, &[("libogg", &ogg)])
                .expect_err("a package where CMake looks");
            let package = found[1..].rsplit_once('/').expect("in a directory").0;
            assert!(
                matches!(&refused, Unmade::Packaged { path, leads_to }
                    if path == package && leads_to == package),
                "{refused:?}"
            );
            assert_eq!(
                refused.to_string(),
                format!(
                    "the build environment holds /{package}, where CMake looks for the \
                     recipe's inputs as packages"
                )
            );
            rooted((&environment, None, None), &LAYOUT, &[]).expect("nothing laid, nothing found");
        }
        let mut searched = Rootfs::new();
        searched
            .put("/usr/lib/x86_64-linux-gnu/cmake", Entry::directory(0o755))
            .expect("a directory");
        rooted((&searched, None, None), &LAYOUT, &[("libogg", &ogg)])
            .expect("the directory searched, alone");
        let own = tree_of(&[("/usr/share/cmake-3.31/Modules/FindZLIB.cmake", b"module")]);
        rooted((&own, None, None), &LAYOUT, &[("libogg", &ogg)]).expect("CMake's own module");
        // A file of its own beside the packages is none, as Debian's cmake
        // lays one; a link there may lead to a package's directory, and a
        // file in a directory there is a package's.
        let beside = tree_of(&[("/usr/share/cmake/debtoolchainfilegen", b"#!/bin/sh")]);
        rooted((&beside, None, None), &LAYOUT, &[("libogg", &ogg)])
            .expect("a file beside the packages");
        let mut linked = tree_of(&[("/usr/share/zstd/zstdConfig.cmake", b"cmake")]);
        linked
            .put("/usr/share/cmake/zstd", Entry::symlink("../zstd"))
            .expect("a link");
        let refused = rooted((&linked, None, None), &LAYOUT, &[("libogg", &ogg)])
            .expect_err("a link beside the packages");
        assert!(
            matches!(&refused, Unmade::Packaged { path, leads_to }
                if path == "usr/share/cmake/zstd" && leads_to == "usr/share/zstd"),
            "{refused:?}"
        );
    }

    /// Verifies: REQ-BUILD-704.
    /// Requirement (the interdiff review of oneinputroot, decision 1 (a)):
    /// `CMake`'s config mode finds no package file of the environment's
    /// anywhere it looks below the prefix -- not only in its package
    /// directories -- at the file's own path or through a link to a
    /// directory it lies in; but one in the environment's own LLVM release.
    /// Technique: equivalence partitioning -- a package file at each place
    /// the procedure names, in both its spellings, `lib/<multiarch>` and
    /// `lib*` alike; the zstd fixture without its link first; Debian's
    /// `libeigen3-dev`'s; the boundaries just past them: a directory not
    /// named for the package, one place deeper, a file that configures no
    /// package. Oracle: cmake's "Config Mode Search Procedure", and the
    /// refusal's parts.
    #[test]
    fn a_package_file_wherever_config_mode_looks_is_refused() {
        let ogg = tree_of(&[("/usr/include/ogg/ogg.h", b"ogg")]);
        let laid: &[(&str, &Rootfs)] = &[("libogg", &ogg)];
        for found in [
            "usr/share/zstd/zstdConfig.cmake",
            "usr/zstdConfig.cmake",
            "usr/cmake/zstdConfig.cmake",
            "usr/CMake/zstd-config.cmake",
            "usr/zstd/zstdConfig.cmake",
            "usr/zstd-1.5/cmake/zstdConfig.cmake",
            "usr/Zstd/CMake/zstd/zstdConfig.cmake",
            "usr/lib64/cmake/zstd/zstdConfig.cmake",
            "usr/lib/zstd/zstdConfig.cmake",
            "usr/lib/x86_64-linux-gnu/zstd/zstd-config.cmake",
            "usr/lib32/zstd/CMake/zstdConfig.cmake",
            "usr/share/eigen3/cmake/Eigen3Config.cmake",
            "usr/zstd/lib/cmake/zstd/zstdConfig.cmake",
            "usr/zstd/share/zstd/zstdConfig.cmake",
            "usr/zstd/lib/x86_64-linux-gnu/zstd/cmake/zstdConfig.cmake",
        ] {
            let at = format!("/{found}");
            let environment = tree_of(&[(at.as_str(), b"cmake")]);
            let refused = rooted((&environment, None, None), &LAYOUT, laid).expect_err(found);
            assert!(
                matches!(&refused, Unmade::Packaged { path, leads_to }
                    if path == found && leads_to == found),
                "{found}: {refused:?}"
            );
            assert_eq!(
                refused.to_string(),
                format!(
                    "the build environment holds /{found}, where CMake looks for the recipe's \
                     inputs as packages"
                )
            );
            rooted((&environment, None, None), &LAYOUT, &[]).expect("nothing laid, nothing found");
        }
        for passed in [
            "/usr/share/other/zstdConfig.cmake",
            "/usr/lib/zstdConfig.cmake",
            "/usr/share/zstd/extra/zstdConfig.cmake",
            "/usr/zstd/cmake/extra/zstdConfig.cmake",
            "/usr/share/zstd/zstdTargets.cmake",
            "/usr/share/zstd/Config.cmake",
            "/opt/zstd/zstdConfig.cmake",
        ] {
            let environment = tree_of(&[(passed, b"cmake")]);
            rooted((&environment, None, None), &LAYOUT, laid).expect(passed);
        }
    }

    /// Verifies: REQ-BUILD-704. Requirement (the interdiff reviews 1-3 of
    /// oneinputroot): as above, through links -- one, a chain, one inside
    /// a directory another leads to, a loop -- and Debian's LLVM's own.
    /// Technique: a breaker for each, a passing twin. Oracle: as above.
    #[test]
    fn a_package_file_through_links_is_refused() {
        let ogg = tree_of(&[("/usr/include/ogg/ogg.h", b"ogg")]);
        let laid: &[(&str, &Rootfs)] = &[("libogg", &ogg)];
        // Through a link: where CMake finds it, and what it is.
        let mut linked = tree_of(&[("/opt/zstd-1/zstdConfig.cmake", b"cmake")]);
        linked
            .put("/usr/lib/zstd", Entry::symlink("/opt/zstd-1"))
            .expect("a link");
        let refused = rooted((&linked, None, None), &LAYOUT, laid).expect_err("through a link");
        assert!(
            matches!(&refused, Unmade::Packaged { path, leads_to }
                if path == "usr/lib/zstd/zstdConfig.cmake"
                    && leads_to == "opt/zstd-1/zstdConfig.cmake"),
            "{refused:?}"
        );
        // Through two links, as Debian's alternatives lay them: each is
        // followed (the interdiff review 2, finding 2).
        let mut twice = tree_of(&[("/opt/zstd-1/zstdConfig.cmake", b"cmake")]);
        for (path, target) in [("/usr/lib/zstd", "/opt/a"), ("/opt/a", "/opt/zstd-1")] {
            twice.put(path, Entry::symlink(target)).expect("a link");
        }
        let refused = rooted((&twice, None, None), &LAYOUT, laid).expect_err("through two links");
        assert!(
            matches!(&refused, Unmade::Packaged { path, leads_to }
                if path == "usr/lib/zstd/zstdConfig.cmake"
                    && leads_to == "opt/zstd-1/zstdConfig.cmake"),
            "{refused:?}"
        );
        // A link inside the directory another link below the prefix leads
        // to: seen again through the first (the interdiff review 3).
        let inside = |name: &str| {
            let mut tree = tree_of(&[("/opt/zstd-1/zstdConfig.cmake", b"cmake")]);
            for (path, target) in [("/usr/lib64", "/opt/x"), (name, "/opt/zstd-1")] {
                tree.put(path, Entry::symlink(target)).expect("a link");
            }
            tree
        };
        let refused = rooted((&inside("/opt/x/zstd"), None, None), &LAYOUT, laid)
            .expect_err("through a link inside a link's directory");
        assert!(
            matches!(&refused, Unmade::Packaged { path, leads_to }
                if path == "usr/lib64/zstd/zstdConfig.cmake"
                    && leads_to == "opt/zstd-1/zstdConfig.cmake"),
            "{refused:?}"
        );
        rooted((&inside("/opt/x/other"), None, None), &LAYOUT, laid)
            .expect("the same, at no place CMake looks");
        // A loop of links ends: what it leads to is no package's place.
        let mut looped = tree_of(&[("/opt/zstd-1/zstdConfig.cmake", b"cmake")]);
        for (path, target) in [("/usr/lib/zstd", "/opt/b"), ("/opt/b", "/usr/lib/zstd")] {
            looped.put(path, Entry::symlink(target)).expect("a link");
        }
        rooted((&looped, None, None), &LAYOUT, laid).expect("a loop leads nowhere");
        // Two links back to the directory above a file show it at paths
        // that double each round: a bounded number of them is shown --
        // none at a place CMake looks, and the one there refused (the
        // interdiff review 4).
        let back = |file: &str, links: [&str; 2]| {
            let mut tree = tree_of(&[(file, b"cmake")]);
            for link in links {
                tree.put(link, Entry::symlink(".")).expect("a link");
            }
            tree
        };
        let above = back("/opt/FooConfig.cmake", ["/opt/p", "/opt/q"]);
        rooted((&above, None, None), &LAYOUT, laid)
            .expect("links back above, at no place CMake looks");
        let below = back("/usr/zstd/zstdConfig.cmake", ["/usr/p", "/usr/q"]);
        let refused =
            rooted((&below, None, None), &LAYOUT, laid).expect_err("links back, and a place");
        assert!(
            matches!(&refused, Unmade::Packaged { path, leads_to }
                if path == "usr/zstd/zstdConfig.cmake" && leads_to == "usr/zstd/zstdConfig.cmake"),
            "{refused:?}"
        );
        // Debian's LLVM shows its package at `lib/llvm-19/cmake`, a link in
        // its release: the compilers' own, where the release is the key's.
        let mut llvm = tree_of(&[("/usr/lib/llvm-19/lib/cmake/llvm/LLVMConfig.cmake", b"19")]);
        llvm.put("/usr/lib/llvm-19/cmake", Entry::symlink("lib/cmake/llvm"))
            .expect("a link");
        rooted((&llvm, None, Some("usr/lib/llvm-19")), &LAYOUT, laid).expect("the compilers' own");
        let refused =
            rooted((&llvm, None, None), &LAYOUT, laid).expect_err("the line's: no release");
        assert!(
            matches!(&refused, Unmade::Packaged { path, leads_to }
                if path == "usr/lib/llvm-19/cmake/LLVMConfig.cmake"
                    && leads_to == "usr/lib/llvm-19/lib/cmake/llvm/LLVMConfig.cmake"),
            "{refused:?}"
        );
    }

    /// Verifies: REQ-BUILD-704. Requirement (the interdiff review 5 of
    /// oneinputroot): a package file at a place `CMake` looks is named at
    /// its own path, though a link shows it at another place too, one
    /// that sorts before it -- `usr/lib64` before `usr/share`, as the
    /// review's `usr/lib` would, a path the tree keeps for units. Technique:
    /// a breaker. Oracle: the refusal's path and what it leads to, both
    /// the file's own.
    #[test]
    fn a_package_file_at_a_place_is_named_where_it_lies() {
        let ogg = tree_of(&[("/usr/include/ogg/ogg.h", b"ogg")]);
        let laid: &[(&str, &Rootfs)] = &[("libogg", &ogg)];
        let mut shared = tree_of(&[("/usr/share/zstd/zstdConfig.cmake", b"cmake")]);
        shared
            .put("/usr/lib64", Entry::symlink("share"))
            .expect("a link");
        let refused =
            rooted((&shared, None, None), &LAYOUT, laid).expect_err("at a place, and a link");
        assert!(
            matches!(&refused, Unmade::Packaged { path, leads_to }
                if path == "usr/share/zstd/zstdConfig.cmake"
                    && leads_to == "usr/share/zstd/zstdConfig.cmake"),
            "{refused:?}"
        );
    }

    /// Verifies: REQ-BUILD-704. Requirement: a link that leads through a
    /// directory another link is, as `/opt/a/zstd-1` through `/opt/a`, is
    /// followed there too, to the file it shows. Technique: a breaker, and
    /// its twin leading to no package file. Oracle: the refusal's path and
    /// the file it leads to.
    #[test]
    fn a_link_through_a_linked_directory_is_followed() {
        let ogg = tree_of(&[("/usr/include/ogg/ogg.h", b"ogg")]);
        let laid: &[(&str, &Rootfs)] = &[("libogg", &ogg)];
        let through = |target: &str| {
            let mut tree = tree_of(&[("/opt/real/zstd-1/zstdConfig.cmake", b"cmake")]);
            for (path, target) in [("/usr/lib/zstd", target), ("/opt/a", "/opt/real")] {
                tree.put(path, Entry::symlink(target)).expect("a link");
            }
            tree
        };
        let refused = rooted((&through("/opt/a/zstd-1"), None, None), &LAYOUT, laid)
            .expect_err("through a linked directory");
        assert!(
            matches!(&refused, Unmade::Packaged { path, leads_to }
                if path == "usr/lib/zstd/zstdConfig.cmake"
                    && leads_to == "opt/real/zstd-1/zstdConfig.cmake"),
            "{refused:?}"
        );
        rooted((&through("/opt/a/other"), None, None), &LAYOUT, laid)
            .expect("through a linked directory, to no package");
    }

    /// Verifies: REQ-BUILD-704.
    /// Requirement (the coordinator's ruling of 2026-12-31 on the review's
    /// decision 2, (b)): of the environment's `CMake` packages below the
    /// prefix, a link into the environment's own LLVM release -- the
    /// compilers' a part is built and keyed with, as the line lays its own
    /// LLVM's packages at /opt/llvm -- is let be, as Debian's Clang lays
    /// `lib/cmake/clang-19`; (1) only into that one release and to what it
    /// holds there; (2) never where the closure lays an LLVM or Clang
    /// package itself; (3) a refusal names the path and what it resolves
    /// to. Technique: equivalence partitioning, a breaker for each bound:
    /// another release, a real directory, a dangling link, one leading out
    /// of the release, none named, and a closure laying LLVM's package.
    /// Oracle: the ruling, and the refusals' parts.
    #[test]
    fn a_link_into_the_environment_s_own_llvm_is_the_compilers_package() {
        let ogg = tree_of(&[("/usr/include/ogg/ogg.h", b"ogg")]);
        let environment = |link: Option<&str>| {
            let mut tree = tree_of(&[
                ("/usr/lib/llvm-19/lib/cmake/clang/ClangConfig.cmake", b"19"),
                ("/usr/lib/llvm-18/lib/cmake/clang/ClangConfig.cmake", b"18"),
                ("/usr/lib/llvm-19/lib/cmake/other.cmake", b"19"),
            ]);
            match link {
                Some(target) => {
                    let mut entry = Entry::file(Vec::new(), 0o777);
                    entry.content = Content::Symlink(target.to_owned());
                    tree.put("/usr/lib/cmake/clang-19", entry).expect("a link");
                }
                None => {
                    tree.write("/usr/lib/cmake/clang-19/ClangConfig.cmake", b"real", 0o644)
                        .expect("a real directory");
                }
            }
            tree
        };
        let release = Some("usr/lib/llvm-19");
        for target in [
            "../llvm-19/lib/cmake/clang",
            "/usr/lib/llvm-19/lib/cmake/clang",
        ] {
            rooted(
                (&environment(Some(target)), None, release),
                &LAYOUT,
                &[("libogg", &ogg)],
            )
            .unwrap_or_else(|refused| panic!("{target}: {}", atomos_error::said(&refused)));
        }
        // Bound 1: another release, one not in the key, a dangling link and
        // one leading out of the release; a real directory; no release named.
        for (target, leads_to) in [
            (
                "../llvm-18/lib/cmake/clang",
                "usr/lib/llvm-18/lib/cmake/clang",
            ),
            (
                "../llvm-19/lib/cmake/nothing",
                "usr/lib/llvm-19/lib/cmake/nothing",
            ),
            ("../llvm-19/../cmake/clang", "usr/lib/cmake/clang"),
        ] {
            let refused = rooted(
                (&environment(Some(target)), None, release),
                &LAYOUT,
                &[("libogg", &ogg)],
            )
            .expect_err(target);
            assert!(
                matches!(&refused, Unmade::Packaged { path, leads_to: to }
                    if path == "usr/lib/cmake/clang-19" && to == leads_to),
                "{target}: {refused:?}"
            );
            // Bound 3: what it resolves to, said.
            assert_eq!(
                refused.to_string(),
                format!(
                    "the build environment holds /usr/lib/cmake/clang-19, a link to /{leads_to}, \
                     where CMake looks for the recipe's inputs as packages"
                )
            );
        }
        let real = rooted(
            (&environment(None), None, release),
            &LAYOUT,
            &[("libogg", &ogg)],
        )
        .expect_err("a real directory");
        assert!(
            matches!(&real, Unmade::Packaged { path, .. } if path == "usr/lib/cmake/clang-19"),
            "{real:?}"
        );
        let link = environment(Some("../llvm-19/lib/cmake/clang"));
        rooted((&link, None, None), &LAYOUT, &[("libogg", &ogg)])
            .expect_err("no release of the environment's own: the line's");
        rooted(
            (&link, None, Some("usr/lib/llvm-18")),
            &LAYOUT,
            &[("libogg", &ogg)],
        )
        .expect_err("another release in the key");
        // Bound 2: the closure lays an LLVM package of its own.
        let llvm = tree_of(&[("/usr/lib/cmake/llvm/LLVMConfig.cmake", b"the closure's")]);
        let two = rooted(
            (&link, None, release),
            &LAYOUT,
            &[("libogg", &ogg), ("llvm", &llvm)],
        )
        .expect_err("two LLVMs CMake could take");
        assert!(
            matches!(&two, Unmade::Packaged { path, .. } if path == "usr/lib/cmake/clang-19"),
            "{two:?}"
        );
    }

    /// Verifies: REQ-BUILD-704.
    /// Requirement (the coordinator's ruling of 2026-12-31 on the review's
    /// decision 2, (b), bound 1 -- to what the release holds; the interdiff
    /// review's finding 4): a link into the environment's own LLVM release
    /// that leads to a link again, on out of it, is no directory of the
    /// release's, and is refused. Technique: a breaker -- the link's
    /// target a link to a directory outside the release. Oracle: the
    /// refusal's parts.
    #[test]
    fn a_link_into_the_release_that_links_on_out_of_it_is_refused() {
        let ogg = tree_of(&[("/usr/include/ogg/ogg.h", b"ogg")]);
        let release = Some("usr/lib/llvm-19");
        let mut onward = tree_of(&[("/usr/local/zstd/zstd.h", b"elsewhere")]);
        for (path, target) in [
            ("/usr/lib/cmake/clang-19", "../llvm-19/lib/cmake/clang"),
            ("/usr/lib/llvm-19/lib/cmake/clang", "/usr/local/zstd"),
        ] {
            onward.put(path, Entry::symlink(target)).expect("a link");
        }
        let twice = rooted((&onward, None, release), &LAYOUT, &[("libogg", &ogg)])
            .expect_err("a link on out of the release");
        assert!(
            matches!(&twice, Unmade::Packaged { path, leads_to }
                if path == "usr/lib/cmake/clang-19"
                    && leads_to == "usr/lib/llvm-19/lib/cmake/clang"),
            "{twice:?}"
        );
    }
}
