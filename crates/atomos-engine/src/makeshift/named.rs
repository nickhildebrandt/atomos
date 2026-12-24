// SPDX-License-Identifier: Apache-2.0

//! The packages a project names (`packages:`) that are the person's own,
//! with their files: what the project's names alone bring in, and nothing
//! atomos needs -- from the configuration and dpkg's database, read before
//! the package tooling takes the database out ([`crate::tooling`]), never
//! from what a file says.
//!
//! A package is atomos's where atomos's own work needs it: Debian's root
//! (every package `Essential: yes` or of Priority `required`), every
//! package a step of atomos's own installs by name, every package the
//! project's names do not bring in -- something of atomos's installed it --
//! and everything any of them needs (`Pre-Depends`, `Depends`, by every
//! package installed that satisfies a relation). The person's own are the
//! rest of what the project's names and their needs bring in: naming a
//! package of atomos's makes it no more the person's than leaving it out.
//! A path a package of atomos's ships too is atomos's, whoever else ships
//! it.

use std::collections::{BTreeMap, BTreeSet};

use atomos_debian::status;
use atomos_modulekit::rootfs::{Content, Rootfs};

/// Each path of `image` a package of the person's own ships, with that
/// package's name: of the packages `named`, the names the project's
/// `packages:` give, and what they need, every one that nothing of
/// `atomos` -- the names atomos's own steps install -- or of Debian's root
/// needs. Nothing where the image has no dpkg database.
///
/// # Errors
///
/// [`status::Error`], for a database that does not read.
pub fn named_packages(
    image: &Rootfs,
    named: &BTreeSet<&str>,
    atomos: &BTreeSet<&str>,
) -> Result<BTreeMap<String, String>, status::Error> {
    let Some(Content::File(text)) = image
        .entries()
        .get(status::RELATIVE)
        .map(|entry| &entry.content)
    else {
        return Ok(BTreeMap::new());
    };
    let text = String::from_utf8_lossy(text);
    let packages: Vec<status::Package<'_>> = status::read(&text)?
        .into_iter()
        .filter(|package| package.status.state.files_on_disk())
        .collect();
    // Each name a package is known by, real or virtual, and the packages
    // installed under it.
    let mut known_as: BTreeMap<String, BTreeSet<&str>> = BTreeMap::new();
    for package in &packages {
        for name in package.names()? {
            known_as.entry(name).or_default().insert(package.name);
        }
    }
    let mut needs: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for package in &packages {
        let satisfying = package
            .needs()?
            .into_iter()
            .flat_map(|relation| relation.alternatives)
            .flat_map(|alternative| known_as.get(&alternative.name).into_iter().flatten())
            .copied();
        needs.entry(package.name).or_default().extend(satisfying);
    }
    // A name as apt installs it: the package of that name, or each that
    // provides it.
    let installed = |names: &BTreeSet<&str>| {
        names
            .iter()
            .flat_map(|name| known_as.get(*name).into_iter().flatten())
            .copied()
            .collect::<BTreeSet<_>>()
    };
    let project = closure(installed(named).into_iter(), &needs);
    let atomos_s = closure(
        packages
            .iter()
            .map(|package| package.name)
            .filter(|name| !project.contains(name))
            .chain(installed(atomos))
            .chain(
                packages
                    .iter()
                    .filter(|package| of_the_root(package))
                    .map(|package| package.name),
            ),
        &needs,
    );
    let mut own: BTreeMap<String, String> = BTreeMap::new();
    let mut theirs: BTreeSet<String> = BTreeSet::new();
    for package in &packages {
        let paths = crate::tooling::list(
            image,
            package.name,
            package.architecture().unwrap_or_default(),
        )
        .unwrap_or_default();
        let mine = project.contains(package.name) && !atomos_s.contains(package.name);
        for (path, _) in paths {
            if mine {
                own.insert(path, package.name.to_owned());
            } else {
                theirs.insert(path);
            }
        }
    }
    own.retain(|path, _| !theirs.contains(path));
    Ok(own)
}

/// Whether `package` is of Debian's root, which atomos lays in every
/// image: `Essential: yes`, or of Priority `required`.
fn of_the_root(package: &status::Package<'_>) -> bool {
    package.simple("Essential") == Some("yes") || package.simple("Priority") == Some("required")
}

/// `roots` and everything they need, there or through another.
fn closure<'a>(
    roots: impl Iterator<Item = &'a str>,
    needs: &BTreeMap<&'a str, BTreeSet<&'a str>>,
) -> BTreeSet<&'a str> {
    let mut reached: BTreeSet<&str> = BTreeSet::new();
    let mut left: Vec<&str> = roots.collect();
    while let Some(name) = left.pop() {
        if reached.insert(name) {
            left.extend(needs.get(name).into_iter().flatten().copied());
        }
    }
    reached
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use atomos_config::makeshift::Kind;
    use atomos_modulekit::rootfs::Rootfs;

    use super::named_packages;
    use crate::makeshift::{Audited, audited};

    /// A paragraph of dpkg's status file: installed, with `fields` beside.
    fn stanza(name: &str, fields: &str) -> String {
        format!("Package: {name}\nStatus: install ok installed\nArchitecture: amd64\n{fields}")
    }

    /// A small Debian a project named developer tools on: Debian's root
    /// (`dash`, `libc6`), git with what it needs -- its manual and Perl --,
    /// Node.js by its name and the one it provides, and `zfsutils`, which
    /// something of atomos's installed. Each package's files are scripts
    /// outside the commands a person types; Node.js and `zfsutils` ship one
    /// path both.
    fn debian() -> Rootfs {
        let stanzas = [
            stanza("dash", "Essential: yes\nPriority: required\n"),
            stanza("libc6", "Priority: required\n"),
            stanza("git", "Priority: optional\nDepends: perl, git-man, libc6\n"),
            stanza("git-man", "Priority: optional\n"),
            stanza("perl", "Priority: standard\nDepends: libc6\n"),
            stanza(
                "nodejs",
                "Priority: optional\nDepends: libc6\nProvides: node\n",
            ),
            stanza("zfsutils", "Priority: optional\nDepends: libc6\n"),
        ];
        let lists: [(&str, &[&str]); 7] = [
            ("dash", &["/usr/lib/dash/hook"]),
            ("libc6:amd64", &["/usr/lib/libc/hook"]),
            (
                "git",
                &[
                    "/usr/lib/git-core/git-filter-branch",
                    "/usr/lib/git-core/git-sh-setup",
                ],
            ),
            ("git-man", &["/usr/share/git-man/hook"]),
            ("perl", &["/usr/share/perl/5.40/hook.pl"]),
            (
                "nodejs",
                &[
                    "/usr/share/nodejs/npm/bin/npm-cli.js",
                    "/usr/share/shared/hook",
                ],
            ),
            ("zfsutils", &["/usr/lib/zfs/hook", "/usr/share/shared/hook"]),
        ];
        let mut image = Rootfs::new();
        image
            .write("/var/lib/dpkg/status", stanzas.join("\n").as_bytes(), 0o644)
            .expect("written");
        for (stem, paths) in lists {
            let list: String = ["/."]
                .iter()
                .chain(paths)
                .flat_map(|path| [*path, "\n"])
                .collect();
            image
                .write(
                    &format!("/var/lib/dpkg/info/{stem}.list"),
                    list.as_bytes(),
                    0o644,
                )
                .expect("written");
            for path in paths {
                image.write(path, b"#!/bin/sh\n", 0o755).expect("written");
            }
        }
        image
    }

    /// The audit of `image` with the project naming `named` and atomos's
    /// own steps installing `atomos`.
    fn judged(image: &Rootfs, named: &[&str], atomos: &[&str]) -> Audited {
        let named: BTreeSet<&str> = named.iter().copied().collect();
        let atomos: BTreeSet<&str> = atomos.iter().copied().collect();
        let own = named_packages(image, &named, &atomos).expect("a database that reads");
        audited(image, &BTreeSet::new(), &own)
    }

    /// The findings the person owns, each by its package and path.
    fn said(audited: &Audited) -> Vec<(&str, &str)> {
        audited
            .named
            .iter()
            .map(|(package, finding)| (package.as_str(), finding.path.as_str()))
            .collect()
    }

    /// The paths of the findings that refuse the image.
    fn refused(audited: &Audited) -> Vec<&str> {
        audited
            .unlisted
            .iter()
            .map(|finding| finding.path.as_str())
            .collect()
    }

    /// Verifies: a script of a package only the project's `packages:`
    /// brings in is said, one warning a package with its count and paths,
    /// and not refused.
    /// Technique: decision table over who brings a package in. Oracle:
    /// specification -- the packages' relations as dpkg's status says them.
    #[test]
    fn a_script_of_a_package_only_the_project_names_is_said_and_not_refused() {
        let audited = judged(&debian(), &["git", "nodejs"], &[]);
        // git, what only git needs, and Node.js are the person's; a path
        // `zfsutils` ships too is not, and Debian's root never is.
        assert_eq!(
            said(&audited),
            [
                ("git", "usr/lib/git-core/git-filter-branch"),
                ("git", "usr/lib/git-core/git-sh-setup"),
                ("git-man", "usr/share/git-man/hook"),
                ("nodejs", "usr/share/nodejs/npm/bin/npm-cli.js"),
                ("perl", "usr/share/perl/5.40/hook.pl"),
            ]
        );
        assert_eq!(
            refused(&audited),
            [
                "usr/lib/dash/hook",
                "usr/lib/libc/hook",
                "usr/lib/zfs/hook",
                "usr/share/shared/hook",
            ]
        );
        let warned: Vec<(&str, String)> = audited
            .warnings()
            .into_iter()
            .map(|warning| (warning.entry.id, warning.text))
            .collect();
        let script = Kind::Script.said();
        assert_eq!(
            warned.first(),
            Some(&(
                "makeshift-in-a-named-package",
                format!(
                    "git, a package the project names, carries 2 makeshift(s): \
                     /usr/lib/git-core/git-filter-branch ({script}), \
                     /usr/lib/git-core/git-sh-setup ({script})"
                )
            ))
        );
        assert_eq!(
            warned
                .iter()
                .map(|(id, text)| (*id, text.split(',').next().unwrap_or_default()))
                .collect::<Vec<_>>(),
            [
                ("makeshift-in-a-named-package", "git"),
                ("makeshift-in-a-named-package", "git-man"),
                ("makeshift-in-a-named-package", "nodejs"),
                ("makeshift-in-a-named-package", "perl"),
            ]
        );
        // Named by the name it provides, as apt installs it.
        assert_eq!(
            said(&judged(&debian(), &["node"], &[])),
            [("nodejs", "usr/share/nodejs/npm/bin/npm-cli.js")]
        );
    }

    /// Verifies: the same script is refused where a step of atomos's own
    /// installs its package too, or a package both atomos and the project
    /// bring in. Technique: decision table, the cases of the test above
    /// with atomos as a second root. Oracle: specification -- what atomos
    /// needs is atomos's.
    #[test]
    fn the_same_script_in_a_package_atomos_s_own_step_installs_is_refused() {
        let audited = judged(&debian(), &["git", "nodejs"], &["git"]);
        assert_eq!(
            said(&audited),
            [("nodejs", "usr/share/nodejs/npm/bin/npm-cli.js")]
        );
        for path in [
            "usr/lib/git-core/git-filter-branch",
            "usr/lib/git-core/git-sh-setup",
            "usr/share/git-man/hook",
            "usr/share/perl/5.40/hook.pl",
        ] {
            assert!(refused(&audited).contains(&path), "{path}");
        }
        // Perl, which git needs, is atomos's where a step of atomos's
        // installs it too.
        let audited = judged(&debian(), &["git"], &["perl"]);
        assert_eq!(
            said(&audited),
            [
                ("git", "usr/lib/git-core/git-filter-branch"),
                ("git", "usr/lib/git-core/git-sh-setup"),
                ("git-man", "usr/share/git-man/hook"),
            ]
        );
        assert!(refused(&audited).contains(&"usr/share/perl/5.40/hook.pl"));
    }

    /// Verifies: a project makes no package of atomos's its own by naming
    /// it -- Debian's root, a package a step of atomos's installs by its
    /// name or a name it provides, one a package of atomos's needs -- and
    /// nothing is the person's where no database is.
    /// Technique: error guessing over the ways to name a package of
    /// atomos's. Oracle: specification -- the root, the steps' names and
    /// their needs are atomos's.
    #[test]
    fn a_project_cannot_make_a_package_of_atomos_s_its_own_by_naming_it() {
        let image = debian();
        for (named, atomos) in [
            (&["dash", "libc6"][..], &[][..]),
            (&["zfsutils"], &["zfsutils"]),
            (&["nodejs"], &["node"]),
            (&["perl", "git-man"], &["git"]),
            // git, which nothing the project names brought in, is
            // atomos's whatever step installed it, and so is what it needs.
            (&["perl", "git-man"], &[]),
        ] {
            let audited = judged(&image, named, atomos);
            assert_eq!(said(&audited), [], "{named:?} named, {atomos:?} atomos's");
            assert!(
                refused(&audited).contains(&"usr/share/perl/5.40/hook.pl"),
                "{named:?} named, {atomos:?} atomos's"
            );
        }
        // A name the project gives that nothing installed is no package of
        // its own; and a tree without dpkg's database has none.
        assert_eq!(said(&judged(&image, &["absent"], &[])), []);
        assert_eq!(
            named_packages(&Rootfs::new(), &BTreeSet::from(["git"]), &BTreeSet::new())
                .expect("no database"),
            BTreeMap::new()
        );
    }
}
