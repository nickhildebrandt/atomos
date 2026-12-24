// SPDX-License-Identifier: Apache-2.0

//! sshd's configurations, read as sshd reads them (`sshd(8)`,
//! `sshd_config(5)`): its own -- `/etc/ssh/sshd_config` and its drop-ins,
//! read with the tree's files -- a file a unit's sshd names in its place
//! (`-f`), each file one of them includes (`Include`), and each setting a
//! unit's command line gives (`-o`). A command it runs through the
//! account's shell is [`Kind::Interpreted`], a program it runs itself is
//! judged as every program is, and what this reading cannot resolve is
//! [`Kind::Unreadable`].

use std::collections::BTreeMap;

use atomos_config::makeshift::Kind;
use atomos_modulekit::rootfs::Entry;

use super::files::{
    an_sshd_configuration, forced_commands, key_commands, sshd_arguments, sshd_includes,
};
use super::{File, Findings, Lookup, Searched, UNKNOWN};

/// The configurations an sshd reads beyond its own -- a file its command
/// names (`-f`), a file one of them includes -- once every file of the
/// tree has named its own: what `found` holds. Each is read once as the
/// person's or atomos's, and read again as atomos's where an sshd of
/// atomos's reaches one read first as only the person's, whichever order
/// they are named in.
pub(super) fn sshd_configurations(
    found: &mut Findings,
    entries: &BTreeMap<String, Entry>,
    files: &[File<'_>],
) {
    // Each path read, and whether only a declared service's sshd reads it.
    let mut read: BTreeMap<String, bool> = files
        .iter()
        .filter(|file| an_sshd_configuration(&file.path))
        .map(|file| (file.path.clone(), false))
        .collect();
    while let Some((pattern, declaring)) = found.sshd.pop_first() {
        for path in named_files(entries, pattern) {
            if read.get(&path).is_some_and(|only| declaring || !only) {
                continue;
            }
            let Some((at, bytes, _)) = crate::deliver::followed(entries, &path) else {
                continue;
            };
            read.insert(path.clone(), declaring);
            found.reading = (path.clone(), (at != path).then_some(at));
            found.declaring = declaring;
            let text = String::from_utf8_lossy(bytes);
            found.sshd_configuration(entries, &path, &text);
        }
    }
}

/// The paths `pattern` names in the tree of `entries`, as sshd finds them:
/// a path itself, or, where its last part holds a `*`, each entry of its
/// directory -- the root's too, found through every link -- whose name the
/// part matches.
fn named_files(entries: &BTreeMap<String, Entry>, pattern: String) -> Vec<String> {
    let (directory, name) = pattern.rsplit_once('/').unwrap_or(("", &pattern));
    if !name.contains('*') {
        return vec![pattern];
    }
    let Some(real) = crate::deliver::directory(entries, directory) else {
        return Vec::new();
    };
    // A directory's entries as the tree keys them: beneath `path/`, or
    // without a prefix beneath the root.
    let within = |path: &str| {
        if path.is_empty() {
            String::new()
        } else {
            format!("{path}/")
        }
    };
    let (inside, named) = (within(&real), within(directory));
    entries
        .range(inside.clone()..)
        .take_while(|(held, _)| held.starts_with(&inside))
        .filter_map(|(held, _)| {
            let rest = &held[inside.len()..];
            (!rest.contains('/') && atomos_config::makeshift::matches(name, rest))
                .then(|| format!("{named}{rest}"))
        })
        .collect()
}

impl Findings {
    /// The configuration of sshd's at `path`, of `text`: a command it runs
    /// through the account's shell, a program it runs itself, and the files
    /// it includes, read after the tree's files; an `Include` whose files
    /// this reading does not resolve said as unreadable.
    pub(super) fn sshd_configuration(
        &mut self,
        entries: &BTreeMap<String, Entry>,
        path: &str,
        text: &str,
    ) {
        for line in forced_commands(text) {
            self.add(path, Kind::Interpreted, line);
        }
        for (line, command) in key_commands(text) {
            let searched = (Searched::Absolute, &Lookup::default());
            self.started(entries, (path, &line), &command, searched);
        }
        for (line, named) in sshd_includes(text) {
            match named {
                Some(named) => named.into_iter().for_each(|named| self.sshd_named(named)),
                None => self.add(path, Kind::Unreadable, line),
            }
        }
    }

    /// The configuration `pattern` of sshd's, named by the file read now.
    fn sshd_named(&mut self, pattern: String) {
        let declaring = self.declaring;
        self.sshd
            .entry(pattern)
            .and_modify(|only| *only &= declaring)
            .or_insert(declaring);
    }

    /// An sshd the line `line` of `path` starts with `arguments`: the
    /// configuration it reads instead of its own (`-f`), read after the
    /// tree's files -- one not at a path of the tree's said as unreadable --
    /// and each setting its command gives (`-o`), read as its
    /// configuration's line, said at the line that gives it.
    pub(super) fn sshd_started(
        &mut self,
        entries: &BTreeMap<String, Entry>,
        (path, line): (&str, &str),
        arguments: &[String],
    ) {
        let (files, settings) = sshd_arguments(arguments);
        for file in files {
            match file.strip_prefix('/') {
                Some(at) if !file.contains(UNKNOWN) && !at.contains(['*', '?', '[']) => {
                    self.sshd_named(at.to_owned());
                }
                _ => self.add(path, Kind::Unreadable, line.to_owned()),
            }
        }
        for setting in settings {
            if !forced_commands(&setting).is_empty() {
                self.add(path, Kind::Interpreted, line.to_owned());
            }
            for (_, command) in key_commands(&setting) {
                let searched = (Searched::Absolute, &Lookup::default());
                self.started(entries, (path, line), &command, searched);
            }
            if !sshd_includes(&setting).is_empty() {
                self.add(path, Kind::Unreadable, line.to_owned());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use atomos_config::makeshift::Kind;

    use super::super::tests::{UNIT, kinds, kinds_of, linked, one, tree, unit};
    use super::super::{Declared, found};

    #[test]
    fn an_sshd_reads_the_configuration_its_command_names_what_that_includes_and_its_settings() {
        // Technique: equivalence partitioning over where sshd takes a
        // setting from -- its own configuration, one its command names
        // (`-f`, apart or attached), one a configuration includes (a path,
        // a path without its root, a pattern, through a linked directory,
        // in a cycle), its command line (`-o`) -- and over what this
        // reading cannot resolve; oracle: sshd(8) and sshd_config(5).
        let backup = "etc/atomos/backup/sshd_config";
        let forced = "ForceCommand /usr/bin/true\n";
        let started = |command: &str| unit(&format!("ExecStart=/usr/sbin/sshd -D -e {command}"));
        for command in [
            "-f /etc/atomos/backup/sshd_config",
            "-Def/etc/atomos/backup/sshd_config",
            "-p 2222 -f /etc/atomos/backup/sshd_config",
        ] {
            assert_eq!(
                kinds(&[(UNIT, 0o644, &started(command)), (backup, 0o644, forced)]),
                one(backup, Kind::Interpreted),
                "{command}"
            );
        }
        // Named by no sshd, past the end of its options -- `--` or the first
        // word that is no option -- or a file the tree does not hold, it is
        // no configuration of sshd's.
        for command in [
            "",
            "-- -f /etc/atomos/backup/sshd_config",
            "x -f /etc/atomos/backup/sshd_config",
            "-f /etc/nowhere",
        ] {
            assert_eq!(
                kinds(&[(UNIT, 0o644, &started(command)), (backup, 0o644, forced)]),
                [],
                "{command}"
            );
        }
        // A file not at a path of the tree's: where sshd runs it from, or
        // what the machine fills in, the tree does not say.
        for command in ["-f sshd_config", "-f /etc/${X}/sshd_config", "-f"] {
            assert_eq!(
                kinds(&[(UNIT, 0o644, &started(command))]),
                one(UNIT, Kind::Unreadable),
                "{command}"
            );
        }
        // Settings on the command line, read as the configuration's lines.
        for (command, kind) in [
            ("-o ForceCommand=/usr/bin/true", Some(Kind::Interpreted)),
            (
                "-oAuthorizedKeysCommand=/usr/bin/dash",
                Some(Kind::Interpreted),
            ),
            ("-o Include=/etc/a", Some(Kind::Unreadable)),
            ("-o PermitTTY=no", None),
        ] {
            assert_eq!(
                kinds(&[(UNIT, 0o644, &started(command))]),
                kind.map_or_else(Vec::new, |kind| one(UNIT, kind)),
                "{command}"
            );
        }

        // Included files: a path, one without its root, a pattern, through
        // a linked directory, and a cycle, each read once.
        let image = linked(
            &[
                (
                    "etc/ssh/sshd_config",
                    0o644,
                    "Include /etc/atomos/more/*.conf extra\nInclude /etc/linked/a\n",
                ),
                ("etc/atomos/more/1.conf", 0o644, forced),
                ("etc/atomos/more/1.txt", 0o644, forced),
                (
                    "etc/ssh/extra",
                    0o644,
                    "Subsystem s /usr/lib/s\nInclude /etc/ssh/sshd_config\n",
                ),
                ("opt/l/a", 0o644, forced),
            ],
            &[("etc/linked", "/opt/l")],
        );
        assert_eq!(
            kinds_of(&image),
            [
                ("etc/atomos/more/1.conf".to_owned(), Kind::Interpreted),
                ("etc/linked/a".to_owned(), Kind::Interpreted),
                ("etc/ssh/extra".to_owned(), Kind::Interpreted),
            ]
        );
        // What this reading does not resolve is said where it is written;
        // a pattern of a directory not there names nothing.
        let sshd = "etc/ssh/sshd_config.d/a.conf";
        for include in [
            "Include /etc/a?.conf",
            "Include /etc/*/a.conf",
            "Include \"/etc/a b\"",
            "Include ~/a",
        ] {
            assert_eq!(
                kinds(&[(sshd, 0o644, include)]),
                one(sshd, Kind::Unreadable),
                "{include}"
            );
        }
        assert_eq!(kinds(&[(sshd, 0o644, "Include /nowhere/*.conf")]), []);
        // A pattern of the root's own files, and one through a link to it.
        for (include, read) in [
            ("Include /*.conf", "a.conf"),
            ("Include /etc/top/*.conf", "etc/top/a.conf"),
        ] {
            let image = linked(
                &[(sshd, 0o644, include), ("a.conf", 0o644, forced)],
                &[("etc/top", "/")],
            );
            assert_eq!(
                kinds_of(&image),
                [(read.to_owned(), Kind::Interpreted)],
                "{include}"
            );
        }

        // A configuration only a declared service's sshd names is the
        // person's; named by another unit as well, it is atomos's.
        let declared = Declared {
            units: BTreeSet::from([UNIT.to_owned()]),
            ..Declared::default()
        };
        let other = "etc/systemd/system/b.service";
        let named = started("-f /etc/atomos/backup/sshd_config");
        for (files, person_s) in [
            (vec![(UNIT, 0o644, named.as_str())], true),
            (
                vec![
                    (UNIT, 0o644, named.as_str()),
                    (other, 0o644, named.as_str()),
                ],
                false,
            ),
        ] {
            let mut files = files;
            files.push((backup, 0o644, forced));
            let said: Vec<(String, bool)> = found(&tree(&files), &declared)
                .into_iter()
                .map(|found| (found.finding.path, found.declared))
                .collect();
            assert_eq!(said, [(backup.to_owned(), person_s)], "{person_s}");
        }
    }

    #[test]
    fn a_file_an_sshd_of_atomos_s_includes_is_atomos_s_whichever_sshd_names_it_first() {
        // Technique: state transition -- a file read first as only the
        // person's, then reached by an sshd of atomos's -- over both orders
        // the two configurations are read in; oracle: sshd(8), every sshd
        // reads what its configuration includes.
        let declared = Declared {
            units: BTreeSet::from([UNIT.to_owned()]),
            ..Declared::default()
        };
        let other = "etc/systemd/system/b.service";
        let started = |file: &str| unit(&format!("ExecStart=/usr/sbin/sshd -D -f /etc/x/{file}"));
        let included = "etc/x/c";
        for (person_s, atomos_s) in [("b", "z"), ("z", "b")] {
            let (person, atomos) = (started(person_s), started(atomos_s));
            let (person_file, atomos_file) =
                (format!("etc/x/{person_s}"), format!("etc/x/{atomos_s}"));
            let files = [
                (UNIT, 0o644, person.as_str()),
                (other, 0o644, atomos.as_str()),
                (person_file.as_str(), 0o644, "Include /etc/x/c\n"),
                (atomos_file.as_str(), 0o644, "Include /etc/x/c\n"),
                (included, 0o644, "ForceCommand /usr/bin/true\n"),
            ];
            let said: Vec<(String, bool)> = found(&tree(&files), &declared)
                .into_iter()
                .map(|found| (found.finding.path, found.declared))
                .collect();
            assert_eq!(said, [(included.to_owned(), false)], "{person_s} first");
        }
        // Reached by the person's sshd alone, it stays the person's.
        let person = started("b");
        let files = [
            (UNIT, 0o644, person.as_str()),
            ("etc/x/b", 0o644, "Include /etc/x/c\n"),
            (included, 0o644, "ForceCommand /usr/bin/true\n"),
        ];
        let said: Vec<(String, bool)> = found(&tree(&files), &declared)
            .into_iter()
            .map(|found| (found.finding.path, found.declared))
            .collect();
        assert_eq!(said, [(included.to_owned(), true)]);
    }
}
