// SPDX-License-Identifier: Apache-2.0

//! A configuration file of systemd's own -- `coredump.conf`,
//! `journald.conf`, `pstore.conf` -- read with its drop-ins as systemd reads
//! it (`systemd.syntax(7)`, and each file's page: `coredump.conf(5)`): what
//! a claim of the kind `systemd-setting` asks, the value a daemon of
//! systemd's takes for one key, no program asked.
//!
//! The file is looked for under `/etc`, `/run`, `/usr/local/lib` and
//! `/usr/lib`, in that order, and the first found is read alone. Its
//! drop-ins -- `<file>.d/*.conf` in each of the four -- are read after it,
//! in the order of their names whichever directory each is in, a drop-in
//! of a directory earlier in the list taking the place of one of the same
//! name in a later -- a link to `/dev/null` there masking it, read as
//! nothing. A later assignment of a key overrides an earlier.
//!
//! A line is read as systemd's parser reads it: white space around it
//! dropped, a line ending in `\` continued by the next with a space for the
//! backslash, `#` and `;` beginning a comment, `[Section]` beginning a
//! section, and `Key=Value` an assignment, the white space around the key
//! and the value dropped. What systemd passes over -- a line without `=`,
//! an assignment before any section -- is passed over here too: systemd
//! says it in the journal and reads on.

use std::path::{Path, PathBuf};

/// Where systemd looks for its configuration, under the machine's root, in
/// the order it prefers them.
pub const DIRECTORIES: [&str; 4] = ["etc", "run", "usr/local/lib", "usr/lib"];

/// Why a file of the configuration could not be read.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A file there that could not be read.
    #[error("{path} could not be read")]
    Unread {
        /// The file.
        path: String,
        /// What the kernel said.
        #[source]
        source: std::io::Error,
    },
}

/// The files of the configuration `file` -- `systemd/coredump.conf`, as it
/// is named under each directory -- under `root`, in the order systemd reads
/// them: the first of the file itself found, then its drop-ins.
#[must_use]
pub fn files(root: &Path, file: &str) -> Vec<PathBuf> {
    let under = |directory: &str| root.join(directory).join(file);
    let mut read: Vec<PathBuf> = DIRECTORIES
        .iter()
        .map(|directory| under(directory))
        .find(|path| path.is_file())
        .into_iter()
        .collect();
    // Each name with what holds it first: a regular file, read, or a mask
    // -- a link to `/dev/null` -- which is read as nothing. A name is its
    // bytes, ordered as systemd orders them, whatever their encoding.
    let mut drop_ins: Vec<(std::ffi::OsString, Option<PathBuf>)> = Vec::new();
    for directory in DIRECTORIES {
        let Ok(entries) = std::fs::read_dir(root.join(directory).join(format!("{file}.d"))) else {
            continue;
        };
        for entry in entries.filter_map(Result::ok) {
            let name = entry.file_name();
            let path = entry.path();
            if Path::new(&name)
                .extension()
                .is_none_or(|suffix| suffix != "conf")
                || path.is_dir()
            {
                continue;
            }
            // A directory earlier in the list holds the name first.
            if drop_ins.iter().all(|(held, _)| *held != name) {
                drop_ins.push((name, path.is_file().then_some(path)));
            }
        }
    }
    drop_ins.sort();
    read.extend(drop_ins.into_iter().filter_map(|(_, path)| path));
    read
}

/// The value `key` holds in `[section]` of `text`, the last assignment's,
/// if it has one: one file read as systemd's parser reads it.
#[must_use]
pub fn assigned(text: &str, section: &str, key: &str) -> Option<String> {
    let mut within = false;
    let mut found = None;
    let mut continued = String::new();
    for line in text.lines() {
        let line = line.trim();
        if let Some(begun) = line.strip_suffix('\\') {
            continued.push_str(begun);
            continued.push(' ');
            continue;
        }
        let whole = std::mem::take(&mut continued) + line;
        let line = whole.trim();
        if line.is_empty() || line.starts_with(['#', ';']) {
            continue;
        }
        if let Some(name) = line
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
        {
            within = name == section;
            continue;
        }
        if let Some((name, value)) = line.split_once('=')
            && within
            && name.trim() == key
        {
            found = Some(value.trim().to_owned());
        }
    }
    found
}

/// The value systemd takes for `key` in `[section]` of the configuration
/// `file` under `root` -- the last any of its [`files`] assigns -- and the
/// file that assigned it; `None` where none does, and the daemon's own
/// default holds.
///
/// # Errors
///
/// [`Error::Unread`] for a file of it that could not be read.
pub fn in_effect(
    root: &Path,
    file: &str,
    section: &str,
    key: &str,
) -> Result<Option<(String, PathBuf)>, Error> {
    let mut found = None;
    for path in files(root, file) {
        let text = std::fs::read_to_string(&path).map_err(|source| Error::Unread {
            path: path.display().to_string(),
            source,
        })?;
        if let Some(value) = assigned(&text, section, key) {
            found = Some((value, path));
        }
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use atomos_error::said;

    use super::{assigned, files, in_effect};

    /// A machine's root holding each file with its text, its directories
    /// made.
    fn machine(files: &[(&str, &str)]) -> tempfile::TempDir {
        let root = tempfile::tempdir().expect("a directory");
        for (path, text) in files {
            let at = root.path().join(path);
            std::fs::create_dir_all(at.parent().expect("a parent")).expect("its directory");
            std::fs::write(&at, text).expect("written");
        }
        root
    }

    #[test]
    fn a_line_is_read_as_systemd_s_parser_reads_it() {
        // Requirement: a key's value as systemd takes it from one file.
        // Technique: equivalence classes of a line -- comments, sections,
        // white space, continuations, lines systemd passes over. Oracle:
        // specification (systemd.syntax(7)).
        let text = "Storage=external\n\
                    [Coredump]\n\
                    # Storage=journal\n\
                    ; Storage=journal\n\
                    Storage = none \n\
                    Compress\n\
                    [Other]\n\
                    Storage=both\n\
                    [Coredump]\n\
                    ProcessSizeMax=\\\n\
                    \x20 2G\n";
        assert_eq!(
            assigned(text, "Coredump", "Storage"),
            Some("none".to_owned())
        );
        assert_eq!(
            assigned(text, "Coredump", "ProcessSizeMax"),
            Some("2G".to_owned())
        );
        assert_eq!(assigned(text, "Other", "Storage"), Some("both".to_owned()));
        assert_eq!(assigned(text, "Coredump", "Compress"), None);
        assert_eq!(assigned(text, "Coredump", "MaxUse"), None);
        // An empty value is a value: the daemon's default, said.
        assert_eq!(
            assigned("[Coredump]\nStorage=\n", "Coredump", "Storage"),
            Some(String::new())
        );
    }

    #[test]
    fn the_file_and_its_drop_ins_are_read_in_systemd_s_order() {
        // Requirement: the value in effect is the last assignment of the
        // file systemd reads and its drop-ins. Technique: a decision table of
        // where a file and a drop-in are -- which directory, which name, one
        // of the same name in two. Oracle: specification (coredump.conf(5),
        // "Configuration Directories and Precedence").
        let root = machine(&[
            (
                "usr/lib/systemd/coredump.conf",
                "[Coredump]\nStorage=journal\n",
            ),
            (
                "etc/systemd/coredump.conf",
                "[Coredump]\nStorage=external\n",
            ),
            (
                "usr/lib/systemd/coredump.conf.d/50-package.conf",
                "[Coredump]\nStorage=both\n",
            ),
            (
                "etc/systemd/coredump.conf.d/atomos.conf",
                "[Coredump]\nStorage=none\nProcessSizeMax=0\n",
            ),
            (
                "usr/lib/systemd/coredump.conf.d/atomos.conf",
                "[Coredump]\nStorage=journal\n",
            ),
            (
                "etc/systemd/coredump.conf.d/notes.txt",
                "[Coredump]\nStorage=journal\n",
            ),
        ]);
        let at = |path: &str| root.path().join(path);
        assert_eq!(
            files(root.path(), "systemd/coredump.conf"),
            [
                at("etc/systemd/coredump.conf"),
                at("usr/lib/systemd/coredump.conf.d/50-package.conf"),
                at("etc/systemd/coredump.conf.d/atomos.conf"),
            ]
        );
        let effect = |key: &str| {
            in_effect(root.path(), "systemd/coredump.conf", "Coredump", key)
                .map_err(|error| said(&error))
        };
        assert_eq!(
            effect("Storage"),
            Ok(Some((
                "none".to_owned(),
                at("etc/systemd/coredump.conf.d/atomos.conf")
            )))
        );
        // A drop-in in /run read after the one in /etc by its name.
        std::fs::create_dir_all(at("run/systemd/coredump.conf.d")).expect("made");
        std::fs::write(
            at("run/systemd/coredump.conf.d/zz-atomos-broken.conf"),
            "[Coredump]\nStorage=external\n",
        )
        .expect("written");
        assert_eq!(
            effect("Storage").map(|found| found.map(|(value, _)| value)),
            Ok(Some("external".to_owned()))
        );
        assert_eq!(
            effect("ProcessSizeMax").map(|found| found.map(|(value, _)| value)),
            Ok(Some("0".to_owned()))
        );
        assert_eq!(effect("MaxUse").map(|found| found.is_none()), Ok(true));
        // A drop-in masked -- its name in /etc a link to /dev/null -- is
        // read as nothing, the one of its name in /run not at all.
        let mask = at("etc/systemd/coredump.conf.d/zz-atomos-broken.conf");
        std::os::unix::fs::symlink("/dev/null", &mask).expect("linked");
        assert_eq!(
            effect("Storage").map(|found| found.map(|(value, _)| value)),
            Ok(Some("none".to_owned()))
        );
        std::fs::remove_file(&mask).expect("taken away");
        // None of it there: nothing assigned, the default holds.
        let bare = machine(&[]);
        assert_eq!(
            files(bare.path(), "systemd/coredump.conf"),
            Vec::<PathBuf>::new()
        );
        // A directory named as a drop-in is none; a drop-in that cannot be
        // read as text is said, never passed over.
        std::fs::create_dir_all(at("run/systemd/coredump.conf.d/zz-directory.conf/x"))
            .expect("made");
        assert_eq!(
            effect("Storage").map(|found| found.map(|(value, _)| value)),
            Ok(Some("external".to_owned()))
        );
        let unread = at("run/systemd/coredump.conf.d/zz-unread.conf");
        std::fs::write(&unread, b"[Coredump]\n\xff\n").expect("written");
        assert_eq!(
            effect("Storage"),
            Err(format!(
                "{} could not be read: stream did not contain valid UTF-8",
                Path::new(&unread).display()
            ))
        );
    }
}
