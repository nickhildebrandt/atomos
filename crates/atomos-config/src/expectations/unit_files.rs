// SPDX-License-Identifier: Apache-2.0

//! The unit files a claim's breaker lays over a running machine (Q-230):
//! the commands that write them and take them away again, as the text of a
//! [`super::Breaker::Commands`] -- the one place a breaker or a claim's
//! script writes a unit's section. The drop-in that holds a unit a
//! [`super::Breaker::Stopped`] stops is the test image's own, which the
//! test daemon copies (atomos-engine's `deliver::HELD_STOPPED`).
//!
//! systemd reads a unit of one name from the first directory that has it --
//! `/etc/systemd/system` before `/run/systemd/system` -- and its drop-ins
//! from every directory, in the order of their names. A unit of the
//! image's own name written whole under `/run` is therefore overridden by
//! the image's and breaks nothing, which the first late-port breaker held
//! while broken so (CONTRIBUTING §15). So there are two kinds of file here,
//! and no third:
//!
//! - a [`DropIn`] over a unit, always `/run/systemd/system/<unit>.d/<name>.conf`:
//!   read after the image's own, whatever the unit's name -- the way a
//!   breaker changes a unit the image carries;
//! - an [`AddedUnit`], a whole unit of a name the image does not carry, where
//!   the claim is that systemd knows no such unit: there is nothing to lay a
//!   drop-in over, and what it adds is the breakage. Always in
//!   `/etc/systemd/system`, the administrator's directory, which systemd
//!   reads before every other: a unit added there is never shadowed by one
//!   of the image's of the same name, wherever the image keeps it.
//!
//! Neither writes anything else, and a section is a [`Section`], a word
//! systemd reads: a header no unit file has cannot be written.
//!
//! Its rule, as decision 0279's draft of classes has it until the registry
//! of rules lands: roadmap M5.49, class C, construction -- a breaker's
//! drop-in lies in its unit's directory and names a section systemd reads.
//! What it does not hold: an [`AddedUnit`]'s name is not checked against
//! the units the image carries, which this crate does not know -- a unit
//! the image does carry is then replaced whole, not shadowed -- and a
//! breaker's free text ([`super::Breaker::Commands`]) can still write any
//! file -- a unit, or a udev rule under `/run/udev/rules.d` that the
//! image's own in `/etc` overrides; both are held by stage 3's oracle that
//! no claim holds while broken.

use super::quoted;

/// Where systemd reads the drop-ins laid over a running machine, which go
/// with its next start.
const RUNTIME_UNITS: &str = "/run/systemd/system";

/// Where the administrator's units are, read before every other directory
/// and kept across starts: where every [`AddedUnit`] is written.
const ADMINISTRATOR_UNITS: &str = "/etc/systemd/system";

/// The section of a unit a breaker's drop-in, or the unit it adds, writes
/// its lines in: the sections systemd reads in the units the breakers
/// change (systemd.unit(5), systemd.service(5), systemd.socket(5),
/// systemd.timer(5), systemd.slice(5), systemd.scope(5)).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Section {
    /// `[Unit]`, of every unit.
    Unit,
    /// `[Service]`.
    Service,
    /// `[Socket]`.
    Socket,
    /// `[Timer]`.
    Timer,
    /// `[Path]`.
    Path,
    /// `[Install]`, read where the unit is enabled.
    Install,
    /// `[Slice]`, of a slice: a layer's (decision 0152).
    Slice,
    /// `[Scope]`, of a scope: the service manager's (decision 0152).
    Scope,
}

impl Section {
    /// The header it is written under, as systemd reads it.
    pub(super) const fn header(self) -> &'static str {
        match self {
            Self::Unit => "[Unit]",
            Self::Service => "[Service]",
            Self::Socket => "[Socket]",
            Self::Timer => "[Timer]",
            Self::Path => "[Path]",
            Self::Install => "[Install]",
            Self::Slice => "[Slice]",
            Self::Scope => "[Scope]",
        }
    }
}

/// `sections` as a unit file writes them: each header on a line of its own,
/// its lines under it.
fn sections_written(sections: &[(Section, &str)]) -> String {
    sections
        .iter()
        .map(|(section, lines)| format!("{}\n{lines}", section.header()))
        .collect::<Vec<_>>()
        .join("\n")
}

/// A drop-in `name` over the unit `unit`, laid at runtime: the file
/// `/run/systemd/system/<unit>.d/<name>.conf`, read after the unit itself
/// and after every drop-in of the image's of a name before it.
#[derive(Debug, Clone, Copy)]
pub(super) struct DropIn<'a> {
    /// The unit it is laid over, as systemd names it: `ssh.service`, or an
    /// instance or template of one.
    unit: &'a str,
    /// Its name, without the `.conf` systemd reads a drop-in by.
    name: &'a str,
}

impl<'a> DropIn<'a> {
    /// The drop-in `name` over `unit`.
    pub(super) const fn new(unit: &'a str, name: &'a str) -> Self {
        Self { unit, name }
    }

    /// Its directory, quoted for the shell.
    fn directory(&self) -> String {
        quoted(&format!("{RUNTIME_UNITS}/{}.d", self.unit))
    }

    /// Its file, quoted for the shell.
    pub(super) fn file(&self) -> String {
        quoted(&format!(
            "{RUNTIME_UNITS}/{}.d/{}.conf",
            self.unit, self.name
        ))
    }

    /// The commands that lay it with lines in each of `sections`, and have
    /// systemd read it.
    pub(super) fn laid(&self, sections: &[(Section, &str)]) -> String {
        format!(
            "mkdir -p {} && printf %s {} > {} && systemctl daemon-reload",
            self.directory(),
            quoted(&sections_written(sections)),
            self.file()
        )
    }

    /// The commands that take it away, and have systemd read the unit
    /// without it.
    pub(super) fn taken(&self) -> String {
        format!("rm {} && systemctl daemon-reload", self.file())
    }
}

/// A whole unit `name` of a name the image does not carry, added where the
/// claim is that systemd knows no such unit -- a kiosk's login on a
/// machine with a session for people, a push socket on a machine updated
/// by stick alone, a package's timer the image went without -- in
/// `/etc/systemd/system` ([`ADMINISTRATOR_UNITS`]), which systemd reads
/// before every directory the image keeps units in, and where `systemctl
/// enable` links a unit from: nothing of the image's overrides it. The
/// breaker's mend takes it away.
#[derive(Debug, Clone, Copy)]
pub(super) struct AddedUnit<'a> {
    /// Its name, as systemd names it.
    name: &'a str,
}

impl<'a> AddedUnit<'a> {
    /// The unit `name`.
    pub(super) const fn new(name: &'a str) -> Self {
        Self { name }
    }

    /// Its file, quoted for the shell.
    pub(super) fn file(&self) -> String {
        quoted(&format!("{ADMINISTRATOR_UNITS}/{}", self.name))
    }

    /// The command that writes it with lines in each of `sections`. systemd
    /// reads it once told to (`systemctl daemon-reload`), which the breaker
    /// says where it wants it.
    pub(super) fn laid(&self, sections: &[(Section, &str)]) -> String {
        format!(
            "printf '%s\\n' {} > {}",
            quoted(&sections_written(sections)),
            self.file()
        )
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{AddedUnit, DropIn, RUNTIME_UNITS, Section};

    /// Every section, as `systemd` reads a unit file's.
    const SECTIONS: [Section; 6] = [
        Section::Unit,
        Section::Service,
        Section::Socket,
        Section::Timer,
        Section::Path,
        Section::Install,
    ];

    /// What `sh` reads `words` as: the text `printf %s` writes of them, as
    /// the breaker's commands have it write a drop-in's lines, and the path
    /// a word of theirs names.
    fn read_by_sh(words: &str) -> String {
        let out = atomos_testkit::run::command("sh")
            .arg("-c")
            .arg(format!("printf %s {words}"))
            .output()
            .expect("sh runs");
        assert!(out.status.success(), "{words}");
        String::from_utf8(out.stdout).expect("what was written")
    }

    /// The parts of a drop-in's commands: its directory, what is printed
    /// into it and its file, each as written for the shell.
    fn parts(laid: &str) -> (&str, &str, &str) {
        let (directory, rest) = laid
            .strip_prefix("mkdir -p ")
            .and_then(|rest| rest.split_once(" && printf %s "))
            .unwrap_or_else(|| panic!("{laid}"));
        let (printed, rest) = rest.rsplit_once(" > ").unwrap_or_else(|| panic!("{laid}"));
        let file = rest
            .strip_suffix(" && systemctl daemon-reload")
            .unwrap_or_else(|| panic!("{laid}"));
        (directory, printed, file)
    }

    #[test]
    fn each_section_is_written_under_the_header_systemd_reads_it_by() {
        // Requirement: a breaker's drop-in is one systemd reads (Q-230): a
        // header it has no section of makes a file it ignores, and the claim
        // holds while "broken". Technique: every partition of the type.
        // Oracle: the section names of systemd.unit(5) and the unit types'
        // pages, and what `sh` writes.
        for (section, header) in SECTIONS.into_iter().zip([
            "[Unit]",
            "[Service]",
            "[Socket]",
            "[Timer]",
            "[Path]",
            "[Install]",
        ]) {
            let laid = DropIn::new("a.service", "atomos-broken").laid(&[(section, "A=b\n")]);
            assert_eq!(read_by_sh(parts(&laid).1), format!("{header}\nA=b\n"));
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn a_drop_in_lies_in_its_unit_s_directory_and_holds_its_lines_as_written(
            unit in "[a-zA-Z0-9@:_.\\\\' -]{1,40}",
            name in "[a-zA-Z0-9_' -]{1,20}",
            first in "[ -~\n]{0,60}",
            second in "[ -~\n]{0,60}",
        ) {
            // Requirement: a drop-in is read after the image's own unit,
            // never in its place -- the file is the unit's drop-in
            // directory's, whatever the unit's name holds -- and its lines
            // are written as they are given, quotes and dollars and all.
            // Technique: property, over unit names, file names and lines
            // with every printable character. Oracle: the words as `sh`
            // reads them back.
            let drop_in = DropIn::new(&unit, &name);
            let laid = drop_in.laid(&[(Section::Service, &first), (Section::Unit, &second)]);
            let (directory, printed, file) = parts(&laid);
            let directory = read_by_sh(directory);
            prop_assert_eq!(&directory, &format!("{RUNTIME_UNITS}/{unit}.d"));
            prop_assert_eq!(read_by_sh(file), format!("{directory}/{name}.conf"));
            prop_assert_eq!(read_by_sh(&drop_in.file()), format!("{directory}/{name}.conf"));
            prop_assert_eq!(read_by_sh(printed), format!("[Service]\n{first}\n[Unit]\n{second}"));
            // Taken away, the same file and no other.
            let taken = drop_in.taken();
            let removed = taken
                .strip_prefix("rm ")
                .and_then(|rest| rest.strip_suffix(" && systemctl daemon-reload"))
                .unwrap_or_else(|| panic!("{taken}"));
            prop_assert_eq!(read_by_sh(removed), format!("{directory}/{name}.conf"));
        }
    }

    #[test]
    fn an_added_unit_is_written_whole_under_its_name_where_systemd_reads_first() {
        // Requirement: a unit the image does not carry is added under its
        // own name in the administrator's directory, which systemd reads
        // before every other (systemd.unit(5), "Unit File Load Path"), so
        // that no unit of the image's shadows it (roadmap M5.49), its
        // sections as given. Technique: a name that needs quoting. Oracle:
        // what `sh` reads the file and the printed text as.
        {
            let added = AddedUnit::new("it's.timer");
            assert_eq!(read_by_sh(&added.file()), "/etc/systemd/system/it's.timer");
            let laid = added.laid(&[
                (Section::Timer, "OnCalendar=daily"),
                (Section::Install, "WantedBy=timers.target"),
            ]);
            let (printed, file) = laid
                .strip_prefix("printf '%s\\n' ")
                .and_then(|rest| rest.rsplit_once(" > "))
                .unwrap_or_else(|| panic!("{laid}"));
            assert_eq!(file, added.file());
            assert_eq!(
                read_by_sh(printed),
                "[Timer]\nOnCalendar=daily\n[Install]\nWantedBy=timers.target"
            );
        }
    }
}
