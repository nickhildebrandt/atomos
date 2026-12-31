// SPDX-License-Identifier: Apache-2.0

//! A step: one unit of work, and everything that decides whether it can be
//! taken from the cache instead of done again.
//!
//! A step is not a module. A module is a piece of code; a step is one thing
//! that code was asked to do — this file copied there, this package installed.
//! A module contributes as many steps as the configuration asks of it, and
//! each one caches on its own, so changing one file re-runs one step rather
//! than everything the module does.

use std::collections::BTreeMap;
use std::fmt;

use atomos_config::error::Location;

use crate::download::{Download, Entry, Laying, Pin, Wanted};
use crate::effects::{Place, Places};
use crate::limit::Limit;
use crate::module::ModuleId;
use crate::room::Room;
use crate::sources::{Kind, Need};

/// Where the configuration asked for a step, so that a step that fails can say
/// which line to look at (§6).
///
/// Not part of what the step is: the same work asked for from another line is
/// the same work, and moving a block in the file is no reason to do it again.
/// So [`Step::canonical`], which the cache key is computed over, leaves it out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Declared {
    /// The field, as a configuration writes it: `services`, `locale`.
    pub field: String,
    /// Where it was written.
    pub at: Location,
}

impl fmt::Display for Declared {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "`{}` at line {}, column {}",
            self.field, self.at.line, self.at.column
        )
    }
}

/// One unit of work, and its inputs.
///
/// The inputs are a map rather than a typed value on purpose: this crate knows
/// no concrete module (§5), so it cannot name their parameters. What it needs
/// from them is the one thing every module owes it — a **canonical, ordered,
/// complete** rendering of everything that decides the result, because that is
/// what the cache key is computed over.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    /// Which module does the work.
    pub module: ModuleId,

    /// What distinguishes this step from the module's others, and what a
    /// person sees in a build log. One line, no punctuation at the end.
    pub summary: String,

    /// How long it may take before the build ends it (decision 0051): the
    /// step's own, as there is no default. Not part of the key: how long
    /// work may take does not decide what it produces.
    pub limit: Limit,

    /// Everything that decides the result, sorted by key.
    ///
    /// A `BTreeMap` rather than a list of pairs because the order must not
    /// depend on how a module happened to build it: two steps that describe
    /// the same work must produce the same key, or the cache is a source of
    /// differences rather than a saver of time (§13).
    pub inputs: BTreeMap<String, String>,

    /// What this step reads from the tree the configuration came with -- not
    /// the image, which is [`Step::reads`].
    ///
    /// Declared rather than discovered, because it decides the cache key: a
    /// step that read a file without saying so would be cached on the file's
    /// *name*, and editing the file would leave the build serving what the
    /// last one produced. That is the worst kind of wrong, because it looks
    /// like it worked.
    pub needs: Vec<Need>,

    /// Where the configuration asked for it; nothing for the work every image
    /// gets whatever its configuration says.
    pub declared: Option<Declared>,

    /// Paths this step may write although another module wrote them first,
    /// because the configuration says so in so many words (Q-099). One file
    /// has one writer (§11c), and these are its only exceptions: written down
    /// in the configuration, never on a command line, and part of the key
    /// through the input that says so.
    pub takes_over: Vec<String>,

    /// What this step reads in the image (Q-106), or nothing declared, which
    /// is taken as everything. The order steps run in is worked out from this
    /// and [`Step::writes`], and both are checked when the step runs
    /// ([`crate::effects`]). Not part of the key: it describes what the
    /// module's code does, and that code is in the epoch.
    pub reads: Option<Places>,

    /// What this step writes in the image -- everything, for a step that runs
    /// a program in the sandbox -- or nothing declared, taken as everything.
    pub writes: Option<Places>,

    /// How much the programs it runs in the sandbox may write (Q-308): the
    /// bound of each run's upper layer, a tmpfs the kernel holds to it.
    /// Nothing for a step that runs none -- and a program a step without
    /// one runs is refused, so that no run is without its bound. Declared
    /// by the step itself ([`Step::bounded`]); grown by the engine for what
    /// the step installs, as its limit is. Not part of the key: how much
    /// work may write does not decide what it produces.
    pub room: Option<Room>,

    /// The Debian packages this step installs, by name (Q-090). Every name of
    /// every step is looked up in the archive's signed index before any step
    /// runs, so that a typo is refused together with every other one, before
    /// half a system is installed. Not part of the key: a name is either in
    /// the step's inputs or in its module's code, and the code is in the
    /// epoch.
    pub installs: Vec<String>,

    /// The files this step downloads from a publisher that signs nothing
    /// ([`crate::download`]): each as its module wants it, and the file the
    /// engine pinned for it. Not part of the key itself: each is an input,
    /// `download.<name>`, which is -- the address as the module wrote it
    /// until the engine pinned it, the pin after.
    pub downloads: Vec<Download>,

    /// What the step's result answers, before the build, of the image's
    /// claims -- the firewall's ruleset, of who reaches what
    /// (D-20261224-1434-19): worked out while the step was made, kept for
    /// whoever shows them (`atomos diff`, the documentation's figures) so
    /// that none works them out again. Not part of the key: the step's
    /// inputs decide them.
    pub answered: Vec<Answered>,
}

impl Step {
    /// A step with no inputs yet, and how long it may take.
    #[must_use]
    pub fn new(module: ModuleId, summary: impl Into<String>, limit: Limit) -> Self {
        Self {
            module,
            summary: summary.into(),
            limit,
            inputs: BTreeMap::new(),
            needs: Vec::new(),
            declared: None,
            takes_over: Vec::new(),
            reads: None,
            writes: None,
            room: None,
            installs: Vec::new(),
            downloads: Vec::new(),
            answered: Vec::new(),
        }
    }

    /// The same step with another limit: for a step that turns out to do
    /// more than it was made for -- install a package after all.
    #[must_use]
    pub fn limited(mut self, limit: Limit) -> Self {
        self.limit = limit;
        self
    }

    /// Say where the configuration asked for this step, if it was written
    /// down: a default nobody wrote has no line to point at.
    #[must_use]
    pub fn declared(mut self, field: impl Into<String>, at: impl Into<Option<Location>>) -> Self {
        self.declared = at.into().map(|at| Declared {
            field: field.into(),
            at,
        });
        self
    }

    /// Record something that decides the result.
    #[must_use]
    pub fn with(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.inputs.insert(key.into(), value.into());
        self
    }

    /// Let this step write over another module's file at `path`, as its
    /// configuration says explicitly.
    #[must_use]
    pub fn taking_over(mut self, path: impl Into<String>) -> Self {
        self.takes_over.push(path.into());
        self
    }

    /// Say that this step reads a place in the image.
    #[must_use]
    pub fn reads(mut self, place: Place) -> Self {
        self.reads = Some(self.reads.unwrap_or_else(Places::nothing).and(place));
        self
    }

    /// Say that this step writes a place in the image.
    #[must_use]
    pub fn writes(mut self, place: Place) -> Self {
        self.writes = Some(self.writes.unwrap_or_else(Places::nothing).and(place));
        self
    }

    /// Say that this step reads nothing in the image.
    #[must_use]
    pub fn reads_nothing(mut self) -> Self {
        self.reads = Some(self.reads.unwrap_or_else(Places::nothing));
        self
    }

    /// Say which packages this step installs.
    #[must_use]
    pub fn installs<Name: Into<String>>(mut self, names: impl IntoIterator<Item = Name>) -> Self {
        self.installs.extend(names.into_iter().map(Into::into));
        self
    }

    /// Say that this step downloads `wanted` and lays it as it is at `path`
    /// with `mode` ([`crate::download`]): its input `download.<name>` holds
    /// it unresolved -- the address as the module wrote it, never a month
    /// filled in, so that the plan is the same in every month -- until the
    /// engine pins it; and the one call that lays a download
    /// ([`crate::build::Build::lay`]) puts it there, which the engine names
    /// in the build's record from the plan, a component of the image's bill.
    /// A step downloads nothing it does not lay: a module that makes
    /// something else of a download lays it first. What the step writes
    /// there it still says itself ([`Step::writes`]). Wanted again under
    /// one name, the last stands.
    #[must_use]
    pub fn laying(self, wanted: Wanted, path: impl Into<String>, mode: u32) -> Self {
        self.laid_as(
            wanted,
            Laying {
                path: path.into(),
                mode,
                entry: None,
            },
        )
    }

    /// Say that this step downloads `wanted`, an archive its publisher
    /// releases a file in, and lays its file `entry` at `path` with `mode`,
    /// as [`Step::laying`] lays a download whole: the one call that lays a
    /// file of a download ([`crate::build::Build::lay_entry`]) puts it there,
    /// held to the entry's own SHA-256, and the engine names it in the
    /// build's record from the plan -- the file, not the archive, which no
    /// machine carries. A step may lay several files of one archive, each
    /// once: laid again, the last place of a file of one name stands, and
    /// another download wanted under the same name drops what was laid of
    /// the first.
    #[must_use]
    pub fn laying_entry(
        self,
        wanted: Wanted,
        entry: Entry,
        path: impl Into<String>,
        mode: u32,
    ) -> Self {
        self.laid_as(
            wanted,
            Laying {
                path: path.into(),
                mode,
                entry: Some(entry),
            },
        )
    }

    /// [`Step::laying`] and [`Step::laying_entry`]: `wanted` downloaded, and
    /// `laying` one of the places it is laid -- the download whole, or one
    /// file of it, each once.
    fn laid_as(mut self, wanted: Wanted, laying: Laying) -> Self {
        self.inputs
            .insert(crate::download::input(wanted.name), wanted.unresolved());
        let same = |download: &Download| download.wanted == wanted;
        if let Some(download) = self.downloads.iter_mut().find(|download| same(download)) {
            let file = laying.entry.map(|entry| entry.name);
            download
                .layings
                .retain(|each| each.entry.map(|entry| entry.name) != file);
            download.layings.push(laying);
        } else {
            self.downloads
                .retain(|download| download.wanted.name != wanted.name);
            self.downloads.push(Download {
                wanted,
                pin: None,
                layings: vec![laying],
            });
        }
        self
    }

    /// Where this step lays its download `name` -- as it is, where `entry`
    /// is none ([`Step::laying`]), or its file `entry`, as the step pinned
    /// it ([`Step::laying_entry`]).
    #[must_use]
    pub fn laid(&self, name: &str, entry: Option<&Entry>) -> Option<&Laying> {
        self.downloads
            .iter()
            .filter(|download| download.wanted.name == name)
            .flat_map(|download| &download.layings)
            .find(|laying| laying.entry.as_ref() == entry)
    }

    /// Pin this step's download `name` to `pin`, and its input with it: the
    /// engine's, once it resolved the download and before it keys the step.
    /// Whether the step downloads `name` at all.
    pub fn pin(&mut self, name: &str, pin: &Pin) -> bool {
        let Some(download) = self
            .downloads
            .iter_mut()
            .find(|download| download.wanted.name == name)
        else {
            return false;
        };
        download.pin = Some(pin.clone());
        self.inputs
            .insert(crate::download::input(name), pin.to_string());
        true
    }

    /// Say that this step runs a program in the sandbox, which can write
    /// anywhere. What the program reads is what [`Step::reads`] says.
    #[must_use]
    pub fn writes_anything(mut self) -> Self {
        self.writes = Some(Places::Everything);
        self
    }

    /// Say how much the programs this step runs may write (Q-308): in the
    /// image, or in an environment the build facility gives it. In place of
    /// any room it said before: what a step does last decides.
    #[must_use]
    pub fn bounded(mut self, room: Room) -> Self {
        self.room = Some(room);
        self
    }

    /// What this step reads in the image: everything, if it did not say.
    #[must_use]
    pub fn read_set(&self) -> &Places {
        self.reads.as_ref().unwrap_or(&Places::Everything)
    }

    /// What this step writes in the image: everything, if it did not say.
    #[must_use]
    pub fn write_set(&self) -> &Places {
        self.writes.as_ref().unwrap_or(&Places::Everything)
    }

    /// Record something this step reads from the tree the configuration came
    /// with.
    #[must_use]
    pub fn reading(mut self, need: Need) -> Self {
        self.needs.push(need);
        self
    }

    /// The canonical rendering the cache key is computed over.
    ///
    /// Length-prefixed rather than separated by a character, so that no value
    /// can be written to look like the end of one field and the start of
    /// another. `a=1, b=2` and `a=1\nb=2` differ as text and agree as data;
    /// two steps that agree as data must produce one key, and two that differ
    /// must never produce the same one.
    #[must_use]
    pub fn canonical(&self) -> Vec<u8> {
        let mut out = Vec::new();
        // Each half counted before it starts: both are pairs of fields, and
        // without the counts an input `b` of `file` and a file read called `b`
        // would be the same bytes in the same place.
        out.extend_from_slice(&(self.inputs.len() as u64).to_le_bytes());
        for (key, value) in &self.inputs {
            push_field(&mut out, key.as_bytes());
            push_field(&mut out, value.as_bytes());
        }
        // What the step reads is part of what it is: two steps that write the
        // same path from different sources are not one step. The contents are
        // not here -- those reach the key as auxiliary inputs, because reading
        // a file is not something a plan may do.
        // Sorted, for the same reason the inputs are a map: two steps that
        // read the same things are one step, whichever order the module
        // happened to name them in.
        let mut needs: Vec<&Need> = self.needs.iter().collect();
        needs.sort();
        out.extend_from_slice(&(needs.len() as u64).to_le_bytes());
        for need in needs {
            push_field(&mut out, need.name.as_bytes());
            // Written out rather than derived from the type's own rendering:
            // a cache key is a format, and a format that changes when somebody
            // reorders an enum is not one.
            push_field(
                &mut out,
                match need.kind {
                    Kind::File => &b"file"[..],
                    Kind::Tree { dot_files: false } => &b"tree"[..],
                    Kind::Tree { dot_files: true } => &b"tree with dot files"[..],
                },
            );
        }
        out
    }
}

/// One claim of the image a step's result answers before the build: what
/// the rules it writes do with what the claim asks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answered {
    /// The claim's identifier.
    pub claim: String,
    /// How much of what it asks is accepted: `reached`, `depends`,
    /// `partly` or `unreached`.
    pub verdict: &'static str,
    /// What became of it where it was decided: `accepted`, `dropped` or
    /// `taken by the SYN proxy`; nothing where no packet was asked.
    pub fate: &'static str,
    /// What decided it, known by what it is: a rule's text, or a policy.
    pub by: String,
    /// What that path assumed of the sets the machine fills at run time,
    /// a limit or what the packet carries.
    pub assumed: Vec<String>,
}

/// One length-prefixed field: eight bytes of length, then the bytes.
fn push_field(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
    out.extend_from_slice(bytes);
}

#[cfg(test)]
mod tests {
    use super::Step;
    use crate::module::ModuleId;

    /// The module the steps here are of.
    const FILES: ModuleId = ModuleId::new("files");

    #[test]
    fn where_a_step_was_asked_for_is_said_as_a_person_finds_it() {
        let step = Step::new(FILES, "copy /etc/motd", crate::limit::Limit::minutes(1)).declared(
            "files",
            atomos_config::error::Location {
                line: 12,
                column: 5,
            },
        );
        let declared = step.declared.expect("declared");
        assert_eq!(declared.to_string(), "`files` at line 12, column 5");
    }

    #[test]
    fn the_order_a_module_records_its_inputs_in_does_not_reach_the_key() {
        // Two steps describing the same work must render identically, or the
        // cache turns into a source of differences (§13).
        let one = Step::new(FILES, "copy /etc/motd", crate::limit::Limit::minutes(1))
            .with("to", "/etc/motd")
            .with("mode", "0644");
        let other = Step::new(FILES, "copy /etc/motd", crate::limit::Limit::minutes(1))
            .with("mode", "0644")
            .with("to", "/etc/motd");
        assert_eq!(one.canonical(), other.canonical());
    }

    #[test]
    fn a_value_cannot_be_written_to_look_like_two_fields() {
        // The reason the rendering is length-prefixed rather than separated by
        // a character. With `key=value` lines, these two would render the same
        // and cache as one another.
        let sneaky =
            Step::new(FILES, "copy", crate::limit::Limit::minutes(1)).with("to", "/a\nmode=0777");
        let plain = Step::new(FILES, "copy", crate::limit::Limit::minutes(1))
            .with("to", "/a")
            .with("mode", "0777");
        assert_ne!(sneaky.canonical(), plain.canonical());
    }

    #[test]
    fn an_input_cannot_be_written_to_look_like_something_read() {
        // Inputs and what is read are both pairs; without each half counted,
        // an input `b` of `file` rendered as reading the file `b`.
        use crate::sources::Need;
        let input = Step::new(FILES, "copy", crate::limit::Limit::minutes(1))
            .with("a", "1")
            .with("b", "file");
        let read = Step::new(FILES, "copy", crate::limit::Limit::minutes(1))
            .with("a", "1")
            .reading(Need::file("b"));
        assert_ne!(input.canonical(), read.canonical());
    }

    #[test]
    fn changing_any_input_changes_the_rendering() {
        let base =
            Step::new(FILES, "copy", crate::limit::Limit::minutes(1)).with("to", "/etc/motd");
        for changed in [
            Step::new(FILES, "copy", crate::limit::Limit::minutes(1)).with("to", "/etc/issue"),
            Step::new(FILES, "copy", crate::limit::Limit::minutes(1))
                .with("to", "/etc/motd")
                .with("mode", "0644"),
        ] {
            assert_ne!(base.canonical(), changed.canonical());
        }
    }

    #[test]
    fn the_summary_is_for_people_and_does_not_reach_the_key() {
        // Rewording a log line must not invalidate a cache. If it did, nobody
        // would improve a message.
        let one = Step::new(FILES, "copy /etc/motd", crate::limit::Limit::minutes(1))
            .with("to", "/etc/motd");
        let other = Step::new(
            FILES,
            "place the message of the day",
            crate::limit::Limit::minutes(1),
        )
        .with("to", "/etc/motd");
        assert_eq!(one.canonical(), other.canonical());
    }

    #[test]
    fn what_a_step_reads_is_part_of_what_it_is() {
        use crate::sources::Need;

        // Two steps that write the same path from different sources are not
        // one step, and a tree with dot files is not the same input as the
        // same tree without them.
        let base = Step::new(FILES, "copy", crate::limit::Limit::minutes(1)).with("to", "/srv");
        let renderings = [
            base.clone().canonical(),
            base.clone().reading(Need::file("./motd")).canonical(),
            base.clone().reading(Need::file("./issue")).canonical(),
            base.clone()
                .reading(Need::tree("./site", false))
                .canonical(),
            base.clone().reading(Need::tree("./site", true)).canonical(),
        ];

        for (index, one) in renderings.iter().enumerate() {
            for other in &renderings[index + 1..] {
                assert_ne!(one, other, "two different steps render the same");
            }
        }
    }

    #[test]
    fn the_order_a_step_names_what_it_reads_in_does_not_reach_the_key() {
        use crate::sources::Need;

        let one = Step::new(FILES, "copy", crate::limit::Limit::minutes(1))
            .reading(Need::file("./a"))
            .reading(Need::tree("./b", true));
        let other = Step::new(FILES, "copy", crate::limit::Limit::minutes(1))
            .reading(Need::tree("./b", true))
            .reading(Need::file("./a"));
        assert_eq!(one.canonical(), other.canonical());
    }

    #[test]
    fn a_download_is_an_input_unresolved_until_it_is_pinned() {
        use crate::download::{Pin, Wanted};

        let wanted = Wanted {
            name: "dbip-country-lite",
            template: "https://download.db-ip.com/free/dbip-country-lite-{month}.csv.gz",
            most: 1 << 26,
            sha256: None,
            version: None,
            purl: None,
            carried: None,
            module: None,
        };
        let planned = Step::new(
            crate::module::ModuleId::new("geo"),
            "place countries",
            crate::limit::Limit::minutes(1),
        )
        .laying(Wanted { most: 1, ..wanted }, "/srv/a", 0o600)
        .laying(wanted, "/usr/share/countries.csv.gz", 0o644);
        assert_eq!(planned.downloads.len(), 1, "wanted again, the last stands");
        assert_eq!(planned.downloads[0].wanted, wanted);
        assert_eq!(
            planned.inputs["download.dbip-country-lite"],
            wanted.unresolved()
        );
        // Pinned: the input is the pin, and the key moves with it.
        let pin = Pin {
            url: wanted.address("2026-12"),
            sha256: "b".repeat(64),
            size: 4_500_000,
        };
        let mut pinned = planned.clone();
        assert!(pinned.pin("dbip-country-lite", &pin));
        assert_eq!(pinned.downloads[0].pin.as_ref(), Some(&pin));
        assert_eq!(pinned.inputs["download.dbip-country-lite"], pin.to_string());
        assert_ne!(pinned.canonical(), planned.canonical());
        let mut other = planned.clone();
        assert!(other.pin(
            "dbip-country-lite",
            &Pin {
                url: wanted.address("2026-11"),
                ..pin.clone()
            }
        ));
        assert_ne!(pinned.canonical(), other.canonical());
        // A name the step does not download is no pin of it.
        let mut unchanged = planned.clone();
        assert!(!unchanged.pin("dbip-city-lite", &pin));
        assert_eq!(unchanged, planned);
        // Laid where it was wanted last.
        assert_eq!(
            planned
                .laid("dbip-country-lite", None)
                .map(|laying| laying.mode),
            Some(0o644)
        );
    }

    #[test]
    fn a_download_laid_as_it_is_says_where_and_stays_one_download() {
        // Requirement: a step that lays a download says where and with
        // which mode at the plan, so that the record names it whether the
        // step ran or came from the cache (REQ-SEC-281). Technique:
        // example, laid twice under its name. Oracle: the place and mode
        // given.
        use crate::download::{Laying, Wanted};

        let wanted = Wanted {
            name: "k3s",
            template: "https://example.org/v1/k3s",
            most: 1 << 20,
            sha256: None,
            version: None,
            purl: None,
            carried: None,
            module: None,
        };
        let step = Step::new(
            crate::module::ModuleId::new("k3s"),
            "run k3s",
            crate::limit::Limit::minutes(1),
        )
        .laying(wanted, "/srv/k3s", 0o600)
        .laying(wanted, "/usr/bin/k3s", 0o755);
        assert_eq!(step.downloads.len(), 1);
        assert_eq!(
            step.laid("k3s", None),
            Some(&Laying {
                path: "/usr/bin/k3s".to_owned(),
                mode: 0o755,
                entry: None,
            })
        );
        assert_eq!(step.inputs["download.k3s"], wanted.unresolved());
        assert_eq!(step.laid("cities", None), None);
    }

    #[test]
    fn a_file_of_an_archive_is_laid_where_its_step_says_each_file_once() {
        // Requirement: a step that lays a file of a downloaded archive says
        // which file, where and with which mode at the plan, so that the
        // record names the file whether the step ran or came from the cache
        // (REQ-SEC-281). Technique: partition -- two files of one archive,
        // one of them laid again, the archive laid whole beside them, an
        // entry of the same name pinned otherwise, another download under
        // the archive's name. Oracle: the places and modes given.
        use crate::download::{Entry, Laying, Wanted};

        let wanted = Wanted {
            name: "a-face",
            template: "https://example.org/v1/AFace-v1.zip",
            most: 1 << 20,
            sha256: Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            version: None,
            purl: None,
            carried: None,
            module: None,
        };
        let face = Entry {
            name: "AFace/AFace[wght].ttf",
            size: 10,
            sha256: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        };
        let licence = Entry {
            name: "LICENSE",
            size: 4,
            sha256: "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
        };
        let step = Step::new(
            crate::module::ModuleId::new("faces"),
            "lay a face",
            crate::limit::Limit::minutes(1),
        )
        .laying_entry(wanted, face, "/srv/AFace.ttf", 0o600)
        .laying_entry(wanted, licence, "/usr/share/doc/a-face/LICENSE", 0o644)
        .laying_entry(wanted, face, "/usr/share/fonts/AFace.ttf", 0o644)
        .laying(wanted, "/usr/share/a-face.zip", 0o644);
        assert_eq!(step.downloads.len(), 1, "one download, laid three ways");
        assert_eq!(step.downloads[0].layings.len(), 3);
        assert_eq!(
            step.laid("a-face", Some(&face)),
            Some(&Laying {
                path: "/usr/share/fonts/AFace.ttf".to_owned(),
                mode: 0o644,
                entry: Some(face),
            }),
            "laid again, the last place stands"
        );
        assert_eq!(
            step.laid("a-face", Some(&licence))
                .map(|laying| laying.path.as_str()),
            Some("/usr/share/doc/a-face/LICENSE")
        );
        assert_eq!(
            step.laid("a-face", None).map(|laying| laying.path.as_str()),
            Some("/usr/share/a-face.zip")
        );
        assert_eq!(step.inputs["download.a-face"], wanted.unresolved());
        // A file of that name pinned otherwise is not the file laid.
        let other = Entry { size: 11, ..face };
        assert_eq!(step.laid("a-face", Some(&other)), None);
        assert_eq!(step.laid("b-face", Some(&face)), None);
        // Another download under the archive's name: what was laid of the
        // first goes with it.
        let again = step.laying_entry(
            Wanted {
                most: 1 << 21,
                ..wanted
            },
            licence,
            "/usr/share/doc/a-face/LICENSE",
            0o644,
        );
        assert_eq!(again.downloads.len(), 1);
        assert_eq!(again.downloads[0].layings.len(), 1);
        assert_eq!(again.laid("a-face", Some(&face)), None);
    }

    #[test]
    fn recording_the_same_input_twice_keeps_the_last() {
        let step = Step::new(FILES, "copy", crate::limit::Limit::minutes(1))
            .with("to", "/a")
            .with("to", "/b");
        assert_eq!(step.inputs["to"], "/b");
        assert_eq!(step.inputs.len(), 1);
    }
}
