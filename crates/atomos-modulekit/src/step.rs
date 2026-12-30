// SPDX-License-Identifier: Apache-2.0

//! A step: one unit of work, and everything that decides whether it can be
//! taken from the cache instead of done again.
//!
//! A step is not a module. A module is a piece of code; a step is one thing
//! that code was asked to do — this file copied there, this package installed.
//! A module contributes as many steps as the configuration asks of it, and
//! each one caches on its own, so changing one file re-runs one step rather
//! than everything the module does.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use atomos_composition::{Read, Resource};
use atomos_config::error::Location;
use atomos_objects::{Name, Object};

use crate::download::{Download, Entry, Laying, Pin, Wanted};
use crate::effects::{Place, Places};
use crate::limit::Limit;
use crate::module::ModuleId;
use crate::room::Room;
use crate::sources::{Kind, Need};

/// Where the configuration asked for a step, so that a step that fails can say
/// which line to look at (§6).
///
/// Which fields of a step its key holds, and why it leaves each other out,
/// [`Step::canonical`] says in one place.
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
    /// step's own, as there is no default.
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
    /// in the configuration, never on a command line.
    pub takes_over: Vec<String>,

    /// What this step reads in the image (Q-106), or nothing declared, which
    /// is taken as everything. The order steps run in is worked out from this
    /// and [`Step::writes`], and both are checked when the step runs
    /// ([`crate::effects`]).
    pub reads: Option<Places>,

    /// What this step writes in the image -- everything, for a step that runs
    /// a program in the sandbox -- or nothing declared, taken as everything.
    pub writes: Option<Places>,

    /// Each place the module said this step writes, by name, kept beside
    /// [`Step::writes`]: a step that runs a program may write everything,
    /// and what its module named is not read from that any more. Not all
    /// such a step writes: [`Step::write_set`] says that.
    pub names: BTreeSet<Place>,

    /// How much the programs it runs in the sandbox may write (Q-308): the
    /// bound of each run's upper layer, a tmpfs the kernel holds to it.
    /// Nothing for a step that runs none -- and a program a step without
    /// one runs is refused, so that no run is without its bound. Declared
    /// by the step itself ([`Step::bounded`]); grown by the engine for what
    /// the step installs, as its limit is.
    pub room: Option<Room>,

    /// The Debian packages this step installs, by name (Q-090). Every name of
    /// every step is looked up in the archive's signed index before any step
    /// runs, so that a typo is refused together with every other one, before
    /// half a system is installed.
    pub installs: Vec<String>,

    /// What the step's work uses, as typed needs on interfaces (decision
    /// 0264; roadmap M15.65): a feature of systemd's, a library by its
    /// soname, a role a plugin plays -- never the name of what provides it,
    /// which the composition says from the providers' own declarations
    /// (`atomos_engine::needs`). Part of the key when the step has any
    /// ([`Step::canonical`]), so that a step's needs and its result never
    /// part.
    pub uses: BTreeSet<atomos_composition::Need>,

    /// The files this step downloads from a publisher that signs nothing
    /// ([`crate::download`]): each as its module wants it, and the file the
    /// engine pinned for it. Each is an input as well, `download.<name>` --
    /// the address as the module wrote it until the engine pinned it, the
    /// pin after -- written by [`Step::laying`], [`Step::laying_entry`] and
    /// [`Step::pin`].
    pub downloads: Vec<Download>,

    /// What the step's result answers, before the build, of the image's
    /// claims -- the firewall's ruleset, of who reaches what
    /// (D-20261224-1434-19): worked out while the step was made, kept for
    /// whoever shows them (`atomos diff`, the documentation's figures) so
    /// that none works them out again.
    pub answered: Vec<Answered>,

    /// What kind of action it is: a legacy step, whose module's code does
    /// the work, or a module's declared action, which only
    /// [`Step::realising`] makes (roadmap M15.79; the coordinator's ruling
    /// of 2026-12-28 on the review of block declareexecutor, finding 5).
    pub action: Action,
}

/// What kind of action a step is: the type actiongraph schedules (roadmap
/// M15.79). A type with an invariant, its kind private, so that a declared
/// action is made by [`Step::realising`] alone -- its default, and every
/// other step's, the legacy kind, which realises nothing.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Action(Doing);

/// The kinds of [`Action`]: what a step does, and who does it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
enum Doing {
    /// The module's code does the work ([`crate::module::Legacy::run`]).
    #[default]
    Legacy,
    /// A module's declared action (decision 0275 point 6): its resources in
    /// their order, each realised by its kind's realiser
    /// ([`atomos_composition::realisers::Realisers`]) rather than by the
    /// module's code, which only declared them -- part of the key, as the
    /// declaration's value is what the action is -- and the lock's pins of
    /// the downloads they read, by name, each an input `download.<name>` as
    /// a legacy download's is.
    Declared {
        /// The resources, in order.
        realises: Vec<Resource>,
        /// The lock's pins of the downloads they read.
        pinned: BTreeMap<String, Pin>,
    },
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
            names: BTreeSet::new(),
            room: None,
            installs: Vec::new(),
            uses: BTreeSet::new(),
            downloads: Vec::new(),
            answered: Vec::new(),
            action: Action(Doing::Legacy),
        }
    }

    /// The declared action of `module` that realises `resources`, in the
    /// resources' order (decision 0275 points 3 and 6; roadmap M15.79): what
    /// it reads and writes in the image is the union of its resources'
    /// footprints, derived and never written by hand -- each path claimed a
    /// write, a directory claimed whole a write of all below it, each path,
    /// listing or absence read a read, an account's or a group's resolved
    /// identifiers a read of the four accounts' databases, which their one
    /// reader reads whole and whose owner writes them -- and each project's
    /// file it
    /// reads one of its needs. It only writes files, so the order puts it
    /// after every step that runs a program (decision 0022).
    #[must_use]
    pub fn realising(module: ModuleId, resources: Vec<Resource>) -> Self {
        let mut step = Self::new(
            module,
            format!(
                "Realise the {} resource(s) {module} declares",
                resources.len()
            ),
            Limit::minutes(1),
        )
        .reads_nothing();
        step.writes = Some(Places::nothing());
        for resource in &resources {
            let footprint = resource.footprint();
            for claim in &footprint.claims {
                step = step.claiming(claim.object());
            }
            for read in &footprint.reads {
                step = step.reading_resource(read);
            }
        }
        step.action = Action(Doing::Declared {
            realises: resources,
            pinned: BTreeMap::new(),
        });
        step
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
        self.names.insert(place.clone());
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

    /// Say that this step's work uses each of `needs` ([`Step::uses`]).
    #[must_use]
    pub fn using(mut self, needs: impl IntoIterator<Item = atomos_composition::Need>) -> Self {
        self.uses.extend(needs);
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
    /// engine's, once it resolved the download and before it keys the step;
    /// for a declared action, a download its resources read
    /// ([`Step::downloads_read`]), wherever it is declared. Whether the step
    /// downloads or reads `name` at all.
    pub fn pin(&mut self, name: &str, pin: &Pin) -> bool {
        if let Some(download) = self
            .downloads
            .iter_mut()
            .find(|download| download.wanted.name == name)
        {
            download.pin = Some(pin.clone());
        } else if self.downloads_read().contains(name)
            && let Doing::Declared { pinned, .. } = &mut self.action.0
        {
            pinned.insert(name.to_owned(), pin.clone());
        } else {
            return false;
        }
        self.inputs
            .insert(crate::download::input(name), pin.to_string());
        true
    }

    /// The same declared action, writing what claiming `object` writes in
    /// the image: a path's entry, or a directory's whole subtree; any other
    /// object is no place in the tree (a unit's file is claimed as its
    /// path beside it).
    fn claiming(self, object: &Object) -> Self {
        match object {
            Object::Path(path) => self.writes(Place::path(path.text())),
            Object::Subtree(path) => self.writes(Place::under(path.text())),
            _ => self,
        }
    }

    /// The same declared action, reading what a resource's `read` reads:
    /// a path, a listing's directory or an absence in the image; the
    /// accounts' databases for an account's or a group's identifiers; a
    /// project's file as a need; the whole tree for a program's read; and
    /// nothing in the image for a pin, an aggregate's contributions, a
    /// closure or the build's date, which reach its key otherwise.
    fn reading_resource(mut self, read: &Read) -> Self {
        match read {
            Read::Path(path) | Read::Absence(path) => self.reads(Place::path(path.text())),
            Read::Listing(path) => self.reads(Place::under(path.text())),
            // The four databases, as their one reader reads them whole
            // (`Rootfs::accounts`).
            Read::Object(
                Object::Account(_) | Object::Uid(_) | Object::Group(_) | Object::Gid(_),
            ) => atomos_accounts::tables::FILES
                .iter()
                .fold(self, |step, file| step.reads(Place::path(file))),
            Read::Project(path) => self.reading(Need::file(path.text())),
            Read::Tree => {
                self.reads = Some(Places::Everything);
                self
            }
            Read::Object(_)
            | Read::Contributions(_)
            | Read::Pin(_)
            | Read::Closure(_)
            | Read::SourceDate => self,
        }
    }

    /// The same step, reading the account `name`'s identifiers in the
    /// image: what a legacy step that names an account by its number
    /// reads, the same place a declared action's read of it is
    /// ([`Read::Object`]) -- so that it comes after the accounts' composer
    /// that gives them, and no step names the account databases by hand.
    #[must_use]
    pub fn reading_account(self, name: &Name) -> Self {
        self.reading_resource(&Read::Object(Object::Account(name.clone())))
    }

    /// The same step, reading the group `name`'s identifier in the image
    /// ([`Step::reading_account`]'s, for a group).
    #[must_use]
    pub fn reading_group(self, name: &Name) -> Self {
        self.reading_resource(&Read::Object(Object::Group(name.clone())))
    }

    /// The resources it realises, where it is a module's declared action,
    /// in their order; none for a legacy step.
    #[must_use]
    pub fn realises(&self) -> &[Resource] {
        match &self.action.0 {
            Doing::Legacy => &[],
            Doing::Declared { realises, .. } => realises,
        }
    }

    /// The lock's pin of the download `name` its resources read, once the
    /// engine pinned it: none for a legacy step, whose downloads are
    /// [`Step::downloads`].
    #[must_use]
    pub fn pinned(&self, name: &str) -> Option<&Pin> {
        match &self.action.0 {
            Doing::Legacy => None,
            Doing::Declared { pinned, .. } => pinned.get(name),
        }
    }

    /// Whether it is a module's declared action, which the engine realises
    /// rather than the module's code.
    #[must_use]
    pub fn is_declared(&self) -> bool {
        matches!(self.action.0, Doing::Declared { .. })
    }

    /// The downloads [`Step::realises`] reads by name -- each download it
    /// declares, each file of a download's bytes -- each once: what the
    /// lock's pins are pinned for in it ([`Step::pin`]).
    #[must_use]
    pub fn downloads_read(&self) -> BTreeSet<String> {
        self.realises()
            .iter()
            .flat_map(|resource| resource.footprint().reads)
            .filter_map(|read| match read {
                Read::Pin(name) => Some(name.text().to_owned()),
                _ => None,
            })
            .collect()
    }

    /// The files [`Step::realises`] makes of a download's bytes, each with
    /// the download's name, in the resources' order: each laid at its path
    /// by the file's realiser; none for a legacy step.
    pub fn realised_files(
        &self,
    ) -> impl Iterator<Item = (&str, &atomos_composition::resource::File)> {
        self.realises()
            .iter()
            .filter_map(|resource| match resource {
                Resource::File(
                    file @ atomos_composition::resource::File {
                        content: atomos_composition::resource::Content::Download(download),
                        ..
                    },
                ) => Some((download.text(), file)),
                _ => None,
            })
    }

    /// The downloads [`Step::realises`] declares, in the resources' order.
    pub fn realised_downloads(
        &self,
    ) -> impl Iterator<Item = &atomos_composition::resource::Download> {
        self.realises()
            .iter()
            .filter_map(|resource| match resource {
                Resource::Download(download) => Some(download),
                _ => None,
            })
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

    /// The canonical rendering the cache key is computed over: everything
    /// of the step that decides its result.
    ///
    /// Length-prefixed rather than separated by a character, so that no value
    /// can be written to look like the end of one field and the start of
    /// another. `a=1, b=2` and `a=1\nb=2` differ as text and agree as data;
    /// two steps that agree as data must produce one key, and two that differ
    /// must never produce the same one.
    #[must_use]
    pub fn canonical(&self) -> Vec<u8> {
        // Every field named, none left to `..`: a field added to a step does
        // not compile here until it is rendered below or bound to `_` in
        // this list, with why it decides nothing the step produces.
        let Self {
            // Keyed apart, beside its epoch (`atomos_engine::keys::derive`).
            module: _,
            // For people: rewording a log line costs no cache (REQ-BUILD-121).
            summary: _,
            // How long work may take does not decide what it produces.
            limit: _,
            inputs,
            needs,
            // The same work asked for from another line is the same work.
            declared: _,
            takes_over,
            // What it reads and writes in the image: declarations the plan
            // orders the steps by -- and the order is in the parent key --
            // which decide no byte of the result. A step that runs is held
            // to them; a layer served from the cache is held to one writer
            // per file alone, so the key relies on the module deriving them
            // from what the key holds: a convention (M15.158).
            reads: _,
            writes: _,
            names: _,
            // How much work may write does not decide what it produces.
            room: _,
            installs,
            // Rendered after what the step takes over, when it has any.
            uses,
            // Each is the input `download.<name>`, which its setters write
            // with it ([`Step::laying`], [`Step::laying_entry`],
            // [`Step::pin`]).
            downloads: _,
            // The inputs decide them.
            answered: _,
            // Rendered after the halves below: what a declared action
            // realises; a legacy step's adds nothing.
            action,
        } = self;
        let mut out = Vec::new();
        // Each half counted before it starts: the first two are pairs of
        // fields, and without the counts an input `b` of `file` and a file
        // read called `b` would be the same bytes in the same place.
        out.extend_from_slice(&(inputs.len() as u64).to_le_bytes());
        for (key, value) in inputs {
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
        let mut needs: Vec<&Need> = needs.iter().collect();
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
        // What the step installs: its run installs exactly the names it
        // declares (`atomos_modules::apt::Request::declared`), so two steps
        // alike but for a package are two results. And the paths it takes
        // over: a write allowed is not a write refused. Each half after a
        // word of its own and counted, so that no half's bytes are another
        // half's, whichever halves a step has; sorted and each name once,
        // for the reason the inputs are a map.
        push_names(&mut out, b"installs", installs);
        push_names(&mut out, b"takes over", takes_over);
        // What the step's work uses, as typed needs, each by its node's text
        // (`interface:feature:systemd:tpm`). No part of the engine reads
        // them yet, so a step without any keys as it did before; a step
        // with some writes them, after a word of their own, so that the run
        // that first reads them is never served a layer built without them.
        if !uses.is_empty() {
            let uses: Vec<String> = uses.iter().map(atomos_composition::Need::text).collect();
            push_names(&mut out, b"uses", &uses);
        }
        // A declared action's resources, each by its canonical term and
        // its kind's realiser's epoch: the declaration's value is what the
        // action is, and the realiser's code what makes it (decision 0275
        // point 7), so a change to one kind's realiser re-keys the actions
        // that realise that kind and no other. A kind no realiser makes
        // has an empty field; the plan refuses it before it keys anything.
        // A legacy step has none. The half opens with a word of its own,
        // as the two before it do, so no legacy step's bytes are a
        // declared action's. Its pins are inputs (`Step::pin`).
        if let Doing::Declared {
            realises,
            pinned: _,
        } = &action.0
        {
            push_field(&mut out, b"realises");
            out.extend_from_slice(&(realises.len() as u64).to_le_bytes());
            for resource in realises {
                push_field(&mut out, resource.canonical().as_bytes());
                push_field(
                    &mut out,
                    atomos_composition::realisers::epoch(resource.kind())
                        .as_ref()
                        .map_or(&[][..], |epoch| &epoch[..]),
                );
            }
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

/// One half of names: its word, their count, then each name, sorted and
/// each once.
fn push_names(out: &mut Vec<u8>, word: &[u8], names: &[String]) {
    let names: BTreeSet<&str> = names.iter().map(String::as_str).collect();
    push_field(out, word);
    out.extend_from_slice(&(names.len() as u64).to_le_bytes());
    for name in names {
        push_field(out, name.as_bytes());
    }
}

#[cfg(test)]
mod tests {
    use proptest::strategy::Strategy as _;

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
            git: None,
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
            git: None,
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
            git: None,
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

    /// A name a property draws for a package or a path taken over: few,
    /// so that two draws meet often, and among them the words that open
    /// the two halves, so that a name cannot pass for a half's start.
    fn any_name() -> impl proptest::strategy::Strategy<Value = String> {
        proptest::sample::select(&["procps", "apparmor", "/etc/motd", "installs", "takes over"][..])
            .prop_map(str::to_owned)
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-MODULE-252. Technique: property. Oracle: relation.
        #[test]
        fn two_steps_render_alike_exactly_when_they_install_and_take_over_the_same(
            one in (
                proptest::collection::vec(any_name(), 0..4),
                proptest::collection::vec(any_name(), 0..4),
            ),
            other in (
                proptest::collection::vec(any_name(), 0..4),
                proptest::collection::vec(any_name(), 0..4),
            ),
        ) {
            // Property; oracle: what the cache key needs of a step -- two
            // steps alike in everything else render alike exactly when they
            // install the same packages and take over the same paths, in
            // whatever order and however often a module named them, and a
            // name in one half never passes for the same name in the other.
            use std::collections::BTreeSet;
            let step = |(installs, takes_over): &(Vec<String>, Vec<String>)| {
                takes_over.iter().fold(
                    Step::new(FILES, "copy", crate::limit::Limit::minutes(1))
                        .with("to", "/etc/motd")
                        .installs(installs.iter().cloned()),
                    |step, path| step.taking_over(path.clone()),
                )
            };
            let set = |names: &[String]| names.iter().cloned().collect::<BTreeSet<_>>();
            let alike = set(&one.0) == set(&other.0) && set(&one.1) == set(&other.1);
            proptest::prop_assert_eq!(step(&one).canonical() == step(&other).canonical(), alike);
        }
    }

    #[test]
    fn recording_the_same_input_twice_keeps_the_last() {
        let step = Step::new(FILES, "copy", crate::limit::Limit::minutes(1))
            .with("to", "/a")
            .with("to", "/b");
        assert_eq!(step.inputs["to"], "/b");
        assert_eq!(step.inputs.len(), 1);
    }

    /// A resource of the vocabulary, from its canonical term.
    fn resource(term: &str) -> atomos_composition::Resource {
        atomos_composition::Resource::read(term)
            .unwrap_or_else(|error| panic!("{term}: {}", atomos_error::said(&error)))
    }

    /// Verifies: REQ-RESOURCE-39. Technique: partition over what a
    /// resource claims and reads -- a path, a directory whole, an account's
    /// and a group's identifiers, a project's file, a pin, the whole tree.
    /// Oracle: decision 0275 point 3 ("a footprint is never written by hand
    /// again: the step's reads and writes are the union of its
    /// resources'"): a declared action's places and needs are its
    /// resources' footprints, and nothing else.
    #[test]
    fn a_declared_action_reads_and_writes_what_its_resources_footprints_say() {
        use crate::effects::{Place, Places};
        let step = Step::realising(
            FILES,
            vec![
                resource("(file /etc/motd (lines (\"hello \" (uid kea))) 0644 (owner kea adm) no)"),
                resource("(directory /srv/www 0755 (owner root root) yes)"),
                resource("(file /etc/issue (project files/issue) 0644 (owner root root) no)"),
                resource("(download fonts https://example.org/fonts.tar unreviewed)"),
            ],
        );
        assert_eq!(step.summary, "Realise the 4 resource(s) files declares");
        assert_eq!(
            step.write_set(),
            &Places::nothing()
                .and(Place::path("/etc/motd"))
                .and(Place::under("/srv/www"))
                .and(Place::path("/etc/issue"))
        );
        assert_eq!(
            step.read_set(),
            &Places::nothing()
                .and(Place::path("/etc/passwd"))
                .and(Place::path("/etc/group"))
                .and(Place::path("/etc/shadow"))
                .and(Place::path("/etc/gshadow"))
        );
        assert_eq!(step.needs, [crate::sources::Need::file("files/issue")]);
        assert_eq!(
            step.realised_downloads()
                .map(|download| (download.name.text(), download.url.text()))
                .collect::<Vec<_>>(),
            [("fonts", "https://example.org/fonts.tar")]
        );
        let command = Step::realising(
            FILES,
            vec![resource(
                "(command /usr/sbin/update-ca-certificates (--fresh) ((LANG C.UTF-8)) () \
                 ((path /etc/ssl/certs/ca-certificates.crt) (subtree /etc/ssl/certs/java)) \
                 (grants () (certs/ca.pem) no (60) ()) ((path /etc/ca-certificates.conf)))",
            )],
        );
        assert_eq!(command.read_set(), &Places::Everything);
    }

    /// Verifies: REQ-RESOURCE-39. Technique: state-transition -- a declared
    /// action unpinned, pinned, and pinned to another file. Oracle: decision
    /// 0275 point 7 (the key is the content of what an action reads, its
    /// declaration's value among it) and the lock's pins (Q-307): the pin
    /// and every resource reach the canonical text, a download a file of
    /// the action reads is pinned wherever it is declared, and a legacy
    /// step's text is as it was. (The order of the resources reaches the
    /// text too; `Finished` hands them in one canonical order.)
    #[test]
    fn a_declared_action_s_resources_and_pins_reach_its_key() {
        use crate::download::Pin;
        let resources = vec![
            resource("(download fonts https://example.org/fonts.tar unreviewed)"),
            resource("(directory /srv/www 0755 (owner root root) yes)"),
        ];
        let unpinned = Step::realising(FILES, resources.clone());
        let mut pinned = unpinned.clone();
        let pin = Pin {
            url: "https://example.org/fonts.tar".to_owned(),
            sha256: "a".repeat(64),
            size: 9,
        };
        assert!(pinned.pin("fonts", &pin));
        assert!(!pinned.pin("other", &pin), "a download it names not");
        let mut reading = Step::realising(
            FILES,
            vec![
                resource("(file /srv/face (download faces) 0644 (owner root root) no)"),
                resource("(directory /srv/www 0755 (owner kea adm) yes)"),
            ],
        );
        assert_eq!(
            reading.downloads_read(),
            std::collections::BTreeSet::from(["faces".to_owned()])
        );
        assert_eq!(reading.realised_downloads().count(), 0);
        assert!(
            reading.pin("faces", &pin),
            "a download another action declares"
        );
        assert_eq!(reading.pinned("faces"), Some(&pin));
        assert_eq!(pinned.pinned("fonts"), Some(&pin));
        assert_ne!(pinned.canonical(), unpinned.canonical());
        let mut repinned = unpinned.clone();
        assert!(repinned.pin(
            "fonts",
            &Pin {
                size: 10,
                ..pin.clone()
            }
        ));
        assert_ne!(pinned.canonical(), repinned.canonical());
        let fewer = Step::realising(FILES, resources[..1].to_vec());
        assert_ne!(fewer.canonical(), unpinned.canonical());
        // Each resource's realiser's epoch follows its term: the code that
        // makes it is in the key, and a kind no realiser makes has none.
        let directory = resource("(directory /srv/www 0755 (owner root root) yes)");
        let epoch = atomos_composition::realisers::epoch(directory.kind())
            .unwrap_or_else(|| panic!("the directory's realiser has an epoch"));
        let mut field = directory.canonical().into_bytes();
        field.extend_from_slice(&32_u64.to_le_bytes());
        field.extend_from_slice(&epoch);
        let text = Step::realising(FILES, vec![directory]).canonical();
        assert!(text.windows(field.len()).any(|window| window == field));
        let critical = resource("(boot-critical nftables.service)");
        let mut unmade = critical.canonical().into_bytes();
        unmade.extend_from_slice(&0_u64.to_le_bytes());
        assert!(
            Step::realising(FILES, vec![critical])
                .canonical()
                .ends_with(&unmade)
        );
        let legacy = Step::new(FILES, "copy", crate::limit::Limit::minutes(1));
        assert!(!legacy.is_declared() && unpinned.is_declared());
        assert_eq!(legacy.realises(), [], "a legacy step realises nothing");
        assert_eq!(legacy.pinned("fonts"), None);
        let mut unread = legacy.clone();
        assert!(
            !unread.pin("fonts", &pin),
            "a legacy step reads no declared download"
        );
        // A field is eight bytes of length and its bytes; a count is eight.
        let word = |word: &str| 8 + word.len();
        assert_eq!(
            Step::realising(FILES, Vec::new()).canonical().len(),
            legacy.canonical().len() + word("realises") + 8,
            "a declared action's half opens with its word and counts its resources, none \
             included"
        );
        assert_eq!(
            legacy.canonical().len(),
            8 + 8 + word("installs") + 8 + word("takes over") + 8,
            "two counts, of no input and no need, and the two named halves, empty"
        );
    }

    /// Verifies: REQ-RESOURCE-39. Technique: exhaustive over the kinds of
    /// read and of claimed object a footprint can hold. Oracle: decision
    /// 0275 point 3 and decision 0022 (what a step reads and writes in the
    /// image orders it): each read and claim is the place in the image it
    /// names, or none.
    #[test]
    fn every_read_and_claim_of_a_footprint_is_its_place_in_the_image() {
        use atomos_composition::Read;
        use atomos_objects::{
            Aggregate, Name, NormalPath, Object, PackageName, ProjectPath, SysctlKey,
        };

        use crate::effects::{Place, Places};
        let path = NormalPath::read("/srv/www")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let name =
            Name::read("kea").unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let empty = || Step::new(FILES, "realise", crate::limit::Limit::minutes(1)).reads_nothing();
        let read = |read: Read| {
            let step = empty().reading_resource(&read);
            (step.read_set().clone(), step.needs)
        };
        let at = |place: Place| (Places::nothing().and(place), Vec::new());
        assert_eq!(read(Read::Path(path.clone())), at(Place::path("/srv/www")));
        assert_eq!(
            read(Read::Absence(path.clone())),
            at(Place::path("/srv/www"))
        );
        assert_eq!(
            read(Read::Listing(path.clone())),
            at(Place::under("/srv/www"))
        );
        let databases = (
            Places::nothing()
                .and(Place::path("/etc/passwd"))
                .and(Place::path("/etc/group"))
                .and(Place::path("/etc/shadow"))
                .and(Place::path("/etc/gshadow")),
            Vec::new(),
        );
        for object in [
            Object::Account(name.clone()),
            Object::Uid(100),
            Object::Group(name.clone()),
            Object::Gid(101),
        ] {
            assert_eq!(read(Read::Object(object)), databases);
        }
        assert_eq!(
            read(Read::Project(ProjectPath::read("files/a").unwrap_or_else(
                |error| panic!("{}", atomos_error::said(&error))
            ))),
            (
                Places::nothing(),
                vec![crate::sources::Need::file("files/a")]
            )
        );
        assert_eq!(read(Read::Tree), (Places::Everything, Vec::new()));
        for nothing in [
            Read::Object(Object::Sysctl(
                SysctlKey::read("net.ipv4.ip_forward")
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
            )),
            Read::Contributions(Aggregate::Accounts),
            Read::Pin(name.clone()),
            Read::Closure(
                PackageName::read("zfs")
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
            ),
            Read::SourceDate,
        ] {
            assert_eq!(
                read(nothing.clone()),
                (Places::nothing(), Vec::new()),
                "{nothing:?}"
            );
        }
        let claim = |object: Object| {
            let mut step = empty();
            step.writes = Some(Places::nothing());
            step.claiming(&object).write_set().clone()
        };
        assert_eq!(
            claim(Object::Path(path.clone())),
            Places::nothing().and(Place::path("/srv/www"))
        );
        assert_eq!(
            claim(Object::Subtree(path)),
            Places::nothing().and(Place::under("/srv/www"))
        );
        assert_eq!(claim(Object::Account(name)), Places::nothing());
    }

    #[test]
    fn a_step_s_needs_reach_its_key_once_it_has_any() {
        use atomos_composition::Need;

        // Partition: no need, one, another one, both. Oracle: the word that
        // opens the needs' half, which a step without any never writes.
        let mut word = Vec::new();
        super::push_field(&mut word, b"uses");
        let half = |rendering: &[u8]| rendering.windows(word.len()).any(|bytes| bytes == word);
        let base = Step::new(FILES, "copy", crate::limit::Limit::minutes(1)).with("to", "/srv");
        assert!(
            !half(&base.canonical()),
            "a step without needs writes their half"
        );

        let renderings = [
            base.canonical(),
            base.clone()
                .using([Need::feature("systemd", "tpm")])
                .canonical(),
            base.clone()
                .using([Need::soname("libgcrypt.so.20")])
                .canonical(),
            base.clone()
                .using([
                    Need::soname("libgcrypt.so.20"),
                    Need::feature("systemd", "tpm"),
                ])
                .canonical(),
        ];
        for rendering in &renderings[1..] {
            assert!(half(rendering), "a step's needs are not in its key");
        }
        for (index, one) in renderings.iter().enumerate() {
            for other in &renderings[index + 1..] {
                assert_ne!(one, other, "two steps of other needs render the same");
            }
        }
    }
}
