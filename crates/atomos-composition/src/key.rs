// SPDX-License-Identifier: Apache-2.0

//! The content key of a resource's realisation (decision 0275 point 7;
//! roadmap M15.78; the primitivesplan study §4.2): the name its result is
//! known by, made of the content of what makes it and of nothing else.
//!
//! - **A computed resource** ([`resource`]) is keyed by its realiser's
//!   epoch ([`crate::realisers::epoch`]) -- never the declaring module's,
//!   whose code decides only the declaration, whose value is in the key --
//!   the facts the modules that declared it read beside their blocks
//!   ([`FactsRead`]: a generated public half, a project file's digest, a
//!   pin, a package's identity; roadmap M15.77's amendment of
//!   2026-12-26), its canonical parameters ([`Resource::canonical`]) and
//!   the content of exactly the reads its footprint declares, each asked
//!   through the same [`View`] its realiser reads through: an account's
//!   identifiers, a path's digest, a directory's names, an absence, a
//!   project file's digest, a download's pin, the build's
//!   `SOURCE_DATE_EPOCH`, and an aggregate's contributions with the
//!   identifiers of every account and group they are at, which the
//!   aggregate's owner resolves ([`crate::Resolved`]: the one set its
//!   reads are held to by [`crate::footprint::Footprint::covers`]). The
//!   contributions are keyed in the order the view gives them -- the
//!   catalogue's -- and not sorted, until the aggregates' realisers
//!   (roadmap M3.141) rule whether what they compose is the same in any
//!   order: kept, the order costs a miss where a contribution moves;
//!   sorted, it would be a wrong hit for an owner that composes in order.
//!   An answer outside the footprint is no part of the key, and the
//!   realisers' registry refuses a realisation that read one
//!   ([`crate::realisers::Realisers::realise`]), so a key never misses
//!   what its result was made of.
//! - **A command** ([`command`]) is keyed by the epochs of the code that
//!   runs it -- its realiser's and the sandbox's ([`Program`]) -- its
//!   canonical parameters, the content digest of the whole tree before it
//!   (`atomos_tree_digest`, roadmap M15.77), whose reads the declared ones
//!   are, the project files it is granted, the pins it reads, the version
//!   of every secret it is granted, and `SOURCE_DATE_EPOCH`. Its key
//!   carries no taint yet: a command granted a secret is tainted (the
//!   primitivesplan study §2.6), its result never to leave the project, and
//!   that mark is the command sandbox's to set (roadmap M15.93), before
//!   any result is shared by its key (M15.78's second part).
//! - **An install layer** ([`layer`]) is keyed by the epochs of the code
//!   that installs -- the package realiser's and the sandbox's -- every
//!   package it installs with its version and its archive's SHA-256
//!   (roadmap M15.53), `SOURCE_DATE_EPOCH` and the output digest of the
//!   layer before it.
//! - **A generator** ([`generator`]) -- `ldconfig`, `update-ca-certificates`
//!   -- is keyed by its realiser's epoch, the digest of its hermetic view
//!   -- the content digest of the input paths it declares and its
//!   program's whole package closure -- and `SOURCE_DATE_EPOCH`.
//! - **The accounts' composer** ([`composer`]) is keyed by its realiser's
//!   epoch, the contributions in the order it composes them, Debian's
//!   fixed table -- base-passwd's identity --, the lock list's identifiers
//!   and `SOURCE_DATE_EPOCH`, whose dates shadow writes.
//! - **A download** has no key: it is kept by the SHA-256 its pin names,
//!   which is its content.
//! - **Generated key material** has no key of its own (decision 0013):
//!   the build makes it before it plans, outside every cache, and its
//!   private half reaches no module, no resource and no read. A module is
//!   handed the public half alone, which enters the key of what it
//!   declares as a fact it read, so material made afresh keys afresh, and
//!   nothing realised for one key is served for another.
//!
//! Every part is a field of one framed SHA-256 (decision 0007), each read
//! by its canonical term before its answer, so that two different sets of
//! answers never feed one stream. What follows a result is keyed by its
//! output's digest, never by this key (early cutoff, the output index of
//! roadmap M15.78's second part).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use atomos_cryptography::digest::{Framed, SHA256, content};
use atomos_objects::{Name, Object, PackageName};

use crate::declaration::Resource;
use crate::footprint::{Place, Read, Resolved};
use crate::node::ResourceKind;
use crate::realise::{Instance, View};
use crate::resource::Command;
use crate::term;

/// The content key of a realisation: the framed SHA-256 of what makes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Key([u8; SHA256]);

impl Key {
    /// Its bytes.
    #[must_use]
    pub fn bytes(&self) -> &[u8; SHA256] {
        &self.0
    }
}

impl fmt::Display for Key {
    /// In lower-case hexadecimal, as a name is printed and pasted.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&atomos_hexadecimal::encode(self.0))
    }
}

/// The facts the modules that declared a resource read beside their
/// blocks (`atomos_modulekit::declare::Facts::values`): each by its words,
/// with its value, or none where the build holds none.
pub type FactsRead = BTreeMap<String, Option<Vec<u8>>>;

/// Why a resource has no content key.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unkeyed {
    /// No realiser makes the kind yet, so it has no realiser's epoch.
    #[error("no realiser makes a resource of the kind {}, so it has no epoch", .0.word())]
    Unrealised(ResourceKind),
    /// A kind no computed realiser makes: a command is keyed by
    /// [`command`], and a download is kept by its pin.
    #[error("a resource of the kind {} is realised {}, not computed", kind.word(), place.word())]
    NotComputed {
        /// Its kind.
        kind: ResourceKind,
        /// Where it is realised.
        place: Place,
    },
    /// A read no answer of a view is, whose content therefore cannot be in
    /// a key: the closure of a recipe's output, which a recipe's own key
    /// holds (`atomos_recipe::key`).
    #[error("what {} reads is no answer a key can hold", term::text(read))]
    Unanswered {
        /// The read.
        read: Read,
    },
    /// A secret a command is granted with no version to key it by.
    #[error("the command is granted the secret {0}, and no version of it is known")]
    Unversioned(Name),
    /// A set of one kind holding a resource of another, which its kind's
    /// realiser does not make.
    #[error(
        "a resource of the kind {} is no resource of the kind {}, the set's",
        found.word(),
        kind.word()
    )]
    Mixed {
        /// The set's kind.
        kind: ResourceKind,
        /// The kind of the resource of another, said in place of the
        /// resource, whose parameters may hold a secret (C-SECRET-1).
        found: ResourceKind,
    },
}

/// The content key of `resource`, a kind realised by computation: its
/// realiser's epoch, the `facts` its declaring modules read, its canonical
/// parameters and the answer of `view` to each read its footprint
/// declares.
///
/// # Errors
///
/// [`Unkeyed::NotComputed`] for a command or a download, and
/// [`Unkeyed::Unrealised`] for a kind no realiser makes yet.
pub fn resource(
    resource: &Resource,
    facts: &FactsRead,
    view: &mut dyn View,
) -> Result<Key, Unkeyed> {
    by_epoch(resource, crate::realisers::epoch, facts, view)
}

/// [`resource`]'s key, its realiser's epoch the one `epoch` gives its kind.
fn by_epoch(
    resource: &Resource,
    epoch: fn(ResourceKind) -> Option<[u8; SHA256]>,
    facts: &FactsRead,
    view: &mut dyn View,
) -> Result<Key, Unkeyed> {
    let kind = resource.kind();
    let place = resource.place();
    if place != Place::Computed {
        return Err(Unkeyed::NotComputed { kind, place });
    }
    let epoch = epoch(kind).ok_or(Unkeyed::Unrealised(kind))?;
    keyed(resource, &epoch, facts, view)
}

/// [`resource`]'s key, with the realiser's epoch `epoch`.
fn keyed(
    resource: &Resource,
    epoch: &[u8; SHA256],
    facts: &FactsRead,
    view: &mut dyn View,
) -> Result<Key, Unkeyed> {
    let mut key = Framed::new("atomos resource");
    key.field(epoch).field(&(facts.len() as u64).to_le_bytes());
    for (fact, value) in facts {
        key.field(fact.as_bytes());
        optional(&mut key, value.as_deref());
    }
    key.field(resource.canonical().as_bytes());
    for read in &resource.footprint().reads {
        answered(&mut key, read, view)?;
    }
    Ok(Key(key.finish()))
}

/// The content key of a set: every resource of `kind` `instance` declares,
/// `members`, realised together (decision 0275, amended 2026-12-28;
/// [`crate::realisers::SetRealiser`]) -- the kind, its realiser's epoch,
/// the instance, whose name and reason its files carry, and the keys of
/// its members ([`resource`]), sorted and each once. So neither the order
/// the members were declared in nor another kind's epoch moves it, and a
/// change to any member does.
///
/// # Errors
///
/// [`Unkeyed::Mixed`] for a member of another kind,
/// [`Unkeyed::Unrealised`] for a kind no realiser makes yet, and why a
/// member has no key.
pub fn set(
    instance: &Instance,
    kind: ResourceKind,
    members: &[Resource],
    facts: &FactsRead,
    view: &mut dyn View,
) -> Result<Key, Unkeyed> {
    set_by_epoch(
        instance,
        kind,
        crate::realisers::epoch,
        members,
        facts,
        view,
    )
}

/// [`set`]'s key, each realiser's epoch the one `epoch` gives its kind.
fn set_by_epoch(
    instance: &Instance,
    kind: ResourceKind,
    epoch: fn(ResourceKind) -> Option<[u8; SHA256]>,
    members: &[Resource],
    facts: &FactsRead,
    view: &mut dyn View,
) -> Result<Key, Unkeyed> {
    if let Some(other) = members.iter().find(|member| member.kind() != kind) {
        return Err(Unkeyed::Mixed {
            kind,
            found: other.kind(),
        });
    }
    let realiser = epoch(kind).ok_or(Unkeyed::Unrealised(kind))?;
    let keys = members
        .iter()
        .map(|member| by_epoch(member, epoch, facts, view))
        .collect::<Result<BTreeSet<Key>, Unkeyed>>()?;
    let mut key = Framed::new("atomos set");
    key.field(kind.word().as_bytes())
        .field(&realiser)
        .field(instance.name.text().as_bytes())
        .field(instance.reason.text().as_bytes())
        .field(&(keys.len() as u64).to_le_bytes());
    for member in &keys {
        key.field(member.bytes());
    }
    Ok(Key(key.finish()))
}

/// The epochs of the code that runs a command: its realiser's, which lays
/// what it is given and lifts what it wrote, and the sandbox's, which
/// confines it (decision 0275 point 7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Program {
    /// The command's realiser's epoch.
    pub realiser: [u8; SHA256],
    /// The sandbox's epoch.
    pub sandbox: [u8; SHA256],
}

/// The content key of `command` run by `program` over the tree whose
/// content digest is `tree`: what it declares it reads of the tree is in
/// that digest, and the rest -- the project files it is granted, the
/// pins it reads, `SOURCE_DATE_EPOCH` -- is asked of `view`; each secret
/// it is granted is keyed by its version in `secrets`, never by its bytes.
///
/// # Errors
///
/// [`Unkeyed::Unversioned`] for a granted secret `secrets` has no version
/// of, and [`Unkeyed::Unanswered`] for a read no view answers.
pub fn command(
    command: &Command,
    program: &Program,
    tree: &[u8; SHA256],
    secrets: &BTreeMap<Name, Vec<u8>>,
    view: &mut dyn View,
) -> Result<Key, Unkeyed> {
    let resource = Resource::Command(command.clone());
    let mut key = Framed::new("atomos command");
    key.field(&program.realiser)
        .field(&program.sandbox)
        .field(resource.canonical().as_bytes());
    for read in &resource.footprint().reads {
        match read {
            Read::Tree => {
                key.field(term::text(read).as_bytes()).field(tree);
            }
            // Read in the tree, whose digest holds them.
            Read::Path(_)
            | Read::Listing(_)
            | Read::Absence(_)
            | Read::Object(_)
            | Read::Contributions(_) => {}
            Read::Project(_) | Read::Pin(_) | Read::SourceDate | Read::Closure(_) => {
                answered(&mut key, read, view)?;
            }
        }
    }
    for secret in &command.grants.secrets {
        let version = secrets
            .get(secret)
            .ok_or_else(|| Unkeyed::Unversioned(secret.clone()))?;
        key.field(secret.text().as_bytes()).field(version);
    }
    Ok(Key(key.finish()))
}

/// `read` and `view`'s answer to it, as fields of `key`: the read's
/// canonical term, then the answer -- an absent answer a field of its own
/// word, apart from any present one.
fn answered(key: &mut Framed, read: &Read, view: &mut dyn View) -> Result<(), Unkeyed> {
    key.field(term::text(read).as_bytes());
    match read {
        Read::Path(path) => optional(key, view.path(path).as_ref().map(<[u8; SHA256]>::as_slice)),
        Read::Listing(path) => match view.listing(path) {
            Some(names) => {
                key.field(b"some")
                    .field(&(names.len() as u64).to_le_bytes());
                for name in names {
                    key.field(name.as_bytes());
                }
            }
            None => optional(key, None),
        },
        Read::Absence(path) => {
            key.field(&[u8::from(view.absent(path))]);
        }
        Read::Object(Object::Account(name)) => {
            let identifiers = view.account(name).map(|identifiers| {
                [identifiers.uid.to_le_bytes(), identifiers.gid.to_le_bytes()].concat()
            });
            optional(key, identifiers.as_deref());
        }
        Read::Object(Object::Group(name)) => {
            optional(
                key,
                view.group(name)
                    .map(u32::to_le_bytes)
                    .as_ref()
                    .map(<[u8; 4]>::as_slice),
            );
        }
        Read::Project(path) => {
            optional(
                key,
                view.project(path)
                    .map(|bytes| content(&bytes))
                    .as_ref()
                    .map(<[u8; SHA256]>::as_slice),
            );
        }
        Read::Contributions(aggregate) => {
            let contributions = view.contributions(aggregate);
            key.field(&(contributions.len() as u64).to_le_bytes());
            for contribution in &contributions {
                key.field(contribution.canonical().as_bytes());
            }
            // What the owner resolves of each account and group the
            // contributions are at, which no contribution's text holds --
            // an allocated identifier: the set its reads are held to.
            let mut resolved = Resolved::new();
            resolved.add(aggregate, &contributions);
            for object in resolved.of(aggregate) {
                answered(key, &Read::Object(object.clone()), view)?;
            }
        }
        Read::Pin(download) => optional(
            key,
            view.pin(download).as_ref().map(<[u8; SHA256]>::as_slice),
        ),
        Read::SourceDate => {
            key.field(&view.source_date().to_le_bytes());
        }
        Read::Object(_) | Read::Tree | Read::Closure(_) => {
            return Err(Unkeyed::Unanswered { read: read.clone() });
        }
    }
    Ok(())
}

/// A package as a key holds it: its name, its version and the SHA-256 of
/// its archive (roadmap M15.53), never the metapackage that pulled it in.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Package {
    /// Its name.
    pub name: PackageName,
    /// Its version, as the archive's index writes it.
    pub version: String,
    /// The SHA-256 of its archive.
    pub sha256: [u8; SHA256],
}

/// An install layer: the packages a package step installs over the layer
/// before it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Layer {
    /// The epochs of the code that installs them: the package realiser's
    /// and the sandbox's.
    pub program: Program,
    /// Every package it installs.
    pub packages: BTreeSet<Package>,
    /// The build's `SOURCE_DATE_EPOCH`.
    pub source_date: u64,
    /// The output digest of the layer before it.
    pub before: [u8; SHA256],
}

/// The content key of `layer`: the epochs of the code that installs, every
/// package, `SOURCE_DATE_EPOCH` and the output digest of the layer before
/// it (the primitivesplan study §4.2).
#[must_use]
pub fn layer(layer: &Layer) -> Key {
    let mut key = Framed::new("atomos install layer");
    key.field(&layer.program.realiser)
        .field(&layer.program.sandbox);
    packages(&mut key, &layer.packages);
    key.field(&layer.source_date.to_le_bytes())
        .field(&layer.before);
    Key(key.finish())
}

/// A generator: a program run over a hermetic view of the tree --
/// `ldconfig`, `update-ca-certificates`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Generator {
    /// Its realiser's epoch.
    pub realiser: [u8; SHA256],
    /// The content digest of the input paths it declares
    /// (`atomos_tree_digest`).
    pub inputs: [u8; SHA256],
    /// Its program's whole package closure: `ldconfig` is `libc-bin` over
    /// `libc6`.
    pub closure: BTreeSet<Package>,
    /// The build's `SOURCE_DATE_EPOCH`.
    pub source_date: u64,
}

/// The content key of `generator`: its realiser's epoch, its hermetic
/// view -- the inputs it declares and its program's closure -- and
/// `SOURCE_DATE_EPOCH` (the primitivesplan study §4.2).
#[must_use]
pub fn generator(generator: &Generator) -> Key {
    let mut key = Framed::new("atomos generator");
    key.field(&generator.realiser).field(&generator.inputs);
    packages(&mut key, &generator.closure);
    key.field(&generator.source_date.to_le_bytes());
    Key(key.finish())
}

/// The accounts' composer: what writes the account databases from every
/// contribution to the accounts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Composer {
    /// Its realiser's epoch.
    pub realiser: [u8; SHA256],
    /// The contributions, in the order it composes them.
    pub contributions: Vec<Resource>,
    /// Debian's fixed table: base-passwd's identity, as the resolution
    /// names it.
    pub table: String,
    /// The lock list's identifiers: each account's and group's.
    pub identifiers: BTreeMap<Object, u32>,
    /// The build's `SOURCE_DATE_EPOCH`, the date shadow writes.
    pub source_date: u64,
}

/// The content key of `composer`: its realiser's epoch, the contributions,
/// Debian's fixed table, the lock list's identifiers and
/// `SOURCE_DATE_EPOCH` (the primitivesplan study §4.2).
#[must_use]
pub fn composer(composer: &Composer) -> Key {
    let mut key = Framed::new("atomos accounts' composer");
    key.field(&composer.realiser)
        .field(&(composer.contributions.len() as u64).to_le_bytes());
    for contribution in &composer.contributions {
        key.field(contribution.canonical().as_bytes());
    }
    key.field(composer.table.as_bytes())
        .field(&(composer.identifiers.len() as u64).to_le_bytes());
    for (object, identifier) in &composer.identifiers {
        key.field(object.to_string().as_bytes())
            .field(&identifier.to_le_bytes());
    }
    key.field(&composer.source_date.to_le_bytes());
    Key(key.finish())
}

/// The image's caches: its own cache builders run over the finished tree,
/// the shared MIME database and the journal's catalogue atomos writes
/// itself, and the stamps -- one action, made last (roadmap M15.102).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Caches {
    /// The epochs of the code that makes them: the phase's, which runs the
    /// builders, writes what atomos makes itself and writes down what it
    /// changed, and the sandbox's, which confines the builders.
    pub program: Program,
    /// The content digest of the whole finished tree they are handed
    /// (`atomos_tree_digest`): the builders declare no reads, so the whole
    /// tree, which holds the catalogue's view too.
    pub tree: [u8; SHA256],
    /// The build's `SOURCE_DATE_EPOCH`, where it has one: the builders'
    /// environment.
    pub source_date: Option<u64>,
}

/// The content key of `caches`: the epochs of the code that makes them and
/// confines their builders, the content digest of the tree they are handed
/// and `SOURCE_DATE_EPOCH` (decision 0275 point 7, a program over the
/// whole tree).
#[must_use]
pub fn caches(caches: &Caches) -> Key {
    let mut key = Framed::new("atomos image caches");
    key.field(&caches.program.realiser)
        .field(&caches.program.sandbox)
        .field(&caches.tree);
    let date = caches.source_date.map(u64::to_le_bytes);
    optional(&mut key, date.as_ref().map(<[u8; 8]>::as_slice));
    Key(key.finish())
}

/// The pack: the finished tree compressed into the system image, and the
/// image held to its verity partition, the hash tree and its parity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pack {
    /// The epoch of the code that packs: the engine's packing, the
    /// filesystem's writer and the verity partition's.
    pub packer: [u8; SHA256],
    /// The content digest of the tree it packs (`atomos_tree_digest`).
    pub tree: [u8; SHA256],
    /// The moment the tree is dated with as it is packed, in seconds.
    pub dated: i64,
    /// The compressor, as it describes itself: its library's version and
    /// its level.
    pub compressor: String,
    /// The salt of the verity partition's digests.
    pub salt: [u8; SHA256],
}

/// The content key of `pack`: the epoch of the code that packs, the
/// content digest of the tree, the moment it is dated with, the compressor
/// and the verity salt.
#[must_use]
pub fn pack(pack: &Pack) -> Key {
    let mut key = Framed::new("atomos pack");
    key.field(&pack.packer)
        .field(&pack.tree)
        .field(&pack.dated.to_le_bytes())
        .field(pack.compressor.as_bytes())
        .field(&pack.salt);
    Key(key.finish())
}

/// The unified kernel image's assembly: its stub, its kernel and its
/// initramfs laid out with the sections before them, not yet given its
/// PCR policy nor signed -- no signature is any action's output, since a
/// build holds no key (D-20261230-0055-4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assembly {
    /// The epoch of the code that assembles it.
    pub assembler: [u8; SHA256],
    /// The SHA-256 of the stub the firmware starts.
    pub stub: [u8; SHA256],
    /// The SHA-256 of the kernel.
    pub kernel: [u8; SHA256],
    /// The SHA-256 of the initramfs.
    pub initramfs: [u8; SHA256],
    /// Each section laid before the kernel, in its order, by its name and
    /// the SHA-256 of what it carries: what the image says it is, the
    /// command line with the system's root hash, the kernel's version and
    /// the claims, networks, world and breakers a test reads.
    pub sections: Vec<(String, [u8; SHA256])>,
}

/// The content key of `assembly`: the epoch of the code that assembles
/// it, and the digest of each of its ingredients.
#[must_use]
pub fn assembly(assembly: &Assembly) -> Key {
    let mut key = Framed::new("atomos unified kernel image");
    key.field(&assembly.assembler)
        .field(&assembly.stub)
        .field(&assembly.kernel)
        .field(&assembly.initramfs)
        .field(&(assembly.sections.len() as u64).to_le_bytes());
    for (name, digest) in &assembly.sections {
        key.field(name.as_bytes()).field(digest);
    }
    Key(key.finish())
}

/// `packages`, counted, as fields of `key`: each its name, its version and
/// its archive's SHA-256.
fn packages(key: &mut Framed, packages: &BTreeSet<Package>) {
    key.field(&(packages.len() as u64).to_le_bytes());
    for package in packages {
        key.field(package.name.text().as_bytes())
            .field(package.version.as_bytes())
            .field(&package.sha256);
    }
}

/// An answer that may be absent, as fields of `key`: `some` and the
/// answer, or `none`.
fn optional(key: &mut Framed, answer: Option<&[u8]>) {
    match answer {
        Some(answer) => {
            key.field(b"some").field(answer);
        }
        None => {
            key.field(b"none");
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use atomos_cryptography::digest::Framed;
    use atomos_objects::{Aggregate, Line, Name, NormalPath, Object, PackageName, ProjectPath};

    use super::{
        Assembly, Caches, Composer, FactsRead, Generator, Key, Layer, Pack, Package, Program,
        Unkeyed, answered, assembly, by_epoch, caches, command, composer, generator, keyed, layer,
        pack, resource, set_by_epoch,
    };
    use crate::declaration::Resource;
    use crate::footprint::{Grants, Place, Read, Resolved};
    use crate::node::ResourceKind;
    use crate::realise::{Identifiers, Instance, View};
    use crate::realisers::Realisers;
    use crate::resource::{
        Account, Class, Command, Content, Directory, Edit, File, Format, Identifier, Mode, Owner,
        Sysctl,
    };

    /// A composition's every answer, one per read, each changed alone by
    /// a test.
    #[derive(Debug, Clone, Default)]
    struct World {
        accounts: BTreeMap<String, Identifiers>,
        groups: BTreeMap<String, u32>,
        paths: BTreeMap<String, [u8; 32]>,
        listings: BTreeMap<String, Vec<String>>,
        absent: BTreeSet<String>,
        projects: BTreeMap<String, Vec<u8>>,
        contributions: Vec<Resource>,
        pins: BTreeMap<String, [u8; 32]>,
        downloads: BTreeMap<String, Vec<u8>>,
        source_date: u64,
    }

    impl View for World {
        fn account(&mut self, name: &Name) -> Option<Identifiers> {
            self.accounts.get(name.text()).copied()
        }

        fn group(&mut self, name: &Name) -> Option<u32> {
            self.groups.get(name.text()).copied()
        }

        fn path(&mut self, path: &NormalPath) -> Option<[u8; 32]> {
            self.paths.get(&path.to_string()).copied()
        }

        fn listing(&mut self, path: &NormalPath) -> Option<Vec<String>> {
            self.listings.get(&path.to_string()).cloned()
        }

        fn absent(&mut self, path: &NormalPath) -> bool {
            self.absent.contains(&path.to_string())
        }

        fn project(&mut self, path: &ProjectPath) -> Option<Vec<u8>> {
            self.projects.get(path.text()).cloned()
        }

        fn contributions(&mut self, _aggregate: &Aggregate) -> Vec<Resource> {
            self.contributions.clone()
        }

        fn pin(&mut self, download: &Name) -> Option<[u8; 32]> {
            self.pins.get(download.text()).copied()
        }

        fn download(&mut self, download: &Name) -> Option<Vec<u8>> {
            self.downloads.get(download.text()).cloned()
        }

        fn source_date(&mut self) -> u64 {
            self.source_date
        }
    }

    fn name(text: &str) -> Name {
        Name::read(text).expect("a name")
    }

    fn path(text: &str) -> NormalPath {
        NormalPath::read(text).expect("a path")
    }

    /// The world every key below is first made in.
    fn world() -> World {
        let mut world = World::default();
        for account in ["kea", "nobody"] {
            world
                .accounts
                .insert(account.to_owned(), Identifiers { uid: 100, gid: 101 });
        }
        world.groups.insert("adm".to_owned(), 4);
        world.groups.insert("video".to_owned(), 44);
        world
            .paths
            .insert("/usr/lib/os-release".to_owned(), [1; 32]);
        world.paths.insert("/etc/hosts".to_owned(), [2; 32]);
        world.projects.insert("motd".to_owned(), b"hello".to_vec());
        world.projects.insert("other".to_owned(), b"other".to_vec());
        // The download's pin names its bytes: the realiser holds what the
        // cache hands over to the pin.
        let bytes = b"zfs's bytes";
        world.pins.insert(
            "zfs".to_owned(),
            atomos_cryptography::digest::content(bytes),
        );
        world.pins.insert("kea".to_owned(), [4; 32]);
        world.downloads.insert("zfs".to_owned(), bytes.to_vec());
        world.contributions.push(account(true));
        world.source_date = 1_766_000_000;
        world
    }

    /// One answer of the world changed, and the read it answers.
    type Change = (Read, fn(&mut World));

    /// Every answer the world gives, each changed alone, with the read
    /// that asks it.
    fn changes() -> Vec<Change> {
        vec![
            (Read::Object(Object::Account(name("kea"))), |world| {
                world
                    .accounts
                    .insert("kea".to_owned(), Identifiers { uid: 100, gid: 102 });
            }),
            (Read::Object(Object::Account(name("nobody"))), |world| {
                world.accounts.remove("nobody");
            }),
            (Read::Object(Object::Group(name("adm"))), |world| {
                world.groups.insert("adm".to_owned(), 5);
            }),
            (Read::Object(Object::Group(name("video"))), |world| {
                world.groups.insert("video".to_owned(), 45);
            }),
            (Read::Path(path("/usr/lib/os-release")), |world| {
                world
                    .paths
                    .insert("/usr/lib/os-release".to_owned(), [9; 32]);
            }),
            (Read::Path(path("/etc/hosts")), |world| {
                world.paths.remove("/etc/hosts");
            }),
            (
                Read::Project(ProjectPath::read("motd").expect("a path")),
                |world| {
                    world.projects.insert("motd".to_owned(), b"hellO".to_vec());
                },
            ),
            (
                Read::Project(ProjectPath::read("other").expect("a path")),
                |world| {
                    world.projects.remove("other");
                },
            ),
            (Read::Contributions(Aggregate::Accounts), |world| {
                world.contributions.push(account(false));
            }),
            (Read::Pin(name("zfs")), |world| {
                world.pins.insert("zfs".to_owned(), [8; 32]);
            }),
            (Read::Pin(name("kea")), |world| {
                world.pins.remove("kea");
            }),
            (Read::SourceDate, |world| world.source_date += 1),
        ]
    }

    /// A file of `content`, owned by kea and adm.
    fn file(content: Content) -> Resource {
        Resource::File(File {
            path: path("/etc/motd"),
            content,
            mode: Mode::new(0o644).expect("a mode"),
            owner: Owner {
                user: name("kea"),
                group: name("adm"),
            },
            replaces: false,
        })
    }

    /// kea's account, with a home or without.
    fn account(home: bool) -> Resource {
        Resource::Account(Account {
            name: name("kea"),
            class: Class::System,
            uid: Identifier::Fixed(100),
            groups: [name("video")].into_iter().collect(),
            shell: path("/usr/sbin/nologin"),
            home: home.then(|| path("/var/lib/kea")),
        })
    }

    /// A resource of every way a computed kind reads: an owner, a project
    /// file, a pin, a path, an account of its own, an aggregate's
    /// contributions, and nothing at all.
    fn resources() -> Vec<Resource> {
        vec![
            file(Content::Project(ProjectPath::read("motd").expect("a path"))),
            file(Content::Download(name("zfs"))),
            Resource::Directory(Directory {
                path: path("/var/lib/kea"),
                mode: Mode::new(0o750).expect("a mode"),
                owner: Owner {
                    user: name("kea"),
                    group: name("video"),
                },
                exclusive: false,
            }),
            Resource::Edit(Edit {
                path: path("/usr/lib/os-release"),
                format: Format::KeyValue,
                key: name("NAME"),
                value: Line::read("atomos").expect("a line"),
            }),
            account(true),
            account(false),
            Resource::Owns(
                crate::accounts_owner::owner("g root 0 -\nu root 0:0 - /root\ng video 44 -\n")
                    .expect("an owner"),
            ),
        ]
    }

    /// What the owner of each aggregate `resource` reads the contributions
    /// of resolves in `world`.
    fn resolved(resource: &Resource, world: &World) -> Resolved {
        let mut resolved = Resolved::new();
        for read in &resource.footprint().reads {
            if let Read::Contributions(aggregate) = read {
                resolved.add(aggregate, &world.contributions);
            }
        }
        resolved
    }

    /// Verifies: REQ-BUILD-727, REQ-RESOURCE-39. Technique: scenario --
    /// every resource of [`resources`] a realiser of the crate makes,
    /// realised through the world its key is made in. Oracle: decision 0275
    /// point 7 (a result is kept under a key that answers everything it was
    /// made of): every read the registry recorded of a realisation is one
    /// whose answer, changed alone, moves the resource's key; and the
    /// realisers make at least a file of a download's bytes and a
    /// directory, an account and the accounts' owner, so the check is never
    /// empty.
    #[test]
    fn every_read_a_built_realiser_makes_is_one_its_key_answers() {
        let realisers = Realisers::built();
        let mut made = BTreeSet::new();
        for resource in resources() {
            if realisers.unmade(&resource).is_some() {
                continue;
            }
            let realised = realisers
                .realise(&resource, &mut world())
                .expect("realised in the world its key is made in");
            let before =
                super::resource(&resource, &FactsRead::new(), &mut world()).expect("keyed");
            for read in &realised.reads {
                let (_, change) = changes()
                    .into_iter()
                    .find(|(changed, _)| changed == read)
                    .expect("a change of the world's answer to every read");
                let mut changed = world();
                change(&mut changed);
                assert_ne!(
                    super::resource(&resource, &FactsRead::new(), &mut changed).expect("keyed"),
                    before,
                    "{} read {read:?}",
                    resource.canonical()
                );
            }
            made.insert(resource.kind());
        }
        assert_eq!(
            made,
            [
                ResourceKind::File,
                ResourceKind::Directory,
                ResourceKind::Account,
                ResourceKind::Owns
            ]
            .into_iter()
            .collect()
        );
    }

    /// Verifies: REQ-BUILD-727, REQ-RESOURCE-80. Technique: metamorphic --
    /// the bytes the cache hands over for a download changed, its pin kept.
    /// Oracle: decision 0275 point 7 and Q-307 (the cache is addressed by
    /// content, so a download's bytes are what its pin names): a file of a
    /// download's is keyed by the pin, and realised from bytes held to it.
    #[test]
    fn a_download_s_file_is_keyed_by_its_pin_never_by_the_cache_s_bytes() {
        let resource = file(Content::Download(name("zfs")));
        let mut cached = world();
        cached.downloads.insert("zfs".to_owned(), b"one".to_vec());
        let before = keyed(&resource, &[7; 32], &FactsRead::new(), &mut cached).expect("keyed");
        cached
            .downloads
            .insert("zfs".to_owned(), b"another".to_vec());
        assert_eq!(
            keyed(&resource, &[7; 32], &FactsRead::new(), &mut cached).expect("keyed"),
            before
        );
        assert_eq!(cached.download(&name("zfs")), Some(b"another".to_vec()));
    }

    /// Verifies: REQ-BUILD-727. Technique: combinatorial, metamorphic --
    /// every answer of the world changed alone, against every way a
    /// computed kind reads. Oracle: decision 0275 point 7 and the study's
    /// §4.2 (a resource's key is the content of exactly what its realiser
    /// may read -- what its footprint covers, with the accounts and groups
    /// an aggregate's contributions are at, the honesty check's own set:
    /// an answer it may read moves its key, any other answer moves
    /// nothing).
    #[test]
    fn an_answer_a_resource_reads_moves_its_key_and_no_other_answer_does() {
        let epoch = [7; 32];
        for resource in resources() {
            let footprint = resource.footprint();
            let resolved = resolved(&resource, &world());
            let before = keyed(&resource, &epoch, &FactsRead::new(), &mut world()).expect("keyed");
            assert_eq!(
                before,
                keyed(&resource, &epoch, &FactsRead::new(), &mut world()).expect("keyed")
            );
            for (read, change) in changes() {
                let mut changed = world();
                change(&mut changed);
                let after =
                    keyed(&resource, &epoch, &FactsRead::new(), &mut changed).expect("keyed");
                assert_eq!(
                    after != before,
                    footprint.covers(&read, &resolved),
                    "{} and an answer to {read:?}",
                    resource.canonical()
                );
            }
        }
    }

    /// Verifies: REQ-BUILD-727. Technique: metamorphic -- the realiser's
    /// epoch and the resource's parameters changed alone. Oracle: decision
    /// 0275 point 7 (the realiser's epoch and the canonical parameters are
    /// the key's other parts).
    #[test]
    fn the_realiser_s_epoch_and_the_parameters_move_the_key() {
        let resource = account(true);
        let before = keyed(&resource, &[7; 32], &FactsRead::new(), &mut world()).expect("keyed");
        assert_ne!(
            before,
            keyed(&resource, &[8; 32], &FactsRead::new(), &mut world()).expect("keyed")
        );
        assert_ne!(
            before,
            keyed(&account(false), &[7; 32], &FactsRead::new(), &mut world()).expect("keyed")
        );
        assert_eq!(
            before.to_string(),
            atomos_hexadecimal::encode(before.bytes())
        );
    }

    /// Verifies: REQ-BUILD-727. Technique: partition over the facts' values
    /// -- one held, another, none, and no fact read. Oracle: decision 0275
    /// point 7 and roadmap M15.77's amendment of 2026-12-26 (the facts a
    /// declaring module read enter the key of what it declares).
    #[test]
    fn the_facts_its_modules_read_move_a_resource_s_key() {
        let resource = account(true);
        let with = |value: Option<&str>| {
            let facts: FactsRead = [(
                "generated ssh-host".to_owned(),
                value.map(|value| value.as_bytes().to_vec()),
            )]
            .into_iter()
            .collect();
            keyed(&resource, &[7; 32], &facts, &mut world()).expect("keyed")
        };
        let keys = [
            with(Some("ssh-ed25519 AAAAone")),
            with(Some("ssh-ed25519 AAAAother")),
            with(None),
            keyed(&resource, &[7; 32], &FactsRead::new(), &mut world()).expect("keyed"),
        ];
        let distinct: BTreeSet<Key> = keys.into_iter().collect();
        assert_eq!(distinct.len(), keys.len());
        assert_eq!(
            with(Some("ssh-ed25519 AAAAone")),
            with(Some("ssh-ed25519 AAAAone"))
        );
    }

    /// Verifies: REQ-BUILD-727. Technique: partition over every kind.
    /// Oracle: decision 0275 points 7 and 8 (a computed kind is keyed by
    /// its realiser's epoch, which a kind has once its realiser is
    /// written; a command and a download are not computed).
    #[test]
    fn a_kind_is_keyed_by_computation_where_its_realiser_has_an_epoch() {
        let command = Resource::Command(compiled(BTreeSet::new(), BTreeSet::new()));
        assert_eq!(
            resource(&command, &FactsRead::new(), &mut world()),
            Err(Unkeyed::NotComputed {
                kind: ResourceKind::Command,
                place: Place::ImageSandbox,
            })
        );
        for resource_of in resources() {
            let kind = resource_of.kind();
            let keyed_now = resource(&resource_of, &FactsRead::new(), &mut world());
            match crate::realisers::epoch(kind) {
                Some(epoch) => {
                    assert_eq!(
                        keyed_now,
                        keyed(&resource_of, &epoch, &FactsRead::new(), &mut world())
                    );
                }
                None => assert_eq!(keyed_now, Err(Unkeyed::Unrealised(kind))),
            }
            // Once its realiser has an epoch, the kind is keyed by it.
            assert_eq!(
                by_epoch(
                    &resource_of,
                    |_| Some([7; 32]),
                    &FactsRead::new(),
                    &mut world()
                ),
                keyed(&resource_of, &[7; 32], &FactsRead::new(), &mut world())
            );
        }
        assert_eq!(
            crate::realisers::realised().len(),
            ResourceKind::EVERY
                .iter()
                .filter(|kind| crate::realisers::epoch(**kind).is_some())
                .count(),
            "every realiser's module names a kind"
        );
        let said: Vec<String> = [
            Unkeyed::Unrealised(ResourceKind::Unit),
            Unkeyed::NotComputed {
                kind: ResourceKind::Download,
                place: Place::Outside,
            },
            Unkeyed::Unanswered {
                read: Read::Closure(PackageName::read("zfs").expect("a name")),
            },
            Unkeyed::Unversioned(name("token")),
        ]
        .iter()
        .map(ToString::to_string)
        .collect();
        assert_eq!(
            said,
            [
                "no realiser makes a resource of the kind unit, so it has no epoch",
                "a resource of the kind download is realised outside, not computed",
                "what (closure zfs) reads is no answer a key can hold",
                "the command is granted the secret token, and no version of it is known",
            ]
        );
    }

    /// The kernel parameter `key` set to `value`.
    fn parameter(key: &str, value: &str) -> Resource {
        Resource::Sysctl(Sysctl {
            key: atomos_objects::SysctlKey::read(key).expect("a key"),
            value: Line::read(value).expect("a value"),
        })
    }

    /// The key of the set of parameters `members` of the instance `name`,
    /// each kind's realiser's epoch the one `epoch` gives it.
    fn set_of(
        epoch: fn(ResourceKind) -> Option<[u8; 32]>,
        name: &str,
        members: &[Resource],
    ) -> Result<Key, Unkeyed> {
        set_by_epoch(
            &instance(name, "a test"),
            ResourceKind::Sysctl,
            epoch,
            members,
            &FactsRead::new(),
            &mut world(),
        )
    }

    /// The instance `name`, which declares `because`.
    fn instance(name: &str, because: &str) -> Instance {
        Instance {
            name: Name::read(name).expect("a name"),
            reason: Line::read(because).expect("a reason"),
        }
    }

    /// The kernel's two kinds' realisers' epochs a set test keys by.
    fn ours(kind: ResourceKind) -> Option<[u8; 32]> {
        match kind {
            ResourceKind::Sysctl => Some([1; 32]),
            ResourceKind::KernelModule => Some([2; 32]),
            _ => None,
        }
    }

    /// [`ours`], the kernel modules' realiser's epoch moved.
    fn another_kind_s_moved(kind: ResourceKind) -> Option<[u8; 32]> {
        match kind {
            ResourceKind::Sysctl => Some([1; 32]),
            ResourceKind::KernelModule => Some([3; 32]),
            _ => None,
        }
    }

    /// [`ours`], the kernel parameters' realiser's epoch moved.
    fn its_own_moved(kind: ResourceKind) -> Option<[u8; 32]> {
        match kind {
            ResourceKind::Sysctl => Some([4; 32]),
            ResourceKind::KernelModule => Some([2; 32]),
            _ => None,
        }
    }

    /// Verifies: REQ-RESOURCE-63, REQ-BUILD-727. Technique: metamorphic --
    /// a set's members turned, doubled and changed one at a time, another
    /// kind's epoch and its own kind's changed, the instance's name and its
    /// reason changed.
    /// Oracle: decision 0275 as amended on 2026-12-28 (a set's key is taken
    /// over the kind, the kind's epoch, the instance and the sorted keys of
    /// its members, so that neither their order nor another kind's epoch
    /// moves it).
    #[test]
    fn a_set_s_key_is_its_kind_s_epoch_its_instance_and_its_members_in_no_order() {
        let (first, second) = (
            parameter("kernel.sysrq", "0"),
            parameter("vm.overcommit_memory", "1"),
        );
        let members = [first.clone(), second.clone()];
        let before = set_of(ours, "90-atomos", &members).expect("keyed");
        // Neither the members' order, nor a member twice, nor another
        // kind's epoch moves it.
        for same in [
            set_of(ours, "90-atomos", &[second.clone(), first.clone()]),
            set_of(
                ours,
                "90-atomos",
                &[first.clone(), second.clone(), first.clone()],
            ),
            set_of(another_kind_s_moved, "90-atomos", &members),
        ] {
            assert_eq!(same, Ok(before));
        }
        // A member changed, one more or one fewer, its kind's epoch and the
        // instance each move it.
        let moved: BTreeSet<Key> = [
            set_of(
                ours,
                "90-atomos",
                &[first.clone(), parameter("vm.overcommit_memory", "2")],
            ),
            set_of(ours, "90-atomos", std::slice::from_ref(&first)),
            set_of(
                ours,
                "90-atomos",
                &[
                    first.clone(),
                    second.clone(),
                    parameter("kernel.panic", "10"),
                ],
            ),
            set_of(its_own_moved, "90-atomos", &members),
            set_of(ours, "70-atomos", &members),
            set_by_epoch(
                &instance("90-atomos", "another reason"),
                ResourceKind::Sysctl,
                ours,
                &members,
                &FactsRead::new(),
                &mut world(),
            ),
        ]
        .into_iter()
        .map(|key| key.expect("keyed"))
        .chain([before])
        .collect();
        assert_eq!(moved.len(), 7, "each change its own key");
    }

    /// Verifies: REQ-RESOURCE-63, REQ-BUILD-727. Technique: partition -- a
    /// set holding a member of another kind, a kind no realiser makes, and
    /// the crate's own kernel parameters. Oracle: decision 0275 as amended
    /// on 2026-12-28 (a set is one kind's, keyed by that kind's realiser's
    /// epoch).
    #[test]
    fn a_set_of_another_kind_or_of_no_realiser_s_is_unkeyed_and_the_crate_s_is_keyed() {
        let first = parameter("kernel.sysrq", "0");
        let members = [first.clone(), parameter("vm.overcommit_memory", "1")];
        // The crate's own: keyed by the epoch its kind's realiser has.
        assert_eq!(
            super::set(
                &instance("90-atomos", "a test"),
                ResourceKind::Sysctl,
                &members,
                &FactsRead::new(),
                &mut world()
            ),
            set_by_epoch(
                &instance("90-atomos", "a test"),
                ResourceKind::Sysctl,
                crate::realisers::epoch,
                &members,
                &FactsRead::new(),
                &mut world()
            )
        );
        assert!(crate::realisers::epoch(ResourceKind::Sysctl).is_some());
        // A member of another kind, and a kind no realiser makes.
        let unit = Resource::read("(boot-critical nftables.service)").expect("a unit");
        assert_eq!(
            set_of(ours, "90-atomos", &[first.clone(), unit.clone()]),
            Err(Unkeyed::Mixed {
                kind: ResourceKind::Sysctl,
                found: unit.kind(),
            })
        );
        assert_eq!(
            set_of(|_| None, "90-atomos", &members),
            Err(Unkeyed::Unrealised(ResourceKind::Sysctl))
        );
        assert_eq!(
            Unkeyed::Mixed {
                kind: ResourceKind::Sysctl,
                found: unit.kind(),
            }
            .to_string(),
            format!(
                "a resource of the kind {} is no resource of the kind sysctl, the set's",
                unit.kind().word()
            )
        );
    }

    /// A command reading `reads`, granted `secrets` and the project file
    /// `motd`.
    fn compiled(reads: BTreeSet<Read>, secrets: BTreeSet<Name>) -> Command {
        Command {
            program: path("/usr/bin/make"),
            arguments: vec![Line::read("all").expect("a line")],
            environment: BTreeMap::new(),
            input: Vec::new(),
            outputs: BTreeSet::new(),
            grants: Grants {
                secrets,
                project: [ProjectPath::read("motd").expect("a path")]
                    .into_iter()
                    .collect(),
                ..Grants::default()
            },
            reads,
        }
    }

    /// Verifies: REQ-BUILD-729. Technique: metamorphic -- each part of a
    /// command's key changed alone, and each answer it reads in the tree.
    /// Oracle: decision 0275 point 7 and the study's §2.6 (a program step
    /// is keyed by its realiser's and the sandbox's epochs, its parameters,
    /// the tree's digest before it, the project files and pins it reads,
    /// the versions of its granted secrets and `SOURCE_DATE_EPOCH`; what it
    /// reads of the tree is in the tree's digest alone).
    #[test]
    fn a_command_s_key_is_its_program_its_tree_and_what_it_reads_outside_the_tree() {
        let reads: BTreeSet<Read> = [
            Read::Path(path("/etc/hosts")),
            Read::Object(Object::Account(name("nobody"))),
            Read::Pin(name("kea")),
        ]
        .into_iter()
        .collect();
        let made = compiled(reads, [name("token")].into_iter().collect());
        let program = Program {
            realiser: [1; 32],
            sandbox: [2; 32],
        };
        let secrets: BTreeMap<Name, Vec<u8>> = [(name("token"), b"3".to_vec())].into();
        let key = |made: &Command,
                   program: &Program,
                   tree: &[u8; 32],
                   secrets: &BTreeMap<Name, Vec<u8>>,
                   world: &mut World|
         -> Key { command(made, program, tree, secrets, world).expect("keyed") };
        let before = key(&made, &program, &[5; 32], &secrets, &mut world());
        let other_realiser = Program {
            realiser: [9; 32],
            ..program
        };
        let other_sandbox = Program {
            sandbox: [9; 32],
            ..program
        };
        let other_secret: BTreeMap<Name, Vec<u8>> = [(name("token"), b"4".to_vec())].into();
        for after in [
            key(&made, &other_realiser, &[5; 32], &secrets, &mut world()),
            key(&made, &other_sandbox, &[5; 32], &secrets, &mut world()),
            key(&made, &program, &[6; 32], &secrets, &mut world()),
            key(&made, &program, &[5; 32], &other_secret, &mut world()),
            key(
                &compiled(BTreeSet::new(), BTreeSet::new()),
                &program,
                &[5; 32],
                &secrets,
                &mut world(),
            ),
        ] {
            assert_ne!(after, before);
        }
        let moved_by = [
            Read::Project(ProjectPath::read("motd").expect("a path")),
            Read::Pin(name("kea")),
            Read::SourceDate,
        ];
        for (read, change) in changes() {
            let mut changed = world();
            change(&mut changed);
            assert_eq!(
                key(&made, &program, &[5; 32], &secrets, &mut changed) != before,
                moved_by.contains(&read),
                "an answer to {read:?}"
            );
        }
        assert_eq!(
            command(&made, &program, &[5; 32], &BTreeMap::new(), &mut world()),
            Err(Unkeyed::Unversioned(name("token")))
        );
        let closure = Read::Closure(PackageName::read("zfs").expect("a name"));
        let unanswered = compiled([closure.clone()].into_iter().collect(), BTreeSet::new());
        assert_eq!(
            command(&unanswered, &program, &[5; 32], &secrets, &mut world()),
            Err(Unkeyed::Unanswered { read: closure })
        );
    }

    /// Verifies: REQ-BUILD-727. Technique: partition over the answers a
    /// listing and an absence have, which no computed kind reads yet but
    /// every read of the vocabulary is keyed by. Oracle: decision 0275
    /// point 7 (listings and absences are reads too: their content -- the
    /// names in their order, none, whether the path is free -- is the key).
    #[test]
    fn a_listing_and_an_absence_are_keyed_by_what_the_view_answers() {
        let field = |read: &Read, world: &mut World| {
            let mut key = Framed::new("test");
            answered(&mut key, read, world).expect("answered");
            key.finish()
        };
        let listing = Read::Listing(path("/etc/ssl/certs"));
        let mut listed = world();
        listed.listings.insert(
            "/etc/ssl/certs".to_owned(),
            vec!["a".to_owned(), "b".to_owned()],
        );
        let mut reordered = world();
        reordered.listings.insert(
            "/etc/ssl/certs".to_owned(),
            vec!["b".to_owned(), "a".to_owned()],
        );
        let mut empty = world();
        empty
            .listings
            .insert("/etc/ssl/certs".to_owned(), Vec::new());
        let answers = [
            field(&listing, &mut world()),
            field(&listing, &mut listed),
            field(&listing, &mut reordered),
            field(&listing, &mut empty),
        ];
        let distinct: BTreeSet<[u8; 32]> = answers.into_iter().collect();
        assert_eq!(distinct.len(), answers.len());

        let absence = Read::Absence(path("/etc/nologin"));
        let mut free = world();
        free.absent.insert("/etc/nologin".to_owned());
        assert_ne!(field(&absence, &mut world()), field(&absence, &mut free));
        assert_eq!(
            field(&absence, &mut free),
            field(&absence, &mut free.clone())
        );
    }

    /// A package of `name`, `version` and an archive whose SHA-256 is
    /// `byte` repeated.
    fn package(name: &str, version: &str, byte: u8) -> Package {
        Package {
            name: PackageName::read(name).expect("a name"),
            version: version.to_owned(),
            sha256: [byte; 32],
        }
    }

    /// `libc6` and `libc-bin`, as a layer installs them and as
    /// `ldconfig`'s closure.
    fn libc() -> BTreeSet<Package> {
        [
            package("libc6", "2.41-12", 3),
            package("libc-bin", "2.41-12", 4),
        ]
        .into_iter()
        .collect()
    }

    /// `packages` with one changed by `change`, or without the first where
    /// `change` is none.
    fn other(packages: &BTreeSet<Package>, change: Option<fn(&mut Package)>) -> BTreeSet<Package> {
        let mut packages: Vec<Package> = packages.iter().cloned().collect();
        match change {
            Some(change) => packages.iter_mut().take(1).for_each(change),
            None => {
                packages.remove(0);
            }
        }
        packages.into_iter().collect()
    }

    /// Every way the packages of a layer or a closure change: another
    /// version, another archive, one fewer.
    fn changed_packages() -> Vec<BTreeSet<Package>> {
        fn newer(package: &mut Package) {
            package.version.push('1');
        }
        fn rebuilt(package: &mut Package) {
            package.sha256[0] ^= 1;
        }
        vec![
            other(&libc(), Some(newer)),
            other(&libc(), Some(rebuilt)),
            other(&libc(), None),
        ]
    }

    /// Verifies: REQ-BUILD-730. Technique: metamorphic -- each part of an
    /// install layer changed alone. Oracle: the primitivesplan study §4.2
    /// (an install layer is keyed by the package realiser's and the
    /// sandbox's epochs, every package with its version and SHA-256,
    /// `SOURCE_DATE_EPOCH` and the output digest of the layer before it).
    #[test]
    fn each_part_of_an_install_layer_moves_its_key() {
        let program = Program {
            realiser: [1; 32],
            sandbox: [2; 32],
        };
        let base = Layer {
            program,
            packages: libc(),
            source_date: 1_766_000_000,
            before: [5; 32],
        };
        let before = layer(&base);
        assert_eq!(before, layer(&base.clone()));
        let mut others = vec![
            Layer {
                program: Program {
                    realiser: [9; 32],
                    ..program
                },
                ..base.clone()
            },
            Layer {
                program: Program {
                    sandbox: [9; 32],
                    ..program
                },
                ..base.clone()
            },
            Layer {
                source_date: base.source_date + 1,
                ..base.clone()
            },
            Layer {
                before: [6; 32],
                ..base.clone()
            },
        ];
        for packages in changed_packages() {
            others.push(Layer {
                packages,
                ..base.clone()
            });
        }
        for changed in others {
            assert_ne!(layer(&changed), before, "{changed:?}");
        }
    }

    /// Verifies: REQ-BUILD-730. Technique: metamorphic -- each part of a
    /// generator changed alone. Oracle: the primitivesplan study §4.2 (a
    /// generator is keyed by its realiser's epoch, the digest of its
    /// hermetic view -- its declared inputs and its program's whole
    /// package closure -- and `SOURCE_DATE_EPOCH`).
    #[test]
    fn each_part_of_a_generator_moves_its_key() {
        let base = Generator {
            realiser: [1; 32],
            inputs: [2; 32],
            closure: libc(),
            source_date: 1_766_000_000,
        };
        let before = generator(&base);
        assert_eq!(before, generator(&base.clone()));
        let mut others = vec![
            Generator {
                realiser: [9; 32],
                ..base.clone()
            },
            Generator {
                inputs: [9; 32],
                ..base.clone()
            },
            Generator {
                source_date: base.source_date + 1,
                ..base.clone()
            },
        ];
        for closure in changed_packages() {
            others.push(Generator {
                closure,
                ..base.clone()
            });
        }
        for changed in others {
            assert_ne!(generator(&changed), before, "{changed:?}");
        }
    }

    /// Verifies: REQ-BUILD-730. Technique: metamorphic -- each part of the
    /// accounts' composer changed alone, the contributions' order too.
    /// Oracle: the primitivesplan study §4.2 (the accounts' composer is
    /// keyed by the contributions, Debian's fixed table, the lock list's
    /// identifiers and `SOURCE_DATE_EPOCH`) and roadmap M15.78's rule of
    /// the order (kept until M3.141 rules).
    #[test]
    fn each_part_of_the_accounts_composer_moves_its_key() {
        let base = Composer {
            realiser: [1; 32],
            contributions: vec![account(true), account(false)],
            table: "base-passwd_3.6.7_amd64".to_owned(),
            identifiers: [(Object::Account(name("kea")), 100)].into_iter().collect(),
            source_date: 1_766_000_000,
        };
        let before = composer(&base);
        assert_eq!(before, composer(&base.clone()));
        for changed in [
            Composer {
                realiser: [9; 32],
                ..base.clone()
            },
            Composer {
                contributions: vec![account(false), account(true)],
                ..base.clone()
            },
            Composer {
                contributions: vec![account(true)],
                ..base.clone()
            },
            Composer {
                table: "base-passwd_3.6.8_amd64".to_owned(),
                ..base.clone()
            },
            Composer {
                identifiers: [(Object::Account(name("kea")), 101)].into_iter().collect(),
                ..base.clone()
            },
            Composer {
                identifiers: [(Object::Group(name("kea")), 100)].into_iter().collect(),
                ..base.clone()
            },
            Composer {
                source_date: base.source_date + 1,
                ..base.clone()
            },
        ] {
            assert_ne!(composer(&changed), before, "{changed:?}");
        }
    }

    /// Verifies: REQ-BUILD-810. Technique: metamorphic -- each part of the
    /// image's caches' key changed alone, the date taken away too. Oracle:
    /// decision 0275 point 7 (a program over the whole tree is keyed by the
    /// epochs of the code that runs it and confines it, the tree's content
    /// digest and `SOURCE_DATE_EPOCH`).
    #[test]
    fn each_part_of_the_image_s_caches_moves_their_key() {
        let base = Caches {
            program: Program {
                realiser: [1; 32],
                sandbox: [2; 32],
            },
            tree: [3; 32],
            source_date: Some(1_766_000_000),
        };
        let before = caches(&base);
        assert_eq!(before, caches(&base));
        for changed in [
            Caches {
                program: Program {
                    realiser: [9; 32],
                    ..base.program
                },
                ..base
            },
            Caches {
                program: Program {
                    sandbox: [9; 32],
                    ..base.program
                },
                ..base
            },
            Caches {
                tree: [9; 32],
                ..base
            },
            Caches {
                source_date: Some(1_766_000_001),
                ..base
            },
            Caches {
                source_date: None,
                ..base
            },
        ] {
            assert_ne!(caches(&changed), before, "{changed:?}");
        }
    }

    /// Verifies: REQ-BUILD-810. Technique: metamorphic -- each part of the
    /// pack's key changed alone. Oracle: roadmap M15.79 (the pack is keyed
    /// by the epoch of the code that packs, the tree as dated for packing,
    /// the compressor and the verity salt).
    #[test]
    fn each_part_of_the_pack_moves_its_key() {
        let base = Pack {
            packer: [1; 32],
            tree: [2; 32],
            dated: 1_766_000_000,
            compressor: "zstd 1.5.7 level 19".to_owned(),
            salt: [3; 32],
        };
        let before = pack(&base);
        assert_eq!(before, pack(&base.clone()));
        for changed in [
            Pack {
                packer: [9; 32],
                ..base.clone()
            },
            Pack {
                tree: [9; 32],
                ..base.clone()
            },
            Pack {
                dated: base.dated + 1,
                ..base.clone()
            },
            Pack {
                compressor: "zstd 1.5.7 level 18".to_owned(),
                ..base.clone()
            },
            Pack {
                salt: [9; 32],
                ..base.clone()
            },
        ] {
            assert_ne!(pack(&changed), before, "{changed:?}");
        }
    }

    /// Verifies: REQ-BUILD-810. Technique: metamorphic -- each ingredient of
    /// the unified kernel image's assembly changed alone, a section's place
    /// and name too. Oracle: roadmap M15.79 (the assembly is keyed by the
    /// digests of its ingredients).
    #[test]
    fn each_ingredient_of_the_assembly_moves_its_key() {
        let section = |name: &str, byte: u8| (name.to_owned(), [byte; 32]);
        let base = Assembly {
            assembler: [1; 32],
            stub: [2; 32],
            kernel: [3; 32],
            initramfs: [4; 32],
            sections: vec![section(".osrel", 5), section(".cmdline", 6)],
        };
        let before = assembly(&base);
        assert_eq!(before, assembly(&base.clone()));
        for changed in [
            Assembly {
                assembler: [9; 32],
                ..base.clone()
            },
            Assembly {
                stub: [9; 32],
                ..base.clone()
            },
            Assembly {
                kernel: [9; 32],
                ..base.clone()
            },
            Assembly {
                initramfs: [9; 32],
                ..base.clone()
            },
            Assembly {
                sections: vec![section(".osrel", 5), section(".cmdline", 9)],
                ..base.clone()
            },
            Assembly {
                sections: vec![section(".cmdline", 6), section(".osrel", 5)],
                ..base.clone()
            },
            Assembly {
                sections: vec![section(".osrel", 5), section(".uname", 6)],
                ..base.clone()
            },
            Assembly {
                sections: vec![section(".osrel", 5)],
                ..base.clone()
            },
        ] {
            assert_ne!(assembly(&changed), before, "{changed:?}");
        }
    }
}
