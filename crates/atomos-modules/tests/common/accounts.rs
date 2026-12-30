// SPDX-License-Identifier: Apache-2.0

//! The accounts as a machine's build makes them (roadmap M3.207): what a
//! module declares through the account module's constructors, composed
//! beside the accounts' owner the account module declares on every machine
//! ([`declared`]), then realised onto a test's tree as the engine's
//! executor realises it -- the owner's composer adding to the four
//! databases the tree holds, then each account's home -- through a view of
//! the tree ([`composed`]).

use atomos_composition::identifiers::Kept;
use atomos_composition::realise::{Body, Entry as Made, Identifiers, View};
use atomos_composition::realisers::Realisers;
use atomos_composition::resource::Mode;
use atomos_composition::{Claim, Resource};
use atomos_modulekit::declare::{Accounts, Declarations, Facts, Input, compose};
use atomos_modulekit::module::{Error, Legacy, Module, ModuleId};
use atomos_modulekit::registry::{Derived, Registry};
use atomos_modulekit::rootfs::{Content, Entry, Owner, Rootfs};
use atomos_modules::account::AccountModule;
use atomos_objects::{Aggregate, Name, NormalPath, ProjectPath, TreePath};

/// What a test's module declares through the account module's door.
type Declaring = dyn Fn(&mut Accounts<'_, '_>) -> Result<(), Error> + Send + Sync;

/// A module that declares what its body declares, as a module's legacy
/// part does ([`atomos_modulekit::module::Legacy::declare`]).
struct Caller(Box<Declaring>);

/// The caller's name.
const CALLER: ModuleId = ModuleId::new("caller");

impl Module for Caller {
    fn id(&self) -> ModuleId {
        CALLER
    }

    fn declare(&self, _: &Input<'_>, out: &mut Declarations<'_>) -> Result<(), Error> {
        (self.0)(&mut out.accounts())
    }
}

/// What `declare` declares on a machine of its own, with the account module
/// beside it, which declares the accounts' owner keeping `kept`: every
/// resource of the machine, the owner among them, in the catalogue's order;
/// or the composer's refusal, as said.
pub(crate) fn declared(
    kept: &Kept,
    declare: impl Fn(&mut Accounts<'_, '_>) -> Result<(), Error> + Send + Sync + 'static,
) -> Result<Vec<Resource>, String> {
    let config = atomos_config::recommended::alone("gw.atomos.yaml", "gw", "")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let registry = Registry::new(
        vec![Box::new(Caller(Box::new(declare))), Box::new(AccountModule)],
        |_| Derived::new([1; 32], false),
    )
    .and_then(|registry| registry.with_bases(vec![atomos_modules::account::base()]))
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let instances = registry.instances(|id| id == CALLER || id == atomos_modules::account::ID);
    let facts = Facts::default().with_kept(kept.clone());
    compose(&registry, &instances, &config, &facts)
        .map(|finished| {
            finished
                .resources()
                .iter()
                .map(|composed| composed.resource.clone())
                .collect()
        })
        .map_err(|error| atomos_error::said(&error))
}

/// Realise `resources` onto `image` as the executor does: the accounts'
/// owner's composer first, over the tree as it stands, then each account
/// and group over the tree the composer left; or the first refusal, as
/// said.
pub(crate) fn composed(image: &mut Rootfs, resources: &[Resource]) -> Result<(), String> {
    let (owners, rest): (Vec<&Resource>, Vec<&Resource>) = resources
        .iter()
        .partition(|resource| matches!(resource, Resource::Owns(_)));
    for resource in owners.into_iter().chain(rest) {
        let realised = Realisers::built()
            .realise(
                resource,
                &mut Tree {
                    image: &*image,
                    declared: resources,
                },
            )
            .map_err(|refusal| atomos_error::said(&refusal))?;
        for (path, entry) in realised.patch.entries() {
            let owner = Owner::user(entry.uid, entry.gid);
            let mode = u32::from(entry.mode.bits());
            let laid = match &entry.body {
                Body::File(bytes) => image.put(
                    path.text(),
                    Entry::file(bytes.clone(), mode).owned_by(owner),
                ),
                Body::Directory => image.put(path.text(), Entry::directory(mode).owned_by(owner)),
                Body::Link(target) => image.link(path.text(), target.text()),
                Body::Unit(_) => {
                    return Err(format!(
                        "{}: a unit, which the unit module alone writes",
                        path.text()
                    ));
                }
            };
            laid.map_err(|error| atomos_error::said(&error))?;
        }
    }
    Ok(())
}

/// What `declare` declares, composed onto `image` beside an owner that
/// keeps nothing: [`declared`], then [`composed`].
pub(crate) fn made(
    image: &mut Rootfs,
    declare: impl Fn(&mut Accounts<'_, '_>) -> Result<(), Error> + Send + Sync + 'static,
) -> Result<(), String> {
    let resources = declared(&Kept::default(), declare)?;
    composed(image, &resources)
}

/// The view of a test's tree: the accounts and the entries it holds, and
/// the machine's declared resources for the accounts' contributions.
struct Tree<'a> {
    /// The tree as it stands.
    image: &'a Rootfs,
    /// The machine's declared resources.
    declared: &'a [Resource],
}

impl View for Tree<'_> {
    fn account(&mut self, name: &Name) -> Option<Identifiers> {
        let tables = self.image.accounts().ok()?;
        tables.user(name.text()).map(|entry| Identifiers {
            uid: entry.uid,
            gid: entry.gid,
        })
    }

    fn group(&mut self, name: &Name) -> Option<u32> {
        let tables = self.image.accounts().ok()?;
        tables.group(name.text()).map(|entry| entry.gid)
    }

    fn path(&mut self, path: &NormalPath) -> Option<[u8; 32]> {
        match &self.image.entry(path.text())?.content {
            Content::File(bytes) => Some(atomos_cryptography::digest::content(bytes)),
            _ => None,
        }
    }

    fn entry(&mut self, path: &NormalPath) -> Option<Made> {
        let entry = self.image.entry(path.text())?;
        let body = match &entry.content {
            Content::File(bytes) => Body::File(bytes.clone()),
            Content::Directory => Body::Directory,
            Content::Symlink(target) => Body::Link(TreePath::built(target.clone())),
            Content::HardLink(_) => return None,
        };
        let mode = u16::try_from(entry.mode)
            .ok()
            .and_then(|bits| Mode::new(bits).ok())?;
        Some(Made {
            body,
            mode,
            uid: entry.owner.uid,
            gid: entry.owner.gid,
        })
    }

    fn listing(&mut self, path: &NormalPath) -> Option<Vec<String>> {
        panic!("the accounts' realisers list no directory, and {path} was asked")
    }

    fn absent(&mut self, path: &NormalPath) -> bool {
        !self.image.exists(path.text())
    }

    fn project(&mut self, path: &ProjectPath) -> Option<Vec<u8>> {
        panic!(
            "the accounts' realisers read no project file, and {} was asked",
            path.text()
        )
    }

    fn contributions(&mut self, aggregate: &Aggregate) -> Vec<Resource> {
        self.declared
            .iter()
            .filter(|resource| {
                resource
                    .footprint()
                    .claims
                    .iter()
                    .any(|claim| matches!(claim, Claim::Contributes { to, .. } if to == aggregate))
            })
            .cloned()
            .collect()
    }

    fn pin(&mut self, download: &Name) -> Option<[u8; 32]> {
        panic!(
            "the accounts' realisers read no pin, and {} was asked",
            download.text()
        )
    }

    fn download(&mut self, download: &Name) -> Option<Vec<u8>> {
        panic!(
            "the accounts' realisers read no download, and {} was asked",
            download.text()
        )
    }

    fn source_date(&mut self) -> u64 {
        panic!("the accounts' realisers read no date")
    }
}

/// The accounts `module`'s legacy part declares for `config`, as the
/// composer finishes them: each by its name and its shell, in the order of
/// their names.
pub(crate) fn declared_accounts(
    module: &'static (dyn Legacy + Sync),
    config: &atomos_config::schema::Config,
) -> Vec<(String, String)> {
    let config = config.clone();
    let mut accounts: Vec<(String, String)> =
        declared(&Kept::default(), move |out| module.declare(&config, out))
            .unwrap_or_else(|why| panic!("{why}"))
            .into_iter()
            .filter_map(|resource| match resource {
                Resource::Account(account) => Some((
                    account.name.text().to_owned(),
                    account.shell.text().to_owned(),
                )),
                _ => None,
            })
            .collect();
    accounts.sort();
    accounts
}
