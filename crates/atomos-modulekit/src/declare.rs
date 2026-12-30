// SPDX-License-Identifier: Apache-2.0

//! What a module declares, and the one input it declares from (decision
//! 0275 points 3, 4, 6, 7 and 9; roadmap M3.137).
//!
//! A module states the state it wants as typed resources of the closed set
//! (`atomos_composition::Resource`); the engine derives the steps, their
//! footprints and their order from those, never from a list a module
//! writes. [`Module::declare`] is that statement, and two types carry it:
//!
//! - [`Input`], **the one way a module sees anything** (the
//!   modulearchitecture study §5.1): its own block of the configuration
//!   ([`Input::block`], never the whole configuration, so that a module
//!   cannot branch on another module's block -- D-20261223-0652-5 by
//!   construction: a block is a type of `atomos_config::block`, sealed,
//!   each naming its key and its module), the modules it needs on its machine ([`Input::needs`]),
//!   why it is on the machine ([`Input::presence`]), and the facts the
//!   engine holds before it plans ([`Facts`]: 0013's generated material,
//!   the project's file digests, the lock's download pins, the
//!   resolution's identities and what the machine's screen shows,
//!   [`Screen`]). Every fact read is recorded ([`Fact`]); one
//!   the lock lacks is refused as needing `atomos lock`, at the line that
//!   needs it. No answer comes from a program or the network
//!   (D-20261223-0641-2).
//! - [`Declarations`], where a module puts its resources, the expectations
//!   only it can state ([`Declarations::expect`]), and the work of the
//!   modules it uses ([`Declarations::module`], [`Declarations::within`]).
//!   Every declaration carries its provenance by construction: the frames
//!   of the module instances it passed through, the outermost the
//!   composer's ([`compose`]), never one a module names for itself
//!   (the primitivesplan review's finding B3). An inner frame is a module
//!   the registry holds, asked by a need its user declares, or a base
//!   module framing what its constructor declares by its [`Framing`] -- a
//!   value only the base module holds, registered with it ([`Base`]).
//!
//! [`compose`] is the host's entry: it holds the registry, asks each module
//! of a machine, and [`Finished`] holds the result in one canonical order,
//! equal declarations merged into one resource with every provenance chain,
//! equal expectations into one with every chain; [`selected`] says which
//! modules a configuration asks for by declaring. The engine's executor
//! (roadmap M15.79) asks both, and realises each module's resources as one
//! declared action ([`Finished::actions`]).
//!
//! [`Module::declare`]: crate::module::Module::declare

use std::cell::RefCell;
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use atomos_composition::identifiers::Kept;
use atomos_composition::{
    Catalogue, Claim, Declared, Footprint, Frame, Provenance, Resource, ResourceKind,
};
use atomos_config::block::Block;
use atomos_config::error::Location;
use atomos_config::expectations::{Expectation, wire};
use atomos_config::schema::Config;
use atomos_objects::{Aggregate, DropInTarget, Name, NormalPath, PackageName, ProjectPath};

use crate::download::Pin;
use crate::instances::{Instances, Presence};
use crate::material::Generated;
use crate::module::{Asked, Error, Module, ModuleId, RefusedValue};
use crate::registry::Registry;
use crate::rootfs::Rootfs;

/// The value that frames what a base module declares for its caller (§5a:
/// the standard lives in the base module): one a base module, a `static`
/// of the base module's own source that no other code names, registered
/// with the registry as the module's [`Base`].
///
/// Anybody can make one; only the registered one frames
/// ([`Declarations::within`]), so that no module declares in another's
/// frame -- what `validate --explain` credits to a base module is what its
/// own constructor declared.
#[derive(Debug)]
pub struct Framing {
    /// The base module it frames as.
    module: ModuleId,
    /// The kinds of resource only it declares ([`Framing::owning`]).
    kinds: &'static [ResourceKind],
    /// How it lays what is realised of its kinds, where it lays it itself
    /// ([`Framing::laid_by`]).
    lay: Option<Lay>,
}

/// How a base module lays an entry realised of a kind it owns
/// ([`Framing::laid_by`]): into the tree, as the write of the module whose
/// declared action realised it, at the entry's path. The engine's executor
/// hands every such entry to it, and lays no entry of the kind itself.
///
/// # Errors
///
/// The base module's own, for an entry it does not lay or the tree refuses.
pub type Lay = fn(
    &mut Rootfs,
    ModuleId,
    &NormalPath,
    &atomos_composition::realise::Entry,
) -> Result<(), Error>;

impl Framing {
    /// The framing of the base module `module`.
    #[must_use]
    pub const fn new(module: ModuleId) -> Self {
        Self {
            module,
            kinds: &[],
            lay: None,
        }
    }

    /// The framing of the base module `module`, which alone declares the
    /// resources of `kinds` (decision 0275 point 3: a base module's
    /// standard applies to every resource of its kind, whoever asked for
    /// it): another module asks it, through its constructors, and a
    /// resource of one of them declared outside its frame is refused
    /// ([`Error::Owned`]), where the registry holds it as a base.
    #[must_use]
    pub const fn owning(module: ModuleId, kinds: &'static [ResourceKind]) -> Self {
        Self {
            module,
            kinds,
            lay: None,
        }
    }

    /// The same framing, its module laying what is realised of its kinds by
    /// `lay` (roadmap M3.325): a kind whose entries only the base module
    /// may write -- a unit's file, which the unit module alone renders and
    /// places in systemd's directories (M3.340) -- is realised typed by its
    /// realiser, and laid by its own base module, never by the engine.
    #[must_use]
    pub const fn laid_by(self, lay: Lay) -> Self {
        Self {
            lay: Some(lay),
            ..self
        }
    }

    /// The base module it frames as.
    #[must_use]
    pub fn module(&self) -> ModuleId {
        self.module
    }

    /// The kinds of resource only it declares.
    #[must_use]
    pub fn kinds(&self) -> &'static [ResourceKind] {
        self.kinds
    }

    /// How it lays what is realised of its kinds, where it lays it itself.
    #[must_use]
    pub fn lay(&self) -> Option<Lay> {
        self.lay
    }
}

/// A base module's [`Framing`] as the registry is handed it
/// ([`Registry::with_bases`]): the registry compares what frames with it,
/// and no code reads it back out.
#[derive(Debug, Clone, Copy)]
pub struct Base {
    /// The framing registered.
    framing: &'static Framing,
}

impl Base {
    /// The base whose framing is `framing`.
    #[must_use]
    pub const fn new(framing: &'static Framing) -> Self {
        Self { framing }
    }

    /// The framing registered, for the registry alone.
    pub(crate) fn framing(self) -> &'static Framing {
        self.framing
    }
}

/// One fact a module read through its [`Input`]: what its declarations
/// were made from beside its block, whose digest enters the key of what it
/// declares (decision 0275 point 7).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Fact {
    /// Whether the build generated its material, or validates.
    Generating,
    /// A public half the build generated, by its name (decision 0013).
    Generated(String),
    /// A file of the project, by its path there.
    Project(ProjectPath),
    /// The lock's pin of a download, by the download's name.
    Pin(String),
    /// The resolution's identity of a package, by its name.
    Identity(PackageName),
    /// What the machine's screen shows a person ([`Screen`]).
    Screen,
    /// The identifiers the project's lock list keeps for the machine's
    /// accounts and groups.
    Kept,
}

/// What a machine's own screen shows a person: a fact the engine computes
/// from the sealed configuration before it plans ([`Screen::of`]), which a
/// module that serves every screen reads -- the faces of the fonts module,
/// on a desktop session's screen or a graphical kiosk's -- without reading
/// the desktop's or the kiosk's block (D-20261223-0652-5). One fact, read
/// the same way by every module that reads it, and recorded as every fact
/// is ([`Fact::Screen`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Screen {
    /// A person's desktop session: its apps, and the documents they show.
    Session,
    /// A kiosk's compositor on its graphical display, showing one program
    /// and nothing of a person's session.
    Compositor,
}

impl Screen {
    /// What `config`'s machine's screen shows: a desktop session's, a
    /// graphical kiosk's compositor, or nothing -- a kiosk on the console,
    /// or no screen of the machine's own -- as
    /// [`atomos_config::schema::desktop::carried`] says what of the atomos
    /// Desktop the image carries.
    #[must_use]
    pub fn of(config: &Config) -> Option<Self> {
        atomos_config::schema::desktop::carried(config).map(|carried| match carried {
            atomos_config::schema::desktop::Carried::Session(_) => Self::Session,
            atomos_config::schema::desktop::Carried::Compositor => Self::Compositor,
        })
    }

    /// Its one word, as a content key holds it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Session => "session",
            Self::Compositor => "compositor",
        }
    }
}

/// What the engine knows before it plans, which a module may read through
/// its [`Input`] and nothing else.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Facts {
    /// The public halves the build generated (decision 0013).
    generated: Generated,
    /// Each file of the project a module may read, with its SHA-256.
    project: BTreeMap<ProjectPath, [u8; 32]>,
    /// The lock's pins, by the download's name.
    pins: BTreeMap<String, Pin>,
    /// The resolution's identities, by the package's name.
    identities: BTreeMap<PackageName, String>,
    /// What the machine's screen shows.
    screen: Option<Screen>,
    /// The identifiers the lock list keeps for the machine's accounts and
    /// groups.
    kept: Kept,
}

impl Facts {
    /// The facts of a build that generated `generated`, nothing else known
    /// yet.
    #[must_use]
    pub fn new(generated: Generated) -> Self {
        Self {
            generated,
            ..Self::default()
        }
    }

    /// The same facts with the project's file at `path`, of `digest`.
    #[must_use]
    pub fn with_project(mut self, path: ProjectPath, digest: [u8; 32]) -> Self {
        self.project.insert(path, digest);
        self
    }

    /// The same facts with the lock's pin of the download `name`.
    #[must_use]
    pub fn with_pin(mut self, name: impl Into<String>, pin: Pin) -> Self {
        self.pins.insert(name.into(), pin);
        self
    }

    /// The same facts with what the machine's screen shows.
    #[must_use]
    pub fn with_screen(mut self, screen: Option<Screen>) -> Self {
        self.screen = screen;
        self
    }

    /// The same facts with the identifiers the lock list keeps for the
    /// machine's accounts and groups.
    #[must_use]
    pub fn with_kept(mut self, kept: Kept) -> Self {
        self.kept = kept;
        self
    }

    /// The same facts with the resolution's identity of `package`.
    #[must_use]
    pub fn with_identity(mut self, package: PackageName, identity: impl Into<String>) -> Self {
        self.identities.insert(package, identity.into());
        self
    }

    /// What each fact of `read` -- what a module read through its input,
    /// [`Finished::read`] -- is in these facts, by the fact's words, none
    /// where these facts hold none: the part of the content key of what
    /// the module declared made beside its block
    /// (`atomos_composition::key::resource`, decision 0275 point 7).
    #[must_use]
    pub fn values(&self, read: &BTreeSet<Fact>) -> BTreeMap<String, Option<Vec<u8>>> {
        read.iter()
            .map(|fact| match fact {
                Fact::Generating => (
                    "generating".to_owned(),
                    Some(vec![u8::from(self.generated.produced())]),
                ),
                Fact::Generated(name) => (
                    format!("generated {name}"),
                    self.generated
                        .public(name)
                        .map(|public| public.as_bytes().to_vec()),
                ),
                Fact::Project(path) => (
                    format!("project {path}"),
                    self.project.get(path).map(|digest| digest.to_vec()),
                ),
                Fact::Pin(name) => (
                    format!("pin {name}"),
                    self.pins.get(name).map(|pin| pin.to_string().into_bytes()),
                ),
                Fact::Identity(package) => (
                    format!("identity {package}"),
                    self.identities
                        .get(package)
                        .map(|identity| identity.as_bytes().to_vec()),
                ),
                Fact::Screen => (
                    "screen".to_owned(),
                    self.screen.map(|screen| screen.word().as_bytes().to_vec()),
                ),
                Fact::Kept => (
                    "kept".to_owned(),
                    Some(self.kept.lines().join("\n").into_bytes()),
                ),
            })
            .collect()
    }
}

/// The one input of one module's declaration: its block, its needs, why it
/// is on its machine, and the facts it reads, each read recorded.
///
/// Made only by the composer ([`compose`]) and by [`Declarations::module`]
/// for a module another uses: a module never makes one, so what it reads is
/// what the composer handed it.
pub struct Input<'a> {
    /// The module it is the input of.
    module: ModuleId,
    /// The configuration, which only [`Input::block`] reads.
    config: &'a Config,
    /// Why the module is on its machine.
    presence: Presence,
    /// The modules it needs on its machine.
    needs: &'static [ModuleId],
    /// What the engine knows.
    facts: &'a Facts,
    /// Every fact read, each once.
    read: RefCell<BTreeSet<Fact>>,
}

impl fmt::Debug for Input<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never the configuration: the input shows what the module is
        // handed, and the configuration is reached only through a block.
        formatter
            .debug_struct("Input")
            .field("module", &self.module)
            .field("presence", &self.presence)
            .field("needs", &self.needs)
            .field("read", &self.read.borrow())
            .finish_non_exhaustive()
    }
}

impl<'a> Input<'a> {
    /// The input of `module`, on its machine because of `presence`.
    fn new(module: &dyn Module, config: &'a Config, presence: Presence, facts: &'a Facts) -> Self {
        Self {
            module: module.id(),
            config,
            presence,
            needs: module.same_machine(),
            facts,
            read: RefCell::new(BTreeSet::new()),
        }
    }

    /// The module whose input it is.
    #[must_use]
    pub fn module(&self) -> ModuleId {
        self.module
    }

    /// Why the module is on its machine: its configuration selects it, or a
    /// module that is there needs it -- then it declares its work with its
    /// recommended values where the configuration has no block for it
    /// (roadmap M3.60, "configured automatically").
    #[must_use]
    pub fn presence(&self) -> &Presence {
        &self.presence
    }

    /// The modules it needs on its machine (its
    /// [`Module::same_machine`]): the ones it may use through
    /// [`Declarations::module`].
    #[must_use]
    pub fn needs(&self) -> &'static [ModuleId] {
        self.needs
    }

    /// Its block of the configuration, or none where the configuration
    /// has none.
    ///
    /// # Errors
    ///
    /// [`Error::Foreign`] where `B` is another module's block: a module
    /// reads its own block alone (D-20261223-0652-5).
    pub fn block<B: Block<'a>>(&self) -> Result<Option<B>, Error> {
        // A block's module is a module's name, kebab-case, or the build
        // does not compile.
        let owner = const { ModuleId::new(B::MODULE) };
        if owner != self.module {
            return Err(Error::Foreign {
                module: self.module,
                owner,
            });
        }
        Ok(B::of(self.config))
    }

    /// A public half the build generated, by the name it is stored under
    /// (decision 0013), or none: none always while validating, which
    /// generates nothing ([`Generated::unknown`]).
    #[must_use]
    pub fn generated(&self, name: &str) -> Option<&'a str> {
        self.read
            .borrow_mut()
            .insert(Fact::Generated(name.to_owned()));
        self.facts.generated.public(name)
    }

    /// Whether the build generated its material: false while validating.
    #[must_use]
    pub fn generating(&self) -> bool {
        self.read.borrow_mut().insert(Fact::Generating);
        self.facts.generated.produced()
    }

    /// What the machine's screen shows a person, or none where it has no
    /// screen of its own or shows a console alone ([`Screen::of`]).
    #[must_use]
    pub fn screen(&self) -> Option<Screen> {
        self.read.borrow_mut().insert(Fact::Screen);
        self.facts.screen
    }

    /// The identifiers the project's lock list keeps for the machine's
    /// accounts and groups: what the accounts' owner carries, so that its
    /// composer gives a kept identifier to its name alone.
    #[must_use]
    pub fn kept(&self) -> &'a Kept {
        self.read.borrow_mut().insert(Fact::Kept);
        &self.facts.kept
    }

    /// The SHA-256 of the project's file at `path`, or none where the
    /// project has no such file.
    #[must_use]
    pub fn project(&self, path: &ProjectPath) -> Option<[u8; 32]> {
        self.read.borrow_mut().insert(Fact::Project(path.clone()));
        self.facts.project.get(path).copied()
    }

    /// The lock's pin of the download `name`, which the configuration asks
    /// for at `at`.
    ///
    /// # Errors
    ///
    /// [`Error::Unlocked`], naming the download and the line, where the
    /// lock has no pin for it.
    pub fn pin(&self, name: &str, at: Option<Location>) -> Result<&'a Pin, Error> {
        self.read.borrow_mut().insert(Fact::Pin(name.to_owned()));
        self.facts
            .pins
            .get(name)
            .ok_or_else(|| self.unlocked(format!("the download {name}"), at))
    }

    /// The resolution's identity of `package`, which the configuration asks
    /// for at `at`.
    ///
    /// # Errors
    ///
    /// [`Error::Unlocked`], naming the package and the line, where the lock
    /// has not resolved it.
    pub fn identity(&self, package: &PackageName, at: Option<Location>) -> Result<&'a str, Error> {
        self.read
            .borrow_mut()
            .insert(Fact::Identity(package.clone()));
        self.facts
            .identities
            .get(package)
            .map(String::as_str)
            .ok_or_else(|| self.unlocked(format!("the package {package}"), at))
    }

    /// The refusal of the value at the configuration path `path`, written
    /// at `at`: what the module cannot serve, said with where it is.
    #[must_use]
    pub fn refused(
        &self,
        path: impl Into<String>,
        at: Option<Location>,
        problem: impl Into<String>,
    ) -> Error {
        Error::Refused {
            module: self.module,
            value: Box::new(RefusedValue {
                path: path.into(),
                at,
                problem: problem.into(),
            }),
        }
    }

    /// The refusal of `what`, which the lock does not hold, asked for at
    /// `at`.
    fn unlocked(&self, what: String, at: Option<Location>) -> Error {
        Error::Unlocked {
            module: self.module,
            fact: Box::new(Asked { what, at }),
        }
    }

    /// The input of `module`, which this input's module uses: the same
    /// configuration and facts, its own needs, and on the machine because
    /// this one needs it.
    fn of(&self, module: &dyn Module) -> Self {
        let mut chain = match &self.presence {
            Presence::Selected => vec![self.module],
            Presence::Needed { chain } => chain.clone(),
        };
        chain.push(module.id());
        Self::new(module, self.config, Presence::Needed { chain }, self.facts)
    }
}

/// One frame of a declaration's provenance as it is gathered: a module,
/// and its instance -- the module itself where it serves the one.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Gathered {
    /// The module.
    module: ModuleId,
    /// Its instance, or none for the module's one.
    instance: Option<Name>,
}

/// The frames a declaration passes through: the outermost, the composer's,
/// and those inside it, the outermost first.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Chain {
    /// The composer's frame: the module it asked.
    outermost: ModuleId,
    /// The frames inside it.
    inner: Vec<Gathered>,
}

impl Chain {
    /// The module whose frame is innermost: the one declaring now.
    fn innermost(&self) -> ModuleId {
        self.inner
            .last()
            .map_or(self.outermost, |gathered| gathered.module)
    }

    /// The provenance the chain is.
    fn provenance(&self) -> Result<Provenance, Error> {
        let mut provenance = Provenance::new(frame(self.outermost, None)?);
        for gathered in &self.inner {
            provenance = provenance.through(frame(gathered.module, gathered.instance.clone())?);
        }
        Ok(provenance)
    }
}

/// The frame of `module`'s `instance`, or of its one.
fn frame(module: ModuleId, instance: Option<Name>) -> Result<Frame, Error> {
    // A module's name is kebab-case (`ModuleId::new`), which a name of the
    // vocabulary always takes.
    let module = Name::read(module.word()).map_err(Error::vocabulary(module, "its name"))?;
    Ok(Frame {
        instance: instance.unwrap_or_else(|| module.clone()),
        module,
    })
}

/// What a module and the modules it uses declare, gathered with where each
/// declaration came from.
///
/// Made by the composer alone ([`compose`]), with the outermost frame of
/// every declaration its own: what a module holds is always inside one.
pub struct Declarations<'r> {
    /// The registry the machine is composed with: where a used module is
    /// found, and the framings it holds.
    registry: &'r Registry,
    /// The frames the declarations made now pass through.
    chain: Chain,
    /// Every resource declared, with its frames.
    resources: Vec<(Resource, Chain)>,
    /// Every expectation stated, with its frames.
    expectations: Vec<(Expectation, Chain)>,
    /// What each module read through its input.
    read: BTreeMap<ModuleId, BTreeSet<Fact>>,
    /// The first resource declared outside the frame of the base module
    /// that owns its kind, refused when the declarations are finished.
    misplaced: Option<Error>,
}

impl fmt::Debug for Declarations<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The registry is the composer's, and printed by it.
        formatter
            .debug_struct("Declarations")
            .field("chain", &self.chain)
            .field("resources", &self.resources)
            .field("expectations", &self.expectations)
            .field("read", &self.read)
            .field("misplaced", &self.misplaced)
            .finish_non_exhaustive()
    }
}

impl<'r> Declarations<'r> {
    /// Declarations made inside the composer's frame of `module`, with
    /// `registry`.
    fn new(registry: &'r Registry, module: ModuleId) -> Self {
        Self {
            registry,
            chain: Chain {
                outermost: module,
                inner: Vec::new(),
            },
            resources: Vec::new(),
            expectations: Vec::new(),
            read: BTreeMap::new(),
            misplaced: None,
        }
    }

    /// Run `body` as the instance `instance` -- the module's one, for none
    /// -- of the base module `framing` frames: what it declares passes
    /// through that frame, inside the frames it is called in. What a base
    /// module's constructor declares for its caller passes through the
    /// base module's frame so.
    ///
    /// # Errors
    ///
    /// [`Error::Unframed`] where the registry does not hold `framing` as a
    /// base module's: only a base module frames, by its own; and `body`'s
    /// own error.
    pub fn within<T>(
        &mut self,
        framing: &'static Framing,
        instance: Option<Name>,
        body: impl FnOnce(&mut Self) -> Result<T, Error>,
    ) -> Result<T, Error> {
        if !self.registry.frames(framing) {
            return Err(Error::Unframed {
                module: self.chain.innermost(),
                framing: framing.module,
            });
        }
        self.chain.inner.push(Gathered {
            module: framing.module,
            instance,
        });
        let result = body(self);
        self.chain.inner.pop();
        result
    }

    /// Declare `resource`, its provenance the frames it is declared in.
    ///
    /// A resource of a kind a base module owns ([`Framing::owning`]) is
    /// declared in that module's frame alone: anywhere else it is refused
    /// as the declarations are finished ([`Error::Owned`]), so that what
    /// the base module decides for its kind -- a unit's walls from its
    /// program's manifest -- no module declares past.
    pub fn declare(&mut self, resource: Resource) {
        let kind = resource.kind();
        let declaring = self.chain.innermost();
        if let Some(owner) = self.registry.owner(kind)
            && owner != declaring
            && self.misplaced.is_none()
        {
            self.misplaced = Some(Error::Owned {
                module: declaring,
                kind: kind.word(),
                owner,
            });
        }
        self.resources.push((resource, self.chain.clone()));
    }

    /// State `expectation`, a claim only this module can make beside the
    /// ones its resources derive (decision 0275 point 9), its provenance
    /// the frames it is stated in.
    pub fn expect(&mut self, expectation: Expectation) {
        self.expectations.push((expectation, self.chain.clone()));
    }

    /// Declare what the module `id` declares for the module whose input is
    /// `input`, which needs it on its machine: the registry's module, inside
    /// its frame, from an input of its own.
    ///
    /// # Errors
    ///
    /// [`Error::Unneeded`] where `input`'s module does not need `id` on its
    /// machine -- one module uses another only by a need it declares, which
    /// the order and the closure read (Q-464), and the registry holds every
    /// module a need names; and the used module's own error.
    pub fn module(&mut self, id: ModuleId, input: &Input<'_>) -> Result<(), Error> {
        let registry = self.registry;
        let Some(module) = registry.get(id).filter(|_| input.needs.contains(&id)) else {
            return Err(Error::Unneeded {
                module: input.module,
                used: id,
            });
        };
        let inner = input.of(module);
        self.chain.inner.push(Gathered {
            module: module.id(),
            instance: None,
        });
        let declared = module.declare(&inner, self);
        self.chain.inner.pop();
        self.recorded(module.id(), inner);
        declared
    }

    /// The door of what a module's legacy part declares
    /// ([`crate::module::Legacy::declare`]): accounts and groups alone.
    pub fn accounts(&mut self) -> Accounts<'_, 'r> {
        Accounts(self)
    }

    /// Keep what `module` read through `input`, where it read anything.
    fn recorded(&mut self, module: ModuleId, input: Input<'_>) {
        let read = input.read.into_inner();
        if !read.is_empty() {
            self.read.entry(module).or_default().extend(read);
        }
    }
}

/// The one door a module's legacy part declares through
/// ([`crate::module::Legacy::declare`], roadmap M3.207): accounts and
/// groups alone, as the account module's constructors declare them. It
/// has no way to declare a resource of its own -- the type has none --,
/// and it opens the frame of a base module that owns the accounts' kinds
/// alone ([`Framing::owning`]), whose framing no module but the account
/// module names. A road, not a second way: it goes with the legacy trait
/// (roadmap M3.218), when every module declares its work whole.
#[derive(Debug)]
pub struct Accounts<'d, 'r>(&'d mut Declarations<'r>);

impl<'r> Accounts<'_, 'r> {
    /// Run `body` as the instance `instance` of the base module `framing`
    /// frames ([`Declarations::within`]), where that base module owns the
    /// accounts: what a legacy part declares is an account or a group its
    /// constructor makes.
    ///
    /// # Errors
    ///
    /// [`Error::Unaccounted`] for a framing that owns no account;
    /// [`Declarations::within`]'s and `body`'s own.
    pub fn within<T>(
        &mut self,
        framing: &'static Framing,
        instance: Option<Name>,
        body: impl FnOnce(&mut Declarations<'r>) -> Result<T, Error>,
    ) -> Result<T, Error> {
        if !framing.kinds().contains(&ResourceKind::Account) {
            return Err(Error::Unaccounted {
                module: self.0.chain.innermost(),
                framing: framing.module(),
            });
        }
        self.0.within(framing, instance, body)
    }
}

/// Who declared a resource, as [`finish`] gathers it: the module whose
/// action realises it, every module that declared it, every chain.
type Declarers = (ModuleId, BTreeSet<ModuleId>, BTreeSet<Provenance>);

/// Everything the modules of `gathered` declared, merged: see [`Finished`].
fn finish(gathered: Vec<Declarations<'_>>) -> Result<Finished, Error> {
    let mut resources: BTreeMap<Resource, Declarers> = BTreeMap::new();
    let mut expectations: BTreeMap<String, (Expectation, BTreeSet<Provenance>)> = BTreeMap::new();
    let mut read: BTreeMap<ModuleId, BTreeSet<Fact>> = BTreeMap::new();
    for declarations in gathered {
        if let Some(misplaced) = declarations.misplaced {
            return Err(misplaced);
        }
        for (resource, chain) in declarations.resources {
            let (realised_by, declared_by, provenances) = resources
                .entry(resource)
                .or_insert_with(|| (chain.outermost, BTreeSet::new(), BTreeSet::new()));
            // The least composer's, whatever order the modules declared in.
            *realised_by = (*realised_by).min(chain.outermost);
            declared_by.insert(chain.outermost);
            provenances.insert(chain.provenance()?);
        }
        for (expectation, chain) in declarations.expectations {
            let provenance = chain.provenance()?;
            match expectations.entry(expectation.id.clone()) {
                Entry::Vacant(vacant) => {
                    vacant.insert((expectation, BTreeSet::from([provenance])));
                }
                Entry::Occupied(mut occupied) if occupied.get().0 == expectation => {
                    occupied.get_mut().1.insert(provenance);
                }
                Entry::Occupied(_) => {
                    return Err(Error::Ambiguous { id: expectation.id });
                }
            }
        }
        for (module, facts) in declarations.read {
            read.entry(module).or_default().extend(facts);
        }
    }
    owned(&resources)?;
    Ok(Finished {
        resources: resources
            .into_iter()
            .map(
                |(resource, (realised_by, declared_by, provenances))| Composed {
                    resource,
                    realised_by,
                    declared_by,
                    provenances: provenances.into_iter().collect(),
                },
            )
            .collect(),
        expectations: expectations
            .into_values()
            .map(|(expectation, provenances)| Stated {
                expectation,
                provenances: provenances.into_iter().collect(),
            })
            .collect(),
        read,
    })
}

/// Refuse a contribution to an aggregate no resource of the machine owns
/// (decision 0275 point 4): what it contributes would be realised into no
/// file -- an account in no `/etc/passwd` -- and the image would lack it
/// unseen. Asked of every machine's declarations as they are finished,
/// so that it is refused at the plan, naming the module that declared it.
/// A declared unit owns the drop-ins over it, as an `owns` resource owns
/// its aggregate; one Debian brings is owned by the module that installs
/// its package, through an `owns` of its own.
///
/// # Errors
///
/// [`Error::Unowned`] for the first such contribution in the resources'
/// order.
fn owned(resources: &BTreeMap<Resource, Declarers>) -> Result<(), Error> {
    let owners: BTreeSet<Aggregate> = resources
        .keys()
        .filter_map(|resource| match resource {
            Resource::Owns(owns) => Some(owns.aggregate.clone()),
            // A unit's declaration owns its drop-ins: whoever declares
            // `unit:<name>` owns `drop-ins:<name>`, and others contribute
            // to it; a contribution to a unit nobody declares stays
            // refused (the coordinator, 2026-12-31).
            Resource::Unit(unit) => Some(Aggregate::DropIns(DropInTarget::Unit(unit.name.clone()))),
            _ => None,
        })
        .collect();
    for (resource, (realised_by, _, _)) in resources {
        if let Some(aggregate) =
            resource
                .footprint()
                .claims
                .into_iter()
                .find_map(|claim| match claim {
                    Claim::Contributes { to, .. } if !owners.contains(&to) => Some(to),
                    _ => None,
                })
        {
            return Err(Error::Unowned {
                module: *realised_by,
                resource: resource.canonical(),
                aggregate: aggregate.to_string(),
            });
        }
    }
    Ok(())
}

/// One resource of a machine, with every chain of module instances that
/// declared it: equal declarations are one resource (decision 0275 point
/// 6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Composed {
    /// The resource.
    pub resource: Resource,
    /// The module whose declared action realises it: of the modules the
    /// composer asked that declared it, the least by name, so that a
    /// resource two modules declare alike is realised once, by the same
    /// action whatever order they declared in (roadmap M15.79).
    pub realised_by: ModuleId,
    /// Every module that declared it, as the outermost composer of a chain
    /// -- a legacy module among them through its legacy part's accounts
    /// alone (`Legacy::declare`, roadmap M3.207).
    pub declared_by: BTreeSet<ModuleId>,
    /// Who declared it, each chain once, in order: never none.
    pub provenances: Vec<Provenance>,
}

/// An expectation the modules stated, with every chain that stated it:
/// equal expectations are one, as equal resources are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stated {
    /// The expectation.
    pub expectation: Expectation,
    /// Who stated it, each chain once, in order: never none.
    pub provenances: Vec<Provenance>,
}

impl Stated {
    /// The claim's one text: its line as the daemon that answers it reads
    /// it, and its breaker's (`-` for one its kind breaks), tab-separated.
    fn claim(&self) -> String {
        let claim = wire::write(std::slice::from_ref(&self.expectation));
        let breaker = wire::breakers(std::slice::from_ref(&self.expectation));
        let breaker = breaker.trim_end_matches('\n');
        format!(
            "{}\t{}",
            claim.trim_end_matches('\n'),
            if breaker.is_empty() { "-" } else { breaker }
        )
    }
}

/// A machine's declarations, finished: its resources in one canonical
/// order, each once with every provenance chain; the expectations its
/// modules stated, in the order of their ids, each once with every chain;
/// and what each module read.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Finished {
    /// The resources, in the resources' order.
    resources: Vec<Composed>,
    /// The expectations stated, in the order of their ids.
    expectations: Vec<Stated>,
    /// What each module read through its input.
    read: BTreeMap<ModuleId, BTreeSet<Fact>>,
}

impl Finished {
    /// The resources, in the resources' order, each once.
    #[must_use]
    pub fn resources(&self) -> &[Composed] {
        &self.resources
    }

    /// The expectations the modules stated, in the order of their ids.
    #[must_use]
    pub fn expectations(&self) -> &[Stated] {
        &self.expectations
    }

    /// Every fact a module read through its input, each as often as
    /// modules read it, in the modules' order.
    pub fn facts_read(&self) -> impl Iterator<Item = &Fact> {
        self.read.values().flatten()
    }

    /// The facts `module` read through its input, or none where it read
    /// none.
    #[must_use]
    pub fn read(&self, module: ModuleId) -> Option<&BTreeSet<Fact>> {
        self.read.get(&module)
    }

    /// The machine's catalogue: every declaration with its provenance, one
    /// line each, in the catalogue's order.
    #[must_use]
    pub fn catalogue(&self) -> Catalogue {
        Catalogue::new(self.resources.iter().flat_map(|composed| {
            composed.provenances.iter().map(|provenance| Declared {
                resource: composed.resource.clone(),
                provenance: provenance.clone(),
            })
        }))
    }

    /// The machine's one text: its catalogue, then a line for each chain
    /// of each expectation -- the claim, its breaker and the chain --
    /// headed by their number: the same declarations and expectations,
    /// the same bytes, whatever order they were made in.
    #[must_use]
    pub fn canonical(&self) -> String {
        let mut text = self.catalogue().canonical();
        let lines: Vec<String> = self
            .expectations
            .iter()
            .flat_map(|stated| {
                let claim = stated.claim();
                stated
                    .provenances
                    .iter()
                    .map(move |provenance| format!("{claim}\t{}", provenance.canonical()))
            })
            .collect();
        text.push_str("expectations ");
        text.push_str(&lines.len().to_string());
        text.push('\n');
        for line in lines {
            text.push_str(&line);
            text.push('\n');
        }
        text
    }

    /// The declared actions of the machine (roadmap M15.79): for each
    /// module whose action realises any, the resources it realises, in the
    /// resources' order -- each resource in exactly one action.
    #[must_use]
    pub fn actions(&self) -> BTreeMap<ModuleId, Vec<Resource>> {
        let mut actions: BTreeMap<ModuleId, Vec<Resource>> = BTreeMap::new();
        for composed in &self.resources {
            actions
                .entry(composed.realised_by)
                .or_default()
                .push(composed.resource.clone());
        }
        actions
    }

    /// The footprint of the step that realises the resources: the union of
    /// theirs, derived and never written (decision 0275 point 3).
    #[must_use]
    pub fn footprint(&self) -> Footprint {
        let mut union = Footprint::default();
        for composed in &self.resources {
            let footprint = composed.resource.footprint();
            union.claims.extend(footprint.claims);
            union.reads.extend(footprint.reads);
            union.needs.extend(footprint.needs);
        }
        union
    }
}

/// The modules of `registry` whose work `config` asks for by declaring it:
/// each asked as selected ([`Presence::Selected`]) from an input of its own
/// over `facts`, every one that declares a resource or states an
/// expectation, its legacy part's accounts among them
/// ([`crate::module::Legacy::declare`]) -- what a machine's instances are
/// closed from ([`Registry::instances`]), beside the modules that plan
/// legacy steps.
///
/// # Errors
///
/// The first module's [`Error`], in the registry's order.
pub fn selected(
    registry: &Registry,
    config: &Config,
    facts: &Facts,
) -> Result<BTreeSet<ModuleId>, Error> {
    let mut asked = BTreeSet::new();
    for module in registry.ordered() {
        let input = Input::new(module, config, Presence::Selected, facts);
        let mut out = Declarations::new(registry, module.id());
        module.declare(&input, &mut out)?;
        if let Some(legacy) = module.legacy() {
            legacy.declare(config, &mut out.accounts())?;
        }
        if !out.resources.is_empty() || !out.expectations.is_empty() {
            asked.insert(module.id());
        }
    }
    Ok(asked)
}

/// Ask each of a machine's modules -- `instances`, with why each is there,
/// of `registry` -- what `config` asks of it, each from an input of its own
/// over `facts`, and finish what they declare.
///
/// The composer's entry: each module's declarations pass through the
/// outermost frame it assigns, the module's own; the registry is where a
/// used module is found and what holds the base modules' framings. A
/// module that is on the machine and that another module uses through
/// [`Declarations::module`] declares twice, merged: its resources carry
/// both chains, its own and its user's, which is what `validate --explain`
/// says of them.
///
/// # Errors
///
/// [`Error::Unregistered`] for a module of `instances` the registry does
/// not hold; the first module's [`Error`], in the order of the modules'
/// names; and [`Error::Ambiguous`] for two different claims under one id.
pub fn compose(
    registry: &Registry,
    instances: &Instances,
    config: &Config,
    facts: &Facts,
) -> Result<Finished, Error> {
    let mut gathered = Vec::new();
    for (id, presence) in instances.iter() {
        let module = registry.get(id).ok_or(Error::Unregistered { module: id })?;
        let input = Input::new(module, config, presence.clone(), facts);
        let mut out = Declarations::new(registry, module.id());
        module.declare(&input, &mut out)?;
        if let Some(legacy) = module.legacy() {
            legacy.declare(config, &mut out.accounts())?;
        }
        out.recorded(module.id(), input);
        gathered.push(out);
    }
    finish(gathered)
}
