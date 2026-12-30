// SPDX-License-Identifier: Apache-2.0

//! Realisation (roadmap M3.137): every kind's realisation reads the
//! composition through one view, held to its resource's footprint.

use std::collections::BTreeSet;

use atomos_composition::realise::{
    Body, Entry, Identifiers, Instance, Nothing, Patch, Recording, Refusal, View,
};
use atomos_composition::realisers::{
    Realised, Realiser, Realisers, Registered, SetRealiser, TwoRealisers,
};
use atomos_composition::resource::{Content, Directory, File, Form, Mode, Owner, Piece, Value};
use atomos_composition::{Read, Resource, ResourceKind};
use atomos_objects::{Aggregate, Name, NormalPath, Object, ProjectPath};
use proptest::prelude::{Strategy, prop_assert_eq, proptest};

use super::instance::instance;
use super::{drawn_resources, example, path, valid_name};

/// A composition's answers, each read counted -- or, where `bare`, a
/// composition that has no account, group, pin, download or file.
#[derive(Default)]
struct World {
    /// The reads made, each as often as it was made.
    asked: usize,
    /// Every aggregate's contributions.
    contributions: Vec<Resource>,
    /// Whether it answers nothing.
    bare: bool,
}

impl World {
    /// The composition that answers nothing.
    fn bare() -> Self {
        Self {
            bare: true,
            ..Self::default()
        }
    }
}

impl View for World {
    fn account(&mut self, name: &Name) -> Option<Identifiers> {
        self.asked += 1;
        (!self.bare && name.text() != "nobody-here").then_some(Identifiers { uid: 100, gid: 101 })
    }

    fn group(&mut self, name: &Name) -> Option<u32> {
        self.asked += 1;
        (!self.bare && name.text() != "nobody-here").then_some(102)
    }

    fn path(&mut self, _: &NormalPath) -> Option<[u8; 32]> {
        self.asked += 1;
        (!self.bare).then_some([1; 32])
    }

    fn entry(&mut self, _: &NormalPath) -> Option<atomos_composition::realise::Entry> {
        self.asked += 1;
        None
    }

    fn listing(&mut self, _: &NormalPath) -> Option<Vec<String>> {
        self.asked += 1;
        (!self.bare).then(|| vec!["a".to_owned()])
    }

    fn absent(&mut self, _: &NormalPath) -> bool {
        self.asked += 1;
        true
    }

    fn project(&mut self, _: &ProjectPath) -> Option<Vec<u8>> {
        self.asked += 1;
        (!self.bare).then(|| b"project".to_vec())
    }

    fn contributions(&mut self, _: &Aggregate) -> Vec<Resource> {
        self.asked += 1;
        self.contributions.clone()
    }

    fn pin(&mut self, _: &Name) -> Option<[u8; 32]> {
        self.asked += 1;
        (!self.bare).then_some([2; 32])
    }

    fn download(&mut self, _: &Name) -> Option<Vec<u8>> {
        self.asked += 1;
        (!self.bare).then(|| b"downloaded".to_vec())
    }

    fn source_date(&mut self) -> u64 {
        self.asked += 1;
        1_700_000_000
    }
}

/// Read `read` through `view`, where a view has a method for it: every
/// read but the whole tree, a closure and an object without a value of
/// its own, which program steps read in their sandbox.
fn through(view: &mut dyn View, read: &Read) -> bool {
    match read {
        Read::Object(Object::Account(name)) => {
            let _ = view.account(name);
        }
        Read::Object(Object::Group(name)) => {
            let _ = view.group(name);
        }
        Read::Path(at) => {
            let _ = view.path(at);
        }
        Read::Listing(at) => {
            let _ = view.listing(at);
        }
        Read::Absence(at) => {
            let _ = view.absent(at);
        }
        Read::Project(at) => {
            let _ = view.project(at);
        }
        Read::Contributions(aggregate) => {
            let _ = view.contributions(aggregate);
        }
        Read::Pin(name) => {
            let _ = view.pin(name);
        }
        Read::SourceDate => {
            let _ = view.source_date();
        }
        Read::Object(_) | Read::Tree | Read::Closure(_) => return false,
    }
    true
}

/// A realiser of one kind that reads its resource's footprint through
/// its view, and `beyond` besides, and makes `made`.
struct Probe {
    kind: ResourceKind,
    beyond: Vec<Read>,
    made: Result<Patch, Refusal>,
}

impl Realiser for Probe {
    fn kind(&self) -> ResourceKind {
        self.kind
    }

    fn realise(&self, resource: &Resource, view: &mut dyn View) -> Result<Patch, Refusal> {
        for read in resource.footprint().reads.iter().chain(&self.beyond) {
            through(view, read);
        }
        self.made.clone()
    }
}

/// Every kind's probe, each reading `beyond` besides its footprint and
/// making nothing.
fn probes(beyond: &[Read]) -> Realisers {
    Realisers::new(
        ResourceKind::EVERY
            .into_iter()
            .map(|kind| {
                Registered::One(Box::new(Probe {
                    kind,
                    beyond: beyond.to_vec(),
                    made: Ok(Patch::new()),
                }))
            })
            .collect(),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// Verifies: REQ-RESOURCE-39. Technique: exhaustive over every kind of
/// the closed set. Oracle: decision 0275 points 1 and 7: a realisation
/// that reads what its footprint declares is accepted, and what it read
/// is every read of the footprint a view can make, each once.
#[test]
fn every_kind_s_realisation_that_reads_its_footprint_is_accepted_with_its_reads() {
    let realisers = probes(&[]);
    assert_eq!(realisers.kinds().collect::<Vec<_>>(), ResourceKind::EVERY);
    for kind in ResourceKind::EVERY {
        let (resource, ..) = example(kind);
        let mut world = World::default();
        let realised = realisers
            .realise(&resource, &mut world)
            .unwrap_or_else(|error| panic!("{kind:?}: {}", atomos_error::said(&error)));
        let readable: BTreeSet<Read> = resource
            .footprint()
            .reads
            .into_iter()
            .filter(|read| through(&mut World::default(), read))
            .collect();
        assert_eq!(realised.reads, readable, "{kind:?}");
        assert_eq!(
            world.asked,
            readable.len(),
            "{kind:?}: each read reached the world"
        );
        assert_eq!(realised.patch, Patch::new(), "{kind:?}");
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-RESOURCE-39. Technique: property over resources of
    /// every kind, every field's variants reached. Oracle: decision 0275
    /// point 7 and the primitivesplan study §2.4: a realisation that
    /// reads its footprint is accepted with exactly those reads, and one
    /// read beyond it is refused, naming it.
    #[test]
    fn any_resource_s_realisation_is_held_to_its_footprint(resource in drawn_resources()) {
        let readable: BTreeSet<Read> = resource
            .footprint()
            .reads
            .into_iter()
            .filter(|read| through(&mut World::default(), read))
            .collect();
        prop_assert_eq!(
            probes(&[]).realise(&resource, &mut World::default()).map(|realised| realised.reads),
            Ok(readable)
        );
        let beyond = Read::Pin(valid_name("not-declared"));
        prop_assert_eq!(
            probes(std::slice::from_ref(&beyond)).realise(&resource, &mut World::default()),
            Err(Refusal::Undeclared {
                kind: resource.kind(),
                reads: vec![beyond],
            })
        );
    }
}

/// Verifies: REQ-RESOURCE-39. Technique: fault-injection, exhaustive over every
/// kind -- one read beyond the footprint, by a realiser that succeeds and
/// by one that fails. Oracle: decision 0275 point 7 (a read outside the
/// footprint is a read outside the key) and the primitivesplan study
/// §2.4: refused, naming the read, whatever the realiser made.
#[test]
fn a_read_beyond_the_footprint_is_refused_naming_it_whatever_was_made() {
    let beyond = Read::Pin(valid_name("not-declared"));
    for made in [Ok(Patch::new()), Err(Refusal::Unmet("no owner".to_owned()))] {
        let realisers = Realisers::new(
            ResourceKind::EVERY
                .into_iter()
                .map(|kind| {
                    Registered::One(Box::new(Probe {
                        kind,
                        beyond: vec![beyond.clone()],
                        made: made.clone(),
                    }))
                })
                .collect(),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        for kind in ResourceKind::EVERY {
            let (resource, ..) = example(kind);
            assert_eq!(
                realisers.realise(&resource, &mut World::default()),
                Err(Refusal::Undeclared {
                    kind,
                    reads: vec![beyond.clone()]
                }),
                "{kind:?}"
            );
        }
    }
    let (unit, ..) = example(ResourceKind::Unit);
    let refused = probes(&[beyond, Read::SourceDate])
        .realise(&unit, &mut World::default())
        .map_err(|error| atomos_error::said(&error));
    assert_eq!(
        refused,
        Err(
            "the realiser of the kind unit read what its resource's footprint does not \
             declare: (pin not-declared), source-date"
                .to_owned()
        )
    );
}

/// Verifies: REQ-RESOURCE-39, REQ-BUILD-727. Technique: scenario -- the
/// class of the study's first run, which failed three of 150
/// realisations: a home reading its own account, and the accounts'
/// owner reading each member. Oracle: the study §2.4's fix in the
/// vocabulary: an account with a home reads its own identifiers, and
/// the owner's read of the contributions covers every account and
/// group they are at -- a membership's group too -- and no other, the
/// set its key answers (decision 0275 point 7); another account read
/// by a home is refused.
#[test]
fn a_home_reads_its_own_account_and_the_accounts_owner_reads_each_member() {
    let (account, ..) = example(ResourceKind::Account);
    let (owner, ..) = example(ResourceKind::Owns);
    let composed = || World {
        contributions: vec![account.clone()],
        ..World::default()
    };
    let member = Read::Object(Object::Account(valid_name("kea")));
    let joined = Read::Object(Object::Group(valid_name("video")));
    let realisers = probes(&[member.clone(), joined.clone()]);
    let realised = realisers
        .realise(&owner, &mut composed())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(realised.reads.contains(&member) && realised.reads.contains(&joined));
    let stranger = Read::Object(Object::Account(valid_name("any-member")));
    assert_eq!(
        probes(std::slice::from_ref(&stranger)).realise(&owner, &mut composed()),
        Err(Refusal::Undeclared {
            kind: ResourceKind::Owns,
            reads: vec![stranger.clone()]
        })
    );
    assert_eq!(
        probes(std::slice::from_ref(&stranger)).realise(&account, &mut World::default()),
        Err(Refusal::Undeclared {
            kind: ResourceKind::Account,
            reads: vec![stranger]
        })
    );
    let own = Read::Object(Object::Account(valid_name("kea")));
    assert!(
        probes(std::slice::from_ref(&own))
            .realise(&account, &mut World::default())
            .is_ok_and(|realised| realised.reads.contains(&own))
    );
}

/// A realiser of directories that makes one, its owner read through
/// its view -- root's too where it does not know that root is 0, which
/// the vocabulary fixes and no footprint reads.
struct Directories {
    /// Whether it takes root as 0 rather than asking.
    root_known: bool,
}

impl Directories {
    /// The identifier of `name` by `read`, root's 0 where it knows it.
    fn identifier(&self, name: &Name, read: impl FnOnce() -> Option<u32>) -> Option<u32> {
        if self.root_known && name.text() == "root" {
            Some(0)
        } else {
            read()
        }
    }
}

impl Realiser for Directories {
    fn kind(&self) -> ResourceKind {
        ResourceKind::Directory
    }

    fn realise(&self, resource: &Resource, view: &mut dyn View) -> Result<Patch, Refusal> {
        let Resource::Directory(directory) = resource else {
            return Err(Refusal::Unmet("not a directory".to_owned()));
        };
        let owner = &directory.owner;
        let uid = self
            .identifier(&owner.user, || view.account(&owner.user).map(|ids| ids.uid))
            .ok_or_else(|| Refusal::Unmet(format!("no account {}", owner.user)))?;
        let gid = self
            .identifier(&owner.group, || view.group(&owner.group))
            .ok_or_else(|| Refusal::Unmet(format!("no group {}", owner.group)))?;
        Patch::new().with(
            directory.path.clone(),
            Entry {
                body: Body::Directory,
                mode: directory.mode,
                uid,
                gid,
            },
        )
    }
}

/// The example directory, owned by `user` and `group`.
fn owned(user: &str, group: &str) -> (Resource, Directory) {
    let (directory, ..) = example(ResourceKind::Directory);
    let Resource::Directory(mut declared) = directory else {
        panic!("the example of a directory is one");
    };
    declared.owner.user = valid_name(user);
    declared.owner.group = valid_name(group);
    (Resource::Directory(declared.clone()), declared)
}

/// The realisers of directories alone, root's identifiers known.
fn directories() -> Realisers {
    Realisers::new(vec![Registered::One(Box::new(Directories {
        root_known: true,
    }))])
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// Verifies: REQ-RESOURCE-39. Technique: scenario -- an honest realiser
/// of one kind, its answers from the world, and one that asks for what
/// the vocabulary fixes. Oracle: decision 0275 point 1 (a realisation
/// is a pure function of the resource and what it reads; the view the
/// recording wraps answers as the world does) and point 7 (root's
/// identifiers are fixed, so no footprint reads them, and a realiser
/// that asks anyway reads beyond its footprint).
#[test]
fn an_honest_realisation_makes_its_patch_from_what_the_view_answers() {
    let (directory, declared) = owned("kea", "adm");
    let realised = directories()
        .realise(&directory, &mut World::default())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let patch = |uid, gid| {
        Patch::new()
            .with(
                declared.path.clone(),
                Entry {
                    body: Body::Directory,
                    mode: declared.mode,
                    uid,
                    gid,
                },
            )
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    };
    assert_eq!(
        realised,
        Realised {
            patch: patch(100, 102),
            reads: [
                Read::Object(Object::Account(valid_name("kea"))),
                Read::Object(Object::Group(valid_name("adm"))),
            ]
            .into_iter()
            .collect(),
        }
    );
    assert_eq!(realised.patch.entries().len(), 1);
    let (root, _) = owned("root", "root");
    assert_eq!(
        directories().realise(&root, &mut World::default()),
        Ok(Realised {
            patch: patch(0, 0),
            reads: BTreeSet::new(),
        })
    );
    let asking = Realisers::new(vec![Registered::One(Box::new(Directories {
        root_known: false,
    }))])
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        asking
            .realise(&root, &mut World::default())
            .map_err(|error| atomos_error::said(&error)),
        Err(
            "the realiser of the kind directory read what its resource's footprint does \
             not declare: (object account:root), (object group:root)"
                .to_owned()
        )
    );
}

/// A realiser that says it makes files and makes directories.
struct Mislabelled;

impl Realiser for Mislabelled {
    fn kind(&self) -> ResourceKind {
        ResourceKind::File
    }

    fn realise(&self, resource: &Resource, view: &mut dyn View) -> Result<Patch, Refusal> {
        Directories { root_known: true }.realise(resource, view)
    }
}

/// Verifies: REQ-RESOURCE-39. Technique: partition -- a kind no
/// realiser makes, two realisers of one kind, two entries at one path,
/// a realiser handed a kind it does not make, and a realiser's own
/// refusal after honest reads. Oracle: §11c (one writer) and decision
/// 0275 point 1 (each kind realised by its base module's realiser):
/// each refused, saying why.
#[test]
fn a_kind_without_a_realiser_two_of_one_kind_and_two_entries_at_a_path_are_refused() {
    let (file, ..) = example(ResourceKind::File);
    let none =
        Realisers::new(Vec::new()).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        none.realise(&file, &mut World::default())
            .map_err(|error| atomos_error::said(&error)),
        Err("no realiser makes a resource of the kind file".to_owned())
    );
    assert_eq!(
        Realisers::new(vec![
            Registered::One(Box::new(Directories { root_known: true })),
            Registered::One(Box::new(Directories { root_known: true })),
        ])
        .map(|_| ())
        .map_err(|error| (error, atomos_error::said(&error))),
        Err((
            TwoRealisers(ResourceKind::Directory),
            "two realisers make the kind directory: one kind, one realiser".to_owned()
        ))
    );
    let entry = Entry {
        body: Body::Link(
            atomos_objects::TreePath::read("/usr/lib/target")
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
        ),
        mode: Mode::new(0o777).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
        uid: 0,
        gid: 0,
    };
    let at = path("/etc/a");
    assert_eq!(
        Patch::new()
            .with(at.clone(), entry.clone())
            .and_then(|patch| patch.with(at, entry))
            .map_err(|error| atomos_error::said(&error)),
        Err("the realisation puts two entries at /etc/a".to_owned())
    );
    for (user, group, refusal) in [
        ("nobody-here", "adm", "no account nobody-here"),
        ("kea", "nobody-here", "no group nobody-here"),
    ] {
        let (directory, _) = owned(user, group);
        assert_eq!(
            directories()
                .realise(&directory, &mut World::default())
                .map_err(|error| atomos_error::said(&error)),
            Err(refusal.to_owned()),
            "{user}:{group}"
        );
    }
    let mislabelled = Realisers::new(vec![Registered::One(Box::new(Mislabelled))])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        mislabelled
            .realise(&file, &mut World::default())
            .map_err(|error| atomos_error::said(&error)),
        Err("not a directory".to_owned())
    );
    assert_eq!(
        format!("{:?}", directories()),
        "Realisers { kinds: [Directory] }"
    );
    assert_eq!(
        format!(
            "{:?}",
            Registered::One(Box::new(Directories { root_known: true }))
        ),
        "One(Directory)"
    );
}

/// A realiser of one kind a set at a time: it reads every footprint of
/// the set through its view, and `beyond` besides, and makes one
/// directory an instance, named after it.
struct Sets {
    kind: ResourceKind,
    beyond: Vec<Read>,
}

impl SetRealiser for Sets {
    fn kind(&self) -> ResourceKind {
        self.kind
    }

    fn realise(
        &self,
        instance: &Instance,
        resources: &[Resource],
        view: &mut dyn View,
    ) -> Result<Patch, Refusal> {
        for read in resources
            .iter()
            .flat_map(|resource| resource.footprint().reads)
            .chain(self.beyond.iter().cloned())
        {
            through(view, &read);
        }
        Patch::new().with(
            path(&format!("/etc/{}", instance.name)),
            Entry {
                body: Body::Directory,
                mode: Mode::new(0o755)
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
                uid: 0,
                gid: 0,
            },
        )
    }
}

/// The realisers of `kind` alone, a set at a time, reading `beyond`
/// besides the set's footprints.
fn sets(kind: ResourceKind, beyond: &[Read]) -> Realisers {
    Realisers::new(vec![Registered::Set(Box::new(Sets {
        kind,
        beyond: beyond.to_vec(),
    }))])
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// Verifies: REQ-RESOURCE-63. Technique: exhaustive over every kind of
/// the closed set, each realised a set at a time -- honest, and one read
/// beyond. Oracle: decision 0275 as amended on 2026-12-28 and point 7:
/// an instance's resources realised together, every read held to the
/// footprints of the set -- a read one of them declares is declared --
/// and a read none declares refused, naming it, whatever was made.
#[test]
fn every_kind_s_set_is_realised_together_and_held_to_its_footprints() {
    let beyond = Read::Pin(valid_name("not-declared"));
    for kind in ResourceKind::EVERY {
        let (resource, ..) = example(kind);
        let readable: BTreeSet<Read> = resource
            .footprint()
            .reads
            .into_iter()
            .filter(|read| through(&mut World::default(), read))
            .collect();
        let realised = sets(kind, &[])
            .realise_set(
                &instance("one"),
                kind,
                &[resource.clone(), resource.clone()],
                &mut World::default(),
            )
            .unwrap_or_else(|error| panic!("{kind:?}: {}", atomos_error::said(&error)));
        assert_eq!(realised.reads, readable, "{kind:?}");
        assert_eq!(
            realised
                .patch
                .entries()
                .keys()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            ["/etc/one"],
            "{kind:?}"
        );
        assert_eq!(
            sets(kind, std::slice::from_ref(&beyond)).realise_set(
                &instance("one"),
                kind,
                std::slice::from_ref(&resource),
                &mut World::default()
            ),
            Err(Refusal::Undeclared {
                kind,
                reads: vec![beyond.clone()]
            }),
            "{kind:?}"
        );
        // Asked for alone, a kind realised a set at a time is refused.
        assert_eq!(
            sets(kind, &[]).realise(&resource, &mut World::default()),
            Err(Refusal::Alone(kind)),
            "{kind:?}"
        );
    }
    // Two members' accounts: each read one footprint of the set declares.
    let (kea, ..) = owned("kea", "adm");
    let (other, ..) = owned("dhcp", "dhcp");
    let realised = sets(ResourceKind::Directory, &[])
        .realise_set(
            &instance("two"),
            ResourceKind::Directory,
            &[kea, other],
            &mut World::default(),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    for name in ["kea", "dhcp"] {
        assert!(
            realised
                .reads
                .contains(&Read::Object(Object::Account(valid_name(name)))),
            "{name}: {:?}",
            realised.reads
        );
    }
}

/// Verifies: REQ-RESOURCE-63. Technique: partition -- a kind realised a
/// resource at a time asked by instance (nothing, one, two at one path),
/// a set holding another kind, a kind no realiser makes, and a kind
/// registered twice, alone and a set at a time. Oracle: decision 0275 as
/// amended on 2026-12-28 (every kind asked by instance through one
/// entry; one realiser a kind) and §11c (one path, one entry).
#[test]
fn a_set_of_a_kind_realised_alone_is_each_alone_and_joined_and_one_kind_one_realiser() {
    let (directory, ..) = owned("kea", "adm");
    let one = directories()
        .realise(&directory, &mut World::default())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let set = |resources: &[Resource]| {
        directories().realise_set(
            &instance("i"),
            ResourceKind::Directory,
            resources,
            &mut World::default(),
        )
    };
    assert_eq!(set(std::slice::from_ref(&directory)), Ok(one));
    assert_eq!(
        set(&[]),
        Ok(Realised {
            patch: Patch::new(),
            reads: BTreeSet::new(),
        })
    );
    assert!(
        matches!(
            set(&[directory.clone(), directory.clone()]),
            Err(Refusal::Twice(_))
        ),
        "two entries at one path"
    );
    let (file, ..) = example(ResourceKind::File);
    assert_eq!(
        set(&[directory.clone(), file.clone()]).map_err(|error| atomos_error::said(&error)),
        Err(
            "a resource of the kind file is no resource of the kind directory, the set's"
                .to_owned()
        )
    );
    assert_eq!(
        directories().realise_set(
            &instance("i"),
            ResourceKind::File,
            std::slice::from_ref(&file),
            &mut World::default()
        ),
        Err(Refusal::Unrealised(ResourceKind::File))
    );
    let set_of_directories = || {
        Registered::Set(Box::new(Sets {
            kind: ResourceKind::Directory,
            beyond: Vec::new(),
        }))
    };
    for twice in [
        Realisers::new(vec![
            Registered::One(Box::new(Directories { root_known: true })),
            set_of_directories(),
        ]),
        Realisers::new(vec![set_of_directories(), set_of_directories()]),
    ] {
        assert_eq!(
            twice.map(|_| ()),
            Err(TwoRealisers(ResourceKind::Directory))
        );
    }
}

/// Verifies: REQ-RESOURCE-39. Technique: scenario -- each method of the
/// view once through a recording. Oracle: the view's documentation:
/// each method is one read of the vocabulary, recorded once however
/// often it is made, and answered as the view it wraps answers.
#[test]
fn a_recording_records_each_method_as_its_read_and_answers_as_its_view() {
    let mut world = World::default();
    let mut recording = Recording::new(&mut world);
    let name = valid_name("kea");
    let at = path("/etc/kea");
    let project =
        ProjectPath::read("a").unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        recording.account(&name),
        Some(Identifiers { uid: 100, gid: 101 })
    );
    assert_eq!(recording.account(&name).map(|ids| ids.uid), Some(100));
    assert_eq!(recording.group(&name), Some(102));
    assert_eq!(recording.path(&at), Some([1; 32]));
    assert_eq!(recording.listing(&at), Some(vec!["a".to_owned()]));
    assert!(recording.absent(&at));
    assert_eq!(recording.project(&project), Some(b"project".to_vec()));
    assert_eq!(recording.contributions(&Aggregate::Accounts), Vec::new());
    assert_eq!(recording.pin(&name), Some([2; 32]));
    assert_eq!(recording.source_date(), 1_700_000_000);
    let expected: BTreeSet<Read> = [
        Read::Object(Object::Account(name.clone())),
        Read::Object(Object::Group(name.clone())),
        Read::Path(at.clone()),
        Read::Listing(at.clone()),
        Read::Absence(at),
        Read::Project(project),
        Read::Contributions(Aggregate::Accounts),
        Read::Pin(name),
        Read::SourceDate,
    ]
    .into_iter()
    .collect();
    assert_eq!(recording.reads(), &expected);
    assert_eq!(
        format!("{recording:?}")
            .split_once('{')
            .map(|(name, _)| name),
        Some("Recording ")
    );
    assert_eq!(
        recording.undeclared(&atomos_composition::Footprint::default()),
        expected.iter().cloned().collect::<Vec<_>>()
    );
    drop(recording);
    assert_eq!(world.asked, 10);
}

/// Verifies: REQ-RESOURCE-63. Technique: exhaustive over the view's
/// methods. Oracle: the view's documentation -- a composition with
/// nothing in it answers each read with nothing, and its date is the
/// epoch's start.
#[test]
fn the_view_of_nothing_answers_every_read_with_nothing() {
    let mut nothing = Nothing;
    let name = valid_name("kea");
    let at = path("/etc/kea");
    let project =
        ProjectPath::read("a").unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(nothing.account(&name), None);
    assert_eq!(nothing.group(&name), None);
    assert_eq!(nothing.path(&at), None);
    assert_eq!(nothing.listing(&at), None);
    assert!(nothing.absent(&at));
    assert_eq!(nothing.project(&project), None);
    assert_eq!(nothing.contributions(&Aggregate::Accounts), Vec::new());
    assert_eq!(nothing.pin(&name), None);
    assert_eq!(nothing.download(&name), None);
    assert_eq!(nothing.source_date(), 0);
}

/// The mode `bits`.
fn mode_of_bits(bits: u16) -> Mode {
    Mode::new(bits).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// A file at `at` holding `content`, of mode 0644, owned by `user` and
/// `group`.
fn file(at: &str, content: Content, (user, group): (&str, &str)) -> Resource {
    Resource::File(File {
        path: path(at),
        content,
        mode: mode_of_bits(0o644),
        owner: Owner {
            user: valid_name(user),
            group: valid_name(group),
        },
        replaces: false,
    })
}

/// What the built realisers make of `resource` through `view`, said.
fn made(resource: &Resource, view: &mut dyn View) -> Result<Vec<(String, Entry)>, String> {
    Realisers::built()
        .realise(resource, view)
        .map(|realised| {
            realised
                .patch
                .entries()
                .iter()
                .map(|(at, entry)| (at.text().to_owned(), entry.clone()))
                .collect()
        })
        .map_err(|refusal| atomos_error::said(&refusal))
}

/// Verifies: REQ-RESOURCE-39. Technique: partition over a line's pieces
/// (text, a user's identifier, a group's) and over owners (root's, read
/// nothing; another's, read). Oracle: decision 0275 point 1 (a file's
/// realisation a pure function of its parameters and what it reads) and
/// `Content::Lines` ("each line ended by a line feed").
#[test]
fn a_file_of_lines_is_each_line_and_a_line_feed_its_identifiers_as_the_accounts_give_them() {
    let lines = Content::Lines(vec![
        Value(vec![Piece::Text(super::line("first"))]),
        Value(Vec::new()),
        Value(vec![
            Piece::Text(super::line("uid=")),
            Piece::Uid(valid_name("kea")),
            Piece::Text(super::line(" gid=")),
            Piece::Gid(valid_name("adm")),
        ]),
    ]);
    for (owner, uid, gid) in [(("root", "root"), 0, 0), (("kea", "adm"), 100, 102)] {
        let resource = file("/etc/kea/kea.conf", lines.clone(), owner);
        let mut world = World::default();
        assert_eq!(
            made(&resource, &mut world),
            Ok(vec![(
                "/etc/kea/kea.conf".to_owned(),
                Entry {
                    body: Body::File(b"first\n\nuid=100 gid=102\n".to_vec()),
                    mode: mode_of_bits(0o644),
                    uid,
                    gid,
                }
            )]),
            "{owner:?}"
        );
        assert_eq!(
            world.asked,
            2 + 2 * usize::from(uid != 0),
            "{owner:?}: the line's two identifiers, and the owner's two where not root's"
        );
    }
    for (piece, refusal) in [
        (
            Piece::Uid(valid_name("nobody-here")),
            "no account nobody-here gives its identifier",
        ),
        (
            Piece::Gid(valid_name("nobody-here")),
            "no group nobody-here gives its identifier",
        ),
    ] {
        let resource = file(
            "/etc/a",
            Content::Lines(vec![Value(vec![piece])]),
            ("root", "root"),
        );
        assert_eq!(
            made(&resource, &mut World::default()),
            Err(refusal.to_owned())
        );
    }
}

/// Verifies: REQ-RESOURCE-39. Technique: state-transition -- a download
/// the view has as pinned, and one it has not. Oracle: decision 0275
/// point 1 and Q-307 (a download's bytes the lock's pin holds, read
/// through the one cache).
#[test]
fn a_file_of_a_download_holds_the_bytes_the_lock_pins_or_is_refused() {
    let resource = file(
        "/usr/share/fonts/noto/NotoSans.ttf",
        Content::Download(valid_name("noto-sans")),
        ("root", "root"),
    );
    assert_eq!(
        made(&resource, &mut World::default()),
        Ok(vec![(
            "/usr/share/fonts/noto/NotoSans.ttf".to_owned(),
            Entry {
                body: Body::File(b"downloaded".to_vec()),
                mode: mode_of_bits(0o644),
                uid: 0,
                gid: 0,
            }
        )])
    );
    assert_eq!(
        made(&resource, &mut World::bare()),
        Err(
            "the download noto-sans is not had as the lock pins it: `atomos lock` pins it, \
             and the build fetches what it pins"
                .to_owned()
        )
    );
}

/// Verifies: REQ-RESOURCE-39. Technique: partition over the forms of a
/// file this realiser does not make yet. Oracle: roadmap M3.139: a file of
/// the project's, a template, a structured value and a file that takes
/// the place of a package's file (held to the package's file list) are
/// M3.139's rest, and refused here by their form, never made empty or laid
/// unchecked -- and said so before anything is realised
/// (`Realisers::unmade`), as the plan asks.
#[test]
fn a_file_of_another_form_is_refused_by_its_form() {
    let (edited, ..) = example(ResourceKind::Edit);
    let Resource::Edit(edit) = edited else {
        panic!("an edit");
    };
    let value = super::structured_of(Form::Text(edit.value.clone()));
    for (content, form) in [
        (
            Content::Project(
                ProjectPath::read("files/motd")
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
            ),
            "file of the project's",
        ),
        (
            Content::Template {
                source: vec![super::line("{{ a }}")],
                values: value.clone(),
            },
            "file rendered from a template",
        ),
        (
            Content::Structured {
                format: edit.format,
                value: value.clone(),
            },
            "file of a structured value",
        ),
    ] {
        let refused = format!("the realiser of the kind file makes no {form}");
        let resource = file("/etc/a", content, ("root", "root"));
        assert_eq!(made(&resource, &mut World::default()), Err(refused.clone()));
        assert_eq!(
            Realisers::built()
                .unmade(&resource)
                .map(|refusal| atomos_error::said(&refusal)),
            Some(refused)
        );
    }
    let Resource::File(lines) = file("/etc/a", Content::Lines(Vec::new()), ("root", "root")) else {
        panic!("a file");
    };
    for replacing in [
        File {
            replaces: true,
            ..lines.clone()
        },
        File {
            replaces: true,
            content: Content::Download(valid_name("noto-sans")),
            ..lines
        },
    ] {
        let refused = "the realiser of the kind file makes no file that takes the place of a \
                       package's file"
            .to_owned();
        let resource = Resource::File(replacing);
        assert_eq!(made(&resource, &mut World::default()), Err(refused.clone()));
        assert_eq!(
            Realisers::built()
                .unmade(&resource)
                .map(|refusal| atomos_error::said(&refusal)),
            Some(refused)
        );
    }
}

/// Verifies: REQ-RESOURCE-39. Technique: partition over what the plan asks
/// before anything is realised: a form the built realisers make, a kind
/// whose realiser makes every form, a kind none makes, a kind realised a set
/// at a time, and a realiser that says nothing of forms. Oracle: decision
/// 0275 point 1 (a kind without a realiser is refused), its amendment of
/// 2026-12-28 (a set's resource is never realised alone) and
/// `Realiser::makes`' contract (every form of its kind unless it says
/// otherwise).
#[test]
fn the_realisers_say_before_realising_what_they_do_not_make() {
    let built = Realisers::built();
    let lines = file("/etc/a", Content::Lines(Vec::new()), ("root", "root"));
    let (directory, _) = owned("root", "root");
    let (link, ..) = example(ResourceKind::Link);
    let (sysctl, ..) = example(ResourceKind::Sysctl);
    assert_eq!(built.unmade(&lines), None);
    assert_eq!(built.unmade(&directory), None);
    assert_eq!(
        built.unmade(&link),
        Some(Refusal::Unrealised(ResourceKind::Link))
    );
    assert_eq!(
        built.unmade(&sysctl),
        Some(Refusal::Alone(ResourceKind::Sysctl))
    );
    assert_eq!(directories().unmade(&directory), None, "every form");
}

/// Verifies: REQ-RESOURCE-39. Technique: partition over owners: root's,
/// another's, and an account or a group the composition does not have.
/// Oracle: decision 0275 point 1: a directory at its path with its mode
/// and owner, or refused naming the owner it does not have.
#[test]
fn a_directory_is_made_with_its_mode_and_owner() {
    let made_entry = |(uid, gid): (u32, u32)| -> Result<_, String> {
        Ok(vec![(
            "/usr/share/fonts/noto".to_owned(),
            Entry {
                body: Body::Directory,
                mode: mode_of_bits(0o750),
                uid,
                gid,
            },
        )])
    };
    for (user, group, answer) in [
        ("root", "root", made_entry((0, 0))),
        ("kea", "adm", made_entry((100, 102))),
        (
            "nobody-here",
            "root",
            Err("no account nobody-here owns it".to_owned()),
        ),
        (
            "root",
            "nobody-here",
            Err("no group nobody-here owns it".to_owned()),
        ),
    ] {
        let directory = Resource::Directory(Directory {
            path: path("/usr/share/fonts/noto"),
            mode: mode_of_bits(0o750),
            owner: Owner {
                user: valid_name(user),
                group: valid_name(group),
            },
            exclusive: true,
        });
        assert_eq!(
            made(&directory, &mut World::default()),
            answer,
            "{user}:{group}"
        );
    }
}

/// Verifies: REQ-RESOURCE-39. Technique: state-transition -- a download
/// the lock pins, and one it does not. Oracle: decision 0275 point 1
/// (a download is fetched outside every image, `Place::Outside`) and
/// Q-307: its realisation lays nothing, and a download without a pin is
/// refused where it is declared.
#[test]
fn a_download_lays_nothing_and_is_refused_without_a_pin() {
    let (download, ..) = example(ResourceKind::Download);
    let Resource::Download(declared) = &download else {
        panic!("a download");
    };
    assert_eq!(made(&download, &mut World::default()), Ok(Vec::new()));
    assert_eq!(
        made(&download, &mut World::bare()),
        Err(format!(
            "the download {} from {} is pinned by no lock: `atomos lock` pins it",
            declared.name.text(),
            declared.url.text()
        ))
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-RESOURCE-39. Technique: property, over every
    /// file, directory and download drawn. Oracle: decision 0275
    /// points 1 and 7 (the primitivesplan study's failing class: a
    /// realisation that reads beyond its footprint, 3 of 150 in the
    /// spike): every realisation of the built realisers reads within
    /// its resource's footprint whatever the view answers -- what it
    /// read is no more than the footprint covers, and none is refused
    /// as undeclared.
    #[test]
    fn every_realisation_of_the_built_realisers_reads_within_its_footprint(
        // Three kinds of the closed set's nineteen: the others are
        // filtered out as they are drawn.
        resource in drawn_resources().prop_filter(
            "a kind the built realisers make",
            |resource| Realisers::built().kinds().any(|kind| kind == resource.kind()),
        ),
        bare in proptest::prelude::any::<bool>(),
    ) {
        let realisers = Realisers::built();
        let footprint = resource.footprint();
        let mut world = World { bare, ..World::default() };
        let mut recording = Recording::new(&mut world);
        let _ = realisers.realise(&resource, &mut recording);
        prop_assert_eq!(recording.undeclared(&footprint), Vec::<Read>::new());
        let refused_as_undeclared = matches!(
            realisers.realise(&resource, &mut World::bare()),
            Err(Refusal::Undeclared { .. })
        );
        prop_assert_eq!(refused_as_undeclared, false);
    }
}
