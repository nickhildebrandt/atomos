// SPDX-License-Identifier: Apache-2.0

//! What a module declares, held to decision 0275 and its study (roadmap
//! M3.137): provenance by construction with the composer's outermost frame,
//! inner frames only those of the registry's modules and of the base
//! modules' registered framings, one canonical text whatever the order,
//! equal declarations and equal expectations merged with every chain, one
//! input that hands a module its own sealed block, its needs and the
//! recorded facts alone, and refusals that name the module and the value's
//! place.

use std::collections::BTreeSet;

use atomos_composition::identifiers::Kept;
use atomos_composition::resource::{Directory, Identifier, Mode, Owner};
use atomos_composition::{Footprint, Resource};
use atomos_config::block::{Keyboard, Networks};
use atomos_config::error::Location;
use atomos_config::expectations::{Breaker, Check, Expectation, Level, Origin, Why, wire};
use atomos_config::schema::Config;
use atomos_modulekit::build::Build;
use atomos_modulekit::declare::{
    Accounts, Base, Declarations, Fact, Facts, Finished, Framing, Input, Screen, compose, selected,
};
use atomos_modulekit::download::Pin;
use atomos_modulekit::instances::Presence;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Legacy, Module, ModuleId};
use atomos_modulekit::registry::{Derived, Registry};
use atomos_modulekit::step::Step;
use atomos_objects::{Name, NormalPath, PackageName, ProjectPath};
use proptest::prelude::{prop, prop_assert_eq, proptest};

fn name(text: &str) -> Name {
    Name::read(text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

fn path(text: &str) -> NormalPath {
    NormalPath::read(text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// A configuration whose machine's file is `source`.
fn config(source: &str) -> Config {
    atomos_config::recommended::alone("gw.atomos.yaml", "gw", source)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// A group, of the accounts' aggregate: what the tests of a kind a base
/// module owns and of the accounts' door declare.
fn group(text: &str) -> Resource {
    Resource::Group(atomos_composition::resource::Group {
        name: name(text),
        gid: Identifier::Allocated,
    })
}

/// A directory owned by root.
fn directory(text: &str) -> Resource {
    Resource::Directory(Directory {
        path: path(text),
        mode: Mode::new(0o755).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
        owner: Owner {
            user: name("root"),
            group: name("root"),
        },
        exclusive: false,
    })
}

/// A directory, of the resources the tests declare most: one that
/// contributes to no aggregate, so that a machine of the tests' own
/// modules needs no owner of one (roadmap M3.207).
fn place(text: &str) -> Resource {
    directory(&format!("/srv/places/{text}"))
}

/// A directory that is `text`'s home, its owner the account and group
/// `text`: a footprint of a path of its own and a read of an account's
/// identifiers.
fn home(text: &str) -> Resource {
    Resource::Directory(Directory {
        path: path(&format!("/var/lib/{text}")),
        mode: Mode::new(0o700).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
        owner: Owner {
            user: name(text),
            group: name(text),
        },
        exclusive: false,
    })
}

/// An expectation of the level the model proves, by its id.
fn expectation(id: &str) -> Expectation {
    Expectation {
        id: id.to_owned(),
        level: Level::One,
        origin: Origin {
            field: "user".to_owned(),
            line: None,
            column: None,
            in_project: false,
        },
        check: Check::FileEquals {
            path: "/etc/user".to_owned(),
            content: id.to_owned(),
        },
        breaker: Breaker::Unbreakable(Why::Said, "said once"),
    }
}

/// A module that declares what it is given, states the expectations it is
/// given, and uses the modules it is given by their names, in that order.
struct Declaring {
    id: ModuleId,
    needs: &'static [ModuleId],
    declares: Vec<Resource>,
    expects: Vec<Expectation>,
    uses: Vec<ModuleId>,
}

/// A module `id` that declares `declares` and nothing else.
fn declaring(id: ModuleId, declares: Vec<Resource>) -> Box<dyn Module> {
    Box::new(Declaring {
        id,
        needs: &[],
        declares,
        expects: Vec::new(),
        uses: Vec::new(),
    })
}

impl Module for Declaring {
    fn id(&self) -> ModuleId {
        self.id
    }

    fn same_machine(&self) -> &'static [ModuleId] {
        self.needs
    }

    fn declare(&self, input: &Input<'_>, out: &mut Declarations<'_>) -> Result<(), Error> {
        for resource in &self.declares {
            out.declare(resource.clone());
        }
        for expectation in &self.expects {
            out.expect(expectation.clone());
        }
        for &used in &self.uses {
            out.module(used, input)?;
        }
        Ok(())
    }
}

const BASE: ModuleId = ModuleId::new("base");
const USER: ModuleId = ModuleId::new("user");
const OTHER: ModuleId = ModuleId::new("other");

/// The framings of the two modules the tests use as base modules: each a
/// `static` no module of the tests names but the ones that frame by it.
static BASE_FRAMING: Framing = Framing::new(BASE);
static OTHER_FRAMING: Framing = Framing::new(OTHER);

/// The registry of `modules`, with [`BASE`] and [`OTHER`] as base modules
/// where they are among them.
fn registered(modules: Vec<Box<dyn Module>>) -> Registry {
    let registry = Registry::new(modules, |_| Derived::new([1; 32], false))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let bases: Vec<Base> = [&BASE_FRAMING, &OTHER_FRAMING]
        .into_iter()
        .filter(|framing| registry.get(framing.module()).is_some())
        .map(Base::new)
        .collect();
    registry
        .with_bases(bases)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// What the machine of `modules` declares, `selected` the modules its
/// configuration asks for -- with the modules they need -- over `config`
/// and `facts`.
fn composed(
    modules: Vec<Box<dyn Module>>,
    selected: &[ModuleId],
    config: &Config,
    facts: &Facts,
) -> Result<Finished, Error> {
    let registry = registered(modules);
    let instances = registry.instances(|id| selected.contains(&id));
    compose(&registry, &instances, config, facts)
}

/// As [`composed`], with no fact, and a refusal said.
fn finished(modules: Vec<Box<dyn Module>>, selected: &[ModuleId]) -> Finished {
    composed(modules, selected, &config(""), &Facts::default())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// As [`composed`], with no fact, the refusal said.
fn refused(modules: Vec<Box<dyn Module>>, selected: &[ModuleId]) -> Result<(), String> {
    composed(modules, selected, &config(""), &Facts::default())
        .map(|_| ())
        .map_err(|error| atomos_error::said(&error))
}

/// The texts of a finished catalogue's provenance chains for each
/// resource, as `module/instance` frames joined by ` > `.
fn chains(finished: &Finished) -> Vec<(String, Vec<String>)> {
    finished
        .resources()
        .iter()
        .map(|composed| {
            (
                composed.resource.canonical(),
                composed
                    .provenances
                    .iter()
                    .map(|provenance| {
                        provenance
                            .frames()
                            .iter()
                            .map(ToString::to_string)
                            .collect::<Vec<_>>()
                            .join(" > ")
                    })
                    .collect(),
            )
        })
        .collect()
}

/// Verifies: REQ-RESOURCE-36. Technique: state-transition -- a module
/// declares in its own frame, through two base modules' frames, one inside
/// the other, and uses a module it needs. Oracle: decision 0275 point 4 and
/// the primitivesplan review's finding B3: the outermost frame is the
/// composer's, every inner frame the one the declaration passed through.
#[test]
fn a_declaration_s_provenance_is_the_frames_it_passed_through_the_outermost_the_composer_s() {
    struct Within;
    impl Module for Within {
        fn id(&self) -> ModuleId {
            USER
        }
        fn same_machine(&self) -> &'static [ModuleId] {
            &[BASE]
        }
        fn declare(&self, input: &Input<'_>, out: &mut Declarations<'_>) -> Result<(), Error> {
            out.declare(place("own"));
            out.within(&OTHER_FRAMING, Some(name("one")), |out| {
                out.declare(place("inside"));
                out.within(&BASE_FRAMING, None, |out| {
                    out.declare(place("deeper"));
                    Ok(())
                })
            })?;
            out.module(BASE, input)?;
            assert_eq!(input.module(), USER);
            assert_eq!(input.presence(), &Presence::Selected);
            assert_eq!(input.needs(), &[BASE]);
            assert_eq!(
                format!("{input:?}"),
                "Input { module: \"user\", presence: Selected, needs: [\"base\"], read: {}, .. }"
            );
            assert!(
                format!("{out:?}").starts_with("Declarations { chain: Chain { outermost: "),
                "{out:?}"
            );
            Ok(())
        }
    }
    let finished = finished(
        vec![
            Box::new(Within),
            declaring(BASE, Vec::new()),
            declaring(OTHER, Vec::new()),
        ],
        &[USER],
    );
    assert_eq!(
        chains(&finished),
        [
            (
                "(directory /srv/places/deeper 0755 (owner root root) no)".to_owned(),
                vec!["user/user > other/one > base/base".to_owned()]
            ),
            (
                "(directory /srv/places/inside 0755 (owner root root) no)".to_owned(),
                vec!["user/user > other/one".to_owned()]
            ),
            (
                "(directory /srv/places/own 0755 (owner root root) no)".to_owned(),
                vec!["user/user".to_owned()]
            ),
        ]
    );
}

/// Verifies: REQ-RESOURCE-36. Technique: state-transition -- a module
/// uses one it needs, which uses one it needs in turn; the composer asks
/// each of the three, the two pulled in among them. Oracle: Q-464's chain
/// of needs: each used module is told it is needed through the chain from
/// the selected one, the registry's chain; its declarations pass through
/// its frame, under every module that asked it.
#[test]
fn a_used_module_declares_in_its_own_frame_and_is_told_the_chain_that_needs_it() {
    struct Told {
        id: ModuleId,
        needs: &'static [ModuleId],
        chain: &'static [ModuleId],
    }
    impl Module for Told {
        fn id(&self) -> ModuleId {
            self.id
        }
        fn same_machine(&self) -> &'static [ModuleId] {
            self.needs
        }
        fn declare(&self, input: &Input<'_>, out: &mut Declarations<'_>) -> Result<(), Error> {
            match input.presence() {
                Presence::Selected => assert_eq!(self.chain, &[] as &[ModuleId]),
                Presence::Needed { chain } => assert_eq!(chain, self.chain),
            }
            out.declare(place(self.id.word()));
            for &next in self.needs {
                out.module(next, input)?;
            }
            Ok(())
        }
    }
    let finished = finished(
        vec![
            Box::new(Told {
                id: USER,
                needs: &[BASE],
                chain: &[],
            }),
            Box::new(Told {
                id: BASE,
                needs: &[OTHER],
                chain: &[USER, BASE],
            }),
            Box::new(Told {
                id: OTHER,
                needs: &[],
                chain: &[USER, BASE, OTHER],
            }),
        ],
        &[USER],
    );
    assert_eq!(
        chains(&finished)
            .into_iter()
            .map(|(_, chains)| chains)
            .collect::<Vec<_>>(),
        [
            vec!["base/base".to_owned(), "user/user > base/base".to_owned()],
            vec![
                "base/base > other/other".to_owned(),
                "other/other".to_owned(),
                "user/user > base/base > other/other".to_owned()
            ],
            vec!["user/user".to_owned()],
        ]
    );
}

/// Verifies: REQ-RESOURCE-36. Technique: fault-injection -- a module uses
/// one the registry holds that it does not declare it needs. Oracle: the
/// trait's `same_machine` (Q-464: one module uses another only by a need,
/// which the order and the closure read).
#[test]
fn a_module_uses_another_only_by_a_need_it_declares() {
    let user = Declaring {
        id: USER,
        needs: &[BASE],
        declares: vec![place("before")],
        expects: Vec::new(),
        uses: vec![OTHER],
    };
    assert_eq!(
        refused(
            vec![
                Box::new(user),
                declaring(BASE, Vec::new()),
                declaring(OTHER, Vec::new())
            ],
            &[USER]
        ),
        Err("user: uses other, which it does not declare it needs on its machine".to_owned())
    );
}

/// Verifies: REQ-RESOURCE-36. Technique: fault-injection -- a module frames
/// its declaration by a framing of its own, named as a base module's.
/// Oracle: the review of M3.137, finding 4, and the coordinator's ruling:
/// only a base module gets the value that frames, so `validate --explain`
/// credits a base module with nothing it did not declare.
#[test]
fn a_framing_the_registry_does_not_hold_frames_nothing() {
    static FORGED: Framing = Framing::new(BASE);
    struct Forging;
    impl Module for Forging {
        fn id(&self) -> ModuleId {
            USER
        }
        fn declare(&self, _: &Input<'_>, out: &mut Declarations<'_>) -> Result<(), Error> {
            out.within(&FORGED, None, |out| {
                out.declare(place("forged"));
                Ok(())
            })
        }
    }
    // Anybody can make one, at run time as in a static: the same module,
    // and no frame.
    assert_eq!(Framing::new(BASE).module(), BASE_FRAMING.module());
    assert_eq!(FORGED.module(), BASE_FRAMING.module());
    assert_eq!(
        refused(
            vec![Box::new(Forging), declaring(BASE, Vec::new())],
            &[USER]
        ),
        Err(
            "user: declares in the frame of base by a framing the registry does not hold; only a \
             base module frames, by its own"
                .to_owned()
        )
    );
}

/// Verifies: REQ-RESOURCE-36. Technique: partition -- a framing of a
/// module the registry holds, of one it does not, a second of one module,
/// and a machine's module from another registry. Oracle: the registry's
/// contract: a base module frames by its one framing, and the composer asks
/// only the modules of the registry it holds.
#[test]
fn the_registry_holds_one_framing_a_registered_base_module_and_composes_its_own_modules() {
    static SECOND: Framing = Framing::new(BASE);
    let base = || {
        Registry::new(vec![declaring(BASE, Vec::new())], |_| {
            Derived::new([1; 32], false)
        })
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    };
    let said = |bases: Vec<Base>| {
        base()
            .with_bases(bases)
            .map(|registry| registry.len())
            .map_err(|error| atomos_error::said(&error))
    };
    assert_eq!(said(vec![Base::new(&BASE_FRAMING)]), Ok(1));
    assert_eq!(
        said(vec![Base::new(&OTHER_FRAMING)]),
        Err(
            "a framing frames as other, which is not registered: it would frame nothing".to_owned()
        )
    );
    assert_eq!(
        said(vec![Base::new(&BASE_FRAMING), Base::new(&SECOND)]),
        Err("two framings frame as base: a base module frames by its one".to_owned())
    );

    let other = registered(vec![declaring(OTHER, Vec::new())]);
    let instances = other.instances(|_| true);
    assert_eq!(
        compose(&base(), &instances, &config(""), &Facts::default())
            .map(|_| ())
            .map_err(|error| atomos_error::said(&error)),
        Err("other: is not a module of the registry the machine is composed with".to_owned())
    );
}

/// The resources the metamorphic and property tests draw from: three
/// kinds, among them two equal declarations' worth.
fn pool() -> Vec<Resource> {
    vec![
        place("adm"),
        place("kea"),
        directory("/srv/a"),
        directory("/etc/kea"),
        home("kea"),
    ]
}

/// The expectations the metamorphic and property tests draw from.
fn claims() -> Vec<Expectation> {
    vec![
        expectation("files:a"),
        expectation("files:b"),
        expectation("users:kea"),
    ]
}

/// `items` in the order `seed` swaps them into.
fn shuffled<T: Clone>(items: &[T], seed: &[usize]) -> Vec<T> {
    let mut shuffled = items.to_vec();
    for (at, step) in seed.iter().enumerate().take(shuffled.len()) {
        let to = step % shuffled.len();
        shuffled.swap(at, to);
    }
    shuffled
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-RESOURCE-37. Technique: metamorphic -- one set of
    /// declarations and expectations by one module, in any order.
    /// Oracle: decision 0275 point 6 (one canonical order): the finished
    /// text is the same bytes.
    #[test]
    fn the_same_declarations_in_any_order_finish_as_the_same_bytes(
        chosen in prop::sample::subsequence(pool(), 0..=5),
        stated in prop::sample::subsequence(claims(), 0..=3),
        seed in prop::collection::vec(0_usize..64, 5),
    ) {
        let module = |declares: Vec<Resource>, expects: Vec<Expectation>| {
            finished(
                vec![Box::new(Declaring { id: USER, needs: &[], declares, expects, uses: Vec::new() })],
                &[USER],
            )
        };
        let one = module(chosen.clone(), stated.clone());
        let other = module(shuffled(&chosen, &seed), shuffled(&stated, &seed));
        prop_assert_eq!(one.canonical(), other.canonical());
        prop_assert_eq!(one.catalogue().digest(), other.catalogue().digest());
        prop_assert_eq!(one, other);
    }

    /// Verifies: REQ-RESOURCE-37. Technique: property -- one resource and
    /// one expectation declared by n modules, each twice. Oracle: decision
    /// 0275 point 6 and the primitivesplan study §2.3: equal declarations
    /// are one, with every provenance chain, n of them.
    #[test]
    fn one_resource_declared_by_n_modules_is_one_resource_with_n_chains(
        n in 1_usize..=5,
        resource in prop::sample::select(pool()),
        claim in prop::sample::select(claims()),
    ) {
        let ids = [
            ModuleId::new("a"),
            ModuleId::new("b"),
            ModuleId::new("c"),
            ModuleId::new("d"),
            ModuleId::new("e"),
        ];
        let modules: Vec<Box<dyn Module>> = ids
            .iter()
            .take(n)
            .map(|&id| -> Box<dyn Module> {
                Box::new(Declaring {
                    id,
                    needs: &[],
                    declares: vec![resource.clone(), resource.clone()],
                    expects: vec![claim.clone(), claim.clone()],
                    uses: Vec::new(),
                })
            })
            .collect();
        let finished = finished(modules, &ids);
        prop_assert_eq!(finished.resources().len(), 1);
        prop_assert_eq!(&finished.resources()[0].resource, &resource);
        let expected: Vec<String> =
            ids.iter().take(n).map(|id| format!("{id}/{id}")).collect();
        let frames = |provenances: &[atomos_composition::Provenance]| -> Vec<String> {
            provenances.iter().map(|provenance| provenance.frames()[0].to_string()).collect()
        };
        prop_assert_eq!(frames(&finished.resources()[0].provenances), expected.clone());
        prop_assert_eq!(finished.catalogue().declared().len(), n);
        prop_assert_eq!(finished.expectations().len(), 1);
        prop_assert_eq!(&finished.expectations()[0].expectation, &claim);
        prop_assert_eq!(frames(&finished.expectations()[0].provenances), expected);
    }

    /// Verifies: REQ-RESOURCE-37. Technique: property over subsets of the
    /// pool. Oracle: decision 0275 point 3: the step that realises the
    /// resources has the union of their footprints, derived.
    #[test]
    fn the_resources_footprint_is_the_union_of_theirs(
        chosen in prop::sample::subsequence(pool(), 0..=5),
    ) {
        let finished = finished(vec![declaring(USER, chosen.clone())], &[USER]);
        let footprint = finished.footprint();
        let mut claims = BTreeSet::new();
        let mut reads = BTreeSet::new();
        let mut needs = BTreeSet::new();
        for resource in &chosen {
            let own = resource.footprint();
            claims.extend(own.claims);
            reads.extend(own.reads);
            needs.extend(own.needs);
        }
        prop_assert_eq!(footprint.claims, claims);
        prop_assert_eq!(footprint.reads, reads);
        prop_assert_eq!(footprint.needs, needs);
    }
}

/// Verifies: REQ-RESOURCE-37. Technique: scenario -- no declaration, then
/// an account with a home and a directory from one module and the same
/// account from a second. Oracle: decision 0275 point 3: the realising
/// step's footprint is the union of its resources' derived footprints, a
/// resource two modules declare counted once, and nothing declared
/// footprints nothing.
#[test]
fn two_modules_resources_footprint_as_the_union_of_their_own() {
    let empty = finished(Vec::new(), &[]);
    assert_eq!(empty.footprint(), Footprint::default());

    let finished = finished(
        vec![
            declaring(USER, vec![home("kea"), directory("/etc/kea")]),
            declaring(OTHER, vec![home("kea")]),
        ],
        &[USER, OTHER],
    );
    let home = home("kea").footprint();
    let made = directory("/etc/kea").footprint();
    let mut expected = home.clone();
    expected.claims.extend(made.claims.clone());
    expected.reads.extend(made.reads.clone());
    expected.needs.extend(made.needs.clone());
    let footprint = finished.footprint();
    assert_eq!(footprint, expected);
    for read in home.reads.iter().chain(&made.reads) {
        assert!(
            footprint.covers(read, &atomos_composition::Resolved::new()),
            "{read:?}"
        );
    }
}

/// Verifies: REQ-RESOURCE-37. Technique: scenario -- two modules state one
/// claim, one of them a second through a base module's frame, stated in
/// an order the ids do not have. Oracle: decision 0275 points 6 and 9: a
/// module states its own typed claims with their provenance; equal claims
/// are one with every chain, in the order of their ids, and the machine's
/// one text holds them.
#[test]
fn expectations_are_one_text_in_the_order_of_their_ids_equal_ones_merged() {
    struct Expecting;
    impl Module for Expecting {
        fn id(&self) -> ModuleId {
            USER
        }
        fn declare(&self, _: &Input<'_>, out: &mut Declarations<'_>) -> Result<(), Error> {
            out.within(&BASE_FRAMING, Some(name("inner")), |out| {
                out.expect(expectation("users:second"));
                Ok(())
            })?;
            out.expect(expectation("files:first"));
            Ok(())
        }
    }
    let other = Declaring {
        id: OTHER,
        needs: &[],
        declares: Vec::new(),
        expects: vec![expectation("files:first")],
        uses: Vec::new(),
    };
    let finished = finished(
        vec![
            Box::new(Expecting),
            Box::new(other),
            declaring(BASE, Vec::new()),
        ],
        &[USER, OTHER],
    );
    let stated: Vec<(&str, Vec<String>)> = finished
        .expectations()
        .iter()
        .map(|stated| {
            (
                stated.expectation.id.as_str(),
                stated
                    .provenances
                    .iter()
                    .map(atomos_composition::Provenance::canonical)
                    .collect(),
            )
        })
        .collect();
    assert_eq!(
        stated,
        [
            (
                "files:first",
                vec!["(other/other)".to_owned(), "(user/user)".to_owned()]
            ),
            ("users:second", vec!["(user/user base/inner)".to_owned()]),
        ]
    );
    let line = |id: &str| {
        format!(
            "{}\t{id}\tunbreakable\tsaid once",
            wire::write(&[expectation(id)]).trim_end()
        )
    };
    assert_eq!(
        finished.canonical(),
        format!(
            "atomos-catalogue\ndeclarations 0\nexpectations 3\n{first}\t(other/other)\n\
             {first}\t(user/user)\n{second}\t(user/user base/inner)\n",
            first = line("files:first"),
            second = line("users:second"),
        )
    );
    assert_eq!(finished.resources(), &[]);
}

/// Verifies: REQ-RESOURCE-37. Technique: fault-injection -- two modules
/// state different claims under one id, and a claim its kind breaks.
/// Oracle: the expectations' contract (an id names one claim, which a
/// report names and a skip skips) and the daemon's breaker lines (none for
/// a claim broken as its kind is).
#[test]
fn two_different_claims_under_one_id_are_refused() {
    let mut other_claim = expectation("files:first");
    other_claim.check = Check::FileEquals {
        path: "/etc/other".to_owned(),
        content: "other".to_owned(),
    };
    let stating = |id: ModuleId, claim: Expectation| -> Box<dyn Module> {
        Box::new(Declaring {
            id,
            needs: &[],
            declares: Vec::new(),
            expects: vec![claim],
            uses: Vec::new(),
        })
    };
    assert_eq!(
        refused(
            vec![
                stating(USER, expectation("files:first")),
                stating(OTHER, other_claim)
            ],
            &[USER, OTHER]
        ),
        Err("two different claims are stated as files:first: an id names one claim".to_owned())
    );

    let mut broken = expectation("files:kind");
    broken.breaker = Breaker::OfItsKind;
    let finished = finished(vec![stating(USER, broken.clone())], &[USER]);
    assert_eq!(
        finished.canonical(),
        format!(
            "atomos-catalogue\ndeclarations 0\nexpectations 1\n{}\t-\t(user/user)\n",
            wire::write(&[broken]).trim_end()
        )
    );
}

/// A module that declares a directory named for its block's keyboard
/// layout: the keyboard module, whose block it reads.
struct Keymaps;

impl Module for Keymaps {
    fn id(&self) -> ModuleId {
        ModuleId::new("keyboard")
    }

    fn declare(&self, input: &Input<'_>, out: &mut Declarations<'_>) -> Result<(), Error> {
        if let Some(keyboard) = input.block::<Keyboard<'_>>()? {
            out.declare(directory(&format!(
                "/usr/share/keymaps/{}",
                keyboard.value().value
            )));
        }
        Ok(())
    }
}

/// Verifies: REQ-RESOURCE-40. Technique: partition -- the same block of
/// the module's own under projects that differ in other modules' blocks
/// only, and a different block of its own. Oracle: D-20261223-0652-5
/// (independent parts combine freely): a module given only its block
/// declares the same bytes whatever else the project holds, and other ones
/// for another block of its own -- the one its block's key holds.
#[test]
fn a_module_declares_the_same_whatever_else_the_project_holds() {
    let declared = |source: &str| {
        composed(
            vec![Box::new(Keymaps)],
            &[ModuleId::new("keyboard")],
            &config(source),
            &Facts::default(),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        .canonical()
    };
    let alone = declared("keyboard: de\n");
    assert_eq!(declared("keyboard: de\ndescription: The gateway\n"), alone);
    assert_eq!(declared("keyboard: de\nlocale: de_DE.UTF-8\n"), alone);
    assert!(
        alone.contains("(directory /usr/share/keymaps/de "),
        "{alone}"
    );
    let other = declared("keyboard: us\n");
    assert!(
        other.contains("(directory /usr/share/keymaps/us "),
        "{other}"
    );
}

/// Verifies: REQ-RESOURCE-40. Technique: fault-injection -- the ssh module
/// asks for the networks module's block. Oracle: D-20261223-0652-5 by
/// construction: a module reads its own block alone; the block names its
/// module, sealed (`atomos_config::block`), so the input refuses another's.
#[test]
fn a_module_that_asks_for_another_s_block_is_refused() {
    struct Prying;
    impl Module for Prying {
        fn id(&self) -> ModuleId {
            ModuleId::new("ssh")
        }
        fn declare(&self, input: &Input<'_>, _: &mut Declarations<'_>) -> Result<(), Error> {
            input.block::<Networks<'_>>().map(|_| ())
        }
    }
    assert_eq!(
        refused(vec![Box::new(Prying)], &[ModuleId::new("ssh")]),
        Err("ssh: asks for the block of networks; a module reads its own block alone".to_owned())
    );
}

/// A module that reads every kind of fact, the lock's at line 3, column 5.
struct Reading;

impl Module for Reading {
    fn id(&self) -> ModuleId {
        USER
    }

    fn declare(&self, input: &Input<'_>, out: &mut Declarations<'_>) -> Result<(), Error> {
        let at = Some(Location { line: 3, column: 5 });
        let public = input.generated("ssh-host").unwrap_or("none");
        let digest = input.project(&project("keys/ada.pub"));
        let pin = input.pin("geo", at)?;
        let identity = input.identity(&package("zfs"), at)?;
        out.declare(place(&format!(
            "g-{}-{}-{}-{}-{}",
            public.len(),
            digest.map_or(0, |digest| digest[0]),
            pin.size,
            identity.len(),
            input.generating()
        )));
        Ok(())
    }
}

fn project(text: &str) -> ProjectPath {
    ProjectPath::read(text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

fn package(text: &str) -> PackageName {
    PackageName::read(text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

fn pin(size: u64) -> Pin {
    Pin {
        url: "https://example.org/geo".to_owned(),
        sha256: "0".repeat(64),
        size,
    }
}

/// The facts a build holds: every fact [`Reading`] reads, the generated
/// key's half `public`.
fn facts(public: &str) -> Facts {
    Facts::new(Generated::of([("ssh-host".to_owned(), public.to_owned())]))
        .with_project(project("keys/ada.pub"), [7; 32])
        .with_pin("geo", pin(12))
        .with_identity(package("zfs"), "zfs_2.3.4_amd64")
}

/// What [`Reading`] declares and reads over `facts`.
fn read_over(facts: &Facts) -> Finished {
    composed(vec![Box::new(Reading)], &[USER], &config(""), facts)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// The facts [`Reading`] reads, every one: what it was asked.
fn asked() -> Vec<Fact> {
    vec![
        Fact::Generating,
        Fact::Generated("ssh-host".to_owned()),
        Fact::Project(project("keys/ada.pub")),
        Fact::Pin("geo".to_owned()),
        Fact::Identity(package("zfs")),
    ]
}

/// Verifies: REQ-BUILD-727. Technique: partition over the kinds of fact --
/// each held, and each the facts do not hold. Oracle: decision 0275 point
/// 7 and roadmap M15.77's amendment of 2026-12-26 (the facts a module read
/// enter the key of what it declares: each by its words, with its value,
/// or none).
#[test]
fn each_fact_read_is_its_words_and_its_value_or_none() {
    let read: BTreeSet<Fact> = asked().into_iter().chain([Fact::Screen]).collect();
    let held = facts("ssh-ed25519 AAAA")
        .with_screen(Some(Screen::Compositor))
        .values(&read);
    assert_eq!(
        held,
        [
            ("generating".to_owned(), Some(vec![1])),
            (
                "generated ssh-host".to_owned(),
                Some(b"ssh-ed25519 AAAA".to_vec())
            ),
            ("project keys/ada.pub".to_owned(), Some(vec![7; 32])),
            ("pin geo".to_owned(), Some(pin(12).to_string().into_bytes())),
            ("identity zfs".to_owned(), Some(b"zfs_2.3.4_amd64".to_vec())),
            ("screen".to_owned(), Some(b"compositor".to_vec())),
        ]
        .into_iter()
        .collect()
    );
    assert_eq!(
        facts("ssh-ed25519 AAAA")
            .with_screen(Some(Screen::Session))
            .values(&read)
            .get("screen"),
        Some(&Some(b"session".to_vec()))
    );
    let none = Facts::new(Generated::unknown()).values(&read);
    assert_eq!(
        none.values().cloned().collect::<Vec<_>>(),
        [None, Some(vec![0]), None, None, None, None]
    );
}

/// Verifies: REQ-RESOURCE-40. Technique: partition over the facts -- what
/// the module reads, beside facts it does not read, and those removed.
/// Oracle: decision 0275 point 7 (keys by content): every fact read is
/// recorded with its module and none it was not asked; the record and the
/// resources are the same with the unread facts and without them, and a
/// fact it reads changes them.
#[test]
fn every_fact_read_is_recorded_and_one_not_read_changes_nothing() {
    let unread = facts("ssh-ed25519 AAAA")
        .with_pin("unread", pin(99))
        .with_project(project("unread"), [9; 32])
        .with_identity(package("unread"), "unread_1_all");
    let beside = read_over(&unread);
    let recorded = |finished: &Finished| {
        finished
            .read(USER)
            .map(|read| read.iter().cloned().collect::<Vec<_>>())
    };
    assert_eq!(recorded(&beside), Some(asked()));
    assert_eq!(beside.read(BASE), None);
    // Every module's, as the engine asks again for the project's files a
    // module read (`plan::Answers::gather`): here the one module's alone.
    assert_eq!(
        beside.facts_read().cloned().collect::<Vec<_>>(),
        asked(),
        "the facts every module read"
    );
    assert_eq!(
        beside.canonical(),
        "atomos-catalogue\ndeclarations 1\n\
         (directory /srv/places/g-16-7-12-15-true 0755 (owner root root) no)\t(user/user)\n\
         expectations 0\n"
    );
    // The unread facts removed, the record and the resources are the same.
    let without = read_over(&facts("ssh-ed25519 AAAA"));
    assert_eq!(recorded(&without), recorded(&beside));
    assert_eq!(without, beside);
    // One it reads changes what it declares, as the fact says.
    let read = read_over(&facts("ssh-ed25519 BBBBBB")).canonical();
    assert!(
        read.contains("(directory /srv/places/g-18-7-12-15-true 0755 (owner root root) no)"),
        "{read}"
    );
    // Validating generates nothing, and says so.
    let validating = read_over(
        &Facts::default()
            .with_pin("geo", pin(12))
            .with_identity(package("zfs"), "zfs_2.3.4_amd64"),
    );
    assert!(
        validating
            .canonical()
            .contains("(directory /srv/places/g-4-0-12-15-false 0755 (owner root root) no)"),
        "{}",
        validating.canonical()
    );
}

/// Verifies: REQ-RESOURCE-41. Technique: boundary -- the lock with the
/// fact, and without it, for each fact the lock holds. Oracle: decision
/// 0275 point 7: a fact absent from the lock is refused as needing `atomos
/// lock`, at the line that needs it.
#[test]
fn a_fact_absent_from_the_lock_is_refused_as_needing_atomos_lock_at_its_line() {
    let refused = |facts: &Facts| {
        composed(vec![Box::new(Reading)], &[USER], &config(""), facts)
            .map(|_| ())
            .map_err(|error| atomos_error::said(&error))
    };
    assert_eq!(
        refused(&Facts::default().with_identity(package("zfs"), "zfs_2.3.4_amd64")),
        Err(
            "user: the download geo at line 3, column 5 is not in the lock: needs `atomos lock`"
                .to_owned()
        )
    );
    assert_eq!(
        refused(&Facts::default().with_pin("geo", pin(1))),
        Err(
            "user: the package zfs at line 3, column 5 is not in the lock: needs `atomos lock`"
                .to_owned()
        )
    );
    assert_eq!(
        refused(&facts("x")),
        Ok(()),
        "with both in the lock, nothing is refused"
    );
}

/// Verifies: REQ-RESOURCE-43. Technique: partition -- a refusal with its
/// line and one without, and the vocabulary's refusal of a module's own
/// value. Oracle: the pluginboundary study §6: a module's error names the
/// module and the configuration path of the value it refuses, and the line
/// where it was written.
#[test]
fn a_refusal_names_the_module_and_the_value_s_path_and_line() {
    struct Refusing(Option<Location>);
    impl Module for Refusing {
        fn id(&self) -> ModuleId {
            USER
        }
        fn declare(&self, input: &Input<'_>, _: &mut Declarations<'_>) -> Result<(), Error> {
            Err(input.refused("services.web.port", self.0, "port 0 is no port"))
        }
    }
    assert_eq!(
        refused(
            vec![Box::new(Refusing(Some(Location {
                line: 12,
                column: 9
            })))],
            &[USER]
        ),
        Err("user: `services.web.port` at line 12, column 9: port 0 is no port".to_owned())
    );
    assert_eq!(
        refused(vec![Box::new(Refusing(None))], &[USER]),
        Err("user: `services.web.port`: port 0 is no port".to_owned())
    );
    assert_eq!(
        atomos_error::said(&Error::vocabulary::<&str>(USER, "the mode")("too wide")),
        "user: the mode is refused by the resource vocabulary: too wide"
    );
}

/// A module that plans one legacy step and does it, both through
/// [`Legacy`].
struct Planning;

impl Module for Planning {
    fn id(&self) -> ModuleId {
        USER
    }

    fn legacy(&self) -> Option<&dyn Legacy> {
        Some(self)
    }
}

impl Legacy for Planning {
    fn steps(&self, _: &Config, _: &Generated) -> Result<Vec<Step>, Error> {
        Ok(vec![Step::new(
            USER,
            "write the zone",
            atomos_modulekit::limit::Limit::seconds(1),
        )])
    }

    fn run(&self, step: &Step, _: &mut Build<'_>) -> Result<(), Error> {
        Err(Error::Unsupported {
            module: USER,
            problem: format!("ran \"{}\"", step.summary),
        })
    }
}

/// Verifies: REQ-RESOURCE-42. Technique: partition -- a module that
/// declares its work, and one that plans a legacy step, asked through the
/// trait. Oracle: the review of M3.137, finding 6: the two legacy
/// questions are one trait, implemented whole, so a module that declares
/// has neither and one that plans a step is asked to run it by the same
/// part.
#[test]
fn a_module_that_declares_has_no_legacy_part_and_one_that_plans_runs_what_it_plans() {
    assert_eq!(Keymaps.legacy().map(|_| ()), None);
    let Some(legacy) = Planning.legacy() else {
        panic!("a module that plans steps has its legacy part");
    };
    let steps = legacy
        .steps(&config(""), &Generated::unknown())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let summaries: Vec<&str> = steps.iter().map(|step| step.summary.as_str()).collect();
    assert_eq!(summaries, ["write the zone"]);
    let mut image = atomos_modulekit::rootfs::Rootfs::new();
    let mut build = Build {
        image: &mut image,
        sources: &atomos_modulekit::sources::Sources::new("/nonexistent"),
        sandbox: &atomos_modulekit::sandbox::Refusing,
        written: &atomos_modulekit::written::Written::default(),
    };
    assert_eq!(
        legacy
            .run(&steps[0], &mut build)
            .map_err(|error| atomos_error::said(&error)),
        Err("user: ran \"write the zone\"".to_owned())
    );
}

/// Verifies: REQ-RESOURCE-42. Technique: partition -- no module asked, and
/// a module that plans legacy steps alone, asked. Oracle: the catalogue's
/// form and the trait: nothing declared is the empty catalogue with no
/// expectation, and a module that has not converted declares nothing, its
/// reads none.
#[test]
fn a_module_that_has_not_converted_declares_nothing() {
    let nothing = finished(Vec::new(), &[]);
    assert_eq!(
        nothing.canonical(),
        "atomos-catalogue\ndeclarations 0\nexpectations 0\n"
    );
    assert_eq!(nothing.expectations(), &[]);
    assert_eq!(finished(vec![Box::new(Planning)], &[USER]), nothing);
}

/// A person's desktop session: the person, and the session.
const DESKTOP: &str = "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\ndesktop:\n  \
                       users: [ada]\n";

/// A kiosk showing a page, which a graphical display shows.
const KIOSK_PAGE: &str = "users:\n  - name: kiosk\n    service: true\nkiosk:\n  url: \
                          https://intranet.example.com/lobby\n  user: kiosk\n";

/// A kiosk showing an application in the compositor.
const KIOSK_PROGRAM: &str = "users:\n  - name: kiosk\n    service: true\nkiosk:\n  user: kiosk\n  \
                             command: [/usr/bin/foot]\n  display: graphical\n";

/// A kiosk showing an application on the console, in text.
const KIOSK_TEXT: &str = "users:\n  - name: kiosk\n    service: true\nkiosk:\n  user: kiosk\n  \
                          command: [/usr/bin/top]\n  display: text\n";

/// A module that declares a directory where the machine's screen shows
/// anything, named for what it shows.
struct Showing;

impl Module for Showing {
    fn id(&self) -> ModuleId {
        USER
    }

    fn declare(&self, input: &Input<'_>, out: &mut Declarations<'_>) -> Result<(), Error> {
        match input.screen() {
            Some(Screen::Session) => out.declare(directory("/usr/share/session")),
            Some(Screen::Compositor) => out.declare(directory("/usr/share/compositor")),
            None => {}
        }
        Ok(())
    }
}

/// Verifies: REQ-RESOURCE-40. Technique: partition over what a machine's
/// screen shows -- no screen of its own, a desktop session, a kiosk's page,
/// a kiosk's application on a graphical display and one on the console.
/// Oracle: D-20261226-1702 (the faces in every desktop image) and the
/// coordinator's ruling on the fonts library (a graphical kiosk carries
/// them, a console kiosk not), as `desktop::carried` says what of the
/// Desktop an image carries: the screen is one fact, computed from the
/// configuration, read through the input and recorded.
#[test]
fn the_screen_is_one_fact_of_the_configuration_read_and_recorded() {
    for (source, screen, declared) in [
        ("", None, "declarations 0\n"),
        (
            DESKTOP,
            Some(Screen::Session),
            "(directory /usr/share/session",
        ),
        (
            KIOSK_PAGE,
            Some(Screen::Compositor),
            "(directory /usr/share/compositor",
        ),
        (
            KIOSK_PROGRAM,
            Some(Screen::Compositor),
            "(directory /usr/share/compositor",
        ),
        (KIOSK_TEXT, None, "declarations 0\n"),
    ] {
        let config = config(source);
        assert_eq!(Screen::of(&config), screen, "{source}");
        let finished = composed(
            vec![Box::new(Showing)],
            &[USER],
            &config,
            &Facts::default().with_screen(Screen::of(&config)),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(finished.canonical().contains(declared), "{source}");
        assert_eq!(
            finished
                .read(USER)
                .map(|read| read.iter().cloned().collect::<Vec<_>>()),
            Some(vec![Fact::Screen]),
            "{source}"
        );
    }
}

/// Verifies: REQ-RESOURCE-42. Technique: partition -- a module that
/// declares, one that declares nothing, and one that declares only what
/// the screen it reads shows. Oracle: Q-464 (a machine's modules are what
/// its configuration asks for, closed under their needs) and roadmap
/// M15.79: a module the configuration asks for by declaring is one that
/// declares anything when asked as selected.
#[test]
fn the_modules_a_configuration_asks_for_by_declaring_are_those_that_declare() {
    let registry = registered(vec![
        declaring(BASE, vec![place("base")]),
        declaring(OTHER, Vec::new()),
        Box::new(Showing),
    ]);
    let none = Facts::default();
    assert_eq!(
        selected(&registry, &config(""), &none).map_err(|error| atomos_error::said(&error)),
        Ok(BTreeSet::from([BASE]))
    );
    let shown = Facts::default().with_screen(Some(Screen::Session));
    assert_eq!(
        selected(&registry, &config(""), &shown).map_err(|error| atomos_error::said(&error)),
        Ok(BTreeSet::from([BASE, USER]))
    );
    let reading = registered(vec![Box::new(Reading)]);
    assert_eq!(
        selected(&reading, &config(""), &none).map_err(|error| atomos_error::said(&error)),
        Err(
            "user: the download geo at line 3, column 5 is not in the lock: needs `atomos lock`"
                .to_owned()
        )
    );
}

/// Verifies: REQ-RESOURCE-39. Technique: metamorphic -- the same two
/// modules registered and asked in either order. Oracle: decision 0275
/// point 6 (one canonical order, the same bytes however the work was
/// timed) and roadmap M15.79 (one declared action per module, each
/// resource realised once): a resource two modules declare alike is the
/// action of the least of them, whichever order they are asked in, and
/// every resource is in exactly one action.
#[test]
fn a_resource_two_modules_declare_is_one_action_s_the_least_module_s() {
    let modules = || {
        vec![
            declaring(USER, vec![place("shared"), directory("/srv/user")]),
            declaring(BASE, vec![place("shared"), directory("/srv/base")]),
        ]
    };
    let forward = finished(modules(), &[USER, BASE]);
    let mut reversed = modules();
    reversed.reverse();
    let backward = finished(reversed, &[BASE, USER]);
    assert_eq!(forward.actions(), backward.actions());
    let actions = forward.actions();
    assert_eq!(
        actions.keys().copied().collect::<Vec<_>>(),
        [BASE, USER],
        "each module that realises any"
    );
    assert_eq!(actions[&BASE], [directory("/srv/base"), place("shared")]);
    assert_eq!(actions[&USER], [directory("/srv/user")]);
    let realised: usize = actions.values().map(Vec::len).sum();
    assert_eq!(
        realised,
        forward.resources().len(),
        "each resource in one action"
    );
    assert_eq!(
        forward
            .resources()
            .iter()
            .map(|composed| composed.realised_by)
            .collect::<Vec<_>>(),
        [BASE, BASE, USER]
    );
    assert_eq!(
        forward
            .resources()
            .iter()
            .map(|composed| composed.declared_by.clone())
            .collect::<Vec<_>>(),
        [
            BTreeSet::from([BASE]),
            BTreeSet::from([BASE, USER]),
            BTreeSet::from([USER])
        ],
        "every module that declared it, whichever realises it"
    );
}

/// The base module that alone declares groups, in the ownership test.
const OWNER: ModuleId = ModuleId::new("owner");

/// Its framing, owning the kind group.
static OWNING: Framing = Framing::owning(OWNER, &[atomos_composition::ResourceKind::Group]);

/// A module that declares the group `in_frame` through [`OWNER`]'s frame,
/// as a caller of its constructor, and `outside` in its own.
struct Owned {
    in_frame: Option<&'static str>,
    outside: Option<&'static str>,
}

impl Module for Owned {
    fn id(&self) -> ModuleId {
        USER
    }

    fn declare(&self, _: &Input<'_>, out: &mut Declarations<'_>) -> Result<(), Error> {
        if let Some(text) = self.in_frame {
            out.within(&OWNING, None, |out| {
                out.declare(group(text));
                Ok(())
            })?;
        }
        if let Some(text) = self.outside {
            out.declare(group(text));
        }
        out.declare(directory("/srv/own"));
        Ok(())
    }
}

/// Verifies: REQ-RESOURCE-62. Technique: partition. Oracle: specification.
///
/// A kind a base module owns (decision 0275 point 3: its standard applies
/// to every resource of its kind) declared through its frame, by the
/// base module in its own, and by another module in its own frame; a kind
/// no base owns declared anywhere; and two base modules owning one kind.
#[test]
fn a_kind_a_base_module_owns_is_declared_in_its_frame_alone() {
    // A second base module owning the kind the first owns.
    static SECOND: Framing = Framing::owning(BASE, &[atomos_composition::ResourceKind::Group]);
    let composed_with = |module: Box<dyn Module>, selected: &[ModuleId]| {
        let registry = Registry::new(
            vec![
                module,
                declaring(OWNER, vec![group("owners"), owner(&Kept::default())]),
            ],
            |_| Derived::new([1; 32], false),
        )
        .and_then(|registry| registry.with_bases([Base::new(&OWNING)]))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            registry.owner(atomos_composition::ResourceKind::Group),
            Some(OWNER)
        );
        assert_eq!(
            registry.owner(atomos_composition::ResourceKind::Directory),
            None
        );
        let instances = registry.instances(|id| selected.contains(&id));
        compose(&registry, &instances, &config(""), &Facts::default())
            .map(|finished| finished.resources().len())
            .map_err(|error| atomos_error::said(&error))
    };
    // Through its frame, and the owner in its own: declared.
    assert_eq!(
        composed_with(
            Box::new(Owned {
                in_frame: Some("kea"),
                outside: None
            }),
            &[USER, OWNER]
        ),
        Ok(4)
    );
    // Another module's own frame: refused, naming the module, the kind and
    // its owner.
    assert_eq!(
        composed_with(
            Box::new(Owned {
                in_frame: Some("kea"),
                outside: Some("adm")
            }),
            &[USER]
        ),
        Err(
            "user: declares a resource of the kind group, which owner alone declares; ask \
             owner's constructors for it"
                .to_owned()
        )
    );
    // Two base modules owning one kind.
    assert_eq!(
        Registry::new(
            vec![declaring(OWNER, Vec::new()), declaring(BASE, Vec::new())],
            |_| Derived::new([1; 32], false)
        )
        .and_then(|registry| registry.with_bases([Base::new(&OWNING), Base::new(&SECOND)]))
        .map(|registry| registry.len())
        .map_err(|error| atomos_error::said(&error)),
        Err("owner and base both own the kind group: one kind, one base module".to_owned())
    );
    assert_eq!(OWNING.kinds(), [atomos_composition::ResourceKind::Group]);
    // Made at run time as well as in a static's initialiser.
    let made = Framing::owning(OWNER, &[atomos_composition::ResourceKind::Group]);
    assert_eq!(made.kinds(), OWNING.kinds());
    assert_eq!(BASE_FRAMING.kinds(), []);
}

/// The base module that owns the accounts' kinds, in the accounts tests.
const KEEPER: ModuleId = ModuleId::new("keeper");

/// Its framing, owning accounts, groups and the accounts' owner.
static KEEPING: Framing = Framing::owning(
    KEEPER,
    &[
        atomos_composition::ResourceKind::Account,
        atomos_composition::ResourceKind::Group,
        atomos_composition::ResourceKind::Owns,
    ],
);

/// The accounts' owner keeping `kept`.
fn owner(kept: &Kept) -> Resource {
    Resource::Owns(
        atomos_composition::accounts_owner::owner(kept)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
    )
}

/// The base module of the accounts: it declares their owner, keeping what
/// its input's facts keep, which it reads.
struct AccountsOwner;

impl Module for AccountsOwner {
    fn id(&self) -> ModuleId {
        KEEPER
    }

    fn declare(&self, input: &Input<'_>, out: &mut Declarations<'_>) -> Result<(), Error> {
        out.declare(owner(input.kept()));
        Ok(())
    }
}

/// A legacy module whose legacy part declares the group `group` through
/// `framing`, and plans no step.
struct Joining {
    framing: &'static Framing,
    group: &'static str,
}

impl Module for Joining {
    fn id(&self) -> ModuleId {
        USER
    }

    fn legacy(&self) -> Option<&dyn Legacy> {
        Some(self)
    }
}

impl Legacy for Joining {
    fn steps(&self, _: &Config, _: &Generated) -> Result<Vec<Step>, Error> {
        Ok(Vec::new())
    }

    fn declare(&self, _: &Config, out: &mut Accounts<'_, '_>) -> Result<(), Error> {
        out.within(self.framing, Some(name(self.group)), |out| {
            out.declare(group(self.group));
            Ok(())
        })
    }

    fn run(&self, _: &Step, _: &mut Build<'_>) -> Result<(), Error> {
        Ok(())
    }
}

/// `modules` registered with the accounts' framing, composed with the
/// modules `selected` over `facts`.
fn kept_with(
    modules: Vec<Box<dyn Module>>,
    selected: &[ModuleId],
    facts: &Facts,
) -> Result<Finished, String> {
    let registry = Registry::new(modules, |_| Derived::new([1; 32], false))
        .and_then(|registry| registry.with_bases([Base::new(&KEEPING)]))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let instances = registry.instances(|id| selected.contains(&id));
    compose(&registry, &instances, &config(""), facts).map_err(|error| atomos_error::said(&error))
}

/// Verifies: REQ-RESOURCE-87, REQ-RESOURCE-88. Technique: partition -- a
/// legacy part's group where the accounts' owner is declared, the same
/// where it is not, and one declared through a frame that owns no account;
/// and the machine's modules selected by what their legacy part declares.
/// Oracle: decision 0275 point 4 (an aggregate is composed by its owner)
/// and the coordinator's ruling of 2026-12-30 on M3.207 (a legacy part
/// declares accounts and groups alone): the contribution with no owner is
/// refused naming the module, the resource and the aggregate; the door
/// refuses a frame of another kind.
#[test]
fn a_legacy_part_declares_accounts_alone_and_a_contribution_nothing_owns_is_refused() {
    let joining = |framing: &'static Framing| -> Box<dyn Module> {
        Box::new(Joining {
            framing,
            group: "scanners",
        })
    };
    // With the owner: the group and the owner, the group the legacy
    // module's, and the module selected by what its legacy part declares.
    let finished = kept_with(
        vec![joining(&KEEPING), Box::new(AccountsOwner)],
        &[USER, KEEPER],
        &Facts::default(),
    )
    .unwrap_or_else(|why| panic!("{why}"));
    assert_eq!(finished.resources().len(), 2);
    assert!(
        finished
            .resources()
            .iter()
            .any(|composed| composed.resource == group("scanners")
                && composed.declared_by == BTreeSet::from([USER]))
    );
    let registry = Registry::new(vec![joining(&KEEPING), Box::new(AccountsOwner)], |_| {
        Derived::new([1; 32], false)
    })
    .and_then(|registry| registry.with_bases([Base::new(&KEEPING)]))
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        selected(&registry, &config(""), &Facts::default())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
        BTreeSet::from([KEEPER, USER])
    );
    // Without it: refused, naming the module, the group and the aggregate.
    let why = kept_with(
        vec![joining(&KEEPING), Box::new(AccountsOwner)],
        &[USER],
        &Facts::default(),
    )
    .map(|_| ())
    .expect_err("no owner");
    assert!(
        why.starts_with("user: declares (group scanners")
            && why.ends_with("which no resource of the machine owns"),
        "{why}"
    );
    // Through a frame that owns no account: refused by the door.
    assert_eq!(
        kept_with(
            vec![joining(&BASE_FRAMING), Box::new(AccountsOwner)],
            &[USER, KEEPER],
            &Facts::default()
        )
        .map(|_| ()),
        Err(
            "user: its legacy part declares in the frame of base, which makes no account; a \
             legacy part declares accounts and groups alone"
                .to_owned()
        )
    );
}

/// Verifies: REQ-BUILD-727. Technique: partition -- the identifiers kept,
/// and none. Oracle: decision 0275 point 7: the fact a module read enters
/// the key of what it declares, by its word and its value; the owner
/// carries what the facts keep.
#[test]
fn the_identifiers_kept_are_a_fact_read_with_its_lines() {
    let kept = Kept::default()
        .account(
            name("ada"),
            atomos_composition::realise::Identifiers {
                uid: 36_398,
                gid: 36_398,
            },
        )
        .and_then(|kept| kept.group(name("scanners"), 612))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let facts = Facts::default().with_kept(kept.clone());
    let finished = kept_with(vec![Box::new(AccountsOwner)], &[KEEPER], &facts)
        .unwrap_or_else(|why| panic!("{why}"));
    assert_eq!(finished.read(KEEPER), Some(&BTreeSet::from([Fact::Kept])));
    assert_eq!(finished.resources()[0].resource, owner(&kept));
    let read = BTreeSet::from([Fact::Kept]);
    assert_eq!(
        facts.values(&read).get("kept"),
        Some(&Some(
            b"account ada 36398 36398\ngroup scanners 612".to_vec()
        ))
    );
    assert_eq!(
        Facts::default().values(&read).get("kept"),
        Some(&Some(Vec::new()))
    );
}
