// SPDX-License-Identifier: Apache-2.0

//! The registry's contract (research `platform-services.md` §3.2, PS.1):
//! every kind of reference states six derivations, every kind of entry
//! four, each a value with a printed form or a reason why it does not
//! apply. Walked over the registry, so that a kind added there and left
//! unsaid fails here; and held to breakers -- kinds that say nothing one
//! way each -- which it must refuse.

use std::collections::BTreeSet;

use atomos_config::error::Location;
use atomos_config::workload::Trust;
use atomos_config::workload::derivation::{
    Answer, Credential, Instance, Observation, Projection, Protection, Reach, Reason, Upgrade,
};
use atomos_config::workload::entry::Entry;
use atomos_config::workload::placement::Placement;
use atomos_config::workload::reference::{self, Reference, Scope};
use atomos_config::workload::registry::{
    EntryKind, REASON_WORDS, ReferenceKind, Unstated, entry_stated, stated,
};

use super::{IMAGE, platform, project_of_machines, taken_as_valid};

/// A project whose workloads make a reference of every kind the registry
/// has, to an entry of every kind it has.
fn every_kind() -> String {
    project_of_machines(
        2,
        &format!(
            "database_clusters:
  - name: shop-db
    machines: [alpha, beta]
    memory: 1GiB
    databases:
      - name: shop
key_value_stores:
  - name: shop-cache
    memory: 64MiB
    evicting: true
  - name: shop-queue
    memory: 64MiB
    evicting: false
    machines: [alpha]
buckets:
  - name: shop-media
volumes:
  - name: shop-uploads
    machines: [alpha]
workloads:
  - name: shop
    image: {IMAGE}
    memory: 512MiB
    database: shop
    migrations: {{ command: [/app/migrate] }}
    key_value_stores: [shop-cache, shop-queue]
    buckets: [shop-media]
    mounts:
      - volume: shop-uploads
        path: /srv/uploads
    uses:
      - workload: mailer
  - name: mailer
    image: {IMAGE}
    memory: 128MiB
    minimum_replicas: 2
    maximum_replicas: 2
"
        ),
    )
}

/// Both trust classes, each a scope a derivation takes.
const SCOPES: [Scope<'static>; 2] = [
    Scope {
        trust: Trust::Project,
        domain: "office.example.com",
    },
    Scope {
        trust: Trust::Plane,
        domain: "office.example.com",
    },
];

/// Technique: contract test, walking the registry. Oracle: §3.2 -- every
/// kind the registry lists is made by a reference of the model, and each
/// states all six derivations, in either trust class.
#[test]
fn every_reference_kind_of_the_registry_states_all_six() {
    let source = every_kind();
    let project = taken_as_valid(&source);
    let platform = platform(&project);
    let mut seen = BTreeSet::new();
    for running in &platform.workloads {
        for referred in reference::of(&platform, running) {
            seen.insert(referred.kind());
            for scope in SCOPES {
                stated(referred.as_ref(), scope)
                    .unwrap_or_else(|unstated| panic!("{}", atomos_error::said(&unstated)));
            }
        }
    }
    assert_eq!(
        seen,
        ReferenceKind::ALL.into_iter().collect::<BTreeSet<_>>(),
        "a kind of the registry no reference makes"
    );
}

/// Technique: contract test, walking the registry. Oracle: §3.2 -- every
/// kind of entry the registry lists states all four derivations.
#[test]
fn every_entry_kind_of_the_registry_states_all_four() {
    let source = every_kind();
    let project = taken_as_valid(&source);
    let platform = platform(&project);
    let entries: Vec<&dyn Entry> = platform
        .database_clusters
        .iter()
        .map(|entry| entry as &dyn Entry)
        .chain(
            platform
                .key_value_stores
                .iter()
                .map(|entry| entry as &dyn Entry),
        )
        .chain(platform.buckets.iter().map(|entry| entry as &dyn Entry))
        .chain(platform.volumes.iter().map(|entry| entry as &dyn Entry))
        .collect();
    let mut seen = BTreeSet::new();
    for entry in entries {
        seen.insert(entry.kind());
        for scope in SCOPES {
            entry_stated(entry, scope)
                .unwrap_or_else(|unstated| panic!("{}", atomos_error::said(&unstated)));
        }
    }
    assert_eq!(seen, EntryKind::ALL.into_iter().collect::<BTreeSet<_>>());
}

/// How a breaker leaves one derivation unsaid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Unsaid {
    /// A value with no printed form.
    Empty,
    /// An absence whose reason gives none.
    Reasonless,
}

/// A reference kind that leaves the derivation `which` unsaid, `how`, and
/// states the rest.
struct Breaker {
    which: &'static str,
    how: Unsaid,
}

impl Breaker {
    /// `value`, or this breaker's unsaid answer where `derivation` is its.
    fn answer<T>(&self, derivation: &str, value: T, empty: T) -> Answer<T> {
        if derivation != self.which {
            return Answer::Derived(value);
        }
        match self.how {
            Unsaid::Empty => Answer::Derived(empty),
            Unsaid::Reasonless => Answer::NotApplicable(Reason("none")),
        }
    }
}

impl Reference for Breaker {
    fn kind(&self) -> ReferenceKind {
        ReferenceKind::Bucket
    }

    fn written(&self) -> Option<Location> {
        None
    }

    fn instance(&self, _scope: Scope<'_>) -> Answer<Instance> {
        let instance = |entry: &str| Instance {
            entry: entry.to_owned(),
            objects: Vec::new(),
        };
        self.answer("instance", instance("the bucket b"), instance(""))
    }

    fn credential(&self, _scope: Scope<'_>) -> Answer<Credential> {
        let certificates = |roles: Vec<String>| Credential::ClientCertificates { roles };
        self.answer(
            "credential",
            certificates(vec!["breaker_runtime".to_owned()]),
            certificates(Vec::new()),
        )
    }

    fn reach(&self, _scope: Scope<'_>) -> Answer<Reach> {
        let reach = |to: &str| Reach {
            from: "breaker".to_owned(),
            to: to.to_owned(),
            port: None,
            through: None,
        };
        self.answer("reach", reach("the gateway"), reach(""))
    }

    fn projection(&self, _scope: Scope<'_>) -> Answer<Projection> {
        let mounted = |path: &str| Projection::Mounted {
            path: path.to_owned(),
        };
        // A path is never empty where it is mounted; the empty answer here
        // is the reasonless one alone.
        self.answer("projection", mounted("/srv"), mounted("/srv"))
    }

    fn observation(&self, _scope: Scope<'_>) -> Answer<Observation> {
        let observation = |measured: Vec<&'static str>| Observation { measured };
        self.answer(
            "observation",
            observation(vec!["requests"]),
            observation(Vec::new()),
        )
    }

    fn protection(&self, _scope: Scope<'_>) -> Answer<Protection> {
        self.answer("protection", Protection::Sharded, Protection::Sharded)
    }
}

/// An entry kind that leaves its observation without a reason.
struct EntryBreaker;

impl Entry for EntryBreaker {
    fn kind(&self) -> EntryKind {
        EntryKind::Volume
    }

    fn name(&self) -> &'static str {
        "breaker"
    }

    fn placement(&self, _scope: Scope<'_>) -> Answer<Placement> {
        Answer::Derived(Placement::Spread)
    }

    fn protection(&self, _scope: Scope<'_>) -> Answer<Protection> {
        Answer::Derived(Protection::Snapshotted)
    }

    fn observation(&self, _scope: Scope<'_>) -> Answer<Observation> {
        Answer::NotApplicable(Reason("n/a"))
    }

    fn upgrade(&self, _scope: Scope<'_>) -> Answer<Upgrade> {
        Answer::Derived(Upgrade::WithAtomos { engine: "ZFS" })
    }
}

/// Technique: mutation -- the contract held to kinds broken one
/// derivation and one way at a time. Oracle: each must be refused naming
/// the derivation it leaves unsaid; one that says everything is taken, so
/// the contract refuses for the break and not for the kind.
#[test]
fn the_contract_refuses_a_kind_that_leaves_a_derivation_unsaid() {
    let scope = SCOPES[0];
    let whole = Breaker {
        which: "none of them",
        how: Unsaid::Empty,
    };
    stated(&whole, scope).expect("a kind that says everything");
    let breaks = [
        ("instance", Unsaid::Empty),
        ("credential", Unsaid::Empty),
        ("reach", Unsaid::Empty),
        ("observation", Unsaid::Empty),
        ("instance", Unsaid::Reasonless),
        ("credential", Unsaid::Reasonless),
        ("reach", Unsaid::Reasonless),
        ("projection", Unsaid::Reasonless),
        ("observation", Unsaid::Reasonless),
        ("protection", Unsaid::Reasonless),
    ];
    for (which, how) in breaks {
        let Unstated { derivation, .. } =
            stated(&Breaker { which, how }, scope).expect_err(&format!("{which} {how:?} taken"));
        assert_eq!(derivation, which, "{how:?}");
    }
    let unstated = entry_stated(&EntryBreaker, scope).expect_err("a reason of one word");
    assert_eq!(unstated.derivation, "observation");
    assert_eq!(unstated.kind, "volume");
}

/// Technique: boundary values of a reason's length. Oracle: a reason says
/// why -- [`REASON_WORDS`] words at least -- and one word short is refused.
#[test]
fn a_reason_says_why_in_words_enough() {
    struct Worded(&'static str);
    impl Entry for Worded {
        fn kind(&self) -> EntryKind {
            EntryKind::Bucket
        }
        fn name(&self) -> &'static str {
            "worded"
        }
        fn placement(&self, _scope: Scope<'_>) -> Answer<Placement> {
            Answer::NotApplicable(Reason(self.0))
        }
        fn protection(&self, _scope: Scope<'_>) -> Answer<Protection> {
            Answer::Derived(Protection::Sharded)
        }
        fn observation(&self, _scope: Scope<'_>) -> Answer<Observation> {
            Answer::Derived(Observation {
                measured: vec!["objects"],
            })
        }
        fn upgrade(&self, _scope: Scope<'_>) -> Answer<Upgrade> {
            Answer::Derived(Upgrade::WithAtomos {
                engine: "object storage",
            })
        }
    }
    assert_eq!(REASON_WORDS, 4);
    let scope = SCOPES[0];
    entry_stated(&Worded("its servers place it"), scope).expect("four words");
    entry_stated(&Worded("servers place it"), scope).expect_err("three words");
}

/// Technique: equivalence partitioning of an answer, a derivation that
/// applies and one that does not. Oracle: §3.2 -- an answer is its value
/// or its reason, never both: what it derives is there exactly where it
/// applies. The use of `mailer`, which keeps nothing, has no restore to
/// derive; the use of the database has.
#[test]
fn an_answer_is_its_value_or_its_reason() {
    let source = every_kind();
    let project = taken_as_valid(&source);
    let platform = platform(&project);
    let mut kinds = BTreeSet::new();
    for running in &platform.workloads {
        for referred in reference::of(&platform, running) {
            let protection = referred.protection(SCOPES[0]);
            let applies = matches!(protection, Answer::Derived(_));
            assert_eq!(protection.derived().is_some(), applies, "{protection}");
            kinds.insert((referred.kind(), applies));
        }
    }
    assert!(
        kinds.contains(&(ReferenceKind::Workload, false)),
        "{kinds:?}"
    );
    assert!(
        kinds.contains(&(ReferenceKind::Database, true)),
        "{kinds:?}"
    );
}
