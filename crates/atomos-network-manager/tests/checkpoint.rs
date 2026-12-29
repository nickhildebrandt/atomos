// SPDX-License-Identifier: Apache-2.0

//! A person's profiles in the transactions, and their checkpoints (roadmap
//! M21.31 and M21.5; research atomos-network-manager, sections 4.8 and
//! 4.10): each test names the requirement it traces, its technique and its
//! oracle.
//!
//! - A checkpoint (research section 4.10; NetworkManager's
//!   `CheckpointCreate`, `CheckpointDestroy` and `CheckpointRollback`; RFC
//!   6241 section 8.4): taken, confirmed, expired and rolled back, asked to
//!   roll back, a second refused, its time bounded -- state transitions and
//!   boundary values; what changes under it never written to the profiles'
//!   directory until it is confirmed, and what a profile learnt meanwhile
//!   kept -- the oracle is the directory.
//! - Changes without a checkpoint written as their transaction finishes,
//!   after a tightening's barrier -- state transitions.
//! - The automatic profile on a card with a carrier, through the kernel's
//!   word (research section 4.8) -- state transitions.
//! - What a restart keeps: the joins, and a checkpoint open rolled back --
//!   the kept model's reader is the oracle.

mod common;

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use atomos_journal::Priority;
use atomos_journal::message::network_manager::{
    CHECKPOINT_CONFIRMED, CHECKPOINT_ROLLED_BACK, PROFILE_JOINED_BY_ITSELF,
};
use atomos_netlink::route::KernelKind;
use atomos_network_manager::intended::Card;
use atomos_network_manager::model::{CauseKind, Model};
use atomos_network_manager::profile::layer::{Change, Key, Layer, Refusal as Unadmitted, Stored};
use atomos_network_manager::profile::{Kind, Profile, Wlan};
use atomos_network_manager::server::{Asked, Asking};
use atomos_network_manager::snapshot::{self, Kept};
use atomos_network_manager::transaction::{
    Advanced, FIRST_ROLLBACK, LAST_ROLLBACK, LONGEST_HOLD, Layers, Refusal, Transactions,
};
use atomos_network_manager::wifi::security::Proven;
use atomos_network_manager::wifi::station;

use common::persons::{directory_written, wired_dock, wireless_cafe, wireless_home};
use common::{CARDS, Fake, WALL, asked, gateway, lineage, name};

/// The time a test's checkpoints wait to be confirmed, on the model's
/// clock: nothing waits for it.
const ROLLBACK: Duration = Duration::from_secs(30);

/// `changes`, under a checkpoint of `rollback` where it names one.
fn profiles(changes: Vec<Change>, rollback: Option<Duration>) -> Asking {
    Asking::Profiles { changes, rollback }
}

/// What a test drives: the gateway's transactions on a machine where
/// persons sit, with `home` kept; the model; the kernel, its cards and a
/// card `enx0` the plan does not declare; a clock; and the profiles'
/// directory, as the program writes it.
struct Seated {
    transactions: Transactions,
    model: Model,
    fake: Fake,
    started: Instant,
    passed: Duration,
    directory: BTreeMap<Key, Profile>,
}

impl Seated {
    fn new() -> Self {
        let mut fake = Fake::with_cards(&CARDS);
        fake.add("enx0", KernelKind::Device, None);
        let mut bench = Self {
            transactions: Transactions::new(
                gateway(),
                false,
                Layers {
                    profiles: Layer::new(true, [wireless_home()]),
                    ..Layers::default()
                },
            ),
            model: Model {
                lineage: lineage(1),
                ..Model::default()
            },
            fake,
            started: Instant::now(),
            passed: Duration::ZERO,
            directory: BTreeMap::from([(wireless_home().key(), wireless_home())]),
        };
        bench.advance(Some(CauseKind::Start));
        bench
    }

    /// One advance, its writes of the directory made.
    fn advance(&mut self, look: Option<CauseKind>) -> Advanced {
        let now = (self.started + self.passed, WALL + self.passed.as_secs());
        let advanced = self
            .transactions
            .advance(&mut self.fake, &mut self.model, None, now, look)
            .expect("an advance");
        directory_written(&mut self.directory, &advanced.stored);
        advanced
    }

    /// The profiles the layer admitted keeps, by key.
    fn kept(&self) -> BTreeMap<Key, Profile> {
        self.transactions
            .admitted()
            .profiles
            .kept()
            .map(|profile| (profile.key(), profile.clone()))
            .collect()
    }

    /// `asking`, admitted.
    fn admit(&mut self, caller: u64, asking: Asking) -> Option<u64> {
        self.transactions
            .admit(asked(caller, asking))
            .expect("admitted")
    }
}

#[test]
fn changes_without_a_checkpoint_are_written_as_their_transaction_finishes() {
    let mut bench = Seated::new();
    assert_eq!(
        bench.admit(1, profiles(vec![Change::Keep(wireless_cafe())], None)),
        None
    );
    assert!(
        !bench.directory.contains_key(&wireless_cafe().key()),
        "not before"
    );
    let advanced = bench.advance(None);
    assert_eq!(advanced.stored, [Stored::Keep(wireless_cafe())]);
    assert_eq!(advanced.answered, [(1, bench.model.generation)]);
    assert_eq!(bench.directory, bench.kept());
    bench.admit(
        2,
        profiles(vec![Change::Forget(wireless_cafe().key())], None),
    );
    assert_eq!(
        bench.advance(None).stored,
        [Stored::Forget(wireless_cafe().key())]
    );
    assert_eq!(bench.directory, bench.kept());
}

#[test]
fn a_checkpoint_confirmed_writes_what_changed_under_it() {
    // Taken, then confirmed: the directory holds the old profiles until
    // the confirmation, the new ones after it.
    let mut bench = Seated::new();
    let rollback = Some(ROLLBACK);
    let number = bench
        .admit(1, profiles(vec![Change::Keep(wireless_cafe())], rollback))
        .expect("a checkpoint");
    assert_eq!(number, 1);
    let advanced = bench.advance(None);
    assert!(advanced.stored.is_empty(), "nothing written under it");
    assert!(advanced.retained, "a restart keeps the open checkpoint");
    assert!(bench.kept().contains_key(&wireless_cafe().key()));
    assert!(!bench.directory.contains_key(&wireless_cafe().key()));
    assert_eq!(
        bench.transactions.checkpoint(),
        Some((1, Some(WALL + ROLLBACK.as_secs()))),
        "its time counts from its transaction"
    );
    // A change while it is open is under it too, whoever asks, and its
    // caller is told so.
    let under = bench.admit(
        2,
        profiles(
            vec![Change::Keep(Profile {
                autoconnect: false,
                ..wireless_home()
            })],
            None,
        ),
    );
    assert_eq!(under, Some(number));
    assert_eq!(bench.advance(None).stored, [] as [Stored; 0]);
    bench.admit(3, Asking::Confirm(number));
    let advanced = bench.advance(None);
    assert_eq!(
        advanced.stored,
        [
            Stored::Keep(wireless_cafe()),
            Stored::Keep(Profile {
                autoconnect: false,
                ..wireless_home()
            })
        ]
    );
    assert_eq!(
        common::parts(&advanced.told),
        [(
            Priority::Notice,
            &CHECKPOINT_CONFIRMED,
            "the checkpoint 1 is confirmed, and what changed under it is kept".to_owned()
        )]
    );
    assert!(advanced.retained);
    assert_eq!(advanced.answered, [(3, bench.model.generation)]);
    assert_eq!(bench.transactions.checkpoint(), None);
    assert_eq!(bench.directory, bench.kept());
}

#[test]
fn a_checkpoint_not_confirmed_in_time_is_rolled_back_to_what_the_directory_keeps() {
    // Taken, its time passing, then its expiry: the layer returns to the
    // directory's profiles, and nothing was written.
    let mut bench = Seated::new();
    bench.admit(
        1,
        profiles(
            vec![
                Change::Keep(wireless_cafe()),
                Change::Forget(wireless_home().key()),
            ],
            Some(ROLLBACK),
        ),
    );
    bench.advance(None);
    let (now, wall) = (bench.started + bench.passed, WALL + bench.passed.as_secs());
    assert_eq!(bench.transactions.due(now, wall), Some(now + ROLLBACK));
    bench.passed = ROLLBACK.saturating_sub(FIRST_ROLLBACK);
    let advanced = bench.advance(None);
    assert_eq!(advanced.told, []);
    assert!(bench.transactions.checkpoint().is_some());
    bench.passed = ROLLBACK;
    let advanced = bench.advance(None);
    assert_eq!(
        common::parts(&advanced.told),
        [(
            Priority::Notice,
            &CHECKPOINT_ROLLED_BACK,
            "the checkpoint 1 is rolled back: it was not confirmed within its time".to_owned()
        )]
    );
    assert_eq!(advanced.stored, [] as [Stored; 0]);
    assert!(advanced.pass.is_some(), "the kernel driven back");
    assert_eq!(bench.transactions.checkpoint(), None);
    assert_eq!(
        bench.kept(),
        BTreeMap::from([(wireless_home().key(), wireless_home())])
    );
    assert_eq!(bench.directory, bench.kept());
    // Confirmed too late: there is no such checkpoint.
    assert_eq!(
        bench.transactions.admit(asked(2, Asking::Confirm(1))),
        Err(Refusal::NoCheckpoint(1))
    );
}

#[test]
fn a_checkpoint_asked_to_roll_back_drops_what_waits_under_it() {
    let mut bench = Seated::new();
    let number = bench
        .admit(
            1,
            profiles(vec![Change::Keep(wireless_cafe())], Some(ROLLBACK)),
        )
        .expect("a checkpoint");
    bench.advance(None);
    // Asked, not yet made, and rolled back with the rest.
    let under = bench.admit(
        2,
        profiles(
            vec![Change::Join {
                key: wireless_home().key(),
                link: name("enx9"),
            }],
            None,
        ),
    );
    assert_eq!(under, Some(number));
    bench.admit(3, Asking::RollBack(number));
    let advanced = bench.advance(None);
    assert_eq!(
        common::parts(&advanced.told),
        [(
            Priority::Notice,
            &CHECKPOINT_ROLLED_BACK,
            "the checkpoint 1 is rolled back: asked".to_owned()
        )]
    );
    assert_eq!(advanced.stored, [] as [Stored; 0]);
    assert!(bench.transactions.admitted().profiles.joined().is_empty());
    assert_eq!(bench.kept(), bench.directory);
    assert_eq!(
        advanced
            .answered
            .iter()
            .map(|(caller, _)| *caller)
            .collect::<Vec<_>>(),
        [2, 3]
    );
}

#[test]
fn one_checkpoint_at_a_time_and_its_time_within_its_bounds() {
    // Boundary values of the time, and a second checkpoint while one is
    // open; each refusal changes nothing.
    let mut bench = Seated::new();
    let keep = || vec![Change::Keep(wireless_cafe())];
    for refused in [Duration::ZERO, LAST_ROLLBACK + FIRST_ROLLBACK] {
        assert_eq!(
            bench
                .transactions
                .admit(asked(1, profiles(keep(), Some(refused)))),
            Err(Refusal::Rollback(refused))
        );
    }
    assert_eq!(
        Refusal::Rollback(Duration::ZERO).to_string(),
        "a checkpoint waits 1s to 3600s to be confirmed, not 0ns"
    );
    assert!(
        !bench.transactions.busy(),
        "a refusal leaves nothing waiting"
    );
    let first = bench.admit(2, profiles(keep(), Some(FIRST_ROLLBACK)));
    assert_eq!(first, Some(1));
    assert_eq!(
        bench
            .transactions
            .admit(asked(3, profiles(keep(), Some(LAST_ROLLBACK)))),
        Err(Refusal::Checkpointed(1))
    );
    assert_eq!(
        bench.transactions.admit(asked(4, Asking::RollBack(2))),
        Err(Refusal::NoCheckpoint(2))
    );
    bench.admit(5, Asking::Confirm(1));
    bench.advance(None);
    assert_eq!(
        bench.admit(6, profiles(Vec::new(), Some(LAST_ROLLBACK))),
        Some(2),
        "numbered on"
    );
}

#[test]
fn a_checkpoint_of_no_change_is_answered_and_expires() {
    // NetworkManager's `CheckpointCreate` alone: a checkpoint of no change
    // is carried by a transaction, which answers its call and starts its
    // time; not confirmed, it expires like any other (state transitions).
    let mut bench = Seated::new();
    let number = bench
        .admit(1, profiles(Vec::new(), Some(ROLLBACK)))
        .expect("a checkpoint");
    assert!(bench.transactions.busy(), "a transaction carries it");
    let advanced = bench.advance(None);
    assert_eq!(advanced.answered, [(1, bench.model.generation)]);
    assert_eq!(
        bench.transactions.checkpoint(),
        Some((number, Some(WALL + ROLLBACK.as_secs())))
    );
    bench.passed = ROLLBACK;
    assert_eq!(
        common::parts(&bench.advance(None).told),
        [(
            Priority::Notice,
            &CHECKPOINT_ROLLED_BACK,
            format!("the checkpoint {number} is rolled back: it was not confirmed within its time")
        )]
    );
    assert_eq!(bench.transactions.checkpoint(), None);
}

#[test]
fn a_change_is_held_to_what_was_asked_before_it_and_not_yet_made() {
    // State transition: T0 of a call sees the changes asked before it and
    // still waiting for their transaction -- a profile kept, then joined,
    // before either is made -- and refuses what they rule out.
    let mut bench = Seated::new();
    bench.admit(1, profiles(vec![Change::Keep(wireless_cafe())], None));
    let join = |link: &str| Change::Join {
        key: wireless_cafe().key(),
        link: name(link),
    };
    assert_eq!(bench.admit(2, profiles(vec![join("wlp9")], None)), None);
    assert_eq!(
        bench
            .transactions
            .admit(asked(3, profiles(vec![join("wlp8")], None))),
        Err(Refusal::Profiles(Unadmitted::Joined {
            key: wireless_cafe().key(),
            link: name("wlp9"),
        }))
    );
    bench.advance(None);
    assert_eq!(
        bench
            .transactions
            .admitted()
            .profiles
            .joined_on(&name("wlp9")),
        Some(&wireless_cafe())
    );
}

#[test]
fn a_change_the_layer_refuses_is_refused_whole() {
    // T0 holds every change of a call: the second's refusal leaves the
    // first unmade.
    let mut bench = Seated::new();
    let refused = bench.transactions.admit(asked(
        1,
        profiles(
            vec![
                Change::Keep(wireless_cafe()),
                Change::Join {
                    key: wireless_cafe().key(),
                    link: name("uplink"),
                },
            ],
            Some(ROLLBACK),
        ),
    ));
    assert_eq!(
        refused,
        Err(Refusal::Profiles(Unadmitted::Declared(
            atomos_network_manager::profile::Refusal::DeclaredLink {
                link: "uplink".to_owned()
            }
        )))
    );
    assert!(!bench.transactions.busy());
    assert_eq!(bench.transactions.checkpoint(), None);
    // Where nobody sits, nothing of the layer is admitted.
    let mut nobody = Transactions::new(gateway(), false, Layers::default());
    assert_eq!(
        nobody.admit(asked(
            2,
            profiles(vec![Change::Keep(wireless_cafe())], None)
        )),
        Err(Refusal::Profiles(Unadmitted::Unseated))
    );
}

#[test]
fn what_a_profile_learnt_under_a_checkpoint_outlives_its_rollback() {
    let mut bench = Seated::new();
    let number = bench
        .admit(
            1,
            profiles(
                vec![Change::Keep(Profile {
                    autoconnect: false,
                    ..wireless_home()
                })],
                Some(ROLLBACK),
            ),
        )
        .expect("a checkpoint");
    bench.advance(None);
    let Kind::Wlan(wlan) = &wireless_home().kind else {
        unreachable!("home is a wireless network");
    };
    let joined = station::Profile {
        proven: Proven::Sae,
        frequencies: vec![5180],
        ..wlan.station(None)
    };
    assert!(bench.transactions.learn(&wireless_home().key(), &joined));
    assert!(
        !bench.transactions.learn(&wireless_home().key(), &joined),
        "once"
    );
    let advanced = bench.advance(None);
    // Written at once, as the directory holds it: the change under the
    // checkpoint not with it.
    let learnt = Profile {
        kind: Kind::Wlan(Wlan {
            proven: Proven::Sae,
            frequencies: vec![5180],
            ..wlan.clone()
        }),
        ..wireless_home()
    };
    assert_eq!(advanced.stored, [Stored::Keep(learnt.clone())]);
    bench.admit(2, Asking::RollBack(number));
    bench.advance(None);
    assert_eq!(
        bench.kept(),
        BTreeMap::from([(wireless_home().key(), learnt)])
    );
    assert_eq!(bench.directory, bench.kept());
    // A profile the layer does not hold learns nothing.
    assert!(!bench.transactions.learn(&wireless_cafe().key(), &joined));
}

#[test]
fn what_a_profile_kept_under_a_checkpoint_learnt_is_written_with_its_confirmation() {
    // Partition of learning under a checkpoint: a profile the directory
    // does not hold yet learns in the layer alone, and is written learnt
    // once the checkpoint is confirmed.
    let mut bench = Seated::new();
    let number = bench
        .admit(
            1,
            profiles(vec![Change::Keep(wireless_cafe())], Some(ROLLBACK)),
        )
        .expect("a checkpoint");
    bench.advance(None);
    let Kind::Wlan(wlan) = &wireless_cafe().kind else {
        unreachable!("the cafe is a wireless network");
    };
    let joined = station::Profile {
        proven: Proven::Sae,
        ..wlan.station(None)
    };
    assert!(bench.transactions.learn(&wireless_cafe().key(), &joined));
    assert_eq!(bench.advance(None).stored, [] as [Stored; 0]);
    bench.admit(2, Asking::Confirm(number));
    let learnt = Profile {
        kind: Kind::Wlan(Wlan {
            proven: Proven::Sae,
            ..wlan.clone()
        }),
        ..wireless_cafe()
    };
    assert_eq!(bench.advance(None).stored, [Stored::Keep(learnt)]);
    assert_eq!(bench.directory, bench.kept());
}

#[test]
fn a_radio_left_while_associated_is_joined_by_no_wired_profile() {
    // State transition through the kernel's word (the review's case): a
    // wireless profile joined on a radio the kernel says is one, the
    // station associated, then the profile left while the carrier stays.
    // The radio stays a wireless link and nothing joins it by itself.
    let mut bench = Seated::new();
    bench.fake.add("wlp2s0", KernelKind::Wireless, None);
    bench.advance(Some(CauseKind::Kernel));
    bench.admit(
        1,
        profiles(
            vec![Change::Join {
                key: wireless_home().key(),
                link: name("wlp2s0"),
            }],
            None,
        ),
    );
    bench.advance(None);
    bench
        .fake
        .held
        .links
        .iter_mut()
        .filter(|link| link.name == "wlp2s0")
        .for_each(|link| link.carrier = true);
    bench.admit(2, profiles(vec![Change::Leave(name("wlp2s0"))], None));
    let advanced = bench.advance(Some(CauseKind::Kernel));
    assert_eq!(advanced.told, []);
    let layer = &bench.transactions.admitted().profiles;
    assert_eq!(layer.joined_on(&name("wlp2s0")), None);
    assert_eq!(
        bench.transactions.admitted().facts.cards[&name("wlp2s0")],
        Card {
            wireless: true,
            carrier: true
        }
    );
}

#[test]
fn a_checkpoint_is_its_taker_s_and_roots_and_holds_the_others_off_for_ten_minutes() {
    // Partition of who asks while a checkpoint is open (the coordinator's
    // ruling, 2026-12-24): its taker, another person, root; and the
    // boundary of a person's checkpoint's time.
    let mut bench = Seated::new();
    let by = |uid: u32, caller: u64, asking: Asking| Asked {
        uid,
        ..asked(caller, asking)
    };
    let number = bench
        .transactions
        .admit(by(
            1000,
            1,
            profiles(vec![Change::Keep(wireless_cafe())], Some(LAST_ROLLBACK)),
        ))
        .expect("admitted")
        .expect("a checkpoint");
    bench.advance(None);
    assert_eq!(
        bench.transactions.checkpoint(),
        Some((number, Some(WALL + LONGEST_HOLD.as_secs()))),
        "a person's checkpoint lasts ten minutes, whatever it asks"
    );
    // Another person's change, and their checkpoint, are refused, naming
    // nobody; the taker's change is made under it.
    let forget = || profiles(vec![Change::Forget(wireless_home().key())], None);
    for refused in [
        by(1001, 2, forget()),
        by(1001, 3, profiles(Vec::new(), Some(ROLLBACK))),
        by(1000, 4, profiles(Vec::new(), Some(ROLLBACK))),
        by(0, 5, forget()),
    ] {
        assert_eq!(
            bench.transactions.admit(refused),
            Err(Refusal::Checkpointed(number))
        );
    }
    assert_eq!(
        Refusal::Checkpointed(number).to_string(),
        "the checkpoint 1 is open: until it is confirmed or rolled back, the profiles are changed \
         under it alone, by who took it"
    );
    assert_eq!(
        bench.transactions.admit(by(1000, 6, forget())),
        Ok(Some(number))
    );
    // Its number gives no right: another person neither confirms nor rolls
    // it back; root does.
    for refused in [Asking::Confirm(number), Asking::RollBack(number)] {
        assert_eq!(
            bench.transactions.admit(by(1001, 7, refused)),
            Err(Refusal::NotTaken(number))
        );
    }
    assert_eq!(
        Refusal::NotTaken(number).to_string(),
        "the checkpoint 1 is confirmed or rolled back by who took it, or by root"
    );
    bench
        .transactions
        .admit(by(0, 8, Asking::RollBack(number)))
        .expect("root rolls it back");
    bench.advance(None);
    assert_eq!(bench.transactions.checkpoint(), None);
    assert_eq!(bench.directory, bench.kept());
    // Root's own checkpoint lasts as long as it asks.
    let second = bench
        .transactions
        .admit(by(0, 9, profiles(Vec::new(), Some(LAST_ROLLBACK))))
        .expect("admitted")
        .expect("a checkpoint");
    bench.advance(None);
    assert_eq!(
        bench.transactions.checkpoint(),
        Some((second, Some(WALL + LAST_ROLLBACK.as_secs())))
    );
    // A person's within ten minutes lasts as long as it asks.
    bench
        .transactions
        .admit(by(0, 10, Asking::Confirm(second)))
        .expect("confirmed");
    bench.advance(None);
    let third = bench
        .transactions
        .admit(by(1001, 11, profiles(Vec::new(), Some(LONGEST_HOLD))))
        .expect("admitted")
        .expect("a checkpoint");
    bench.advance(None);
    assert_eq!(
        bench.transactions.checkpoint(),
        Some((third, Some(WALL + LONGEST_HOLD.as_secs())))
    );
    bench
        .transactions
        .admit(by(1001, 12, Asking::Confirm(third)))
        .expect("its taker confirms it");
}

#[test]
fn a_card_with_a_carrier_is_brought_up_and_joined_by_itself() {
    // The kernel's word through a pass: the card the plan does not
    // declare is brought up at once, and joined once its carrier comes.
    let mut bench = Seated::new();
    let card = |bench: &Seated| bench.fake.held.link("enx0").cloned().expect("the card");
    assert!(card(&bench).up, "brought up so that its carrier is seen");
    assert!(bench.transactions.admitted().profiles.joined().is_empty());
    bench
        .fake
        .held
        .links
        .iter_mut()
        .filter(|link| link.name == "enx0")
        .for_each(|link| link.carrier = true);
    let advanced = bench.advance(Some(CauseKind::Kernel));
    assert_eq!(
        common::parts(&advanced.told),
        [(
            Priority::Notice,
            &PROFILE_JOINED_BY_ITSELF,
            "the card enx0 has a carrier, and the profile \"enx0\" of everyone is joined on it by \
             itself"
                .to_owned()
        )]
    );
    assert!(advanced.retained);
    assert!(advanced.stored.is_empty(), "kept nowhere");
    let retained = bench.transactions.retained();
    assert_eq!(retained.joined.len(), 1);
    assert_eq!(retained.joined[0].link, name("enx0"));
    // The person's own profile of the card, kept and joined by them in its
    // place: the card's own leaves first.
    bench.admit(
        1,
        profiles(
            vec![
                Change::Keep(wired_dock("enx0")),
                Change::Leave(name("enx0")),
                Change::Join {
                    key: wired_dock("enx0").key(),
                    link: name("enx0"),
                },
            ],
            None,
        ),
    );
    let advanced = bench.advance(None);
    assert_eq!(advanced.stored, [Stored::Keep(wired_dock("enx0"))]);
    assert_eq!(
        bench
            .transactions
            .admitted()
            .profiles
            .joined_on(&name("enx0")),
        Some(&wired_dock("enx0"))
    );
}

#[test]
fn a_restart_keeps_the_joins_and_rolls_back_an_open_checkpoint() {
    // Through the kept model's reader, as the program keeps it.
    let mut bench = Seated::new();
    bench.admit(
        1,
        profiles(
            vec![Change::Join {
                key: wireless_home().key(),
                link: name("wlp2s0"),
            }],
            None,
        ),
    );
    bench.advance(None);
    let kept = |bench: &Seated| {
        snapshot::read(&Kept::of(&bench.model, &bench.transactions.retained()).json())
            .expect("kept")
    };
    let restarted = |kept: &Kept, directory: &BTreeMap<Key, Profile>| {
        let mut layer = Layer::new(true, directory.values().cloned());
        let rolled = layer.take_up(&kept.profiles, &gateway());
        (layer, rolled)
    };
    let (layer, rolled) = restarted(&kept(&bench), &bench.directory);
    assert_eq!(rolled, None);
    assert_eq!(layer.joined_on(&name("wlp2s0")), Some(&wireless_home()));
    // Under a checkpoint the join is left and a profile kept: a restart
    // within its time rolls both back.
    let number = bench
        .admit(
            2,
            profiles(
                vec![Change::Leave(name("wlp2s0")), Change::Keep(wireless_cafe())],
                Some(ROLLBACK),
            ),
        )
        .expect("a checkpoint");
    bench.advance(None);
    let (layer, rolled) = restarted(&kept(&bench), &bench.directory);
    assert_eq!(rolled, Some(number));
    assert_eq!(layer.joined_on(&name("wlp2s0")), Some(&wireless_home()));
    assert!(!layer.profiles().contains_key(&wireless_cafe().key()));
    assert_eq!(kept(&bench).profiles.checkpoints, 1);
}

#[test]
fn a_restart_between_a_confirmation_s_writes_and_its_model_rolls_back_the_joins_alone() {
    // The crash between the directory's writes of a confirmation and the
    // model kept after them (state transition): the restart finds the
    // checkpoint open in the model kept before; the joins return to those
    // before it, and the profiles are what the directory holds -- the
    // confirmed ones. The oracle is the directory and the kept model.
    let mut bench = Seated::new();
    bench.admit(
        1,
        profiles(
            vec![Change::Join {
                key: wireless_home().key(),
                link: name("wlp2s0"),
            }],
            None,
        ),
    );
    bench.advance(None);
    let number = bench
        .admit(
            2,
            profiles(
                vec![
                    Change::Leave(name("wlp2s0")),
                    Change::Keep(wireless_cafe()),
                    Change::Join {
                        key: wireless_cafe().key(),
                        link: name("wlp2s0"),
                    },
                ],
                Some(ROLLBACK),
            ),
        )
        .expect("a checkpoint");
    bench.advance(None);
    let kept_open = snapshot::read(&Kept::of(&bench.model, &bench.transactions.retained()).json())
        .expect("kept");
    bench.admit(3, Asking::Confirm(number));
    let advanced = bench.advance(None);
    assert_eq!(advanced.stored, [Stored::Keep(wireless_cafe())]);
    let mut layer = Layer::new(true, bench.directory.values().cloned());
    assert_eq!(layer.take_up(&kept_open.profiles, &gateway()), Some(number));
    assert_eq!(layer.joined_on(&name("wlp2s0")), Some(&wireless_home()));
    assert!(layer.profiles().contains_key(&wireless_cafe().key()));
}

#[test]
fn a_checkpoint_taken_before_the_last_one_s_writes_are_made_rolls_back_to_them() {
    // The sequence invariant S's property found: a checkpoint confirmed,
    // and another taken before the writes the confirmation asked for were
    // handed on. The second rolls back to what the first kept, which the
    // directory holds once those writes are made.
    let mut bench = Seated::new();
    let first = bench
        .admit(
            1,
            profiles(vec![Change::Keep(wireless_cafe())], Some(ROLLBACK)),
        )
        .expect("a checkpoint");
    bench.advance(None);
    bench.admit(2, Asking::Confirm(first));
    assert!(bench.transactions.busy(), "its writes wait to be handed on");
    let second = bench
        .admit(
            3,
            profiles(vec![Change::Forget(wireless_cafe().key())], Some(ROLLBACK)),
        )
        .expect("a checkpoint");
    let advanced = bench.advance(None);
    assert_eq!(advanced.stored, [Stored::Keep(wireless_cafe())]);
    assert!(!bench.kept().contains_key(&wireless_cafe().key()));
    bench.admit(4, Asking::RollBack(second));
    bench.advance(None);
    assert!(bench.kept().contains_key(&wireless_cafe().key()));
    assert_eq!(bench.directory, bench.kept());
}

#[test]
fn what_a_profile_learnt_between_transactions_makes_the_service_busy_until_written() {
    // Learnt outside a transaction, its write waits for the next advance,
    // which the service makes at once as it is busy.
    let mut bench = Seated::new();
    assert!(!bench.transactions.busy());
    let Kind::Wlan(wlan) = &wireless_home().kind else {
        unreachable!("home is a wireless network");
    };
    let joined = station::Profile {
        frequencies: vec![2437],
        ..wlan.station(None)
    };
    assert!(bench.transactions.learn(&wireless_home().key(), &joined));
    assert!(bench.transactions.busy());
    let advanced = bench.advance(None);
    assert_eq!(advanced.stored.len(), 1);
    assert!(!bench.transactions.busy());
    assert_eq!(bench.directory, bench.kept());
}
