// SPDX-License-Identifier: Apache-2.0

//! Which mirror a build machine takes Debian's archive from (decision 0155):
//! its own word, the winner it remembers, or the winner of a race run now on
//! trixie's signed release file -- and what a build's throughput says of
//! the winner after.
//!
//! The candidates are served here, each after a delay of its own, with the
//! verifier's fixture of trixie's release file, signed by Debian, or with
//! something else; nothing reaches the network.

mod common;

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt as _;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use atomos_engine::mirror::Mirrors;
use atomos_engine::mirror::choice::{self, How, JUDGED_FROM, Kept, Owned, Setting};
use atomos_engine::store::{Cache, Remembered};
use atomos_engine::upstream::{Asked, ReleaseFile, Unfetched};
use atomos_oci::fetch::Carried;

use common::archive::{SECURITY, TRIXIE, with_debian};

/// Debian's network's address of trixie's release file.
const AT_THE_NETWORK: &str = "http://deb.debian.org/debian/dists/trixie/InRelease";

/// The German official mirror's.
const AT_THE_MIRROR: &str = "http://ftp.de.debian.org/debian/dists/trixie/InRelease";

/// The German mirror's base, as a race's winner is kept.
const MIRROR: &str = "http://ftp.de.debian.org/debian";

/// What a candidate answers.
#[derive(Clone, Copy)]
enum Answer {
    /// trixie's release file, signed by Debian, after this long.
    Signed(Duration),
    /// Another release file of the fixtures, signed by Debian, at once.
    File(&'static str),
    /// Bytes no signature holds, at once.
    Forged,
    /// Nothing.
    Nothing,
}

/// A fetch that answers the network and the German mirror as told, and
/// notes every address asked.
fn answering(network: Answer, mirror: Answer) -> (Owned, Arc<Mutex<Vec<String>>>) {
    let asked = Arc::new(Mutex::new(Vec::new()));
    let noted = Arc::clone(&asked);
    let fetch: Owned = Arc::new(move |address: &str| {
        noted
            .lock()
            .expect("held by nobody")
            .push(address.to_owned());
        let answer = match address {
            AT_THE_NETWORK => network,
            AT_THE_MIRROR => mirror,
            _ => Answer::Nothing,
        };
        match answer {
            Answer::Signed(after) => {
                std::thread::sleep(after);
                Ok(common::fixture("openpgp", "trixie.InRelease"))
            }
            Answer::File(name) => Ok(common::fixture("openpgp", name)),
            Answer::Forged => Ok(b"-----BEGIN PGP SIGNED MESSAGE-----\nforged\n".to_vec()),
            Answer::Nothing => Err(Unfetched::Unrecorded {
                path: address.to_owned(),
            }),
        }
    });
    (fetch, asked)
}

/// A fetch that fails the test if anything is asked.
fn asking_nothing() -> Owned {
    Arc::new(|address: &str| -> Result<Vec<u8>, Unfetched> { panic!("asked {address}") })
}

/// A build machine in Germany, naming no mirror.
fn in_germany() -> Setting {
    Setting {
        named: BTreeMap::new(),
        raced: Some(vec!["DE".to_owned()]),
    }
}

fn chosen(setting: &Setting, cache: &Cache, fetch: &Owned, now: SystemTime) -> choice::Chosen {
    choice::chosen(setting, (&with_debian(), cache), fetch, now)
}

#[test]
fn a_mirror_the_builder_names_is_taken_and_nothing_is_raced() {
    let setting = Setting {
        named: choice::read("debian=http://mirror.example/debian").expect("read"),
        ..in_germany()
    };
    let chosen = chosen(&setting, &Cache::none(), &asking_nothing(), common::then());
    assert_eq!(chosen.how, How::Named);
    assert_eq!(
        chosen.mirrors.places(TRIXIE),
        ["http://mirror.example/debian/dists/trixie/InRelease"],
        "the named mirror alone"
    );
}

#[test]
fn a_build_that_names_no_builder_s_setting_takes_debian_s_network() {
    let chosen = chosen(
        &Setting::default(),
        &Cache::none(),
        &asking_nothing(),
        common::then(),
    );
    assert_eq!(chosen.how, How::Network);
    assert_eq!(chosen.mirrors, Mirrors::network());
}

#[test]
fn the_first_verified_answer_wins_the_race_and_is_remembered_for_its_week() {
    let workspace = common::directory("race");
    let cache = common::cache(workspace.path());
    let (fetch, asked) = answering(
        Answer::Signed(Duration::from_millis(300)),
        Answer::Signed(Duration::ZERO),
    );
    let won = chosen(&in_germany(), &cache, &fetch, common::then());
    assert!(
        matches!(won.how, How::Raced { candidates: 2, .. }),
        "{:?}",
        won.how
    );
    assert_eq!(won.mirrors.base("debian"), MIRROR);
    // A raced mirror has Debian's network behind it.
    assert_eq!(won.mirrors.places(TRIXIE), [AT_THE_MIRROR, AT_THE_NETWORK]);
    let mut asked_now = asked.lock().expect("held by nobody").clone();
    asked_now.sort();
    assert_eq!(asked_now, [AT_THE_NETWORK, AT_THE_MIRROR], "both at once");
    let kept = cache.mirror("debian").expect("kept");
    assert_eq!(
        (kept.base.as_str(), kept.throughput),
        (MIRROR, 0),
        "{kept:?}"
    );

    // The next build takes it without a race, for a week.
    let next = chosen(
        &in_germany(),
        &cache,
        &asking_nothing(),
        common::then() + Duration::from_hours(24),
    );
    assert!(matches!(next.how, How::Remembered { .. }), "{:?}", next.how);
    assert_eq!(next.mirrors, won.mirrors);
    // A week on, the race is run again; the network wins it this time.
    let (faster, _) = answering(Answer::Signed(Duration::ZERO), Answer::Nothing);
    let later = chosen(
        &in_germany(),
        &cache,
        &faster,
        common::then() + choice::EXPIRY,
    );
    assert!(matches!(later.how, How::Raced { .. }), "{:?}", later.how);
    assert_eq!(later.mirrors, Mirrors::network());
    assert_eq!(
        cache.mirror("debian").expect("kept").base,
        "http://deb.debian.org/debian"
    );
}

#[test]
fn an_answer_no_signature_holds_never_wins() {
    let (fetch, _) = answering(Answer::Signed(Duration::from_millis(100)), Answer::Forged);
    let won = chosen(&in_germany(), &Cache::none(), &fetch, common::then());
    assert_eq!(won.mirrors, Mirrors::network(), "{:?}", won.how);
    assert!(matches!(won.how, How::Raced { .. }));
}

#[test]
fn a_mirror_behind_what_this_builder_verified_before_never_wins() {
    // This builder verified a newer trixie than the one the candidates
    // serve: each is a rollback, and nobody wins.
    let workspace = common::directory("rollback");
    let cache = common::cache(workspace.path());
    cache
        .remember(
            "Debian's archive",
            &Remembered {
                state: [7; 32],
                releases: vec![ReleaseFile {
                    path: TRIXIE.to_owned(),
                    date: 4_000_000_000,
                    indexes: Vec::new(),
                    snapshot: None,
                }],
                since: common::then(),
                indexes: Vec::new(),
            },
        )
        .expect("kept");
    let (fetch, _) = answering(
        Answer::Signed(Duration::ZERO),
        Answer::Signed(Duration::ZERO),
    );
    let unwon = chosen(&in_germany(), &cache, &fetch, common::then());
    assert_eq!(unwon.how, How::Unwon { candidates: 2 });
    assert_eq!(unwon.mirrors, Mirrors::network());
    assert_eq!(cache.mirror("debian"), None, "nothing kept");
}

#[test]
fn another_suite_s_release_file_never_wins_however_new_and_however_fast() {
    // trixie-updates' file, signed by the same keys and newer than
    // trixie's, served at once at trixie's path: refused, as apt refuses
    // it, and the network wins.
    let workspace = common::directory("other-suite");
    let cache = common::cache(workspace.path());
    let (fetch, _) = answering(
        Answer::Signed(Duration::from_millis(100)),
        Answer::File("trixie-updates.InRelease"),
    );
    let won = chosen(&in_germany(), &cache, &fetch, common::then());
    assert!(matches!(won.how, How::Raced { .. }), "{:?}", won.how);
    assert_eq!(won.mirrors.base("debian"), "http://deb.debian.org/debian");
}

#[test]
fn a_mirror_behind_debian_s_network_never_wins_on_a_builder_that_verified_nothing() {
    // A new builder, an empty cache: no floor to hold the mirror to. The
    // mirror answers at once from before trixie's point release; the
    // network answers later from after it, and wins.
    let workspace = common::directory("behind");
    let cache = common::cache(workspace.path());
    let (fetch, _) = answering(
        Answer::Signed(Duration::from_millis(100)),
        Answer::File("trixie-2026-07-11.InRelease"),
    );
    let won = chosen(&in_germany(), &cache, &fetch, common::then());
    assert!(matches!(won.how, How::Raced { .. }), "{:?}", won.how);
    assert_eq!(won.mirrors.base("debian"), "http://deb.debian.org/debian");
    assert_eq!(
        cache.mirror("debian").map(|kept| kept.base),
        Some("http://deb.debian.org/debian".to_owned()),
        "the network kept as the winner, raced again in a week"
    );
}

#[test]
fn a_refusal_of_what_the_network_served_behind_a_mirror_is_not_held_against_the_mirror() {
    // The mirror lacks trixie's file, and the network behind it serves
    // trixie-updates' in its place: refused, and not the mirror's doing.
    // Served by the mirror itself, the same refusal is its own.
    let mirrors = Mirrors::network().with("debian", MIRROR);
    let security = format!("http://deb.debian.org/{SECURITY}");
    let serving = |substituting: &'static str| {
        let security = security.clone();
        move |url: &str| -> Result<Vec<u8>, Unfetched> {
            if url == substituting {
                Ok(common::fixture("openpgp", "trixie-updates.InRelease"))
            } else if url == security {
                Ok(common::fixture("openpgp", "trixie-security.InRelease"))
            } else {
                Err(Unfetched::Unrecorded {
                    path: url.to_owned(),
                })
            }
        }
    };
    let heard = |substituting| {
        mirrors.ask(
            (&with_debian(), &Cache::none()),
            true,
            &serving(substituting),
            common::then(),
        )
    };
    let behind = heard(AT_THE_NETWORK);
    assert!(
        matches!(behind.asked, Asked::Unknown { .. }),
        "{:?}",
        behind.asked
    );
    assert_eq!(behind.refused, Vec::<String>::new());
    let own = heard(AT_THE_MIRROR);
    assert!(
        matches!(own.asked, Asked::Unknown { .. }),
        "{:?}",
        own.asked
    );
    assert_eq!(own.refused, [TRIXIE]);
}

#[test]
fn a_registry_that_installs_from_no_archive_races_nothing() {
    let chosen = choice::chosen(
        &in_germany(),
        (&common::registry(Vec::new()), &Cache::none()),
        &asking_nothing(),
        common::then(),
    );
    assert_eq!(chosen.how, How::Network);
}

/// What a build carried from the German mirror: `mebibytes` in `seconds`.
fn carried(mebibytes: u64, seconds: u64) -> BTreeMap<String, Carried> {
    BTreeMap::from([(
        "http://ftp.de.debian.org".to_owned(),
        Carried {
            bytes: mebibytes << 20,
            busy: Duration::from_secs(seconds),
        },
    )])
}

#[test]
fn a_winner_that_falls_below_half_its_first_throughput_is_raced_again() {
    let workspace = common::directory("judged");
    let cache = common::cache(workspace.path());
    let (fetch, _) = answering(
        Answer::Signed(Duration::from_millis(300)),
        Answer::Signed(Duration::ZERO),
    );
    let won = chosen(&in_germany(), &cache, &fetch, common::then());
    let kept = || cache.mirror("debian").expect("kept");

    // Too little carried to say anything of the mirror.
    choice::judged(&cache, &won, &carried(JUDGED_FROM >> 21, 1));
    assert_eq!(kept().throughput, 0);
    // Nothing carried from it at all, or in no time.
    choice::judged(&cache, &won, &BTreeMap::new());
    choice::judged(&cache, &won, &carried(64, 0));
    assert_eq!(kept().throughput, 0);

    // Its first judgement: 64 MiB in 2 s.
    choice::judged(&cache, &won, &carried(64, 2));
    assert_eq!(kept().throughput, 32 << 20);
    // A slower build, still above half: nothing changes.
    choice::judged(&cache, &won, &carried(64, 3));
    assert_eq!(kept().throughput, 32 << 20);
    assert_ne!(kept().raced, 0);
    // Below half: raced again at the next build.
    choice::judged(&cache, &won, &carried(64, 5));
    assert_eq!(kept().raced, 0);
    let (network, _) = answering(Answer::Signed(Duration::ZERO), Answer::Nothing);
    let next = chosen(&in_germany(), &cache, &network, common::then());
    assert!(matches!(next.how, How::Raced { .. }), "{:?}", next.how);
}

#[test]
fn only_a_raced_winner_this_cache_keeps_is_judged() {
    let workspace = common::directory("unjudged");
    let cache = common::cache(workspace.path());
    let other = Kept {
        base: "http://ftp.at.debian.org/debian".to_owned(),
        raced: 1_791_000_000,
        throughput: 0,
    };
    cache.remember_mirror("debian", &other).expect("kept");
    let named = choice::Chosen {
        mirrors: Mirrors::network().only("debian", MIRROR),
        how: How::Named,
    };
    choice::judged(&cache, &named, &carried(64, 1));
    let raced = choice::Chosen {
        how: How::Raced {
            candidates: 2,
            took: Duration::ZERO,
        },
        ..named
    };
    // Another mirror than the one kept: not judged under its name.
    choice::judged(&cache, &raced, &carried(64, 1));
    assert_eq!(cache.mirror("debian"), Some(other));
    // And a build that keeps nothing judges nothing.
    choice::judged(&Cache::none(), &raced, &carried(64, 1));
}

/// Every directory of the step store under `cache` given `mode`: 0o555, one
/// nothing may be written into; 0o755, writable again, so that the test's
/// directory goes with it.
fn permitted(cache: &std::path::Path, mode: u32) {
    let mut pending = vec![cache.join("steps")];
    while let Some(directory) = pending.pop() {
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(mode))
            .expect("permitted");
        for entry in std::fs::read_dir(&directory).expect("readable").flatten() {
            if entry.path().is_dir() {
                pending.push(entry.path());
            }
        }
    }
}

#[test]
fn a_cache_that_cannot_keep_the_winner_costs_the_next_build_a_race_and_nothing_more() {
    let workspace = common::directory("unkept");
    let cache = common::cache(workspace.path());
    // Something kept, so that the store's directories are there.
    cache
        .remember_mirror(
            "debian",
            &Kept {
                base: MIRROR.to_owned(),
                raced: 0,
                throughput: 0,
            },
        )
        .expect("kept");
    permitted(workspace.path(), 0o555);
    let (fetch, _) = answering(Answer::Nothing, Answer::Signed(Duration::ZERO));
    let won = chosen(&in_germany(), &cache, &fetch, common::then());
    assert!(matches!(won.how, How::Raced { .. }), "{:?}", won.how);
    assert_eq!(won.mirrors.base("debian"), MIRROR);
    assert_eq!(
        cache.mirror("debian").expect("as before").raced,
        0,
        "not kept"
    );
    // Judged and given up, it says why it is not kept, and goes on.
    let judged = choice::Chosen {
        how: How::Remembered {
            raced: common::then(),
        },
        ..won.clone()
    };
    choice::judged(&cache, &judged, &carried(64, 1));
    assert_eq!(cache.mirror("debian").expect("as before").throughput, 0);
    let given_up = won.given_up(&cache);
    assert_eq!(given_up.mirrors, Mirrors::network());
    permitted(workspace.path(), 0o755);
}
