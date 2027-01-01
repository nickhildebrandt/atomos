// SPDX-License-Identifier: Apache-2.0

//! A seat of the sites' agreement group, laid by a step of the `k3s`
//! module's -- the cluster's module, as a new module does not begin its
//! life in the legacy form (`ID`) -- (roadmap M5.30,
//! [decision 0081] as amended 2026-12-31; D-20261229-2152-7): one etcd
//! group per project with a management plane, one voting member per site
//! on the site's router -- else on the machine the site's plane is placed
//! on -- and a learner beside it where the site has a second router or
//! server; never part of a k3s. Written only on a machine that holds a
//! seat ([`Config::sites_group`]), and so never in a project without a
//! plane -- and, until the sites' authorities issue the members'
//! certificates, on none: the one switch
//! (`atomos_config::project::sitesgroup::LAID`) is off, and an image
//! carries nothing that cannot start ([`Config::laid_seat`]).
//!
//! What the build writes for it:
//!
//! - **etcd itself**, `/usr/bin/etcd`: the program of etcd's release
//!   [`VERSION`] -- the release k3s embeds, so that atomos runs one line of
//!   etcd's code, and its watch bumps both --, taken from the archive its
//!   publisher releases for amd64, the archive held to the SHA-256 written
//!   here and the program in it to its own ([`ARCHIVE`], [`PROGRAM`]):
//!   the publisher signs no release file, so the pins in this file are what
//!   a change of version is reviewed by, as k3s's are. The line's recipe
//!   `etcd` builds the same release from its signed tag; the image takes
//!   the publisher's program until images are laid from the line's recipes
//!   (roadmap M24.19).
//! - **What the member is told of the group**
//!   ([`atomos_node::sites::SETTINGS`]): its own name and every seat of the
//!   project with its static addresses, from the signed version
//!   ([`atomos_node::sites::Settings`]).
//! - **Its account** (`atomos-sites-member`), whose its data are.
//! - **Its units** through the unit module: the anchor, which holds the
//!   member's state to its TPM counter, in its role and with no network
//!   (`anchor`); the start, run anew before every start of etcd, which
//!   decides how etcd starts -- from its data, founded, or joined as a
//!   learner by rule 4's one proposer -- and its timings from the round
//!   trip to the other members, and lays that, typed, for etcd's unit
//!   (`start`); and etcd itself, which reads it and starts nothing else
//!   (`member`): TLS 1.3 on its client and peer addresses, a certificate
//!   of the sites' authorities asked of every client and peer, and the
//!   peers' and the clients' revocation lists -- which the block that
//!   issues the sites' certificates lays in [`TLS`]; and on a member's
//!   seat the promotion, once etcd is ready, of the learner it joined as
//!   (`promote`).
//!
//! [decision 0081]: ../../../docs/decisions/0081-the-site-switch-by-majority.md

use atomos_config::project::sitesgroup::{
    ANCHOR_UNIT, MEMBER_ACCOUNT, MEMBER_DATA, MEMBER_ETCD, MEMBER_UNIT, PROMOTE_UNIT, START_UNIT,
    Seat, SitesGroup,
};
use atomos_config::schema::{Config, at};
use atomos_modulekit::build::Build;
use atomos_modulekit::download::{Entry, Wanted};
use atomos_modulekit::effects::Place;
use atomos_modulekit::module::{Error, ModuleId};
use atomos_modulekit::step::Step;
use atomos_node::sites::{self, Peer, Settings, TLS};
use atomos_program_manifest::{
    Backoff, Directories, Kind, Limits, Network, Patience, Preserved, ProgramManifest, Recovery,
    Restart, User,
};

use crate::account::{self, Account};
use crate::systemd::{self, Stage, TpmRole};

/// The module whose step it is: the cluster's, as no module begins its
/// life in the legacy form `ci/legacy-modules.tsv` only takes away (the
/// coordinator's rulings of 2026-12-27 and 2026-12-28, as the power
/// service is the sleep module's): its own module once modules declare
/// their work (roadmap M3.297).
const ID: ModuleId = crate::k3s::ID;

/// The release of etcd a member runs: the one k3s v1.37.4+k3s1 embeds
/// (its fork's v3.7.4-k3s1), as the line's recipe `etcd` builds it.
pub const VERSION: &str = "3.7.4";

/// The archive its publisher releases for amd64, as its pin in the lock
/// list names it: its SHA-256 and size as fetched on a build VM
/// (2026-12-31), which the archive is held to before any of it is read.
pub const ARCHIVE: Wanted = Wanted {
    name: "etcd",
    template: "https://github.com/etcd-io/etcd/releases/download/v3.7.4/etcd-v3.7.4-linux-amd64.tar.gz",
    most: 23_946_843,
    sha256: Some("a0d47d07d081c12611fe69dc81a16ae8dd758401c0fe3a83d508823a1dac558e"),
    git: None,
};

/// The program in [`ARCHIVE`]: `etcd --version` says 3.7.4, the commit
/// `2e8a5c9` the signed tag `v3.7.4` names, and Go 1.26.11 (measured on a
/// build VM, 2026-12-31).
pub const PROGRAM: Entry = Entry {
    name: "etcd-v3.7.4-linux-amd64/etcd",
    size: 24_772_770,
    sha256: "6fcf4a133e477a2340c59a287461b4988f0ed5c7559ff4750a8695ac41ae5a2a",
};

/// Where it is in the image.
pub const PATH: &str = "/usr/bin/etcd";

/// The step's input: the settings, as the image carries them.
const SETTINGS: &str = "settings";

/// How the member is started again after it failed -- a crash, or a start
/// that found no member of the group to join yet, which may answer at any
/// time --: soon, and never given up, as k3s is.
const RECOVERY: Recovery = Recovery {
    first: "5s",
    steps: 4,
    last: "1min",
};

/// What the promotion's run ([`promote`]) needs at most, in bytes: an etcd
/// client over TLS asking each member of the group what it applied, and the
/// answers -- what its unit is throttled above with a quarter to spare
/// (decision 0411 item 8). From what it does; the claim
/// `memory:within-bounds` reads its peak against it on every run of an
/// image that lays the seat.
const PROMOTE_HELD: u64 = 16 << 20;

/// The tasks of the promotion's run: its thread, one for each member it
/// asks at once, and room.
const PROMOTE_TASKS: u32 = 8;

/// What the member, etcd ([`member`]), needs at most, in bytes: a Go
/// server holding the group's few keys, its raft log between snapshots and
/// its connections to the other members and to its clients -- what its
/// unit is throttled above with a quarter to spare, and never ended for
/// it: every other seat waits for its votes (decision 0411 item 8). From
/// what it does, as no run measured a member of the sites' group (k3s's
/// etcd shares k3s's unit, measurement 0136); the claim
/// `memory:within-bounds` reads its peak against it on every run of an
/// image that lays the seat.
const MEMBER_HELD: u64 = 256 << 20;

/// The tasks of the member: Go's threads, one for each of the machine's
/// processors that runs it and those its system calls block, as many as
/// the build cannot know -- the fixed ceiling of a program with a thread
/// for each processor (Kea's and the kiosk's, decision 0411 item 8).
const MEMBER_TASKS: u32 = 1024;

/// How the promotion is started again where the group held it or etcd
/// refused it -- the learner not caught up with the leader yet, another
/// change claimed --: on its status [`sites::AGAIN`] alone, after 15
/// seconds, then waits that double to four minutes, for as long as it asks.
const PROMOTION: Backoff = Backoff {
    status: sites::AGAIN,
    first: "15s",
    steps: 4,
    last: "4min",
};

/// The token every member of the group starts with, which etcd folds into
/// its cluster's and members' IDs: the same in every project -- what keeps
/// a member of another group out is the certificate of the sites'
/// authorities its peers ask of it, not this.
const TOKEN: &str = "atomos-sites";

/// Whether `step` is the seat's: the one step of the k3s module's that
/// carries the group's settings.
#[must_use]
pub fn planned(step: &Step) -> bool {
    step.inputs.contains_key(SETTINGS)
}

/// The step that lays the machine's seat, where `config` holds one and
/// its image lays it (`Config::laid_seat`): none where the project has no
/// plane, the machine no seat, or the one switch is off
/// (`atomos_config::project::sitesgroup::LAID`).
///
/// # Errors
///
/// [`Error::Unsupported`] where the seats' settings hold no line.
pub fn steps(config: &Config) -> Result<Vec<Step>, Error> {
    let Some(group) = config.laid_seat() else {
        return Ok(Vec::new());
    };
    let settings = told(group);
    let written = settings.written().map_err(|error| Error::Unsupported {
        module: ID,
        problem: format!(
            "the group's seats hold no line: {}",
            atomos_error::said(&error)
        ),
    })?;
    let site = group.own().map_or("", |own| own.site.as_str());
    let mut step = Step::new(
        ID,
        format!(
            "Run etcd {VERSION}, the {} of the site {site} in the sites' agreement group",
            group.seat.word()
        ),
        crate::limits::WRITES,
    )
    .reads_nothing()
    .declared("name", at(&config.name))
    .with(SETTINGS, written)
    .downloading(ARCHIVE);
    // The four account files it reads to choose the account's ids and
    // writes its lines into.
    step = account::DATABASES.iter().fold(step, |step, file| {
        step.reads(Place::path(file)).writes(Place::path(file))
    });
    for path in [PATH, sites::SETTINGS] {
        step = step.writes(Place::path(path));
    }
    for service in services(&settings) {
        for place in systemd::written_by(&service) {
            step = step.writes(place);
        }
    }
    // The units' lines in the preset, added to the preset as the steps
    // before it left it (Q-106).
    Ok(vec![systemd::presets::deciding(step)])
}

/// Lay the seat [`steps`] planned into the image.
///
/// # Errors
///
/// [`Error::Unsupported`] for a step the planner does not produce;
/// [`Error::Download`] where the archive or its program is refused;
/// [`Error::Tree`] where a file could not be written.
pub fn run(step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
    let written = step
        .inputs
        .get(SETTINGS)
        .ok_or_else(|| Error::Unsupported {
            module: ID,
            problem: format!("a step with no {SETTINGS} in it, which the planner does not produce"),
        })?;
    let settings = Settings::read(written.as_bytes()).map_err(|error| Error::Unsupported {
        module: ID,
        problem: format!(
            "settings the planner wrote and that do not read: {}",
            atomos_error::said(&error)
        ),
    })?;
    let program = build
        .entry(ARCHIVE.name, &PROGRAM)
        .map_err(|refusal| Error::download(ID, ARCHIVE.name, refusal))?;
    build
        .image
        .write(PATH, &program, 0o755)
        .map_err(|error| Error::tree(ID, format!("laying {PATH} down"), error))?;
    build
        .image
        .write(sites::SETTINGS, written.as_bytes(), 0o644)
        .map_err(|error| Error::tree(ID, "the group's seats", error))?;
    account::install(
        build.image,
        &Account::service(&atomos_config::accounts::SITES_MEMBER),
    )?;
    for service in services(&settings) {
        systemd::install(build.image, ID, &service)?;
    }
    Ok(())
}

/// The units of the seat `settings` tell: the anchor, the start and etcd;
/// and on a member's seat the promotion after it ([`promote`]).
fn services(settings: &Settings) -> Vec<systemd::Service> {
    let mut services = vec![anchor(), start(), member(settings)];
    if voting(settings) {
        services.push(promote());
    }
    services
}

/// Whether `settings` seat the machine as its site's member.
fn voting(settings: &Settings) -> bool {
    settings
        .own()
        .is_some_and(|own| own.seat == sites::Seat::Member)
}

/// What the machine of `group` is told of it: its own name and every seat
/// with its addresses.
fn told(group: &SitesGroup) -> Settings {
    Settings {
        name: group.machine.clone(),
        peers: group
            .seats
            .iter()
            .map(|seated| Peer {
                name: seated.machine.clone(),
                site: seated.site.clone(),
                seat: match seated.seat {
                    Seat::Member => sites::Seat::Member,
                    Seat::Learner => sites::Seat::Learner,
                },
                addresses: seated.addresses.clone(),
            })
            .collect(),
    }
}

/// The anchor's unit: `atomos-node sites-member anchor`, as the member's
/// account, given the TPM in its role ([`TpmRole::SitesAnchor`]) and no
/// network, once a boot before etcd -- after `tpm2.target`, so that a TPM
/// the firmware names is there, and once the member's dataset is mounted,
/// which it writes its record into. Where it refuses -- the state behind
/// its counter -- etcd does not start, and nothing starts it again: a
/// member that lost what it voted on is readmitted, never let back by a
/// retry.
fn anchor() -> systemd::Service {
    let mut service = systemd::Service::declared(
        TpmRole::SitesAnchor.granted(ProgramManifest {
            kind: Kind::Standing,
            restart: Restart::Never,
            user: User::Fixed(MEMBER_ACCOUNT.to_owned()),
            writable: vec![MEMBER_DATA.to_owned()],
            ..ProgramManifest::new(
                ANCHOR_UNIT.trim_end_matches(".service"),
                "Hold the sites' agreement member's state to its TPM counter",
            )
            .program(&atomos_programs::NODE, &["sites-member", "anchor"])
            .reaching(Network::None)
        }),
    )
    .in_layer(atomos_config::layers::Layer::Agent);
    service.mounts = vec![MEMBER_DATA.to_owned()];
    service.after = vec!["tpm2.target".to_owned()];
    service
}

/// The start's unit: `atomos-node sites-member start`, as the member's
/// account, the network reached to ask the group and no TPM -- run anew at
/// every start of etcd's unit, which requires it and starts after it (a
/// oneshot that does not stay active, so that each start of etcd's pulls
/// in its own): it takes the last decision away first, decides how etcd
/// starts -- from its data, founded, or joined as a learner by rule 4's one
/// proposer -- and its timings from the round trip, and lays that whole for
/// etcd's unit ([`sites::START`]) in its runtime directory, which it owns
/// and which outlasts its run. A state the anchor refused never gets here:
/// it requires the anchor and starts after it.
fn start() -> systemd::Service {
    let anchor = ANCHOR_UNIT.to_owned();
    let mut service = systemd::Service::declared(ProgramManifest {
        kind: Kind::Oneshot,
        restart: Restart::Never,
        user: User::Fixed(MEMBER_ACCOUNT.to_owned()),
        directories: Directories {
            runtime: vec![sites::RUNTIME.trim_start_matches("/run/").to_owned()],
            runtime_preserved: Preserved::Yes,
            ..Directories::default()
        },
        // The member's data, whose founding record a start with data takes
        // away; and the seats it is told, which it cannot start without.
        writable: vec![MEMBER_DATA.to_owned()],
        readable: vec![sites::SETTINGS.to_owned()],
        ..ProgramManifest::new(
            START_UNIT.trim_end_matches(".service"),
            "Decide how the sites' agreement member's etcd starts",
        )
        .program(&atomos_programs::NODE, &["sites-member", "start"])
        .reaching(Network::Internet)
    })
    .in_layer(atomos_config::layers::Layer::Agent);
    service.mounts = vec![MEMBER_DATA.to_owned()];
    service.requires = vec![anchor.clone()];
    service.after = vec![
        anchor,
        "network-online.target".to_owned(),
        "nftables.service".to_owned(),
    ];
    service.wants = vec!["network-online.target".to_owned()];
    service
}

/// The promotion's unit, on a member's seat alone: `atomos-node
/// sites-member promote`, as the member's account, its client's
/// certificates and the seats read, the network reached to ask every
/// member what it applied -- run once etcd is ready, at each start of
/// etcd's unit, which wants it: the machine's own member promoted from the
/// learner every member joins as, by rule 4's one proposer, where it is
/// still one. Where the group holds it or etcd refuses it, it asks to be
/// started again ([`PROMOTION`]); a seat the group lists otherwise is said
/// and stays failed. A learner's seat has none: a learner never promotes
/// itself.
fn promote() -> systemd::Service {
    let member = MEMBER_UNIT.to_owned();
    let mut service = systemd::Service::declared(ProgramManifest {
        kind: Kind::Batch,
        restart: Restart::Backing(PROMOTION),
        limits: Limits::throttled(PROMOTE_HELD, PROMOTE_TASKS),
        user: User::Fixed(MEMBER_ACCOUNT.to_owned()),
        readable: vec![sites::RUNTIME.to_owned(), sites::SETTINGS.to_owned()],
        ..ProgramManifest::new(
            PROMOTE_UNIT.trim_end_matches(".service"),
            "Promote the sites' agreement member from the learner it joined as",
        )
        .program(&atomos_programs::NODE, &["sites-member", "promote"])
        .reaching(Network::Internet)
    })
    .in_layer(atomos_config::layers::Layer::Agent);
    service.requires = vec![member.clone()];
    service.after = vec![member];
    service
}

/// The member's unit: etcd itself, its program the image's ([`PATH`]) with
/// its own flags ([`flags`]) and what its start laid for it
/// (`EnvironmentFile=`, [`sites::START`]: without it, it does not start);
/// as the member's account, its data its state directory, the start's
/// directory read-only, the network reached and no TPM. It requires the
/// start and starts after it. Its start ends once etcd says it is ready,
/// which it says once it has joined its group -- so no start of the machine
/// waits for it, as none waits for k3s (Q-623): it is waited for by no
/// target.
fn member(settings: &Settings) -> systemd::Service {
    let argv = flags(settings);
    let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
    let start = START_UNIT.to_owned();
    let mut service = systemd::Service::declared(ProgramManifest {
        kind: Kind::Notify,
        restart: Restart::Recovering(RECOVERY),
        limits: Limits::throttled(MEMBER_HELD, MEMBER_TASKS),
        user: User::Fixed(MEMBER_ACCOUNT.to_owned()),
        directories: Directories {
            state: vec![MEMBER_DATA.trim_start_matches("/var/lib/").to_owned()],
            ..Directories::default()
        },
        start_patience: Some(Patience::ItsReadiness),
        // What its start laid, and its certificates: read, never written.
        readable: vec![sites::RUNTIME.to_owned()],
        environment_file: Some(sites::START.to_owned()),
        ..ProgramManifest::new(
            MEMBER_UNIT.trim_end_matches(".service"),
            "Run etcd, a seat of the sites' agreement group",
        )
        .running(&argv)
        .reaching(Network::Internet)
    })
    .in_layer(atomos_config::layers::Layer::Agent)
    .at_boot(
        Stage::MultiUser,
        "a seat of the sites' agreement group, which the other sites' members reach at any time",
    );
    service.requires = vec![start.clone()];
    service.after = vec![
        start,
        "network-online.target".to_owned(),
        "nftables.service".to_owned(),
    ];
    service.wants = vec!["network-online.target".to_owned()];
    // Each start of a member's etcd pulls its promotion in, which runs once
    // etcd is ready.
    if voting(settings) {
        service.wants.push(PROMOTE_UNIT.to_owned());
    }
    service.waited_for_by_no_target()
}

/// etcd's program and its own flags for the member of `settings`, as its
/// unit starts it: its name, its data, its peer and client addresses -- each of its
/// static addresses, and the loopback, which its own machine asks --,
/// TLS 1.3 on both, a certificate of the sites' authorities asked of every
/// client and peer, and the peers' and the clients' revocation lists
/// ([`TLS`]). How it joins and its timings its start decides and lays
/// for it ([`atomos_node::sites::start::laid`]).
#[must_use]
pub fn flags(settings: &Settings) -> Vec<String> {
    let own = settings.own();
    let peers = own.map_or_else(Vec::new, Peer::peer_urls).join(",");
    let clients = own.map_or_else(Vec::new, Peer::client_urls);
    let mut listening = vec![sites::LOCAL_CLIENT.to_owned()];
    listening.extend(clients.iter().cloned());
    let file = |name: &str| format!("{TLS}/{name}");
    vec![
        PATH.to_owned(),
        format!("--name={}", settings.name),
        format!("--data-dir={MEMBER_ETCD}"),
        format!("--listen-peer-urls={peers}"),
        format!("--initial-advertise-peer-urls={peers}"),
        format!("--listen-client-urls={}", listening.join(",")),
        format!("--advertise-client-urls={}", clients.join(",")),
        format!("--initial-cluster-token={TOKEN}"),
        "--tls-min-version=TLS1.3".to_owned(),
        "--client-cert-auth".to_owned(),
        format!("--trusted-ca-file={}", file("authorities.pem")),
        format!("--cert-file={}", file("member.crt")),
        format!("--key-file={}", file("member.key")),
        "--peer-client-cert-auth".to_owned(),
        format!("--peer-trusted-ca-file={}", file("authorities.pem")),
        format!("--peer-cert-file={}", file("peer.crt")),
        format!("--peer-key-file={}", file("peer.key")),
        format!("--peer-crl-file={}", file("peers.crl")),
        format!("--client-crl-file={}", file("clients.crl")),
    ]
}

#[cfg(test)]
mod tests {
    use atomos_config::project::sitesgroup::{Seat as Seated, Seated as Taken, SitesGroup};
    use atomos_node::sites::{Peer, Seat, Settings};

    use super::{flags, services, told, voting};

    /// Technique: example -- a member and its site's learner. Oracle: the
    /// project's seats, each told as it is.
    #[test]
    fn every_seat_is_told_to_the_member_with_its_addresses() {
        let taken = |machine: &str, seat| Taken {
            machine: machine.to_owned(),
            site: "berlin".to_owned(),
            seat,
            addresses: vec![std::net::IpAddr::from([10, 0, 1, 1])],
        };
        let group = SitesGroup {
            machine: "gw-b".to_owned(),
            seat: Seated::Learner,
            seats: vec![
                taken("gw-a", Seated::Member),
                taken("gw-b", Seated::Learner),
            ],
            laid: true,
        };
        let settings = told(&group);
        assert_eq!(settings.name, "gw-b");
        assert_eq!(
            settings
                .peers
                .iter()
                .map(|peer| (peer.name.as_str(), peer.seat))
                .collect::<Vec<_>>(),
            [("gw-a", Seat::Member), ("gw-b", Seat::Learner)]
        );
        assert_eq!(settings.peers[0].addresses, group.seats[0].addresses);
    }

    /// Technique: example. Oracle: etcd's own flags (etcd v3.7.4
    /// `server/etcdmain/help.go`): every address of the member's own, the
    /// loopback among its client addresses alone, TLS 1.3, both kinds of
    /// certificate asked, and the peers' revocation list.
    #[test]
    fn etcd_listens_on_the_member_s_own_addresses_and_asks_every_peer_s_certificate() {
        let settings = Settings {
            name: "gw-berlin".to_owned(),
            peers: vec![
                Peer {
                    name: "gw-berlin".to_owned(),
                    site: "berlin".to_owned(),
                    seat: Seat::Member,
                    addresses: vec![
                        "10.0.1.1".parse().expect("an address"),
                        "fd00::1".parse().expect("an address"),
                    ],
                },
                Peer {
                    name: "gw-hamburg".to_owned(),
                    site: "hamburg".to_owned(),
                    seat: Seat::Member,
                    addresses: vec!["10.0.2.1".parse().expect("an address")],
                },
            ],
        };
        let flags = flags(&settings);
        assert_eq!(flags[0], "/usr/bin/etcd");
        for wanted in [
            "--name=gw-berlin",
            "--data-dir=/var/lib/atomos-sites-member/etcd",
            "--listen-peer-urls=https://10.0.1.1:2386,https://[fd00::1]:2386",
            "--initial-advertise-peer-urls=https://10.0.1.1:2386,https://[fd00::1]:2386",
            "--listen-client-urls=https://127.0.0.1:2385,https://10.0.1.1:2385,\
             https://[fd00::1]:2385",
            "--advertise-client-urls=https://10.0.1.1:2385,https://[fd00::1]:2385",
            "--tls-min-version=TLS1.3",
            "--client-cert-auth",
            "--peer-client-cert-auth",
            "--peer-crl-file=/run/atomos-sites-member/tls/peers.crl",
        ] {
            assert!(
                flags.iter().any(|flag| flag == wanted),
                "{wanted} in {flags:?}"
            );
        }
        assert!(
            !flags.iter().any(|flag| flag.contains("10.0.2.1")),
            "another member's address"
        );
    }

    /// Technique: decision table -- a member's seat and a learner's.
    /// Oracle: acts-r18's Do 3 and the review of sitesgroup, finding 3: a
    /// member's seat, which joins as a learner, promotes itself once etcd is
    /// ready; a learner never does, which would give its site a second
    /// vote.
    #[test]
    fn a_member_s_seat_promotes_itself_and_a_learner_s_never() {
        let seated = |name: &str| Settings {
            name: name.to_owned(),
            peers: vec![
                Peer {
                    name: "gw-a".to_owned(),
                    site: "berlin".to_owned(),
                    seat: Seat::Member,
                    addresses: vec![std::net::IpAddr::from([10, 0, 1, 1])],
                },
                Peer {
                    name: "gw-b".to_owned(),
                    site: "berlin".to_owned(),
                    seat: Seat::Learner,
                    addresses: vec![std::net::IpAddr::from([10, 0, 1, 2])],
                },
            ],
        };
        assert!(voting(&seated("gw-a")));
        assert_eq!(services(&seated("gw-a")).len(), 4);
        assert!(!voting(&seated("gw-b")));
        assert_eq!(services(&seated("gw-b")).len(), 3);
    }
}
