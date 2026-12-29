// SPDX-License-Identifier: Apache-2.0

//! How each program of atomos asks over HTTPS, written once: its
//! [`Policy`], one constant a program, and every one of them in [`ALL`].
//!
//! A policy states what every request of its program is held to: the time
//! the whole of a request is given (a deadline, never none), the times of
//! its steps where a program gives them, HTTPS unless a reason for plain
//! HTTP is stated ([`Scheme`]), how many redirects are followed, which
//! hosts it reaches ([`Reach`]), over which addresses, and whether a
//! connection is kept for the next request. Its user agent is the
//! system's one ([`crate::USER_AGENT`]) unless a request states its own,
//! and an answer's status is always the caller's to read: no policy turns
//! a status into a failure. The body of an answer is read within the
//! [`crate::Bound`] each request states.
//!
//! No crate but this one makes a policy: [`Policy`]'s constructor is this
//! module's, and the two derivations of one, [`Policy::plain`] and
//! [`Policy::within`], are refused by the owners table (`ci/owners.tsv`,
//! Clippy's `disallowed-methods`) everywhere but here and in the tests it
//! grants -- so that [`ALL`] is every policy a program asks by, the
//! register of what atomos's own code asks, which the threat protection
//! never refuses (decision 0089, roadmap M5.53) and a test holds each
//! policy's statements to. A program's tests take its policy as it is, or
//! as a derivation makes it for the test's harness, each saying why.

use std::time::Duration;

/// What atomos itself fetches by a policy, where its servers are atomos's
/// need rather than a person's choice: the need the registry of servers
/// atomos approves is kept by (`atomos_cryptography::approved::Need`),
/// named here by this driver's own word, since it links no OpenSSL
/// (decision 0405) -- atomos-https, which makes the TLS, takes each to
/// that registry's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Need {
    /// A build's fetches: the sources its recipes pin, the images and
    /// downloads it names.
    Build,
    /// The threat feeds of atomos-feeds' catalogue.
    Feeds,
}

/// How a program asks over HTTPS: see the [module](self).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Policy {
    program: &'static str,
    asks: &'static str,
    deadline: Duration,
    steps: Steps,
    scheme: Scheme,
    redirects: u32,
    reach: Reach,
    family: Family,
    idle: Idle,
    lookups: Lookups,
    need: Option<Need>,
    passed: Passed,
}

/// The times the steps of a request are given, each where a program gives
/// one: within the request's whole deadline, which bounds every step that
/// has none.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Steps {
    /// Looking the host's name up.
    pub resolve: Option<Duration>,
    /// Connecting, TLS's handshake included.
    pub connect: Option<Duration>,
    /// Sending the request's head.
    pub send: Option<Duration>,
    /// Sending the request's body.
    pub send_body: Option<Duration>,
    /// Waiting for the answer's head.
    pub answer: Option<Duration>,
}

impl Steps {
    /// No step given a time of its own.
    pub const NONE: Self = Self {
        resolve: None,
        connect: None,
        send: None,
        send_body: None,
        answer: None,
    };

    /// The steps up to the answer's head together: the sum of those given a
    /// time, for a request that states its own steps.
    #[must_use]
    pub fn total(&self) -> Duration {
        [
            self.resolve,
            self.connect,
            self.send,
            self.send_body,
            self.answer,
        ]
        .into_iter()
        .flatten()
        .sum()
    }
}

/// Over which scheme a program asks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scheme {
    /// HTTPS alone: a plain address, or a redirect to one, is refused
    /// before anything is sent ([`crate::Failure::Insecure`]).
    Https,
    /// Plain HTTP too, for the reason it holds: what makes it safe there.
    Plain(&'static str),
}

/// Which hosts a program's requests reach.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reach {
    /// The hosts its own code names, and those its client is handed from
    /// the configuration ([`crate::Client::reaching`]); a request
    /// addressed to any other is refused before anything is sent
    /// ([`crate::Failure::Unreached`]), and so is every hop a redirect
    /// leads to another, before its host is looked up
    /// ([`crate::Failure::RedirectedOutside`]).
    Named(&'static [&'static str]),
    /// Any host, for the reason it holds: who names them, and what holds
    /// them.
    Any(&'static str),
}

/// Over which addresses a program connects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    /// Any the host's name gives.
    Any,
    /// IPv4 alone: the program runs on an image whose IPv6 is off.
    V4,
}

/// Whether a connection is kept for the program's next request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Idle {
    /// Kept, as many as the library under the client keeps.
    Kept,
    /// None: each is closed once its answer is read, for the reason held.
    Closed(&'static str),
}

/// Where the threat protection never refuses the hosts a policy names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Passed {
    /// On every machine whose resolver it guards: the program may run on
    /// any of them.
    Everywhere,
    /// Only where the program's unit runs, which its module says, for the
    /// reason held: a host passed where nothing asks it would keep a list
    /// from refusing it for no gain.
    WithItsUnit(&'static str),
}

/// How often a host's name is looked up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lookups {
    /// At every connection, as the machine's resolver says it now.
    Each,
    /// Once a host for as long as the client lasts, for the reason held.
    Remembered(&'static str),
}

impl Policy {
    /// A policy of `program`, whose requests ask for `asks`, each within
    /// `deadline` in all: over HTTPS, following no redirect, reaching the
    /// hosts its client is handed alone, over any address, its connections
    /// kept, each host looked up at each connection -- until the methods
    /// below say otherwise.
    const fn new(program: &'static str, asks: &'static str, deadline: Duration) -> Self {
        Self {
            program,
            asks,
            deadline,
            steps: Steps::NONE,
            scheme: Scheme::Https,
            redirects: 0,
            reach: Reach::Named(&[]),
            family: Family::Any,
            idle: Idle::Kept,
            lookups: Lookups::Each,
            need: None,
            passed: Passed::Everywhere,
        }
    }

    const fn steps(mut self, steps: Steps) -> Self {
        self.steps = steps;
        self
    }

    const fn following(mut self, redirects: u32) -> Self {
        self.redirects = redirects;
        self
    }

    const fn reaching(mut self, reach: Reach) -> Self {
        self.reach = reach;
        self
    }

    const fn over_ipv4(mut self) -> Self {
        self.family = Family::V4;
        self
    }

    const fn closing(mut self, why: &'static str) -> Self {
        self.idle = Idle::Closed(why);
        self
    }

    const fn remembering(mut self, why: &'static str) -> Self {
        self.lookups = Lookups::Remembered(why);
        self
    }

    const fn needed_for(mut self, need: Need) -> Self {
        self.need = Some(need);
        self
    }

    const fn passed_with_its_unit(mut self, why: &'static str) -> Self {
        self.passed = Passed::WithItsUnit(why);
        self
    }

    /// This policy over plain HTTP too, for `why`: what makes it safe where
    /// it is asked -- a test's server on the loopback, a mirror whose files
    /// are held to their digests.
    #[must_use]
    pub const fn plain(mut self, why: &'static str) -> Self {
        self.scheme = Scheme::Plain(why);
        self
    }

    /// This policy with `deadline` for the whole of each request: a test's
    /// harness, whose bound a loaded machine needs.
    #[must_use]
    pub const fn within(mut self, deadline: Duration) -> Self {
        self.deadline = deadline;
        self
    }

    /// What atomos itself fetches by it, where its servers are atomos's
    /// need rather than a person's choice: its client asks each server
    /// atomos approves for that need as approved, no exception declared
    /// (atomos-https's TLS, by `atomos_cryptography::tls::Client::machine_for`)
    /// -- and, for a
    /// build's fetches, tells a server refused for what it offered where
    /// the machine that builds declares an exception, never the project
    /// built.
    #[must_use]
    pub const fn need(&self) -> Option<Need> {
        self.need
    }

    /// The program whose policy it is.
    #[must_use]
    pub const fn program(&self) -> &'static str {
        self.program
    }

    /// What its requests ask for, as a person reads it.
    #[must_use]
    pub const fn asks(&self) -> &'static str {
        self.asks
    }

    /// The time the whole of a request is given, its answer's body
    /// included.
    #[must_use]
    pub const fn deadline(&self) -> Duration {
        self.deadline
    }

    /// The times of its steps.
    #[must_use]
    pub const fn step_times(&self) -> Steps {
        self.steps
    }

    /// Over which scheme it asks.
    #[must_use]
    pub const fn scheme(&self) -> Scheme {
        self.scheme
    }

    /// How many redirects it follows: an answer redirected more often is
    /// [`crate::Failure::Redirects`]; with none, a redirect is an answer
    /// like any other.
    #[must_use]
    pub const fn redirects(&self) -> u32 {
        self.redirects
    }

    /// Which hosts it reaches.
    #[must_use]
    pub const fn reach(&self) -> Reach {
        self.reach
    }

    /// Over which addresses it connects.
    #[must_use]
    pub const fn family(&self) -> Family {
        self.family
    }

    /// Whether it keeps a connection for its next request.
    #[must_use]
    pub const fn idle(&self) -> Idle {
        self.idle
    }

    /// How often it looks a host's name up.
    #[must_use]
    pub const fn lookups(&self) -> Lookups {
        self.lookups
    }

    /// Where the threat protection never refuses the hosts it names.
    #[must_use]
    pub const fn passed(&self) -> Passed {
        self.passed
    }
}

/// How many redirects the clients that follow them follow: as many as
/// the library under the client followed before a policy said so, kept
/// for the programs that asked for no other number.
const FOLLOWED: u32 = 10;

/// `atomos-dyndns`: the machine's public address asked of the service the
/// project names, and the name pointed at it by the provider it names --
/// both the configuration's, over HTTPS alone: a provider that redirects
/// to plain HTTP would be handed the account's password in the clear. Its
/// hosts are the configuration's alone, none atomos names: a redirect is
/// followed to a host the configuration names, and to no other.
pub const DYNDNS: Policy = Policy::new(
    "atomos-dyndns",
    "the machine's public address, and its name pointed at it",
    Duration::from_secs(30),
)
.following(FOLLOWED);

/// `atomos-exchange-rates`: the European Central Bank's reference rates
/// (decision 0369), IPv4 alone, no redirect, and no connection kept for
/// the next fetch, as the forecasts' (decision 0206).
pub const EXCHANGE_RATES: Policy = Policy::new(
    "atomos-exchange-rates",
    "the European Central Bank's reference rates",
    Duration::from_secs(30),
)
.reaching(Reach::Named(&["www.ecb.europa.eu"]))
.over_ipv4()
.closing(PRIVATE);

/// Why a desktop's fetches keep no connection: a connection left warm by
/// one person's request would answer another person's sooner, and so tell
/// that someone asked a moment before (decision 0206, as amended on
/// 2026-12-22); keeping none costs nothing measurable (measurement 0190).
const PRIVATE: &str = "a connection kept warm would tell the next request that someone asked a \
                       moment before (decision 0206)";

/// `atomos-feeds`: the threat feeds the project takes and its
/// organisation's collection, IPv4 alone: connecting in 30 seconds, the
/// answer's head in 60, all of it in five minutes. Its hosts are the
/// configuration's choice among the catalogue's feeds and its collection's
/// URL, which the threat protection derives and never refuses itself.
pub const FEEDS: Policy = Policy::new(
    "atomos-feeds",
    "the threat feeds the project takes, and its organisation's collection",
    Duration::from_secs(300),
)
.steps(Steps {
    connect: Some(Duration::from_secs(30)),
    answer: Some(Duration::from_secs(60)),
    ..Steps::NONE
})
.following(FOLLOWED)
.reaching(Reach::Any(
    "the feeds of atomos-feeds' catalogue the project takes and its organisation's collection: \
     the configuration names them, and the threat protection derives each host and never \
     refuses it (atomos_config::threats::fetched)",
))
.over_ipv4()
.needed_for(Need::Feeds);

/// `atomos-feeds data`: a program's lists between its versions -- the
/// browser's filter lists and lists of dangerous sites (decision 0428) --
/// of their publishers, on a project's router and on a machine without
/// one: IPv4 alone, connecting in 30 seconds, the answer's head in 60, all
/// of it in five minutes, no redirect. Its hosts are those of the lists
/// atomos-feeds' catalogue takes (`atomos_feeds::data::catalogue`), which
/// its tests hold to this list; the threat protection passes them only
/// where the browser's unit runs.
pub const PROGRAM_DATA: Policy = Policy::new(
    "atomos-feeds",
    "a program's lists between its versions, of their publishers",
    Duration::from_secs(300),
)
.steps(Steps {
    connect: Some(Duration::from_secs(30)),
    answer: Some(Duration::from_secs(60)),
    ..Steps::NONE
})
.reaching(Reach::Named(&[
    "ublockorigin.github.io",
    "easylist.to",
    "secure.fanboy.co.nz",
    "filters.adtidy.org",
]))
.over_ipv4()
.passed_with_its_unit(
    "the browser's lists are fetched only where the browser's unit runs, which its module \
     (05-webmodule) says, and passes these hosts there (decision 0428)",
);

/// `atomos-feeds data` behind a project's router: a program's lists of the
/// router that serves them to the project's machines (decision 0428), the
/// router's address handed from the machine's unit alone -- no publisher's
/// host is one it reaches. IPv4 alone, connecting in ten seconds, all of it
/// in five minutes, no redirect.
pub const ROUTED_DATA: Policy = Policy::new(
    "atomos-feeds",
    "a program's lists between its versions, of the project's router",
    Duration::from_secs(300),
)
.steps(Steps {
    connect: Some(Duration::from_secs(10)),
    ..Steps::NONE
})
.over_ipv4();

/// `atomos-forecasts`: MET Norway's forecasts (decision 0206), IPv4 alone,
/// no redirect, no connection kept, each fetch within ten seconds.
pub const FORECASTS: Policy = Policy::new(
    "atomos-forecasts",
    "MET Norway's forecasts",
    Duration::from_secs(10),
)
.reaching(Reach::Named(&["api.met.no"]))
.over_ipv4()
.closing(PRIVATE);

/// `atomos-location`: a position looked up of the service the project
/// chose (decision 0201), its address the configuration's, within ten
/// seconds: a redirect is followed to that host, and to no other.
pub const LOCATION: Policy = Policy::new(
    "atomos-location",
    "a position, of the lookup service the project chose",
    Duration::from_secs(10),
)
.following(FOLLOWED);

/// `atomos-node`'s shipping: a machine's records sent to the receivers the
/// project names, presenting the machine's certificate (decision 0122):
/// connecting in ten seconds, all of it in a minute, no redirect.
pub const NODE: Policy = Policy::new(
    "atomos-node",
    "the receivers the project names, sent a machine's records",
    Duration::from_secs(60),
)
.steps(Steps {
    connect: Some(Duration::from_secs(10)),
    ..Steps::NONE
});

/// `atomos-node`'s cluster: whether a member's API server answers, over
/// TLS its servers' authority alone certifies, within three seconds.
pub const CLUSTER: Policy = Policy::new(
    "atomos-node",
    "the API server of a member of the machine's cluster",
    Duration::from_secs(3),
);

/// `atomos-etcd`'s, the one reader of a cluster's etcd, which the updater
/// asks before a server of a cluster restarts and once it is back, and the
/// test daemon before a claim or a breaker takes a voter (decision 0148,
/// amended 2026-12-26; roadmap M5.244): this server's own member, its
/// members, its metrics, a lease and a transaction asked over TLS the
/// cluster's own authority alone certifies, showing etcd's client
/// certificate -- a connection taken in three seconds, as `atomos-node`
/// gives a member's API server, a member stopped where it is answering
/// nothing, and a question answered whole in ten, from what etcd holds; no
/// redirect.
pub const QUORUM: Policy = Policy::new(
    "atomos-etcd",
    "this server's member of its cluster's etcd: its members, its metrics, a lease and a transaction",
    Duration::from_secs(10),
)
.steps(Steps {
    connect: Some(Duration::from_secs(3)),
    ..Steps::NONE
});

/// `atomos-testd`'s prober: a page of the machine under test asked again
/// by the one client beside curl, at the address curl is handed -- over
/// plain HTTP where the page is plain -- so that the client's reading of an
/// answer is held to curl's of a server outside atomos, Debian's nginx in
/// the QEMU project `applied` (decision 0405); in the time its claim gives
/// it, and no redirect.
#[expect(
    clippy::disallowed_methods,
    reason = "the register's own policy over plain HTTP: a page of the machine under test, read beside curl (CONTRIBUTING.md §5d rule 38)"
)]
pub const PAGES: Policy = Policy::new(
    "atomos-testd",
    "a page of the machine under test, beside curl",
    Duration::from_secs(30),
)
.plain("a page the machine under test serves over plain HTTP, read beside curl's reading of it");

/// `atomos-testd` on a machine a project's test has ask another machine (a test's
/// `http` with `by`): the page the test names, at the host its URL names,
/// as the machine's resolver answers it, over HTTPS alone and trusting the
/// machine's store -- a test image's world among it (M1.7) -- following no
/// redirect, since its first answer is the one the test holds; each request
/// within the seconds its test gives it, which this deadline, the test's
/// default, stands for.
pub const ASKED_PAGES: Policy = Policy::new(
    "atomos-testd",
    "a page a project's test has one machine ask of another",
    Duration::from_secs(10),
);

/// The times a registry and an archive are given for each step: its name
/// looked up in 20 seconds (a resolver that loses a question is waited
/// out by the C library for five before it asks again), connected and the
/// request sent in 10 each, the answer's head in 30.
const REGISTRY_STEPS: Steps = Steps {
    resolve: Some(Duration::from_secs(20)),
    connect: Some(Duration::from_secs(10)),
    send: Some(Duration::from_secs(10)),
    send_body: None,
    answer: Some(Duration::from_secs(30)),
};

/// Why a registry's and an archive's names are looked up once: a build
/// lasts minutes, and a resolver that loses a question stalled a build
/// five seconds at every third package (measured on a build machine).
const BUILD_LOOKUPS: &str = "a resolver that loses a question stalled a build five seconds at \
                             every third package; a build lasts minutes";

/// Who names the hosts a registry's and an archive's client reach: the
/// project and its recipes, and the registries and mirrors themselves --
/// a token service, a redirect -- whatever comes held to its digest.
const BUILD_HOSTS: &str = "the registries, archives and downloads the project and its recipes \
                           name, and the token services and mirrors they name in turn; what \
                           they answer is held to its digest";

/// `atomos-oci`'s registry client: images and their manifests, HTTPS
/// alone -- a redirect and the address a registry names for its tokens
/// included, since a token sent in the clear is a token anybody on the way
/// may use -- each step bounded, and the whole of a request within two
/// minutes, which a blob's request raises by its size.
pub const REGISTRY: Policy = Policy::new(
    "atomos build",
    "an image's manifests and blobs, of the registries the project names",
    Duration::from_secs(120),
)
.steps(REGISTRY_STEPS)
.following(FOLLOWED)
.reaching(Reach::Any(BUILD_HOSTS))
.remembering(BUILD_LOOKUPS)
.needed_for(Need::Build);

/// `atomos-oci`'s archive fetcher: Debian's archive, the downloads a
/// recipe pins, and the files an application's lock pins at its registry
/// (npm's, Cargo's and Go's, `atomos_engine::ecosystem`), five redirects at
/// most, each step bounded as a registry's; a request's whole raised by the
/// size of what it fetches.
pub const ARCHIVE: Policy = Policy::new(
    "atomos build",
    "Debian's archive, the downloads the project's recipes pin, and the files a lock of an \
     application pins at its registry (npm's, Cargo's and Go's)",
    Duration::from_secs(120),
)
.steps(REGISTRY_STEPS)
.following(5)
.reaching(Reach::Any(BUILD_HOSTS))
.remembering(BUILD_LOOKUPS)
.needed_for(Need::Build);

/// [`ARCHIVE`] at a mirror the project names over plain HTTP, redirects to
/// plain HTTP followed too.
#[expect(
    clippy::disallowed_methods,
    reason = "the register's own policy over plain HTTP, the archive's at a mirror (CONTRIBUTING.md §5d rule 38)"
)]
pub const PLAIN_MIRROR: Policy = ARCHIVE.plain(
    "a mirror the project names over plain HTTP, as apt asks one: every file it serves is held \
     to a digest, or to the signature its reader checks",
);

/// `atomos scan`: the software-advisory step's feeds -- Debian's security
/// tracker, NVD, OSV, CISA's catalogue, FIRST's scores and Google's
/// listing of Chromium's releases -- connecting in 30
/// seconds, a feed arrived in fifteen minutes: NVD's largest year is tens
/// of megabytes compressed, the tracker's export a hundred unpacked.
pub const SCAN: Policy = Policy::new(
    "atomos scan",
    "the software-advisory step's feeds",
    Duration::from_mins(15),
)
.steps(Steps {
    connect: Some(Duration::from_secs(30)),
    ..Steps::NONE
})
.following(FOLLOWED)
.reaching(Reach::Named(SCAN_HOSTS));

/// Where the software-advisory step's feeds are published, and every host their
/// redirects lead to: a hop to any other is refused. Probed from a build
/// machine on 2026-12-25 (20:04 UTC), each address the scan asks followed
/// as the client follows it, by a ranged `GET`: the tracker's export, OSV's
/// Debian archive, NVD's feeds of 2002 and 2026 and a `.meta`, and CISA's
/// catalogue answer at their own address, with no redirect; FIRST's
/// `epss_scores-current.csv.gz` is redirected once, to the day's file on
/// its own host. No feed leads to a host of its own beyond these. Google's
/// release dashboard, probed from this workstation on 2026-12-28 (01:10
/// UTC), answers its listing of Chromium's releases at its own address,
/// over TLS 1.3, with no redirect.
const SCAN_HOSTS: &[&str] = &[
    "chromiumdash.appspot.com",
    "security-tracker.debian.org",
    "nvd.nist.gov",
    "osv-vulnerabilities.storage.googleapis.com",
    "epss.empiricalsecurity.com",
    "www.cisa.gov",
];

/// `cargo xtask`, the CI's driver: Rust's releases and their signed
/// manifests, which its toolchain snapshot believes; crates.io's index and
/// downloads and the repositories adopted code follows, which its watch
/// reads; and the sources of the lists of compromised passwords, which its
/// mechanism stage builds the lists from again -- HTTPS alone, a redirect
/// to plain HTTP refused before it is followed, each step bounded as a
/// registry's, and the whole of each request given by the fetch that
/// makes it.
pub const DRIVER: Policy = Policy::new(
    "cargo xtask",
    "Rust's releases, crates.io's index and downloads, the repositories adopted code follows, \
     and the sources of the lists of compromised passwords",
    Duration::from_mins(10),
)
.steps(REGISTRY_STEPS)
.following(FOLLOWED)
.reaching(Reach::Any(
    "the addresses the repository names -- Rust's distribution servers, crates.io, the \
     repositories its manifests and ci/adopted declare, the sources the password policy's \
     record pins -- and the hosts they redirect to; what comes is held to a signature or a \
     digest, or read by a person",
));

/// `cargo xtask bench`'s archive: Debian's archive as the bench found it,
/// each file fetched once and kept for the rest of the bench, over plain
/// HTTP as every build asks it, no redirect followed, a file of the pool
/// arrived within half an hour.
#[expect(
    clippy::disallowed_methods,
    reason = "the register's own policy over plain HTTP, the bench's copy of Debian's archive (CONTRIBUTING.md §5d rule 38)"
)]
pub const BENCH_ARCHIVE: Policy = Policy::new(
    "cargo xtask bench",
    "Debian's archive, kept as the bench found it",
    Duration::from_mins(30),
)
.steps(REGISTRY_STEPS)
.reaching(Reach::Named(&["deb.debian.org"]))
.plain(
    "Debian's archive over plain HTTP, as every build asks it: every byte is held to the signed \
     index by the atomos that asked",
);

/// Who names a device's host, and what holds it.
const DEVICE: &str = "a device of the local network, by the address it announces, taken by the \
                      key confirmed for it";

/// A device's times: its document asked and answered in 30 seconds a step,
/// a print job's document sent in ten minutes; a request that waits for
/// more -- a page being scanned -- states its own steps.
const DEVICE_STEPS: Steps = Steps {
    resolve: None,
    connect: Some(Duration::from_secs(30)),
    send: Some(Duration::from_secs(30)),
    send_body: Some(Duration::from_mins(10)),
    answer: Some(Duration::from_secs(30)),
};

/// Why a device's client keeps no connection: none is kept idle to be
/// probed while nothing is asked of the device (decision 0224, amended
/// 2026-12-23); a handshake on the local network is the price of each
/// request.
const DEVICE_IDLE: &str = "no connection lies idle to be probed while nothing is asked of the \
                           device (decision 0224)";

/// `atomos-printd`: a printer of the local network asked over IPP
/// (decision 0224), taken by its key.
pub const PRINTER: Policy = Policy::new(
    "atomos-printd",
    "a printer of the local network, over IPP",
    DEVICE_STEPS_WHOLE,
)
.steps(DEVICE_STEPS)
.reaching(Reach::Any(DEVICE))
.closing(DEVICE_IDLE);

/// `atomos-scand`: a scanner of the local network asked over eSCL
/// (decision 0224), taken by its key.
pub const SCANNER: Policy = Policy::new(
    "atomos-scand",
    "a scanner of the local network, over eSCL",
    DEVICE_STEPS_WHOLE,
)
.steps(DEVICE_STEPS)
.reaching(Reach::Any(DEVICE))
.closing(DEVICE_IDLE);

/// The whole of a device's request: its steps together -- 30 seconds to
/// connect, to send and to be answered, ten minutes for a document sent --
/// and 30 seconds more for the answer's body.
const DEVICE_STEPS_WHOLE: Duration = Duration::from_mins(12);

/// `atomos-scand`: a scanner attached by USB, asked over its interfaces of
/// IPP over USB (decision 0305) -- `http://localhost` its one address,
/// which the links carry and nothing on the way reads.
#[expect(
    clippy::disallowed_methods,
    reason = "the register's own policy over plain HTTP: a device's links carry nothing over a network (CONTRIBUTING.md §5d rule 38)"
)]
pub const LINKED_SCANNER: Policy = Policy::new(
    "atomos-scand",
    "a scanner attached by USB, over its interfaces of IPP over USB",
    DEVICE_STEPS_WHOLE,
)
.steps(DEVICE_STEPS)
.plain("the links of a device attached by USB, which carry nothing over a network (decision 0305)")
.reaching(Reach::Named(&["localhost"]))
.closing(DEVICE_IDLE);

/// Every policy there is: the register of what atomos's own code asks
/// over HTTPS.
pub const ALL: &[Policy] = &[
    DYNDNS,
    EXCHANGE_RATES,
    FEEDS,
    PROGRAM_DATA,
    ROUTED_DATA,
    FORECASTS,
    LOCATION,
    NODE,
    CLUSTER,
    QUORUM,
    PAGES,
    ASKED_PAGES,
    REGISTRY,
    ARCHIVE,
    PLAIN_MIRROR,
    SCAN,
    DRIVER,
    BENCH_ARCHIVE,
    PRINTER,
    SCANNER,
    LINKED_SCANNER,
];

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use atomos_testkit::timeout::Timeout;

    use super::{ALL, Family, Idle, Lookups, Need, Passed, Policy, Reach, Scheme, Steps};

    /// The register states what each policy holds its program to, and
    /// what it states is whole: a deadline that is no zero, each step's
    /// time within it, a reason beside every exception -- plain HTTP, any
    /// host, no connection kept, a lookup remembered -- and every host its
    /// code names a host's name alone, once. Technique: the whole of the
    /// table (every policy there is, by construction). Oracle:
    /// specification -- the module's statements of a policy.
    #[test]
    fn every_policy_states_its_deadline_its_hosts_and_a_reason_for_each_exception() {
        for policy in ALL {
            let program = policy.program();
            assert!(
                !program.is_empty() && !policy.asks().is_empty(),
                "{policy:?}"
            );
            assert!(policy.deadline() > Duration::ZERO, "{program}");
            let steps = policy.step_times();
            for step in [
                steps.resolve,
                steps.connect,
                steps.send,
                steps.send_body,
                steps.answer,
            ]
            .into_iter()
            .flatten()
            {
                assert!(
                    step > Duration::ZERO && step <= policy.deadline(),
                    "{program}: a step of {step:?} beside a deadline of {:?}",
                    policy.deadline()
                );
            }
            let reasons = [
                match policy.scheme() {
                    Scheme::Plain(why) => Some(why),
                    Scheme::Https => None,
                },
                match policy.reach() {
                    Reach::Any(why) => Some(why),
                    Reach::Named(_) => None,
                },
                match policy.idle() {
                    Idle::Closed(why) => Some(why),
                    Idle::Kept => None,
                },
                match policy.lookups() {
                    Lookups::Remembered(why) => Some(why),
                    Lookups::Each => None,
                },
                match policy.passed() {
                    Passed::WithItsUnit(why) => Some(why),
                    Passed::Everywhere => None,
                },
            ];
            for why in reasons.into_iter().flatten() {
                assert!(why.len() > 20, "{program}: {why:?} is no reason");
            }
            if let Reach::Named(hosts) = policy.reach() {
                for (at, host) in hosts.iter().enumerate() {
                    assert!(
                        !host.is_empty()
                            && host.bytes().all(|byte| {
                                byte.is_ascii_lowercase()
                                    || byte.is_ascii_digit()
                                    || byte == b'.'
                                    || byte == b'-'
                            }),
                        "{program}: {host:?} is no host's name"
                    );
                    assert!(!hosts[..at].contains(host), "{program}: {host} twice");
                }
            }
        }
    }

    /// A policy is what its statements build: each states one thing and
    /// leaves the rest as a new policy has it -- over HTTPS, following no
    /// redirect, reaching the hosts handed alone, over any address, its
    /// connections kept, each host looked up, its hosts passed everywhere,
    /// and no build's. Built here at run time, as the register builds its
    /// constants at compile time. Technique: one
    /// policy of no statement, one of every statement. Oracle: the module's
    /// statements of a new policy, read back by its accessors.
    #[test]
    fn a_policy_is_what_its_statements_build() {
        let deadline = Timeout::Answer.duration();
        let new = Policy::new("a program", "what it asks for", deadline);
        assert_eq!(
            (new.program(), new.asks(), new.deadline(), new.step_times()),
            ("a program", "what it asks for", deadline, Steps::NONE)
        );
        assert_eq!(
            (new.scheme(), new.redirects(), new.reach(), new.family()),
            (Scheme::Https, 0, Reach::Named(&[]), Family::Any)
        );
        assert_eq!(
            (new.idle(), new.lookups(), new.passed()),
            (Idle::Kept, Lookups::Each, Passed::Everywhere)
        );
        assert_eq!(new.need(), None);
        let steps = Steps {
            connect: Some(deadline),
            ..Steps::NONE
        };
        let stated = new
            .steps(steps)
            .following(3)
            .reaching(Reach::Named(&["host.test"]))
            .over_ipv4()
            .closing("no connection kept, for a reason of the test's")
            .remembering("each host looked up once, for a reason of the test's")
            .needed_for(Need::Feeds)
            .passed_with_its_unit("passed where its unit runs, for a reason of the test's");
        assert_eq!(stated.need(), Some(Need::Feeds));
        assert_eq!(
            (stated.step_times(), stated.redirects(), stated.reach()),
            (steps, 3, Reach::Named(&["host.test"]))
        );
        assert_eq!(
            (stated.family(), stated.idle(), stated.lookups()),
            (
                Family::V4,
                Idle::Closed("no connection kept, for a reason of the test's"),
                Lookups::Remembered("each host looked up once, for a reason of the test's")
            )
        );
        assert_eq!(
            (stated.program(), stated.deadline(), stated.scheme()),
            ("a program", deadline, Scheme::Https)
        );
        assert_eq!(
            stated.passed(),
            Passed::WithItsUnit("passed where its unit runs, for a reason of the test's")
        );
    }

    /// Every program asks over HTTPS but the one whose links carry nothing
    /// over a network, the test daemon's prober reading a page beside curl,
    /// the archive fetcher at a mirror the project names over plain HTTP,
    /// otherwise the archive's policy, and the bench's copy of Debian's
    /// archive, which asks it as a build does; the CI's driver follows a
    /// redirect as a registry does and the bench's archive none; the
    /// device's clients keep no
    /// connection, as the desktop's fetchers of decision 0206 keep none;
    /// the images whose IPv6 is off ask over IPv4. The oracle is each decision's word, read off
    /// the table. Technique: decision table (program by statement).
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test of the register's plain mirror, derived from the archive's policy (CONTRIBUTING.md §5d rule 38)"
    )]
    fn the_exceptions_of_the_register_are_the_decided_ones() {
        let plain: Vec<&Policy> = ALL
            .iter()
            .filter(|policy| matches!(policy.scheme(), Scheme::Plain(_)))
            .collect();
        assert_eq!(
            plain,
            [
                &super::PAGES,
                &super::PLAIN_MIRROR,
                &super::BENCH_ARCHIVE,
                &super::LINKED_SCANNER
            ]
        );
        assert_eq!(
            (super::DRIVER.redirects(), super::BENCH_ARCHIVE.redirects()),
            (super::FOLLOWED, 0)
        );
        assert_eq!(
            super::BENCH_ARCHIVE.reach(),
            Reach::Named(&["deb.debian.org"])
        );
        let with_their_units: Vec<&Policy> = ALL
            .iter()
            .filter(|policy| matches!(policy.passed(), Passed::WithItsUnit(_)))
            .collect();
        assert_eq!(with_their_units, [&super::PROGRAM_DATA]);
        assert_eq!(
            super::PLAIN_MIRROR,
            super::ARCHIVE.plain(match super::PLAIN_MIRROR.scheme() {
                Scheme::Plain(why) => why,
                Scheme::Https => "",
            })
        );
        for closed in [
            super::FORECASTS,
            super::EXCHANGE_RATES,
            super::PRINTER,
            super::SCANNER,
            super::LINKED_SCANNER,
        ] {
            assert!(matches!(closed.idle(), Idle::Closed(_)), "{closed:?}");
        }
        for v4 in [super::FEEDS, super::FORECASTS, super::EXCHANGE_RATES] {
            assert_eq!(v4.family(), Family::V4, "{v4:?}");
        }
        assert_eq!(super::FORECASTS.redirects(), 0);
        assert_eq!(super::NODE.redirects(), 0);
        // A page a machine asks another for, held to its first answer, as
        // a test's `http` asked by a machine names it: over HTTPS alone,
        // the host its client is handed and no other.
        assert_eq!(
            (
                super::ASKED_PAGES.scheme(),
                super::ASKED_PAGES.redirects(),
                super::ASKED_PAGES.reach()
            ),
            (Scheme::Https, 0, Reach::Named(&[]))
        );
        assert_eq!(super::ARCHIVE.redirects(), 5);
    }

    /// A policy made for a test or the plain mirror changes what it says
    /// it changes, and nothing else; the steps' total is the sum of those
    /// given a time. Technique: partition (each derivation, steps none and
    /// some).
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test of the derivations of a policy a test's harness makes (CONTRIBUTING.md §5d rule 38)"
    )]
    fn a_derived_policy_changes_what_it_says_and_nothing_else() {
        let plain = super::FORECASTS.plain("a test's server on the loopback");
        assert_eq!(
            plain.scheme(),
            Scheme::Plain("a test's server on the loopback")
        );
        assert_eq!(
            Policy {
                scheme: Scheme::Https,
                ..plain
            },
            super::FORECASTS
        );
        let deadline = Timeout::Answer.duration();
        let within = super::FORECASTS.within(deadline);
        assert_eq!(within.deadline(), deadline);
        assert_eq!(
            Policy {
                deadline: super::FORECASTS.deadline(),
                ..within
            },
            super::FORECASTS
        );
        assert_eq!(Steps::NONE.total(), Duration::ZERO);
        let steps = super::REGISTRY.step_times();
        assert!(steps.resolve.is_some() && steps.send_body.is_none());
        assert_eq!(
            steps.total(),
            [
                steps.resolve,
                steps.connect,
                steps.send,
                steps.send_body,
                steps.answer
            ]
            .into_iter()
            .flatten()
            .sum::<Duration>()
        );
    }
}
