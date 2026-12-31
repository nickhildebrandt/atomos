// SPDX-License-Identifier: Apache-2.0

//! The files modules download from publishers that sign nothing, pinned in
//! the project's lock list (`atomos_engine::download`): resolved against a
//! publisher on the loopback (`atomos_testkit::published`) -- the pin taken
//! as the lock list names it, the file fetched where it names none, a month
//! back where this month's is not posted, bounded, kept and pinned; refused
//! to a build held to the lock list; fetched afresh by a raise -- keyed into
//! its step, and given to the step as it runs, held to its pin. Nothing
//! reaches the internet.

mod common;

use std::collections::BTreeMap;
use std::io::{Read as _, Write as _};
use std::time::SystemTime;

use atomos_cryptography::tls::revocation::{Checked, Unchecked};
use atomos_cryptography::tls::{Client, Uninterrupted};
use atomos_engine::download::{self, Fetching};
use atomos_engine::lock::{self, Lock, Locking, Mode};
use atomos_engine::plan::{self, Auxiliary, Plan};
use atomos_engine::store::Cache;
use atomos_engine::upstream::{Asked, Unfetched};
use atomos_http::{Head as _, Limits, Request, RequestLine, Response, Whole};
use atomos_journal::message::build::DOWNLOAD_NOT_KEPT;
use atomos_modulekit::build::Build;
use atomos_modulekit::download::{Pin, Wanted};
use atomos_modulekit::effects::Place;
use atomos_modulekit::limit::Limit;
use atomos_modulekit::module::{Error as ModuleError, Legacy, Module};
use atomos_modulekit::step::Step;
use atomos_testkit::published::{Document, Published};
use atomos_testkit::timeout::Timeout;

/// Where the step writes what it was given.
const PLACED: &str = "/usr/share/geography/countries.csv.gz";

/// A module whose one step lays `wanted` at [`PLACED`] and asks the build
/// to lay the download `asks` there -- another name, from a step of its
/// own making, the engine refuses.
struct Geography {
    wanted: Wanted,
    asks: &'static str,
}

impl Module for Geography {
    fn id(&self) -> atomos_modulekit::module::ModuleId {
        atomos_modulekit::module::ModuleId::new("geography")
    }

    fn legacy(&self) -> Option<&dyn Legacy> {
        Some(self)
    }
}

impl Legacy for Geography {
    fn steps(
        &self,
        _: &atomos_config::schema::Config,
        _: &atomos_modulekit::material::Generated,
    ) -> Result<Vec<Step>, ModuleError> {
        Ok(vec![
            Step::new(
                atomos_modulekit::module::ModuleId::new("geography"),
                "Place the countries",
                Limit::minutes(1),
            )
            .reads_nothing()
            .writes(Place::path(PLACED))
            .laying(self.wanted, PLACED, 0o644),
        ])
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), ModuleError> {
        if self.asks == self.wanted.name {
            return build.lay(step, self.asks).map(drop);
        }
        // A module that says it lays what its step never downloads: the
        // engine gives a step what it planned and nothing else.
        let unplanned = step.clone().laying(
            Wanted {
                name: self.asks,
                ..self.wanted
            },
            PLACED,
            0o644,
        );
        build.lay(&unplanned, self.asks).map(drop)
    }
}

/// The countries, as `published` publishes them each month: its address,
/// a template of its own port.
fn countries(published: &Published, most: u64) -> Wanted {
    Wanted {
        name: "dbip-country-lite",
        template: String::leak(published.url("/free/dbip-country-lite-{month}.csv.gz")),
        most,
        sha256: None,
        version: None,
        purl: None,
        carried: None,
        module: None,
    }
}

/// What `published` serves for `month`, the countries of that month.
fn posted(published: &Published, month: &str, body: &[u8]) {
    published.publish(
        &format!("/free/dbip-country-lite-{month}.csv.gz"),
        Document {
            body: body.to_vec(),
            ..Document::default()
        },
    );
}

/// The middle of December 2026, in UTC.
fn december() -> SystemTime {
    common::moment(1_797_336_000)
}

/// Fetching from `published` as a build fetches a download: over TLS,
/// trusting the publisher's certificate alone, a byte past `most` at most
/// -- as the archive's client reads a package -- and a status other than
/// 200 said as that client says it. The request is written by the one
/// writer of HTTP/1.1's heads, and the answer's head read by its reader.
fn from(published: &Published) -> impl Fn(&str, u64) -> Result<Vec<u8>, Unfetched> + Sync + '_ {
    move |url: &str, most: u64| {
        let refused = |status| {
            Err(Unfetched::Archive(atomos_oci::fetch::Error::Refused {
                url: url.to_owned(),
                status,
            }))
        };
        let (port, path) = url
            .strip_prefix("https://localhost:")
            .and_then(|rest| rest.split_once('/'))
            .expect("the publisher's address");
        let stream = std::net::TcpStream::connect(("127.0.0.1", port.parse().expect("a port")))
            .expect("connected");
        let client = Client::trusting_only(
            published.pem().as_bytes(),
            atomos_cryptography::tls::revocation::Authority::Project,
            Checked::Not(Unchecked::TestAuthority),
        )
        .expect("a client");
        let mut tls = client
            .connect(
                "localhost",
                Uninterrupted::new(stream, Timeout::Answer.duration()),
            )
            .expect("a handshake");
        let request =
            Request::new(RequestLine::new("GET", &format!("/{path}")).expect("a request line"))
                .with("Host", "localhost")
                .and_then(|request| request.with("Connection", "close"))
                .expect("a request's fields");
        tls.write_all(&request.written()).expect("asked");
        let mut answer = Vec::new();
        let _ = tls.read_to_end(&mut answer);
        let Whole { head, length } = Response::read(&answer, &Limits::STANDARD)
            .expect("an answer's head")
            .expect("its whole head");
        if head.status() != 200 {
            return refused(head.status());
        }
        let body = answer[length..].to_vec();
        if body.len() as u64 > most + 1 {
            return Err(Unfetched::Archive(atomos_oci::fetch::Error::Unfetched {
                url: url.to_owned(),
                why: format!("longer than the {} bytes it may be", most + 1),
            }));
        }
        Ok(body)
    }
}

/// The plan of a build of `gw` with [`Geography`] wanting `wanted`, and
/// what it was derived from.
fn planned(wanted: Wanted, asks: &'static str) -> (atomos_modulekit::registry::Registry, Plan) {
    let registry = common::registry(vec![Box::new(Geography { wanted, asks })], &[]);
    let plan = plan::derive(&common::config(""), &registry, &Auxiliary::new()).expect("a plan");
    (registry, plan)
}

/// The digest the blob store keeps the file `pin` names under.
fn digest_of_pin(pin: &Pin) -> atomos_oci::digest::Digest {
    atomos_oci::digest::Digest::read(&format!("sha256:{}", pin.sha256)).expect("a digest")
}

/// The pin of `wanted` in `month`, of `body`.
fn pin_of(wanted: &Wanted, month: &str, body: &[u8]) -> Pin {
    Pin {
        url: wanted.address(month),
        sha256: common::sha256(body),
        size: body.len() as u64,
    }
}

/// A lock list that pins `pin` for `images` under the countries' name.
fn pinning(pin: &Pin, images: &[&str]) -> Lock {
    Lock::default().downloading(vec![lock::Download {
        name: "dbip-country-lite".to_owned(),
        pin: pin.clone(),
        images: images.iter().map(|image| (*image).to_owned()).collect(),
    }])
}

/// `lock`, as a build of `gw` takes it in `mode`.
fn locking(lock: Lock, mode: Mode) -> Locking {
    Locking {
        at: None,
        lock,
        image: common::NAME.to_owned(),
        mode,
    }
}

#[test]
fn a_download_the_lock_list_pins_is_taken_as_it_is_and_nothing_is_asked() {
    // The line a pin taken says is formatted only where something listens.
    let log = atomos_testkit::heard::listen();
    let published = Published::start();
    let wanted = countries(&published, 1 << 20);
    let (_, plan) = planned(wanted, wanted.name);
    let pin = pin_of(&wanted, "2026-10", b"DE,1.0.0.0");
    let none = Cache::none();
    let fetching = Fetching::new(&none, (&common::unasked, &common::unasked));
    // Said by its store alone: a fetch is a closure, which says nothing.
    assert_eq!(
        format!("{fetching:?}"),
        format!("Fetching {{ cache: {none:?}, .. }}")
    );
    for mode in [Mode::Kept, Mode::Held] {
        let pins = download::resolved(
            &plan,
            Some(&locking(pinning(&pin, &["gw"]), mode)),
            &fetching,
            december(),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            pins,
            BTreeMap::from([("dbip-country-lite".to_owned(), pin.clone())]),
            "{mode:?}: as pinned, months ago"
        );
    }
    // Pinned for another image of the project: one name is one file, and a
    // build that keeps the lock list takes it.
    let pins = download::resolved(
        &plan,
        Some(&locking(pinning(&pin, &["nas"]), Mode::Kept)),
        &fetching,
        december(),
    )
    .expect("taken");
    assert_eq!(pins["dbip-country-lite"], pin);
    assert_eq!(published.heard(), [], "nothing asked of the publisher");
    let said = [
        (
            download::DOWNLOAD.word().to_owned(),
            "dbip-country-lite".to_owned(),
        ),
        (download::ADDRESS.word().to_owned(), pin.url.clone()),
    ];
    let heard = log.debug(download::DOWNLOAD_SOURCE_PINNED);
    assert!(
        heard.iter().any(|fields| fields[..] == said[..]),
        "{said:?} was not said: {heard:?}"
    );
}

#[test]
fn a_build_that_keeps_the_lock_list_fetches_this_month_s_file_and_pins_and_keeps_it() {
    let published = Published::start();
    posted(&published, "2026-12", b"DE,1.0.0.0\n");
    posted(&published, "2026-11", b"FR,2.0.0.0\n");
    let wanted = countries(&published, 1 << 20);
    let (_, plan) = planned(wanted, wanted.name);
    let directory = common::directory("kept");
    let cache = common::cache(directory.path());
    let fetch = from(&published);
    let fetching = Fetching {
        cache: &cache,
        fetch: &fetch,
        files: &fetch,
    };
    let taking = locking(Lock::default(), Mode::Kept);
    let pins = download::resolved(&plan, Some(&taking), &fetching, december())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let pin = pin_of(&wanted, "2026-12", b"DE,1.0.0.0\n");
    assert_eq!(pins["dbip-country-lite"], pin, "this month's");
    let paths: Vec<String> = published
        .heard()
        .into_iter()
        .map(|heard| heard.path)
        .collect();
    assert_eq!(paths, ["/free/dbip-country-lite-2026-12.csv.gz"]);
    // Kept by its SHA-256, in the store pinned sources are kept in.
    let digest =
        atomos_oci::digest::Digest::read(&format!("sha256:{}", pin.sha256)).expect("a digest");
    assert_eq!(
        cache.blob(&digest, None).as_deref(),
        Some(&b"DE,1.0.0.0\n"[..])
    );
    // And pinned in the lock list the build leaves, and said as added.
    let left = lock::held(
        Some(&taking),
        (&atomos_modulekit::rootfs::Rootfs::new(), &[]),
        &atomos_engine::index::Catalogue::default(),
        (&Asked::Nothing, &pins),
    )
    .expect("kept")
    .expect("a lock list");
    let pinned = left.download("dbip-country-lite").expect("pinned");
    assert_eq!(
        (
            &pinned.pin,
            pinned.images.iter().map(String::as_str).collect::<Vec<_>>()
        ),
        (&pin, vec!["gw"])
    );
    let changes = taking.lock.changes(&left);
    assert_eq!(changes.downloads.added, std::slice::from_ref(pinned));
    assert!(!changes.is_empty());
    // A build of no lock list -- a file that is no machine's -- fetches it
    // too, and pins it nowhere.
    let pins = download::resolved(&plan, None, &fetching, december()).expect("fetched");
    assert_eq!(pins["dbip-country-lite"], pin);
}

#[test]
fn a_month_not_yet_posted_moves_on_to_the_month_before_across_a_year() {
    let published = Published::start();
    posted(&published, "2026-12", b"DE,1.0.0.0\n");
    let wanted = countries(&published, 1 << 20);
    let (_, plan) = planned(wanted, wanted.name);
    let fetch = from(&published);
    let fetching = Fetching {
        cache: &Cache::none(),
        fetch: &fetch,
        files: &fetch,
    };
    // The first of January 2027, before DB-IP posted January's.
    let january = common::moment(1_798_761_600);
    let pins = download::resolved(&plan, None, &fetching, january).expect("resolved");
    assert_eq!(
        pins["dbip-country-lite"],
        pin_of(&wanted, "2026-12", b"DE,1.0.0.0\n")
    );
    let heard: Vec<(String, u16)> = published
        .heard()
        .into_iter()
        .map(|heard| (heard.path, heard.status))
        .collect();
    assert_eq!(
        heard,
        [
            ("/free/dbip-country-lite-2027-01.csv.gz".to_owned(), 404),
            ("/free/dbip-country-lite-2026-12.csv.gz".to_owned(), 200),
        ]
    );
}

#[test]
fn a_download_posted_in_neither_month_or_refused_otherwise_fails_the_build_naming_it() {
    let published = Published::start();
    let wanted = countries(&published, 1 << 20);
    let (_, plan) = planned(wanted, wanted.name);
    let fetch = from(&published);
    let fetching = Fetching {
        cache: &Cache::none(),
        fetch: &fetch,
        files: &fetch,
    };
    let refused = || {
        download::resolved(&plan, None, &fetching, december())
            .map(|_| ())
            .map_err(|error| atomos_error::said(&error))
    };
    assert_eq!(
        refused(),
        Err(format!(
            "the download dbip-country-lite of geography is published at none of {} and {}: \
             each answered that it has not got it (404 or 410) -- the publisher has posted \
             nothing there yet, or has moved it",
            wanted.address("2026-12"),
            wanted.address("2026-11")
        ))
    );
    // Anything but a 404 fails at once: the month before is not asked.
    published.publish(
        "/free/dbip-country-lite-2026-12.csv.gz",
        Document {
            status: Some(503),
            ..Document::default()
        },
    );
    posted(&published, "2026-11", b"FR,2.0.0.0\n");
    let before = published.heard().len();
    assert_eq!(
        refused(),
        Err(format!(
            "the download dbip-country-lite of geography, at {}: {} answered 503",
            wanted.address("2026-12"),
            wanted.address("2026-12")
        ))
    );
    assert_eq!(published.heard().len(), before + 1, "one request, no other");
}

#[test]
fn a_download_larger_than_its_module_takes_is_refused_and_not_kept() {
    let published = Published::start();
    let wanted = countries(&published, 4);
    let (_, plan) = planned(wanted, wanted.name);
    let directory = common::directory("larger");
    let cache = common::cache(directory.path());
    let fetch = from(&published);
    let fetching = Fetching {
        cache: &cache,
        fetch: &fetch,
        files: &fetch,
    };
    // A byte more than it takes, which the client reads to tell.
    posted(&published, "2026-12", b"hello");
    let refused = download::resolved(&plan, None, &fetching, december())
        .map_err(|error| atomos_error::said(&error));
    assert_eq!(
        refused,
        Err(format!(
            "the download dbip-country-lite of geography, at {}, is larger than the 4 bytes its \
             module takes",
            wanted.address("2026-12")
        ))
    );
    let digest = atomos_oci::digest::Digest::read(&format!("sha256:{}", common::sha256(b"hello")))
        .expect("a digest");
    assert_eq!(cache.blob(&digest, None), None, "nothing kept of it");
    // Far more: the client stops reading.
    posted(&published, "2026-12", &[b'x'; 64]);
    let refused = download::resolved(&plan, None, &fetching, december())
        .map(|_| ())
        .expect_err("longer");
    assert!(
        atomos_error::said(&refused).ends_with(": longer than the 5 bytes it may be"),
        "{}",
        atomos_error::said(&refused)
    );
}

#[test]
fn a_build_held_to_the_lock_list_refuses_a_step_whose_download_it_does_not_pin() {
    let published = Published::start();
    let wanted = countries(&published, 1 << 20);
    let (_, plan) = planned(wanted, wanted.name);
    let fetching = Fetching {
        cache: &Cache::none(),
        fetch: &common::unasked,
        files: &common::unasked,
    };
    let refused = |lock: Lock| {
        download::resolved(
            &plan,
            Some(&locking(lock, Mode::Held)),
            &fetching,
            december(),
        )
        .map(|_| ())
        .map_err(|error| atomos_error::said(&error))
    };
    let mends = ": a build held to it (--locked) fetches nothing it does not pin for the image. \
                 `atomos build` without --locked, or `atomos lock update`, pins it";
    assert_eq!(
        refused(Lock::default()),
        Err(format!(
            "not as locked: step \"Place the countries\" of geography downloads \
             dbip-country-lite, which the lock list does not pin{mends}"
        ))
    );
    let pin = pin_of(&wanted, "2026-11", b"FR");
    assert_eq!(
        refused(pinning(&pin, &["ap", "nas"])),
        Err(format!(
            "not as locked: step \"Place the countries\" of geography downloads \
             dbip-country-lite, which the lock list pins for ap, nas and not for gw{mends}"
        ))
    );
    let elsewhere = Pin {
        url: "https://example.org/dbip-country-lite-2026-11.csv.gz".to_owned(),
        ..pin.clone()
    };
    assert_eq!(
        refused(pinning(&elsewhere, &["gw"])),
        Err(format!(
            "not as locked: step \"Place the countries\" of geography downloads \
             dbip-country-lite, which the lock list pins at {}, an address its module does not \
             ask for{mends}",
            elsewhere.url
        ))
    );
    // And the image held to it is refused a pin no step of it downloads.
    let unused = lock::held(
        Some(&locking(pinning(&pin, &["gw"]), Mode::Held)),
        (&atomos_modulekit::rootfs::Rootfs::new(), &[]),
        &atomos_engine::index::Catalogue::default(),
        (&Asked::Nothing, &BTreeMap::new()),
    )
    .expect_err("refused");
    assert_eq!(
        atomos_error::said(&unused),
        format!(
            "not as locked: the lock list pins the download dbip-country-lite, {} with the \
             SHA-256 {} for gw, which no step of the image downloads",
            pin.url, pin.sha256
        )
    );
    assert_eq!(
        lock::held(
            Some(&locking(pinning(&pin, &["gw"]), Mode::Held)),
            (&atomos_modulekit::rootfs::Rootfs::new(), &[]),
            &atomos_engine::index::Catalogue::default(),
            (
                &Asked::Nothing,
                &BTreeMap::from([("dbip-country-lite".to_owned(), pin)])
            ),
        ),
        Ok(None),
        "what it pins, downloaded"
    );
}

#[test]
fn a_pin_at_an_address_the_module_no_longer_wants_is_fetched_again_by_a_build_that_keeps_it() {
    let published = Published::start();
    posted(&published, "2026-12", b"DE");
    let wanted = countries(&published, 1 << 20);
    let (_, plan) = planned(wanted, wanted.name);
    let fetch = from(&published);
    let fetching = Fetching {
        cache: &Cache::none(),
        fetch: &fetch,
        files: &fetch,
    };
    let elsewhere = Pin {
        url: "https://example.org/countries.csv.gz".to_owned(),
        sha256: common::sha256(b"FR"),
        size: 2,
    };
    let pins = download::resolved(
        &plan,
        Some(&locking(pinning(&elsewhere, &["gw"]), Mode::Kept)),
        &fetching,
        december(),
    )
    .expect("fetched");
    assert_eq!(pins["dbip-country-lite"], pin_of(&wanted, "2026-12", b"DE"));
}

#[test]
fn a_raise_fetches_every_download_afresh_and_says_it_repinned() {
    let published = Published::start();
    posted(&published, "2026-12", b"DE,1.0.0.0\n");
    let wanted = countries(&published, 1 << 20);
    let (_, plan) = planned(wanted, wanted.name);
    let fetch = from(&published);
    let fetching = Fetching {
        cache: &Cache::none(),
        fetch: &fetch,
        files: &fetch,
    };
    let november = pin_of(&wanted, "2026-11", b"FR,2.0.0.0\n");
    let before = pinning(&november, &["gw"]);
    // `atomos lock update` builds the first machine on a lock list that
    // pins nothing, as it raises it.
    let raising = locking(Lock::default(), Mode::Kept);
    let pins = download::resolved(&plan, Some(&raising), &fetching, december()).expect("raised");
    let raised = lock::held(
        Some(&raising),
        (&atomos_modulekit::rootfs::Rootfs::new(), &[]),
        &atomos_engine::index::Catalogue::default(),
        (&Asked::Nothing, &pins),
    )
    .expect("kept")
    .expect("a lock list");
    let december = pin_of(&wanted, "2026-12", b"DE,1.0.0.0\n");
    let changes = before.changes(&raised);
    assert_eq!(
        changes.downloads.repinned,
        [lock::Repinned {
            name: "dbip-country-lite".to_owned(),
            from: november,
            to: december,
        }]
    );
    assert!(!changes.is_empty());
}

#[test]
fn a_download_whose_address_names_no_month_is_fetched_at_that_address_alone() {
    let published = Published::start();
    published.publish(
        "/asn.csv",
        Document {
            body: b"AS1".to_vec(),
            ..Document::default()
        },
    );
    let wanted = Wanted {
        name: "asn-lite",
        template: String::leak(published.url("/asn.csv")),
        most: 16,
        sha256: None,
        version: None,
        purl: None,
        carried: None,
        module: None,
    };
    let (_, plan) = planned(wanted, wanted.name);
    let fetch = from(&published);
    let fetching = Fetching {
        cache: &Cache::none(),
        fetch: &fetch,
        files: &fetch,
    };
    let pins = download::resolved(&plan, None, &fetching, december()).expect("fetched");
    assert_eq!(pins["asn-lite"].url, wanted.template);
    let (_, plan) = planned(
        Wanted {
            template: String::leak(published.url("/gone.csv")),
            ..wanted
        },
        wanted.name,
    );
    let refused = download::resolved(&plan, None, &fetching, december())
        .map(|_| ())
        .expect_err("not there");
    assert!(
        atomos_error::said(&refused)
            .contains("/gone.csv: each answered that it has not got it (404 or 410)"),
        "{}",
        atomos_error::said(&refused)
    );
}

#[test]
fn a_release_its_module_pins_is_fetched_and_locked_at_that_sha_256_alone() {
    // A module that names a release by its address pins its SHA-256 itself
    // (decision 0148): another file at the address is refused as it is
    // fetched, and a lock list that pins another is fetched again, or,
    // held to it, refused.
    let published = Published::start();
    let path = "/v1/release";
    let serve = |body: &[u8]| {
        published.publish(
            path,
            Document {
                body: body.to_vec(),
                ..Document::default()
            },
        );
    };
    let reviewed: &'static str = String::leak(common::sha256(b"reviewed"));
    let wanted = Wanted {
        name: "dbip-country-lite",
        template: String::leak(published.url(path)),
        most: 16,
        sha256: Some(reviewed),
        version: None,
        purl: None,
        carried: None,
        module: None,
    };
    let (_, plan) = planned(wanted, wanted.name);
    let fetch = from(&published);
    let fetching = Fetching {
        cache: &Cache::none(),
        fetch: &fetch,
        files: &fetch,
    };
    serve(b"reviewed");
    let pins = download::resolved(&plan, None, &fetching, december()).expect("fetched");
    assert_eq!(pins["dbip-country-lite"].sha256, reviewed);
    serve(b"replaced");
    let refused = download::resolved(&plan, None, &fetching, december())
        .map(|_| ())
        .map_err(|error| atomos_error::said(&error));
    assert_eq!(
        refused,
        Err(format!(
            "the download dbip-country-lite of geography, at {}, has the SHA-256 {}, where its \
             module pins the release it names there as {reviewed}: the publisher serves another \
             file at that address than the one reviewed",
            wanted.template,
            common::sha256(b"replaced")
        ))
    );
    // A lock list that pins the replaced file at the address: a build that
    // keeps it fetches again, and is refused the same; one held to it is
    // refused for the pin.
    let replaced = Pin {
        url: wanted.template.to_owned(),
        sha256: common::sha256(b"replaced"),
        size: 8,
    };
    let kept = download::resolved(
        &plan,
        Some(&locking(pinning(&replaced, &["gw"]), Mode::Kept)),
        &fetching,
        december(),
    )
    .map(|_| ())
    .expect_err("fetched again, and refused");
    assert!(
        atomos_error::said(&kept).contains("where its module pins the release"),
        "{}",
        atomos_error::said(&kept)
    );
    let held = download::resolved(
        &plan,
        Some(&locking(pinning(&replaced, &["gw"]), Mode::Held)),
        &fetching,
        december(),
    )
    .map(|_| ())
    .map_err(|error| atomos_error::said(&error));
    assert_eq!(
        held,
        Err(format!(
            "not as locked: step \"Place the countries\" of geography downloads \
             dbip-country-lite, which the lock list pins with the SHA-256 {}, which is not the \
             release its module pins: a build held to it (--locked) fetches nothing it does not \
             pin for the image. `atomos build` without --locked, or `atomos lock update`, pins it",
            replaced.sha256
        ))
    );
    // The reviewed file, pinned, is taken as it is.
    let pin = Pin {
        sha256: reviewed.to_owned(),
        ..replaced
    };
    let taken = download::resolved(
        &plan,
        Some(&locking(pinning(&pin, &["gw"]), Mode::Held)),
        &fetching,
        december(),
    )
    .expect("taken");
    assert_eq!(taken["dbip-country-lite"], pin);
}

#[test]
fn a_pinned_download_keys_its_step_and_a_plan_that_fetches_nothing_keys_it_unresolved() {
    let published = Published::start();
    let wanted = countries(&published, 1 << 20);
    let (registry, plan) = planned(wanted, wanted.name);
    let config = common::config("");
    // As `atomos validate` plans it: unresolved, the month unfilled.
    let unresolved = &plan.steps[0].step;
    assert_eq!(
        unresolved.inputs["download.dbip-country-lite"],
        wanted.unresolved()
    );
    assert_eq!(unresolved.downloads[0].pin, None);
    assert_eq!(
        plan.downloads()
            .into_iter()
            .map(|(wanted, planned)| (wanted.name().to_owned(), planned.module.word()))
            .collect::<Vec<_>>(),
        [("dbip-country-lite".to_owned(), "geography")]
    );
    let pin = pin_of(&wanted, "2026-10", b"DE");
    let fetching = Fetching {
        cache: &Cache::none(),
        fetch: &common::unasked,
        files: &common::unasked,
    };
    let asked = common::answers(
        &config,
        &registry,
        &atomos_modulekit::material::Generated::unknown(),
    )
    .expect("its steps");
    let keyed = |pin: &Pin| {
        download::pinned(
            (&asked, &registry),
            (&plan, Auxiliary::new()),
            Some(&locking(pinning(pin, &["gw"]), Mode::Held)),
            &fetching,
            december(),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    };
    let (pinned, pins) = keyed(&pin);
    assert_eq!(pins["dbip-country-lite"], pin);
    let step = &pinned.steps[0].step;
    assert_eq!(step.inputs["download.dbip-country-lite"], pin.to_string());
    assert_eq!(step.downloads[0].pin.as_ref(), Some(&pin));
    assert_ne!(pinned.result(), plan.result(), "the pin is in the key");
    let (other, _) = keyed(&pin_of(&wanted, "2026-11", b"FR"));
    assert_ne!(
        other.result(),
        pinned.result(),
        "and another file another key"
    );
    assert_eq!(
        keyed(&pin).0.result(),
        pinned.result(),
        "the same file, the same key"
    );
}

#[test]
fn a_build_says_the_stage_that_pins_its_downloads_and_fails_there_naming_the_download() {
    // An address nothing answers at: a port held where nothing listens.
    let (_held, at) = atomos_testkit::listening::refusing();
    let wanted = Wanted {
        name: "dbip-country-lite",
        template: String::leak(format!("https://{at}/dbip-country-lite-{{month}}.csv.gz")),
        most: 1 << 20,
        sha256: None,
        version: None,
        purl: None,
        carried: None,
        module: None,
    };
    let registry = common::registry(
        vec![Box::new(Geography {
            wanted,
            asks: wanted.name,
        })],
        &[],
    );
    let config = common::config("");
    let prepared = common::prepared(
        &config,
        &registry,
        &atomos_modulekit::sources::Sources::new("/nonexistent"),
        atomos_engine::material::Material::default(),
    );
    assert!(
        prepared
            .stages(&config)
            .names()
            .contains(&"Pin downloads: dbip-country-lite".to_owned()),
        "{:?}",
        prepared.stages(&config).names()
    );
    let refused = atomos_engine::build::assemble(
        (
            &config.clone().into(),
            &registry,
            &atomos_modulekit::sources::Sources::new("/nonexistent"),
        ),
        (&atomos_modulekit::sandbox::Refusing, common::db_signer()),
        &Cache::none(),
        &atomos_engine::material::Given::new(),
        &atomos_engine::progress::Silent,
        Checked::Not(Unchecked::TestAuthority),
    )
    .map(|_| ())
    .expect_err("nothing answers");
    let said = atomos_error::said(&refused);
    assert!(
        said.starts_with(&format!(
            "the download dbip-country-lite of geography, at https://{at}/dbip-country-lite-"
        )),
        "{said}"
    );
}

/// What a step of [`Geography`] placed, run on its own by `supplies`: the
/// bytes it was given, or what refused them.
fn ran(
    plan: &Plan,
    wanted: Wanted,
    asks: &'static str,
    fetching: Option<&Fetching<'_>>,
) -> Result<Vec<u8>, String> {
    let registry = common::registry(vec![Box::new(Geography { wanted, asks })], &[]);
    let catalogue = atomos_engine::index::Catalogue::default();
    let universe = atomos_engine::resolve::Universe::of(&catalogue);
    let supplies = atomos_engine::run::Supplies {
        catalogue: &catalogue,
        universe: &universe,
        fetch: &common::unasked,
        epoch: None,
        admitted: None,
        recipes: None,
        downloads: fetching,
        usage: &atomos_cache::usage::Usage::new(),
    };
    let mut image = atomos_modulekit::rootfs::Rootfs::new();
    atomos_engine::run::watched(
        plan,
        &registry,
        &mut image,
        &atomos_modulekit::sources::Sources::new("/nonexistent"),
        (&atomos_modulekit::sandbox::Refusing, Some(&supplies)),
        (
            &Cache::none(),
            &atomos_engine::accounting::Accounting::of_the_clock_alone(
                "a test that reads no step's cost",
            ),
        ),
        &atomos_engine::progress::Silent,
    )
    .map_err(|error| atomos_error::said(&error))?;
    Ok(image.read(PLACED).map_or_else(Vec::new, <[u8]>::to_vec))
}

#[test]
fn a_step_is_given_its_download_from_the_store_or_fetched_again_and_held_to_its_pin() {
    let published = Published::start();
    posted(&published, "2026-10", b"DE,1.0.0.0\n");
    let wanted = countries(&published, 1 << 20);
    let (registry, plan) = planned(wanted, wanted.name);
    let config = common::config("");
    let pinned = |pin: &Pin| {
        let mut aux = Auxiliary::new();
        aux.pin(wanted.name, pin.clone());
        plan::derive(&config, &registry, &aux).expect("a plan")
    };
    let pin = pin_of(&wanted, "2026-10", b"DE,1.0.0.0\n");
    let directory = common::directory("given");
    let cache = common::cache(directory.path());
    let fetch = from(&published);
    let fetching = Fetching {
        cache: &cache,
        fetch: &fetch,
        files: &fetch,
    };
    // Not in the store: fetched again from the address pinned, and kept.
    assert_eq!(
        ran(&pinned(&pin), wanted, wanted.name, Some(&fetching)),
        Ok(b"DE,1.0.0.0\n".to_vec())
    );
    assert_eq!(published.heard().len(), 1);
    // In the store: from there, nothing asked.
    assert_eq!(
        ran(&pinned(&pin), wanted, wanted.name, Some(&fetching)),
        Ok(b"DE,1.0.0.0\n".to_vec())
    );
    assert_eq!(published.heard().len(), 1, "from the store");
    let step = "step 1 of 1, \"Place the countries\": geography: the download dbip-country-lite";
    // Another file at the address pinned: refused, and never kept.
    let forged = Pin {
        sha256: common::sha256(b"FR,2.0.0.0\n"),
        ..pin.clone()
    };
    assert_eq!(
        ran(&pinned(&forged), wanted, wanted.name, Some(&fetching)),
        Err(format!(
            "{step}: {} is not the file asked for: its SHA-256 is {}, not {}",
            pin.url, pin.sha256, forged.sha256
        ))
    );
    // A SHA-256 that is none; an address the publisher has no more.
    let unread = Pin {
        sha256: "not a digest".to_owned(),
        ..pin.clone()
    };
    let why = ran(&pinned(&unread), wanted, wanted.name, Some(&fetching)).expect_err("refused");
    assert!(
        why.starts_with(&format!("{step}: the pinned SHA-256 of {}: ", pin.url)),
        "{why}"
    );
    let moved = pin_of(&wanted, "2026-09", b"DE");
    assert_eq!(
        ran(&pinned(&moved), wanted, wanted.name, Some(&fetching)),
        Err(format!(
            "{step}: {}, pinned and kept no more: {} answered 404",
            moved.url, moved.url
        ))
    );
    // A build that gives no download; a step planned without its pin; a
    // name the step does not download.
    assert_eq!(
        ran(&pinned(&pin), wanted, wanted.name, None),
        Err(format!(
            "{step}: this build gives no step a download, and this one asks for \
             dbip-country-lite"
        ))
    );
    assert_eq!(
        ran(&plan, wanted, wanted.name, Some(&fetching)),
        Err(format!(
            "{step}: the download dbip-country-lite is pinned to no file: a build pins every \
             download before it keys a step, and this step was planned without ({})",
            wanted.unresolved()
        ))
    );
    assert_eq!(
        ran(&pinned(&pin), wanted, "dbip-city-lite", Some(&fetching)),
        Err(
            "step 1 of 1, \"Place the countries\": geography: the download dbip-city-lite: the \
             step downloads nothing named dbip-city-lite: what a step downloads it says \
             (`Step::laying`), and it is given nothing else"
                .to_owned()
        )
    );
}

#[test]
fn a_pinned_download_kept_is_given_to_a_fresh_build_and_one_damaged_is_fetched_again() {
    // Requirement: Q-307 -- every download from the one cache, `--fresh`
    // included, checked on every read and fetched again if broken.
    // Technique: state transition (kept, fresh, damaged) and fault
    // injection. Oracle: the pin.
    let published = Published::start();
    posted(&published, "2026-10", b"DE,1.0.0.0\n");
    let wanted = countries(&published, 1 << 20);
    let (registry, _) = planned(wanted, wanted.name);
    let config = common::config("");
    let mut aux = Auxiliary::new();
    let pin = pin_of(&wanted, "2026-10", b"DE,1.0.0.0\n");
    aux.pin(wanted.name, pin.clone());
    let pinned = plan::derive(&config, &registry, &aux).expect("a plan");
    let directory = common::directory("given-fresh");
    let cache = common::cache(directory.path());
    let fetch = from(&published);
    let fetching = Fetching {
        cache: &cache,
        fetch: &fetch,
        files: &fetch,
    };
    assert_eq!(
        ran(&pinned, wanted, wanted.name, Some(&fetching)),
        Ok(b"DE,1.0.0.0\n".to_vec())
    );
    assert_eq!(published.heard().len(), 1, "fetched into an empty cache");
    // A fresh build takes it from the store too; a byte of the kept file
    // changed is never given, and the file is fetched again and kept whole.
    let fresh = cache.clone().fresh();
    let fresh_fetching = Fetching {
        cache: &fresh,
        ..fetching
    };
    assert_eq!(
        ran(&pinned, wanted, wanted.name, Some(&fresh_fetching)),
        Ok(b"DE,1.0.0.0\n".to_vec())
    );
    assert_eq!(published.heard().len(), 1, "a fresh build, from the store");
    let kept = directory
        .path()
        .join("blobs")
        .join(&pin.sha256[..2])
        .join(&pin.sha256[2..]);
    let mut damaged = std::fs::read(&kept).expect("kept");
    let last = damaged.len() - 1;
    damaged[last] ^= 0x01;
    std::fs::write(&kept, &damaged).expect("damaged");
    assert_eq!(
        ran(&pinned, wanted, wanted.name, Some(&fresh_fetching)),
        Ok(b"DE,1.0.0.0\n".to_vec())
    );
    assert_eq!(published.heard().len(), 2, "fetched again");
    assert_eq!(
        cache.blob(&digest_of_pin(&pin), Some(pin.size)).as_deref(),
        Some(&b"DE,1.0.0.0\n"[..]),
        "kept again, whole"
    );
}

#[test]
fn a_download_that_cannot_be_kept_is_pinned_all_the_same_and_said() {
    let log = atomos_testkit::heard::listen();
    let published = Published::start();
    posted(&published, "2026-12", b"DE");
    let wanted = countries(&published, 1 << 20);
    let (_, plan) = planned(wanted, wanted.name);
    let directory = common::directory("unkept");
    let cache = common::cache(directory.path());
    let blobs = directory.path().join(atomos_cache::places::BLOBS);
    std::fs::create_dir_all(&blobs).expect("its place");
    // The blob store's own folder read-only, the folder a download arrives
    // in as it was, which it must write to be fetched at all; a fresh store
    // holds no folder of a key's.
    let read_only = atomos_testkit::read_only::ReadOnly::of([blobs]).expect("read-only");
    let fetch = from(&published);
    let fetching = Fetching {
        cache: &cache,
        fetch: &fetch,
        files: &fetch,
    };
    let pins = download::resolved(&plan, None, &fetching, december()).expect("pinned");
    assert_eq!(pins["dbip-country-lite"], pin_of(&wanted, "2026-12", b"DE"));
    let heard = log.of(&DOWNLOAD_NOT_KEPT);
    let start = format!(
        "the download dbip-country-lite, {}: not kept, so fetched again when a step needs it: ",
        wanted.address("2026-12")
    );
    assert!(
        heard
            .iter()
            .any(|line| line.starts_with(&start) && line.contains("Permission denied")),
        "{heard:?}"
    );
    // Its own again, to be removed.
    drop(read_only);
}

/// A module whose steps -- two at most -- download `wanted`, a step each,
/// and run nothing:
/// what a plan refuses before anything is fetched.
struct Wanting(Vec<Wanted>);

impl Module for Wanting {
    fn id(&self) -> atomos_modulekit::module::ModuleId {
        atomos_modulekit::module::ModuleId::new("geography")
    }

    fn legacy(&self) -> Option<&dyn Legacy> {
        Some(self)
    }
}

impl Legacy for Wanting {
    fn steps(
        &self,
        _: &atomos_config::schema::Config,
        _: &atomos_modulekit::material::Generated,
    ) -> Result<Vec<Step>, ModuleError> {
        Ok(self
            .0
            .iter()
            .zip(["Place the countries", "Place them again"])
            .map(|(wanted, summary)| {
                Step::new(
                    atomos_modulekit::module::ModuleId::new("geography"),
                    summary,
                    Limit::minutes(1),
                )
                .reads_nothing()
                .writes(Place::path(PLACED))
                .with("summary", summary)
                .laying(*wanted, PLACED, 0o644)
            })
            .collect())
    }

    fn run(&self, _: &Step, _: &mut Build<'_>) -> Result<(), ModuleError> {
        Ok(())
    }
}

#[test]
fn a_download_named_or_addressed_amiss_or_one_name_for_two_files_is_refused_by_the_plan() {
    let refused = |wanted: Vec<Wanted>| {
        let registry = common::registry(vec![Box::new(Wanting(wanted))], &[]);
        plan::derive(&common::config(""), &registry, &Auxiliary::new())
            .map(|_| ())
            .map_err(|error| atomos_error::said(&error))
    };
    let countries = Wanted {
        name: "dbip-country-lite",
        template: "https://download.db-ip.com/free/dbip-country-lite-{month}.csv.gz",
        most: 1 << 20,
        sha256: None,
        version: None,
        purl: None,
        carried: None,
        module: None,
    };
    assert_eq!(
        refused(vec![countries, countries]),
        Ok(()),
        "the same file twice"
    );
    let planning = |why: &str| {
        Err(format!(
            "planning: geography wants the download \"dbip-country-lite\", {why}"
        ))
    };
    assert_eq!(
        refused(vec![Wanted {
            template: "http://download.db-ip.com/free/dbip-country-lite-{month}.csv.gz",
            ..countries
        }]),
        planning(
            "which is an address that is not https://, or holds white space or a control \
             character"
        )
    );
    assert_eq!(
        refused(vec![
            countries,
            Wanted {
                most: 1,
                ..countries
            }
        ]),
        planning(
            "which geography wants as well, at \
             https://download.db-ip.com/free/dbip-country-lite-{month}.csv.gz of at most 1048576 \
             bytes: one name is one file"
        )
    );
}

mod archives {
    //! One file of a download that is an archive -- a release's ZIP, of
    //! which a module wants a single file (`Downloads::entry`): the archive
    //! held to its pin before any entry is read, read from the store's file
    //! in pieces and never whole, its file found by its whole name and held
    //! to its size and then its own SHA-256 (the coordinator's ruling of
    //! 2026-12-30). Each rule a test of its own, and the whole through a
    //! step, fetched once and kept.

    use std::io::{Cursor, Read, Seek, SeekFrom};

    use atomos_archive::zip::{Header, Method, Writer};
    use atomos_engine::download::{Fetching, entry_of};
    use atomos_engine::plan::{self, Auxiliary};
    use atomos_engine::store::Cache;
    use atomos_modulekit::build::Build;
    use atomos_modulekit::download::{Entry, Pin, Wanted};
    use atomos_modulekit::effects::Place;
    use atomos_modulekit::limit::Limit;
    use atomos_modulekit::module::{Error as ModuleError, Legacy, Module, ModuleId};
    use atomos_modulekit::step::Step;
    use atomos_testkit::published::{Document, Published};

    use super::{common, from};

    /// A face, as its project publishes it.
    const FACE: &[u8] = b"a face of a script, as its project publishes it";

    /// [`FACE`]'s file in its release's archive.
    fn face_entry() -> Entry {
        Entry {
            name: "AFace/unhinted/variable-ttf/AFace[wght].ttf",
            size: FACE.len() as u64,
            sha256: String::leak(common::sha256(FACE)),
        }
    }

    /// A ZIP of `files`, each its name, its bytes and how it is stored.
    fn zipped(files: &[(&str, &[u8], Method)]) -> Vec<u8> {
        let mut writer = Writer::new(Cursor::new(Vec::new())).expect("a writer");
        for (name, data, method) in files {
            let header = Header {
                method: *method,
                ..Header::file(name)
            };
            writer
                .put(&header, &mut &data[..], data.len() as u64)
                .expect("written");
        }
        writer.finish().expect("finished").into_inner()
    }

    /// A release's archive: the face deflated, its licence stored, and
    /// another family's face of the same file name.
    fn release() -> Vec<u8> {
        zipped(&[
            (face_entry().name, FACE, Method::Deflated),
            ("AFace/OFL.txt", b"the licence", Method::Stored),
            (
                "BFace/unhinted/variable-ttf/AFace[wght].ttf",
                b"another family's",
                Method::Deflated,
            ),
        ])
    }

    /// The pin of `archive` at `url`.
    fn pinned_at(url: &str, archive: &[u8]) -> Pin {
        Pin {
            url: url.to_owned(),
            sha256: common::sha256(archive),
            size: archive.len() as u64,
        }
    }

    /// What `entry_of` refused `entry` of `archive`, pinned as `pin`, with.
    fn refusal(archive: &[u8], pin: &Pin, entry: &Entry) -> String {
        entry_of(&mut Cursor::new(archive), pin, entry)
            .expect_err("refused")
            .0
    }

    #[test]
    fn a_file_of_its_archive_is_taken_held_to_the_archive_s_pin_and_to_its_own() {
        // Technique: example, stored and deflated. Oracle: the bytes put
        // in the archive.
        let archive = release();
        let pin = pinned_at("https://faces.example/AFace-v1.zip", &archive);
        assert_eq!(
            entry_of(&mut Cursor::new(&archive), &pin, &face_entry()).map_err(|refusal| refusal.0),
            Ok(FACE.to_vec())
        );
        let licence = Entry {
            name: "AFace/OFL.txt",
            size: 11,
            sha256: String::leak(common::sha256(b"the licence")),
        };
        assert_eq!(
            entry_of(&mut Cursor::new(&archive), &pin, &licence).map_err(|refusal| refusal.0),
            Ok(b"the licence".to_vec())
        );
    }

    /// A tar of `files`, each its name and its bytes, in a gzip stream: a
    /// release as etcd's is.
    fn tarred(files: &[(&str, &[u8])]) -> Vec<u8> {
        use std::io::Write as _;

        use atomos_archive::tar;
        use atomos_archive_encoder::{Encoder, Encoding};
        use atomos_archive_methods::Gzip;

        let mut archive = tar::Writer::new(Vec::new(), tar::Format::Pax);
        archive
            .put(&tar::Header::directory(b"AFace/"), &mut &b""[..])
            .expect("added");
        for (name, mut data) in files.iter().copied() {
            let header = tar::Header::file(name.as_bytes(), data.len() as u64);
            archive.put(&header, &mut data).expect("added");
        }
        let mut gzip = Encoder::new(Encoding::Gzip(Gzip(1)), Vec::new()).expect("an encoder");
        gzip.write_all(&archive.finish().expect("a tar"))
            .expect("compressed");
        gzip.finish().expect("compressed")
    }

    #[test]
    fn a_file_of_a_gzipped_tar_is_taken_by_its_whole_name_and_held_to_its_pins() {
        // Technique: example and equivalence partitioning -- the file, a
        // directory and a part of its name, which are no file, another
        // size, and bytes that are not the gzip stream they begin as.
        // Oracle: the bytes put in the archive, and the readers' refusals.
        let archive = tarred(&[("AFace/OFL.txt", b"the licence"), (face_entry().name, FACE)]);
        let pin = pinned_at("https://faces.example/AFace-v1.tar.gz", &archive);
        assert_eq!(
            entry_of(&mut Cursor::new(&archive), &pin, &face_entry()).map_err(|refusal| refusal.0),
            Ok(FACE.to_vec())
        );
        for name in ["AFace/", "AFace", "AFace[wght].ttf"] {
            let entry = Entry {
                name,
                ..face_entry()
            };
            assert_eq!(
                refusal(&archive, &pin, &entry),
                format!(
                    "{name}, in {}: the archive holds no entry of that name",
                    pin.url
                )
            );
        }
        let larger = Entry {
            size: FACE.len() as u64 + 1,
            ..face_entry()
        };
        assert_eq!(
            refusal(&archive, &pin, &larger),
            format!(
                "{}, in {}: its entry is {} bytes, and its module pins {}: it is not read",
                larger.name,
                pin.url,
                FACE.len(),
                larger.size
            )
        );
        let unpinned = Entry {
            sha256: String::leak(common::sha256(b"another face")),
            ..face_entry()
        };
        assert!(
            refusal(&archive, &pin, &unpinned).ends_with(&format!(
                "and its module pins {} bytes with {}",
                FACE.len(),
                unpinned.sha256
            )),
            "{}",
            refusal(&archive, &pin, &unpinned)
        );
        let broken = [&GZIP_START[..], b"no deflate stream at all"].concat();
        let pin = pinned_at("https://faces.example/AFace-v1.tar.gz", &broken);
        assert!(
            refusal(&broken, &pin, &face_entry()).starts_with(&format!(
                "{}, in {}: ",
                face_entry().name,
                pin.url
            )),
            "{}",
            refusal(&broken, &pin, &face_entry())
        );
    }

    /// The first bytes of a gzip stream, its magic and its method, deflate.
    const GZIP_START: [u8; 3] = [0x1f, 0x8b, 8];

    /// A reader of an archive that notes where it was sought and the most
    /// it was asked for at once.
    struct Noting {
        inner: Cursor<Vec<u8>>,
        sought: Vec<SeekFrom>,
        most: usize,
    }

    impl Read for Noting {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            self.most = self.most.max(buffer.len());
            self.inner.read(buffer)
        }
    }

    impl Seek for Noting {
        fn seek(&mut self, to: SeekFrom) -> std::io::Result<u64> {
            self.sought.push(to);
            self.inner.seek(to)
        }
    }

    #[test]
    fn an_archive_that_is_not_the_one_pinned_is_refused_before_any_entry_is_read() {
        // Technique: fault injection -- another archive, and bytes that are
        // no archive at all, under the pin. Oracle: the refusal names the
        // archive's digest, not the reader of ZIP, and nothing is sought
        // but the archive's start, which its digest is read from.
        let archive = release();
        let pin = pinned_at("https://faces.example/AFace-v1.zip", &archive);
        let other = zipped(&[(face_entry().name, FACE, Method::Stored)]);
        for given in [other, b"no archive at all".to_vec()] {
            let mut noting = Noting {
                inner: Cursor::new(given.clone()),
                sought: Vec::new(),
                most: 0,
            };
            let why = entry_of(&mut noting, &pin, &face_entry())
                .expect_err("refused")
                .0;
            assert_eq!(
                why,
                format!(
                    "{}, in {}: the archive is {} bytes with the SHA-256 {}, and it is pinned \
                     as {} bytes with {}: no entry of it is read",
                    face_entry().name,
                    pin.url,
                    given.len(),
                    common::sha256(&given),
                    pin.size,
                    pin.sha256
                )
            );
            assert_eq!(noting.sought, [SeekFrom::Start(0)]);
        }
    }

    #[test]
    fn the_archive_is_read_in_pieces_and_never_held_whole() {
        // Technique: boundary -- an archive of 8 MiB around a small face.
        // Oracle: no read asks for more than a piece of the digest's, a
        // mebibyte, nor for the archive at once.
        let filler = vec![7u8; 8 << 20];
        let archive = zipped(&[
            ("AFace/hinted.ttf", &filler, Method::Stored),
            (face_entry().name, FACE, Method::Deflated),
        ]);
        let pin = pinned_at("https://faces.example/AFace-v1.zip", &archive);
        let mut noting = Noting {
            inner: Cursor::new(archive.clone()),
            sought: Vec::new(),
            most: 0,
        };
        assert_eq!(
            entry_of(&mut noting, &pin, &face_entry()).map_err(|refusal| refusal.0),
            Ok(FACE.to_vec())
        );
        assert!(
            noting.most <= atomos_cryptography::digest::PIECE,
            "{} bytes asked at once",
            noting.most
        );
    }

    #[test]
    fn a_file_is_found_by_its_whole_name_and_no_name_is_used_as_a_path() {
        // Technique: equivalence partitioning of names -- the same file name
        // in another family's directory, another case, a part, and a name
        // that climbs, which is only a name. Oracle: specification.
        let archive = release();
        let pin = pinned_at("https://faces.example/AFace-v1.zip", &archive);
        for name in [
            "AFace[wght].ttf",
            "unhinted/variable-ttf/AFace[wght].ttf",
            "aface/unhinted/variable-ttf/AFace[wght].ttf",
            "/AFace/unhinted/variable-ttf/AFace[wght].ttf",
            "AFace/unhinted/variable-ttf",
        ] {
            let entry = Entry {
                name,
                ..face_entry()
            };
            assert_eq!(
                refusal(&archive, &pin, &entry),
                format!(
                    "{name}, in {}: the archive holds no entry of that name",
                    pin.url
                )
            );
        }
        let climbing = zipped(&[("zz/OFL.txt", b"the licence", Method::Stored)]);
        let mut climbing = climbing;
        for (signature, name_at) in [(b"PK\x03\x04", 30), (b"PK\x01\x02", 46)] {
            let at = climbing
                .windows(4)
                .position(|window| window == signature)
                .expect("its header");
            climbing[at + name_at..at + name_at + 2].copy_from_slice(b"..");
        }
        let entry = Entry {
            name: "../OFL.txt",
            size: 11,
            sha256: String::leak(common::sha256(b"the licence")),
        };
        let pin = pinned_at("https://faces.example/AFace-v1.zip", &climbing);
        assert_eq!(
            entry_of(&mut Cursor::new(&climbing), &pin, &entry).map_err(|refusal| refusal.0),
            Ok(b"the licence".to_vec()),
            "its bytes, handed back: nothing is placed by its name"
        );
    }

    #[test]
    fn a_file_of_another_size_or_another_sha_256_than_its_module_pins_is_refused() {
        // Technique: boundary on the size -- one less, one more -- and fault
        // injection on the bytes. Oracle: specification.
        let archive = release();
        let pin = pinned_at("https://faces.example/AFace-v1.zip", &archive);
        let size = FACE.len() as u64;
        for pinned in [size - 1, size + 1, 0] {
            let entry = Entry {
                size: pinned,
                ..face_entry()
            };
            assert_eq!(
                refusal(&archive, &pin, &entry),
                format!(
                    "{}, in {}: its entry is {size} bytes, and its module pins {pinned}: it is \
                     not read",
                    entry.name, pin.url
                )
            );
        }
        let forged = zipped(&[(
            face_entry().name,
            b"a face of a script, as its forger publishes it!!",
            Method::Deflated,
        )]);
        let pin = pinned_at("https://faces.example/AFace-v1.zip", &forged);
        let other = b"a face of a script, as its forger publishes it!!";
        let entry = Entry {
            size: other.len() as u64,
            ..face_entry()
        };
        assert_eq!(
            refusal(&forged, &pin, &entry),
            format!(
                "{}, in {}: it is {} bytes with the SHA-256 {}, and its module pins {} bytes \
                 with {}",
                entry.name,
                pin.url,
                other.len(),
                common::sha256(other),
                other.len(),
                entry.sha256
            )
        );
    }

    /// Where the step writes the face it took.
    const LAID: &str = "/usr/share/fonts/a-face/AFace[wght].ttf";

    /// A module whose one step downloads `wanted`, an archive, and lays its
    /// file `entry`.
    struct Faces {
        wanted: Wanted,
        entry: Entry,
    }

    impl Module for Faces {
        fn id(&self) -> ModuleId {
            ModuleId::new("faces")
        }

        fn legacy(&self) -> Option<&dyn Legacy> {
            Some(self)
        }
    }

    impl Legacy for Faces {
        fn steps(
            &self,
            _: &atomos_config::schema::Config,
            _: &atomos_modulekit::material::Generated,
        ) -> Result<Vec<Step>, ModuleError> {
            Ok(vec![
                Step::new(ModuleId::new("faces"), "Lay a face", Limit::minutes(1))
                    .reads_nothing()
                    .writes(Place::path(LAID))
                    .laying_entry(self.wanted, self.entry, LAID, 0o644),
            ])
        }

        fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), ModuleError> {
            build
                .lay_entry(step, self.wanted.name, &self.entry)
                .map(drop)
        }
    }

    /// What a step of [`Faces`] laid, run on its own with `fetching` and
    /// `pin` for its archive: the face, or what refused it.
    fn laid(faces: Faces, pin: &Pin, fetching: Option<&Fetching<'_>>) -> Result<Vec<u8>, String> {
        let name = faces.wanted.name;
        let registry = common::registry(vec![Box::new(faces)], &[]);
        let mut aux = Auxiliary::new();
        aux.pin(name, pin.clone());
        let plan = plan::derive(&common::config(""), &registry, &aux).expect("a plan");
        let catalogue = atomos_engine::index::Catalogue::default();
        let universe = atomos_engine::resolve::Universe::of(&catalogue);
        let supplies = atomos_engine::run::Supplies {
            catalogue: &catalogue,
            universe: &universe,
            fetch: &common::unasked,
            epoch: None,
            admitted: None,
            recipes: None,
            downloads: fetching,
            usage: &atomos_cache::usage::Usage::new(),
        };
        let mut image = atomos_modulekit::rootfs::Rootfs::new();
        atomos_engine::run::watched(
            &plan,
            &registry,
            &mut image,
            &atomos_modulekit::sources::Sources::new("/nonexistent"),
            (&atomos_modulekit::sandbox::Refusing, Some(&supplies)),
            (
                &Cache::none(),
                &atomos_engine::accounting::Accounting::of_the_clock_alone(
                    "a test that reads no step's cost",
                ),
            ),
            &atomos_engine::progress::Silent,
        )
        .map_err(|error| atomos_error::said(&error))?;
        Ok(image.read(LAID).map_or_else(Vec::new, <[u8]>::to_vec))
    }

    #[test]
    fn a_step_takes_a_file_of_its_archive_fetched_once_and_kept_in_the_store() {
        // Technique: state transition (not kept, kept) and partition (a
        // build that keeps no cache, one whose step gives no download).
        // Oracle: the face put in the archive, and what the publisher heard.
        let published = Published::start();
        let archive = release();
        published.publish(
            "/releases/AFace-v1.zip",
            Document {
                body: archive.clone(),
                ..Document::default()
            },
        );
        let url = String::leak(published.url("/releases/AFace-v1.zip"));
        let pin = pinned_at(url, &archive);
        let wanted = Wanted {
            name: "a-face",
            template: url,
            most: archive.len() as u64,
            sha256: Some(String::leak(pin.sha256.clone())),
            version: None,
            purl: None,
            carried: None,
            module: None,
        };
        let faces = || Faces {
            wanted,
            entry: face_entry(),
        };
        let directory = common::directory("archives");
        let cache = common::cache(directory.path());
        let fetch = from(&published);
        let fetching = Fetching {
            cache: &cache,
            fetch: &fetch,
            files: &fetch,
        };
        assert_eq!(laid(faces(), &pin, Some(&fetching)), Ok(FACE.to_vec()));
        assert_eq!(published.heard().len(), 1, "fetched once");
        assert_eq!(laid(faces(), &pin, Some(&fetching)), Ok(FACE.to_vec()));
        assert_eq!(published.heard().len(), 1, "from the store");
        let step = "step 1 of 1, \"Lay a face\": faces: the download a-face";
        let none = Cache::none();
        let keeping_nothing = Fetching {
            cache: &none,
            fetch: &fetch,
            files: &fetch,
        };
        assert_eq!(
            laid(faces(), &pin, Some(&keeping_nothing)),
            Err(format!(
                "{step}: {url}: a build that keeps no cache has no place to fetch it into"
            ))
        );
        assert_eq!(
            laid(faces(), &pin, None),
            Err(format!(
                "{step}: this build gives no step a download, and this one asks for a-face"
            ))
        );
    }
}
