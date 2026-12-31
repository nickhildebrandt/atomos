// SPDX-License-Identifier: Apache-2.0

//! The scan service in a desktop image (roadmap M22.96, decision 0224;
//! desktop-quality SC-2, SC-7, SC-8, SC-17): ten eSCL scanners behind the
//! machine, each at an address of its own on a network of the test's, and
//! the service asked about them by `ada`, as an app of hers asks it.
//!
//! The network is a namespace of the guest's, behind a virtual wire whose
//! near end is the machine's own card: `atomos-testd serve-scanners` stands
//! the scanners up at its far end -- the eSCL scanner the service's own
//! tests are held to, over TLS, each with its key, UUID, name and page --
//! and answers multicast DNS for them; `atomos-testd ask-scanner` is the
//! app, which takes each page from the descriptor the service hands over.
//! Every moment is the guest's monotonic clock in microseconds, said by
//! the program that saw it -- the scanner that heard a request, the app
//! that got a reply -- so that what is measured is the machine's, not the
//! host's or ssh's.
//!
//! What is held, each step its technique and oracle:
//!
//! - **Listed** (SC-2): twenty listings, a second apart, each holding the
//!   ten scanners, each of whom answered on its own, from its own address,
//!   after a delay of its own -- the browse gathers them within its window
//!   of a second and a half, or not at all; every query the scanners heard
//!   about them a legacy unicast one, from a port other than 5353, and each
//!   answer sent to its source alone. The time each listing took, and
//!   their 95th percentile, are measurements, said, not judged
//!   (CONTRIBUTING §5d rule 45).
//! - **A key confirmed as the scanner shows it**: the service refuses a
//!   scanner whose key nobody confirmed and names the key it showed; that
//!   key is the one the scanner says it has, and confirmed, the scanner is
//!   spoken to.
//! - **A scan**: a page read whole from its descriptor, byte for byte the
//!   scanner's own (its SHA-256).
//! - **A cancel** (SC-8): the app goes in the middle of a page, and the
//!   next request the scanner hears after the page's is the job's
//!   `DELETE` -- the service tells it at once, held by what it does, not
//!   by a clock (rule 45), the delay said as a measurement; and the
//!   scanner, which scans one job at a time and stays busy with one nobody
//!   cancelled, takes the next.
//! - **A network lost mid-page** (SC-7): the far end of the wire set down
//!   while a page is held in flight, and the scan ends as `Unreachable`
//!   after the loss and within the ten seconds the service's connection
//!   keeps, its page cut short; the wire back, the ten are listed again.
//! - **A scanner that moved** (M22.96): its address changed, key and UUID
//!   kept, it is scanned from with no listing between -- the service
//!   browses after `Unreachable`, says where it found it, and asks it there.
//! - **No listener left** (SC-2): right after a listing, no socket of the
//!   service's own process is a UDP one -- its browse's closed, none bound
//!   to the mDNS port -- or listens on TCP -- read from its own descriptors
//!   and its own `/proc/<pid>/net`, never by a scan of the machine's -- and
//!   the control: its Varlink socket is found listening so.
//! - **Gone when idle** (SC-17): the service ends a minute after its last
//!   connection, not before.
//! - **Nothing of a test in the image** (decision 0224): the build's own
//!   record of the image the test image is made from lays exactly the
//!   programs its roots reach -- the scan service among them -- so that the
//!   test daemon and the simulated scanners it serves are the test image's
//!   alone (`atomos_test_image::tested` lays them there).

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;
use std::process::{Child, ChildStdin};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use atomos_config::expectations::reading::TESTD;
use atomos_config::schema::desktop::{SCAND_SOCKET, SCAND_UNIT};
use atomos_json::{Value, json};
use atomos_statistics::{Level, Sample};
use atomos_testkit::run::ended;
use atomos_testkit::timeout::Timeout;

use super::alarms::Desktop;

/// The image built in `at`, as the build's own record of it says
/// (`image.manifest.json`'s `laid`): its programs are exactly those its
/// roots reach -- the atomos Desktop's (`atomos_programs::desktop`), the
/// scan service among them once the Desktop root takes it (roadmap M22.130)
/// and not before, the programs every image carries
/// (`atomos_programs::every_image`) and the firewall's ingress program
/// -- each laid at its place in the table. The test daemon, which
/// serves the simulated scanners, is laid only into the image a test boots,
/// made from this one (`atomos_test_image::tested`): what ships is the
/// record's.
pub(crate) fn the_image_lays_what_its_roots_reach(at: &Path) {
    // Technique: equivalence -- the record's programs against the closure
    // of the image's roots. Oracle: the program table (decision 0264).
    let record: Value = atomos_json::from_str(
        &std::fs::read_to_string(at.join("image.manifest.json")).expect("the record"),
    )
    .expect("the record is JSON");
    let laid: BTreeSet<(String, String)> = record["laid"]
        .as_array()
        .expect("what atomos laid")
        .iter()
        .filter(|laid| laid["kind"] == "program")
        .flat_map(|laid| {
            let name = laid["name"].as_str().expect("a name").to_owned();
            laid["files"]
                .as_array()
                .expect("its files")
                .iter()
                .map(move |file| {
                    (
                        name.clone(),
                        file["path"].as_str().expect("a path").to_owned(),
                    )
                })
        })
        // The initramfs's own file of the init, which lies in no system.
        .filter(|(_, path)| path.strip_prefix('/') != Some(atomos_engine::deliver::INIT))
        .collect();
    let reached: BTreeSet<(String, String)> = atomos_programs::desktop()
        .into_iter()
        .chain(atomos_programs::every_image())
        .chain([&atomos_programs::INGRESS])
        .map(|program| (program.name.to_owned(), program.path.to_owned()))
        .collect();
    assert_eq!(laid, reached, "the programs the image's record lays");
    assert_eq!(
        laid.contains(&(
            atomos_programs::SCAND.name.to_owned(),
            atomos_programs::SCAND.path.to_owned()
        )),
        scans(),
        "the scan service is laid at its place where the Desktop root takes it, and nowhere \
         before"
    );
}

/// Whether a desktop image runs the scan service: once the Desktop root
/// takes it, which it does once the service is carried, after its reach is
/// held to the scanners a browse found (roadmap M22.130, block
/// 02-scanaddress).
pub(crate) fn scans() -> bool {
    atomos_programs::desktop().contains(&&atomos_programs::SCAND)
}

/// That `desktop` has nothing of the scan service: no unit, no socket and no
/// account -- so nothing of it asks the local networks, and no TLS
/// `ClientHello` goes to an address a browse answer names (the coordinator,
/// 2026-12-24).
pub(crate) fn no_scan_service_is_there(desktop: &Desktop) {
    let said = desktop.as_root(&format!(
        "systemctl show --property=LoadState {SCAND_UNIT} atomos-scand.socket; \
         getent passwd atomos-scand || echo no-account"
    ));
    assert_eq!(said.matches("LoadState=not-found").count(), 2, "{said}");
    assert!(said.contains("no-account"), "{said}");
}

/// What starts every line the test measures by.
const MEASURED: &str = "MEASURED M22.96";

/// The scanners' namespace.
const NAMESPACE: &str = "scanners";

/// The wire's end on the machine, and its end in the namespace.
const NEAR: &str = "scan0";
const FAR: &str = "scan1";

/// The machine's own address on the scanners' network: a private one
/// (RFC 1918), which the service's unit lets it reach.
const OWN: &str = "10.231.0.1/24";

/// How many scanners there are.
const COUNT: usize = 10;

/// The scanner whose page is read whole, the one whose pages are held in
/// flight -- cancelled and lost -- and the one that moves.
const WHOLE: usize = 1;
const HELD: usize = 2;
const MOVING: usize = 3;

/// Where the moving scanner goes.
const MOVED_TO: &str = "10.231.0.30";

/// How long each scanner's page is, as `serve-scanners` makes it.
const PAGE: u64 = 512 * 1024;

/// After how many bytes of a held page the app goes: before the scanner
/// holds it, at 64 KiB.
const GOING_AFTER: u64 = 32 * 1024;

/// How many listings are measured.
const SAMPLES: usize = 20;

/// How long a held page is before the scanner holds it, as
/// `serve-scanners` holds it.
const HELD_AFTER: u64 = 64 * 1024;

/// SC-7: a scan ended within ten seconds of its network's loss -- the bound
/// the service's connection keeps (its probes and its user timeout), in
/// microseconds.
const NOTICED_WITHIN: u64 = 10_000_000;

/// SC-17: the service ends after a minute without a connection.
const IDLE: u64 = 60_000_000;

/// The address of the scanner numbered `index`.
fn address(index: usize) -> String {
    format!("10.231.0.{}", 10 + index)
}

/// The service's id of the scanner numbered `index`: its UUID.
fn id(index: usize) -> String {
    format!("uuid:00000000-0000-4000-8000-{index:012}")
}

/// Microseconds as seconds, for a person.
#[expect(
    clippy::cast_precision_loss,
    reason = "a duration of a test said to the microsecond, far below 2^52"
)]
fn seconds(micros: u64) -> f64 {
    micros as f64 / 1e6
}

/// The microseconds of the guest's clock a line was said at.
fn at(line: &Value) -> u64 {
    line["at"]
        .as_u64()
        .unwrap_or_else(|| panic!("no moment in {line}"))
}

/// The lines a program of the guest says, kept as they come and printed for
/// the test's log, each read as JSON; and whoever waits for one, told when
/// one comes.
struct Heard {
    lines: Mutex<Vec<Value>>,
    came: Condvar,
}

impl Heard {
    /// The lines `output` brings, read on a thread of their own until it
    /// ends, each printed after `who`.
    fn from(output: impl Read + Send + 'static, who: &'static str) -> (Arc<Self>, JoinHandle<()>) {
        let heard = Arc::new(Self {
            lines: Mutex::new(Vec::new()),
            came: Condvar::new(),
        });
        let reading = std::thread::spawn({
            let heard = Arc::clone(&heard);
            move || {
                for line in BufReader::new(output).lines().map_while(Result::ok) {
                    println!("{who}: {line}");
                    let value =
                        atomos_json::from_str(&line).unwrap_or_else(|_| json!({ "unread": line }));
                    heard
                        .lines
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .push(value);
                    heard.came.notify_all();
                }
            }
        });
        (heard, reading)
    }

    /// How many lines came so far.
    fn count(&self) -> usize {
        self.lines
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    /// The lines from the `from`th on, once they are `done`, waited for
    /// within `within`; the test fails with every line where they are not.
    fn settled(
        &self,
        from: usize,
        what: &str,
        done: impl Fn(&[Value]) -> bool,
        within: Duration,
    ) -> Vec<Value> {
        let (lines, _) = self
            .came
            .wait_timeout_while(
                self.lines.lock().unwrap_or_else(PoisonError::into_inner),
                within,
                |lines| !done(lines.get(from..).unwrap_or_default()),
            )
            .unwrap_or_else(PoisonError::into_inner);
        let after = lines.get(from..).unwrap_or_default();
        assert!(
            done(after),
            "{what} never came within {within:?}:\n{}",
            after
                .iter()
                .map(Value::to_string)
                .collect::<Vec<_>>()
                .join("\n")
        );
        after.to_vec()
    }

    /// The first line from the `from`th on that `matches`, waited for
    /// within `within`; the test fails with every line where none comes.
    fn awaited(
        &self,
        from: usize,
        what: &str,
        matches: impl Fn(&Value) -> bool,
        within: Duration,
    ) -> Value {
        let (lines, _) = self
            .came
            .wait_timeout_while(
                self.lines.lock().unwrap_or_else(PoisonError::into_inner),
                within,
                |lines| !lines.iter().skip(from).any(&matches),
            )
            .unwrap_or_else(PoisonError::into_inner);
        lines
            .iter()
            .skip(from)
            .find(|line| matches(line))
            .cloned()
            .unwrap_or_else(|| {
                panic!(
                    "{what} never came within {within:?}:\n{}",
                    lines
                        .iter()
                        .map(Value::to_string)
                        .collect::<Vec<_>>()
                        .join("\n")
                )
            })
    }
}

/// A program of the guest's the test drives while it runs, over ssh: what
/// it says heard as it comes, and the program waited for to its end -- or
/// ended, past [`Timeout::Answer`] -- when the value goes, a failed step's
/// panic among the ways (CONTRIBUTING §5d rule 35).
struct Driven {
    program: Child,
    reading: Vec<JoinHandle<()>>,
}

impl Driven {
    /// `program`, its output heard after `who` and its errors after `who!`.
    fn from(mut program: Child, who: &'static str, errors: &'static str) -> (Self, Arc<Heard>) {
        let (heard, said) = Heard::from(program.stdout.take().expect("its output"), who);
        let (_, complained) = Heard::from(program.stderr.take().expect("its errors"), errors);
        (
            Self {
                program,
                reading: vec![said, complained],
            },
            heard,
        )
    }

    /// Whether the program ended by itself within [`Timeout::Answer`] --
    /// ended where it did not -- what it said read to its end.
    fn stopped(&mut self) -> bool {
        let by_itself = ended(&self.program, Timeout::Answer).unwrap_or(false);
        let _ = self.program.kill();
        let _ = self.program.wait();
        for reading in self.reading.drain(..) {
            let _ = reading.join();
        }
        by_itself
    }
}

impl Drop for Driven {
    fn drop(&mut self) {
        if !self.reading.is_empty() {
            self.stopped();
        }
    }
}

/// The scanners' network, standing: `serve-scanners` run by root in the
/// namespace for as long as the value lives, its orders written to it.
pub(crate) struct Network {
    orders: Option<ChildStdin>,
    heard: Arc<Heard>,
    program: Driven,
}

impl Drop for Network {
    fn drop(&mut self) {
        drop(self.orders.take());
    }
}

impl Network {
    /// `order` given, as `serve-scanners` reads its orders.
    fn order(&mut self, order: &str) {
        let orders = self
            .orders
            .as_mut()
            .expect("its input, until it is dropped");
        writeln!(orders, "{order}")
            .and_then(|()| orders.flush())
            .expect("the order written");
    }

    /// What `serve-scanners` said of the scanner numbered `index` as it
    /// stood it up.
    fn scanner(&self, index: usize) -> Value {
        self.heard.awaited(
            0,
            &format!("scanner {index}"),
            |line| line["scanner"] == json!(index) && line["serving"].is_string(),
            Timeout::Start.duration(),
        )
    }

    /// The first request the scanner numbered `index` heard from the
    /// `from`th line on that `request` begins, waited for within `within`.
    fn heard(&self, from: usize, index: usize, request: &str, within: Duration) -> Value {
        self.heard.awaited(
            from,
            &format!("scanner {index}'s {request}"),
            |line| {
                line["scanner"] == json!(index)
                    && line["heard"]
                        .as_str()
                        .is_some_and(|heard| heard.starts_with(request))
            },
            within,
        )
    }
}

/// The scanners' network made behind `desktop` and its ten scanners
/// standing: the namespace and the wire made by root, the machine's end
/// given its address, and `serve-scanners` started at the far end, the
/// scanner numbered [`HELD`] holding its pages in flight.
pub(crate) fn ten_scanners_behind(desktop: &Desktop) -> Network {
    let made = desktop.as_root(&format!(
        "ip netns add {NAMESPACE} && ip link add {NEAR} type veth peer name {FAR} netns \
         {NAMESPACE} && ip address add {OWN} dev {NEAR} && ip link set dev {NEAR} up && ip -o \
         address show dev {NEAR}"
    ));
    println!("{MEASURED} wire {}", made.trim());
    let mut program = desktop.started(
        "root",
        &format!("exec ip netns exec {NAMESPACE} {}", standing_the_scanners()),
    );
    let orders = program.stdin.take();
    let (program, heard) = Driven::from(program, "serve-scanners", "serve-scanners!");
    let network = Network {
        orders,
        heard,
        program,
    };
    for index in 1..=COUNT {
        let stood = network.scanner(index);
        assert_eq!(stood["serving"], json!(format!("{}:443", address(index))));
    }
    // Ready when it says it listens: the group joined, each scanner's
    // socket made (rule 44).
    network.heard.awaited(
        0,
        "the responder listening",
        |line| line["mdns"] == json!("listening"),
        Timeout::Start.duration(),
    );
    network
}

/// What `ada`'s app says of one call, `arguments` after the socket: each
/// line read as JSON.
fn scan_service_answers(desktop: &Desktop, arguments: &str) -> Vec<Value> {
    let said = desktop.as_ada(&asking_the_service(arguments));
    println!("ask-scanner {arguments}:\n{said}");
    said.lines()
        .map(|line| {
            atomos_json::from_str(line)
                .unwrap_or_else(|_| panic!("no line of JSON: {line}\n{said}"))
        })
        .collect()
}

/// The replies among `lines`.
fn replies(lines: &[Value]) -> Vec<&Value> {
    lines
        .iter()
        .filter(|line| line["reply"].is_object())
        .collect()
}

/// The one reply of a call that has one.
fn reply(lines: &[Value]) -> &Value {
    let replies = replies(lines);
    assert_eq!(replies.len(), 1, "{lines:?}");
    &replies[0]["reply"]
}

/// The ids a listing's reply holds, each with whether it speaks TLS.
fn scanners_listed(reply: &Value) -> BTreeSet<(String, bool)> {
    reply["parameters"]["scanners"]
        .as_array()
        .unwrap_or_else(|| panic!("no scanners in {reply}"))
        .iter()
        .map(|scanner| {
            (
                scanner["id"].as_str().unwrap_or_default().to_owned(),
                scanner["secure"].as_bool().unwrap_or_default(),
            )
        })
        .collect()
}

/// The ten, each over TLS.
fn the_ten() -> BTreeSet<(String, bool)> {
    (1..=COUNT).map(|index| (id(index), true)).collect()
}

/// The median, the 95th percentile and the most of `samples`, in their
/// unit, each by the one definition of a quantile ([`Sample::quantile`],
/// Hyndman and Fan's eighth).
fn median_tail_and_most(samples: &[u64]) -> (f64, f64, f64) {
    let samples: Vec<i64> = samples
        .iter()
        .map(|&sample| i64::try_from(sample).expect("a sample within i64"))
        .collect();
    let sample = Sample::of_integers(&samples).expect("a sample or more");
    (
        sample.median(),
        sample.quantile(Level::percent::<95>()),
        sample.most(),
    )
}

/// SC-2: [`SAMPLES`] listings, a second apart, each holding the ten, and
/// every query the scanners heard about them a legacy unicast one, each
/// answer sent from the scanner's own address to the query's source alone;
/// the time each listing took said, the first -- the service's start by
/// its socket -- apart.
pub(crate) fn ten_scanners_are_listed(desktop: &Desktop, network: &Network) {
    let mark = network.heard.count();
    let said = desktop.as_ada(&format!(
        "for i in $(seq {SAMPLES}); do {} || exit 1; sleep 1; done",
        asking_the_service("ListScanners")
    ));
    let lines: Vec<Value> = said
        .lines()
        .map(|line| atomos_json::from_str(line).unwrap_or_else(|_| panic!("{line}\n{said}")))
        .collect();
    let replies = replies(&lines);
    assert_eq!(replies.len(), SAMPLES, "{said}");
    let took: Vec<u64> = replies
        .iter()
        .map(|line| line["took"].as_u64().expect("how long it took"))
        .collect();
    for (sample, line) in replies.iter().enumerate() {
        println!(
            "{MEASURED} listed sample={sample} took={:.6}s scanners={}",
            seconds(took[sample]),
            line["reply"]["parameters"]["scanners"]
        );
        assert_eq!(line["reply"]["error"], Value::Null, "{line}");
        assert_eq!(
            scanners_listed(&line["reply"]),
            the_ten(),
            "sample {sample}: {line}"
        );
    }
    legacy_queries_answered_by_each_scanner(network, mark);
    let (median, p95, most) = median_tail_and_most(&took[1..]);
    println!(
        "{MEASURED} listed first={:.6}s warm_p50={:.6}s warm_p95={:.6}s warm_max={:.6}s",
        seconds(took[0]),
        median / 1e6,
        p95 / 1e6,
        most / 1e6,
    );
}

/// The queries the scanners heard about eSCL from the `mark`th line on:
/// every one a legacy unicast query, from a port other than 5353, and
/// every answer to one sent from the answering scanner's own address and
/// port 5353 to its source -- ten scanners answering each.
fn legacy_queries_answered_by_each_scanner(network: &Network, mark: usize) {
    // Every answer is said before the listing that waited for it ended, but
    // comes to the test over ssh as it may: waited for, each query's ten.
    let lines = network.heard.settled(
        mark,
        "ten answers to each query",
        |lines| {
            let (asked, answered) = queries_and_answers(lines);
            asked.len() >= SAMPLES
                && asked
                    .iter()
                    .all(|query| answerers(query, &answered).len() == COUNT)
        },
        Timeout::Answer.duration(),
    );
    let (asked, answered) = queries_and_answers(&lines);
    for query in &asked {
        let from = query["from"].as_str().expect("its source");
        assert!(
            !from.ends_with(":5353"),
            "a query from the mDNS port: {query}"
        );
    }
    for answer in &answered {
        let index = answer["scanner"].as_u64().expect("its scanner");
        let index = usize::try_from(index).expect("a scanner's number");
        assert_eq!(
            answer["sentFrom"],
            json!(format!("{}:5353", address(index))),
            "{answer}"
        );
        assert!(
            asked.iter().any(|query| query["from"] == answer["to"]),
            "an answer to no query of a browse's: {answer}"
        );
    }
    println!(
        "{MEASURED} mdns queries={} answers={}",
        asked.len(),
        answered.len()
    );
}

/// The queries about eSCL's services among `lines`, as `serve-scanners`
/// says what it heard, and every answer it sent.
fn queries_and_answers(lines: &[Value]) -> (Vec<&Value>, Vec<&Value>) {
    let escl = |line: &&Value| {
        line["questions"].as_array().is_some_and(|asked| {
            asked.iter().any(|question| {
                question
                    .as_str()
                    .is_some_and(|question| question.starts_with("_uscan"))
            })
        })
    };
    let asked = lines
        .iter()
        .filter(|line| line["mdns"] == json!("asked"))
        .filter(escl)
        .collect();
    let answered = lines
        .iter()
        .filter(|line| line["mdns"] == json!("answered"))
        .collect();
    (asked, answered)
}

/// The numbers of the scanners among `answered` that answered `query`, to
/// its source.
fn answerers(query: &Value, answered: &[&Value]) -> BTreeSet<u64> {
    answered
        .iter()
        .filter(|answer| answer["to"] == query["from"])
        .filter_map(|answer| answer["scanner"].as_u64())
        .collect()
}

/// The scanner numbered `index` refused until its key is confirmed, the
/// key the service names the one the scanner says it has, and spoken to
/// once it is confirmed.
pub(crate) fn a_key_is_confirmed_as_the_scanner_shows_it(
    desktop: &Desktop,
    network: &Network,
    index: usize,
) {
    let shown = network.scanner(index);
    let scanner = json!({ "scanner": id(index) }).to_string();
    let refused = scan_service_answers(desktop, &format!("GetCapabilities '{scanner}'"));
    let refused = reply(&refused);
    assert_eq!(
        refused["error"],
        json!("de.ts13.atomos.Scanner.KeyUnconfirmed"),
        "{refused}"
    );
    assert_eq!(refused["parameters"]["fingerprint"], shown["fingerprint"]);
    assert_eq!(refused["parameters"]["keySha256"], shown["keySha256"]);
    let confirmed = json!({ "scanner": id(index), "fingerprint": shown["fingerprint"] });
    let confirmed = scan_service_answers(desktop, &format!("ConfirmKey '{confirmed}'"));
    assert_eq!(reply(&confirmed)["error"], Value::Null, "{confirmed:?}");
    let capabilities = scan_service_answers(desktop, &format!("GetCapabilities '{scanner}'"));
    let capabilities = reply(&capabilities);
    assert_eq!(capabilities["error"], Value::Null, "{capabilities}");
    assert_eq!(
        capabilities["parameters"]["makeAndModel"],
        json!("Canon LiDE 400")
    );
}

/// The command that stands the [`COUNT`] scanners up on [`FAR`], the one
/// numbered [`HELD`] holding its pages in flight.
fn standing_the_scanners() -> String {
    let scanners: Vec<String> = (1..=COUNT)
        .map(|index| {
            let held = if index == HELD { ":held" } else { "" };
            format!("{}/24{held}", address(index))
        })
        .collect();
    format!("{TESTD} serve-scanners {FAR} {}", scanners.join(" "))
}

/// The command that asks the scan service at its socket, as an app asks
/// it, `arguments` after the socket.
fn asking_the_service(arguments: &str) -> String {
    format!("{TESTD} ask-scanner {SCAND_SOCKET} {arguments}")
}

/// The parameters of a scan of the platen of the scanner numbered `index`.
fn scan_of(index: usize) -> String {
    json!({ "scanner": id(index), "input": "platen" }).to_string()
}

/// A scan whose page is read whole from its descriptor: the scanner's own
/// page, byte for byte, and the scan ended with its one page.
fn scanned_whole(desktop: &Desktop, network: &Network, index: usize) {
    let lines = scan_service_answers(desktop, &format!("--more Scan '{}'", scan_of(index)));
    let page = lines
        .iter()
        .find(|line| line["read"].is_u64())
        .unwrap_or_else(|| panic!("no page read: {lines:?}"));
    assert_eq!(page["read"], json!(PAGE), "{page}");
    assert_eq!(page["ended"], json!("end"), "{page}");
    assert_eq!(page["sha256"], network.scanner(index)["page"]["sha256"]);
    let last = replies(&lines)
        .last()
        .map(|line| line["reply"].clone())
        .expect("a reply");
    assert_eq!(last["error"], Value::Null, "{last}");
    assert_eq!(last["parameters"]["pages"], json!(1), "{last}");
}

/// A page of the scanner numbered [`WHOLE`] read whole.
pub(crate) fn a_page_is_scanned_whole(desktop: &Desktop, network: &Network) {
    let from = network.heard.count();
    scanned_whole(desktop, network, WHOLE);
    network.heard(
        from,
        WHOLE,
        "POST /eSCL/ScanJobs",
        Timeout::Answer.duration(),
    );
}

/// SC-8: the app goes in the middle of a held page, and the next request
/// the scanner hears after the page's is its job's `DELETE` -- the delay
/// said as a measurement; that the scanner takes the next job is the next
/// step's.
pub(crate) fn a_scan_ended_by_its_app_cancels_its_job(desktop: &Desktop, network: &Network) {
    let from = network.heard.count();
    let lines = scan_service_answers(
        desktop,
        &format!(
            "--more --close-after {GOING_AFTER} Scan '{}'",
            scan_of(HELD)
        ),
    );
    let going = lines
        .iter()
        .find(|line| line["closing"].is_u64())
        .unwrap_or_else(|| panic!("the app never went: {lines:?}"));
    assert_eq!(going["closing"], json!(GOING_AFTER));
    let deleted = network.heard(
        from,
        HELD,
        "DELETE /eSCL/ScanJobs/",
        Timeout::Answer.duration(),
    );
    // The requests in the order the scanner heard them -- a line is said
    // after its request is heard, so its moment is no order: the page's
    // request, then at once its job's cancel, nothing between.
    let heard: Vec<String> = network
        .heard
        .lines
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .iter()
        .skip(from)
        .filter(|line| line["scanner"] == json!(HELD))
        .filter_map(|line| line["heard"].as_str().map(str::to_owned))
        .collect();
    let cancel = heard
        .iter()
        .position(|request| request.starts_with("DELETE /eSCL/ScanJobs/"))
        .expect("the DELETE among them");
    assert!(
        cancel > 0 && heard[cancel - 1].ends_with("/NextDocument"),
        "the cancel right after the page's request: {heard:?}"
    );
    assert!(
        at(&deleted) >= at(going),
        "the DELETE said before the app went"
    );
    println!(
        "{MEASURED} cancelled going={} delete={} after={:.6}s",
        at(going),
        at(&deleted),
        seconds(at(&deleted).saturating_sub(at(going)))
    );
}

/// SC-7: the far end of the wire set down while a page of the scanner
/// numbered [`HELD`] is held in flight -- which also shows the scanner, one
/// of one job at a time, took a job again after its cancel (SC-8) -- and
/// the scan ends as `Unreachable` after the loss and within
/// [`NOTICED_WITHIN`], its page cut short; the wire up again, the ten are
/// listed again.
pub(crate) fn a_network_lost_mid_page_ends_the_scan(desktop: &Desktop, network: &mut Network) {
    let from = network.heard.count();
    let app = desktop.started(
        "ada",
        &format!(
            "exec {}",
            asking_the_service(&format!("--more Scan '{}'", scan_of(HELD)))
        ),
    );
    let (mut app, said) = Driven::from(app, "ask-scanner", "ask-scanner!");
    // Mid-page: the scanner sends the page, and the app has its descriptor.
    let posted = network.heard(
        from,
        HELD,
        "POST /eSCL/ScanJobs",
        Timeout::Answer.duration(),
    );
    network.heard(
        from,
        HELD,
        "GET /eSCL/ScanJobs/",
        Timeout::Answer.duration(),
    );
    said.awaited(
        0,
        "the page's descriptor",
        |line| line["reply"]["parameters"]["descriptor"].is_u64(),
        Timeout::Answer.duration(),
    );
    let mark = network.heard.count();
    network.order("link down");
    let down = network.heard.awaited(
        mark,
        "the link down",
        |line| line["link"] == json!("down"),
        Timeout::Answer.duration(),
    );
    let lost = down["asked"].as_u64().expect("the moment it was asked");
    let ended = said.awaited(
        0,
        "the scan's end",
        |line| line["reply"]["error"].is_string(),
        Timeout::Answer.duration(),
    );
    assert!(app.stopped(), "the app never ended");
    let page = said.awaited(
        0,
        "the page as far as it came",
        |line| line["read"].is_u64(),
        Duration::ZERO,
    );
    let read = page["read"].as_u64().expect("its bytes");
    assert!(
        read > 0 && read <= HELD_AFTER && page["ended"] == json!("end"),
        "mid-page, its descriptor closed: {page}"
    );
    let delay = at(&ended).saturating_sub(lost);
    println!(
        "{MEASURED} lost posted={} down={lost} ended={} after={:.6}s {}",
        at(&posted),
        at(&ended),
        seconds(delay),
        ended["reply"]
    );
    assert_eq!(
        ended["reply"]["error"],
        json!("de.ts13.atomos.Scanner.Unreachable"),
        "{ended}"
    );
    assert!(
        at(&ended) > lost,
        "the scan ended before the network was lost"
    );
    assert!(
        delay <= NOTICED_WITHIN,
        "the scan ended {:.6} s after the network was lost",
        seconds(delay)
    );
    // Its cause, as the service says it: the connection died with its
    // network, ended by its user timeout -- not a refusal, a reset or a
    // bound of the request's own. The kernel ends it with the soft error
    // it recorded meanwhile where it has one, else `ETIMEDOUT`
    // (`tcp_write_err`): `EHOSTUNREACH` where the scanner's address could
    // no longer be resolved on the wire, which the wire's end going down
    // makes in some runs and not in others.
    let cause = desktop.line_of(
        &scand_lines(),
        |line| line.contains(&format!("scanner {}: ", id(HELD))),
        Timeout::Answer.duration(),
    );
    println!("{MEASURED} lost cause {cause}");
    assert!(
        cause.contains("Connection timed out (os error 110)")
            || cause.contains("No route to host (os error 113)"),
        "{cause}"
    );
    listed_again(desktop, network);
}

/// The wire back: the far end set up again, and the ten listed again once
/// it is.
fn listed_again(desktop: &Desktop, network: &mut Network) {
    let mark = network.heard.count();
    network.order("link up");
    network.heard.awaited(
        mark,
        "the link up",
        |line| line["link"] == json!("up"),
        Timeout::Answer.duration(),
    );
    let until = Instant::now() + Timeout::Answer.duration();
    loop {
        let lines = scan_service_answers(desktop, "ListScanners");
        let found = scanners_listed(reply(&lines));
        if found == the_ten() {
            println!("{MEASURED} listed again at={}", lines.last().map_or(0, at));
            break;
        }
        // Asked again as soon as the browse before ends: each waits out
        // its own window for answers, which paces the asking.
        assert!(
            Instant::now() < until,
            "the ten were not listed again: {found:?}"
        );
    }
}

/// M22.96: the scanner numbered [`MOVING`] moved to [`MOVED_TO`], its key
/// and UUID kept, and scanned from with no listing between -- the service's
/// journal saying where it found it again.
pub(crate) fn a_scanner_that_moved_is_found_again(desktop: &Desktop, network: &mut Network) {
    let mark = network.heard.count();
    network.order(&format!("move {MOVING} {MOVED_TO}/24"));
    let moved = network.heard.awaited(
        mark,
        "the scanner moved",
        |line| line["moved"].is_string(),
        Timeout::Answer.duration(),
    );
    assert_eq!(moved["moved"], json!(format!("{MOVED_TO}:443")));
    let from = network.heard.count();
    scanned_whole(desktop, network, MOVING);
    network.heard(
        from,
        MOVING,
        "POST /eSCL/ScanJobs",
        Timeout::Answer.duration(),
    );
    let found = desktop.line_of(
        &scand_lines(),
        |line| {
            line.contains(&format!(
                "the scanner {} could not be reached at {}:443, and was found again at \
                 {MOVED_TO}:443",
                id(MOVING),
                address(MOVING)
            ))
        },
        Timeout::Answer.duration(),
    );
    println!("{MEASURED} found again {found}");
}

/// The service's own process's sockets, as root reads them: its process
/// id, a line for each of its descriptors, and the rows of its own
/// network namespace's tables of UDP, TCP and Unix sockets, each after its
/// table's name.
fn sockets() -> String {
    format!(
        "pid=$(systemctl show -p MainPID --value {SCAND_UNIT})\n\
         echo \"pid $pid\"\n\
         for fd in /proc/$pid/fd/*; do echo \"fd ${{fd##*/}} $(readlink $fd)\"; done\n\
         for table in udp udp6 tcp tcp6 unix; do\n\
         sed \"1d; s/^/$table /\" /proc/$pid/net/$table\n\
         done"
    )
}

/// What the service's sockets are, as [`sockets`] says them: those of its
/// descriptors that are UDP's or listen on TCP, each said; and those of its
/// Unix sockets that listen, each by its path.
fn listening(said: &str) -> (Vec<String>, Vec<String>) {
    let own: BTreeSet<&str> = said
        .lines()
        .filter_map(|line| line.strip_prefix("fd "))
        .filter_map(|line| line.split_once(" socket:["))
        .filter_map(|(_, inode)| inode.strip_suffix(']'))
        .collect();
    let mut inet = Vec::new();
    let mut unix = Vec::new();
    for line in said.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        match fields.as_slice() {
            [
                table @ ("udp" | "udp6" | "tcp" | "tcp6"),
                _,
                local,
                _,
                state,
                _,
                _,
                _,
                _,
                _,
                inode,
                ..,
            ] if own.contains(inode) => {
                // Any UDP socket -- a browse's left open, one on the mDNS
                // port -- or a TCP one in LISTEN, 0A (the kernel's
                // tcp_states.h).
                if table.starts_with("udp") || *state == "0A" {
                    inet.push(format!("{line} (local {local})"));
                }
            }
            ["unix", _, _, _, flags, _, _, inode, path, ..]
                if own.contains(inode) && *flags == "00010000" =>
            {
                unix.push((*path).to_owned());
            }
            _ => {}
        }
    }
    (inet, unix)
}

/// SC-2: right after a listing, while the service runs -- its idle minute
/// begun -- no socket of its own process is a UDP one or listens on TCP;
/// the control: its Varlink socket, the one it listens on, is found among
/// its descriptors so. The moment the listing's app said its last line:
/// the service's last connection.
pub(crate) fn no_listener_of_the_service_is_left(desktop: &Desktop) -> u64 {
    let lines = scan_service_answers(desktop, "ListScanners");
    assert_eq!(scanners_listed(reply(&lines)), the_ten(), "{lines:?}");
    let said = desktop.as_root(&sockets());
    println!("{MEASURED} sockets\n{said}");
    // What the service has held in memory at most since it started, every
    // step's scans before this one taken -- a measurement beside its unit's
    // `MemoryMax=`, recorded with the others (measurement 0328).
    let memory = desktop.as_root(&format!(
        "systemctl show -p MemoryPeak,MemoryCurrent,MemoryMax {SCAND_UNIT}"
    ));
    println!(
        "{MEASURED} memory {}",
        memory.split_whitespace().collect::<Vec<_>>().join(" ")
    );
    assert!(
        said.lines()
            .any(|line| line.starts_with("pid ") && line != "pid 0"),
        "the service ran no more when its sockets were read\n{said}"
    );
    let (inet, unix) = listening(&said);
    assert_eq!(unix, [SCAND_SOCKET], "the control: its own socket\n{said}");
    assert_eq!(inet, [] as [String; 0], "a socket of the service's left");
    lines.last().map(at).expect("a line")
}

/// SC-17: the service gone a minute after `last`, when its last connection
/// ended, and not before -- as systemd says when it went.
pub(crate) fn the_service_ends_when_idle(desktop: &Desktop, last: u64) {
    let shown =
        format!("systemctl show -p ActiveState,InactiveEnterTimestampMonotonic {SCAND_UNIT}");
    // The wall clock's second now, from which on systemd's word of the
    // service's end is waited for -- unless it has gone already.
    let now = desktop.as_root(&format!("date +%s; {shown}"));
    if !now.contains("ActiveState=inactive") {
        let since = now.lines().next().unwrap_or_default().trim();
        let went = desktop.line_of(
            &format!("UNIT={SCAND_UNIT} --since=@{since}"),
            |line| line.contains("Deactivated") || line.contains("Failed"),
            Timeout::Boot.duration(),
        );
        println!("{MEASURED} idle {went}");
    }
    let gone = desktop.as_root(&shown);
    assert!(gone.contains("ActiveState=inactive"), "{gone}");
    let went: u64 = gone
        .lines()
        .find_map(|line| line.strip_prefix("InactiveEnterTimestampMonotonic="))
        .and_then(|micros| micros.trim().parse().ok())
        .unwrap_or_else(|| panic!("no moment it went: {gone}"));
    let idle = went.saturating_sub(last);
    println!(
        "{MEASURED} idle last={last} went={went} after={:.6}s",
        seconds(idle)
    );
    let patience = u64::try_from(Timeout::Answer.duration().as_micros()).unwrap_or(u64::MAX);
    assert!(
        idle >= IDLE,
        "gone {:.6} s after its last connection",
        seconds(idle)
    );
    assert!(
        idle <= IDLE + patience,
        "still there {:.6} s after its last connection",
        seconds(idle)
    );
}

/// The scan service's lines, as journalctl matches them: by the name the
/// program says them under, which comes with each line -- never by its
/// unit, which journald reads from the sender's `/proc` as it takes the
/// line. The service is socket-activated and ends once idle: a line said
/// just before it ended has no unit (decision 0256 §1, stated openly
/// there).
fn scand_lines() -> String {
    format!("SYSLOG_IDENTIFIER={}", atomos_programs::SCAND.name)
}

/// Everything the service said in the journal, for the test's log.
pub(crate) fn the_service_s_journal(desktop: &Desktop) {
    for line in desktop.journal(&scand_lines()).lines() {
        println!("{MEASURED} service {line}");
    }
}

impl Network {
    /// The network ended -- its program told so by the end of its input,
    /// and waited for -- and how much it said counted for the test's log.
    pub(crate) fn ended(mut self) {
        drop(self.orders.take());
        self.program.stopped();
        let lines = self
            .heard
            .lines
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let ended = lines.iter().any(|line| line["ended"].is_string());
        let answering = lines
            .iter()
            .any(|line| line["mdns"] == json!("ended") && line["why"] == json!("the orders ended"));
        println!(
            "{MEASURED} serve-scanners said {} lines, ended by its orders' end: {ended}, its \
             responder with them: {answering}",
            lines.len()
        );
        // It ends as one program, every thread it started waited for: what
        // its measured run counts is the same in every run.
        assert!(
            ended && answering,
            "serve-scanners did not end by its orders' end"
        );
    }
}

// Requirement: the acceptance tells the service's own listeners -- UDP
// sockets, TCP ones listening, Unix ones listening -- by the descriptors
// its process holds, never by a scan of the machine's, so that no
// listener left (SC-2) is judged of the service alone. Technique:
// partition -- a socket of each kind of the process's own, one not its
// own, and none listening. Oracle: specification -- the rows of the
// kernel's tables as proc(5) writes them, and which are the process's.
#[test]
fn a_process_s_listeners_are_told_by_its_own_descriptors() {
    // The rows of the kernel's tables as the service's process reads them,
    // one socket of each kind: its own bound to 5353, a browse's left open
    // on an ephemeral port, one listening on TCP and one connected to a
    // scanner; another's -- no descriptor of its own -- listening too; and
    // its Varlink socket.
    let said = "pid 812\n\
        fd 0 /dev/null\n\
        fd 3 socket:[1001]\n\
        fd 4 socket:[1002]\n\
        fd 5 socket:[1003]\n\
        fd 6 socket:[1005]\n\
        udp   7: 00000000:14E9 00000000:0000 07 00000000:00000000 00:00000000 00000000   997        0 1002 2 0000000000000000 0\n\
        udp   8: 00000000:B0C2 00000000:0000 07 00000000:00000000 00:00000000 00000000   997        0 1005 2 0000000000000000 0\n\
        tcp   0: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000   997        0 1003 1 0000000000000000 100 0 0 10 0\n\
        tcp   1: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2001 1 0000000000000000 100 0 0 10 0\n\
        tcp6  2: 00000000000000000000000001000000:01BB 00000000000000000000000001000000:9C40 01 00000000:00000000 00:00000000 00000000   997        0 1001 1 0000000000000000 20 4 0 10 -1\n\
        unix 0000000000000000: 00000002 00000000 00010000 0001 01 1001 /run/atomos-scand/de.ts13.atomos.Scanner\n\
        unix 0000000000000000: 00000002 00000000 00010000 0001 01 3001 /run/other\n";
    let (inet, unix) = listening(said);
    assert_eq!(inet.len(), 3, "{inet:?}");
    assert!(inet[0].contains(" 1002 "), "{inet:?}");
    assert!(inet[0].ends_with("(local 00000000:14E9)"), "{inet:?}");
    assert!(inet[1].contains(" 1005 "), "{inet:?}");
    assert!(inet[2].contains(" 1003 "), "{inet:?}");
    assert_eq!(unix, ["/run/atomos-scand/de.ts13.atomos.Scanner"]);
    // Nothing listening: nothing said, and the control still found.
    let quiet = "pid 812\nfd 3 socket:[1001]\n\
        unix 0000000000000000: 00000002 00000000 00010000 0001 01 1001 /run/atomos-scand/de.ts13.atomos.Scanner\n";
    assert_eq!(
        listening(quiet),
        (Vec::new(), vec![SCAND_SOCKET.to_owned()])
    );
}

// Requirement: the listings' median and 95th percentile the acceptance
// says (SC-2) are Hyndman and Fan's eighth definition's, and their most
// the most. Technique: boundary -- the nineteen warm listings, five
// samples, an even count, one sample alone. Oracle: specification, worked
// by hand: of n samples in order, the p quantile lies at the position
// (n + 1/3) p + 1/3, between the samples either side, and is the most
// beyond the nth. Of 1 to 19, the median at 9.667 + 0.333 = 10, the 10th,
// 10; the 95th percentile at 18.367 + 0.333 = 18.7, seven tenths of the
// way from the 18th to the 19th, 18.7. Of five, the median at 3, the
// third, 3; the 95th percentile at 5.4, beyond the fifth, the most, 5. Of
// four, the median at 2.5, the mean of the second and the third, 3 (the
// nearest rank read the second, 2). One sample is each of them.
#[test]
fn a_percentile_is_hyndman_and_fan_s_eighth() {
    let warm: Vec<u64> = (1..=19).collect();
    let (median, p95, most) = median_tail_and_most(&warm);
    assert_eq!(median, 10.0);
    assert!((p95 - 18.7).abs() < 1e-9, "{p95}");
    assert_eq!(most, 19.0);
    assert_eq!(median_tail_and_most(&[5, 1, 4, 2, 3]), (3.0, 5.0, 5.0));
    assert_eq!(median_tail_and_most(&[5, 1, 4, 2]).0, 3.0);
    assert_eq!(median_tail_and_most(&[7]), (7.0, 7.0, 7.0));
}

// Requirement: the acceptance counts as a listing's answers those the
// scanners sent to its query's source alone, and as its queries those
// about eSCL's services (SC-2). Technique: partition -- a query about
// eSCL and one about another service; answers to its source, one twice,
// and one elsewhere; a line of another kind. Oracle: specification, the
// lines `serve-scanners` says.
#[test]
fn a_query_s_answerers_are_the_scanners_that_answered_it_at_its_source() {
    // The lines `serve-scanners` says of two browses' queries, one about
    // another service, and of the answers.
    let lines = [
        json!({ "mdns": "asked", "from": "10.231.0.1:40001", "questions": ["_uscans._tcp.local 12", "_uscan._tcp.local 12"] }),
        json!({ "mdns": "asked", "from": "10.231.0.1:40002", "questions": ["_ipp._tcp.local 12"] }),
        json!({ "mdns": "answered", "scanner": 1, "to": "10.231.0.1:40001" }),
        json!({ "mdns": "answered", "scanner": 2, "to": "10.231.0.1:40001" }),
        json!({ "mdns": "answered", "scanner": 2, "to": "10.231.0.1:40001" }),
        json!({ "mdns": "answered", "scanner": 3, "to": "10.231.0.1:40003" }),
        json!({ "scanner": 1, "heard": "GET /eSCL/ScannerStatus" }),
    ];
    let (asked, answered) = queries_and_answers(&lines);
    assert_eq!(asked, [&lines[0]], "the query about eSCL alone");
    assert_eq!(answered.len(), 4);
    assert_eq!(answerers(asked[0], &answered), BTreeSet::from([1, 2]));
}

/// Verifies: REQ-ARG-17. Technique: partition -- the scanners stood up,
/// and the service asked with no parameters, with them, and with a scan's
/// flags among them. Oracle: specification (the words the test writes;
/// atomos-testd's own tests read the golden by its tree).
#[test]
fn every_start_of_the_daemon_is_held_for_its_tree() {
    let scanner = json!({ "scanner": id(1) }).to_string();
    let mut starts = Vec::new();
    for (line, command) in [
        (standing_the_scanners(), "serve-scanners"),
        (asking_the_service("ListScanners"), "ask-scanner"),
        (
            asking_the_service(&format!("GetCapabilities '{scanner}'")),
            "ask-scanner",
        ),
        (
            asking_the_service(&format!(
                "--more --close-after {GOING_AFTER} Scan '{}'",
                scan_of(HELD)
            )),
            "ask-scanner",
        ),
    ] {
        // The shell's words: a single-quoted word whole, as systemd reads it.
        let commands = atomos_testkit_programs::command_line::unit_command(&line)
            .unwrap_or_else(|why| panic!("{why}"));
        let [(_, words)] = commands.as_slice() else {
            panic!("one command: {line}");
        };
        let own = crate::acceptance::testd_held::testd_words(words);
        assert_eq!(own.first().map(String::as_str), Some(command), "{line}");
        starts.push(own);
    }
    crate::acceptance::testd_held::held_by_testd("scanners", &starts);
}
