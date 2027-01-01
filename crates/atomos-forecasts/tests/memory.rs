// SPDX-License-Identifier: Apache-2.0

//! The service's memory at its worst, held to the ceiling its unit sets
//! (`MemoryMax=`, read from the unit itself): as many calls at once as the
//! program answers, each for a cell of its own, each fetched and answered
//! with the largest answer the service reads -- a mebibyte unpacked, a
//! forecast of the most steps held, padded with what the reader passes over
//! -- all arriving together: packed with gzip as MET packs it, to a few
//! kilobytes, and in stored blocks, which do not compress, so that the
//! packed answer is near the mebibyte read too and held beside the one
//! unpacked. The service runs in a
//! process of its own, this test started again, so that the peak it reads
//! is the service's and not the publisher's.

mod common;

use std::io::Write as _;
use std::path::Path;
use std::sync::{Arc, Condvar, Mutex, PoisonError};

use atomos_archive_encoder::{Encoder, Encoding};
use atomos_archive_methods::Gzip;
use atomos_cryptography::tls::Server;
use atomos_forecasts::cell::Cell;
use atomos_forecasts::fetch::{Fetcher, LARGEST_TRANSFER};
use atomos_forecasts::interface::Request;
use atomos_forecasts::program::{CONNECTIONS, CONNECTIONS_A_USER};
use atomos_forecasts::service::{Answer, Service};
use atomos_forecasts_interface::forecast::{LARGEST, STEPS};
use atomos_json::{Value, json};
use atomos_testkit::http::{self, Asked, Greeting, Origin, Settings};
use atomos_testkit::timeout::Timeout;

use common::{Moved, PATH, Said, cache_in, oslo_answer, packed, unchecked};

/// The variable that makes this test binary the service whose memory is
/// measured, naming the directory the two share.
const CHILD: &str = "ATOMOS_FORECASTS_MEMORY_CHILD";

/// The service's unit, whose memory ceiling the measurement is held to.
const SERVICE_UNIT: &str = include_str!("../data/atomos-forecasts.service");

/// The test, by the name the child is started with.
const NAME: &str = "as_many_fetches_of_the_largest_answer_at_once_as_answered_stay_under_the_unit_s_memory_ceiling";

/// The largest answer the service reads, `length` bytes long: MET's
/// entries for Oslo, as many steps as a forecast holds, each an hour after
/// the one before, and then a field MET does not send of the objects that
/// cost the most held whole -- one field each.
fn largest(length: usize) -> Vec<u8> {
    let mut answer: Value = atomos_json::from_slice(&oslo_answer()).expect("JSON");
    let entries = answer["properties"]["timeseries"]
        .as_array()
        .expect("a list")
        .clone();
    // Each entry but the last, which holds the instant alone.
    let full = &entries[..entries.len() - 1];
    answer["properties"]["timeseries"] = Value::Array(
        (0..STEPS)
            .map(|hour| {
                let mut entry = full[hour % full.len()].clone();
                entry["time"] = json!(format!(
                    "2026-12-{:02}T{:02}:00:00Z",
                    1 + hour / 24,
                    hour % 24
                ));
                entry
            })
            .collect(),
    );
    // The answer's closing brace, after a field of the padding.
    let mut text = answer.to_string().into_bytes();
    text.pop();
    text.extend_from_slice(br#","padding":["#);
    let one = br#"{"":0},"#;
    let count = (length - text.len() - 2) / one.len();
    text.extend(one.repeat(count));
    text.pop();
    text.extend_from_slice(b"]}");
    text.resize(length, b' ');
    text
}

/// `bytes` packed with gzip in stored blocks, which hold them as they are.
fn stored(bytes: &[u8]) -> Vec<u8> {
    let mut packing = Encoder::new(Encoding::Gzip(Gzip(0)), Vec::new()).expect("an encoder");
    packing.write_all(bytes).expect("packed");
    packing.finish().expect("packed")
}

/// The largest answer whose stored packing is read: as long as its
/// packing's blocks and frame leave room for within [`LARGEST_TRANSFER`].
fn largest_stored() -> Vec<u8> {
    let frame = stored(&largest(LARGEST)).len() - LARGEST;
    let packed = stored(&largest(LARGEST - frame));
    let transfer = usize::try_from(LARGEST_TRANSFER).expect("a length");
    assert!(
        (transfer - 64..=transfer).contains(&packed.len()),
        "{} bytes packed",
        packed.len()
    );
    packed
}

/// The publisher MET is stood for by: over TLS, as `tls` speaks it, each
/// request answered with `packed` once `count` requests were read, as
/// `asked` counts them -- so that every answer is read at once.
struct Gathering {
    tls: Arc<Server>,
    packed: Vec<u8>,
    count: usize,
    asked: (Mutex<usize>, Condvar),
}

impl Origin for Gathering {
    fn greeting(&self) -> Greeting {
        Greeting::Tls(Arc::clone(&self.tls))
    }

    fn answer(&self, _: &Asked<'_>) -> http::Answer {
        let (counted, all) = &self.asked;
        let mut read = counted.lock().unwrap_or_else(PoisonError::into_inner);
        *read += 1;
        all.notify_all();
        let (read, waited) = all
            .wait_timeout_while(read, Timeout::Answer.duration(), |read| *read < self.count)
            .unwrap_or_else(PoisonError::into_inner);
        assert!(!waited.timed_out(), "{} of {} asked", *read, self.count);
        drop(read);
        http::Answer::new(200)
            .with("Content-Encoding", "gzip")
            .with_body(self.packed.clone())
    }
}

/// A publisher on the loopback that stands for MET, answering each of
/// `count` connections at once with `packed`, once all `count` asked: the
/// server, the address to ask, and the certificate to trust.
fn gathering(packed: Vec<u8>, count: usize) -> (http::Server<Gathering>, String, String) {
    let tls = Arc::new(Server::self_certified("localhost").expect("a server"));
    let pem = tls.certificate().to_owned();
    let server = http::Server::start(
        Gathering {
            tls,
            packed,
            count,
            asked: (Mutex::new(0), Condvar::new()),
        },
        Settings {
            at_once: count,
            ..Settings::closing("the publisher MET is stood for by")
        },
    );
    let url = format!("https://localhost:{}{PATH}", server.address().port());
    (server, url, pem)
}

/// The service, asked by [`CONNECTIONS`] callers at once -- each user with
/// [`CONNECTIONS_A_USER`] of them, as the program admits them -- and each
/// answer's reply made as the program sends it; then its peak, as the
/// kernel counts the process's resident memory (`VmHWM`), written to
/// `directory`.
fn measured(directory: &Path) {
    let read = |name: &str| std::fs::read_to_string(directory.join(name)).expect("handed");
    let cache = directory.join("cache");
    std::fs::create_dir(&cache).expect("made");
    let url = read("url");
    let fetcher = Fetcher::new(
        atomos_https::Client::trusting_only(
            atomos_http_agent::policy::FORECASTS,
            &read("pem"),
            atomos_cryptography::tls::revocation::Authority::Project,
            unchecked(),
        )
        .expect("a client")
        .reaching(&url),
        &url,
    );
    let said = Said::default();
    let service = Arc::new(Service::new(
        cache_in(&cache),
        fetcher,
        Moved::new().clock(),
        said.journal(),
    ));
    let callers: Vec<_> = (0..CONNECTIONS)
        .map(|index| {
            let service = Arc::clone(&service);
            std::thread::spawn(move || {
                let uid = 1_000 + u32::try_from(index / CONNECTIONS_A_USER).expect("a user");
                // A cell of its own: half a degree north of the one before.
                let north = f64::from(u32::try_from(index).expect("a count")) * 0.5;
                let cell = Cell::of(north, 10.0).expect("a cell");
                let answer = service.answer(Request::Forecast(cell), uid);
                let reply = answer.reply().json();
                (answer, reply.len())
            })
        })
        .collect();
    for caller in callers {
        let (answer, length) = caller.join().expect("answered");
        let Answer::Forecast(forecast) = answer else {
            panic!("a forecast: {answer:?}\n{:?}", said.recording());
        };
        assert_eq!(forecast.steps.len(), STEPS);
        assert!(length > 0);
    }
    let status = std::fs::read_to_string("/proc/self/status").expect("its status");
    let peak = status
        .lines()
        .find_map(|line| line.strip_prefix("VmHWM:"))
        .expect("its peak");
    std::fs::write(directory.join("peak"), peak.trim()).expect("written");
}

/// The unit's `MemoryMax=`, in bytes: a number with `K`, `M` or `G` after
/// it, each 1024 times the one before, as systemd reads it.
fn memory_max(unit: &str) -> u64 {
    let value = unit
        .lines()
        .find_map(|line| line.strip_prefix("MemoryMax="))
        .expect("the unit's MemoryMax=");
    let (number, factor) = match value.as_bytes().last() {
        Some(b'K') => (&value[..value.len() - 1], 1 << 10),
        Some(b'M') => (&value[..value.len() - 1], 1 << 20),
        Some(b'G') => (&value[..value.len() - 1], 1 << 30),
        _ => (value, 1),
    };
    number.parse::<u64>().expect("a number") * factor
}

#[test]
fn the_unit_s_memory_ceiling_is_read_in_bytes() {
    for (unit, bytes) in [
        ("[Service]\nMemoryMax=96M\n", 96 << 20),
        ("MemoryMax=2G", 2 << 30),
        ("MemoryMax=512K", 512 << 10),
        ("MemoryMax=4096", 4_096),
    ] {
        assert_eq!(memory_max(unit), bytes, "{unit}");
    }
}

#[test]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn as_many_fetches_of_the_largest_answer_at_once_as_answered_stay_under_the_unit_s_memory_ceiling()
{
    if let Some(directory) = std::env::var_os(CHILD) {
        measured(Path::new(&directory));
        return;
    }
    let answer = largest(LARGEST);
    assert_eq!(answer.len(), LARGEST);
    let ceiling = memory_max(SERVICE_UNIT);
    let peaks: Vec<(&str, usize, u64)> = [
        ("compressed", packed(&answer)),
        ("stored", largest_stored()),
    ]
    .into_iter()
    .map(|(case, packed)| (case, packed.len(), peak(packed)))
    .collect();
    for (case, length, kib) in &peaks {
        eprintln!(
            "{CONNECTIONS} fetches at once, {case}, {length} bytes packed: a peak of {kib} KiB \
             resident, the unit's ceiling {} KiB",
            ceiling >> 10
        );
    }
    let past: Vec<_> = peaks
        .iter()
        .filter(|(_, _, kib)| kib << 10 >= ceiling)
        .collect();
    assert!(
        past.is_empty(),
        "{CONNECTIONS} fetches of the largest answer at once peaked past the unit's MemoryMax= \
         of {} KiB: {past:?} (the packing, the bytes packed, the KiB resident)",
        ceiling >> 10
    );
}

/// The peak of the child started on a publisher of `packed`, in KiB.
fn peak(packed: Vec<u8>) -> u64 {
    let (_publisher, url, pem) = gathering(packed, CONNECTIONS);
    let directory = tempfile::Builder::new()
        .prefix("atomos-forecasts-memory-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    std::fs::write(directory.path().join("url"), url).expect("written");
    std::fs::write(directory.path().join("pem"), pem).expect("written");
    let output = atomos_testkit::run::Run::new(std::env::current_exe().expect("this test"))
        .args(["--exact", NAME, "--test-threads=1"])
        .env(CHILD, directory.path())
        .timeout(Timeout::Start)
        .stderr_to_stdout()
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    let peak = std::fs::read_to_string(directory.path().join("peak")).expect("its peak");
    let kib: u64 = peak
        .strip_suffix(" kB")
        .and_then(|kib| kib.parse().ok())
        .unwrap_or_else(|| panic!("a peak in kB: {peak}"));
    kib
}
