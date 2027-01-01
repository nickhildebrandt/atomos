// SPDX-License-Identifier: Apache-2.0

//! The fetch scheduler against hosts of the test's own on the loopback
//! (`atomos_testkit::hosted`): every file kept by its hash whatever the
//! number of connections, large files in ranges, and each way a transfer
//! goes wrong -- a slow host, a connection cut short, a byte changed on the
//! way, a place that has not got the file, a build killed halfway -- met
//! as the module says.

use std::os::unix::fs::MetadataExt as _;
use std::path::Path;
use std::time::{Duration, Instant};

use atomos_cryptography::tls::revocation::{Checked, Unchecked};
use atomos_oci::fetch::controller::MOST;
use atomos_oci::fetch::{
    Error, Fetcher, Scheduler, Settings, TRANSFER_ASKED_AGAIN, Totals, Wanted,
};
use atomos_testkit::hosted::{Fault, Hosted};
use atomos_testkit::timeout::Timeout;
use atomos_testkit::watched::Openings;
use proptest::prelude::*;

/// The SHA-256 of `bytes`, as the cache names a file.
fn sha256(bytes: &[u8]) -> String {
    atomos_hexadecimal::encode(atomos_cryptography::digest::content(bytes))
}

/// `length` bytes no two files of a test share.
fn bytes(seed: u8, length: usize) -> Vec<u8> {
    (0..length)
        .map(|index| u8::try_from(index % 251).unwrap_or(0) ^ seed.wrapping_mul(37))
        .collect()
}

/// A directory of the test's own.
fn directory() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("atomos-fetch-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own")
}

/// Nothing judged by revocation: the hosts of these tests are of their
/// own world, under a root no list names.
fn unchecked() -> Checked {
    Checked::Not(Unchecked::TestAuthority)
}

/// Settings a test waits little under: a short pause before asking again.
fn quick() -> Settings {
    Settings {
        pause: Duration::from_millis(10),
        ..Settings::default()
    }
}

/// `content`, hosted at `path` on `hosted` as `fault` says, wanted into
/// `cache` by its hash.
fn hosted(hosted: &Hosted, cache: &Path, path: &str, content: &[u8], fault: Fault) -> Wanted {
    hosted.host(path, content.to_vec(), fault);
    wanted(&[hosted.url(path)], cache, content)
}

fn wanted(sources: &[String], cache: &Path, content: &[u8]) -> Wanted {
    let sha256 = sha256(content);
    Wanted {
        sources: sources.to_vec(),
        into: cache.join(format!("{sha256}.deb")),
        sha256,
        size: content.len() as u64,
        need: 1,
    }
}

/// What a cache directory holds: every file's name and bytes, in order --
/// once the transfers of cuts superseded, which may still be in flight when
/// a build has its file, have ended and taken their names with them.
fn held(cache: &Path) -> Vec<(String, Vec<u8>)> {
    let _ = atomos_testkit::watched::until(cache, Timeout::Answer.duration(), || {
        !listed(cache).iter().any(|(name, _)| name.starts_with('.'))
    });
    listed(cache)
}

/// Whether the file at `path` holds `least` bytes within `within`, looked
/// at as its directory is written in.
fn grown(path: &Path, least: u64, within: Timeout) -> bool {
    let directory = path.parent().expect("a directory");
    atomos_testkit::watched::until(directory, within.duration(), || {
        std::fs::metadata(path).map_or(0, |metadata| metadata.len()) >= least
    })
}

/// What a cache directory holds now: every file's name and bytes, in order.
fn listed(cache: &Path) -> Vec<(String, Vec<u8>)> {
    let mut held: Vec<(String, Vec<u8>)> = std::fs::read_dir(cache)
        .expect("the cache directory")
        .map(|entry| {
            let entry = entry.expect("an entry");
            (
                entry.file_name().to_string_lossy().into_owned(),
                std::fs::read(entry.path()).expect("its bytes"),
            )
        })
        .collect();
    held.sort();
    held
}

/// Whether a descriptor of this process names the file at `path`, as the
/// kernel lists them (`/proc/self/fd`, `proc_pid_fd(5)`): the same file by
/// its device and inode, whatever name it was opened by. None where no file
/// is there.
fn held_open(path: &Path) -> bool {
    let Ok(file) = std::fs::metadata(path) else {
        return false;
    };
    std::fs::read_dir("/proc/self/fd")
        .expect("this process's descriptors")
        .flatten()
        .any(|entry| {
            std::fs::metadata(entry.path())
                .is_ok_and(|held| held.dev() == file.dev() && held.ino() == file.ino())
        })
}

/// The file `have` handed over, read whole.
fn had(fetcher: &Fetcher, wanted: &Wanted) -> Vec<u8> {
    tried(fetcher, wanted).unwrap_or_else(|why| panic!("{}: {why}", wanted.sources[0]))
}

/// What the fetcher had of `wanted`, or its error, said whole.
fn tried(fetcher: &Fetcher, wanted: &Wanted) -> Result<Vec<u8>, String> {
    let mut file = fetcher
        .have(wanted)
        .map_err(|error| atomos_error::said(&error))?;
    let mut read = Vec::new();
    std::io::Read::read_to_end(&mut file, &mut read).expect("read");
    Ok(read)
}

/// Whether `host` sent its answer of `path` numbered `answer` -- 0 for the
/// first -- a body of `size` bytes, at `rate` bytes a second and a quarter
/// more, and never stood silent for `still`: from its request heard to the
/// end of its last write, as far as it came before the client let it go --
/// the pace a client holds it to, whatever held the host up. Where it did
/// not, what it did: no such answer -- the client never asked again -- or
/// its longest silence and its time against their bounds.
fn kept_its_pace(
    host: &Hosted,
    path: &str,
    answer: usize,
    size: usize,
    rate: u64,
    still: Duration,
) -> Result<(), String> {
    let writes = host.writes(path);
    let Some(answered) = writes.get(answer) else {
        return Err(format!(
            "{path} answered {} times, its answer {} never sent",
            writes.len(),
            answer + 1
        ));
    };
    let silence = answered
        .windows(2)
        .map(|pair| pair[1].end.saturating_duration_since(pair[0].start))
        .max()
        .unwrap_or_default();
    let took = answered.last().map_or(Duration::ZERO, |last| {
        last.end.saturating_duration_since(answered[0].start)
    });
    // The whole body's time at the rate, of which the host is to take no
    // more than four fifths: its pace a quarter above the rate.
    let allowed = Duration::from_secs(u64::try_from(size).unwrap_or(u64::MAX)) * 4
        / u32::try_from(rate * 5).unwrap_or(u32::MAX);
    if silence < still && took <= allowed {
        Ok(())
    } else {
        Err(format!(
            "{path}'s answer {}: silent {silence:?} of {still:?} at the most, \
             {took:?} of {allowed:?}",
            answer + 1
        ))
    }
}

#[test]
fn files_asked_for_ahead_arrive_at_once_each_kept_by_its_hash_and_once() {
    let host = Hosted::start();
    let cache = directory();
    let contents: Vec<Vec<u8>> = (0..24u8)
        .map(|seed| bytes(seed, 1000 + usize::from(seed) * 700))
        .collect();
    let wanted: Vec<Wanted> = contents
        .iter()
        .enumerate()
        .map(|(index, content)| {
            hosted(
                &host,
                cache.path(),
                &format!("/pool/p{index}.deb"),
                content,
                Fault::default(),
            )
        })
        .collect();
    let scheduler = Scheduler::new(quick(), unchecked());
    let fetcher = scheduler.fetcher();
    fetcher.ahead(wanted.clone());
    for (one, content) in wanted.iter().zip(&contents) {
        assert_eq!(&had(&fetcher, one), content);
    }
    // More than one connection at once, and never more than a host is
    // given.
    assert!(
        (2..=MOST).contains(&host.most_open()),
        "{} at once",
        host.most_open()
    );
    let totals = fetcher.totals();
    assert_eq!(totals.files, contents.len());
    assert_eq!(
        totals.bytes,
        contents
            .iter()
            .map(|content| content.len() as u64)
            .sum::<u64>()
    );
    assert!(
        totals.peak >= 2 && totals.busy > Duration::ZERO,
        "{totals:?}"
    );
    // Each kept under its hash, nothing beside it.
    let expected: Vec<(String, Vec<u8>)> = {
        let mut expected: Vec<_> = contents
            .iter()
            .map(|content| (format!("{}.deb", sha256(content)), content.clone()))
            .collect();
        expected.sort();
        expected
    };
    assert_eq!(held(cache.path()), expected);
    // Asked again, ahead and now, by another fetcher: nothing is fetched,
    // each is held to its hash where it is.
    let asked = host.heard().len();
    let again = Scheduler::new(quick(), unchecked()).fetcher();
    again.ahead(wanted.clone());
    for (one, content) in wanted.iter().zip(&contents) {
        assert_eq!(&had(&again, one), content);
    }
    assert_eq!(host.heard().len(), asked);
    assert_eq!(again.totals().files, 0);
    assert!(
        scheduler.connections().values().all(|&bound| bound == MOST),
        "a host that answers keeps its most"
    );
}

#[test]
fn a_large_file_comes_in_four_ranges_at_once_and_whole_from_a_host_that_gives_none() {
    let host = Hosted::start();
    let cache = directory();
    let settings = Settings {
        ranged: 64 << 10,
        ..quick()
    };
    let large = bytes(1, 1 << 20);
    let one = hosted(
        &host,
        cache.path(),
        "/pool/kernel.deb",
        &large,
        Fault::default(),
    );
    let fetcher = Scheduler::new(settings.clone(), unchecked()).fetcher();
    assert_eq!(had(&fetcher, &one), large);
    // The first range first: its answer says the host gives ranges, and
    // the other three are asked then, at once.
    let ranges: Vec<Option<String>> = host
        .heard()
        .into_iter()
        .map(|request| request.range)
        .collect();
    assert_eq!(ranges[0].as_deref(), Some("bytes=0-262143"));
    let mut later: Vec<String> = ranges[1..].iter().flatten().cloned().collect();
    later.sort();
    assert_eq!(
        later,
        [
            "bytes=262144-524287",
            "bytes=524288-786431",
            "bytes=786432-1048575"
        ]
    );
    assert_eq!(
        held(cache.path()).len(),
        1,
        "the ranges joined, nothing left beside"
    );

    // A host that answers the first range with the whole file: taken
    // whole, and the rest never asked.
    let other = Hosted::start();
    other.give_ranges(false);
    let cache = directory();
    let one = hosted(
        &other,
        cache.path(),
        "/pool/kernel.deb",
        &large,
        Fault::default(),
    );
    assert_eq!(
        had(&Scheduler::new(settings, unchecked()).fetcher(), &one),
        large
    );
    assert_eq!(other.heard().len(), 1);
    assert_eq!(held(cache.path()).len(), 1);
}

#[test]
fn a_large_file_s_other_ranges_are_asked_as_soon_as_the_first_answers_as_one() {
    // Every range a half second long: the others asked once the first
    // range's answer says the host gives ranges, while its body still
    // arrives -- four connections open at once -- and not once it is in,
    // which would open three.
    let host = Hosted::start();
    let cache = directory();
    let large = bytes(2, 256 << 10);
    let one = hosted(
        &host,
        cache.path(),
        "/pool/kernel.deb",
        &large,
        Fault {
            slow: Some(128 << 10),
            ..Fault::default()
        },
    );
    let settings = Settings {
        ranged: 64 << 10,
        ..quick()
    };
    assert_eq!(
        had(
            &Scheduler::new(settings.clone(), unchecked()).fetcher(),
            &one
        ),
        large
    );
    assert_eq!(host.heard().len(), 4, "{:?}", host.heard());
    assert_eq!(host.most_open(), 4);
    // The first range the slow one alone: the other three are in before
    // it, and the file is joined when the first comes last.
    let host = Hosted::start();
    let cache = directory();
    let one = hosted(
        &host,
        cache.path(),
        "/pool/kernel.deb",
        &large,
        Fault {
            slow: Some(128 << 10),
            times: 1,
            ..Fault::default()
        },
    );
    assert_eq!(
        had(&Scheduler::new(settings, unchecked()).fetcher(), &one),
        large
    );
    assert_eq!(host.heard().len(), 4, "{:?}", host.heard());
    assert_eq!(held(cache.path()).len(), 1, "joined, nothing left beside");
}

#[test]
fn a_connection_cut_short_is_asked_again_from_its_last_byte() {
    let host = Hosted::start();
    let cache = directory();
    let content = bytes(2, 300_000);
    let one = hosted(
        &host,
        cache.path(),
        "/pool/cut.deb",
        &content,
        Fault {
            cut_after: Some(100_000),
            times: 1,
            ..Fault::default()
        },
    );
    let fetcher = Scheduler::new(quick(), unchecked()).fetcher();
    assert_eq!(had(&fetcher, &one), content);
    let ranges: Vec<Option<String>> = host
        .heard()
        .into_iter()
        .map(|request| request.range)
        .collect();
    assert_eq!(ranges, [None, Some("bytes=100000-299999".to_owned())]);
    assert_eq!(fetcher.totals().resumed, 1);
    assert_eq!(held(cache.path()).len(), 1);
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-BUILD-482, REQ-BUILD-479. Technique: property. Oracle: specification.
    ///
    /// A file's first answer closed after any byte -- none, a few, past a
    /// read's chunk -- is gone on with from all that came; one reset there
    /// from no later byte than it was reset at, or from the first: a reset
    /// throws away what the host had not yet sent, and the host cannot say
    /// how much that was, so for a reset the property bounds where the
    /// transfer goes on and does not prove that it goes on. Either way the
    /// file is had by that second request alone, and counted as resumed
    /// where it went on from a byte: what a transfer writes is the file's
    /// own beginning, never a stretch twice -- which a check of the file
    /// alone would not see, since a resumed file that comes out other than
    /// named is fetched anew from its first byte. The file is a count of
    /// four bytes a position, so that no stretch of it stands twice. The
    /// oracle is the file and the requests the host heard.
    #[test]
    fn a_file_cut_at_any_byte_is_gone_on_with_from_its_partial_file_alone(
        length in prop_oneof![1_usize..64, 1_usize..700_000],
        at in any::<proptest::sample::Index>(),
        reset in any::<bool>(),
    ) {
        let cut = at.index(length);
        let host = Hosted::start();
        let cache = directory();
        let content: Vec<u8> = (0_u32..).flat_map(u32::to_be_bytes).take(length).collect();
        let one = hosted(
            &host,
            cache.path(),
            "/pool/cut-anywhere.deb",
            &content,
            Fault {
                cut_after: Some(cut),
                reset,
                times: 1,
                ..Fault::default()
            },
        );
        let fetcher = Scheduler::new(quick(), unchecked()).fetcher();
        prop_assert_eq!(had(&fetcher, &one), content);
        let ranges: Vec<Option<String>> = host
            .heard()
            .into_iter()
            .map(|request| request.range)
            .collect();
        let last = length - 1;
        let gone_on = match &ranges[..] {
            [None, None] => 0,
            [None, Some(range)] => range
                .strip_prefix("bytes=")
                .and_then(|range| range.strip_suffix(&format!("-{last}")))
                .and_then(|from| from.parse::<usize>().ok())
                .unwrap_or(usize::MAX),
            _ => usize::MAX,
        };
        if reset {
            prop_assert!(gone_on <= cut, "{ranges:?}, cut after {cut}");
        } else {
            prop_assert_eq!(gone_on, cut, "{:?}", ranges);
        }
        prop_assert_eq!(fetcher.totals().resumed, usize::from(gone_on > 0));
        prop_assert_eq!(held(cache.path()).len(), 1);
    }
}

/// A host that ends every answer early -- as deb.debian.org did on a line
/// shaped to 2 Mbit/s, 0.1 to 4.5 MB into a range (measurement 0452) -- is
/// asked again from the last byte for as long as each answer brings its
/// bytes at the line's floor: such an attempt spends none of the settings'
/// four, and the file is had over more requests than them -- the first,
/// answered whole from its first byte, too: its next request goes on from
/// where it was cut, as the next do.
#[test]
fn a_file_whose_host_cuts_every_answer_short_is_had_while_each_brings_its_bytes() {
    let host = Hosted::start();
    let cache = directory();
    let content = bytes(43, 1_800_000);
    let wanted = hosted(
        &host,
        cache.path(),
        "/pool/cut-always.deb",
        &content,
        Fault {
            cut_after: Some(300_000),
            ..Fault::default()
        },
    );
    let fetcher = Scheduler::new(quick(), unchecked()).fetcher();
    assert_eq!(had(&fetcher, &wanted), content);
    let ranges: Vec<Option<String>> = host
        .heard()
        .into_iter()
        .map(|request| request.range)
        .collect();
    let resumed = (1..6).map(|part| Some(format!("bytes={}-1799999", part * 300_000)));
    assert_eq!(
        ranges,
        std::iter::once(None).chain(resumed).collect::<Vec<_>>()
    );
    assert!(ranges.len() > quick().attempts as usize);
}

/// A place that resets every answer after its first segment -- a mirror or
/// a proxy that breaks, however fast its few bytes come -- spends an
/// attempt each time: less than a read's chunk is no gain, and the file is
/// given up after the settings' paced attempts rather than asked again
/// back to back.
#[test]
fn a_place_that_resets_every_answer_after_its_first_segment_spends_its_attempts() {
    let host = Hosted::start();
    let cache = directory();
    let content = bytes(44, 1_800_000);
    let wanted = hosted(
        &host,
        cache.path(),
        "/pool/reset-always.deb",
        &content,
        Fault {
            cut_after: Some(1_400),
            reset: true,
            ..Fault::default()
        },
    );
    let fetcher = Scheduler::new(quick(), unchecked()).fetcher();
    let given_up = fetcher.have(&wanted);
    assert!(
        matches!(&given_up, Err(Error::Unfetched { url, .. }) if *url == wanted.sources[0]),
        "{given_up:?}"
    );
    assert_eq!(host.heard().len(), quick().attempts as usize);
}

#[test]
fn a_byte_changed_on_the_way_keeps_nothing_and_says_where() {
    let host = Hosted::start();
    let cache = directory();
    let content = bytes(3, 200_000);
    let one = hosted(
        &host,
        cache.path(),
        "/pool/changed.deb",
        &content,
        Fault {
            changed_at: Some(150_000),
            ..Fault::default()
        },
    );
    let fetcher = Scheduler::new(quick(), unchecked()).fetcher();
    let error = fetcher.have(&one).expect_err("refused");
    assert!(
        matches!(&error, Error::NotNamed { url, .. } if url.ends_with("/pool/changed.deb")),
        "{}",
        atomos_error::said(&error)
    );
    assert!(atomos_error::said(&error).contains("is not the file asked for"));
    assert_eq!(
        held(cache.path()),
        Vec::new(),
        "nothing kept, no partial file left"
    );
    // Asked for once: bytes fetched whole that are not the file are no
    // transfer to go on with.
    assert_eq!(host.heard().len(), 1);

    // In ranges, the same: the ranges joined are not the file.
    let cache = directory();
    let large = bytes(4, 1 << 20);
    let one = hosted(
        &host,
        cache.path(),
        "/pool/changed-large.deb",
        &large,
        Fault {
            changed_at: Some(700_000),
            ..Fault::default()
        },
    );
    let fetcher = Scheduler::new(
        Settings {
            ranged: 64 << 10,
            ..quick()
        },
        unchecked(),
    )
    .fetcher();
    assert!(matches!(fetcher.have(&one), Err(Error::NotNamed { .. })));
    assert_eq!(held(cache.path()), Vec::new());
}

/// Verifies: REQ-BUILD-479. Technique: fault-injection. Oracle: specification.
///
/// gmplib.org's answer of GMP 6.3.0 over HTTP/1.1, replayed in its shape
/// (fetchsplice; the evidence's `came.bin`): as long as the file named, the
/// first TLS record's 16,158 bytes of it -- 16,384 less the 226 bytes of the
/// answer's head -- right, then the 16,172 bytes after them twice, and the
/// file's last 16,172 missing. Its bytes are refused by the file's digest,
/// whole or gone on with from a cut: nothing is kept, no partial file is
/// left, and a transfer gone on with is fetched once more from its first
/// byte, never taken. The file is a count of four bytes a position in
/// place of GMP's own, whose bytes are LGPL-3.0-or-later or GPL-2.0-or-later
/// and stay out of this Apache-2.0 crate (decision 0103): the answer is made
/// from it as `came.bin` is made from GMP's archive -- that construction,
/// applied to the archive a3c2b802..., gives `came.bin`, cddfc271..., byte
/// for byte (checked against the evidence, 2027-01-01).
#[test]
fn an_answer_of_the_file_s_length_with_a_stretch_twice_is_refused_and_nothing_kept() {
    const LENGTH: usize = 2_094_196;
    const FIRST_RECORD: usize = 16_158;
    const TWICE: usize = 16_172;
    let file: Vec<u8> = (0_u32..).flat_map(u32::to_be_bytes).take(LENGTH).collect();
    let mut came = file[..FIRST_RECORD + TWICE].to_vec();
    came.extend_from_slice(&file[FIRST_RECORD..LENGTH - TWICE]);
    assert_eq!(came.len(), LENGTH, "the length the file is named with");
    let host = Hosted::start();
    for (path, cut, asked) in [
        ("/download/gmp/whole.tar.xz", None, vec![None]),
        (
            "/download/gmp/resumed.tar.xz",
            Some(100_000),
            vec![None, Some(format!("bytes=100000-{}", LENGTH - 1)), None],
        ),
    ] {
        let cache = directory();
        let fault = Fault {
            cut_after: cut,
            times: 1,
            ..Fault::default()
        };
        host.host(path, came.clone(), fault);
        let one = wanted(&[host.url(path)], cache.path(), &file);
        let error = Scheduler::new(quick(), unchecked())
            .fetcher()
            .have(&one)
            .expect_err("refused");
        let said = atomos_error::said(&error);
        assert!(matches!(&error, Error::NotNamed { .. }), "{path}: {said}");
        assert!(
            said.ends_with(&format!(
                "is not the file asked for: its SHA-256 is {}, not {}",
                sha256(&came),
                one.sha256
            )),
            "{path}: {said}"
        );
        assert_eq!(held(cache.path()), Vec::new(), "{path}: nothing kept");
        let ranges: Vec<Option<String>> = host
            .heard()
            .into_iter()
            .filter(|request| request.path == path)
            .map(|request| request.range)
            .collect();
        assert_eq!(ranges, asked, "{path}");
    }
}

#[test]
fn a_build_killed_halfway_leaves_its_transfer_for_the_next_to_go_on_with() {
    let host = Hosted::start();
    let cache = directory();
    let content = bytes(5, 400_000);
    // Slow enough that the build is stopped while the file arrives.
    let one = hosted(
        &host,
        cache.path(),
        "/pool/slow.deb",
        &content,
        Fault {
            slow: Some(100_000),
            ..Fault::default()
        },
    );
    let scheduler = Scheduler::new(quick(), unchecked());
    let first = scheduler.fetcher();
    first.ahead([one.clone()]);
    let partial = cache.path().join(format!(".{}.0.partial", one.sha256));
    assert!(
        grown(&partial, 40_000, Timeout::Answer),
        "nothing arrived: {:?}, {:?}",
        std::fs::read_dir(cache.path()).map(|entries| entries
            .flatten()
            .map(|entry| entry.file_name())
            .collect::<Vec<_>>()),
        host.heard()
    );
    // Written by its transfer, which holds it open.
    assert!(held_open(&partial), "no descriptor holds the partial file");
    // The build ends: its fetcher dropped, what nobody else wants stops,
    // as the scheduler tells -- and as the kernel does: no descriptor of
    // the process holds the partial file any more.
    drop(first);
    assert!(
        scheduler.transfers_ended_within(Timeout::Answer.duration()),
        "the dropped build's transfer never stopped"
    );
    assert!(!held_open(&partial), "the partial file is still held open");
    let partly = std::fs::metadata(&partial)
        .expect("the partial file stays")
        .len();
    assert!(partly > 0 && partly < content.len() as u64, "{partly}");

    // The next build goes on from where it stopped, and the file is whole.
    host.host("/pool/slow.deb", content.clone(), Fault::default());
    let next = Scheduler::new(quick(), unchecked()).fetcher();
    assert_eq!(had(&next, &one), content);
    let last = host.heard().pop().expect("asked");
    let from: u64 = last
        .range
        .as_deref()
        .and_then(|range| {
            range
                .strip_prefix("bytes=")?
                .split('-')
                .next()?
                .parse()
                .ok()
        })
        .expect("a range from where it stopped");
    assert!(from >= partly, "{from} < {partly}");
    assert_eq!(next.totals().resumed, 1);
    assert_eq!(held(cache.path()).len(), 1);
}

#[test]
fn a_partial_file_that_is_not_the_files_start_is_fetched_again_from_its_first_byte() {
    let host = Hosted::start();
    let cache = directory();
    let content = bytes(6, 100_000);
    let one = hosted(
        &host,
        cache.path(),
        "/pool/p.deb",
        &content,
        Fault::default(),
    );
    std::fs::write(
        cache.path().join(format!(".{}.0.partial", one.sha256)),
        b"not its start",
    )
    .expect("planted");
    let fetcher = Scheduler::new(quick(), unchecked()).fetcher();
    assert_eq!(had(&fetcher, &one), content);
    let ranges: Vec<Option<String>> = host
        .heard()
        .into_iter()
        .map(|request| request.range)
        .collect();
    assert_eq!(ranges, [Some("bytes=13-99999".to_owned()), None]);
    assert_eq!(held(cache.path()).len(), 1);
}

// Requirement (Q-571, decision 0357): a mirror that serves a tampered
// package is refused by digest, and the build takes it from the next place.
// Technique: state transition (first place's bytes wrong -> next place);
// oracle: the SHA-256 the signed index names. Breaker: the same bytes wrong
// at every place leaves nothing and names each place.
#[test]
fn a_place_that_serves_other_bytes_hands_the_file_to_the_next_from_its_first_byte() {
    let (mirror, network) = (Hosted::start(), Hosted::start());
    let cache = directory();
    let content = bytes(11, 300_000);
    let mut tampered = content.clone();
    tampered[123] ^= 1;
    mirror.host("/debian/pool/t.deb", tampered.clone(), Fault::default());
    network.host("/debian/pool/t.deb", content.clone(), Fault::default());
    let one = wanted(
        &[
            mirror.url("/debian/pool/t.deb"),
            network.url("/debian/pool/t.deb"),
        ],
        cache.path(),
        &content,
    );
    let fetcher = Scheduler::new(
        Settings {
            ranged: 64 << 10,
            ..quick()
        },
        unchecked(),
    )
    .fetcher();
    assert_eq!(had(&fetcher, &one), content);
    assert!(!network.heard().is_empty(), "the next place was asked");
    assert_eq!(
        held(cache.path()),
        vec![(format!("{}.deb", sha256(&content)), content.clone())],
        "the file named, and nothing of the tampered transfer"
    );
    // The place that tampered is named for the build to say, to this
    // fetcher alone.
    let passed = fetcher.passed_over();
    assert_eq!(passed.len(), 1, "{passed:?}");
    assert_eq!(passed[0].place, mirror.url("/debian/pool/t.deb"));
    assert!(passed[0].why.contains("SHA-256"), "{}", passed[0].why);
    assert_eq!(fetcher.sibling().passed_over(), Vec::new());

    // Tampered everywhere: nothing kept, each place said with its bytes.
    network.host("/debian/pool/u.deb", tampered.clone(), Fault::default());
    mirror.host("/debian/pool/u.deb", tampered, Fault::default());
    let cache = directory();
    let both = wanted(
        &[
            mirror.url("/debian/pool/u.deb"),
            network.url("/debian/pool/u.deb"),
        ],
        cache.path(),
        &content,
    );
    let error = fetcher.have(&both).expect_err("nowhere");
    let said = atomos_error::said(&error);
    assert!(
        matches!(&error, Error::Nowhere { tried } if tried.len() == 2),
        "{said}"
    );
    assert!(said.contains(&mirror.url("/debian/pool/u.deb")), "{said}");
    assert!(said.contains(&network.url("/debian/pool/u.deb")), "{said}");
    assert_eq!(held(cache.path()), Vec::new());
}

// Requirement (Q-635 Q2, decision 0357): a race's losers are stopped once
// a winner is decided -- nothing they still ask costs the build. Technique:
// state transition (asking -> stopped); oracle: the host hears nothing of a
// stopped fetcher, and another fetcher of the scheduler asks on.
#[test]
fn a_stopped_fetcher_asks_nothing_more_and_its_sibling_asks_on() {
    let host = Hosted::start();
    host.host(
        "/debian/dists/x/InRelease",
        b"signed".to_vec(),
        Fault::default(),
    );
    let fetcher = Scheduler::new(quick(), unchecked()).fetcher();
    let loser = fetcher.sibling();
    loser.stop("the race was decided");
    let error = loser
        .bytes(&host.url("/debian/dists/x/InRelease"), 1 << 10)
        .expect_err("stopped");
    assert!(
        matches!(&error, Error::Stopped { why } if why == "the race was decided"),
        "{}",
        atomos_error::said(&error)
    );
    assert!(host.heard().is_empty(), "nothing asked once stopped");
    assert_eq!(
        fetcher
            .bytes(&host.url("/debian/dists/x/InRelease"), 1 << 10)
            .expect("asked on"),
        b"signed"
    );
}

#[test]
fn a_place_without_the_file_hands_it_to_the_next_and_a_refusal_is_asked_again() {
    let (archive, snapshot) = (Hosted::start(), Hosted::start());
    let cache = directory();
    let content = bytes(7, 5_000);
    snapshot.host(
        "/archive/debian/1/pool/p.deb",
        content.clone(),
        Fault {
            status: Some(503),
            times: 2,
            ..Fault::default()
        },
    );
    let one = wanted(
        &[
            archive.url("/pool/p.deb"),
            snapshot.url("/archive/debian/1/pool/p.deb"),
        ],
        cache.path(),
        &content,
    );
    let fetcher = Scheduler::new(quick(), unchecked()).fetcher();
    assert_eq!(had(&fetcher, &one), content);
    assert_eq!(archive.heard().len(), 1);
    let statuses: Vec<u16> = snapshot
        .heard()
        .into_iter()
        .map(|request| request.status)
        .collect();
    assert_eq!(statuses, [503, 503, 200]);
    // The place without the file is named as passed over.
    let passed = fetcher.passed_over();
    assert_eq!(passed.len(), 1, "{passed:?}");
    assert_eq!(passed[0].place, archive.url("/pool/p.deb"));
    assert!(passed[0].why.contains("404"), "{}", passed[0].why);

    // At the last place, the end, named by it.
    let cache = directory();
    let missing = wanted(&[archive.url("/pool/gone.deb")], cache.path(), b"gone");
    let error = fetcher.have(&missing).expect_err("refused");
    assert!(
        matches!(&error, Error::Refused { status: 404, url } if url.ends_with("/pool/gone.deb")),
        "{}",
        atomos_error::said(&error)
    );
    // At none of several places: each named, with what it answered.
    let nowhere = wanted(
        &[
            archive.url("/pool/lost.deb"),
            snapshot.url("/archive/debian/1/pool/lost.deb"),
        ],
        cache.path(),
        b"lost",
    );
    let error = fetcher.have(&nowhere).expect_err("nowhere");
    assert_eq!(
        error.to_string(),
        format!(
            "no place it is at gave it: {} answered 404; {} answered 404",
            archive.url("/pool/lost.deb"),
            snapshot.url("/archive/debian/1/pool/lost.deb")
        )
    );
    // Answers that never stop failing: asked the settings' times, then
    // said.
    archive.host(
        "/pool/down.deb",
        b"down".to_vec(),
        Fault {
            status: Some(503),
            ..Fault::default()
        },
    );
    let down = wanted(&[archive.url("/pool/down.deb")], cache.path(), b"down");
    let error = fetcher.have(&down).expect_err("refused");
    assert!(
        matches!(&error, Error::Unfetched { why, .. } if why == "answered 503"),
        "{}",
        atomos_error::said(&error)
    );
    assert_eq!(
        archive
            .heard()
            .iter()
            .filter(|request| request.path == "/pool/down.deb")
            .count(),
        4
    );
}

#[test]
fn a_file_asked_for_ahead_that_cannot_be_had_stops_every_transfer() {
    let (fast, slow) = (Hosted::start(), Hosted::start());
    let cache = directory();
    let content = bytes(8, 2_000_000);
    let slowly = hosted(
        &slow,
        cache.path(),
        "/pool/slow.deb",
        &content,
        Fault {
            slow: Some(20_000),
            ..Fault::default()
        },
    );
    let missing = wanted(&[fast.url("/pool/missing.deb")], cache.path(), b"missing");
    let fetcher = Scheduler::new(quick(), unchecked()).fetcher();
    fetcher.ahead([slowly.clone(), missing.clone()]);
    let started = std::time::Instant::now();
    let error = fetcher.have(&slowly).expect_err("stopped");
    assert!(
        matches!(&error, Error::Stopped { why } if why.contains("/pool/missing.deb answered 404")),
        "{}",
        atomos_error::said(&error)
    );
    // Long before the slow file could have arrived: a hundred seconds at
    // its rate.
    assert!(
        started.elapsed() < Timeout::Answer.duration(),
        "{:?}",
        started.elapsed()
    );
    assert!(matches!(fetcher.have(&missing), Err(Error::Stopped { .. })));
    assert!(matches!(
        fetcher.bytes(&fast.url("/x"), 10),
        Err(Error::Stopped { .. })
    ));
}

#[test]
fn a_slow_host_holds_up_no_other_and_a_stalled_transfer_is_asked_again() {
    let (fast, slow) = (Hosted::start(), Hosted::start());
    let cache = directory();
    let content = bytes(9, 60_000);
    // At most this many bytes a second are waited out, the least for a
    // body a tenth of a second: the slow host's 20 KB/s cannot give the
    // file in time, and is asked again from where it stopped.
    let settings = Settings {
        slowest: 200_000,
        body_at_least: Duration::from_millis(100),
        ..quick()
    };
    let stalled = hosted(
        &slow,
        cache.path(),
        "/pool/stalled.deb",
        &content,
        Fault {
            slow: Some(20_000),
            times: 1,
            ..Fault::default()
        },
    );
    let quick_ones: Vec<(Wanted, Vec<u8>)> = (0..8u8)
        .map(|seed| {
            let content = bytes(20 + seed, 10_000);
            (
                hosted(
                    &fast,
                    cache.path(),
                    &format!("/pool/f{seed}.deb"),
                    &content,
                    Fault::default(),
                ),
                content,
            )
        })
        .collect();
    let fetcher = Scheduler::new(settings, unchecked()).fetcher();
    fetcher.ahead(
        std::iter::once(stalled.clone()).chain(quick_ones.iter().map(|(one, _)| one.clone())),
    );
    for (one, content) in &quick_ones {
        assert_eq!(&had(&fetcher, one), content);
    }
    assert_eq!(had(&fetcher, &stalled), content);
    let asked = slow.heard();
    assert_eq!(asked.len(), 2, "{asked:?}");
    assert!(
        asked[1]
            .range
            .as_deref()
            .is_some_and(|range| !range.starts_with("bytes=0-")),
        "{asked:?}"
    );
}

#[test]
fn two_builds_at_once_fetch_a_file_they_share_once() {
    let host = Hosted::start();
    let cache = directory();
    let content = bytes(10, 600_000);
    let one = hosted(
        &host,
        cache.path(),
        "/pool/shared.deb",
        &content,
        Fault {
            slow: Some(3_000_000),
            ..Fault::default()
        },
    );
    let (first, second) = (
        Scheduler::new(quick(), unchecked()).fetcher(),
        Scheduler::new(quick(), unchecked()).fetcher(),
    );
    std::thread::scope(|scope| {
        let a = scope.spawn(|| had(&first, &one));
        let b = scope.spawn(|| had(&second, &one));
        assert_eq!(a.join().expect("the first"), content);
        assert_eq!(b.join().expect("the second"), content);
    });
    assert_eq!(held(cache.path()).len(), 1);
    // The second found the first writing it and waited, then took it: the
    // file asked for from its first byte once, and any other request a
    // transfer going on from where one stopped.
    let heard = host.heard();
    let from_start = heard
        .iter()
        .filter(|request| {
            request
                .range
                .as_deref()
                .is_none_or(|range| range.starts_with("bytes=0-"))
        })
        .count();
    assert_eq!(from_start, 1, "{heard:?}");
}

#[test]
fn what_cannot_name_a_file_of_the_cache_is_refused_before_anything_is_asked() {
    let host = Hosted::start();
    let cache = directory();
    let fetcher = Scheduler::new(quick(), unchecked()).fetcher();
    let good = wanted(&[host.url("/p.deb")], cache.path(), b"good");
    for wrong in [
        Wanted {
            sha256: good.sha256.to_uppercase(),
            ..good.clone()
        },
        Wanted {
            sha256: "../".repeat(21) + "a",
            ..good.clone()
        },
        Wanted {
            sources: Vec::new(),
            ..good.clone()
        },
        Wanted {
            into: "/".into(),
            ..good.clone()
        },
    ] {
        assert!(
            matches!(fetcher.have(&wrong), Err(Error::Unnameable { .. })),
            "{wrong:?}"
        );
        fetcher.ahead([wrong]);
    }
    assert_eq!(host.heard(), Vec::new());
}

#[test]
fn a_small_file_of_no_known_hash_is_fetched_whole_and_bounded() {
    let host = Hosted::start();
    host.host(
        "/dists/trixie/InRelease",
        b"signed".to_vec(),
        Fault::default(),
    );
    host.host(
        "/flaky",
        b"flaky".to_vec(),
        Fault {
            status: Some(503),
            times: 1,
            ..Fault::default()
        },
    );
    let fetcher = Scheduler::new(quick(), unchecked()).fetcher();
    assert_eq!(
        fetcher
            .bytes(&host.url("/dists/trixie/InRelease"), 64)
            .expect("fetched"),
        b"signed"
    );
    assert_eq!(
        fetcher.bytes(&host.url("/flaky"), 64).expect("asked again"),
        b"flaky"
    );
    let missing = fetcher.bytes(&host.url("/dists/sid/InRelease"), 64);
    assert!(
        matches!(missing, Err(Error::Refused { status: 404, .. })),
        "{missing:?}"
    );
    // Boundary: a file as long as the most it may be is read whole, and one
    // a byte longer refused for its length (atomos_testkit::bound).
    let read = atomos_testkit::bound::holds(
        64,
        |length| {
            let path = format!("/sized/{length}");
            let content = bytes(11, usize::try_from(length).expect("a length"));
            host.host(&path, content, Fault::default());
            fetcher.bytes(&host.url(&path), 64)
        },
        |error| matches!(error, Error::Unfetched { why, .. } if why == "longer than the 64 bytes it may be"),
    );
    assert_eq!(read, bytes(11, 64));
    // Nobody there: no answer at all, asked the settings' times.
    let (_held, at) = atomos_testkit::listening::refusing();
    assert!(matches!(
        fetcher.bytes(&format!("http://{at}/"), 64),
        Err(Error::Unfetched { .. })
    ));
}

proptest! {
    // Each case starts a host and fetches up to a dozen files over the
    // loopback with two builds at once, some cut short and asked again: a
    // tier's case count would take minutes for what two dozen cases cover.
    #![proptest_config(atomos_testkit::properties::with_cases(24))]

    /// Whatever the number of connections, the size from which files come
    /// in ranges, the transfers cut short or reset on the way, a host that
    /// stops giving ranges halfway, and a second build fetching the same
    /// files into the same cache at once, the cache ends holding exactly
    /// every file by its hash, and nothing else -- and each build had each.
    #[test]
    fn the_cache_ends_the_same_whatever_the_concurrency(
        sizes in proptest::collection::vec(0usize..200_000, 1..12),
        most in 1usize..=16,
        ranged in prop_oneof![Just(u64::MAX), 1u64..150_000],
        cut in proptest::collection::vec(proptest::option::of(1usize..100_000), 12),
        reset in proptest::collection::vec(any::<bool>(), 12),
        ranges_for in proptest::collection::vec(proptest::option::of(0usize..4), 12),
    ) {
        let host = Hosted::start();
        let cache = directory();
        let contents: Vec<Vec<u8>> = sizes
            .iter()
            .enumerate()
            .map(|(index, &size)| bytes(u8::try_from(index).unwrap_or(0) + 40, size))
            .collect();
        let wanted: Vec<Wanted> = contents
            .iter()
            .enumerate()
            .map(|(index, content)| {
                hosted(
                    &host,
                    cache.path(),
                    &format!("/pool/p{index}.deb"),
                    content,
                    Fault {
                        cut_after: cut[index],
                        reset: reset[index],
                        ranges_for: ranges_for[index],
                        times: 1,
                        ..Fault::default()
                    },
                )
            })
            .collect();
        let settings = Settings { most, ranged, ..quick() };
        let (first, second) = (
            Scheduler::new(settings.clone(), unchecked()).fetcher(),
            Scheduler::new(settings, unchecked()).fetcher(),
        );
        first.ahead(wanted.clone());
        let (a, b) = std::thread::scope(|scope| {
            let a = scope.spawn(|| wanted.iter().map(|one| had(&first, one)).collect::<Vec<_>>());
            let b = scope.spawn(|| wanted.iter().rev().map(|one| had(&second, one)).collect::<Vec<_>>());
            (a.join().expect("the first"), b.join().expect("the second"))
        });
        prop_assert_eq!(&a, &contents);
        prop_assert_eq!(b.into_iter().rev().collect::<Vec<_>>(), contents.clone());
        let mut expected: Vec<(String, Vec<u8>)> = contents
            .iter()
            .map(|content| (format!("{}.deb", sha256(content)), content.clone()))
            .collect();
        expected.sort();
        expected.dedup();
        prop_assert_eq!(held(cache.path()), expected);
        // Counted, not vacuous: the fetchers are this process's, and each
        // connection's end is theirs while it waits for its answer.
        prop_assert!(
            (1..=2 * most).contains(&host.most_open()) || host.accepted() == 0,
            "{} open at once of {} accepted",
            host.most_open(),
            host.accepted()
        );
    }
}

/// Settings under which a host may stand still a third of a second, and a
/// body comes at least at 10 kB a second, never given less than a tenth of
/// a second: a test of the bounds, waiting little.
fn bounded() -> Settings {
    Settings {
        still: Duration::from_millis(300),
        slowest: 10_000,
        body_at_least: Duration::from_millis(100),
        ..quick()
    }
}

/// A small file whose host stands still -- its answer begun, its body
/// stopped halfway, the connection kept open and nothing more sent -- is
/// given up once nothing came for the settings' `still`, and asked again;
/// a host that stands still every time is said as standing still, with the
/// bytes that came, long before the fetch's own time
/// (`Settings::longest`). Without the bound the first attempt waited out
/// the whole body's time, 512 s for a file of 64 MiB at most (2026-12-26,
/// the probe of the db-ip stage that overran its limit).
#[test]
fn a_small_file_whose_host_stands_still_is_asked_again_and_said_with_what_came() {
    let host = Hosted::start();
    let content = bytes(41, 20_000);
    let still = |times| Fault {
        cut_after: Some(5_000),
        still: true,
        times,
        ..Fault::default()
    };
    host.host("/once.csv.gz", content.clone(), still(1));
    host.host("/always.csv.gz", content.clone(), still(0));
    let settings = bounded();
    let fetcher = Scheduler::new(settings.clone(), unchecked()).fetcher();
    assert_eq!(
        fetcher
            .bytes(&host.url("/once.csv.gz"), 64 << 20)
            .expect("asked again"),
        content
    );
    let began = std::time::Instant::now();
    let failed = fetcher.bytes(&host.url("/always.csv.gz"), 64 << 20);
    let took = began.elapsed();
    // The host and port the body came from, as the client names it.
    let at = host.url("").trim_start_matches("http://").to_owned();
    assert!(
        matches!(&failed, Err(Error::Unfetched { why, .. })
        if *why == format!(
            "nothing of the answer of {at} came for 300 ms: 5000 bytes of 20000 came"
        )),
        "{failed:?}"
    );
    assert!(took < settings.longest(64 << 20), "{took:?}");
    let asked: Vec<String> = host.heard().into_iter().map(|heard| heard.path).collect();
    assert_eq!(
        asked,
        [vec!["/once.csv.gz"; 2], vec!["/always.csv.gz"; 4]].concat(),
        "each attempt asked once"
    );
}

/// A file wanted into the cache whose host stands still -- its answer
/// begun, its body stopped halfway and nothing more sent -- is given up
/// as standing still once nothing came for the settings' `still`, as a
/// small file asked for its bytes is (above), and the rest is asked for
/// again from where it stopped: the transfer to the cache reads its body
/// by the same bound.
///
/// The second answer is held against what the host did
/// ([`Hosted::writes`]): the rest is had at its first asking where the
/// host sent it at the slowest rate and a quarter more and never stood
/// silent for the bound. A host the machine held up past it once turned
/// the rest into one asked twice (2026-12-30, a gate under load). The
/// claim is asked of a round in which the host kept that pace, and the
/// rounds go on until one has.
#[test]
fn a_file_whose_host_stands_still_is_asked_again_for_the_rest() {
    const ROUNDS: usize = 10;
    let settings = bounded();
    let content = bytes(42, 20_000);
    let mut last = String::new();
    for round in 1.. {
        assert!(
            round <= ROUNDS,
            "the host was held up in each of {ROUNDS} rounds, the last: {last}"
        );
        let host = Hosted::start();
        let cache = directory();
        let wanted = hosted(
            &host,
            cache.path(),
            "/pool/still.deb",
            &content,
            Fault {
                cut_after: Some(5_000),
                still: true,
                times: 1,
                ..Fault::default()
            },
        );
        let fetcher = Scheduler::new(settings.clone(), unchecked()).fetcher();
        let had = tried(&fetcher, &wanted);
        let rest = content.len() - 5_000;
        match kept_its_pace(
            &host,
            "/pool/still.deb",
            1,
            rest,
            settings.slowest,
            settings.still,
        ) {
            Ok(()) => {
                assert_eq!(had, Ok(content.clone()), "had once asked again");
                let asked: Vec<String> = host.heard().into_iter().map(|heard| heard.path).collect();
                assert_eq!(
                    asked, ["/pool/still.deb"; 2],
                    "asked again once it stood still"
                );
                break;
            }
            Err(why) => last = format!("{why}; asked {:?}; had {had:?}", host.heard()),
        }
    }
}

/// A line at the slowest rate a build waits out, shared by every
/// connection its host is given, carries every file to its end: each body
/// is held to its share of the floor, never to the whole of it
/// (packagefloor: sixteen transfers each held to 128 KiB/s gave a steady
/// 2 Mbit/s line up, the line itself bringing 229 KiB/s). Eight files at
/// 2 kB a second each, 16 kB a second together, above the slowest 10 kB:
/// each was given up after 0.8 s when each body was held to the whole
/// floor. And the build's wait for them is credited while their bytes
/// come.
///
/// Each verdict is held against what the host did ([`Hosted::writes`]),
/// as the second host's below: a body is had at its first asking where
/// the host sent it at its share's rate and a quarter more and never stood
/// silent for the bound. A paced host the machine held up below that once
/// turned eight files asked once into nine asks (2026-12-30, a gate under
/// load). The claim is asked of a round in which the host kept that pace
/// for every file, and the rounds go on until one has.
#[test]
fn a_slow_steady_archive_shared_by_every_connection_brings_every_file() {
    const ROUNDS: usize = 10;
    const FILES: u8 = 8;
    let settings = bounded();
    // Each body's share of the line, among the eight transfers.
    let share = settings.slowest / u64::from(FILES);
    let mut last = String::new();
    for round in 1.. {
        assert!(
            round <= ROUNDS,
            "the host was held up in each of {ROUNDS} rounds, the last: {last}"
        );
        let host = Hosted::start();
        let cache = directory();
        let files: Vec<(String, Wanted, Vec<u8>)> = (0..FILES)
            .map(|seed| {
                let content = bytes(60 + seed, 8_000);
                let paced = Fault {
                    slow: Some(2_000),
                    ..Fault::default()
                };
                let path = format!("/pool/paced{seed}.deb");
                let wanted = hosted(&host, cache.path(), &path, &content, paced);
                (path, wanted, content)
            })
            .collect();
        let fetcher = Scheduler::new(settings.clone(), unchecked()).fetcher();
        let waits = fetcher.waits();
        fetcher.ahead(files.iter().map(|(_, one, _)| one.clone()));
        let began = std::time::Instant::now();
        let had: Vec<Result<Vec<u8>, String>> = files
            .iter()
            .map(|(_, one, _)| tried(&fetcher, one))
            .collect();
        let took = began.elapsed();
        let kept = files.iter().try_for_each(|(path, _, content)| {
            kept_its_pace(&host, path, 0, content.len(), share, settings.still)
        });
        if let Err(why) = kept {
            last = format!("{why}; asked {:?}", host.heard());
        } else {
            let contents: Vec<Result<Vec<u8>, String>> = files
                .into_iter()
                .map(|(_, _, content)| Ok(content))
                .collect();
            assert_eq!(had, contents, "every file had");
            assert_eq!(host.heard().len(), 8, "each asked once, none given up");
            let waited = waits.read();
            assert_eq!(waited.current, None, "no wait under way");
            assert!(
                waited.credited > Duration::ZERO && waited.credited <= took,
                "{waited:?} of {took:?}"
            );
            break;
        }
    }
}

/// The line is shared by every host's transfers, not by one host's: a file
/// of a second host -- security.debian.org beside deb.debian.org -- that
/// comes at its share of a line the first host's transfers fill is had,
/// asked once. Four transfers at 4 kB a second each, 16 kB together, above
/// the slowest 10 kB: the second host's one was given up after 0.8 s when
/// it was held to the whole floor, its host carrying it alone.
///
/// Each verdict is held against what the hosts did ([`Hosted::writes`]),
/// never against the pace they were asked for: a body is its share's to
/// carry only where its host sent it at its share's rate and a quarter
/// more -- the room for the client's own reading, which the machine holds
/// up as well -- and never stood silent for the bound. A paced host the
/// machine held up below that once turned a file asked once into one
/// asked twice (2026-12-29, a gate under load). The claim is asked of a
/// round in which every host kept that pace, and the rounds go on until
/// one has.
#[test]
fn a_file_of_a_second_host_is_held_to_its_share_of_the_whole_line() {
    const ROUNDS: usize = 10;
    let settings = bounded();
    // Each body's share of the line, among the four transfers.
    let share = settings.slowest / 4;
    let still = settings.still;
    let paced = || Fault {
        slow: Some(4_000),
        ..Fault::default()
    };
    let mut last = String::new();
    for round in 1.. {
        assert!(
            round <= ROUNDS,
            "a host was held up in each of {ROUNDS} rounds, the last: {last}"
        );
        let (busy, second) = (Hosted::start(), Hosted::start());
        let cache = directory();
        let crowd: Vec<(String, Wanted)> = (0..3u8)
            .map(|seed| {
                let path = format!("/pool/crowd{seed}.deb");
                let wanted = hosted(
                    &busy,
                    cache.path(),
                    &path,
                    &bytes(80 + seed, 20_000),
                    paced(),
                );
                (path, wanted)
            })
            .collect();
        let content = bytes(90, 8_000);
        let lone = hosted(&second, cache.path(), "/pool/lone.deb", &content, paced());
        let fetcher = Scheduler::new(bounded(), unchecked()).fetcher();
        fetcher.ahead(
            crowd
                .iter()
                .map(|(_, wanted)| wanted.clone())
                .chain(std::iter::once(lone.clone())),
        );
        let had = tried(&fetcher, &lone);
        for (_, one) in &crowd {
            drop(tried(&fetcher, one));
        }
        let kept = kept_its_pace(&second, "/pool/lone.deb", 0, content.len(), share, still)
            .and_then(|()| {
                crowd
                    .iter()
                    .try_for_each(|(path, _)| kept_its_pace(&busy, path, 0, 20_000, share, still))
            });
        if let Err(why) = kept {
            last = format!(
                "{why}; asked {:?} and {:?}; had {had:?}",
                second.heard(),
                busy.heard()
            );
        } else {
            assert_eq!(had, Ok(content), "the second host's file had");
            assert_eq!(second.heard().len(), 1, "asked once, never given up");
            assert_eq!(busy.heard().len(), 3, "each asked once");
            break;
        }
    }
}

/// A file whose line is slower than the slowest waited out is given up by
/// the fetcher's word, which says the address, the bytes that came and
/// their rate: each attempt is asked again from where the last stopped,
/// and the last attempt's shortfall is the file's answer. That word is held
/// against what the host did ([`Hosted::writes`]), as in
/// `a_steady_body_is_had_above_the_slowest_rate_and_said_below_it`: a last
/// answer in which the machine held its host silent for the settings'
/// `still` did stand still, and is said so (2026-12-29: the flakes stage's
/// starved row, 1 of 40 rounds, "stood still" where the host's paced writes
/// were held from their processor past 300 ms). The claim is asked of a
/// round in which the host kept its pace in every answer, and the rounds go
/// on until one has, each with a cache and a path of its own.
#[test]
fn a_file_slower_than_the_floor_is_given_up_with_its_address_bytes_and_rate() {
    const ROUNDS: usize = 10;
    let host = Hosted::start();
    let content = bytes(70, 10_000);
    // One connection: the whole floor is its share.
    let settings = Settings {
        most: 1,
        ..bounded()
    };
    let still = settings.still;
    let mut round = 0;
    loop {
        assert!(
            round < ROUNDS,
            "the host was held up in each of {ROUNDS} rounds"
        );
        round += 1;
        let cache = directory();
        let path = format!("/pool/crawling{round}.deb");
        let crawling = hosted(
            &host,
            cache.path(),
            &path,
            &content,
            Fault {
                slow: Some(2_000),
                ..Fault::default()
            },
        );
        let failed = Scheduler::new(settings.clone(), unchecked())
            .fetcher()
            .have(&crawling);
        let Err(Error::Unfetched { url: said, why }) = &failed else {
            panic!("a file slower than the floor was had: {failed:?}");
        };
        assert_eq!(*said, host.url(&path));
        // The longest silence a client of each answer can have met.
        let silences: Vec<Duration> = host
            .writes(&path)
            .iter()
            .map(|writes| {
                writes
                    .windows(2)
                    .map(|pair| pair[1].end.saturating_duration_since(pair[0].start))
                    .max()
                    .unwrap_or_default()
            })
            .collect();
        let slower = why.starts_with("slower than 10000 bytes a second: ")
            && why.contains(" bytes came in ")
            && why.ends_with(" bytes a second");
        let stood = why.starts_with("stood still: nothing came for ")
            && silences.last().is_some_and(|silence| *silence >= still);
        assert!(slower || stood, "{why}; the host's silences: {silences:?}");
        let asked: Vec<_> = host
            .heard()
            .into_iter()
            .filter(|heard| heard.path == path)
            .collect();
        assert_eq!(asked.len(), 4, "every attempt: {asked:?}");
        if silences.iter().all(|silence| *silence < still) {
            assert!(
                asked[1..].iter().all(|heard| heard
                    .range
                    .as_deref()
                    .is_some_and(|range| !range.starts_with("bytes=0-"))),
                "each from where the last stopped: {asked:?}"
            );
            break;
        }
    }
}

/// A body that comes steadily is never taken for one that stood still:
/// one at twice the slowest rate waited out is had, one at a fifth of it
/// is given up once the time its length takes at that rate has passed,
/// said with how many of its bytes came. Each verdict is held against what
/// the host did ([`Hosted::writes`]), never against the pace it was asked
/// for: a host the machine held up silent for the bound did stand still,
/// and one whose body took longer than its length at the slowest rate was
/// slower than it (2026-12-26: a paced write held up past 300 ms on a full
/// machine turned a slow body into one that stood still). The claim is
/// asked of a round in which the host kept its pace, and the rounds go on
/// until one has.
#[test]
fn a_steady_body_is_had_above_the_slowest_rate_and_said_below_it() {
    const ROUNDS: usize = 10;
    let host = Hosted::start();
    let content = bytes(43, 4_000);
    let paced = |rate| Fault {
        slow: Some(rate),
        ..Fault::default()
    };
    host.host("/steady.csv.gz", content.clone(), paced(20_000));
    host.host("/crawling.csv.gz", content.clone(), paced(2_000));
    let settings = bounded();
    // The time the body's length takes at the slowest rate, and never less
    // than the least a body is given: as the fetcher reckons it.
    let floor = (Duration::from_secs(u64::try_from(content.len()).expect("a length"))
        / u32::try_from(settings.slowest).expect("a rate"))
    .max(settings.body_at_least);
    let still = settings.still;
    let fetcher = Scheduler::new(settings, unchecked()).fetcher();
    // The newest answer of `path`: the longest silence a client of it can
    // have met, and the time from its request heard to its last write.
    let kept = |path: &str| {
        let writes = host.writes(path);
        let newest = writes.last().expect("answered");
        let silence = newest
            .windows(2)
            .map(|pair| pair[1].end.saturating_duration_since(pair[0].start))
            .max()
            .unwrap_or_default();
        let took = newest
            .last()
            .expect("heard")
            .end
            .saturating_duration_since(newest[0].start);
        (silence, took)
    };
    let mut asked = 0;
    loop {
        assert!(
            asked < ROUNDS,
            "the host was held up in each of {ROUNDS} rounds"
        );
        asked += 1;
        let steady = fetcher.bytes(&host.url("/steady.csv.gz"), 1 << 20);
        let (silence, took) = kept("/steady.csv.gz");
        let steady_kept = silence < still && took < floor;
        match &steady {
            Ok(had) => assert_eq!(had, &content),
            Err(error) => assert!(
                !steady_kept,
                "a body its host sent steadily was refused: {}",
                atomos_error::said(error)
            ),
        }
        let crawled = fetcher.bytes(&host.url("/crawling.csv.gz"), 1 << 20);
        let (silence, _) = kept("/crawling.csv.gz");
        let crawl_kept = silence < still;
        let Err(Error::Unfetched { why, .. }) = &crawled else {
            panic!("a body slower than the slowest was had: {crawled:?}");
        };
        let slower = why.starts_with("slower than 10000 bytes a second: ")
            && why.contains(" of 4000 bytes came in ");
        assert!(
            slower || (!crawl_kept && why.starts_with("nothing of the answer of ")),
            "{why}"
        );
        if steady_kept && crawl_kept {
            break;
        }
    }
}

#[test]
fn what_a_build_fetched_is_what_the_totals_grew_by_since_it_began() {
    let earlier = Totals {
        files: 2,
        bytes: 200,
        resumed: 1,
        busy: Duration::from_secs(1),
        peak: 4,
    };
    let later = Totals {
        files: 5,
        bytes: 500,
        busy: Duration::from_secs(3),
        peak: 8,
        ..earlier
    };
    assert_eq!(
        later.since(earlier),
        Totals {
            files: 3,
            bytes: 300,
            resumed: 0,
            busy: Duration::from_secs(2),
            peak: 8,
        }
    );
    // Totals of another scheduler, larger: nothing, not an underflow.
    assert_eq!(earlier.since(later).files, 0);
}

/// The ranges `host` was asked for, in order: none for a whole file.
fn ranges_asked(host: &Hosted) -> Vec<(Option<String>, u16)> {
    host.heard()
        .into_iter()
        .map(|request| (request.range, request.status))
        .collect()
}

#[test]
fn a_refusal_is_the_files_answer_and_a_partial_file_the_host_disowns_is_begun_again() {
    let host = Hosted::start();
    let cache = directory();
    let content = bytes(20, 50_000);
    let forbidden = hosted(
        &host,
        cache.path(),
        "/pool/forbidden.deb",
        &content,
        Fault {
            status: Some(403),
            ..Fault::default()
        },
    );
    let fetcher = Scheduler::new(quick(), unchecked()).fetcher();
    let refused = fetcher.have(&forbidden);
    assert!(
        matches!(&refused, Err(Error::Refused { status: 403, .. })),
        "{refused:?}"
    );
    assert_eq!(host.heard().len(), 1, "a refusal is not asked again");

    // Answered 416 to the rest of a partial file: the partial file is not
    // this file's start, and the file is asked for whole.
    let other = bytes(21, 50_000);
    let disowned = hosted(
        &host,
        cache.path(),
        "/pool/disowned.deb",
        &other,
        Fault {
            status: Some(416),
            times: 1,
            ..Fault::default()
        },
    );
    std::fs::write(
        cache.path().join(format!(".{}.0.partial", disowned.sha256)),
        b"abc",
    )
    .expect("planted");
    assert_eq!(had(&fetcher, &disowned), other);
    assert_eq!(
        ranges_asked(&host)[1..],
        [(Some("bytes=3-49999".to_owned()), 416), (None, 200)]
    );
}

#[test]
fn a_place_that_stops_giving_ranges_halfway_is_taken_whole_from_then_on() {
    let host = Hosted::start();
    let cache = directory();
    let large = bytes(22, 1 << 20);
    let one = hosted(
        &host,
        cache.path(),
        "/pool/kernel.deb",
        &large,
        Fault {
            ranges_for: Some(1),
            ..Fault::default()
        },
    );
    // One connection: the ranges are asked one after another.
    let fetcher = Scheduler::new(
        Settings {
            most: 1,
            ranged: 64 << 10,
            ..quick()
        },
        unchecked(),
    )
    .fetcher();
    assert_eq!(had(&fetcher, &one), large);
    let asked = ranges_asked(&host);
    assert_eq!(
        asked[..2],
        [
            (Some("bytes=0-262143".to_owned()), 206),
            (Some("bytes=262144-524287".to_owned()), 200)
        ]
    );
    // Its ranges are not to be relied on: the whole file, from its first
    // byte, asked for without a range.
    assert_eq!(asked[2..], [(None, 200)]);
    assert_eq!(held(cache.path()).len(), 1, "nothing left beside it");
}

#[test]
fn a_large_file_its_first_place_has_not_is_asked_of_the_next_range_by_range() {
    let first = Hosted::start();
    let next = Hosted::start();
    let cache = directory();
    let large = bytes(23, 1 << 20);
    next.host("/pool/kernel.deb", large.clone(), Fault::default());
    let one = wanted(
        &[first.url("/pool/kernel.deb"), next.url("/pool/kernel.deb")],
        cache.path(),
        &large,
    );
    let fetcher = Scheduler::new(
        Settings {
            ranged: 64 << 10,
            ..quick()
        },
        unchecked(),
    )
    .fetcher();
    assert_eq!(had(&fetcher, &one), large);
    assert_eq!(
        ranges_asked(&first),
        [(Some("bytes=0-262143".to_owned()), 404)]
    );
    assert_eq!(next.heard().len(), 4, "in its four ranges");
}

#[test]
fn a_range_or_a_file_whole_in_its_partial_file_already_is_not_asked_for() {
    let host = Hosted::start();
    let cache = directory();
    let large = bytes(24, 1 << 20);
    let one = hosted(
        &host,
        cache.path(),
        "/pool/kernel.deb",
        &large,
        Fault::default(),
    );
    std::fs::write(
        cache.path().join(format!(".{}.262144.partial", one.sha256)),
        &large[262_144..524_288],
    )
    .expect("planted");
    let fetcher = Scheduler::new(
        Settings {
            ranged: 64 << 10,
            ..quick()
        },
        unchecked(),
    )
    .fetcher();
    assert_eq!(had(&fetcher, &one), large);
    let mut asked: Vec<String> = ranges_asked(&host)
        .into_iter()
        .filter_map(|(range, _)| range)
        .collect();
    asked.sort();
    assert_eq!(
        asked,
        [
            "bytes=0-262143",
            "bytes=524288-786431",
            "bytes=786432-1048575"
        ]
    );

    // A file of one range, all of it there from a transfer that ended
    // before it was kept: held to its hash, kept, and nothing asked.
    let small = bytes(25, 40_000);
    let whole = hosted(
        &host,
        cache.path(),
        "/pool/small.deb",
        &small,
        Fault::default(),
    );
    std::fs::write(
        cache.path().join(format!(".{}.0.partial", whole.sha256)),
        &small,
    )
    .expect("planted");
    let before = host.heard().len();
    assert_eq!(had(&fetcher, &whole), small);
    assert_eq!(host.heard().len(), before);
}

#[test]
fn a_file_in_its_place_that_is_not_the_one_named_is_taken_away_and_fetched() {
    let host = Hosted::start();
    let cache = directory();
    let content = bytes(26, 30_000);
    let one = hosted(
        &host,
        cache.path(),
        "/pool/p.deb",
        &content,
        Fault::default(),
    );
    std::fs::write(&one.into, bytes(27, 30_000)).expect("planted");
    assert_eq!(
        had(&Scheduler::new(quick(), unchecked()).fetcher(), &one),
        content
    );
    assert_eq!(host.heard().len(), 1);

    // A place that is no directory: said with the path.
    let file = cache.path().join("a-file");
    std::fs::write(&file, b"not a directory").expect("planted");
    let unplaceable = Wanted {
        into: file.join("p.deb"),
        ..one
    };
    let failed = Scheduler::new(quick(), unchecked())
        .fetcher()
        .have(&unplaceable);
    assert!(
        matches!(&failed, Err(Error::Io { path, .. }) if path.starts_with(&file)),
        "{failed:?}"
    );
}

#[test]
fn a_small_file_cut_short_every_time_or_stopped_between_attempts_is_not_had() {
    let host = Hosted::start();
    host.host(
        "/dists/trixie/InRelease",
        bytes(28, 5_000),
        Fault {
            cut_after: Some(100),
            ..Fault::default()
        },
    );
    let fetcher = Scheduler::new(quick(), unchecked()).fetcher();
    let cut = fetcher.bytes(&host.url("/dists/trixie/InRelease"), 10_000);
    assert!(matches!(&cut, Err(Error::Unfetched { .. })), "{cut:?}");
    assert_eq!(host.heard().len(), 4, "asked the settings' times");

    // Stopped while it waits to ask again: the stop is its answer.
    host.host(
        "/dists/sid/InRelease",
        b"busy".to_vec(),
        Fault {
            status: Some(503),
            ..Fault::default()
        },
    );
    let patient = Scheduler::new(
        Settings {
            pause: Timeout::Answer.duration(),
            ..quick()
        },
        unchecked(),
    )
    .fetcher();
    let cache = directory();
    let missing = wanted(&[host.url("/pool/missing.deb")], cache.path(), b"missing");
    let heard = atomos_testkit::heard::listen();
    let url = host.url("/dists/sid/InRelease");
    let stopped = std::thread::scope(|scope| {
        // Refused once, and waiting to ask again, as the fetcher says on
        // the asking thread before its pause: then a file the build asked
        // for ahead cannot be had, and its fetching stops.
        let refused = url.clone();
        let (heard, patient, missing) = (&heard, &patient, &missing);
        let stopping = scope.spawn(move || {
            let deadline = Instant::now() + Timeout::Answer.duration();
            let said = heard.awaited_debug(
                TRANSFER_ASKED_AGAIN,
                |fields| {
                    fields
                        .iter()
                        .any(|(name, value)| name == "ATOMOS_URL" && *value == refused)
                },
                deadline,
            );
            patient.ahead([missing.clone()]);
            said
        });
        let stopped = patient.bytes(&url, 64);
        assert!(
            stopping.join().expect("the stopping thread"),
            "never refused: {:?}",
            host.heard()
        );
        stopped
    });
    assert!(
        matches!(&stopped, Err(Error::Stopped { why }) if why.contains("/pool/missing.deb answered 404")),
        "{stopped:?}"
    );
}

#[test]
fn a_file_taken_off_its_place_halfway_is_had_from_the_next_with_the_ranges_it_gave() {
    let first = Hosted::start();
    let next = Hosted::start();
    let cache = directory();
    let large = bytes(29, 1 << 20);
    first.host(
        "/pool/kernel.deb",
        large.clone(),
        Fault {
            gone_after: Some(2),
            ..Fault::default()
        },
    );
    next.host("/pool/kernel.deb", large.clone(), Fault::default());
    let one = wanted(
        &[first.url("/pool/kernel.deb"), next.url("/pool/kernel.deb")],
        cache.path(),
        &large,
    );
    // One connection: the ranges one after another, the third gone.
    let fetcher = Scheduler::new(
        Settings {
            most: 1,
            ranged: 64 << 10,
            ..quick()
        },
        unchecked(),
    )
    .fetcher();
    assert_eq!(had(&fetcher, &one), large);
    assert_eq!(
        ranges_asked(&first),
        [
            (Some("bytes=0-262143".to_owned()), 206),
            (Some("bytes=262144-524287".to_owned()), 206),
            (Some("bytes=524288-786431".to_owned()), 404)
        ]
    );
    // The next place is asked only for what the first did not give.
    let mut asked: Vec<String> = ranges_asked(&next)
        .into_iter()
        .filter_map(|(range, _)| range)
        .collect();
    asked.sort();
    assert_eq!(asked, ["bytes=524288-786431", "bytes=786432-1048575"]);
}

#[test]
fn ranges_that_cannot_be_joined_into_their_place_say_the_place() {
    let host = Hosted::start();
    let cache = directory();
    let large = bytes(30, 1 << 20);
    let one = hosted(
        &host,
        cache.path(),
        "/pool/kernel.deb",
        &large,
        Fault::default(),
    );
    // A directory where the file is to be kept.
    std::fs::create_dir(&one.into).expect("in the way");
    let fetcher = Scheduler::new(
        Settings {
            ranged: 64 << 10,
            ..quick()
        },
        unchecked(),
    )
    .fetcher();
    let failed = fetcher.have(&one);
    assert!(
        matches!(&failed, Err(Error::Io { path, .. }) if *path == one.into),
        "{failed:?}"
    );
    assert_eq!(host.heard().len(), 4, "every range was fetched");
}

#[test]
fn a_place_nobody_answers_at_is_asked_the_settings_times_and_said_as_unfetched() {
    let (_held, at) = atomos_testkit::listening::refusing();
    let cache = directory();
    let content = bytes(31, 1_000);
    let one = wanted(&[format!("http://{at}/pool/p.deb")], cache.path(), &content);
    let failed = Scheduler::new(quick(), unchecked()).fetcher().have(&one);
    assert!(
        matches!(&failed, Err(Error::Unfetched { url, .. }) if *url == one.sources[0]),
        "{failed:?}"
    );
    assert!(!one.into.exists());
}

#[test]
fn two_builds_at_once_fetch_a_large_file_they_share_once_and_both_have_it() {
    // Two schedulers on one cache: two builds, as two processes are.
    let large = bytes(32, 1 << 20);
    for round in 0..8u8 {
        let host = Hosted::start();
        let cache = directory();
        let one = hosted(
            &host,
            cache.path(),
            "/pool/kernel.deb",
            &large,
            Fault {
                slow: Some(4_000_000),
                ..Fault::default()
            },
        );
        let settings = Settings {
            ranged: 64 << 10,
            ..quick()
        };
        let (first, second) = (
            Scheduler::new(settings.clone(), unchecked()).fetcher(),
            Scheduler::new(settings, unchecked()).fetcher(),
        );
        std::thread::scope(|scope| {
            let a = scope.spawn(|| had(&first, &one));
            let b = scope.spawn(|| had(&second, &one));
            assert_eq!(a.join().expect("the first"), large, "round {round}");
            assert_eq!(b.join().expect("the second"), large, "round {round}");
        });
        let name = format!("{}.deb", one.sha256);
        assert_eq!(
            held(cache.path()),
            [(name, large.clone())],
            "round {round}: the file, and nothing beside it"
        );
        // One build fetched it, in its four ranges; the other waited and
        // took what it kept.
        assert_eq!(host.heard().len(), 4, "round {round}: {:?}", host.heard());
    }
}

#[test]
fn a_place_that_gives_ranges_to_some_requests_and_not_others_is_taken_whole() {
    let host = Hosted::start();
    let cache = directory();
    let large = bytes(33, 1 << 20);
    // Behind a balancer: two requests for ranges get them, every later one
    // the whole file -- while the four ranges are in flight at once.
    let one = hosted(
        &host,
        cache.path(),
        "/pool/kernel.deb",
        &large,
        Fault {
            ranges_for: Some(2),
            slow: Some(2_000_000),
            ..Fault::default()
        },
    );
    let scheduler = Scheduler::new(
        Settings {
            most: 4,
            ranged: 64 << 10,
            ..quick()
        },
        unchecked(),
    );
    let fetcher = scheduler.fetcher();
    assert_eq!(had(&fetcher, &one), large);
    assert_eq!(held(cache.path()).len(), 1, "nothing left beside it");
    // From then on the host's files are asked for whole.
    let other = bytes(34, 1 << 20);
    let two = hosted(
        &host,
        cache.path(),
        "/pool/other.deb",
        &other,
        Fault::default(),
    );
    assert_eq!(had(&fetcher, &two), other);
    let asked: Vec<(Option<String>, u16)> = host
        .heard()
        .into_iter()
        .filter(|request| request.path == "/pool/other.deb")
        .map(|request| (request.range, request.status))
        .collect();
    assert_eq!(asked, [(None, 200)]);
}

#[test]
fn a_range_said_to_be_another_or_to_end_past_any_byte_is_no_range_and_the_file_comes_whole() {
    for said in [
        "bytes 0-18446744073709551615/*",
        "bytes 0-18446744073709551615/18446744073709551615",
        "bytes 1-262144/1048576",
        "bytes 0-262143/1048577",
        "bytes",
    ] {
        let host = Hosted::start();
        let cache = directory();
        let large = bytes(35, 1 << 20);
        let one = hosted(
            &host,
            cache.path(),
            "/pool/kernel.deb",
            &large,
            Fault {
                content_range: Some(said.to_owned()),
                times: 1,
                ..Fault::default()
            },
        );
        let fetcher = Scheduler::new(
            Settings {
                ranged: 64 << 10,
                ..quick()
            },
            unchecked(),
        )
        .fetcher();
        assert_eq!(had(&fetcher, &one), large, "{said}");
        assert_eq!(
            ranges_asked(&host),
            [(Some("bytes=0-262143".to_owned()), 206), (None, 200)],
            "{said}"
        );
        assert_eq!(
            held(cache.path()).len(),
            1,
            "{said}: nothing left beside it"
        );
    }
}

#[test]
fn a_file_that_moved_is_followed_a_few_times_and_never_more() {
    let host = Hosted::start();
    let cache = directory();
    let content = bytes(36, 20_000);
    // A chain of moves: /m0 to /m1, and so on, the file at its end.
    let chain = |name: &str, hops: usize| -> String {
        for hop in 0..hops {
            host.host(
                &format!("/{name}{hop}"),
                Vec::new(),
                Fault {
                    moved_to: Some(host.url(&format!("/{name}{}", hop + 1))),
                    ..Fault::default()
                },
            );
        }
        host.host(&format!("/{name}{hops}"), content.clone(), Fault::default());
        host.url(&format!("/{name}0"))
    };
    let fetcher = Scheduler::new(quick(), unchecked()).fetcher();
    let five = wanted(&[chain("five", 5)], cache.path(), &content);
    assert_eq!(had(&fetcher, &five), content);
    assert_eq!(
        fetcher.bytes(&chain("small", 5), 30_000).expect("followed"),
        content
    );
    // A sixth is one too many, refused and not asked again.
    let cache = directory();
    let first = chain("six", 6);
    let six = wanted(std::slice::from_ref(&first), cache.path(), &content);
    let refused = fetcher.have(&six).expect_err("too many");
    // The host and port the chain is served from, which redirected.
    let at = first
        .trim_start_matches("http://")
        .split_once('/')
        .map_or(first.as_str(), |(at, _)| at);
    assert!(
        matches!(&refused, Error::Unfetched { why, .. } if *why == format!(
            "{at} redirected the request once more after 5 redirects, the most its program follows"
        )),
        "{}",
        atomos_error::said(&refused)
    );
    let asked = host
        .heard()
        .iter()
        .filter(|request| request.path == "/six0")
        .count();
    assert_eq!(asked, 1, "a refusal is not asked again");
    assert!(matches!(
        fetcher.bytes(&chain("many", 6), 30_000),
        Err(Error::Unfetched { .. })
    ));
}

#[test]
fn a_file_one_build_asked_for_ahead_stops_that_build_alone() {
    let (fast, slow) = (Hosted::start(), Hosted::start());
    let cache = directory();
    let slowly = hosted(
        &slow,
        cache.path(),
        "/pool/slow.deb",
        &bytes(37, 2_000_000),
        Fault {
            slow: Some(20_000),
            ..Fault::default()
        },
    );
    let content = bytes(38, 30_000);
    let other = hosted(
        &fast,
        cache.path(),
        "/pool/other.deb",
        &content,
        Fault::default(),
    );
    let missing = wanted(&[fast.url("/pool/missing.deb")], cache.path(), b"missing");
    let scheduler = Scheduler::new(quick(), unchecked());
    let (stopping, going) = (scheduler.fetcher(), scheduler.fetcher());
    stopping.ahead([slowly.clone(), missing.clone()]);
    let stopped = stopping.have(&slowly).expect_err("stopped");
    assert!(
        matches!(&stopped, Error::Stopped { why } if why.contains("/pool/missing.deb answered 404")),
        "{}",
        atomos_error::said(&stopped)
    );
    assert!(matches!(stopping.have(&other), Err(Error::Stopped { .. })));
    assert!(matches!(
        stopping.bytes(&fast.url("/pool/other.deb"), 64),
        Err(Error::Stopped { .. })
    ));
    // Another build of the same scheduler fetches on, and asks again for
    // what failed: its own attempt.
    assert_eq!(had(&going, &other), content);
    let before = fast.heard().len();
    assert!(matches!(
        going.have(&missing),
        Err(Error::Refused { status: 404, .. })
    ));
    assert_eq!(fast.heard().len(), before + 1);
    // The slow file nobody wants any more was let go: its transfer ended,
    // as the scheduler tells, and was never kept.
    assert!(
        scheduler.transfers_ended_within(Timeout::Answer.duration()),
        "the transfer nobody wants never stopped"
    );
    // And as the kernel tells: no descriptor of the process holds its
    // partial file, so nothing can write it from now on.
    let partial = cache.path().join(format!(".{}.0.partial", slowly.sha256));
    assert!(!held_open(&partial), "the partial file is still held open");
    assert!(!slowly.into.exists());
}

#[test]
fn a_host_that_asks_for_fewer_and_a_pause_gets_both() {
    let host = Hosted::start();
    let cache = directory();
    let content = bytes(39, 40_000);
    let one = hosted(
        &host,
        cache.path(),
        "/pool/busy.deb",
        &content,
        Fault {
            status: Some(429),
            retry_after: Some("1".to_owned()),
            times: 1,
            ..Fault::default()
        },
    );
    let scheduler = Scheduler::new(quick(), unchecked());
    let fetcher = scheduler.fetcher();
    let started = std::time::Instant::now();
    assert_eq!(had(&fetcher, &one), content);
    assert!(
        started.elapsed() >= Duration::from_secs(1),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(
        scheduler.connections()[&host.url("").trim_end_matches('/').to_owned()],
        MOST / 2
    );
    // A small file the same: 503 and a pause named, then the file.
    host.host(
        "/dists/trixie/InRelease",
        b"signed".to_vec(),
        Fault {
            status: Some(503),
            retry_after: Some("1".to_owned()),
            times: 1,
            ..Fault::default()
        },
    );
    let started = std::time::Instant::now();
    assert_eq!(
        fetcher
            .bytes(&host.url("/dists/trixie/InRelease"), 64)
            .expect("asked again"),
        b"signed"
    );
    assert!(started.elapsed() >= Duration::from_secs(1));
    assert_eq!(
        scheduler.connections()[&host.url("").trim_end_matches('/').to_owned()],
        MOST / 4
    );
}

#[test]
fn a_burst_of_refusals_halves_a_host_once_and_a_lone_503_not_at_all() {
    let host = Hosted::start();
    let cache = directory();
    // Eight files asked at once, each refused once as too many, the
    // refusals held by the host until all eight were asked: one halving.
    let refused = |status: u16| Fault {
        status: Some(status),
        times: 1,
        ..Fault::default()
    };
    let wanted: Vec<(Wanted, Vec<u8>)> = (0..8u8)
        .map(|index| {
            let content = bytes(index + 60, 20_000);
            let one = hosted(
                &host,
                cache.path(),
                &format!("/pool/burst{index}.deb"),
                &content,
                Fault {
                    gathered: Some(8),
                    ..refused(429)
                },
            );
            (one, content)
        })
        .collect();
    let scheduler = Scheduler::new(quick(), unchecked());
    let fetcher = scheduler.fetcher();
    fetcher.ahead(wanted.iter().map(|(one, _)| one.clone()));
    for (one, content) in &wanted {
        assert_eq!(&had(&fetcher, one), content);
    }
    let host_lane = host.url("").trim_end_matches('/').to_owned();
    assert_eq!(scheduler.connections()[&host_lane], MOST / 2);
    // A 503 that names no pause, alone in its epoch: maintenance as often
    // as too many, and no evidence.
    let content = bytes(70, 20_000);
    let lone = hosted(
        &host,
        cache.path(),
        "/pool/lone.deb",
        &content,
        refused(503),
    );
    assert_eq!(had(&fetcher, &lone), content);
    assert_eq!(scheduler.connections()[&host_lane], MOST / 2);
}

#[test]
fn a_connection_reset_is_asked_again_from_its_last_byte() {
    let host = Hosted::start();
    let cache = directory();
    let content = bytes(40, 300_000);
    let one = hosted(
        &host,
        cache.path(),
        "/pool/reset.deb",
        &content,
        Fault {
            cut_after: Some(100_000),
            reset: true,
            times: 1,
            ..Fault::default()
        },
    );
    let fetcher = Scheduler::new(quick(), unchecked()).fetcher();
    assert_eq!(had(&fetcher, &one), content);
    let asked = ranges_asked(&host);
    assert_eq!(asked.len(), 2, "{asked:?}");
    assert!(
        asked[1]
            .0
            .as_deref()
            .is_some_and(|range| range.starts_with("bytes=") && range.ends_with("-299999")),
        "{asked:?}"
    );
    assert_eq!(fetcher.totals().resumed, 1);
}

#[test]
fn a_build_killed_with_the_files_lock_leaves_it_for_the_next_to_go_on_with() {
    // What a killed build leaves: its lock's name, held by nobody -- the
    // kernel releases a lock with its holder -- and a range half written.
    let host = Hosted::start();
    let cache = directory();
    let large = bytes(41, 1 << 20);
    let one = hosted(
        &host,
        cache.path(),
        "/pool/kernel.deb",
        &large,
        Fault::default(),
    );
    let lock = cache.path().join(format!(".{}.lock", one.sha256));
    let holder = atomos_syscall_process::locked::Locked::try_exclusive(
        std::fs::File::create(&lock).expect("its lock"),
    )
    .expect("held");
    std::fs::write(
        cache.path().join(format!(".{}.0.partial", one.sha256)),
        &large[..100_000],
    )
    .expect("a range half written");
    // While it is held, nothing is fetched: the fetcher tries the lock --
    // opens its file, finds it held and closes it -- and tries it again
    // after its pause, and asks the host nothing.
    let mut tries = Openings::of(&lock);
    let fetcher = Scheduler::new(
        Settings {
            ranged: 64 << 10,
            ..quick()
        },
        unchecked(),
    )
    .fetcher();
    fetcher.ahead([one.clone()]);
    assert!(
        tries.reached(2, Timeout::Answer.duration()),
        "the fetcher never tried the lock again"
    );
    assert_eq!(host.heard(), Vec::new(), "held by another");
    // Killed: the lock released, its name left.
    drop(holder);
    assert_eq!(had(&fetcher, &one), large);
    let asked = ranges_asked(&host);
    assert!(
        asked.contains(&(Some("bytes=100000-262143".to_owned()), 206)),
        "went on from the range half written: {asked:?}"
    );
    assert_eq!(
        held(cache.path()),
        [(format!("{}.deb", one.sha256), large)],
        "the lock's name gone with the rest"
    );
}

/// What tells this test binary, run again, that it is the build to kill:
/// the cache it fetches into, and the address of the file.
const KILLED_CACHE: &str = "ATOMOS_FETCH_KILLED_CACHE";
const KILLED_URL: &str = "ATOMOS_FETCH_KILLED_URL";

#[test]
fn a_build_process_killed_mid_write_leaves_its_lock_and_bytes_for_the_next_to_go_on_with() {
    let large = bytes(43, 1 << 20);
    // The child: a build of its own, fetching the file until it is killed.
    if let (Some(cache), Some(url)) = (
        std::env::var_os(KILLED_CACHE),
        std::env::var(KILLED_URL).ok(),
    ) {
        let one = wanted(&[url], Path::new(&cache), &large);
        let _ = Scheduler::new(quick(), unchecked()).fetcher().have(&one);
        return;
    }
    let host = Hosted::start();
    let cache = directory();
    // Slow, so that the child is killed with the file half written.
    let slow = Fault {
        slow: Some(200_000),
        ..Fault::default()
    };
    let one = hosted(&host, cache.path(), "/pool/firmware.deb", &large, slow);
    let mut child = atomos_testkit::run::command(std::env::current_exe().expect("this test"))
        .args([
            "--exact",
            "a_build_process_killed_mid_write_leaves_its_lock_and_bytes_for_the_next_to_go_on_with",
            "--test-threads=1",
        ])
        .env(KILLED_CACHE, cache.path())
        .env(KILLED_URL, &one.sources[0])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("started");
    let partial = cache.path().join(format!(".{}.0.partial", one.sha256));
    let written = || std::fs::metadata(&partial).map_or(0, |metadata| metadata.len());
    assert!(
        grown(&partial, 40_000, Timeout::Start),
        "the child wrote nothing"
    );
    child.kill().expect("killed");
    let _ = child.wait().expect("ended");
    let partly = written();
    assert!(partly > 0 && partly < large.len() as u64, "{partly}");
    let lock = cache.path().join(format!(".{}.lock", one.sha256));
    assert!(lock.exists(), "a killed build takes no name away");

    // The next build takes the lock its holder's death released, and goes
    // on from the bytes the killed one wrote.
    host.host("/pool/firmware.deb", large.clone(), Fault::default());
    let next = Scheduler::new(quick(), unchecked()).fetcher();
    assert_eq!(had(&next, &one), large);
    let from: u64 = host
        .heard()
        .pop()
        .and_then(|last| {
            last.range?
                .strip_prefix("bytes=")?
                .split('-')
                .next()?
                .parse()
                .ok()
        })
        .expect("a range from where the killed build stopped");
    assert!(from >= partly, "{from} < {partly}");
    assert_eq!(next.totals().resumed, 1);
    assert_eq!(
        held(cache.path()),
        [(format!("{}.deb", one.sha256), large)],
        "the file, its lock's name gone with the rest"
    );
}

#[test]
fn a_place_that_fails_once_with_a_server_error_is_asked_again() {
    let host = Hosted::start();
    let cache = directory();
    let failing = Fault {
        status: Some(500),
        times: 1,
        ..Fault::default()
    };
    let content = bytes(44, 3_000);
    let one = hosted(
        &host,
        cache.path(),
        "/pool/a.deb",
        &content,
        failing.clone(),
    );
    let fetcher = Scheduler::new(quick(), unchecked()).fetcher();
    assert_eq!(had(&fetcher, &one), content);
    host.host("/dists/sid/InRelease", b"Suite: sid\n".to_vec(), failing);
    assert_eq!(
        fetcher
            .bytes(&host.url("/dists/sid/InRelease"), 64)
            .expect("asked again"),
        b"Suite: sid\n"
    );
    let statuses: Vec<u16> = host
        .heard()
        .into_iter()
        .map(|request| request.status)
        .collect();
    assert_eq!(statuses, [500, 200, 500, 200]);
}

#[test]
fn a_partial_file_longer_than_its_range_is_begun_again() {
    let host = Hosted::start();
    let cache = directory();
    let content = bytes(45, 2_000);
    let one = hosted(
        &host,
        cache.path(),
        "/pool/a.deb",
        &content,
        Fault::default(),
    );
    // Left by a cut of the file that was longer: none of it is taken.
    std::fs::write(
        cache.path().join(format!(".{}.0.partial", one.sha256)),
        bytes(46, 2_500),
    )
    .expect("an earlier cut's bytes");
    let fetcher = Scheduler::new(quick(), unchecked()).fetcher();
    assert_eq!(had(&fetcher, &one), content);
    assert_eq!(
        ranges_asked(&host),
        [(None, 200)],
        "asked from its first byte"
    );
    assert_eq!(fetcher.totals().resumed, 0);
    assert_eq!(held(cache.path()).len(), 1);
}

#[test]
fn a_partial_file_that_cannot_be_written_is_said_with_its_path() {
    let host = Hosted::start();
    let cache = directory();
    let content = bytes(47, 2_000);
    let one = hosted(
        &host,
        cache.path(),
        "/pool/a.deb",
        &content,
        Fault::default(),
    );
    // A pipe where the partial file goes: opened, and never cut or
    // written to its place.
    let partial = cache.path().join(format!(".{}.0.partial", one.sha256));
    atomos_syscall::fs::mknodat(
        atomos_syscall::fs::CWD,
        &partial,
        atomos_syscall::fs::FileType::Fifo,
        atomos_syscall::fs::Mode::from_raw_mode(0o644),
        0,
    )
    .expect("a pipe");
    let fetcher = Scheduler::new(quick(), unchecked()).fetcher();
    assert!(matches!(
        fetcher.have(&one),
        Err(Error::Io { path, .. }) if path == partial
    ));
    assert!(!one.into.exists(), "nothing kept");
}

#[test]
fn a_place_that_sends_more_or_fewer_bytes_than_the_file_has_is_not_taken() {
    let host = Hosted::start();
    let cache = directory();
    let content = bytes(48, 1_000);
    host.host("/pool/a.deb", content.clone(), Fault::default());
    let fetcher = Scheduler::new(quick(), unchecked()).fetcher();
    // More: a place that sends the file's 900 bytes gives it, and one that
    // sends a byte more is refused at that byte (atomos_testkit::bound) --
    // each asked by a scheduler of its own, into a cache of its own.
    let kept = atomos_testkit::bound::holds(
        900,
        |length| {
            let (path, cache) = (format!("/sized/{length}.deb"), directory());
            let length = usize::try_from(length).expect("a length");
            host.host(&path, content[..length].to_vec(), Fault::default());
            let shorter = wanted(&[host.url(&path)], cache.path(), &content[..900]);
            Scheduler::new(quick(), unchecked())
                .fetcher()
                .have(&shorter)
        },
        |error| matches!(error, Error::NotNamed { why, .. } if why == "more than its 900 bytes"),
    );
    assert_eq!(kept.metadata().expect("its size").len(), 900);
    // Fewer: cut short every time it is asked, and not had.
    let mut longer = content.clone();
    longer.extend_from_slice(&bytes(49, 100));
    let longer = wanted(&[host.url("/pool/a.deb")], cache.path(), &longer);
    assert!(matches!(
        fetcher.have(&longer),
        Err(Error::Unfetched { why, .. })
            if why.starts_with("cut short after 1000 bytes in ") && why.ends_with(" bytes a second")
    ));
    // Given up, its partial files stay for whoever asks next: nothing else.
    assert!(
        listed(cache.path())
            .iter()
            .all(|(name, _)| name.starts_with('.')),
        "nothing kept"
    );
}

/// `path`'s time of change set `ago` back, as a file a build left then has.
fn aged(path: &Path, ago: Duration) {
    std::fs::File::options()
        .write(true)
        .open(path)
        .and_then(|file| file.set_modified(std::time::SystemTime::now() - ago))
        .expect("aged");
}

/// Wait until the partial file at `path` holds `least` bytes: a transfer
/// under way.
fn written(path: &Path, least: u64) {
    assert!(
        grown(path, least, Timeout::Answer),
        "{} never grew",
        path.display()
    );
}

#[test]
fn a_collection_beside_a_build_takes_neither_its_lock_nor_what_it_writes() {
    let host = Hosted::start();
    let cache = directory();
    let pool = cache.path().join("pool");
    std::fs::create_dir_all(&pool).expect("the pool");
    // Half a megabyte a second: two seconds of transfer to run a
    // collection in.
    let content = bytes(80, 1 << 20);
    let mut one = hosted(
        &host,
        cache.path(),
        "/pool/kept-going.deb",
        &content,
        Fault {
            slow: Some(512 << 10),
            ..Fault::default()
        },
    );
    one.into = pool.join(format!("{}.deb", one.sha256));
    // A build killed three days ago left its lock and a quarter of the
    // file; this one goes on with both.
    let lock = pool.join(format!(".{}.lock", one.sha256));
    let partial = pool.join(format!(".{}.0.partial", one.sha256));
    std::fs::write(&lock, b"").expect("left");
    std::fs::write(&partial, &content[..256 << 10]).expect("left");
    let three_days = Duration::from_hours(72);
    aged(&lock, three_days);
    aged(&partial, three_days);
    let domain = atomos_cache::collection::Domain::new(
        cache.path(),
        &[atomos_cache::collection::Place {
            name: "pool",
            layout: atomos_cache::collection::Layout::Files { ending: ".deb" },
            retained: false,
        }],
    );
    let scheduler = Scheduler::new(quick(), unchecked());
    std::thread::scope(|scope| {
        let fetching = scope.spawn(|| had(&scheduler.fetcher(), &one));
        written(&partial, 384 << 10);
        // Taken, and refreshed as it was taken.
        let day_ago = std::time::SystemTime::now() - Duration::from_hours(24);
        let changed = std::fs::metadata(&lock).and_then(|metadata| metadata.modified());
        assert!(
            changed.is_ok_and(|changed| changed > day_ago),
            "the lock marked when taken"
        );
        // A build that has held it for three days, as far as its age
        // tells: only the lock itself shows it held.
        aged(&lock, three_days);
        aged(&partial, three_days);
        // Collected while the build holds the lock and writes.
        let _ = domain
            .collect(&atomos_cache::collection::Policy::reached(None))
            .expect("collected");
        assert!(lock.exists(), "a held lock taken away");
        assert!(partial.exists(), "a held lock's partial file taken away");
        // Its lock still held when the file is renamed: the file handed out.
        assert_eq!(fetching.join().expect("the build"), content);
    });
    assert!(
        !lock.exists() && !partial.exists(),
        "nothing left beside it"
    );
}

#[test]
fn a_build_whose_bytes_another_writer_changed_on_disk_is_never_handed_them() {
    let host = Hosted::start();
    let cache = directory();
    let content = bytes(81, 1 << 20);
    let one = hosted(
        &host,
        cache.path(),
        "/pool/written-over.deb",
        &content,
        Fault {
            slow: Some(512 << 10),
            ..Fault::default()
        },
    );
    let partial = cache.path().join(format!(".{}.0.partial", one.sha256));
    let lock = cache.path().join(format!(".{}.lock", one.sha256));
    let scheduler = Scheduler::new(quick(), unchecked());
    let fetcher = scheduler.fetcher();
    std::thread::scope(|scope| {
        let fetching = scope.spawn(|| fetcher.have(&one).map(|_| ()));
        written(&partial, 256 << 10);
        // What keeps to no protocol: the lock taken away by hand, and the
        // first bytes written over through the partial file's name, as a
        // second writer that took a lock of its own would.
        std::fs::remove_file(&lock).expect("the lock taken from under its holder");
        let file = std::fs::File::options()
            .write(true)
            .open(&partial)
            .expect("the same partial file");
        std::os::unix::fs::FileExt::write_all_at(&file, &[0u8; 4096], 0).expect("written over");
        drop(file);
        let said = fetching.join().expect("the build");
        assert!(said.is_err(), "handed bytes it did not fetch");
    });
    assert!(!one.into.exists(), "nothing kept in its place");
}
