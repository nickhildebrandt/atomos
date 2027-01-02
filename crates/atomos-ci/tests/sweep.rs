// SPDX-License-Identifier: Apache-2.0

//! The sweep of the build directories (`atomos_ci::sweep`, measurement
//! 0096) over planted profile directories: each case plants units, states
//! and cargo 1.99's parts whose times say whether they must go or stay,
//! sweeps, and finds exactly those that must go gone and every other there
//! -- the planted cases the contract stage once planted before every sweep,
//! which a differential showed swept identically here.
//!
//! The rules are handed the times each case planted (`Planting`), not the
//! file system's: setting a time moves the change time on, so relatime notes
//! the next read, and another program's read -- Microsoft Defender's sensor
//! reads each file written once it is closed, the later the busier the host
//! (measurement 0096) -- would turn a planted "read five hours ago" into
//! "read now". Such a read only moves a file's access time on, never back,
//! and changes neither its modification nor its change time: so where a
//! case holds that arming kept a fingerprint's times, it holds its
//! modification time unchanged and its access time not earlier, which an
//! arming with any time but the file's own breaks. Whether the kernel notes
//! cargo's reads is asked at sweep time (`reads_noted`), and has cases of
//! its own here.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, FileTimes, Metadata};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime};

use atomos_ci::sweep::lock::{Kind, tried};
use atomos_ci::sweep::profile::{BOUND, Budget, Count, STATE, records_of, sweep_profile};
use atomos_ci::sweep::units::RUN;
use atomos_ci::sweep::verdicts::{DAY, Reason};
use atomos_ci::sweep::{Clock, Machine, reads_noted, run_lock, sweep, times_of};

/// An hour, in seconds.
const HOUR: f64 = 3600.0;

/// The boot every planted record and clock names.
const BOOT: &str = "planted-boot";

/// The record every planted fingerprint holds, but what a case changes.
const RECORD: &str = r#"{"rustc":1,"features":"[]","target":2,"profile":3,"path":4,"deps":[],"local":[{"CheckDepInfo":{"dep_info":"x","fingerprint":"mtime"}}],"rustflags":[],"config":5,"compile_kind":0}"#;

/// The workspace members of the planted directories.
fn members() -> BTreeSet<String> {
    "adfgijklmprstw"
        .chars()
        .map(|name| format!("atomos-{name}"))
        .chain((0..8).map(|index| format!("atomos-field{index}")))
        .collect()
}

/// A time in seconds since 1970 as the system's.
fn system(seconds: f64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs_f64(seconds)
}

/// The trees a case plants, and every time it set in them, by path; and
/// what the sweep is told of reads and of the clock.
struct Planting {
    /// The times set, by path.
    recorded: Mutex<BTreeMap<PathBuf, (f64, f64)>>,
    /// Whether reads are noted.
    noted: bool,
    /// The clock.
    clock: Clock,
    /// What it refuses to remove, as a file system that will not.
    refused: BTreeSet<PathBuf>,
}

impl Machine for Planting {
    fn times(&self, path: &Path, found: &Metadata) -> (f64, f64) {
        self.recorded
            .lock()
            .expect("unpoisoned")
            .get(path)
            .copied()
            .unwrap_or_else(|| times_of(found))
    }

    fn reads_noted(&self, _probe: &Path) -> bool {
        self.noted
    }

    fn clock(&self) -> Clock {
        self.clock.clone()
    }

    fn remove(&self, path: &Path) -> std::io::Result<()> {
        if self.refused.contains(path) {
            return Err(std::io::ErrorKind::PermissionDenied.into());
        }
        atomos_ci::sweep::profile::remove(path)
    }
}

impl Planting {
    /// A planting whose clock stands at `now`, as the planted records do.
    fn at(now: f64) -> Self {
        Self {
            recorded: Mutex::new(BTreeMap::new()),
            noted: true,
            clock: Clock {
                wall: now,
                boot: BOOT.to_owned(),
                since_boot: 1e6,
            },
            refused: BTreeSet::new(),
        }
    }

    /// A path's access and modification times set, and recorded; no link
    /// followed.
    fn set_times(&self, path: &Path, read: f64, modified: f64) {
        File::open(path)
            .and_then(|file| {
                file.set_times(
                    FileTimes::new()
                        .set_accessed(system(read))
                        .set_modified(system(modified)),
                )
            })
            .expect("its times set");
        self.recorded
            .lock()
            .expect("unpoisoned")
            .insert(path.to_owned(), (read, modified));
    }

    /// Every entry of a tree given one time; no link followed, a link's
    /// own time planted.
    fn aged(&self, path: &Path, when: f64) {
        let mut pending = vec![path.to_owned()];
        while let Some(directory) = pending.pop() {
            for entry in std::fs::read_dir(&directory).expect("listed") {
                let entry = entry.expect("listed").path();
                let kind = std::fs::symlink_metadata(&entry)
                    .expect("there")
                    .file_type();
                if kind.is_symlink() {
                    // A link's own times cannot be set through the standard
                    // library; the rules read the times planted, so it is
                    // planted by its record alone.
                    self.recorded
                        .lock()
                        .expect("unpoisoned")
                        .insert(entry, (when, when));
                    continue;
                }
                if kind.is_dir() {
                    pending.push(entry.clone());
                }
                self.set_times(&entry, when, when);
            }
        }
        self.set_times(path, when, when);
    }

    /// A planted file or tree replaced by a symbolic link to `target`, its
    /// own record forgotten.
    fn replace_by_link(&self, path: &Path, target: &Path) {
        if path.is_dir() {
            std::fs::remove_dir_all(path).expect("removed");
        } else {
            std::fs::remove_file(path).expect("removed");
        }
        self.recorded.lock().expect("unpoisoned").remove(path);
        std::os::unix::fs::symlink(target, path).expect("linked");
    }

    /// A unit of cargo 1.100's layout, its fingerprints' times set:
    /// `changed` replaces a field of its record, `broken` makes it
    /// unreadable, `failed` empties its fingerprints as a failed build does,
    /// `check` writes what a check writes in place of a program.
    fn plant(
        &self,
        at: &Path,
        package: &str,
        hash: &str,
        (read, compiled): (f64, f64),
        how: How,
    ) -> PathBuf {
        let fingerprint = at
            .join("build")
            .join(package)
            .join(hash)
            .join("fingerprint");
        std::fs::create_dir_all(&fingerprint).expect("made");
        let unit = fingerprint.parent().expect("a unit").to_owned();
        std::fs::create_dir(unit.join("out")).expect("made");
        if how.check {
            std::fs::write(unit.join("out/libprogram.rmeta"), [0_u8; 64]).expect("written");
            std::fs::write(unit.join("out/program.d"), b"").expect("written");
        } else {
            std::fs::write(unit.join("out/program"), [0_u8; 64]).expect("written");
        }
        let mut record: atomos_json::Value = atomos_json::from_str(RECORD).expect("a record");
        if let Some((field, value)) = how.changed {
            record[field] = atomos_json::Value::String(value.to_owned());
        }
        let default = [format!("test-lib-{}", package.replace('-', "_"))];
        let stems: Vec<String> = how.stems.map_or_else(
            || default.to_vec(),
            |stems| stems.iter().map(|stem| (*stem).to_owned()).collect(),
        );
        for stem in &stems {
            let text = if how.broken {
                "{".to_owned()
            } else {
                record.to_string()
            };
            std::fs::write(fingerprint.join(format!("{stem}.json")), text).expect("written");
            let signal = fingerprint.join(stem);
            std::fs::write(&signal, if how.failed { &[][..] } else { &[0_u8; 16][..] })
                .expect("written");
            self.set_times(&signal, read, compiled);
        }
        if stems != [RUN] {
            let stamp = fingerprint.join("invoked.timestamp");
            std::fs::write(&stamp, b"").expect("written");
            let when = how.invoked.unwrap_or(compiled - 30.0);
            self.set_times(&stamp, when, when);
        }
        unit
    }

    /// A unit's incremental state, with one finished session, and an
    /// unfinished one after it where `working`.
    fn plant_state(
        &self,
        profile: &Path,
        name: &str,
        (began, ended): (f64, f64),
        working: bool,
    ) -> PathBuf {
        let state = profile.join("incremental").join(name);
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "a planted session's start, in microseconds since 1970"
        )]
        let start = base36((began * 1e6) as u64);
        let session = state.join(format!("s-{start}-1a2b-{}", "0".repeat(20)));
        std::fs::create_dir_all(&session).expect("made");
        std::fs::write(session.join("dep-graph.bin"), [0_u8; 64]).expect("written");
        std::fs::write(state.join(format!("s-{start}-1a2b.lock")), b"").expect("written");
        if working {
            #[expect(
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss,
                reason = "a planted session's start, in microseconds since 1970"
            )]
            let end = base36((ended * 1e6) as u64);
            std::fs::create_dir(state.join(format!("s-{end}-3c4d-working"))).expect("made");
        }
        self.aged(&state, ended);
        state
    }
}

/// How a unit is planted, beyond its times.
#[derive(Clone, Copy, Default)]
struct How {
    /// Its fingerprints' stems, where not its library's test.
    stems: Option<&'static [&'static str]>,
    /// One field of its record changed.
    changed: Option<(&'static str, &'static str)>,
    /// When cargo invoked it, where not thirty seconds before it was
    /// compiled.
    invoked: Option<f64>,
    /// Its records unreadable.
    broken: bool,
    /// Its fingerprints emptied.
    failed: bool,
    /// A check's: metadata alone in its `out/`.
    check: bool,
}

/// A number as rustc writes it in a session's name.
fn base36(mut number: u64) -> String {
    let digits = b"0123456789abcdefghijklmnopqrstuvwxyz";
    let mut said = Vec::new();
    loop {
        said.push(digits[usize::try_from(number % 36).expect("a digit")]);
        number /= 36;
        if number == 0 {
            break;
        }
    }
    said.reverse();
    String::from_utf8(said).expect("ASCII")
}

/// A planted profile directory: its path, what must go, what must stay,
/// the tree outside it its links point to, and the planting.
struct Planted {
    profile: PathBuf,
    going: BTreeSet<PathBuf>,
    staying: BTreeSet<PathBuf>,
    outside: PathBuf,
    planting: Planting,
}

/// The planted profile directory under `at`, swept at `now`: what cargo
/// 1.99 left was last read `former_age` ago.
#[expect(
    clippy::too_many_lines,
    reason = "every case of the rules in one tree, each said beside what it plants"
)]
fn planted(at: &Path, now: f64, former_age: f64) -> Planted {
    let planting = Planting::at(now);
    let profile = at.join("debug");
    std::fs::create_dir_all(&profile).expect("made");
    std::fs::write(profile.join(".cargo-lock"), b"").expect("written");
    let sweeps = [
        now - 6.0 * HOUR,
        now - 4.0 * HOUR,
        now - 2.0 * HOUR,
        now - 20.0 * 60.0,
    ];
    let records = sweeps
        .iter()
        .map(|each| format!("{each} {BOOT} {}", each - now + 1e6))
        .collect::<Vec<_>>()
        .join("\n");
    std::fs::write(profile.join(STATE), records).expect("written");
    let (mut going, mut staying) = (BTreeSet::new(), BTreeSet::new());
    let mut case = |gone: bool, path: PathBuf| {
        if gone {
            going.insert(path);
        } else {
            staying.insert(path);
        }
    };
    let plain = How::default();
    let ago = |hours: f64| now - hours * HOUR;
    let p = &planting;
    // Read last before the sweep four hours ago, after which the unit of
    // its slot was compiled anew; and that unit, read since the last sweep.
    case(
        true,
        p.plant(
            &profile,
            "atomos-a",
            &"a".repeat(16),
            (ago(5.0), ago(5.0)),
            plain,
        ),
    );
    case(
        false,
        p.plant(
            &profile,
            "atomos-a",
            &"b".repeat(16),
            (ago(3.0), ago(3.0)),
            plain,
        ),
    );
    // Another feature set's, not built since: another slot.
    let qemu = How {
        changed: Some(("features", "[\"qemu\"]")),
        ..plain
    };
    case(
        false,
        p.plant(
            &profile,
            "atomos-a",
            &"c".repeat(16),
            (ago(5.0), ago(5.5)),
            qemu,
        ),
    );
    // Read after its slot's other unit was compiled, never since: an
    // alternative a build uses.
    case(
        false,
        p.plant(
            &profile,
            "atomos-a",
            &"d".repeat(16),
            (ago(2.5), ago(7.0)),
            plain,
        ),
    );
    // Each field of the slot, the stem, and a check against a build: a
    // newer unit that differs in it alone supersedes nothing. Named here,
    // not taken from the rules' list: a field dropped there must fail its
    // case, not lose it.
    let fields = [
        "features",
        "target",
        "path",
        "compile_kind",
        "rustflags",
        "config",
        "stem",
        "mode",
    ];
    for (index, name) in fields.iter().enumerate() {
        let package = format!("atomos-field{index}");
        case(
            false,
            p.plant(
                &profile,
                &package,
                &"a".repeat(16),
                (ago(5.0), ago(5.0)),
                plain,
            ),
        );
        let how = if *name == "stem" {
            How {
                stems: Some(&["test-lib-other"]),
                ..plain
            }
        } else if *name == "mode" {
            // A check of the same target, as clippy compiles it beside the
            // tests' build: its profile's hash is another, as its mode is.
            How {
                changed: Some(("profile", "other")),
                check: true,
                ..plain
            }
        } else {
            How {
                changed: Some((name, "other")),
                ..plain
            }
        };
        case(
            false,
            p.plant(
                &profile,
                &package,
                &"b".repeat(16),
                (ago(3.0), ago(3.0)),
                how,
            ),
        );
    }
    // Its profile's hash alone changed, as a landing that changes a lint
    // changes it for every member's unit: the same slot, superseded.
    case(
        true,
        p.plant(
            &profile,
            "atomos-p",
            &"a".repeat(16),
            (ago(5.0), ago(5.0)),
            plain,
        ),
    );
    case(
        false,
        p.plant(
            &profile,
            "atomos-p",
            &"b".repeat(16),
            (ago(3.0), ago(3.0)),
            How {
                changed: Some(("profile", "other")),
                ..plain
            },
        ),
    );
    // The grace from the last use: first read an hour and a half ago, but
    // the first sweep after that read was twenty minutes ago, so it may have
    // been read until then; its slot compiled anew ten minutes ago.
    case(
        false,
        p.plant(
            &profile,
            "atomos-g",
            &"a".repeat(16),
            (ago(1.5), ago(1.5)),
            plain,
        ),
    );
    case(
        false,
        p.plant(
            &profile,
            "atomos-g",
            &"b".repeat(16),
            (now - 600.0, now - 600.0),
            plain,
        ),
    );
    // Read at the very time of a sweep: perhaps after it armed, so read
    // since.
    case(
        false,
        p.plant(
            &profile,
            "atomos-i",
            &"a".repeat(16),
            (ago(4.0), ago(4.0)),
            plain,
        ),
    );
    case(
        false,
        p.plant(
            &profile,
            "atomos-i",
            &"b".repeat(16),
            (ago(3.0), ago(3.0)),
            plain,
        ),
    );
    // A build script's run, superseded: a member's by its package.
    let run = How {
        stems: Some(&[RUN]),
        ..plain
    };
    case(
        true,
        p.plant(
            &profile,
            "atomos-r",
            &"a".repeat(16),
            (ago(5.0), ago(5.0)),
            run,
        ),
    );
    case(
        false,
        p.plant(
            &profile,
            "atomos-r",
            &"b".repeat(16),
            (ago(2.0), ago(2.0)),
            run,
        ),
    );
    // Rustdoc's unit of a library and a program: two fingerprints, one unit.
    let doc = How {
        stems: Some(&["doc-lib-atomos_d", "doc-bin-atomos"]),
        ..plain
    };
    case(
        true,
        p.plant(
            &profile,
            "atomos-d",
            &"a".repeat(16),
            (ago(5.0), ago(5.0)),
            doc,
        ),
    );
    case(
        false,
        p.plant(
            &profile,
            "atomos-d",
            &"b".repeat(16),
            (ago(3.0), ago(3.0)),
            doc,
        ),
    );
    // A record that cannot be read: no slot, so nothing supersedes it.
    let broken = How {
        broken: true,
        ..plain
    };
    case(
        false,
        p.plant(
            &profile,
            "atomos-j",
            &"a".repeat(16),
            (ago(5.0), ago(5.0)),
            broken,
        ),
    );
    case(
        false,
        p.plant(
            &profile,
            "atomos-j",
            &"b".repeat(16),
            (ago(3.0), ago(3.0)),
            plain,
        ),
    );
    // A dependency's units: never superseded, only unused -- its last use
    // bounded by relatime's day after the read it noted.
    let days = |days: f64| now - days * DAY;
    case(
        true,
        p.plant(
            &profile,
            "serde",
            &"a".repeat(16),
            (days(4.5), days(4.5)),
            plain,
        ),
    );
    case(
        false,
        p.plant(
            &profile,
            "serde",
            &"b".repeat(16),
            (days(3.5), days(3.5)),
            plain,
        ),
    );
    case(
        false,
        p.plant(
            &profile,
            "serde",
            &"c".repeat(16),
            (ago(5.0), ago(5.0)),
            plain,
        ),
    );
    case(
        false,
        p.plant(
            &profile,
            "serde",
            &"d".repeat(16),
            (ago(3.0), ago(3.0)),
            plain,
        ),
    );
    // A unit a build stopped in, and one a build is making.
    let stopped = profile.join("build/atomos-a").join("5".repeat(16));
    std::fs::create_dir_all(stopped.join("out")).expect("made");
    p.aged(&stopped, ago(2.0));
    case(true, stopped);
    let building = profile.join("build/atomos-a").join("6".repeat(16));
    std::fs::create_dir_all(building.join("out")).expect("made");
    case(false, building);
    // Incremental states, each with the unit it belongs to: the superseded
    // unit's goes; a unit used though compiled four days ago keeps its own.
    case(
        true,
        p.plant_state(
            &profile,
            "atomos_a-0aaaaaaaaaaaa",
            (ago(5.0) - 30.0, ago(5.0)),
            false,
        ),
    );
    case(
        false,
        p.plant(
            &profile,
            "atomos-k",
            &"a".repeat(16),
            (ago(1.0), days(4.0)),
            plain,
        ),
    );
    case(
        false,
        p.plant_state(
            &profile,
            "atomos_k-0aaaaaaaaaaaa",
            (days(4.0) - 30.0, days(4.0)),
            false,
        ),
    );
    // One crate's library and test harness: the library's unit superseded,
    // the harness's kept; their states go and stay with them.
    let lib = How {
        stems: Some(&["lib-atomos_l"]),
        ..plain
    };
    case(
        true,
        p.plant(
            &profile,
            "atomos-l",
            &"a".repeat(16),
            (ago(5.0), ago(5.0)),
            lib,
        ),
    );
    case(
        false,
        p.plant(
            &profile,
            "atomos-l",
            &"b".repeat(16),
            (ago(3.0), ago(3.0)),
            lib,
        ),
    );
    case(
        false,
        p.plant(
            &profile,
            "atomos-l",
            &"c".repeat(16),
            (ago(1.5), ago(4.5)),
            plain,
        ),
    );
    case(
        true,
        p.plant_state(
            &profile,
            "atomos_l-0aaaaaaaaaaaa",
            (ago(5.0) - 30.0, ago(5.0)),
            false,
        ),
    );
    case(
        false,
        p.plant_state(
            &profile,
            "atomos_l-0bbbbbbbbbbbb",
            (ago(4.5) - 30.0, ago(4.5)),
            false,
        ),
    );
    // Two units of one crate compiled together: a state matching both is
    // judged by age alone, though one of them is superseded.
    case(
        true,
        p.plant(
            &profile,
            "atomos-m",
            &"a".repeat(16),
            (ago(5.0), ago(5.0)),
            plain,
        ),
    );
    case(
        false,
        p.plant(
            &profile,
            "atomos-m",
            &"b".repeat(16),
            (ago(3.0), ago(3.0)),
            plain,
        ),
    );
    case(
        false,
        p.plant(
            &profile,
            "atomos-m",
            &"c".repeat(16),
            (ago(1.0), ago(5.0) + 1.0),
            qemu,
        ),
    );
    case(
        false,
        p.plant_state(
            &profile,
            "atomos_m-0aaaaaaaaaaaa",
            (ago(5.0) - 30.0, ago(5.0)),
            false,
        ),
    );
    // A crate one of whose units' last build failed: its states by age
    // alone.
    let failed = How {
        failed: true,
        ..plain
    };
    case(
        true,
        p.plant(
            &profile,
            "atomos-f",
            &"a".repeat(16),
            (ago(5.0), ago(5.0)),
            plain,
        ),
    );
    case(
        false,
        p.plant(
            &profile,
            "atomos-f",
            &"b".repeat(16),
            (ago(3.0), ago(3.0)),
            failed,
        ),
    );
    case(
        false,
        p.plant_state(
            &profile,
            "atomos_f-0aaaaaaaaaaaa",
            (ago(5.0) - 30.0, ago(5.0)),
            false,
        ),
    );
    // A state with an unfinished session after its finished one.
    case(
        true,
        p.plant(
            &profile,
            "atomos-w",
            &"a".repeat(16),
            (ago(5.0), ago(5.0)),
            plain,
        ),
    );
    case(
        false,
        p.plant(
            &profile,
            "atomos-w",
            &"b".repeat(16),
            (ago(3.0), ago(3.0)),
            plain,
        ),
    );
    case(
        false,
        p.plant_state(
            &profile,
            "atomos_w-0aaaaaaaaaaaa",
            (ago(5.0) - 30.0, ago(5.0)),
            true,
        ),
    );
    // States of no unit: by age.
    case(
        true,
        p.plant_state(
            &profile,
            "atomos_gone-0aaaaaaaaaaaa",
            (days(4.0), days(4.0)),
            false,
        ),
    );
    case(
        false,
        p.plant_state(
            &profile,
            "atomos_gone-0bbbbbbbbbbbb",
            (days(1.5), days(1.5)),
            false,
        ),
    );
    // Links where a package, a unit, a state, a fingerprint, the
    // fingerprints and cargo 1.99's parts should be: left, and what they
    // point to kept.
    let outside = at.join("outside");
    p.plant(
        &outside,
        "serde",
        &"e".repeat(16),
        (days(9.0), days(9.0)),
        plain,
    );
    for name in ["deps", "incremental-state"] {
        std::fs::create_dir(outside.join(name)).expect("made");
        std::fs::write(outside.join(name).join("file"), [0_u8]).expect("written");
    }
    p.aged(&outside, days(9.0));
    let serde = outside.join("build/serde").join("e".repeat(16));
    for (link, pointed) in [
        (
            profile.join("build/serde-linked"),
            outside.join("build/serde"),
        ),
        (
            profile.join("build/serde").join("f".repeat(16)),
            serde.clone(),
        ),
        (
            profile.join("incremental/atomos_link-0aaaaaaaaaaaa"),
            outside.join("incremental-state"),
        ),
    ] {
        std::os::unix::fs::symlink(pointed, &link).expect("linked");
        case(false, link);
    }
    let fingerprint = p.plant(
        &profile,
        "atomos-s",
        &"a".repeat(16),
        (ago(5.0), ago(5.0)),
        plain,
    );
    case(false, fingerprint.clone());
    case(
        false,
        p.plant(
            &profile,
            "atomos-s",
            &"b".repeat(16),
            (ago(3.0), ago(3.0)),
            plain,
        ),
    );
    p.replace_by_link(
        &fingerprint.join("fingerprint/test-lib-atomos_s"),
        &serde.join("fingerprint/test-lib-serde"),
    );
    let linked = p.plant(
        &profile,
        "atomos-t",
        &"a".repeat(16),
        (ago(5.0), ago(5.0)),
        plain,
    );
    p.replace_by_link(&linked.join("fingerprint"), &serde.join("fingerprint"));
    p.aged(&linked, ago(2.0));
    case(true, linked);
    let hashed = "7".repeat(16);
    for (former, part) in [
        (
            format!(".fingerprint/x-{hashed}"),
            ".fingerprint".to_owned(),
        ),
        ("deps".to_owned(), "deps".to_owned()),
        (format!("build/x-{hashed}"), format!("build/x-{hashed}")),
    ] {
        std::fs::create_dir_all(profile.join(&former)).expect("made");
        std::fs::write(profile.join(&former).join("file"), b"").expect("written");
        p.aged(&profile.join(&former), now - former_age);
        case(former_age > 3.0 * DAY, profile.join(part));
    }
    Planted {
        profile,
        going,
        staying,
        outside,
        planting,
    }
}

/// The paths of a set that exist, links included.
fn present(paths: &BTreeSet<PathBuf>) -> BTreeSet<PathBuf> {
    paths
        .iter()
        .filter(|path| std::fs::symlink_metadata(path).is_ok())
        .cloned()
        .collect()
}

/// Each regular fingerprint's access, modification and change times, in
/// nanoseconds, by path; no link followed.
fn fingerprint_times(profile: &Path) -> BTreeMap<PathBuf, (i128, i128, i128)> {
    let mut times = BTreeMap::new();
    let nanoseconds = |seconds: i64, nanoseconds: i64| {
        i128::from(seconds) * 1_000_000_000 + i128::from(nanoseconds)
    };
    let directory = |path: &Path| std::fs::symlink_metadata(path).is_ok_and(|found| found.is_dir());
    for package in std::fs::read_dir(profile.join("build")).expect("listed") {
        let package = package.expect("listed").path();
        if !directory(&package) {
            continue;
        }
        for unit in std::fs::read_dir(&package).expect("listed") {
            let unit = unit.expect("listed").path();
            if !directory(&unit) {
                continue;
            }
            let fingerprint = unit.join("fingerprint");
            let Ok(found) = std::fs::symlink_metadata(&fingerprint) else {
                continue;
            };
            if !found.is_dir() {
                continue;
            }
            for signal in std::fs::read_dir(&fingerprint).expect("listed") {
                let signal = signal.expect("listed").path();
                let found = std::fs::symlink_metadata(&signal).expect("there");
                if found.is_file() && signal.extension().is_none() {
                    times.insert(
                        signal,
                        (
                            nanoseconds(found.atime(), found.atime_nsec()),
                            nanoseconds(found.mtime(), found.mtime_nsec()),
                            nanoseconds(found.ctime(), found.ctime_nsec()),
                        ),
                    );
                }
            }
        }
    }
    times
}

/// Every entry of a tree and its modification and change times; no link
/// followed.
fn tree_times(path: &Path) -> BTreeMap<PathBuf, (i64, i64)> {
    let mut found = BTreeMap::new();
    let mut pending = vec![path.to_owned()];
    while let Some(directory) = pending.pop() {
        for entry in std::fs::read_dir(&directory).expect("listed") {
            let entry = entry.expect("listed").path();
            let status = std::fs::symlink_metadata(&entry).expect("there");
            if status.is_dir() {
                pending.push(entry.clone());
            }
            found.insert(
                entry,
                (
                    status.mtime_nsec() + status.mtime() * 1_000_000_000,
                    status.ctime_nsec() + status.ctime() * 1_000_000_000,
                ),
            );
        }
    }
    found
}

/// Every access and modification time on disk under a profile directory
/// made now -- more than another program's read changes; no link followed.
fn disturbed(profile: &Path) {
    let now = SystemTime::now();
    let mut pending = vec![profile.to_owned()];
    while let Some(directory) = pending.pop() {
        for entry in std::fs::read_dir(&directory).expect("listed") {
            let entry = entry.expect("listed").path();
            let status = std::fs::symlink_metadata(&entry).expect("there");
            if status.file_type().is_symlink() {
                continue;
            }
            if status.is_dir() {
                pending.push(entry.clone());
            }
            File::open(&entry)
                .and_then(|file| {
                    file.set_times(FileTimes::new().set_accessed(now).set_modified(now))
                })
                .expect("touched");
        }
    }
}

/// Now, in whole seconds, so that each time planted reads back as it was
/// set.
fn now() -> f64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0.0, |since| since.as_secs_f64().floor())
}

/// A run never asked to end.
fn never() -> bool {
    false
}

/// A directory of the test's own.
fn directory() -> tempfile::TempDir {
    tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory of the test's own")
}

/// Verifies: REQ-CI-34. Technique: partition. Oracle: specification.
/// The planted directory swept once loses exactly what the rules say goes,
/// counted by reason; follows no link out of it; arms every fingerprint it
/// keeps without changing its times; and records the sweep.
#[test]
fn a_sweep_removes_exactly_what_the_rules_say_and_arms_what_it_keeps() {
    let now = now();
    let directory = directory();
    let planted = planted(directory.path(), now, 5.0 * DAY);
    let before = fingerprint_times(&planted.profile);
    let outside = tree_times(&planted.outside);
    // The change time's clock is coarse: a tick between planting and arming.
    #[expect(
        clippy::disallowed_methods,
        reason = "the case's subject: the change time's clock is coarse, so a tick must pass between planting and arming, and no event marks a tick"
    )]
    std::thread::sleep(Duration::from_millis(50));
    let counts = sweep_profile(
        &planted.profile,
        3,
        &members(),
        &mut Budget::fresh(never),
        &planted.planting,
    )
    .expect("swept");
    assert_eq!(
        present(&planted.going),
        BTreeSet::new(),
        "kept what must go"
    );
    assert_eq!(
        present(&planted.staying),
        planted.staying,
        "removed what must stay"
    );
    assert_eq!(tree_times(&planted.outside), outside, "followed a link out");
    for (path, (accessed, modified, changed)) in fingerprint_times(&planted.profile) {
        let was = before[&path];
        assert!(
            accessed >= was.0 && modified == was.1,
            "{} changed",
            path.display()
        );
        assert!(changed > was.2, "{} not armed", path.display());
    }
    let expected = BTreeMap::from([
        (Count::Gone(Reason::Superseded, false), 8),
        (Count::Gone(Reason::Unused, false), 1),
        (Count::Gone(Reason::Incomplete, false), 2),
        (Count::Gone(Reason::Superseded, true), 2),
        (Count::Gone(Reason::Unused, true), 1),
        (Count::Former, 3),
    ]);
    assert_eq!(counts, expected);
    let records = records_of(&planted.profile.join(STATE));
    assert_eq!(records.len(), 5, "{records:?}");
    let last = records.last().expect("one");
    assert!(
        (last.wall - now).abs() < 1e-3 && last.boot == BOOT,
        "{last:?}"
    );
}

/// Verifies: REQ-CI-34. Technique: metamorphic. Oracle: invariant.
/// Every time on disk made now changes nothing the rules decide: they judge
/// by the times they are given, and arming keeps the times on disk.
#[test]
fn the_rules_judge_by_the_times_they_are_given() {
    let now = now();
    let directory = directory();
    let planted = planted(directory.path(), now, 5.0 * DAY);
    disturbed(&planted.profile);
    let before = fingerprint_times(&planted.profile);
    sweep_profile(
        &planted.profile,
        3,
        &members(),
        &mut Budget::fresh(never),
        &planted.planting,
    )
    .expect("swept");
    assert_eq!(present(&planted.going), BTreeSet::new());
    assert_eq!(present(&planted.staying), planted.staying);
    for (path, found) in fingerprint_times(&planted.profile) {
        let was = before[&path];
        assert!(
            found.0 >= was.0 && found.1 == was.1,
            "{} armed with the times given",
            path.display()
        );
    }
}

/// Verifies: REQ-CI-34. Technique: state-transition. Oracle: specification.
/// A directory a build holds is not swept, nor touched.
#[test]
fn a_directory_a_build_holds_is_not_swept() {
    let directory = directory();
    let planted = planted(directory.path(), now(), 5.0 * DAY);
    let cargo = File::options()
        .read(true)
        .write(true)
        .open(planted.profile.join(".cargo-lock"))
        .expect("opened");
    let build = tried(cargo, Kind::Exclusive).expect("asked").expect("held");
    let mut budget = Budget {
        deadline: Instant::now() + BOUND,
        lock_wait: Duration::ZERO,
        ended: never,
    };
    assert_eq!(
        sweep_profile(
            &planted.profile,
            3,
            &members(),
            &mut budget,
            &planted.planting
        ),
        None
    );
    let all: BTreeSet<PathBuf> = planted.going.union(&planted.staying).cloned().collect();
    assert_eq!(present(&all), all);
    drop(build);
}

/// Verifies: REQ-CI-34. Technique: partition. Oracle: specification.
/// Where no read is noted, only what stopped builds left goes, and no sweep
/// is recorded.
#[test]
fn where_no_read_is_noted_only_what_stopped_builds_left_goes() {
    let directory = directory();
    let mut planted = planted(directory.path(), now(), 5.0 * DAY);
    planted.planting.noted = false;
    let records = records_of(&planted.profile.join(STATE));
    let counts = sweep_profile(
        &planted.profile,
        3,
        &members(),
        &mut Budget::fresh(never),
        &planted.planting,
    )
    .expect("swept");
    assert_eq!(records_of(&planted.profile.join(STATE)), records);
    let stopped = BTreeSet::from([
        planted.profile.join("build/atomos-a").join("5".repeat(16)),
        planted.profile.join("build/atomos-t").join("a".repeat(16)),
    ]);
    let all: BTreeSet<PathBuf> = planted.going.union(&planted.staying).cloned().collect();
    assert_eq!(present(&all), all.difference(&stopped).cloned().collect());
    assert_eq!(counts.get(&Count::Unnoted), Some(&1));
}

/// Verifies: REQ-CI-34. Technique: partition. Oracle: specification.
/// A clock gone back before a recorded sweep, or forward or back against
/// the time since boot, removes nothing, says so, and keeps no sweep
/// recorded after now.
#[test]
fn a_clock_that_jumped_removes_nothing() {
    let now = now();
    for (clock, why) in [
        (
            (now - 1800.0, 1e6),
            "the clock stands 600 s before a sweep it recorded",
        ),
        (
            (now + DAY, 1e6 + 1200.0),
            "the clock moved +85200 s against the time since boot",
        ),
        (
            (now, 1e6 + 4.0 * HOUR),
            "the clock moved -14400 s against the time since boot",
        ),
    ] {
        let directory = directory();
        let mut planted = planted(directory.path(), now, 5.0 * DAY);
        planted.planting.clock = Clock {
            wall: clock.0,
            boot: BOOT.to_owned(),
            since_boot: clock.1,
        };
        let counts = sweep_profile(
            &planted.profile,
            3,
            &members(),
            &mut Budget::fresh(never),
            &planted.planting,
        )
        .expect("swept");
        let all: BTreeSet<PathBuf> = planted.going.union(&planted.staying).cloned().collect();
        assert_eq!(present(&all), all, "{why}");
        assert_eq!(counts, BTreeMap::from([(Count::Clock(why.to_owned()), 1)]));
        assert!(
            records_of(&planted.profile.join(STATE))
                .iter()
                .all(|record| record.wall <= clock.0)
        );
    }
}

/// Verifies: REQ-CI-34. Technique: boundary. Oracle: specification.
/// Past its bound a sweep removes nothing more, says so, and still arms
/// what it keeps.
#[test]
fn past_its_bound_a_sweep_removes_nothing_and_arms_what_it_keeps() {
    let directory = directory();
    let planted = planted(directory.path(), now(), 5.0 * DAY);
    let before = fingerprint_times(&planted.profile);
    #[expect(
        clippy::disallowed_methods,
        reason = "the case's subject: the change time's clock is coarse, so a tick must pass between planting and arming, and no event marks a tick"
    )]
    std::thread::sleep(Duration::from_millis(50));
    let mut budget = Budget {
        deadline: Instant::now()
            .checked_sub(Duration::from_secs(1))
            .expect("a past"),
        lock_wait: Duration::ZERO,
        ended: never,
    };
    let counts = sweep_profile(
        &planted.profile,
        3,
        &members(),
        &mut budget,
        &planted.planting,
    )
    .expect("swept");
    let all: BTreeSet<PathBuf> = planted.going.union(&planted.staying).cloned().collect();
    assert_eq!(present(&all), all);
    assert!(counts.contains_key(&Count::Bound));
    for (path, (_, _, changed)) in fingerprint_times(&planted.profile) {
        assert!(changed > before[&path].2, "{} not armed", path.display());
    }
}

/// Verifies: REQ-CI-34. Technique: boundary. Oracle: specification.
/// What cargo 1.99 left stays while it was read within the days.
#[test]
fn what_cargo_1_99_left_stays_while_it_is_read() {
    let directory = directory();
    let planted = planted(directory.path(), now(), DAY);
    sweep_profile(
        &planted.profile,
        3,
        &members(),
        &mut Budget::fresh(never),
        &planted.planting,
    )
    .expect("swept");
    assert_eq!(present(&planted.staying), planted.staying);
}

/// Verifies: REQ-CI-34. Technique: boundary. Oracle: specification.
/// A repository's build directory swept within its limit by three days,
/// and past it by two; a directory without cargo's lock beside it, and a
/// profile directory deeper than a build directory's, are not searched.
#[test]
fn a_build_directory_is_swept_by_its_limit_and_no_deeper_than_its_profiles() {
    let now = now();
    for (limit, said) in [
        (100, "no build read for 3 days"),
        (0, "no build read for 2 days"),
    ] {
        let directory = directory();
        let root = directory.path();
        let mut planted = planted(&root.join("llvm-cov-target"), now, 5.0 * DAY);
        if limit == 0 {
            let older = planted.profile.join("build/serde").join("b".repeat(16));
            planted.staying.remove(&older);
            planted.going.insert(older);
        }
        // No profile directory: no lock of cargo's beside it.
        let scratch = root.join("tmp/build/atomos-a").join("a".repeat(16));
        std::fs::create_dir_all(&scratch).expect("made");
        planted.planting.aged(&scratch, now - 5.0 * DAY);
        planted.staying.insert(scratch);
        // A profile directory deeper than a build directory's: a run's own
        // scratch.
        let deeper = root.join("manual/run/target/debug");
        std::fs::create_dir_all(&deeper).expect("made");
        std::fs::write(deeper.join(".cargo-lock"), b"").expect("written");
        let kept = planted.planting.plant(
            &deeper,
            "serde",
            &"f".repeat(16),
            (now - 9.0 * DAY, now - 9.0 * DAY),
            How::default(),
        );
        planted.staying.insert(kept);
        // The times on disk unlike those planted: the sweep hands its
        // machine on.
        disturbed(&planted.profile);
        let lines = sweep(
            root,
            (3, limit),
            &[root.to_owned()],
            (&members(), &[], &[]),
            Budget::fresh(never),
            &planted.planting,
        );
        assert_eq!(present(&planted.going), BTreeSet::new(), "past {limit} GB");
        assert_eq!(
            present(&planted.staying),
            planted.staying,
            "past {limit} GB"
        );
        assert!(
            lines[0].starts_with(".: ") && lines[0].contains(said),
            "{lines:?}"
        );
    }
}

/// Verifies: REQ-CI-36. Technique: partition. Oracle: specification.
/// A sweep sweeps nothing while a run holds the run lock, nor while a
/// program of the build directory runs, and says why.
#[test]
fn a_sweep_sweeps_nothing_while_a_run_or_a_program_uses_the_directory() {
    let now = now();
    let directory = directory();
    let root = directory.path();
    let planted = planted(&root.join("target"), now, 5.0 * DAY);
    let all: BTreeSet<PathBuf> = planted.going.union(&planted.staying).cloned().collect();
    let roots = [root.join("target")];
    let run = tried(run_lock(root).expect("opened"), Kind::Shared)
        .expect("asked")
        .expect("held");
    let lines = sweep(
        root,
        (3, 100),
        &roots,
        (&members(), &[], &[]),
        Budget::fresh(never),
        &planted.planting,
    );
    assert_eq!(
        lines,
        ["not swept: a run of the CI in this worktree holds target/.atomos-run-lock"]
    );
    drop(run);
    let program = atomos_ci::sweep::Process {
        id: 1,
        program: format!(
            "{}/target/debug/build/atomos-a/{}/out/program",
            root.display(),
            "a".repeat(16)
        ),
        directory: "/".to_owned(),
        named: Vec::new(),
    };
    let table: Vec<_> = (0..7)
        .map(|id| atomos_ci::sweep::Process {
            id: id + 1,
            ..program.clone()
        })
        .collect();
    let lines = sweep(
        root,
        (3, 100),
        &roots,
        (&members(), &table, &[]),
        Budget::fresh(never),
        &planted.planting,
    );
    assert_eq!(lines.len(), 1);
    assert!(
        lines[0].starts_with(
            "not swept: programs may use units after cargo let go of its lock: 1 runs "
        ) && lines[0].ends_with("; and 2 more"),
        "{lines:?}"
    );
    assert_eq!(present(&all), all);
}

/// Verifies: REQ-CI-34. Technique: partition. Oracle: specification.
/// The file system is asked whether it notes a read: a read is found noted
/// where one is made, and none where nothing is read.
#[test]
fn whether_reads_are_noted_is_asked_of_the_file_system() {
    let directory = directory();
    let probe = directory.path().join(".atomos-sweeps-probe");
    assert!(reads_noted(&probe, |path| std::fs::read(path).map(drop)));
    assert!(!reads_noted(&probe, |_| Ok(())));
    assert!(!reads_noted(&probe, |_| Err(
        std::io::ErrorKind::Other.into()
    )));
    let elsewhere = directory.path().join("directory");
    std::fs::create_dir(&elsewhere).expect("made");
    assert!(!reads_noted(&elsewhere, |path| std::fs::read(path).map(drop)));
    assert!(!reads_noted(
        &directory.path().join("missing/probe"),
        |_| Ok(())
    ));
}

/// Verifies: REQ-CI-34. Technique: partition. Oracle: specification.
/// What holds a build directory's sweep back is said of each profile
/// directory: a build holding it past the wait, no read noted, a clock
/// that jumped, the bound reached; and a build directory that is a link is
/// not swept.
#[test]
fn what_holds_a_sweep_back_is_said_of_each_profile_directory() {
    let now = now();
    let said = |configure: &dyn Fn(&mut Planting), budget: Budget| {
        let directory = directory();
        let root = directory.path();
        let mut planted = planted(&root.join("target"), now, 5.0 * DAY);
        configure(&mut planted.planting);
        sweep(
            root,
            (3, 100),
            &[root.join("target")],
            (&members(), &[], &[]),
            budget,
            &planted.planting,
        )
    };
    // A wait of a quarter of a second, spent on the first pass.
    let brief = || Budget {
        deadline: Instant::now() + BOUND,
        lock_wait: Duration::from_millis(250),
        ended: never,
    };
    let unnoted = said(&|planting| planting.noted = false, Budget::fresh(never));
    assert_eq!(
        unnoted[1..],
        [
            "target/debug: the file system notes no read (noatime), so no unit is known unused; only what stopped builds left was removed"
        ]
    );
    let jumped = said(
        &|planting| planting.clock.wall -= 1800.0,
        Budget::fresh(never),
    );
    assert_eq!(
        jumped[1..],
        ["target/debug: the clock stands 600 s before a sweep it recorded; nothing removed"]
    );
    let bounded = said(
        &|_| {},
        Budget {
            deadline: Instant::now()
                .checked_sub(Duration::from_secs(1))
                .expect("a past"),
            lock_wait: Duration::ZERO,
            ended: never,
        },
    );
    assert_eq!(
        bounded[1..],
        ["target/debug: the sweep reached its bound of 600 s"]
    );
    // A build holds the profile directory: cargo's lock, held by this test.
    let directory = directory();
    let root = directory.path();
    let planted = planted(&root.join("target"), now, 5.0 * DAY);
    let cargo = File::options()
        .read(true)
        .write(true)
        .open(planted.profile.join(".cargo-lock"))
        .expect("opened");
    let build = tried(cargo, Kind::Exclusive).expect("asked").expect("held");
    let busy = sweep(
        root,
        (3, 0),
        &[root.join("target")],
        (&members(), &[], &[]),
        brief(),
        &planted.planting,
    );
    assert_eq!(
        busy[1..],
        ["target/debug: a build held it past the sweep's wait; not swept"]
    );
    assert!(
        busy[0].starts_with("target: ") && busy[0].ends_with(", after removing 0\u{a0}B"),
        "{busy:?}"
    );
    drop(build);
    // A build directory that is a link.
    let linked = root.join("linked");
    std::os::unix::fs::symlink(root.join("target"), &linked).expect("linked");
    let lines = sweep(
        root,
        (3, 100),
        &[linked],
        (&members(), &[], &[]),
        Budget::fresh(never),
        &planted.planting,
    );
    assert_eq!(
        lines,
        ["linked: a symbolic link, not a directory; not swept"]
    );
}

/// Verifies: REQ-CI-34. Technique: partition. Oracle: specification.
/// A whole run's sweep in a repository: while a run holds the run lock it
/// removes nothing, the manual runs' scratch neither; then the scratch
/// untouched for a week goes and newer stays, the run lock is made, and a
/// repository cargo cannot read is said not swept, naming why.
#[test]
fn a_whole_run_sweeps_a_repository_and_says_what_keeps_it_from_it() {
    let directory = directory();
    let root = directory.path();
    std::fs::write(
        root.join("Cargo.toml"),
        "[workspace]\n\n[package]\nname = \"atomos-planted\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .expect("written");
    std::fs::create_dir_all(root.join("src")).expect("made");
    std::fs::write(root.join("src/lib.rs"), "").expect("written");
    let manual = root.join("target/manual");
    let (old, new) = (manual.join("old"), manual.join("new"));
    std::fs::create_dir_all(old.join("inside")).expect("made");
    std::fs::create_dir_all(&new).expect("made");
    let planting = Planting::at(now());
    planting.aged(&old, now() - 8.0 * DAY);
    planting.aged(&new, now() - 6.0 * DAY);
    // A profile directory with a unit a build stopped in two hours ago:
    // the machine's own times say so.
    let stopped = root
        .join("target/debug/build/atomos-planted")
        .join("5".repeat(16));
    std::fs::create_dir_all(stopped.join("out")).expect("made");
    std::fs::write(root.join("target/debug/.cargo-lock"), "").expect("written");
    planting.aged(&stopped, now() - 2.0 * HOUR);
    let run = atomos_ci::sweep::hold(root, Duration::ZERO, || None).expect("held");
    assert_eq!(
        atomos_ci::sweep::swept(root, &[]),
        ["not swept: a run of the CI in this worktree holds target/.atomos-run-lock"]
    );
    assert!(old.exists() && stopped.exists());
    drop(run);
    let lines = atomos_ci::sweep::swept(root, &[]);
    // The sizes are the file system's blocks, which differ by file system:
    // the line is held by its form, its reason exactly.
    assert!(
        matches!(
            lines.as_slice(),
            [line] if line.starts_with("target: ")
                && line.contains(", after removing ")
                && line.ends_with("B: 1 unit(s) a stopped build left")
        ),
        "{lines:?}"
    );
    assert!(!old.exists() && new.exists() && !stopped.exists());
    assert!(root.join("target/.atomos-run-lock").is_file());
    std::fs::write(root.join("fuzz/Cargo.toml"), "[package")
        .or_else(|_| {
            std::fs::create_dir(root.join("fuzz"))?;
            std::fs::write(root.join("fuzz/Cargo.toml"), "[package")
        })
        .expect("written");
    let lines = atomos_ci::sweep::swept(root, &[]);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(
        lines[0].starts_with("the build directories are not swept: the workspace's members could not be named: cargo metadata could not say what the fuzz targets resolves: "),
        "{lines:?}"
    );
    assert!(matches!(
        atomos_ci::sweep::members(&root.join("fuzz")),
        Err(atomos_ci::deps::metadata::Error::Refused { project, said })
            if project == "the workspace" && !said.is_empty()
    ));
}

/// A run asked to end.
fn always() -> bool {
    true
}

/// Verifies: REQ-CI-34. Technique: state-transition. Oracle: specification.
/// A sweep of a run asked to end stops at once: it waits
/// for no build's lock, though its wait is not spent, and removes nothing,
/// saying its bound reached.
#[test]
fn a_sweep_asked_to_end_stops_waiting_and_removing_at_once() {
    let directory = directory();
    let planted = planted(directory.path(), now(), 5.0 * DAY);
    let all: BTreeSet<PathBuf> = planted.going.union(&planted.staying).cloned().collect();
    let cargo = File::options()
        .read(true)
        .write(true)
        .open(planted.profile.join(".cargo-lock"))
        .expect("opened");
    let build = tried(cargo, Kind::Exclusive).expect("asked").expect("held");
    let asked = Instant::now();
    let mut budget = Budget::fresh(always);
    assert_eq!(
        sweep_profile(
            &planted.profile,
            3,
            &members(),
            &mut budget,
            &planted.planting
        ),
        None
    );
    assert!(
        asked.elapsed() < atomos_testkit::timeout::Timeout::Answer.duration(),
        "{:?}",
        asked.elapsed()
    );
    drop(build);
    let counts = sweep_profile(
        &planted.profile,
        3,
        &members(),
        &mut budget,
        &planted.planting,
    )
    .expect("swept");
    assert_eq!(present(&all), all);
    assert!(counts.contains_key(&Count::Bound), "{counts:?}");
}

/// Verifies: REQ-CI-34. Technique: fault-injection. Oracle: specification.
/// What the file system refuses to remove stays and is counted, a unit and
/// a part of cargo 1.99's layout alike; the rest goes.
#[test]
fn what_cannot_be_removed_stays_and_is_counted() {
    let directory = directory();
    let mut planted = planted(directory.path(), now(), 5.0 * DAY);
    let unit = planted.profile.join("build/atomos-a").join("a".repeat(16));
    let part = planted.profile.join("deps");
    planted.planting.refused = BTreeSet::from([unit.clone(), part.clone()]);
    let counts = sweep_profile(
        &planted.profile,
        3,
        &members(),
        &mut Budget::fresh(never),
        &planted.planting,
    )
    .expect("swept");
    assert_eq!(counts.get(&Count::Unremovable), Some(&2), "{counts:?}");
    assert_eq!(counts.get(&Count::Former), Some(&2), "{counts:?}");
    assert_eq!(
        counts.get(&Count::Gone(Reason::Superseded, false)),
        Some(&7),
        "{counts:?}"
    );
    let left = BTreeSet::from([unit, part]);
    assert_eq!(present(&planted.going), left);
}

/// Verifies: REQ-CI-36. Technique: partition. Oracle: specification.
/// A sweep whose run lock cannot be opened sweeps nothing and says why; one
/// program of the build directory running is named alone.
#[test]
fn a_sweep_says_what_keeps_it_from_its_run_lock_and_names_one_program() {
    let directory = directory();
    let root = directory.path();
    let planted = planted(&root.join("target"), now(), 5.0 * DAY);
    let all: BTreeSet<PathBuf> = planted.going.union(&planted.staying).cloned().collect();
    let roots = [root.join("target")];
    std::fs::create_dir(root.join("target/.atomos-run-lock")).expect("made");
    let lines = sweep(
        root,
        (3, 100),
        &roots,
        (&members(), &[], &[]),
        Budget::fresh(never),
        &planted.planting,
    );
    assert_eq!(lines.len(), 1);
    assert!(
        lines[0].starts_with("not swept: target/.atomos-run-lock could not be opened: "),
        "{lines:?}"
    );
    std::fs::remove_dir(root.join("target/.atomos-run-lock")).expect("removed");
    let program = format!("{}/target/debug/program", root.display());
    let table = [atomos_ci::sweep::Process {
        id: 1,
        program: program.clone(),
        directory: "/".to_owned(),
        named: Vec::new(),
    }];
    let lines = sweep(
        root,
        (3, 100),
        &roots,
        (&members(), &table, &[]),
        Budget::fresh(never),
        &planted.planting,
    );
    assert_eq!(
        lines,
        [format!(
            "not swept: programs may use units after cargo let go of its lock: 1 runs {program}"
        )]
    );
    assert_eq!(present(&all), all);
}
