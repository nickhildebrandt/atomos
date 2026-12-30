// SPDX-License-Identifier: Apache-2.0

//! What the CI's driver reads of the machine before a run (decision 0200):
//! dpkg's status file, the packages installed; `/proc/zoneinfo`, the
//! pages the kernel keeps free; `/proc/sys/vm`'s bound of the data waiting
//! to be written; `/proc/cpuinfo`, the processors whose kind of machine
//! keeps the run's history (roadmap M0.235); `/proc/self/cgroup`, the
//! control group whose limits
//! bound it -- `/proc/meminfo`, its total and what the kernel holds of it,
//! by the one parser of it, which `read_meminfo` feeds --; and a program
//! that must be linked statically, read for its ELF
//! headers; and what the bench reads beside each run (roadmap M15.49): a
//! run's `/proc/<pid>/stat`, its own and its children's processor time,
//! `/proc/stat`'s busy time and `/proc/loadavg`'s one-minute average; and
//! what the preflight traces the oracle groups' programs through (roadmap
//! M0.250): dpkg's status with each package's relationships, its file
//! lists and the alternatives' records, read with the groups of
//! `ci/oracles.tsv` and the pinned packages' list from the same bytes,
//! every link pointing where the input's first line says. The
//! kernel and dpkg write them, and a broken package's status -- or a
//! program put in another's place -- can be anything. Whatever the bytes, a
//! package is named installed only where a paragraph of it says so -- its
//! `Package` field, the name in any case Debian Policy 5.1 allows --, the
//! pages kept free no more than the zones manage, a kind counts as many
//! processors as the text has lines of one and its key names one
//! directory, the ceiling of data
//! waiting no more than what may hold it under a ratio below a whole, a
//! group's limit is read under the root alone -- one that does not exist
//! here, so that none can be read, and an unread limit is never taken for
//! none --, a program is
//! linked dynamically only where its header is an ELF header, a time or a
//! load is a finite number not below nought, and every need the tracing
//! names is named with why and the groups that need it, however its links
//! loop.
//!
//! Checksums: none.

use std::path::{Path, PathBuf};

use atomos_ci::bench::host::{busy_of, load_of, own_of};
use atomos_ci::machine::{Kernel, Kind, Writeback, is_key, placement, reserved_pages};
use atomos_ci::model::Stage;
use atomos_ci::oracle_tools::{Look, undeclared};
use atomos_ci::tools::{Linked, installed, linking};

/// A machine each of whose files is the input, where everything is, and
/// each link points to the input's first line.
struct Everywhere<'a>(&'a str);

impl Look for Everywhere<'_> {
    fn text(&self, _: &Path) -> Option<String> {
        Some(self.0.to_owned())
    }

    fn exists(&self, _: &Path) -> bool {
        true
    }

    fn link(&self, _: &Path) -> Option<PathBuf> {
        self.0
            .lines()
            .next()
            .filter(|first| !first.is_empty())
            .map(PathBuf::from)
    }
}

/// A root of control groups no machine has: every limit under it unread.
const NO_ROOT: &str = "/nonexistent/atomos-fuzz/cgroup";

/// A kernel whose groups lie under [`NO_ROOT`].
fn unrooted() -> Kernel {
    let at = Path::new(NO_ROOT);
    Kernel {
        meminfo: at.join("meminfo"),
        cgroup: at.join("cgroup"),
        groups: at.to_path_buf(),
        hostname: at.join("hostname"),
        cpuinfo: at.join("cpuinfo"),
        processes: at.join("processes"),
        zoneinfo: at.join("zoneinfo"),
        settings: at.join("settings"),
    }
}

/// One run: the input read as each of the files.
fn exercise(data: &[u8]) {
    if linking(data) == Linked::Dynamically {
        assert!(
            data.starts_with(b"\x7fELF"),
            "only an ELF program asks for a loader"
        );
    }
    let text = String::from_utf8_lossy(data);
    for package in installed(&text).unwrap_or_default() {
        assert!(
            text.split('\n')
                .any(|line| line.split_once(':').is_some_and(|(field, value)| {
                    field.eq_ignore_ascii_case("Package")
                        && value.trim_matches([' ', '\t']) == package
                })),
            "{package:?} is named on a line of the status"
        );
    }
    if let Some(kept) = reserved_pages(&text) {
        let managed: u64 = text
            .lines()
            .filter_map(
                |line| match line.split_whitespace().collect::<Vec<_>>()[..] {
                    ["managed", pages] => pages.parse::<u64>().ok(),
                    _ => None,
                },
            )
            .fold(0, u64::saturating_add);
        assert!(kept <= managed, "no more kept free than the zones manage");
    }
    let (first, second) = text.split_once('\n').unwrap_or((&text, ""));
    match Writeback::of(first, second) {
        Some(Writeback::Ratio(ratio)) if ratio < 100 => {
            let files = u64::from(data.first().copied().unwrap_or(0)) << 30;
            assert!(
                Writeback::Ratio(ratio).ceiling(files) <= files.saturating_mul(99),
                "a share below the whole waits for less than ninety-nine times what holds it"
            );
        }
        Some(Writeback::Bytes(bytes)) => assert!(bytes > 0, "bytes set are some"),
        _ => {}
    }
    if let Some(listed) = atomos_syscall_process::control_group::listed_group(&text) {
        assert!(
            placement(&unrooted(), listed).is_err(),
            "a bound that cannot be read is never none"
        );
    }
    let memory = data
        .iter()
        .take(8)
        .fold(0, |memory, byte| memory << 8 | u64::from(*byte));
    if let Some(kind) = Kind::of(&text, memory) {
        let counted = text
            .lines()
            .filter(|line| {
                line.split_once(':')
                    .is_some_and(|(key, _)| key.trim() == "processor")
            })
            .count();
        assert_eq!(kind.processors, counted, "a processor a line of one");
        assert_eq!(kind.gibibytes % 8, 0, "memory in whole steps of 8 GiB");
        assert!(
            u128::from(kind.gibibytes) << 30 >= u128::from(memory),
            "memory rounded up, never down"
        );
        assert!(is_key(&kind.key()), "{:?} names one directory", kind.key());
    }
    for read in [own_of(&text), busy_of(&text)].into_iter().flatten() {
        assert!(read.is_finite() && read >= 0.0, "a count of ticks: {read}");
    }
    if let Some(load) = load_of(&text) {
        assert!(!load.is_nan(), "a load average is a number");
    }
    let path = [PathBuf::from("/usr/bin")];
    let traced = undeclared(
        &text,
        &text,
        &[],
        &[Stage::Mechanism],
        &path,
        &Everywhere(&text),
    );
    for one in traced.unwrap_or_default() {
        assert!(
            !one.why.is_empty() && !one.groups.is_empty(),
            "{one:?} is named with why and its groups"
        );
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
