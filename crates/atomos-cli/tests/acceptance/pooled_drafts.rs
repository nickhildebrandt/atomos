// SPDX-License-Identifier: Apache-2.0

//! How long an app's draft takes to be kept on [`super`]'s pooled machine,
//! alone and beside a large copy into the same dataset (measurement 0494;
//! split from its parent, CONTRIBUTING.md §5d rule 10).

use std::path::Path;

use super::{LOADED, as_root, pooled_booted, pooled_built};

/// The rounds [`draft_writes_measured`] writes a draft in, quiet and beside
/// a copy, a tenth of a second apart, and the bytes of each version: a
/// letter's text.
const DRAFT_ROUNDS: u32 = 40;

/// The bytes of each version [`draft_writes_measured`] writes.
const DRAFT_BYTES: u32 = 16_384;

/// The size of the file [`draft_writes_measured`] copies again and again
/// beside the draft, in mebibytes: a film's minutes, which its copy keeps
/// OpenZFS's dirty data at its most (a tenth of the machine's memory) for
/// seconds, twice over in a pool of 2 GiB.
const COPIED_BESIDE_A_DRAFT: u32 = 384;

/// Measurement 0494: how long an app's draft takes to be kept on the
/// pooled machine built in `at`, started with eight processors, alone and
/// beside a large copy into the same dataset. The test daemon's
/// `draft-writes` writes a store at `/srv` [`DRAFT_ROUNDS`] times, each
/// version [`DRAFT_BYTES`]; first quiet, then while a loop copies a random
/// file of [`COPIED_BESIDE_A_DRAFT`] MiB and deletes the copy, again and
/// again until the draft's rounds end. Each write said as `MEASURED
/// <quiet|beside> DRAFT-WRITE <round> <ns>`, and the copies the loop made
/// meanwhile as `MEASURED copies <count>`.
///
/// # Panics
///
/// Where the machine does not boot, or root's script does not run.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
pub(crate) fn draft_writes_measured(at: &Path) {
    let own = pooled_built(at);
    let (machine, port, root, _) = pooled_booted(at, at, &own, LOADED, (None, &[]), &[]);
    let testd = atomos_config::expectations::reading::TESTD;
    let measured = as_root(
        port,
        &root,
        &format!(
            "set -e; at=/srv/atomos-drafts-measured; mkdir \"$at\"; \
             rounds() {{ for round in $(seq 0 {last}); do \
             {testd} draft-writes \"$at/$1\" $round {DRAFT_BYTES} \"$at/$1.$round.said\"; sleep 0.1; done; }}; \
             said() {{ for round in $(seq 0 {last}); do sed \"s/^/MEASURED $1 /\" \"$at/$1.$round.said\"; done; }}; \
             rounds quiet; \
             head -c {COPIED_BESIDE_A_DRAFT}M /dev/urandom > \"$at/original\"; zpool sync data; \
             (while [ ! -e \"$at/stop\" ]; do cp \"$at/original\" \"$at/copy\"; rm \"$at/copy\"; \
             echo >> \"$at/copies\"; done) & copying=$!; \
             sleep 2; \
             rounds beside; \
             touch \"$at/stop\"; wait $copying; \
             said quiet; said beside; \
             echo \"MEASURED copies $(wc -l < \"$at/copies\")\"; \
             rm -r \"$at\"; zpool sync data; \
             echo \"under kernel $(uname -r) zfs $(cat /sys/module/zfs/version) \
             processors $(nproc) dirty most $(cat /sys/module/zfs/parameters/zfs_dirty_data_max)\"",
            last = DRAFT_ROUNDS - 1
        ),
    );
    println!("{measured}");
    drop(machine);
}
