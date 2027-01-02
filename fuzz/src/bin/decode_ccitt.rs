// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-PDF-25, REQ-PDF-17, REQ-PDF-18, REQ-PDF-24.
//!
//! A CCITT fax picture as atomos-ccitt decodes it (decision 0254, roadmap
//! M22.188), under parameters of ISO 32000-2 Table 11 the first bytes
//! choose: the first byte the coding (`/K` below, at or above 0),
//! `/EndOfLine`, `/EncodedByteAlign`, `/EndOfBlock`, `/BlackIs1` and
//! whether `/Rows` is stated; the next two `/Columns` (1 to 65,536), the
//! next two `/Rows`, the next `/DamagedRowsBeforeError`; the rest is the
//! coded data, decoded into the packed rows, which are then filled white
//! to the stated rows as atomos-pdf-image fills a picture its data ended
//! early. The decode ends in rows or a refusal, never in a panic or a
//! loop; the fill spends at least a unit of work for each row it adds, or
//! adds none; the rows given are packed, a whole number of bytes a row,
//! all reserved; nothing is allocated beyond the budget of 4 MiB but 64
//! MiB of slack, the process's address space limited so; and every byte
//! drawn from the budget comes back once everything is dropped.
//!
//! Checksums: none.

use atomos_budget::{Budget, Limits, Resource};
use atomos_ccitt::{Coding, PackedRows, Parameters, decode};
use atomos_syscall_process::limit::{Resource as Limited, Rlimit, getrlimit, setrlimit};

/// The budget's bytes of one run.
const BYTES: u64 = 4 << 20;

/// The budget's work units of one run.
const WORK: u64 = 1 << 18;

/// The parameters the first six bytes of `data` choose, and the rest.
fn parameters(data: &[u8]) -> Option<(Parameters, bool, &[u8])> {
    let (
        [
            choice,
            columns_high,
            columns_low,
            rows_high,
            rows_low,
            damaged,
        ],
        rest,
    ) = data.split_first_chunk::<6>()?;
    let coding = [
        Coding::Group3OneDimensional,
        Coding::Group3TwoDimensional,
        Coding::Group4,
    ][usize::from(choice & 0x03) % 3];
    let parameters = Parameters {
        columns: u32::from(u16::from_be_bytes([*columns_high, *columns_low])) + 1,
        rows: (choice & 0x40 != 0).then(|| u32::from(u16::from_be_bytes([*rows_high, *rows_low]))),
        coding,
        end_of_line: choice & 0x04 != 0,
        encoded_byte_align: choice & 0x08 != 0,
        end_of_block: choice & 0x10 != 0,
        damaged_rows_before_error: u32::from(*damaged),
    };
    Some((parameters, choice & 0x20 != 0, rest))
}

/// One run: the bytes as parameters and coded data.
fn exercise(data: &[u8]) {
    let Some((parameters, black, coded)) = parameters(data) else {
        return;
    };
    let budget = Budget::new(Limits {
        bytes: BYTES,
        work: WORK,
    });
    {
        let mut rows = PackedRows::new(parameters.columns, black, &budget);
        let decoded = decode(coded, &parameters, &mut rows, &budget);
        let given = rows.rows();
        if let Ok(decoded) = decoded {
            assert_eq!(decoded.rows, given, "every row decoded was given");
            assert!(decoded.consumed <= coded.len());
            if let Some(stated) = parameters.rows {
                assert!(given <= stated, "no more rows than stated");
            }
        }
        if let Some(stated) = parameters.rows {
            let before = budget.drawn(Resource::Work);
            if rows.fill_to(stated).is_ok() {
                let added = u64::from(rows.rows() - given);
                assert!(
                    budget.drawn(Resource::Work) - before >= added,
                    "a unit of work for each row filled"
                );
            } else {
                assert_eq!(rows.rows(), given, "a refused fill adds no row");
            }
        }
        let filled = rows.rows();
        let (packed, reservation) = rows.into_parts();
        let stride = u64::from(parameters.columns).div_ceil(8);
        assert_eq!(
            u64::try_from(packed.len()).unwrap_or(u64::MAX),
            stride * u64::from(filled),
            "a whole number of bytes a row"
        );
        assert!(u64::try_from(packed.len()).unwrap_or(u64::MAX) <= reservation.bytes());
    }
    assert_eq!(budget.drawn(Resource::Bytes), 0, "every byte given back");
}

/// What a run may allocate beyond the budget's bytes and what the process
/// holds at its first input, which counts AFL's maps and that input
/// already: the fixed small amounts REQ-PDF-17 leaves unreserved, and a
/// later input's buffer grown past the first's, at most AFL's 1 MB.
const SLACK_BYTES: u64 = 64 << 20;

/// Limits the process's address space to what it holds now, the budget's
/// bytes and [`SLACK_BYTES`]: a plane, a bitmap or a list allocated beyond
/// its reservation then fails to allocate, and the run ends as a crash
/// AFL keeps, where the budget's own count, which only a reservation
/// moves, would never see it.
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn limit_address_space() {
    let held = std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| {
            status
                .lines()
                .find_map(|line| line.strip_prefix("VmSize:"))
                .and_then(|value| value.trim().strip_suffix("kB"))
                .and_then(|value| value.trim().parse::<u64>().ok())
        });
    let limited =
        held.zip(getrlimit(Limited::AddressSpace).ok())
            .and_then(|(kilobytes, before)| {
                let current = kilobytes
                    .saturating_mul(1024)
                    .saturating_add(BYTES)
                    .saturating_add(SLACK_BYTES);
                setrlimit(
                    Limited::AddressSpace,
                    Rlimit {
                        current: Some(current),
                        maximum: before.maximum,
                    },
                )
                .ok()
            });
    if limited.is_none() {
        eprintln!("decode_ccitt: the address space could not be limited");
        std::process::exit(3);
    }
}

/// Each input on the harness's one fixed stack (C-FUZZ-1), in the address
/// space limited once before the first.
fn main() {
    atomos_fuzz::run_with(limit_address_space, |&(), data| exercise(data));
}
