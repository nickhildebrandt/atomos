// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-CI-353, REQ-CI-641, M22.29, M22.828. Technique:
//! property. Oracle: invariant.
//!
//! The kernel's account of the machine's memory, `/proc/meminfo`, read by
//! its one parser, `atomos_syscall_process::meminfo` -- by the CI's driver
//! before it plans a run, by the System Monitor and by the tests (§7:
//! every parser boundary). Whatever the bytes, the reading ends in an
//! account or a refusal, never in a panic; and a size read is a line of
//! the input, its name, a colon, spaces and the size in kibibytes written
//! as the kernel writes it, with ` kB` after it; and the kernel's share
//! of it, which the CI's driver keeps beside a run's guests
//! (`atomos_ci::machine::kernel_memory`), is no more than the whole; and the
//! hardware library's account of it (`atomos_hardware::usage`) makes parts
//! that add up to the whole, whatever the lines say.
//!
//! Checksums: none.

/// One run: the account read, its total held to the line it came from,
/// and the kernel's share of it to the total.
fn exercise(data: &[u8]) {
    if let Ok(account) = atomos_hardware::usage::account::Account::read(data) {
        let breakdown = atomos_hardware::usage::breakdown::Breakdown::of(
            &atomos_hardware::usage::breakdown::Readings {
                account,
                ..atomos_hardware::usage::breakdown::Readings::default()
            },
        );
        let sum: u128 = breakdown
            .parts()
            .iter()
            .map(|(_, bytes)| u128::from(*bytes))
            .sum();
        assert_eq!(sum, u128::from(breakdown.whole()), "the parts add up");
    }
    let Ok(meminfo) = atomos_syscall_process::meminfo::read(data) else {
        return;
    };
    let Some(total) = meminfo.total() else {
        return;
    };
    assert_eq!(total % 1024, 0, "whole kibibytes");
    if let Some(kernel) = atomos_ci::machine::kernel_memory(&meminfo) {
        assert!(kernel <= total, "the kernel's share of the whole");
    }
    let line = data
        .split(|byte| *byte == b'\n')
        .find(|line| line.starts_with(b"MemTotal:"))
        .expect("a total is read from its line");
    let size = format!("{} kB", total / 1024);
    let spaces = line.len() - "MemTotal:".len() - size.len();
    assert_eq!(
        line,
        format!("MemTotal:{}{size}", " ".repeat(spaces)).as_bytes(),
        "the line the total came from"
    );
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
