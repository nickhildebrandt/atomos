# 0138 -- The keyring on atomos-dbus

**Date:** 2026-12-20
**Question:** When the keyring leaves libdbus for atomos's own D-Bus client
(decision 0150), what does that do to its binary, the libraries it maps,
its build, and the time a call through the bus takes?
**Answer:** **The release binary is 215 184 bytes smaller (1 170 784 to
955 600), and `libdbus-1.so.3`, 350 360 bytes, is mapped no more; the
build has one crate fewer; and a call through `dbus-daemon` takes 21.1 to
23.0 µs where libdbus took 24.4 to 28.9 µs** -- 18 % less on the medians
of fifteen runs a side, `dbus-daemon`'s own work being most of either.

---

## Input and hardware

The workstation the change was made on: an AMD Ryzen 7 PRO 8700G (8 cores,
16 threads), 60 GiB, NVMe, Debian 13, Linux 6.12.121, Rust 1.100.1, no
compiler cache (`RUSTC_WRAPPER` unset). Debian's `dbus-daemon` and
`libdbus-1-3` 1.16.6. Other work ran on the host (load average 4.5 to
4.9), so the timings that compare are the interleaved ones: each round ran
before and after back to back, three rounds of five runs a side.

Before: the tree of `HEAD` at `6fa85eb5c`, exported with
`git archive HEAD | tar -x -C target/measure-0138/old`, the keyring on the
`dbus` crate 0.9.12 over `libdbus-sys` 0.2.7. After: the same tree with the
change of decision 0150.

## The binary and what it maps

```sh
cargo build --release -p atomos-keyring --target-dir target/measure-0138/target-$side
stat -c %s target/measure-0138/target-$side/release/atomos-keyring
readelf -d target/measure-0138/target-$side/release/atomos-keyring | grep NEEDED
cargo tree -p atomos-keyring -e normal,build --prefix none \
    --target x86_64-unknown-linux-gnu | sed 's/ (\*)//' | sort -u | wc -l
```

| | Before (libdbus) | After (atomos-dbus) |
|---|---:|---:|
| `atomos-keyring`, release, bytes | 1 170 784 | 955 600 |
| Shared objects it needs | `libdbus-1.so.3`, `libssl.so.3`, `libcrypto.so.3`, `libgcc_s.so.1`, `libc.so.6` | `libssl.so.3`, `libcrypto.so.3`, `libgcc_s.so.1`, `libc.so.6` |
| `libdbus-1.so.3.38.5` it maps, bytes | 350 360 | -- |
| Crates its build compiles | 32 | 31 |

Out: `dbus` 0.9.12, `libdbus-sys` 0.2.7, `pkg-config` 0.3.34. In:
`atomos-dbus` and `hex` 0.4.3 (in the workspace already). The keyring
module installs `libssl3t64` alone with a vault since.

## A call through the bus

Each side's client asked a `dbus-daemon` of the test's own (the keyring
tests' `common::Bus`) who holds `org.freedesktop.DBus` -- `GetNameOwner`,
answered by the bus itself -- 1 000 times to warm up and then 20 000 times
a run, five runs, in a release build. The test files were written for the
measurement and not committed; verbatim:

```rust
// Before: crates/atomos-keyring/tests/measured.rs in the exported tree.
mod common;
use std::time::{Duration, Instant};
use dbus::blocking::LocalConnection;
#[test]
fn round_trips() {
    let bus = common::Bus::start("measured");
    let connection = LocalConnection::new_address(&bus.address).unwrap();
    let proxy = connection.with_proxy("org.freedesktop.DBus", "/org/freedesktop/DBus", Duration::from_secs(5));
    for _ in 0..1000 { let _: (String,) = proxy.method_call("org.freedesktop.DBus", "GetNameOwner", ("org.freedesktop.DBus",)).unwrap(); }
    for run in 0..5 {
        let started = Instant::now();
        for _ in 0..20000 { let _: (String,) = proxy.method_call("org.freedesktop.DBus", "GetNameOwner", ("org.freedesktop.DBus",)).unwrap(); }
        println!("libdbus run {run}: {:.2} us per call", started.elapsed().as_secs_f64() * 1e6 / 20000.0);
    }
}
```

```rust
// After: crates/atomos-keyring/tests/zz_measured.rs.
mod common;
use std::time::{Duration, Instant};
#[test]
fn round_trips() {
    let bus = common::Bus::start("measured");
    let mut connection = common::connected(&bus.address);
    let patience = Duration::from_secs(5);
    for _ in 0..1000 { connection.name_owner("org.freedesktop.DBus", patience).unwrap(); }
    for run in 0..5 {
        let started = Instant::now();
        for _ in 0..20000 { connection.name_owner("org.freedesktop.DBus", patience).unwrap(); }
        println!("atomos-dbus run {run}: {:.2} us per call", started.elapsed().as_secs_f64() * 1e6 / 20000.0);
    }
}
```

```sh
cargo test --release -p atomos-keyring --test measured --target-dir target/measure-0138/target-old -- --nocapture
cargo test --release -p atomos-keyring --test zz_measured --target-dir target/measure-0138/target-new -- --nocapture
```

Microseconds a call, each run of 20 000:

| Round | libdbus | atomos-dbus |
|---|---|---|
| 1 | 27.19, 24.74, 24.42, 25.90, 26.82 | 22.76, 21.72, 21.11, 21.93, 21.94 |
| 2 | 27.04, 26.71, 28.89, 27.64, 26.97 | 21.81, 21.40, 22.96, 22.12, 22.93 |
| 3 | 25.70, 25.83, 25.12, 25.63, 26.86 | 21.52, 22.39, 21.19, 21.43, 21.16 |
| Median | 26.71 | 21.81 |

## Conclusion

The move costs nothing measured and saves a shared library, 18 % of the
binary and 18 % of a call's time. A call is a round trip through
`dbus-daemon`: what the clients differ in is their own part of it --
libdbus's locking, its message objects and its main-loop machinery against
one write and one `poll`-bounded read. The broker's own validator (row B2)
is measured with the broker; this measures the client.
