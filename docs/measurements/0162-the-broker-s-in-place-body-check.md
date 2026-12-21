# 0162 -- The broker's in-place body check against decoding

**Date:** 2026-12-21
**Question:** The broker (decision 0228) forwards a message's body as the
bytes it came in, after `Message::check_body` held them to every rule
`Message::body` holds them to. What does that check cost against decoding
the body into values, in time and in allocations, for the bodies a bus
carries?
**Answer:** **The check allocates once per body, whatever the body; decoding
allocates once per string, container and variant (505 times for a
`PropertiesChanged` of 64 entries).** The check takes a third of decoding's
time on a dictionary of variants (5.4 to 5.9 µs against 16.2 to 17.3 µs),
about half on a small signal (56 to 70 ns against 104 to 115 ns), and as long
on one large string, where both are UTF-8 validation. On 1 MiB of bytes it
takes 0.04 to 1.4 µs against 51 to 76 ms: an array of numbers that have no
rule of their own is passed over whole. That bulk skip came from this
measurement. Before it, the check walked the same array one byte at a time
and took 5.7 ms.

---

## Input and hardware

The workstation the change was made on: an AMD Ryzen 7 PRO 8700G (8 cores,
16 threads), 60 GiB, NVMe, Debian 13, Linux 6.12.121, Rust 1.100.1. The
code is decision 0228's tree, on `72f89a2e0` with the change applied. Other
work ran on the host: the load average was 16 to 45, so each case was run in
three interleaved rounds. Each figure is the median of seven runs in one
round. The table gives the range over the rounds. Where a round's read alone
came out slower than read with check, the host's load had swamped that round,
and the table leaves it out (round 1 of the small signal).

Four bodies, each in a signal encoded by `atomos-dbus` itself:

| Body | Signature | Message, bytes |
|---|---|---:|
| `NameOwnerChanged`'s arguments | `sss` | 145 |
| A `PropertiesChanged` of 64 properties: strings, numbers, truths and string arrays in variants | `sa{sv}as` | 2 700 |
| One string of 64 KiB | `s` | 65 637 |
| 1 MiB of bytes | `ay` | 1 048 676 |

## The program

The test file below was written for the measurement and not committed. It
was run with
`nice -n 19 cargo test --release -p atomos-dbus --test zz_measured -- --nocapture`.
Each run reads the message (`Message::read`, which copies the frame and
reads its header) and then does nothing, checks the body, or decodes it.
The check's time and decoding's time are each that run's time minus the
read alone. A counting global allocator counts what the check and the
decoding allocate after the read.

```rust
// crates/atomos-dbus/tests/zz_measured.rs
use std::alloc::{GlobalAlloc, Layout, System};
use std::num::NonZeroU32;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use atomos_dbus::message::Message;
use atomos_dbus::signature::Type;
use atomos_dbus::value::{Array, Value};

struct Counting;
static ALLOCATIONS: AtomicUsize = AtomicUsize::new(0);
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}
#[global_allocator]
static GLOBAL: Counting = Counting;

fn allocations(bytes: &[u8], work: impl Fn(&Message)) -> usize {
    let message = Message::read(bytes).unwrap();
    let before = ALLOCATIONS.load(Ordering::Relaxed);
    work(&message);
    ALLOCATIONS.load(Ordering::Relaxed) - before
}

fn properties() -> Vec<Value> {
    let entries = (0..64)
        .map(|i| {
            let value = match i % 4 {
                0 => Value::String(format!("value number {i}")),
                1 => Value::Uint32(i),
                2 => Value::Boolean(i % 8 == 2),
                _ => Value::Array(
                    Array::new(Type::String, (0..4).map(|j| Value::String(format!("item {j}"))).collect())
                        .unwrap(),
                ),
            };
            (Value::String(format!("Property{i}")), Value::Variant(Box::new(value)))
        })
        .collect();
    vec![
        Value::String("org.example.Interface".into()),
        Value::Array(Array::dictionary(Type::String, Type::Variant, entries).unwrap()),
        Value::Array(Array::new(Type::String, vec![]).unwrap()),
    ]
}

fn frame(body: Vec<Value>) -> Vec<u8> {
    Message::signal("/org/example", "org.example.Interface", "Changed")
        .unwrap()
        .with_body(body)
        .unwrap()
        .encode(NonZeroU32::new(7).unwrap())
        .unwrap()
}

fn median(mut samples: Vec<f64>) -> f64 {
    samples.sort_by(f64::total_cmp);
    samples[samples.len() / 2]
}

fn time(bytes: &[u8], rounds: usize, work: impl Fn(&Message)) -> f64 {
    let runs = (0..7)
        .map(|_| {
            let started = Instant::now();
            for _ in 0..rounds {
                let message = Message::read(std::hint::black_box(bytes)).unwrap();
                work(&message);
            }
            started.elapsed().as_secs_f64() * 1e9 / rounds as f64
        })
        .collect();
    median(runs)
}

#[test]
fn measured() {
    let cases = [
        ("NameOwnerChanged, sss", frame(vec![
            Value::String("org.example.Name".into()),
            Value::String(":1.42".into()),
            Value::String(String::new()),
        ]), 200_000),
        ("PropertiesChanged, sa{sv}as, 64 entries", frame(properties()), 20_000),
        ("one string of 64 KiB, s", frame(vec![Value::String("x".repeat(65_536))]), 2_000),
        ("bytes, 1 MiB, ay", frame(vec![Value::Array(
            Array::new(Type::Byte, (0..1_048_576u32).map(|i| Value::Byte(i as u8)).collect()).unwrap(),
        )]), 30),
    ];
    for round in 0..3 {
        println!("round {round}");
        for (name, bytes, rounds) in &cases {
            let read = time(bytes, *rounds, |_| {});
            let checked = time(bytes, *rounds, |m| m.check_body().unwrap());
            let decoded = time(bytes, *rounds, |m| {
                std::hint::black_box(m.body().unwrap());
            });
            let check_allocations = allocations(bytes, |m| m.check_body().unwrap());
            let decode_allocations = allocations(bytes, |m| {
                std::hint::black_box(m.body().unwrap());
            });
            println!("{name}: allocations: check {check_allocations}, decode {decode_allocations}");
            println!(
                "{name}: {} bytes; read {read:.0} ns; read+check {checked:.0} ns; read+decode {decoded:.0} ns; check {:.0} ns, decode {:.0} ns",
                bytes.len(),
                checked - read,
                decoded - read
            );
        }
    }
}
```

## Results

| Body | Check, time | Decode, time | Check, allocations | Decode, allocations |
|---|---:|---:|---:|---:|
| `sss`, 145 bytes | 56 to 70 ns | 104 to 115 ns | 1 | 3 |
| `sa{sv}as`, 2 700 bytes | 5.4 to 5.9 µs | 16.2 to 17.3 µs | 1 | 505 |
| `s`, 64 KiB | 5.2 to 6.0 µs | 6.1 to 6.2 µs | 1 | 2 |
| `ay`, 1 MiB | 0.04 to 1.4 µs | 51 to 76 ms | 1 | 20 |

The check's one allocation is the list of where the body's first 64
arguments are (`marshalling::Located`, at most `INDEXED` of them), which
match rules read texts from without copying. Decoding's twenty allocations
for `ay` are the vector of 1 048 576 values growing. At 24 bytes a value,
that vector holds 24 MiB for 1 MiB of bytes.

**The bulk skip.** The first run, before the change, measured the check of
1 MiB of bytes at 5.69 ms against decoding's 83 ms. That was still fifteen
times faster, but it was linear in a body that needs no look at its bytes:
the check walked the array one byte at a time. Elements of `y`, `n`, `q`,
`i`, `u`, `x`, `t` and `d` have no rule beyond their width, and none has
padding between them. So the check now moves past every whole element at
once. A part of one left at the end goes through the ordinary path, which
refuses it as `Truncated` or `ArrayOverrun`, exactly as decoding does. The
module's tests hold the check to the same result as decoding for every
input they read, and that now includes a partial element at an array's
end, both inside the bytes and past them. Booleans (0 or 1) and descriptor
indices (below the message's count) are still checked one at a time.

## What it means

- The broker forwards a body's bytes after the check, so a client's large
  byte array costs the bus the copy of its frame and nothing proportional to
  its elements. dbus-daemon's validator (`dbus-marshal-validate.c`) does the
  same for fixed-width arrays.
- For small signals, the check and decoding both cost about as much as
  reading the header. The broker's routing cost is not here but in the
  header's new writing (decision 0228).
- On a dictionary of variants, each variant's signature is checked for its
  grammar before the value is. Of the 5.4 µs, that is most of what is left.
  A later measurement of the broker under load (M22.40, B6) decides whether
  it is worth a cache.

## Reproducing

Put the file above in `crates/atomos-dbus/tests/zz_measured.rs` and run
the command given there. To see the walk before the bulk skip, remove the
`if let Some(width) = unruled(code)` block from `Reader::check` in
`crates/atomos-dbus/src/marshalling.rs`.
