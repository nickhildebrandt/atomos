// SPDX-License-Identifier: Apache-2.0

//! The harness's own load on the machine's processors: a thread a
//! processor, each spinning until the load ends -- the heat the `thermal`
//! claim judges, and the load the latency claims' `-under-load` modes
//! measure a motion under (desktop-quality FL-10, roadmap M22.253).
//!
//! **The load is an integer spin, the same at every x86-64 level.** Each
//! thread turns a count in memory and reads whether it is to stop (`spin`):
//! an increment, a load, a test and a branch -- general-purpose integer
//! instructions of x86-64's baseline alone, no vector instruction and none
//! a later level adds. atomos builds everything for x86-64-v3 (decision
//! 0301); a copy built for v2 only to compare held byte for byte the same
//! four instructions (measurement 0336), so a verdict would not follow the
//! level; a test holds the loop as built to that.
//!
//! **What the load held is the kernel's count.** Each thread, once its spin
//! ends, reads its own processor time -- `CLOCK_THREAD_CPUTIME_ID`, the
//! scheduler's count to the nanosecond -- and the load says each beside
//! the time it ran ([`Spun`]): the share of a processor each thread held.
//! A claim judged under the load holds that share to [`LEAST_HELD`]
//! ([`Spun::held`]), so that a run whose threads were starved, or never
//! ran, refuses itself rather than say a latency under a load that was not
//! there. The threads, as many as the processors the harness may run on
//! (`available_parallelism`, which its affinity and its control group's
//! quota bound), run as the harness runs: in its unit's control group, at
//! its scheduling class and priority. That the load held its processors
//! is proven here; how much it took from another program -- the
//! compositor, in the person's slice, whose weight the harness's unit does
//! not share -- is the claim's to say (the latency claims' `contended`).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::Instant;

use atomos_syscall::thread::gettid;
use atomos_syscall::time::{ClockId, clock_gettime};
use atomos_syscall_process::Errno;

/// The least share of its processor each thread of a load must have held
/// for the load to have been there, in thousandths of the load's time:
/// half. A thread a processor at the harness's priority shares its
/// processor with whatever else runs there -- on an idle desktop, the
/// compositor and the input's way to it, a fraction -- and a thread held
/// to less than half was starved by something the claim does not know.
pub const LEAST_HELD: i64 = 500;

/// A load on the machine's processors.
pub trait Load {
    /// The load begun.
    fn begin(&mut self);

    /// The load ended: what each of its threads held.
    fn end(&mut self) -> Spun;
}

/// What a load held, as its threads counted it once it ended.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Spun {
    /// The time from the load's begin to its end, in nanoseconds.
    pub span_ns: i64,
    /// Each thread's end, in the order they began.
    pub threads: Vec<Thread>,
}

/// How one thread of a load ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Thread {
    /// It ran, and held a processor for `processor_ns` nanoseconds.
    Ran {
        /// Its processor time, the scheduler's count.
        processor_ns: i64,
    },
    /// Its processor time did not read.
    Unread(Errno),
    /// It ended without saying its time: it panicked.
    Lost,
}

/// What a load held, judged to have been there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Held {
    /// Its threads.
    pub threads: usize,
    /// The time it ran, in nanoseconds.
    pub span_ns: i64,
    /// The least share of its processor a thread held, in thousandths.
    pub least: i64,
    /// The threads' mean share, in thousandths.
    pub mean: i64,
}

/// Why a load was not there.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Refused {
    /// No thread of it ran.
    #[error("no thread of the load ran")]
    Absent,
    /// A thread's processor time did not read.
    #[error("thread {thread} of the load did not read its processor time")]
    Unread {
        /// The thread, counted from 1.
        thread: usize,
        /// What the kernel answered.
        #[source]
        error: Errno,
    },
    /// A thread ended without saying its time.
    #[error("thread {thread} of the load ended without saying its processor time")]
    Lost {
        /// The thread, counted from 1.
        thread: usize,
    },
    /// A thread held its processor less than [`LEAST_HELD`].
    #[error(
        "thread {thread} of the load held its processor {share} thousandths of the load's {span_ms} ms, under the {LEAST_HELD} a load holds"
    )]
    Starved {
        /// The thread, counted from 1.
        thread: usize,
        /// Its share, in thousandths.
        share: i64,
        /// The load's time, in milliseconds.
        span_ms: i64,
    },
}

impl Spun {
    /// Whether the load was there: every thread ran and held its processor
    /// [`LEAST_HELD`] of the load's time at least.
    ///
    /// # Errors
    ///
    /// [`Refused`], for the first thread that says the load was not there.
    pub fn held(&self) -> Result<Held, Refused> {
        if self.threads.is_empty() || self.span_ns <= 0 {
            return Err(Refused::Absent);
        }
        let mut shares = Vec::with_capacity(self.threads.len());
        for (index, thread) in self.threads.iter().enumerate() {
            let thread_number = index + 1;
            let processor_ns = match *thread {
                Thread::Ran { processor_ns } => processor_ns,
                Thread::Unread(error) => {
                    return Err(Refused::Unread {
                        thread: thread_number,
                        error,
                    });
                }
                Thread::Lost => {
                    return Err(Refused::Lost {
                        thread: thread_number,
                    });
                }
            };
            let share = i64::try_from(i128::from(processor_ns) * 1_000 / i128::from(self.span_ns))
                .unwrap_or(i64::MAX);
            if share < LEAST_HELD {
                return Err(Refused::Starved {
                    thread: thread_number,
                    share,
                    span_ms: self.span_ns / 1_000_000,
                });
            }
            shares.push(share);
        }
        let least = shares.iter().copied().min().unwrap_or(0);
        let sum: i64 = shares.iter().sum();
        let count = i64::try_from(shares.len()).unwrap_or(i64::MAX);
        Ok(Held {
            threads: shares.len(),
            span_ns: self.span_ns,
            least,
            mean: sum / count,
        })
    }
}

/// The harness's own threads, one a processor, each spinning until it is
/// ended.
#[derive(Debug, Default)]
pub struct Spinning {
    stop: Arc<AtomicBool>,
    threads: Vec<JoinHandle<Result<i64, Errno>>>,
    began: Option<Instant>,
}

impl Load for Spinning {
    fn begin(&mut self) {
        // Ordering: Relaxed -- a stop flag that publishes no data; the threads that read it
        // are spawned after this store, and spawning synchronises.
        self.stop.store(false, Ordering::Relaxed);
        let processors = std::thread::available_parallelism().map_or(1, usize::from);
        self.began = Some(Instant::now());
        self.threads = (0..processors)
            .map(|_| {
                let stop = Arc::clone(&self.stop);
                std::thread::spawn(move || {
                    let _turns = spin(&stop);
                    own_processor_ns()
                })
            })
            .collect();
    }

    fn end(&mut self) -> Spun {
        // Ordering: Relaxed -- a stop flag that publishes no data: the threads that poll it
        // only end, and `join` below synchronises with each.
        self.stop.store(true, Ordering::Relaxed);
        let threads = self
            .threads
            .drain(..)
            .map(|thread| ended(thread.join()))
            .collect();
        // Its time ends once every thread has read its own, so that no
        // thread's time lies outside it.
        let span_ns = self.began.take().map_or(0, |began| {
            i64::try_from(began.elapsed().as_nanos()).unwrap_or(i64::MAX)
        });
        Spun { span_ns, threads }
    }
}

/// How a thread of the load ended, as its join says: its processor time,
/// the error that time read with, or a panic.
fn ended(joined: Result<Result<i64, Errno>, Box<dyn std::any::Any + Send>>) -> Thread {
    match joined {
        Ok(Ok(processor_ns)) => Thread::Ran { processor_ns },
        Ok(Err(error)) => Thread::Unread(error),
        Err(_panicked) => Thread::Lost,
    }
}

/// The calling thread's processor time, in nanoseconds: the scheduler's
/// count, brought up to date as it is read.
fn own_processor_ns() -> Result<i64, Errno> {
    let time = clock_gettime(ClockId::ThreadCpuTime(gettid()?))?;
    Ok(time
        .tv_sec
        .saturating_mul(1_000_000_000)
        .saturating_add(time.tv_nsec))
}

/// One processor's load: a count turned in memory until `stop` is set, a
/// turn at least -- a thread ended before it began turns once all the same
/// -- and the turns made.
///
/// A function of its own, never inlined, so that the loop the machine runs
/// is one piece of code, which a test reads as it was built: an increment
/// of the count (kept in memory by `black_box`), a load of `stop`, a test
/// and a branch back, each a general-purpose integer instruction of
/// x86-64's baseline.
#[inline(never)]
fn spin(stop: &AtomicBool) -> u64 {
    let mut turns: u64 = 0;
    loop {
        turns = std::hint::black_box(turns.wrapping_add(1));
        // Ordering: Relaxed -- a stop flag only polled; it publishes no data, and on seeing it
        // the thread only ends.
        if stop.load(Ordering::Relaxed) {
            break turns;
        }
    }
}

#[cfg(test)]
mod tests {
    use atomos_syscall_process::Errno;

    use super::{Held, LEAST_HELD, Load, Refused, Spinning, Spun, Thread};

    fn ran(processor_ns: i64) -> Thread {
        Thread::Ran { processor_ns }
    }

    /// Verifies: FL-10, REQ-TEST-907. Technique: partition, boundary (a
    /// thread at [`LEAST_HELD`] and one a thousandth under it). Oracle:
    /// specification -- a load was there where every thread held its
    /// processor half the load's time at least.
    #[test]
    fn a_load_was_there_where_every_thread_held_half_its_processor() {
        let spun = Spun {
            span_ns: 2_000_000_000,
            threads: vec![ran(2_000_000_000), ran(1_000_000_000), ran(1_500_000_000)],
        };
        assert_eq!(
            spun.held(),
            Ok(Held {
                threads: 3,
                span_ns: 2_000_000_000,
                least: LEAST_HELD,
                mean: 750,
            })
        );
        let starved = Spun {
            span_ns: 2_000_000_000,
            threads: vec![ran(2_000_000_000), ran(999_999_999)],
        };
        assert_eq!(
            starved.held(),
            Err(Refused::Starved {
                thread: 2,
                share: 499,
                span_ms: 2_000,
            })
        );
        assert_eq!(
            starved.held().map_err(|refused| refused.to_string()),
            Err(
                "thread 2 of the load held its processor 499 thousandths of the load's 2000 ms, under the 500 a load holds"
                    .to_owned()
            )
        );
    }

    /// Verifies: FL-10, REQ-TEST-907. Technique: partition (no thread,
    /// no time, a time unread, a thread lost). Oracle: specification -- a
    /// load that cannot show it was there was not.
    #[test]
    fn a_load_that_cannot_show_its_threads_ran_was_not_there() {
        assert_eq!(Spun::default().held(), Err(Refused::Absent));
        let untimed = Spun {
            span_ns: 0,
            threads: vec![ran(0)],
        };
        assert_eq!(untimed.held(), Err(Refused::Absent));
        let unread = Spun {
            span_ns: 1_000,
            threads: vec![ran(1_000), Thread::Unread(Errno::INVAL)],
        };
        assert_eq!(
            unread.held(),
            Err(Refused::Unread {
                thread: 2,
                error: Errno::INVAL,
            })
        );
        let lost = Spun {
            span_ns: 1_000,
            threads: vec![Thread::Lost],
        };
        assert_eq!(lost.held(), Err(Refused::Lost { thread: 1 }));
        // A thread's join says which: its time, the error its time read
        // with, or its panic.
        assert_eq!(super::ended(Ok(Ok(7))), ran(7));
        assert_eq!(
            super::ended(Ok(Err(Errno::INVAL))),
            Thread::Unread(Errno::INVAL)
        );
        assert_eq!(super::ended(Err(Box::new("panicked"))), Thread::Lost);
        assert_eq!(
            Refused::Lost { thread: 1 }.to_string(),
            "thread 1 of the load ended without saying its processor time"
        );
        assert_eq!(Refused::Absent.to_string(), "no thread of the load ran");
        assert!(
            atomos_error::said(&Refused::Unread {
                thread: 2,
                error: Errno::INVAL
            })
            .starts_with("thread 2 of the load did not read its processor time: ")
        );
    }

    /// Verifies: FL-10, REQ-TEST-907. Technique: scenario. Oracle: the
    /// kernel's count -- each thread of the harness's own load ran, and
    /// said a processor time of its own that the load's time bounds; a
    /// load ended before it began spun nothing.
    #[test]
    fn the_harness_s_own_load_spins_every_processor_until_ended() {
        let mut load = Spinning::default();
        load.begin();
        assert_eq!(
            load.threads.len(),
            std::thread::available_parallelism().map_or(1, usize::from)
        );
        let spun = load.end();
        assert!(load.threads.is_empty());
        assert_eq!(
            spun.threads.len(),
            std::thread::available_parallelism().map_or(1, usize::from)
        );
        assert!(spun.span_ns > 0, "{spun:?}");
        for thread in &spun.threads {
            assert!(
                matches!(thread, Thread::Ran { processor_ns } if *processor_ns > 0 && *processor_ns <= spun.span_ns),
                "{spun:?}"
            );
        }
        // Ended before it began: no thread, no time.
        assert_eq!(Spinning::default().end(), Spun::default());
        // Ended before it began, a spin turns once.
        let stop = std::sync::atomic::AtomicBool::new(true);
        assert_eq!(super::spin(&stop), 1);
    }

    /// The load's loop as this build compiled it -- optimised as the
    /// harness the laptop runs is (the workspace's manifest builds the
    /// crate's tests at `opt-level` 3, for `x86-64-v3` as every build) --
    /// read from the test's own memory and decoded: general-purpose
    /// integer instructions of x86-64's baseline alone, the whole loop in
    /// the one function, so that the load is the same at every level a
    /// harness is built for.
    ///
    /// Verifies: M22.33, FL-10. Technique: scenario. Oracle: Intel's opcode
    /// maps (the decoder below), measurement 0336's disassembly.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn the_load_s_loop_is_baseline_integer_instructions_alone() {
        use std::io::{Read as _, Seek as _, SeekFrom};

        let entry = super::spin as fn(&std::sync::atomic::AtomicBool) -> u64 as usize;
        let mut memory = std::fs::File::open("/proc/self/mem").expect("the test's own memory");
        memory
            .seek(SeekFrom::Start(u64::try_from(entry).expect("an address")))
            .expect("the function's address");
        // Up to 256 bytes: fewer where the mapping of the code ends
        // sooner, which the decoder says as code that ends within an
        // instruction.
        let mut code = Vec::new();
        let _ended = memory.take(256).read_to_end(&mut code);
        let decoded =
            instructions::reachable(&code).unwrap_or_else(|why| panic!("{why}: {code:02x?}"));
        assert!(
            decoded.iter().any(|instruction| matches!(
                instruction.flow,
                instructions::Flow::Branch(target) | instructions::Flow::Jump(target)
                    if target <= instruction.offset
            )),
            "no branch back, so no loop: {decoded:?}"
        );
    }

    /// A decoder of the general-purpose integer instructions of x86-64's
    /// baseline, of the test's own (Intel's Software Developer's Manual,
    /// volume 2, appendix A's opcode maps), which knows nothing else: a
    /// vector instruction (VEX, EVEX, and the `0F` map's SSE rows), x87, a
    /// call, and any instruction a level after the baseline adds (`POPCNT`,
    /// `LZCNT` and `TZCNT`, `MOVBE`, BMI's) are refused by name or as
    /// unknown.
    #[cfg(target_arch = "x86_64")]
    mod instructions {
        /// Where an instruction leaves the code to go on.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub(super) enum Flow {
            /// On to the next instruction.
            Next,
            /// A conditional jump to the instruction at this offset, or on
            /// to the next.
            Branch(usize),
            /// A jump to the instruction at this offset.
            Jump(usize),
            /// Back to the caller.
            Return,
        }

        /// One instruction decoded.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub(super) struct Instruction {
            /// Where it starts in the code.
            pub(super) offset: usize,
            /// Its length in bytes.
            pub(super) length: usize,
            /// Where it goes on.
            pub(super) flow: Flow,
        }

        /// Every instruction of `code` that its start reaches, by every
        /// way on of each, in the order of their offsets: a return ends a
        /// way, a jump goes on at its target alone, a conditional one at
        /// its target and at the next. Two instructions that overlap -- a
        /// jump into the middle of one -- are refused, for the bytes would
        /// be two instructions at once.
        pub(super) fn reachable(code: &[u8]) -> Result<Vec<Instruction>, String> {
            let mut decoded = std::collections::BTreeMap::new();
            let mut ahead = vec![0];
            while let Some(offset) = ahead.pop() {
                if decoded.contains_key(&offset) {
                    continue;
                }
                let instruction = one(code, offset)?;
                let next = offset + instruction.length;
                match instruction.flow {
                    Flow::Next => ahead.push(next),
                    Flow::Branch(target) => ahead.extend([next, target]),
                    Flow::Jump(target) => ahead.push(target),
                    Flow::Return => {}
                }
                decoded.insert(offset, instruction);
            }
            let decoded: Vec<Instruction> = decoded.into_values().collect();
            match decoded
                .windows(2)
                .find(|pair| pair[0].offset + pair[0].length > pair[1].offset)
            {
                Some(pair) => Err(format!(
                    "the instructions at bytes {} and {} overlap",
                    pair[0].offset, pair[1].offset
                )),
                None => Ok(decoded),
            }
        }

        /// The byte at `at`.
        fn byte(code: &[u8], at: usize) -> Result<u8, String> {
            code.get(at)
                .copied()
                .ok_or_else(|| format!("the code ends at byte {at} within an instruction"))
        }

        /// The length of a `ModRM` byte at `at` and what follows it of the
        /// address -- a SIB byte and a displacement -- and its `reg` field.
        fn addressed(code: &[u8], at: usize) -> Result<(usize, u8), String> {
            let modrm = byte(code, at)?;
            let mode = modrm >> 6;
            let rm = modrm & 7;
            let mut length = 1;
            if mode != 3 && rm == 4 {
                let sib = byte(code, at + 1)?;
                length += 1;
                if mode == 0 && sib & 7 == 5 {
                    length += 4;
                }
            }
            length += match (mode, rm) {
                // RIP-relative.
                (0, 5) | (2, _) => 4,
                (1, _) => 1,
                _ => 0,
            };
            Ok((length, (modrm >> 3) & 7))
        }

        /// A relative jump's target: `width` bytes of signed displacement
        /// at `at`, counted from `next`.
        fn target(code: &[u8], at: usize, width: usize, next: usize) -> Result<usize, String> {
            let bytes = code
                .get(at..at + width)
                .ok_or_else(|| format!("the code ends at byte {at} within a branch"))?;
            let displacement = match width {
                1 => i64::from(i8::from_le_bytes([bytes[0]])),
                _ => i64::from(i32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])),
            };
            let target = i64::try_from(next).map_err(|_| "a long code".to_owned())? + displacement;
            usize::try_from(target)
                .map_err(|_| format!("a branch at byte {at} leaves the code backwards"))
        }

        /// The instruction at `offset`.
        fn one(code: &[u8], offset: usize) -> Result<Instruction, String> {
            let mut at = offset;
            let mut operand_word = false;
            let mut repeated = false;
            // The legacy prefixes x86-64's integer instructions take.
            loop {
                match byte(code, at)? {
                    0x66 => operand_word = true,
                    0xF3 => repeated = true,
                    0xF0 | 0x2E | 0x3E | 0x26 | 0x36 | 0x64 | 0x65 => {}
                    _ => break,
                }
                at += 1;
            }
            let mut opcode = byte(code, at)?;
            let mut wide = false;
            if (0x40..=0x4F).contains(&opcode) {
                wide = opcode & 8 != 0;
                at += 1;
                opcode = byte(code, at)?;
            }
            at += 1;
            // REX.W outweighs the operand-size prefix.
            let full = if operand_word && !wide { 2 } else { 4 };
            let refused = |what: &str| Err(format!("byte {offset}: {what}"));
            let (length, flow) = match opcode {
                0xC4 | 0xC5 | 0x62 => return refused("a VEX or EVEX vector instruction"),
                0xD8..=0xDF => return refused("an x87 instruction"),
                0xE8 => return refused("a call: the loop is not all in the function"),
                0x0F => return escaped(code, offset, at, repeated),
                // The arithmetic rows: to and from memory, and with AL or
                // eAX and an immediate.
                0x00..=0x3F if opcode & 7 < 4 => (addressed(code, at)?.0, Flow::Next),
                0x00..=0x3F if opcode & 7 == 4 => (1, Flow::Next),
                0x00..=0x3F if opcode & 7 == 5 => (full, Flow::Next),
                0x50..=0x5F | 0x90..=0x99 | 0xC9 | 0xCC => (0, Flow::Next),
                0x63 | 0x84..=0x8B | 0x8D | 0x8F | 0xD0..=0xD3 | 0xFE => {
                    (addressed(code, at)?.0, Flow::Next)
                }
                0x68 | 0xA9 => (full, Flow::Next),
                0x6A | 0xA8 | 0xB0..=0xB7 => (1, Flow::Next),
                0x69 | 0x81 | 0xC7 => (addressed(code, at)?.0 + full, Flow::Next),
                0x6B | 0x80 | 0x83 | 0xC0 | 0xC1 | 0xC6 => (addressed(code, at)?.0 + 1, Flow::Next),
                0x70..=0x7F => (1, Flow::Branch(target(code, at, 1, at + 1)?)),
                0xEB => (1, Flow::Jump(target(code, at, 1, at + 1)?)),
                0xE9 => (4, Flow::Jump(target(code, at, 4, at + 4)?)),
                0xB8..=0xBF => (if wide { 8 } else { full }, Flow::Next),
                0xC3 => (0, Flow::Return),
                0xF6 | 0xF7 => {
                    let (length, operation) = addressed(code, at)?;
                    // TEST takes an immediate; NOT, NEG, MUL and DIV none.
                    let immediate = match (operation, opcode) {
                        (0 | 1, 0xF6) => 1,
                        (0 | 1, _) => full,
                        _ => 0,
                    };
                    (length + immediate, Flow::Next)
                }
                0xFF => match addressed(code, at)? {
                    (length, 0 | 1 | 6) => (length, Flow::Next),
                    _ => return refused("an indirect call or jump"),
                },
                other => return refused(&format!("{other:#04x}, no baseline integer instruction")),
            };
            Ok(Instruction {
                offset,
                length: at + length - offset,
                flow,
            })
        }

        /// The instruction at `offset` whose opcode, at `at`, follows the
        /// `0F` escape.
        fn escaped(
            code: &[u8],
            offset: usize,
            at: usize,
            repeated: bool,
        ) -> Result<Instruction, String> {
            let opcode = byte(code, at)?;
            let at = at + 1;
            let (length, flow) = match opcode {
                // TZCNT and LZCNT, BMI's and ABM's, are BSF and BSR with
                // F3; POPCNT is F3 0F B8.
                0xB8 | 0xBC | 0xBD if repeated => {
                    return Err(format!(
                        "byte {offset}: POPCNT, TZCNT or LZCNT, which a level after the baseline adds"
                    ));
                }
                // The hint NOPs, ENDBR64 among them, and the prefetches.
                0x18..=0x1F
                | 0x40..=0x4F
                | 0x90..=0x9F
                | 0xA3
                | 0xA5
                | 0xAB
                | 0xAD
                | 0xAF
                | 0xB0
                | 0xB1
                | 0xB3
                | 0xB6
                | 0xB7
                | 0xBB
                | 0xBC
                | 0xBD
                | 0xBE
                | 0xBF
                | 0xC0
                | 0xC1 => (addressed(code, at)?.0, Flow::Next),
                0xA4 | 0xAC | 0xBA => (addressed(code, at)?.0 + 1, Flow::Next),
                0xC8..=0xCF => (0, Flow::Next),
                0x80..=0x8F => (4, Flow::Branch(target(code, at, 4, at + 4)?)),
                other => {
                    return Err(format!(
                        "byte {offset}: 0x0f {other:#04x}, a vector instruction or none of the baseline's integer ones"
                    ));
                }
            };
            Ok(Instruction {
                offset,
                length: at + length - offset,
                flow,
            })
        }

        /// Verifies: M22.33. Technique: partition (the loop as measured,
        /// each kind of instruction refused). Oracle: measurement 0336's
        /// disassembly and Intel's opcode maps.
        #[test]
        fn the_decoder_knows_the_loop_measurement_0336_disassembled_and_refuses_the_rest() {
            // `incq (%rsp); movzbl 0x10(%rdi),%ecx; test %cl,%cl; je`
            // back to the first, then `mov (%rsp),%rax; ret`.
            let built = [
                0x48, 0xFF, 0x04, 0x24, 0x0F, 0xB6, 0x4F, 0x10, 0x84, 0xC9, 0x74, 0xF4, 0x48, 0x8B,
                0x04, 0x24, 0xC3,
            ];
            let decoded = reachable(&built).expect("decoded");
            assert_eq!(
                decoded
                    .iter()
                    .map(|instruction| (instruction.offset, instruction.flow))
                    .collect::<Vec<_>>(),
                [
                    (0, Flow::Next),
                    (4, Flow::Next),
                    (8, Flow::Next),
                    (10, Flow::Branch(0)),
                    (12, Flow::Next),
                    (16, Flow::Return)
                ]
            );
            for (code, expected) in [
                (&[0xC5, 0xF8, 0x77][..], "a VEX or EVEX vector instruction"),
                (&[0x0F, 0x28, 0xC1], "0x0f 0x28, a vector instruction"),
                (&[0xF3, 0x48, 0x0F, 0xB8, 0xC0], "POPCNT, TZCNT or LZCNT"),
                (&[0xE8, 0, 0, 0, 0], "a call"),
                (&[0xFF, 0xD0], "an indirect call or jump"),
                (&[0xD9, 0xE8], "an x87 instruction"),
                (&[0xF4], "0xf4, no baseline integer instruction"),
                (&[0xEB, 0x80], "leaves the code backwards"),
                (&[0x48, 0x8B], "the code ends at byte 2"),
                (&[0x74], "the code ends at byte 1 within a branch"),
                // A jump into the middle of itself.
                (
                    &[0xEB, 0xFF, 0xC0, 0xC3],
                    "the instructions at bytes 0 and 1 overlap",
                ),
            ] {
                let why = reachable(code).expect_err("refused");
                assert!(why.contains(expected), "{code:02x?}: {why}");
            }
        }

        /// Verifies: M22.33. Technique: partition (each form of the
        /// baseline's integer instructions). Oracle: Intel's opcode maps,
        /// each instruction's length by hand.
        #[test]
        fn every_form_of_the_baseline_s_integer_instructions_is_measured_whole() {
            // Each instruction and its length; a RET ends them.
            for (code, length) in [
                (&[0x01, 0xC8][..], 2),
                (&[0x48, 0x83, 0x05, 1, 2, 3, 4, 1], 8),
                (&[0x05, 1, 2, 3, 4], 5),
                (&[0x66, 0x05, 1, 2], 4),
                (&[0x3C, 1], 2),
                (&[0x8B, 0x44, 0x24, 8], 4),
                (&[0x8B, 0x04, 0x25, 1, 2, 3, 4], 7),
                (&[0x8B, 0x80, 1, 2, 3, 4], 6),
                (&[0x48, 0xB8, 1, 2, 3, 4, 5, 6, 7, 8], 10),
                (&[0xB8, 1, 2, 3, 4], 5),
                (&[0xF6, 0xC1, 1], 3),
                (&[0xF7, 0xC1, 1, 2, 3, 4], 6),
                (&[0xF7, 0xD8], 2),
                (&[0xFF, 0xC0], 2),
                (&[0x69, 0xC0, 1, 2, 3, 4], 6),
                (&[0x6B, 0xC0, 1], 3),
                (&[0x55], 1),
                (&[0xF0, 0x48, 0x0F, 0xC1, 0x07], 5),
                (&[0xF3, 0x0F, 0x1E, 0xFA], 4),
                (&[0x0F, 0x1F, 0x44, 0, 0], 5),
                (&[0x0F, 0xBA, 0xE0, 1], 4),
                (&[0x0F, 0xC8], 2),
                (&[0x0F, 0x94, 0xC0], 3),
                (&[0x68, 1, 2, 3, 4], 5),
                (&[0xA9, 1, 2, 3, 4], 5),
                (&[0x6A, 1], 2),
                (&[0xA8, 1], 2),
                (&[0xB0, 1], 2),
                (&[0x66, 0xB8, 1, 2], 4),
                (&[0x66, 0x48, 0x05, 1, 2, 3, 4], 7),
            ] {
                let mut with_return = code.to_vec();
                with_return.push(0xC3);
                let decoded =
                    reachable(&with_return).unwrap_or_else(|why| panic!("{code:02x?}: {why}"));
                assert_eq!(decoded[0].length, length, "{code:02x?}");
                assert_eq!(decoded[0].flow, Flow::Next, "{code:02x?}");
                assert_eq!(decoded[1].flow, Flow::Return, "{code:02x?}");
            }
            // A conditional jump goes on at the next and at its target.
            let branched = reachable(&[0x0F, 0x84, 2, 0, 0, 0, 0x90, 0xC3, 0xC3]).expect("decoded");
            assert_eq!(
                branched
                    .iter()
                    .map(|instruction| (instruction.offset, instruction.flow))
                    .collect::<Vec<_>>(),
                [
                    (0, Flow::Branch(8)),
                    (6, Flow::Next),
                    (7, Flow::Return),
                    (8, Flow::Return)
                ]
            );
            // A jump goes on at its target alone: the bytes it jumps over,
            // a VEX prefix here, are no instruction of the code's.
            assert_eq!(
                reachable(&[0xE9, 1, 0, 0, 0, 0xC4, 0xC3]).expect("decoded")[0].flow,
                Flow::Jump(6)
            );
        }
    }
}
