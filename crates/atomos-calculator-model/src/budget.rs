// SPDX-License-Identifier: GPL-3.0-or-later

//! The bound on an evaluation's work: lib/evaluation-budget.vala, taken by
//! every evaluation rather than by the search provider alone.
//!
//! Upstream evaluated without a bound everywhere but in the GNOME Shell
//! search provider: `9^9^9^9`, a factorial of millions or a user function
//! that calls itself kept the program's thread busy until it ran out of
//! memory or of stack (the porting specification, 13 #3 and #4). Here every
//! evaluation is handed a [`Budget`]: a deadline -- a moment of the clock,
//! or an amount of the evaluating thread's own processor time -- a flag the
//! program sets to cancel, a count of steps and the [`Limits`] on sizes.
//! The engine never starts a thread; a program evaluates on a thread of its
//! own and cancels through the flag.
//!
//! A limit of zero is no limit, as upstream's are -- but for the bounds this
//! port adds against the stack and the memory (`nesting`, `call_depth`,
//! `depth`), which every preset sets and nothing switches off; within them an
//! evaluation needs a stack of [`STACK_BYTES`]. Upstream evaluated
//! interactively without any limit; [`Limits::interactive`] bounds every size
//! whose work one call into GMP, MPFR or MPC could not be cancelled in, so
//! that no expression keeps the program busy beyond a moment the person can
//! end -- the operands MPC's complex tangents, its quotient and its
//! functions of one complex argument and its powers of a real base are slow
//! on among them ([`TANGENT_PART`], [`QUOTIENT_SPREAD`], [`ARGUMENT_SPREAD`],
//! [`TURN_BITS`]), each measured against [`MOMENT`] -- but for calls that
//! break that aim and are open (decision 0106's amendments, measurement
//! 0233): MPFR's `gamma` of a real number that is no integer, and its
//! `lgamma` beyond [`EXACT_LOG_FACTORIAL`], both at high precisions, as
//! [`EXACT_LOG_FACTORIAL`] says. What a long loop of quick steps does
//! is left to the person's cancelling, as is the number of steps.

use std::num::NonZeroI32;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use atomos_gettext::Message;
use atomos_syscall::time::{self, ClockId};

use crate::error::{Error, Kind};
use crate::text::{self, Text};

/// The stack a thread evaluating within [`Limits::interactive`] or
/// [`Limits::search`] needs, with room to spare. Measured on x86-64
/// (2026-12-18) by the smallest stack each shape evaluates in, per level:
/// an operator chain `1+1+...` or `2^1^1...` 1.0-1.1 KiB optimised and
/// 6.3-6.6 KiB in a debug build, so the `depth` of a thousand needs at most
/// 6.6 MiB; a bracket level 0.6 / 3.6 KiB and a nested call `sin(...)`
/// 2.8 / 12 KiB, both bounded far lower by `nesting`. A program evaluates
/// on a thread it starts with a stack of this size.
pub const STACK_BYTES: usize = 16 << 20;

/// The moment no single call into GMP, MPFR or MPC of an evaluation within
/// [`Limits::interactive`] is to outlast, on the evaluating thread's own
/// time: a second. Every bound on an uncancellable call is measured against
/// it -- [`TANGENT_PART`], [`QUOTIENT_SPREAD`], [`ARGUMENT_SPREAD`] and
/// [`TURN_BITS`] each set where one call took at most about it (measurement
/// 0233) -- and their tests hold the calls they admit within it and those
/// they refuse beyond it.
pub const MOMENT: Duration = Duration::from_secs(1);

/// The largest part a complex tangent or hyperbolic tangent is asked of
/// where that part cancels in MPC's loop -- the imaginary part of `tan z`,
/// the real part of `tanh z`, of a complex `z` -- an interim bound of MPC
/// 1.3.1, the MPC Debian 13 links: there one call grows its precision by
/// `log2(p) + 7` bits a round while the other part cancels (mpc-1.3.1
/// src/tan.c), and takes at most 0.56 s at 6 * 10^4, 1.1 s at 10^5, 1.7 s
/// at 2 * 10^5 and a minute at 10^7, at every precision from 2 to 2^16 bits,
/// in one call no cancel flag reaches (measurement 0233). MPC 1.4.1 is
/// fast there (1.4.0 leaks, archreview-r32); when the Calculator links
/// 1.4.1 or later, the measurement is taken again and the bound goes if
/// every precision ends within the moment. Beyond it the result
/// is within a unit of the last place of `\u{b1}i` or of `\u{b1}1`, its
/// other part below `2^-188000`; the person is told the operand is too
/// large rather than kept waiting.
pub const TANGENT_PART: u64 = 1 << 16;

/// The largest spread of a complex quotient's operands' parts MPC is asked
/// to divide, in binades, as [`crate::number::quotient_spread`] measures
/// it: the binades between the dividend's parts and twice those between
/// the divisor's. Where both parts of the divisor are numbers other than
/// zero, MPC divides in a loop that widens its working precision until it
/// decides each part's rounding, and the exact quotient of parts that lie
/// far apart lies about as close to a float as they lie apart, the
/// divisor's spread counting twice in its norm: the loop then works with
/// as many bits as the spread, in one call no cancel flag reaches
/// (mpc-1.3.1 src/div.c). On MPC 1.3.1 one call takes at most 0.71 s at
/// this spread and up to 1.8 s at twice it, at every precision from 2 to
/// 2^16 bits (measurement 0233), and
/// `(1 + i) / (2^(10^9) + i)` -- `Limits::interactive` lets a part reach
/// `2^(10^9)` -- took 111 s at 2,000 bits.
/// Beyond it the quotient -- `/`, a reciprocal, a root of a negative
/// degree, a negative power, a complex logarithm to a base -- is refused
/// as an operand too large rather than kept waiting. A quotient whose
/// divisor is real or imaginary is divided part by part, at once, and
/// never refused; nor is one of zero, which MPC answers at once.
pub const QUOTIENT_SPREAD: u64 = 1 << 23;

/// The largest spread of a complex argument's parts MPC is asked a
/// function of, in binades, as [`crate::number::argument_spread`] measures
/// it: the square and every other root, a power of the argument and by it,
/// the exponential, a power by an integer but -1, 0, 1 and 2, the circular
/// and hyperbolic functions and their inverses. Where both parts are
/// numbers other than zero, a part of the exact value of such a function
/// lies about as close to a float as the parts lie apart, or twice as
/// close -- `Re sqrt(1 + 2^-s i) = 1 + 2^(-2s-3) - ...` -- and MPC's loop,
/// which widens its working precision until it decides each part's
/// rounding, works with about as many bits, in one call no cancel flag
/// reaches. On MPC 1.3.1 one call took at most 0.92 s at this spread, in
/// every shape of argument and quadrant and at every precision from 2 to
/// 2^16 bits, and 1.9 s a factor of `\u{221a}2` beyond it: MPC's general
/// power by the float two (of `1 - 2^-8192 i`, at two bits), which set the
/// bound but which the Calculator asks now only of an exponent that is
/// inexact and rounds to two -- `z^2` as typed is a power by an integer.
/// Of the calls it makes of every other function and power, the slowest at
/// this spread took 0.46 s, the inverse hyperbolic cosine (measurement
/// 0233, its amendment of 2027-01-01). Beyond it the function is refused as
/// an operand too large rather than kept waiting.
/// Parts 8,192 binades apart are one `10^2466` times the other: nothing a
/// person needs is lost. A part of zero spreads nothing, but MPC's inverse
/// tangent of an imaginary number `2^s i` is as slow as parts `s` binades
/// apart and is refused beyond this many binades above one. Nothing the
/// spread does not slow is refused: the logarithm -- whose real part
/// atomos-multiprecision takes by a loop of its own, quick at every spread
/// measured up to 2^29 -- a product, the modulus, the argument, and a power
/// by -1, 0, 1 or 2, however it is typed, which MPC takes at once, the
/// reciprocal bounded as a quotient. The exponential `e^z` of a large
/// imaginary part is slow for another cause, the size of that part at the
/// precision, which [`TURN_BITS`] bounds. The bound is measured on MPC 1.3.1
/// and taken again when the MPC the Calculator links changes, as the
/// tangent's and the quotient's are.
pub const ARGUMENT_SPREAD: u64 = 1 << 13;

/// The largest product of the precision and the integer bits of the turn
/// of `w ln z = A + Bi`, `B`, at which MPC is asked the power `z^w` whose
/// modulus `e^A` lies within the exponent range MPC computes it in, as
/// `number::check_turn` counts it: `e^z` -- the power of `e` rounded, as
/// upstream takes it -- `2^z`, `10^z`, and every other base by an exponent
/// whose real part keeps the modulus. MPC's one call grows with that turn
/// and the precision, not with the spread of the exponent's parts. Of a
/// positive real base -- `e`, 2, 10 and 1/2, the exponents `+-1 +- 2^s i`
/// and `+-2^s i` -- one call first took a second where the product is twice
/// `2^25` and more, `e^(1 + 2^1024 i)` at 2^16 bits among the first
/// (measurement 0233, its amendment of 2027-01-01, runs 4 and 5); of a base
/// on another axis by an exponent whose real part cancels `b arg z` --
/// `(2i)^(2^s pi / (2 ln 2) + 2^s i)`, the review of mpcspread's second
/// fixes, finding 1 -- from `0.67 2^25` (run 6, `2i`, `-2`, `(1 + 2^-40) i`
/// and `-1 - 2^-40`). The bound lies a binade below that, where every call
/// of every base took at most 0.49 s, at every precision from 2 to 2^16
/// bits. Beyond it the power is refused as an operand too large rather than
/// kept waiting: at 2^16 bits a turn of at most 128 integer bits is
/// admitted, at 2^13 bits of 1,024, where `check_angle` admits exponent parts
/// of as many bits as the precision -- archreview-r186 timed `e^(1 + 2^65535
/// i)` at 2^16 bits at 75 s -- and at 2,896 bits and below, of a base whose
/// logarithm and argument lie within a few binades of one, `check_angle`
/// refuses first.
/// A power whose modulus lies beyond the range MPC computes in, `|A|` of
/// `2^62` and more, is an infinity or a zero at once and is not refused:
/// `(-2)^(2^46336 i)`, `(1 + 2i)^(1 + 2^513 i)`. The crate leaves a power of
/// a base off the axes by an exponent part of `2^18` and more unanswered
/// for now, where MPC misrounds (roadmap M12.128); every such power it
/// answers took at most 0.1 s (run 5). MPC's own exponential `mpc_exp` in
/// place of the power of `e` rounded, and a deadline inside the model's own
/// loops, are roadmap M12.127's, carried by 05-evaluationdeadline; this
/// bound is measured again after it.
pub const TURN_BITS: u64 = 1 << 23;

/// The largest `k` whose `ln(k!)` -- which `ncr` and `npr` take on their
/// float path -- is the logarithm of the exact factorial rather than MPFR's
/// logarithm of the gamma function, `lgamma(k + 1)`. MPFR builds Bernoulli
/// numbers afresh on each evaluation's thread and so takes seconds for a
/// small `k` at a high precision: 2 s at 2^14 bits, 26 s at 2^15 bits and
/// `k = 2^12`, 23 s at 2^16 bits and `k = 2^18`, in one call no cancel flag
/// reaches. The exact factorial's logarithm takes at most 0.16 s up to this
/// `k` at every precision to 2^16 bits. Beyond it `lgamma` is taken, which
/// is quicker as `k` grows: at most 0.04 s up to 2^14 bits, 0.46 s at 2^15
/// and 9.6 s at 2^16, the ceiling of one call (measurement 0233). `ncr`
/// makes three such calls and `npr` two, each a step of the budget, so a
/// cancel request acts between them: at 2^16 bits and all operands beyond
/// this `k`, up to about 29 s and 19 s in all, three and two uncancellable
/// stretches of at most 9.6 s each -- beyond the moment the budget aims
/// at, an open question.
///
/// The factorial of a real number that is no integer, MPFR's `gamma`, has
/// the same cause and no such way round it: up to 0.25 s at 2^13 bits, 3 s
/// at 2^14 bits and beyond ten seconds from 2^15 bits on for a small
/// argument, in one call no cancel flag reaches. Neither is bounded yet:
/// whether to bound the precision of these inexact paths -- at 2^13 bits,
/// where `gamma` took at most 0.25 s, as proposed to the owner -- is open
/// (decision 0106's amendment of 2026-12-23).
pub const EXACT_LOG_FACTORIAL: u32 = 1 << 20;

/// The bounds on sizes an evaluation may reach; zero is no bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Limits {
    /// Characters of the expression.
    pub input_characters: usize,
    /// Tokens the lexer may make of it.
    pub tokens: usize,
    /// Digits a result may be written with.
    pub output_digits: usize,
    /// Steps: one per node solved and per round of a long loop.
    pub steps: u64,
    /// The largest number whose factorial is taken.
    pub factorial: u64,
    /// The largest integer exponent and root degree.
    pub power_exponent: u64,
    /// The largest exponent of a modular exponentiation.
    pub modular_exponent: u64,
    /// The largest operand of a permutation.
    pub permutation: u64,
    /// The largest number of bits of a value made an integer -- the
    /// operands of `modexp`, `gcd`, `lcm`, the bitwise operations, the
    /// combinatorics and a factorisation -- since one call into GMP works on
    /// it whole and cannot be cancelled.
    pub integer_bits: u64,
    /// How deep brackets, functions and operators may nest. Never zero: the
    /// parser and the evaluator recurse once per level.
    pub nesting: usize,
    /// How deep user functions may call one another. Never zero.
    pub call_depth: usize,
    /// How deep the evaluator may descend into the tree of an expression:
    /// an operator chain such as `1+1+...+1` is as deep as it is long.
    /// Never zero: the evaluator recurses once per level.
    pub depth: usize,
}

impl Limits {
    /// The bounds of the interactive program, measured on x86-64
    /// (2026-12-18) so that no single call into GMP or MPFR takes longer
    /// than about a second:
    ///
    /// - 64 Ki characters and tokens, a long paste;
    /// - a million digits written, which GMP writes in 50 ms;
    /// - factorials up to 10^8, beyond which MPFR's exponent overflows in
    ///   any case (the factorial of 4\u{b7}10^7 is near its top);
    /// - integer exponents and root degrees up to 10^9, the size of MPFR's
    ///   exponent range;
    /// - integers of 8192 bits: GMP's probable-prime test of such a prime
    ///   takes 0.7 s, a modular power 70 ms; the modular exponent and the
    ///   permutation are bounded by it rather than by a value of their own.
    ///
    /// Time and the steps are not bounded: the person ends a long
    /// evaluation by cancelling it.
    #[must_use]
    pub const fn interactive() -> Self {
        Self {
            input_characters: 1 << 16,
            tokens: 1 << 16,
            output_digits: 1_000_000,
            steps: 0,
            factorial: 100_000_000,
            power_exponent: 1_000_000_000,
            modular_exponent: 0,
            permutation: 0,
            integer_bits: 8192,
            nesting: 600,
            call_depth: 64,
            depth: 1000,
        }
    }

    /// Upstream's bounds for a search provider's answer, which must come in
    /// a moment (`EvaluationBudget.for_search`).
    #[must_use]
    pub const fn search() -> Self {
        Self {
            input_characters: 256,
            tokens: 256,
            output_digits: 256,
            steps: 100_000,
            factorial: 10_000,
            power_exponent: 100_000,
            modular_exponent: 1_000_000,
            permutation: 10_000,
            integer_bits: 1024,
            nesting: 600,
            call_depth: 64,
            depth: 1000,
        }
    }
}

/// When an evaluation's time is up.
#[derive(Debug, Clone, Copy)]
enum Deadline {
    /// At a moment of the clock.
    At(Instant),
    /// Once the thread that made it has worked `work` since `began`: the
    /// thread's ID and its processor time then ([`this_thread`]); none
    /// where they could not be read, and the clock judges alone, as it does
    /// for a check on another thread. Its processor time never runs ahead
    /// of the clock, so it is read only from `not_before` on, the moment
    /// `work` after it began.
    OwnTime {
        maker: Option<(NonZeroI32, Duration)>,
        work: Duration,
        not_before: Instant,
    },
}

impl Deadline {
    /// Whether the time is up.
    fn passed(&self) -> bool {
        match *self {
            Self::At(deadline) => Instant::now() >= deadline,
            Self::OwnTime {
                maker,
                work,
                not_before,
            } => {
                Instant::now() >= not_before
                    && maker.is_none_or(|(maker, began)| {
                        this_thread()
                            .filter(|&(thread, _)| thread == maker)
                            .is_none_or(|(_, used)| used.saturating_sub(began) >= work)
                    })
            }
        }
    }
}

/// The calling thread's ID and the processor time it has used, as the
/// scheduler counts it; none where the kernel does not say.
fn this_thread() -> Option<(NonZeroI32, Duration)> {
    let thread = atomos_syscall::thread::gettid().ok()?;
    let read = time::clock_gettime(ClockId::ThreadCpuTime(thread)).ok()?;
    let used = Duration::new(
        u64::try_from(read.tv_sec).ok()?,
        u32::try_from(read.tv_nsec).ok()?,
    );
    Some((thread.as_raw_nonzero(), used))
}

/// The work one evaluation may do: its limits, its deadline, its
/// cancellation and the steps it has taken.
#[derive(Debug, Clone)]
pub struct Budget {
    limits: Limits,
    deadline: Option<Deadline>,
    cancelled: Option<Arc<AtomicBool>>,
    steps: u64,
}

impl Budget {
    /// A budget of the given limits, without deadline or cancellation.
    #[must_use]
    pub fn new(limits: Limits) -> Self {
        Self {
            limits,
            deadline: None,
            cancelled: None,
            steps: 0,
        }
    }

    /// The same budget, ending at `deadline`.
    #[must_use]
    pub fn until(mut self, deadline: Instant) -> Self {
        self.deadline = Some(Deadline::At(deadline));
        self
    }

    /// The same budget, ending once the thread that makes it -- which
    /// evaluates -- has done `work` of its own from now: its processor
    /// time, which a wait for a processor does not move, so that a wait for
    /// a processor on a loaded machine ends no evaluation (what the kernel
    /// charges the thread with besides its work -- reclaiming memory, an
    /// interrupt, a hypervisor's steal -- still counts). Where the thread's
    /// time cannot be read, or the budget is checked on another thread, it
    /// ends at the clock's moment `work` from now. A `work` past the
    /// clock's range is no deadline.
    #[must_use]
    pub fn within_own_time(mut self, work: Duration) -> Self {
        self.deadline = Instant::now()
            .checked_add(work)
            .map(|not_before| Deadline::OwnTime {
                maker: this_thread(),
                work,
                not_before,
            });
        self
    }

    /// The same budget, ending once `flag` is set.
    #[must_use]
    pub fn cancelled_by(mut self, flag: Arc<AtomicBool>) -> Self {
        self.cancelled = Some(flag);
        self
    }

    /// The limits.
    #[must_use]
    pub(crate) fn limits(&self) -> &Limits {
        &self.limits
    }

    /// The steps taken so far.
    #[must_use]
    pub fn steps(&self) -> u64 {
        self.steps
    }

    /// Whether the evaluation may go on: not cancelled, its deadline not
    /// passed.
    ///
    /// # Errors
    ///
    /// The evaluation timed out (upstream's word for a cancellation too).
    pub(crate) fn check(&self) -> Result<(), Error> {
        // Ordering: Relaxed -- a cancel flag that is only polled and publishes no data; on
        // seeing it the evaluation stops and reads nothing the canceller wrote before it.
        let cancelled = self
            .cancelled
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::Relaxed));
        let late = self.deadline.is_some_and(|deadline| deadline.passed());
        if cancelled || late {
            return Err(Error::new(
                Kind::TimedOut,
                Text::of(text::EVALUATION_TIMED_OUT),
            ));
        }
        Ok(())
    }

    /// Takes `count` steps.
    ///
    /// # Errors
    ///
    /// The evaluation timed out, or it has taken more steps than allowed.
    pub fn charge(&mut self, count: u64) -> Result<(), Error> {
        self.check()?;
        if self.limits.steps > 0 {
            self.steps = self.steps.saturating_add(count);
            if self.steps > self.limits.steps {
                return Err(exhausted(text::EVALUATION_TOO_MANY_STEPS));
            }
        }
        Ok(())
    }

    /// Whether an expression of this many characters may be read.
    ///
    /// # Errors
    ///
    /// The evaluation timed out, or the expression is too long.
    pub fn check_input(&self, input: &str) -> Result<(), Error> {
        self.check()?;
        let limit = self.limits.input_characters;
        if limit > 0 && input.chars().count() > limit {
            return Err(exhausted(text::EXPRESSION_TOO_LONG));
        }
        Ok(())
    }

    /// Whether this many tokens may be parsed.
    ///
    /// # Errors
    ///
    /// The evaluation timed out, or the expression is too complex.
    pub(crate) fn check_tokens(&self, tokens: usize) -> Result<(), Error> {
        self.check()?;
        let limit = self.limits.tokens;
        if limit > 0 && tokens > limit {
            return Err(exhausted(text::EXPRESSION_TOO_COMPLEX));
        }
        Ok(())
    }

    /// Whether a result of this many digits may be written.
    ///
    /// # Errors
    ///
    /// The evaluation timed out, or the result is too large.
    pub(crate) fn check_output_digits(&self, digits: usize) -> Result<(), Error> {
        self.check()?;
        let limit = self.limits.output_digits;
        if limit > 0 && digits > limit {
            return Err(exhausted(text::RESULT_TOO_LARGE));
        }
        Ok(())
    }

    /// Whether nesting this deep may be gone into.
    ///
    /// # Errors
    ///
    /// The expression nests deeper than allowed, which is "too complex".
    pub(crate) fn check_nesting(&self, depth: usize) -> Result<(), Error> {
        if depth > self.limits.nesting {
            return Err(exhausted(text::EXPRESSION_TOO_COMPLEX));
        }
        Ok(())
    }

    /// Whether the evaluator may descend this deep into a tree.
    ///
    /// # Errors
    ///
    /// The tree is deeper than allowed, which is "too complex".
    pub(crate) fn check_depth(&self, depth: usize) -> Result<(), Error> {
        if depth > self.limits.depth {
            return Err(exhausted(text::EXPRESSION_TOO_COMPLEX));
        }
        Ok(())
    }
}

/// The failure of a bound on size, saying which.
#[must_use]
pub fn exhausted(message: Message) -> Error {
    Error::new(Kind::ResourceLimit, Text::of(message))
}
