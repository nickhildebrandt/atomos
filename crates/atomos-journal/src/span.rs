// SPDX-License-Identifier: Apache-2.0

//! A span -- one piece of work, from its start to its end, within a trace
//! of work across components -- said as an entry of its own (decision 0352):
//! no second kind of record beside the journal's. Its identities are the
//! W3C Trace Context's (a trace of 16 bytes, a span of 8, written as
//! lower-case hexadecimal, as `traceparent` carries them), and its start and
//! duration fields of the technical class, in microseconds as journald
//! counts time; the entry carries them beside its message, whose text names
//! the work.
//!
//! **One sampling rule** for every program: a trace is kept whole or not at
//! all, by its identity alone, so that every component of it decides alike
//! without being told ([`sampled`]): the trace's last seven bytes -- the 56
//! bits W3C Trace Context Level 2 makes random -- read as a number, at or
//! above the threshold that leaves the share kept above it: the rule of
//! OpenTelemetry's `TraceIdRatioBased` sampler, so that a trace an
//! OpenTelemetry component keeps is kept here alike.

use std::num::NonZeroU64;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use crate::Priority;
use crate::entry::FieldName;
use crate::event::{self, Listener};
use crate::field::{Class, Field, FieldValue};

/// The trace a span is part of.
pub const TRACE: FieldName = FieldName::new("ATOMOS_TRACE_ID");

/// The span's own identity.
pub const SPAN: FieldName = FieldName::new("ATOMOS_SPAN_ID");

/// The span it is part of, where it is one's.
pub const PARENT: FieldName = FieldName::new("ATOMOS_PARENT_SPAN_ID");

/// When it started, in microseconds since the epoch.
pub const STARTED: FieldName = FieldName::new("ATOMOS_SPAN_START_USEC");

/// How long it took, in microseconds.
pub const TOOK: FieldName = FieldName::new("ATOMOS_SPAN_DURATION_USEC");

/// A trace's identity: 16 bytes, never all zero (W3C Trace Context §3.2.2.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TraceId([u8; 16]);

/// A span's identity: 8 bytes, never all zero (W3C Trace Context §3.2.2.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SpanId([u8; 8]);

impl TraceId {
    /// The identity of `bytes`; none for sixteen zeros, which W3C Trace
    /// Context makes invalid.
    #[must_use]
    pub fn new(bytes: [u8; 16]) -> Option<Self> {
        (bytes != [0; 16]).then_some(Self(bytes))
    }
}

impl SpanId {
    /// The identity of `bytes`; none for eight zeros, which W3C Trace
    /// Context makes invalid.
    #[must_use]
    pub fn new(bytes: [u8; 8]) -> Option<Self> {
        (bytes != [0; 8]).then_some(Self(bytes))
    }
}

/// Bytes as lower-case hexadecimal, as `traceparent` writes them.
fn hexadecimal(bytes: &[u8], value: &mut String) {
    value.push_str(&atomos_hexadecimal::encode(bytes));
}

impl FieldValue for TraceId {
    const CLASS: Class = Class::Technical;

    fn write(&self, value: &mut String) {
        hexadecimal(&self.0, value);
    }
}

impl FieldValue for SpanId {
    const CLASS: Class = Class::Technical;

    fn write(&self, value: &mut String) {
        hexadecimal(&self.0, value);
    }
}

/// Where a span stands in a trace of work across components: the trace,
/// its own identity, and the span it is part of, where it is one's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Identity {
    /// The trace it is part of.
    pub trace: TraceId,
    /// Its own identity.
    pub span: SpanId,
    /// The span it is part of, where it is one's.
    pub parent: Option<SpanId>,
}

/// A span: a piece of work, timed from when it is begun to when it is
/// dropped, by its name and the module that does it, told to the listener
/// that heard it begin ([`span!`](crate::span!), [`Listener`]), and said as
/// an entry of its own by its [`fields`](Span::fields). The one form of a
/// span in atomos: the build side's and a machine's alike (roadmap M0.553).
pub struct Span {
    /// What the work is: `resolve`, `sign`, `recipe`.
    name: &'static str,
    /// The module that does it.
    module: &'static str,
    /// How much it matters.
    priority: Priority,
    /// Where it stands in a trace, where it is part of one.
    identity: Option<Identity>,
    /// When it began, by the clock its duration is measured on.
    began: Instant,
    /// When it began, by the wall's clock, as its entry says it.
    at: SystemTime,
    /// The listener that heard it begin, which hears it end.
    listener: Option<Arc<dyn Listener>>,
}

impl Span {
    /// The span `name` of `module`, at the priority of information, begun
    /// now: told to the listener of this thread where it hears it. What
    /// [`span!`](crate::span!) writes for `Info`.
    #[must_use = "a span ends where it is dropped"]
    pub fn info(name: &'static str, module: &'static str) -> Self {
        Self::begin(Priority::Info, name, module)
    }

    /// [`Span::info`], at the priority of what only whoever looks for a
    /// fault needs.
    #[must_use = "a span ends where it is dropped"]
    pub fn debug(name: &'static str, module: &'static str) -> Self {
        Self::begin(crate::DEBUG, name, module)
    }

    /// The span `name` of `module`, at `priority`, begun now.
    fn begin(priority: Priority, name: &'static str, module: &'static str) -> Self {
        let mut span = Self {
            name,
            module,
            priority,
            identity: None,
            began: Instant::now(),
            at: SystemTime::now(),
            listener: None,
        };
        if event::heard(priority)
            && let Some(listener) = event::listener()
        {
            listener.begun(&span);
            span.listener = Some(listener);
        }
        span
    }

    /// The same span, standing at `identity` in a trace.
    #[must_use = "a span ends where it is dropped"]
    pub fn traced(mut self, identity: Identity) -> Self {
        self.identity = Some(identity);
        self
    }

    /// What the work is.
    #[must_use]
    pub fn name(&self) -> &'static str {
        self.name
    }

    /// The module that does it.
    #[must_use]
    pub fn module(&self) -> &'static str {
        self.module
    }

    /// How much it matters.
    #[must_use]
    pub fn priority(&self) -> Priority {
        self.priority
    }

    /// Where it stands in a trace, where it is part of one.
    #[must_use]
    pub fn identity(&self) -> Option<Identity> {
        self.identity
    }

    /// When it began.
    #[must_use]
    pub fn started(&self) -> Instant {
        self.began
    }

    /// Its fields, to be said with the entry whose message names the work,
    /// as it ends: the trace, the span and its parent where it stands in a
    /// trace, its start and how long it took until now.
    #[must_use]
    pub fn fields(&self) -> Vec<Field> {
        self.fields_after(self.began.elapsed())
    }

    /// Its fields, where it took `took`.
    fn fields_after(&self, took: Duration) -> Vec<Field> {
        let mut fields = Vec::new();
        if let Some(identity) = &self.identity {
            fields.push(Field::new(TRACE, &identity.trace));
            fields.push(Field::new(SPAN, &identity.span));
            if let Some(parent) = &identity.parent {
                fields.push(Field::new(PARENT, parent));
            }
        }
        fields.push(Field::new(STARTED, &self.at));
        fields.push(Field::new(TOOK, &took));
        fields
    }
}

impl Drop for Span {
    fn drop(&mut self) {
        if let Some(listener) = self.listener.take() {
            listener.ended(self);
        }
    }
}

impl std::fmt::Debug for Span {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Span")
            .field("name", &self.name)
            .field("module", &self.module)
            .field("priority", &self.priority)
            .finish_non_exhaustive()
    }
}

/// How many bits of a trace's identity are random: its last seven bytes
/// (W3C Trace Context Level 2, its `random` flag).
const RANDOM_BITS: u32 = 56;

/// Whether the trace `trace` is kept, where one trace in `one_in` is: its
/// last seven bytes, read as a number, at or above the threshold that
/// leaves one in `one_in` of their values above it (OpenTelemetry's
/// threshold). The same answer for the same trace in every program; every
/// trace where `one_in` is one, none where it is more than the 2^56 values.
#[must_use]
pub fn sampled(trace: TraceId, one_in: NonZeroU64) -> bool {
    let mut random = [0; 8];
    random[1..].copy_from_slice(&trace.0[9..]);
    let drawn = u64::from_be_bytes(random);
    let values = 1_u64 << RANDOM_BITS;
    drawn >= values - values / one_in
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU64;
    use std::time::{Duration, Instant, UNIX_EPOCH};

    use proptest::prelude::*;

    use super::{
        Identity, PARENT, RANDOM_BITS, SPAN, STARTED, Span, SpanId, TOOK, TRACE, TraceId, sampled,
    };
    use crate::Priority;
    use crate::field::Class;

    /// W3C Trace Context's own example of `traceparent`'s identities.
    fn identity() -> Identity {
        let trace = TraceId::new([
            0x4b, 0xf9, 0x2f, 0x35, 0x77, 0xb3, 0x4d, 0xa6, 0xa3, 0xce, 0x92, 0x9d, 0x0e, 0x0e,
            0x47, 0x36,
        ])
        .expect("a trace");
        let span = SpanId::new([0x00, 0xf0, 0x67, 0xaa, 0x0b, 0xa9, 0x02, 0xb7]).expect("a span");
        Identity {
            trace,
            span,
            parent: None,
        }
    }

    /// A span of work begun `since` the epoch by the wall's clock, heard by
    /// nobody.
    fn begun_at(since: Duration) -> Span {
        Span {
            name: "work",
            module: module_path!(),
            priority: Priority::Info,
            identity: None,
            began: Instant::now(),
            at: UNIX_EPOCH + since,
            listener: None,
        }
    }

    /// Verifies: decision 0352 section 10. Technique: example-based.
    /// Oracle: W3C Trace Context's example of `traceparent` -- the
    /// identities as it writes them, the start and the duration in
    /// microseconds, each of the technical class.
    #[test]
    fn a_span_is_said_as_its_identities_its_start_and_its_duration() {
        let start = Duration::from_micros(1_766_800_000_000_001);
        let took = Duration::from_micros(2_500);
        let span = begun_at(start).traced(identity());
        let fields = span.fields_after(took);
        let said: Vec<(&str, &str)> = fields
            .iter()
            .map(|field| (field.name().word(), field.value()))
            .collect();
        assert_eq!(
            said,
            [
                (TRACE.word(), "4bf92f3577b34da6a3ce929d0e0e4736"),
                (SPAN.word(), "00f067aa0ba902b7"),
                (STARTED.word(), "1766800000000001"),
                (TOOK.word(), "2500"),
            ]
        );
        assert!(fields.iter().all(|field| field.class() == Class::Technical));
        let child = begun_at(start).traced(Identity {
            parent: Some(identity().span),
            span: SpanId::new([1, 2, 3, 4, 5, 6, 7, 8]).expect("a span"),
            ..identity()
        });
        let parent = child
            .fields_after(took)
            .into_iter()
            .find(|field| *field.name() == PARENT)
            .expect("the parent said");
        assert_eq!(parent.value(), "00f067aa0ba902b7");
    }

    /// A span outside any trace -- the build side's -- is said by its start
    /// and its duration alone, and what it took until now is no less than
    /// what had passed when it was asked before.
    #[test]
    fn a_span_in_no_trace_is_said_by_its_start_and_its_duration_alone() {
        let span = begun_at(Duration::from_micros(1_766_800_000_000_001));
        let said: Vec<String> = span
            .fields_after(Duration::from_micros(2_500))
            .iter()
            .map(|field| format!("{}={}", field.name().word(), field.value()))
            .collect();
        assert_eq!(
            said,
            [
                format!("{}=1766800000000001", STARTED.word()),
                format!("{}=2500", TOOK.word())
            ]
        );
        assert_eq!(span.identity(), None);
        let took = |span: &Span| -> u64 {
            span.fields()
                .iter()
                .find(|field| *field.name() == TOOK)
                .and_then(|field| field.value().parse().ok())
                .expect("its duration")
        };
        let before = took(&span);
        assert!(took(&span) >= before);
    }

    #[test]
    fn an_identity_of_zeros_is_none() {
        assert_eq!(TraceId::new([0; 16]), None);
        assert_eq!(SpanId::new([0; 8]), None);
    }

    /// A trace whose random part is `random`, its first byte one so that
    /// it is never all zero.
    fn trace(random: u64) -> TraceId {
        let mut bytes = [0; 16];
        bytes[0] = 1;
        bytes[9..].copy_from_slice(&random.to_be_bytes()[1..]);
        TraceId::new(bytes).expect("a trace")
    }

    /// The boundaries (boundary-value analysis): at one in one every trace,
    /// the lowest and the highest random part; at one in two the upper
    /// half from its first value on; at one in the whole range only the
    /// highest value.
    #[test]
    fn every_trace_is_kept_where_one_in_one_is_and_the_bounds_hold() {
        let highest = (1_u64 << RANDOM_BITS) - 1;
        let half = 1_u64 << (RANDOM_BITS - 1);
        let one = NonZeroU64::MIN;
        assert!(sampled(trace(0), one) && sampled(trace(highest), one));
        let two = NonZeroU64::new(2).expect("two");
        assert!(!sampled(trace(0), two));
        assert!(!sampled(trace(half - 1), two));
        assert!(sampled(trace(half), two));
        assert!(sampled(trace(highest), two));
        let all = NonZeroU64::new(1 << RANDOM_BITS).expect("the range");
        assert!(!sampled(trace(highest - 1), all));
        assert!(sampled(trace(highest), all));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// The answer is the random part's alone -- the first nine bytes,
        /// which W3C Trace Context does not make random, change nothing --
        /// and a trace kept at a share is kept at every larger one: the
        /// rule is monotone.
        #[test]
        fn a_trace_kept_at_a_share_is_kept_at_every_larger_one(
            bytes in proptest::array::uniform16(any::<u8>()),
            first in proptest::array::uniform9(any::<u8>()),
            one_in in 1_u64..1_000_000,
        ) {
            prop_assume!(bytes != [0; 16]);
            let trace = TraceId::new(bytes).expect("a trace");
            let share = NonZeroU64::new(one_in).expect("not zero");
            let mut other = bytes;
            other[..9].copy_from_slice(&first);
            if let Some(other) = TraceId::new(other) {
                prop_assert_eq!(sampled(trace, share), sampled(other, share));
            }
            if sampled(trace, share) && one_in > 1 {
                let larger = NonZeroU64::new(one_in - 1).expect("not zero");
                prop_assert!(sampled(trace, larger));
            }
        }
    }
}
