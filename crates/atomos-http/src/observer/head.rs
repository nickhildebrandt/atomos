// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! A head as an observer reads it, cut by the crate's one tokenizer
//! ([`crate::grammar`]): each line ended by a line feed, a carriage return
//! before it taken off; a field folded over lines joined to the one it
//! continues; white space where RFC 9112 forbids it, a name that is no
//! token and a value that is no text kept as they came -- each deviation
//! the tokenizer finds, which the strict reader refuses, said as an
//! [`Ambiguity`].

use std::ops::Range;

use super::{Ambiguity, Bounds, Field};
use crate::grammar;

/// How far the head that bytes begin with has come.
pub(super) enum Ended {
    /// The head is whole: where each of its lines lies in the bytes, its
    /// end not included and the empty line that ends it not among them,
    /// and how many bytes it took, that line's end included.
    Whole(Vec<Range<usize>>, usize),
    /// Not yet.
    Waiting,
    /// Longer than its bound: a line or the head.
    Long,
}

/// The lines of the head that `bytes` begin with, held to `bounds`, empty
/// lines -- or of carriage returns alone -- before it passed over (RFC 9112
/// section 2.2); a line ended by a line feed alone said once into
/// `ambiguities`. `start` is how many empty lines before its start line
/// a strict reader passes over -- more are said; with none the head has
/// no start line -- a chunked content's trailers -- and an empty first
/// line ends it.
pub(super) fn lines(
    bytes: &[u8],
    bounds: &Bounds,
    start: Option<usize>,
    ambiguities: &mut Vec<Ambiguity>,
) -> Ended {
    let mut lines = Vec::new();
    let mut at = 0;
    let mut bare = false;
    let mut passed = 0;
    loop {
        let rest = &bytes[at..];
        let Some(cut) = grammar::cut(rest) else {
            if rest.len() > bounds.line || bytes.len() > bounds.head {
                return Ended::Long;
            }
            return Ended::Waiting;
        };
        bare |= cut.bare_line_feed;
        let line = at..at + cut.content.len();
        at += cut.taken;
        if cut.content.len() > bounds.line || at > bounds.head {
            return Ended::Long;
        }
        if cut.content.is_empty() && (!lines.is_empty() || start.is_none()) {
            if bare {
                ambiguities.push(Ambiguity::BareLineFeed);
            }
            return Ended::Whole(lines, at);
        }
        // Before a start line a line of carriage returns alone is passed
        // over as an empty one is, and said; past those a strict reader
        // passes over, the lines are said once.
        if let Some(unsaid) = start
            && lines.is_empty()
            && cut.content.iter().all(|&byte| byte == b'\r')
        {
            if cut.carriage_return {
                ambiguities.push(Ambiguity::BareCarriageReturn);
            }
            if passed == unsaid {
                ambiguities.push(Ambiguity::EmptyLinesBefore);
            }
            passed += 1;
            continue;
        }
        lines.push(line);
    }
}

/// The fields a message's framing and its target's host are read from,
/// kept past the bound of fields: a server that keeps more fields than the
/// observer frames the message by them all.
const FRAMING: [&[u8]; 3] = [b"content-length", b"transfer-encoding", b"host"];

/// How many of each of [`FRAMING`]'s fields are kept past the bound: two
/// tell whether they agree, as many as a head holds would hold the
/// observer to the head's bytes many times over.
const FRAMING_PAST: usize = 2;

/// The fields of `lines`, the lines after a start line: each name and
/// value as a server that takes what RFC 9112 refuses would read it, at
/// most `most` of them and [`FRAMING_PAST`] more of each of [`FRAMING`]'s;
/// what another reader might read apart said into `ambiguities`.
pub(super) fn fields(
    bytes: &[u8],
    lines: &[Range<usize>],
    most: usize,
    ambiguities: &mut Vec<Ambiguity>,
) -> Vec<Field> {
    let mut fields: Vec<Field> = Vec::new();
    // Past `most`, the fields a message's framing and its host are read
    // from are kept still, as a server that keeps them all reads them;
    // whether the last line's field was kept, for a fold that continues it.
    let mut many = false;
    let mut kept = true;
    let mut past = [0; FRAMING.len()];
    for line in lines {
        let line = &bytes[line.clone()];
        if line.contains(&b'\r') {
            ambiguities.push(Ambiguity::BareCarriageReturn);
        }
        let (name, value) = match grammar::field_line(line) {
            grammar::FieldLine::Folded(continued) => {
                // A field folded over lines (`obs-fold`, RFC 9112 section
                // 5.2): its continuation joined by a space, as a recipient
                // that does not refuse it must.
                ambiguities.push(Ambiguity::Folded);
                if let Some(last) = fields.last_mut().filter(|_| kept) {
                    last.value.push(b' ');
                    last.value.extend_from_slice(continued);
                }
                continue;
            }
            grammar::FieldLine::Unnamed => {
                ambiguities.push(Ambiguity::FieldLineInvalid);
                continue;
            }
            grammar::FieldLine::Named {
                name,
                value,
                name_white,
                name_invalid,
                value_invalid,
            } => {
                for (deviation, ambiguity) in [
                    (name_white, Ambiguity::FieldNameWhiteSpace),
                    (name_invalid, Ambiguity::FieldNameInvalid),
                    (value_invalid, Ambiguity::FieldValueInvalid),
                ] {
                    if deviation {
                        ambiguities.push(ambiguity);
                    }
                }
                (name, value)
            }
        };
        let framing = FRAMING
            .iter()
            .position(|framing| name.eq_ignore_ascii_case(framing));
        kept = fields.len() < most
            || framing.is_some_and(|at| {
                past[at] += 1;
                past[at] <= FRAMING_PAST
            });
        if fields.len() >= most && !many {
            ambiguities.push(Ambiguity::FieldsMany);
            many = true;
        }
        if !kept {
            continue;
        }
        fields.push(Field {
            name: name.to_vec(),
            value: value.to_vec(),
        });
    }
    fields
}

/// A request line's method, target and version as the tokenizer cuts
/// them; a carriage return in the line, white space at the line's ends or
/// other than one space between its parts, white space inside the target
/// and a target of none or of a byte no target holds said into
/// `ambiguities`; a line of no version (HTTP/0.9's form) gives none.
pub(super) fn request_line<'a>(
    line: &'a [u8],
    ambiguities: &mut Vec<Ambiguity>,
) -> (&'a [u8], &'a [u8], Option<&'a [u8]>) {
    if line.contains(&b'\r') {
        ambiguities.push(Ambiguity::BareCarriageReturn);
    }
    let read = grammar::request_line(line);
    if read.spaced {
        ambiguities.push(Ambiguity::StartLineWhiteSpace);
    }
    if read.target.iter().any(|&byte| grammar::white(byte)) {
        ambiguities.push(Ambiguity::TargetWhiteSpace);
    }
    // White space, a fragment's `#` and a carriage return are each said
    // by an ambiguity of their own.
    if read.target.is_empty()
        || read.target.iter().any(|&byte| {
            !grammar::target_byte(byte) && !grammar::white(byte) && byte != b'#' && byte != b'\r'
        })
    {
        ambiguities.push(Ambiguity::TargetInvalid);
    }
    (read.method, read.target, read.version)
}

/// A status line's version, status and reason as the tokenizer cuts
/// them; a carriage return in the line, white space where the grammar has
/// none or one space alone, and a reason that is no text said into
/// `ambiguities`.
pub(super) fn status_line<'a>(
    line: &'a [u8],
    ambiguities: &mut Vec<Ambiguity>,
) -> (&'a [u8], &'a [u8], &'a [u8]) {
    if line.contains(&b'\r') {
        ambiguities.push(Ambiguity::BareCarriageReturn);
    }
    let read = grammar::status_line(line);
    if read.spaced() {
        ambiguities.push(Ambiguity::StartLineWhiteSpace);
    }
    if !grammar::reason(read.reason) {
        ambiguities.push(Ambiguity::ReasonInvalid);
    }
    (read.version, read.status, read.reason)
}
