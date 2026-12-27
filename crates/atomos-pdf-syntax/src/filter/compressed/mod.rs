// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The filters of compressed data -- `LZWDecode`, `FlateDecode` and
//! `BrotliDecode` -- on `atomos-archive-decoder`, the one decoder of every
//! compressed stream of atomos (C-TECHNOLOGIES-1, decision 0254): the one way a
//! filter reads a [`Decoder`] into its budgeted [`Output`], and the two
//! filters that are the decoder's alone. `FlateDecode`, which reads PDF's
//! lenient zlib framing first, is `flate`'s.
//!
//! The decoder hands its bytes on piece by piece as it is read: each step
//! makes room in the output first and lets the decoder fill no more than
//! the room, so a stream whose output would pass its budget stops at the
//! budget with what it decoded, said as [`Code::BudgetExhausted`]. Where
//! the budget refuses more room, one byte more is asked of the decoder
//! alone: none means the stream ends exactly at its budget and is whole;
//! one means it goes on past it, and the budget's refusal stands. A stream
//! the decoder refuses stops where it is, what it handed on before the
//! refusal standing (REQ-PDF-5): one that asks for more memory than its
//! decoder was given is said as [`Code::DecoderMemoryRefused`], any other
//! breaks the data.
//!
//! A decoder's own memory is reserved before it begins, and the decoder
//! held to what was reserved. LZW's table is of a size its parameters fix
//! ([`Lzw::memory`]), reserved of the stream's budget. Brotli's is named by
//! the stream's first byte ([`brotli_memory`]): the ring buffer of the
//! window it names, the sliding window of RFC 7932 section 9.2 of up to
//! 16 MiB less 16 bytes, and the most its prefix codes and context maps
//! take -- reserved of the document's budget, which every stream of the
//! document draws on at once, so that two decoders, or a decoder and the
//! output it writes, never count the same memory twice. A document whose
//! budget holds no such reservation has the stream refused as
//! [`Code::DecoderMemoryRefused`] before a byte is decoded; one whose
//! reservation holds lets the decoder take no more than it.
//!
//! [`Code::BudgetExhausted`]: crate::diagnostic::Code::BudgetExhausted
//! [`Code::DecoderMemoryRefused`]: crate::diagnostic::Code::DecoderMemoryRefused
//! [`brotli_memory`]: atomos_archive_decoder::brotli_memory

use std::io::Read as _;

use atomos_archive_decoder::{Bounds, Decoder, Error, Lzw, brotli_memory};
use atomos_archive_methods::Brotli;
use atomos_budget::{Budget, Exhausted, Reservation, Resource};

use super::{Fault, Output};
use crate::object::Dictionary;
use crate::object::keys::EARLY_CHANGE;

/// Decodes `LZWDecode`'s `data` (ISO 32000-2 section 7.4.4.2) into
/// `output`, with the `/EarlyChange` `parameters` give -- 1, the width
/// growing one code early, where they give none -- and the table reserved
/// of `budget`.
pub(super) fn lzw(
    data: &[u8],
    parameters: &Dictionary<'_>,
    budget: &Budget,
    output: &mut Output,
) -> Result<(), Fault> {
    let early = parameters
        .get::<i64>(EARLY_CHANGE)
        .is_none_or(|value| value != 0);
    let format = Lzw::pdf(early);
    let _table = budget
        .reserve(format.memory())
        .map_err(Fault::MemoryRefused)?;
    let bounds = Bounds {
        expanded_bytes: u64::MAX,
        memory_bytes: format.memory(),
    };
    drain(&mut Decoder::new(format, data, bounds), output)
}

/// Decodes `BrotliDecode`'s `data` -- Brotli as RFC 7932 defines it, the
/// "large window" variant refused as broken -- into `output`, the
/// decoder's memory reserved of `document`, the document's budget, first.
pub(super) fn brotli(data: &[u8], document: &Budget, output: &mut Output) -> Result<(), Fault> {
    let (_memory, mut decoder) = brotli_decoder(data, document)?;
    drain(&mut decoder, output)
}

/// A decoder of the Brotli stream `data`, and its memory, the most a
/// stream of its window takes, reserved of `document`; the budget's refusal
/// where it does not hold it.
fn brotli_decoder<'a>(
    data: &'a [u8],
    document: &Budget,
) -> Result<(Reservation, Decoder<'a>), Fault> {
    let memory = brotli_memory(data);
    let reserved = document.reserve(memory).map_err(Fault::MemoryRefused)?;
    let bounds = Bounds {
        expanded_bytes: u64::MAX,
        memory_bytes: memory,
    };
    Ok((reserved, Decoder::new(Brotli::default(), data, bounds)))
}

/// Reads `decoder` to its end into `output`, each step into the room the
/// budget granted; the budget's refusal, or the decoder's, where one stops
/// it. Every byte it handed on before stands.
pub(super) fn drain(decoder: &mut Decoder<'_>, output: &mut Output) -> Result<(), Fault> {
    loop {
        if let Err(refusal) = output.make_room(1) {
            // At the budget, one byte more says whether the stream ends.
            return match decoder.read(&mut [0_u8; 1]) {
                Ok(0) => Ok(()),
                Ok(_) => Err(Fault::Exhausted(refusal)),
                Err(_) => Err(fault(decoder.refused())),
            };
        }
        let start = output.len();
        // The room is zeroed once and filled read by read: a decoder that
        // hands on a few bytes at a time zeroes no byte twice.
        let room = output.spare_zeroed();
        let mut written = 0;
        let ended = loop {
            let rest = room.get_mut(written..).unwrap_or_default();
            if rest.is_empty() {
                break Ok(false);
            }
            match decoder.read(rest) {
                Ok(0) => break Ok(true),
                Ok(read) => written += read,
                Err(_) => break Err(fault(decoder.refused())),
            }
        };
        output.truncate(start.saturating_add(written));
        if ended? {
            return Ok(());
        }
    }
}

/// The fault a decoder's refusal `refused` stands for: memory past its
/// bound is the refusal of the decoder's memory, which asked at least one
/// byte past what it was given -- its refusal says no more; anything else
/// breaks the data.
fn fault(refused: Option<&Error>) -> Fault {
    match refused {
        Some(Error::Memory { limit, .. }) => Fault::MemoryRefused(Exhausted {
            resource: Resource::Bytes,
            asked: limit.saturating_add(1),
            available: *limit,
        }),
        _ => Fault::Broken,
    }
}

#[cfg(test)]
mod tests;
