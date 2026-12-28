// SPDX-License-Identifier: Apache-2.0

//! The fields of HTTP's content codings (§7: every parser boundary; RFC
//! 9110 sections 8.4 and 12.5.3), read by atomos-http's one table of them
//! as a client reads an answer's `Content-Encoding` and a server a
//! request's `Accept-Encoding`. The input is the field's lines, one a line
//! feed apart, after a first byte: its high bit says the request had no
//! such line, its low three bits which of zstd, gzip and identity the
//! reader accepts and a server offers. Each reading ends in codings or a
//! refusal, never a panic; a coding taken is one the reader accepted, and
//! a stack of them refused as many as were read; the codings read, written
//! again as a client asks for them, read back as the same; a client's
//! choice is the offered coding it weighs highest, the server's order
//! deciding between equals; and a list a client writes is read as taking
//! what it names, identity, and nothing else.
//!
//! Checksums: none.

use atomos_http::coding::{self, Acceptance, Accepted, Coding, Error};

/// The weight of a coding a client takes most.
const MOST: coding::Quality = 1000;

/// The codings the low three bits of `mask` name, in atomos's order.
fn named(mask: u8) -> Vec<Coding> {
    Coding::ALL
        .into_iter()
        .enumerate()
        .filter(|(bit, _)| mask & (1 << bit) != 0)
        .map(|(_, coding)| coding)
        .collect()
}

/// What a reader that accepts `accepted` decodes by: each coded coding of
/// it with its decoder.
fn decoding(accepted: &[Coding]) -> Accepted {
    let mut decoding = Accepted::identity();
    if accepted.contains(&Coding::Zstd) {
        decoding = decoding.and(atomos_archive_methods::Zstd::default());
    }
    if accepted.contains(&Coding::Gzip) {
        decoding = decoding.and(atomos_archive_methods::Gzip::default());
    }
    decoding
}

/// The `Content-Encoding` of `lines` read as a body's, its coding taken by
/// a reader that accepts `accepted`.
fn content_encoding(lines: &[&[u8]], accepted: &[Coding]) {
    let applied = coding::applied(lines.iter().copied());
    let single = coding::single(lines.iter().copied());
    let taken = decoding(accepted)
        .decoding(lines.iter().copied())
        .map(|(coding, decoder)| {
            assert_eq!(decoder.is_some(), coding != Coding::Identity, "{coding}");
            coding
        });
    match &applied {
        Err(error) => {
            assert_eq!(single.as_ref(), Err(error));
            assert_eq!(taken.as_ref(), Err(error));
        }
        Ok(codings) => {
            assert!(!codings.contains(&Coding::Identity), "{codings:?}");
            match codings.as_slice() {
                [] => {
                    assert_eq!(single, Ok(Coding::Identity));
                    assert_eq!(taken, Ok(Coding::Identity));
                }
                [one] => {
                    assert_eq!(single, Ok(*one));
                    let expected = if accepted.contains(one) {
                        Ok(*one)
                    } else {
                        Err(Error::Unaccepted { coding: *one })
                    };
                    assert_eq!(taken, expected);
                }
                stacked => {
                    let refused = Err(Error::Stacked {
                        count: stacked.len(),
                    });
                    assert_eq!(single, refused);
                    assert_eq!(taken, refused);
                }
            }
            let written = coding::accepting(codings);
            assert_eq!(
                coding::applied([written.as_bytes()]).as_ref(),
                Ok(codings),
                "{written:?}"
            );
        }
    }
}

/// The `Accept-Encoding` of `lines` read as a request's, a server's choice
/// among `offered` made by it.
fn accept_encoding(lines: &[&[u8]], offered: &[Coding]) {
    let Ok(acceptance) = Acceptance::read(lines.iter().copied()) else {
        return;
    };
    for coding in Coding::ALL {
        assert!(acceptance.quality(coding) <= MOST, "{acceptance:?}");
    }
    let best = offered
        .iter()
        .map(|coding| acceptance.quality(*coding))
        .max()
        .unwrap_or(0);
    let first = offered
        .iter()
        .copied()
        .find(|coding| best > 0 && acceptance.quality(*coding) == best);
    assert_eq!(acceptance.chosen(offered), first, "{acceptance:?}");
}

/// A client's own list of `codings` read as a server reads it.
fn written_list(codings: &[Coding]) {
    let written = coding::accepting(codings);
    let acceptance = Acceptance::read([written.as_bytes()]).expect("a client's list reads");
    for coding in Coding::ALL {
        let taken = codings.contains(&coding) || coding == Coding::Identity;
        assert_eq!(
            acceptance.quality(coding),
            if taken { MOST } else { 0 },
            "{written:?}"
        );
    }
}

/// One run: the lines read as each field, and the reader's list written.
fn exercise(data: &[u8]) {
    let Some((&mask, bytes)) = data.split_first() else {
        return;
    };
    let lines: Vec<&[u8]> = if mask & 0x80 == 0 {
        bytes.split(|byte| *byte == b'\n').collect()
    } else {
        Vec::new()
    };
    let accepted = named(mask);
    content_encoding(&lines, &accepted);
    accept_encoding(&lines, &accepted);
    written_list(&accepted);
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
