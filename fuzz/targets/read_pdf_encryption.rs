// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-PDF-216, REQ-PDF-218, REQ-PDF-220.
//!
//! An encrypted document as atomos-pdf-syntax opens and decrypts it (ISO
//! 32000-2 section 7.6, roadmap M22.189): the first byte's low three bits
//! choose the encryption dictionary -- written by the input itself after
//! `/Filter /Standard`, up to its first zero byte, or one of qpdf 12.2.0's
//! own (`crates/atomos-pdf-syntax/tests/fixtures/encryption/qpdf`):
//! revision 2 with RC4 of 40 bits, 3 with RC4 of 128, 4 with AES-128, 6
//! with AES-256; its bits 3 and 4 the password -- none, qpdf's user's
//! `user`, its owner's `owner`, or the input's next bytes up to a zero
//! byte; its bit 5 whether the page's content names the plain crypt
//! filter `/Identity` of its own. The rest is the ciphertext of `/Info`'s
//! title, up to a zero byte, and of the page's content stream, placed in a
//! one-page file with qpdf's `/ID`. A qpdf dictionary opened with its
//! user's or its owner's password always opens; whatever opens, its title
//! is read, never longer than its ciphertext, and its content decoded; a string or stream that does not decrypt is
//! left out, never a panic; the decoded bytes stay within what was
//! reserved for them and the document's budget of 2 MiB; and every byte
//! drawn from the budget comes back once everything is dropped.
//!
//! Dictionary: `fuzz/dict/pdf.dict`, PDF's keywords, keys and filter names,
//! the encryption dictionary's among them, given to AFL with `-x`.
//!
//! Checksums: none: RC4 and AES-CBC carry none, and no seed is of AES-GCM,
//! whose tag the engine checks.

use atomos_budget::{Budget, Limits as BudgetLimits, Resource};
use atomos_pdf_syntax::context::{Context, Limits};
use atomos_pdf_syntax::document::Document;
use atomos_pdf_syntax::encryption::Unlock;
use atomos_pdf_syntax::object::{Dictionary, ObjectIdentifier, Stream, String as PdfString};
use atomos_secret::SecretString;

/// The document's budget of one run.
const BYTES: u64 = 2 << 20;

/// The limits of one run: those a document is read with by default.
const LIMITS: Limits = Limits::DEFAULT.with_stream_bytes(2 << 20);

/// qpdf's encryption dictionaries of one document, each opened by the
/// passwords `user` and `owner` under [`IDENTIFIER`].
const QPDF: [&str; 4] = [
    "/Filter /Standard /Length 40 \
     /O <94e8094419662a774442fb072e3d9f19e9d130ec09a4d0061e78fe920f7ab62f> /P -4 /R 2 \
     /U <80fc3da3cb96a4ce9b8e9e6e4b1714fbc10e41c2cfbfb235edef6bec4c4a6630> /V 1",
    "/Filter /Standard /Length 128 \
     /O <0ba3835f88f90388e74e54584125ce142be0de24c6b0d37746e075b891756671> /P -4 /R 3 \
     /U <bb5a1876ea714b9f85467bc7af435b7a0122456a91bae5134273a6db134c87c4> /V 2",
    "/CF << /StdCF << /AuthEvent /DocOpen /CFM /AESV2 /Length 16 >> >> \
     /Filter /Standard /Length 128 \
     /O <0ba3835f88f90388e74e54584125ce142be0de24c6b0d37746e075b891756671> /P -4 /R 4 \
     /StmF /StdCF /StrF /StdCF \
     /U <bb5a1876ea714b9f85467bc7af435b7a0122456a91bae5134273a6db134c87c4> /V 4",
    "/CF << /StdCF << /AuthEvent /DocOpen /CFM /AESV3 /Length 32 >> >> \
     /Filter /Standard /Length 256 \
     /O <88fa72733595735cb12dd1e8ada79d8d162624057ff62bb0b8de217b01d26a17\
     a43b133cf07f2e6ed69cbe4be6712575> \
     /OE <bb1c3dc7e26977299e5e2ca355edbeddea8eed0a6bd14a6175a4b0cac8c5ae57> /P -4 \
     /Perms <8efc327513f5700e0f118dcf7c3cb783> /R 6 /StmF /StdCF /StrF /StdCF \
     /U <a809e0899a19fcd7be6d8c6974914dbe7072c9a62012b50759f394cc9d054db1\
     23a062d6110c9d2bfd5717b1bcc9ae01> \
     /UE <6e1085277a15a3405c0f11e05230d6e3264fb7e8d576360784083fa0d5d45ea7> /V 5",
];

/// qpdf's `/ID` of the document its dictionaries encrypt.
const IDENTIFIER: &str = "[<0123456789abcdef0123456789abcdef><31415926535897932384626433832795>]";

/// `data` up to its first zero byte, and what follows that byte.
fn until_zero(data: &[u8]) -> (&[u8], &[u8]) {
    match data.iter().position(|&byte| byte == 0) {
        Some(end) => (&data[..end], &data[end + 1..]),
        None => (data, &[]),
    }
}

/// A one-page file encrypted by the dictionary of `entries`, whose title
/// is the ciphertext `title` and whose content stream is the ciphertext
/// `content`, plain by its own crypt filter where `plain`.
fn file(entries: &str, title: &[u8], content: &[u8], plain: bool) -> Vec<u8> {
    let mut bytes = b"%PDF-1.7\n".to_vec();
    let mut offsets = Vec::new();
    let mut object = |bytes: &mut Vec<u8>, text: &str| {
        offsets.push(bytes.len());
        bytes.extend_from_slice(text.as_bytes());
    };
    let title = atomos_hexadecimal::encode(title);
    for text in [
        "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n".to_owned(),
        "2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n".to_owned(),
        "3 0 obj\n<< /Type /Page /Parent 2 0 R /Contents 6 0 R >>\nendobj\n".to_owned(),
        format!("4 0 obj\n<< {entries} >>\nendobj\n"),
        format!("5 0 obj\n<< /Title <{title}> >>\nendobj\n"),
    ] {
        object(&mut bytes, &text);
    }
    let crypt = if plain {
        "/Filter /Crypt /DecodeParms << /Name /Identity >> "
    } else {
        ""
    };
    object(
        &mut bytes,
        &format!("6 0 obj\n<< {crypt}/Length {} >>\nstream\n", content.len()),
    );
    bytes.extend_from_slice(content);
    bytes.extend_from_slice(b"\nendstream\nendobj\n");
    let table = bytes.len();
    bytes.extend_from_slice(b"xref\n0 7\n0000000000 65535 f \n");
    for offset in offsets {
        bytes.extend_from_slice(format!("{offset:010} 00000 n \n").as_bytes());
    }
    bytes.extend_from_slice(
        format!(
            "trailer\n<< /Size 7 /Root 1 0 R /Info 5 0 R /Encrypt 4 0 R /ID {IDENTIFIER} >>\n\
             startxref\n{table}\n%%EOF\n"
        )
        .as_bytes(),
    );
    bytes
}

/// One run: the bytes as a dictionary, a password and two ciphertexts.
fn exercise(data: &[u8]) {
    let Some((&choice, rest)) = data.split_first() else {
        return;
    };
    let known = usize::from(choice & 0x07) % (QPDF.len() + 1);
    let (entries, rest) = match known {
        0 => {
            let (written, rest) = until_zero(rest);
            (
                format!("/Filter /Standard {}", String::from_utf8_lossy(written)),
                rest,
            )
        }
        known => (QPDF[known - 1].to_owned(), rest),
    };
    let (password, rest) = match (choice >> 3) & 0x03 {
        0 => (String::new(), rest),
        1 => ("user".to_owned(), rest),
        2 => ("owner".to_owned(), rest),
        _ => {
            let (typed, rest) = until_zero(rest);
            (String::from_utf8_lossy(typed).into_owned(), rest)
        }
    };
    let opens = known != 0 && matches!((choice >> 3) & 0x03, 1 | 2);
    let (title, content) = until_zero(rest);
    let budget = Budget::new(BudgetLimits {
        bytes: BYTES,
        work: 100_000,
    });
    {
        let data = file(&entries, title, content, choice & 0x20 != 0);
        let context = Context::new(budget.clone(), LIMITS);
        // No password is the one a document is first read with.
        let read = if password.is_empty() {
            Document::read(data, context)
        } else {
            // Held as every caller holds a password: in secret memory.
            let password = SecretString::from(password);
            Document::read_unlocked(data, context, Unlock::Password(&password))
        };
        let document = match read {
            Ok(document) => document,
            Err(refusal) => {
                assert!(
                    !opens,
                    "qpdf's dictionary opens with its password: {refusal}"
                );
                return;
            }
        };
        let cross_reference = document.cross_reference();
        if let Some(read) = cross_reference
            .get::<Dictionary<'_>>(ObjectIdentifier::new(5, 0))
            .and_then(|info| info.get::<PdfString<'_>>(b"Title"))
        {
            assert!(
                read.as_bytes().len() <= title.len(),
                "a title decrypts to no more bytes than its ciphertext"
            );
        }
        if let Some(stream) = cross_reference.get::<Stream<'_>>(ObjectIdentifier::new(6, 0)) {
            let decoded = stream.decode(document.context(), None);
            let length = u64::try_from(decoded.bytes().len()).unwrap_or(u64::MAX);
            assert!(length <= decoded.reserved(), "the bytes are reserved");
            assert!(budget.drawn(Resource::Bytes) <= BYTES);
        }
    }
    assert_eq!(budget.drawn(Resource::Bytes), 0, "every byte given back");
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
