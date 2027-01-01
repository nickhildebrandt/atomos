// SPDX-License-Identifier: Apache-2.0

//! The protocol around one object, through the crate's public surface: the
//! pkt-lines at their bounds, the advertisement held to version 2 and a
//! fetch that filters, the requests as they are written, the references
//! and the fetch's sections -- each refusal named.

use std::io::Read;

use atomos_git_object::advertisement::{self, Capabilities};
use atomos_git_object::answer::{self, MOST_REFERENCES};
use atomos_git_object::line::{self, LARGEST, Lines, Packet};
use atomos_git_object::{Error, ObjectName, request};

/// noto-emoji's tag's commit (measured 2026-12-31).
const COMMIT: &str = "e20cbc2bbec1926686be9f9bee7d1d2cfa1fea0e";

/// GitHub's advertisement of noto-emoji, as it answered on 2026-12-31.
const GITHUB: &[u8] = b"001e# service=git-upload-pack\n0000000eversion 2\n\
    0028agent=git/github-373ccfbe6392-Linux\n0013ls-refs=unborn\n\
    0027fetch=shallow wait-for-done filter\n0012server-option\n\
    0017object-format=sha1\n0000";

/// `lines` written as packets, each a line, and a flush.
fn packets(lines: &[&[u8]]) -> Vec<u8> {
    let mut written = Vec::new();
    for data in lines {
        line::write(&mut written, data).expect("a packet");
    }
    written.extend_from_slice(line::FLUSH);
    written
}

/// What `answer` is refused for.
fn refused(answer: Result<Capabilities, Error>) -> String {
    match answer {
        Ok(capabilities) => panic!("taken: {capabilities:?}"),
        Err(error) => error.to_string(),
    }
}

/// Verifies: REQ-BUILD-797. Technique: boundary. Oracle: specification.
///
/// Lengths at every special value and at the bounds: `0000`, `0001` and
/// `0002` the special packets, `0004` a packet of no data, 65520 the
/// longest -- either case of hexadecimal read as Git reads it -- and `0003`,
/// one past 65520, a length that is no number and a stream cut inside a
/// packet each refused, naming why.
#[test]
fn packets_are_read_at_each_length_and_refused_past_their_bounds() {
    let longest = vec![b'x'; LARGEST - 4];
    let mut stream = b"00000001000200040005\n".to_vec();
    line::write(&mut stream, &longest).expect("the longest packet");
    stream.extend_from_slice(b"000Aabcdef");
    let mut lines = Lines::new(stream.as_slice());
    assert_eq!(lines.packet().expect("read"), Some(Packet::Flush));
    assert_eq!(lines.packet().expect("read"), Some(Packet::Delimiter));
    assert_eq!(lines.packet().expect("read"), Some(Packet::ResponseEnd));
    assert_eq!(lines.packet().expect("read"), Some(Packet::Data(b"")));
    assert_eq!(lines.packet().expect("read"), Some(Packet::Data(b"\n")));
    assert_eq!(
        lines.packet().expect("read"),
        Some(Packet::Data(longest.as_slice()))
    );
    assert_eq!(lines.packet().expect("read"), Some(Packet::Data(b"abcdef")));
    assert_eq!(lines.packet().expect("read"), None);
    lines.ended().expect("nothing after the last packet");
    assert_eq!(line::text(b"version 2\n"), b"version 2");
    assert_eq!(line::text(b"version 2"), b"version 2");

    let refusal = |stream: &[u8]| {
        let mut lines = Lines::new(stream);
        loop {
            match lines.packet() {
                Ok(Some(_)) => {}
                Ok(None) => panic!("{stream:?} read whole"),
                Err(error) => return error.to_string(),
            }
        }
    };
    assert_eq!(
        refusal(b"0003"),
        "a packet of the length 0003, which no packet has"
    );
    assert_eq!(
        refusal(b"fff1"),
        "a packet of 65521 bytes, past the 65520 a packet may be"
    );
    assert_eq!(
        refusal(b"00g1"),
        "a packet's length that is not four hexadecimal digits: 00g1"
    );
    assert_eq!(
        refusal(b"+0a1"),
        "a packet's length that is not four hexadecimal digits: +0a1"
    );
    assert_eq!(refusal(b"000"), "the answer ends inside a packet's length");
    assert_eq!(
        refusal(b"0009abc"),
        "the answer ends inside a packet's data"
    );
    let mut written = Vec::new();
    assert_eq!(
        line::write(&mut written, &vec![0; LARGEST - 3])
            .expect_err("one byte too long")
            .to_string(),
        "a packet of 65521 bytes, past the 65520 a packet may be"
    );
    assert_eq!(written, Vec::<u8>::new());
    let trailing = Lines::new(&b"x"[..]).ended().expect_err("a byte more");
    assert_eq!(trailing.to_string(), "bytes follow the answer's end");
}

/// Verifies: REQ-BUILD-797. Technique: partition. Oracle: reference.
///
/// GitHub's advertisement, as it answered, is taken; one of version 1, one
/// without `fetch` or `ls-refs`, one whose `fetch` names no `filter` or no
/// `shallow`, and one of SHA-256 names are each refused, naming why.
#[test]
fn an_advertisement_is_taken_only_for_version_2_and_a_fetch_that_filters() {
    let github = advertisement::read(GITHUB).expect("GitHub's advertisement");
    assert_eq!(github.value("fetch"), Some("shallow wait-for-done filter"));
    assert_eq!(github.value("ls-refs"), Some("unborn"));
    assert_eq!(github.value("server-option"), Some(""));
    assert!(github.names_object_format());
    // No service line, as git-http-backend over version 2 may answer.
    let plain = packets(&[b"version 2\n", b"ls-refs\n", b"fetch=filter shallow\n"]);
    let taken = advertisement::read(plain.as_slice()).expect("taken");
    assert!(!taken.names_object_format());
    assert_eq!(taken.value("object-format"), None);

    let version_one = packets(&[b"version 1\n"]);
    assert_eq!(
        refused(advertisement::read(version_one.as_slice())),
        "the host does not speak Git's protocol version 2: it begins with version 1"
    );
    let mut references = b"001e# service=git-upload-pack\n0000".to_vec();
    references.extend(packets(&[
        format!("{COMMIT} HEAD\0multi_ack thin-pack\n").as_bytes()
    ]));
    assert!(
        refused(advertisement::read(references.as_slice())).starts_with(&format!(
            "the host does not speak Git's protocol version 2: it begins with {COMMIT} HEAD"
        ))
    );
    for (offered, refusal) in [
        (
            &[&b"version 2\n"[..], b"ls-refs\n"][..],
            "the host offers no `fetch`",
        ),
        (
            &[&b"version 2\n"[..], b"fetch=filter shallow\n"][..],
            "the host offers no `ls-refs`",
        ),
        (
            &[&b"version 2\n"[..], b"ls-refs\n", b"fetch=shallow\n"][..],
            "the host's fetch offers no `filter`: a want of a commit or a tree would be answered \
             with all it reaches",
        ),
        (
            &[&b"version 2\n"[..], b"ls-refs\n", b"fetch=filter\n"][..],
            "the host's fetch offers no `shallow`: a want of a commit or a tree would be answered \
             with all it reaches",
        ),
        (
            &[
                &b"version 2\n"[..],
                b"ls-refs\n",
                b"fetch=shallow filter\n",
                b"object-format=sha256\n",
            ][..],
            "the repository names its objects by sha256, and only SHA-1 names are read",
        ),
    ] {
        let answer = packets(offered);
        assert_eq!(refused(advertisement::read(answer.as_slice())), refusal);
    }
    for (answer, refusal) in [
        (
            &b"001e# service=git-upload-pack\n000eversion 2\n"[..],
            "an answer the request is not answered with: a service line not followed by a flush",
        ),
        (
            b"0000",
            "an answer the request is not answered with: a special packet where a line was to come",
        ),
        (b"", "the answer ends inside the advertisement"),
        (
            b"000eversion 2\n",
            "the answer ends inside the advertisement",
        ),
        (
            b"000eversion 2\n0001",
            "an answer the request is not answered with: a special packet among the capabilities",
        ),
        (b"000eversion 2\n0000x", "bytes follow the answer's end"),
    ] {
        assert_eq!(refused(advertisement::read(answer)), refusal, "{answer:?}");
    }
    let mut many = vec![&b"version 2\n"[..]];
    many.extend(std::iter::repeat_n(&b"server-option\n"[..], 65));
    let many = packets(&many);
    assert_eq!(
        refused(advertisement::read(many.as_slice())),
        "an answer the request is not answered with: server-option\n"
    );
}

/// Verifies: REQ-BUILD-797. Technique: partition. Oracle: specification.
///
/// The requests as Git's protocol writes them: `ls-refs` for the tag, a
/// fetch of a commit with `deepen 1` and `filter tree:0`, of a tree or a
/// blob without the deepening, each without progress and done; the hash
/// named only where the host names one.
#[test]
fn the_requests_ask_for_one_object_and_filter_what_it_reaches() {
    let github = advertisement::read(GITHUB).expect("GitHub's advertisement");
    let commit = ObjectName::read(COMMIT).expect("a name");
    assert_eq!(
        request::references(&github, "v2026-09-24-unicode18_0").expect("written"),
        b"0014command=ls-refs\n0017object-format=sha1\n0001\
          0009peel\n0031ref-prefix refs/tags/v2026-09-24-unicode18_0\n0000"
    );
    assert_eq!(
        request::fetch(&github, &commit, true),
        format!(
            "0012command=fetch\n0017object-format=sha1\n0001\
             0032want {COMMIT}\n000ddeepen 1\n0012filter tree:0\n\
             0010no-progress\n0009done\n0000"
        )
        .into_bytes()
    );
    let plain = packets(&[b"version 2\n", b"ls-refs\n", b"fetch=filter shallow\n"]);
    let plain = advertisement::read(plain.as_slice()).expect("taken");
    assert_eq!(
        request::fetch(&plain, &commit, false),
        format!(
            "0012command=fetch\n0001\
             0032want {COMMIT}\n0012filter tree:0\n\
             0010no-progress\n0009done\n0000"
        )
        .into_bytes()
    );
    // The longest tag a packet holds, its line `ref-prefix refs/tags/` and
    // a newline around it; one more is refused.
    let longest = "t".repeat(LARGEST - 26);
    let asked = request::references(&plain, &longest).expect("the longest written");
    assert!(
        asked.windows(4).any(|length| length == b"fff0"),
        "a packet of the largest length"
    );
    assert!(matches!(
        request::references(&plain, &format!("{longest}t")),
        Err(Error::Oversized { length: 65_521 })
    ));
}

/// Verifies: REQ-BUILD-796. Technique: partition. Oracle: reference.
///
/// GitHub's references for the tag, a lightweight tag naming its commit;
/// an annotated tag's peeled commit; and each answer that is none refused.
#[test]
fn the_references_name_the_tag_s_commit() {
    let github = format!("004f{COMMIT} refs/tags/v2026-09-24-unicode18_0\n0000");
    let references = answer::references(github.as_bytes()).expect("GitHub's references");
    assert_eq!(references.len(), 1);
    assert_eq!(references[0].name, "refs/tags/v2026-09-24-unicode18_0");
    assert_eq!(references[0].commit().to_string(), COMMIT);
    let tag = "a".repeat(40);
    let annotated =
        packets(&[format!("{tag} refs/tags/v1 peeled:{COMMIT} symref-target:x\n").as_bytes()]);
    let annotated = answer::references(annotated.as_slice()).expect("an annotated tag");
    assert_eq!(annotated[0].object.to_string(), tag);
    assert_eq!(annotated[0].commit().to_string(), COMMIT);

    let refused = |answer: &[u8]| answer::references(answer).expect_err("refused").to_string();
    assert_eq!(
        refused(&packets(&[b"ERR access denied\n"])),
        "the host refused: access denied"
    );
    assert_eq!(
        refused(&packets(&[b"nothing\n"])),
        "an answer the request is not answered with: nothing"
    );
    assert_eq!(
        refused(&packets(&[format!("{COMMIT} \n").as_bytes()])),
        format!("an answer the request is not answered with: {COMMIT} ")
    );
    assert_eq!(
        refused(&packets(&[b"\xff refs/tags/v1\n"])),
        "an answer the request is not answered with: \u{fffd} refs/tags/v1"
    );
    assert_eq!(
        refused(&packets(&[b"0123 refs/tags/v1\n"])),
        "an object's name that is not forty lower-case hexadecimal digits: 0123"
    );
    assert_eq!(
        refused(&packets(&[
            format!("{COMMIT} refs/tags/v1 peeled:XYZ\n").as_bytes()
        ])),
        "an object's name that is not forty lower-case hexadecimal digits: XYZ"
    );
    assert_eq!(
        refused(b"0001"),
        "an answer the request is not answered with: a special packet where a line was to come"
    );
    assert_eq!(refused(b""), "the answer ends inside the references");
    let line = format!("{COMMIT} refs/tags/v1\n");
    let many = packets(&vec![line.as_bytes(); MOST_REFERENCES + 1]);
    assert_eq!(
        refused(&many),
        "more than 256 references answer one tag's prefix"
    );
    let most = packets(&vec![line.as_bytes(); MOST_REFERENCES]);
    assert_eq!(
        answer::references(most.as_slice()).expect("the most").len(),
        MOST_REFERENCES
    );
}

/// Verifies: REQ-BUILD-797. Technique: partition. Oracle: specification.
///
/// The fetch's sections: a `shallow-info` read past, the pack's band 1
/// read, band 2 ignored, band 3 said as the host's refusal; a section not
/// asked for, an `ERR`, a band that is none, a cut and bytes after the end
/// each refused.
#[test]
fn the_pack_is_read_out_of_its_side_band_after_the_sections_before_it() {
    let mut answer = packets(&[b"shallow-info\n", format!("shallow {COMMIT}\n").as_bytes()]);
    answer.truncate(answer.len() - 4);
    answer.extend_from_slice(line::DELIMITER);
    answer.extend(packets(&[
        b"packfile\n",
        b"\x02counting objects\n",
        b"\x01PA",
        b"\x01",
        b"\x01CK",
    ]));
    let mut pack = answer::packfile(answer.as_slice()).expect("the pack's section");
    let mut bytes = Vec::new();
    pack.read_to_end(&mut bytes).expect("read");
    assert_eq!(bytes, b"PACK");
    assert_eq!(pack.read(&mut [0; 4]).expect("its end"), 0);
    assert_eq!(pack.read(&mut []).expect("nothing asked"), 0);
    pack.ended().expect("nothing after");
    // Its bytes read to the last, its end not yet looked for: ending it
    // looks for the end.
    let whole = packets(&[b"packfile\n", b"\x01PACK"]);
    let mut pack = answer::packfile(whole.as_slice()).expect("the pack's section");
    let mut four = [0; 4];
    pack.read_exact(&mut four).expect("its four bytes");
    assert_eq!(&four, b"PACK");
    pack.ended().expect("its end found");
    // Ended before its bytes were all read: the rest is no part of it.
    let unread = packets(&[b"packfile\n", b"\x01PACK"]);
    let pack = answer::packfile(unread.as_slice()).expect("the pack's section");
    assert_eq!(
        pack.ended().expect_err("a byte unread").to_string(),
        "bytes follow the answer's end"
    );
}

/// Verifies: REQ-BUILD-797. Technique: partition. Oracle: specification.
///
/// Every answer that holds no pack's section as the fetch is answered is
/// refused, naming why: the host's refusal on band 3 or as `ERR`, a section
/// not asked for, a band that is none, a packet of no band, a special
/// packet where a line was to come, a cut, bytes after the end, and a
/// `shallow-info` section amiss or longer than its most.
#[test]
fn every_answer_that_is_no_pack_s_section_is_refused_naming_why() {
    let refused = |answer: &[u8]| {
        let mut bytes = Vec::new();
        answer::packfile(answer)
            .and_then(|mut pack| {
                pack.read_to_end(&mut bytes).map_err(Error::of)?;
                pack.ended()
            })
            .expect_err("refused")
            .to_string()
    };
    assert_eq!(
        refused(&packets(&[
            b"packfile\n",
            b"\x01PA",
            b"\x03repository disabled\n"
        ])),
        "the host refused: repository disabled"
    );
    assert_eq!(
        refused(&packets(&[b"ERR upload-pack: not our ref\n"])),
        "the host refused: upload-pack: not our ref"
    );
    assert_eq!(
        refused(&packets(&[b"acknowledgments\n"])),
        "an answer the request is not answered with: acknowledgments"
    );
    assert_eq!(
        refused(&packets(&[b"packfile\n", b"\x04x"])),
        "the pack's side band 4, which is none of 1, 2 and 3"
    );
    assert_eq!(
        refused(&packets(&[b"packfile\n", b""])),
        "an answer the request is not answered with: a packet of no band in the pack's section"
    );
    assert_eq!(
        refused(b"000dpackfile\n0001"),
        "an answer the request is not answered with: a special packet where a line was to come"
    );
    assert_eq!(
        refused(b"000dpackfile\n0006\x01P"),
        "the answer ends inside the pack's section"
    );
    assert_eq!(refused(b""), "the answer ends inside the answer");
    assert_eq!(
        refused(b"0000"),
        "an answer the request is not answered with: a special packet where a line was to come"
    );
    let mut after = packets(&[b"packfile\n", b"\x01P"]);
    after.push(b'x');
    assert_eq!(refused(&after), "bytes follow the answer's end");
    for (section, refusal) in [
        (
            &b"0011shallow-info\n0004"[..],
            "an answer the request is not answered with: ",
        ),
        (
            b"0011shallow-info\n0000",
            "an answer the request is not answered with: a special packet where a line was to come",
        ),
        (
            b"0011shallow-info\n",
            "the answer ends inside the shallow-info section",
        ),
        (
            b"0011shallow-info\n0010shallow 0123",
            "an object's name that is not forty lower-case hexadecimal digits: 0123",
        ),
    ] {
        assert_eq!(refused(section), refusal, "{section:?}");
    }
    let mut long = b"0011shallow-info\n".to_vec();
    for _ in 0..=64 {
        line::write(&mut long, format!("unshallow {COMMIT}\n").as_bytes()).expect("a line");
    }
    assert_eq!(
        refused(&long),
        "an answer the request is not answered with: a shallow-info section longer than 64 lines"
    );
}
