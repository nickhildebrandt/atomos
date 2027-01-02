// SPDX-License-Identifier: GPL-3.0-or-later

//! The reader's work as the engine sees it on its channel (decision 0114 as
//! amended 2026-12-20; roadmap M12.26): a request it cannot take refused
//! and the next one served, a choice the archive no longer holds said
//! changed, an encrypted ZIP entry refused, and a reader whose engine left
//! ending its work.
//!
//! The technique is a scripted peer: `serve` runs on a thread over a
//! `SOCK_SEQPACKET` pair, the test the engine's end, each request written
//! as the engine writes it -- or as no engine would. The oracle is the
//! protocol: the answer the reader owes each request, a failure as the
//! failure it is, and, where the engine closed its end, the reader's work
//! ended within a liveness bound (§5d rule 35) rather than run on.

mod common;

use std::fs::File;
use std::io::{Cursor, Read as _, Seek as _, Write as _};
use std::os::fd::OwnedFd;
use std::sync::mpsc::{self, Receiver};

use atomos_archive::tar::{Format as TarFormat, Header as TarHeader, Writer as TarWriter};
use atomos_archive::zip::{Header as ZipHeader, Method, Writer as ZipWriter};
use atomos_archive_encoder::{Encoder, Encoding};
use atomos_archive_manager_model::format::{Container, Format};
use atomos_archive_manager_model::protocol::{Answer, Failure, MAXIMUM_MESSAGE, Mode, Request};
use atomos_archive_methods::Gzip;
use atomos_archive_reader::{PROGRESS_EVERY, length, serve, work};
use atomos_confinement::channel::{Channel, FRAMED};
use atomos_syscall::net::{
    AddressFamily, RecvFlags, SendFlags, Shutdown, SocketType, recv, sendmsg, shutdown, socketpair,
};
use atomos_testkit::timeout::Timeout;

use common::Taken;

#[test]
fn a_request_over_the_bound_ends_the_work() {
    // A datagram longer than a message breaks the one channel: refused
    // before a byte of it is read, and the work ends there, as the engine
    // never sends one (decision 0350).
    let (engine, ended) = served(&tar_bytes(&[("a", b"a")]));
    sendmsg(
        &engine,
        &vec![0; MAXIMUM_MESSAGE + 1],
        &[],
        SendFlags::NOSIGNAL,
    )
    .expect("sent");
    let error = ended
        .recv_timeout(Timeout::Answer.duration())
        .expect("its work ended");
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    assert_eq!(
        error.to_string(),
        "a message of 65537 bytes came, longer than the 65536 its kind may be"
    );
}

#[test]
fn a_request_it_cannot_take_is_refused_and_the_next_is_served() {
    let (engine, _ended) = served(&tar_bytes(&[("a", b"a"), ("b", b"b")]));
    sent(&engine, &list());
    let format = listed(&answers_until_listed(&engine).answers());
    // A read before any choice.
    sent(&engine, &read(Mode::Decoded, format));
    assert_eq!(
        until(&engine, is_ending).answers(),
        [Answer::Failed(Failure::Request)]
    );
    // A choice that does not rise after the one before it.
    sent(&engine, &Request::Choose { positions: vec![1] });
    sent(&engine, &Request::Choose { positions: vec![0] });
    sent(&engine, &list());
    let taken = answers_until_listed(&engine);
    let refused = taken.answers();
    assert_eq!(refused[0], Answer::Failed(Failure::Request), "{refused:?}");
    assert_eq!(listed(&refused[1..]), format);
}

#[test]
fn a_tar_archive_read_as_stored_is_refused_as_a_request() {
    let (engine, _ended) = served(&tar_bytes(&[("a", b"a")]));
    sent(&engine, &list());
    let format = listed(&answers_until_listed(&engine).answers());
    sent(&engine, &Request::Choose { positions: vec![0] });
    sent(&engine, &read(Mode::Stored, format));
    assert_eq!(
        until(&engine, is_ending).answers(),
        [Answer::Failed(Failure::Request)]
    );
}

#[test]
fn a_place_past_what_the_archive_holds_is_said_changed() {
    // A tar archive of one entry, asked for its second.
    let (engine, _ended) = served(&tar_bytes(&[("a", b"a")]));
    sent(&engine, &list());
    let format = listed(&answers_until_listed(&engine).answers());
    sent(&engine, &Request::Choose { positions: vec![1] });
    sent(&engine, &read(Mode::Decoded, format));
    assert_eq!(
        until(&engine, is_ending).answers(),
        [Answer::Failed(Failure::Changed)]
    );
    // A single compressed file, which holds one entry, at place 0 alone.
    let mut gzip = Encoder::new(Encoding::Gzip(Gzip(1)), Vec::new()).expect("an encoder");
    gzip.write_all(b"one file").expect("written");
    let (engine, _ended) = served(&gzip.finish().expect("a gzip"));
    sent(&engine, &list());
    let format = listed(&answers_until_listed(&engine).answers());
    assert_eq!(format.container, Container::Single);
    sent(&engine, &Request::Choose { positions: vec![1] });
    sent(&engine, &read(Mode::Decoded, format));
    assert_eq!(
        until(&engine, is_ending).answers(),
        [Answer::Failed(Failure::Changed)]
    );
}

#[test]
fn an_encrypted_zip_entry_read_decoded_is_refused_as_encrypted() {
    let mut bytes = zip_bytes(&[("a.txt", b"secret".as_slice())]);
    // The general purpose flag's bit 0, in the local header and in the
    // central directory: the entry says it is encrypted.
    bytes[6] |= 1;
    let central = bytes
        .windows(4)
        .position(|window| window == b"PK\x01\x02")
        .unwrap_or_else(|| panic!("no central directory"));
    bytes[central + 8] |= 1;
    let (engine, _ended) = served(&bytes);
    sent(&engine, &list());
    let format = listed(&answers_until_listed(&engine).answers());
    sent(&engine, &Request::Choose { positions: vec![0] });
    sent(&engine, &read(Mode::Decoded, format));
    assert_eq!(
        until(&engine, is_ending).answers(),
        [Answer::Failed(Failure::Encrypted)]
    );
}

#[test]
fn a_reader_whose_engine_left_as_it_read_the_archive_ends_its_work() {
    // A ZIP archive whose central directory is longer than the bytes read
    // between two answers of progress -- 16384 entries of 44-byte names,
    // some 1.5 MiB of it -- so that the first of them finds the engine
    // gone as the directory is read.
    let names: Vec<String> = (0..16_384).map(|at| format!("{at:040}.txt")).collect();
    let entries: Vec<(&str, &[u8])> = names.iter().map(|name| (name.as_str(), &b""[..])).collect();
    let bytes = zip_bytes(&entries);
    let directory = bytes
        .windows(4)
        .position(|window| window == b"PK\x01\x02")
        .unwrap_or_else(|| panic!("no central directory"));
    assert!(
        u64::try_from(bytes.len() - directory).is_ok_and(|length| length > PROGRESS_EVERY),
        "a central directory longer than the bytes between two answers of progress"
    );
    let (engine, ended) = served(&bytes);
    unheard(&engine);
    sent(&engine, &list());
    // Its answer found the engine gone: the work ends with that.
    assert_eq!(
        ended_within_its_bound(&ended).kind(),
        std::io::ErrorKind::BrokenPipe
    );
}

#[test]
fn a_reader_whose_engine_left_as_it_listed_ends_its_work() {
    // 2000 empty files of 90-byte names: their members fill a message long
    // before the bytes read between two answers of progress, so that the
    // first message written finds the engine gone.
    let names: Vec<String> = (0..2000).map(|at| format!("{at:090}")).collect();
    let files: Vec<(&str, &[u8])> = names.iter().map(|name| (name.as_str(), &b""[..])).collect();
    let (engine, ended) = served(&tar_bytes(&files));
    unheard(&engine);
    sent(&engine, &list());
    // Its answer found the engine gone: the work ends with that.
    assert_eq!(
        ended_within_its_bound(&ended).kind(),
        std::io::ErrorKind::BrokenPipe
    );
}

#[test]
fn a_reader_whose_engine_left_as_it_decoded_ends_its_work() {
    // 40 MiB of zeros from a gzip of some 40 KiB: the decoder's output
    // says progress, the archive's few bytes read do not.
    let mut gzip = Encoder::new(Encoding::Gzip(Gzip(1)), Vec::new()).expect("an encoder");
    let zeros = 40 << 20;
    let mut tar = TarWriter::new(&mut gzip, TarFormat::Pax);
    tar.put(
        &TarHeader::file(b"zeros", zeros),
        &mut std::io::repeat(0).take(zeros),
    )
    .expect("written");
    tar.finish().expect("a tar");
    let (engine, ended) = served(&gzip.finish().expect("a gzip"));
    unheard(&engine);
    sent(&engine, &list());
    // Its answer found the engine gone: the work ends with that.
    assert_eq!(
        ended_within_its_bound(&ended).kind(),
        std::io::ErrorKind::BrokenPipe
    );
}

#[test]
fn a_reader_whose_engine_left_as_it_sent_data_ends_its_work() {
    // An entry of 2 MiB: many messages of data, of which the first written
    // finds the engine gone.
    let zeros = vec![0; 2 << 20];
    let (engine, ended) = served(&tar_bytes(&[("zeros", &zeros)]));
    sent(&engine, &list());
    let format = listed(&answers_until_listed(&engine).answers());
    sent(&engine, &Request::Choose { positions: vec![0] });
    unheard(&engine);
    sent(&engine, &read(Mode::Decoded, format));
    // Its answer found the engine gone: the work ends with that.
    assert_eq!(
        ended_within_its_bound(&ended).kind(),
        std::io::ErrorKind::BrokenPipe
    );
}

#[test]
fn a_reader_whose_engine_closed_its_end_between_requests_ends_its_work_and_says_so() {
    let (engine, ended) = served(&tar_bytes(&[("a", b"a")]));
    // Its end shut for writing, not only closed: a close ends the channel
    // only once no other descriptor of it is open, and a child another test
    // of this program forks holds a copy of every descriptor until it
    // executes its program; shutdown(2) ends it whatever holds one.
    shutdown(&engine, Shutdown::Write).expect("the engine's end shut for writing");
    assert_eq!(
        ended_within_its_bound(&ended).kind(),
        std::io::ErrorKind::UnexpectedEof
    );
}

/// The reader itself, under its own layers: its engine closes its end
/// without ending it, its work ends, it says why on its standard error --
/// a pipe of the test's -- and its exit is a call off its list.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "the test starts the helper by the launcher itself with descriptors of its choosing, as the case it makes needs and the one start of a helper never does (decision 0350)"
)]
fn a_reader_whose_engine_closed_its_end_says_why_and_is_ended_by_its_filter() {
    use std::ffi::{OsStr, OsString};
    use std::os::fd::AsFd as _;

    use atomos_confinement::launch::{Helper, Program};
    use atomos_syscall::process::ChildStatus;
    use atomos_syscall_process::process::Signal;

    let archive = tempfile::tempfile().expect("a file");
    let (engine, reader) =
        socketpair(AddressFamily::UNIX, SocketType::SEQPACKET, None).expect("a channel");
    let environment: Vec<OsString> = std::env::var_os("LLVM_PROFILE_FILE")
        .map(|file| {
            let mut variable = OsString::from("LLVM_PROFILE_FILE=");
            variable.push(file);
            variable
        })
        .into_iter()
        .collect();
    let environment: Vec<&OsStr> = environment.iter().map(OsString::as_os_str).collect();
    let (mut said, standard_error) = std::io::pipe().expect("a pipe");
    let mut helper = Helper::start(&Program {
        path: std::path::Path::new(env!("CARGO_BIN_EXE_atomos-archive-reader")),
        arguments: &[],
        descriptors: &[
            (archive.as_fd(), 0),
            (reader.as_fd(), 1),
            (standard_error.as_fd(), 2),
        ],
        environment: &environment,
    })
    .unwrap_or_else(|error| panic!("the reader: {}", atomos_error::said(&error)));
    drop((reader, standard_error, engine));
    let ended = helper
        .wait_within(Timeout::Answer.duration())
        .expect("waited");
    assert_eq!(ended, Some(ChildStatus::Killed(Signal::SYS)));
    let mut line = String::new();
    said.read_to_string(&mut line).expect("its standard error");
    assert_eq!(
        line,
        format!(
            "<3>[helper-work-ended] the archive reader's work ended: {}\n",
            std::io::Error::from(std::io::ErrorKind::UnexpectedEof)
        )
    );
}

#[test]
fn a_reader_whose_channel_the_kernel_will_not_receive_on_ends_its_work_with_the_kernels_answer() {
    // Its channel a socket connected to nothing: the first receive is
    // refused, and the work ends with what the kernel answered.
    let archive: File = tempfile::tempfile().expect("a file");
    let channel = atomos_syscall::net::socket(AddressFamily::UNIX, SocketType::SEQPACKET, None)
        .expect("a socket");
    let ended = serve(
        &archive,
        0,
        &Channel::of(channel, FRAMED).expect("a channel"),
    );
    assert_eq!(
        ended.raw_os_error(),
        Some(atomos_syscall_process::Errno::NOTCONN.raw_os_error())
    );
}

#[test]
fn an_entry_past_the_progress_interval_says_its_progress_between_its_data() {
    // A plain tar of one entry of 3 MiB: the archive's bytes read as the
    // entry is sent pass `PROGRESS_EVERY` twice at least, and each time an
    // answer of progress falls between two pieces of the entry's data --
    // where the engine takes it and reads the entry on, which
    // `archives::a_file_past_the_reader_s_progress_interval_is_extracted_whole`
    // proves.
    let content: Vec<u8> = (0..3_u32 << 20)
        .map(|value| u8::try_from(value % 251).unwrap_or_default())
        .collect();
    let (engine, _ended) = served(&tar_bytes(&[("large", &content)]));
    sent(&engine, &list());
    let format = listed(&answers_until_listed(&engine).answers());
    sent(&engine, &Request::Choose { positions: vec![0] });
    sent(&engine, &read(Mode::Decoded, format));
    let taken = until(&engine, is_ending);
    let answers = taken.answers();
    let first = answers
        .iter()
        .position(|answer| matches!(answer, Answer::Data(_)))
        .unwrap_or_else(|| panic!("no data: {:?}", answers.last()));
    let last = answers
        .iter()
        .rposition(|answer| matches!(answer, Answer::Data(_)))
        .unwrap_or_else(|| panic!("no data"));
    let between = answers[first..last]
        .iter()
        .filter(|answer| matches!(answer, Answer::Progress { .. }))
        .count();
    let data: Vec<u8> = answers
        .iter()
        .filter_map(|answer| match answer {
            Answer::Data(piece) => Some(*piece),
            _ => None,
        })
        .flatten()
        .copied()
        .collect();
    assert!(
        between >= 2,
        "{between} answers of progress between the data of an entry of {} bytes",
        content.len()
    );
    assert!(
        data == content,
        "the entry's data is {} bytes, not the {} written, or others",
        data.len(),
        content.len()
    );
    let after: Vec<&Answer> = answers[last + 1..]
        .iter()
        .filter(|answer| !matches!(answer, Answer::Progress { .. }))
        .collect();
    assert!(
        matches!(after[..], [Answer::End { position: 0 }, Answer::Done]),
        "after the last data: {after:?}"
    );
}

#[test]
fn a_reader_whose_archive_has_no_length_does_nothing_and_says_why() {
    // The archive's length not read before it confined itself: nothing
    // is served, and the work ends with why.
    let (_engine, reader) =
        socketpair(AddressFamily::UNIX, SocketType::SEQPACKET, None).expect("a channel");
    let archive: File = tempfile::tempfile().expect("a file");
    let ended = work(
        &archive,
        &Channel::of(reader, FRAMED).expect("a channel"),
        Err(std::io::Error::other("no length")),
    );
    assert_eq!(ended.to_string(), "no length");
    // A file's length, read as the reader reads it before it confines
    // itself.
    let mut file: File = tempfile::tempfile().expect("a file");
    file.write_all(b"four").expect("written");
    assert_eq!(length(&file).expect("a length"), 4);
}

/// A tar archive of `files`, each a name and its bytes.
fn tar_bytes(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut writer = TarWriter::new(Vec::new(), TarFormat::Pax);
    for (name, mut data) in files.iter().copied() {
        let size = u64::try_from(data.len()).expect("a size");
        writer
            .put(&TarHeader::file(name.as_bytes(), size), &mut data)
            .expect("written");
    }
    writer.finish().expect("a tar")
}

/// A ZIP archive of `files`, each a name and its bytes, stored.
fn zip_bytes(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut writer = ZipWriter::new(Cursor::new(Vec::new())).expect("a writer");
    for (name, mut data) in files.iter().copied() {
        let size = u64::try_from(data.len()).expect("a size");
        let header = ZipHeader {
            method: Method::Stored,
            ..ZipHeader::file(name)
        };
        writer.put(&header, &mut data, size).expect("written");
    }
    writer.finish().expect("a ZIP").into_inner()
}

/// The reader serving `bytes` as its archive on a thread: the engine's end
/// of the channel, and what says the reader's work ended, and why.
fn served(bytes: &[u8]) -> (OwnedFd, Receiver<std::io::Error>) {
    let mut file: File = tempfile::tempfile().expect("a file");
    file.write_all(bytes).expect("written");
    file.rewind().expect("rewound");
    let length = u64::try_from(bytes.len()).expect("a length");
    let (engine, reader) =
        socketpair(AddressFamily::UNIX, SocketType::SEQPACKET, None).expect("a channel");
    let (ended, ending) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = ended.send(serve(
            &file,
            length,
            &Channel::of(reader, FRAMED).expect("a channel"),
        ));
    });
    (engine, ending)
}

/// The engine gone for every answer from now on: its end shut for
/// reading, so that the reader's next answer is refused (`EPIPE`) whatever
/// holds a descriptor of the channel -- a close ends it only once no other
/// descriptor of it is open, and a child another test of this program forks
/// holds a copy of every descriptor until it executes its program. Shut
/// before the request the reader answers, the first answer written is the
/// one refused; and the end is closed only once the work has ended, since a
/// close with answers unread would reset the channel (`ECONNRESET`) instead.
fn unheard(engine: &OwnedFd) {
    shutdown(engine, Shutdown::Read).expect("the engine's end shut for reading");
}

/// That the reader's work ended, waited for no longer than an answer is:
/// why it ended.
fn ended_within_its_bound(ended: &Receiver<std::io::Error>) -> std::io::Error {
    ended
        .recv_timeout(Timeout::Answer.duration())
        .expect("the reader's work ended once its engine left")
}

/// A listing, of as many entries as a test archive holds.
fn list() -> Request {
    Request::List {
        // More than any archive of these tests holds.
        entries: 1 << 20,
        named: None,
    }
}

/// A read of the entries chosen in `mode`, of an archive of `format`.
fn read(mode: Mode, format: Format) -> Request {
    Request::Read { mode, format }
}

/// `request` written on the engine's end.
fn sent(engine: &OwnedFd, request: &Request) {
    sendmsg(engine, &request.bytes(), &[], SendFlags::NOSIGNAL).expect("sent");
}

/// The next message.
fn next_message(engine: &OwnedFd) -> Vec<u8> {
    let mut buffer = vec![0; MAXIMUM_MESSAGE];
    let put = recv(engine, &mut buffer, RecvFlags::empty())
        .expect("an answer")
        .length;
    buffer.truncate(put);
    buffer
}

/// The answers up to the first that `last` is true of, that one with them.
fn until(engine: &OwnedFd, last: impl Fn(&Answer<'_>) -> bool) -> Taken {
    Taken::until(|| Some(next_message(engine)), last)
}

/// The answers up to the end of a listing.
fn answers_until_listed(engine: &OwnedFd) -> Taken {
    until(engine, |answer| matches!(answer, Answer::Listed { .. }))
}

/// The format a listing's answers said.
fn listed(answers: &[Answer]) -> Format {
    answers
        .iter()
        .find_map(|answer| match answer {
            Answer::Format(format) => Some(*format),
            _ => None,
        })
        .unwrap_or_else(|| panic!("no format in {answers:?}"))
}

/// Whether `answer` ends a read.
fn is_ending(answer: &Answer) -> bool {
    matches!(answer, Answer::Done | Answer::Failed(_))
}
