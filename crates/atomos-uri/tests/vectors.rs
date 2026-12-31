// SPDX-License-Identifier: Apache-2.0

//! The codecs held to their references: RFC 3986's examples, and GLib
//! 2.84.4's `g_filename_to_uri` and `g_filename_from_uri` -- the functions
//! GIO names a local file by -- as they answered when run on Debian 13's
//! libglib2.0 2.84.4-3~deb13u5 (the refusals 2026-12-25, the paths and
//! URIs read and written 2026-12-31), each row their verdict.

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;

use atomos_uri::file::{self, Error, Host};
use atomos_uri::percent;

/// Verifies: REQ-FORMAT-246. Technique: partition, one row for each class
/// of byte RFC 3986 section 2 tells apart and each shape of path, and one
/// for each kind of relative path. Oracle: reference, GLib 2.84.4's
/// `g_filename_to_uri`.
#[test]
fn a_path_is_written_as_g_filename_to_uri_writes_it() {
    for (bytes, uri) in [
        // The shapes of a path.
        (&b"/"[..], "file:///"),
        (b"//srv", "file:////srv"),
        (b"/home/", "file:///home/"),
        (b"/a/./../b", "file:///a/./../b"),
        // The classes of byte.
        (b"/AZaz09-._~", "file:///AZaz09-._~"),
        (b"/!$&'()*+,;=", "file:///!$&'()*+,%3B="),
        (b"/:?#[]@", "file:///:%3F%23%5B%5D@"),
        (b"/100%", "file:///100%25"),
        (b"/\"<>\\^`{|}", "file:///%22%3C%3E%5C%5E%60%7B%7C%7D"),
        (b"/a b", "file:///a%20b"),
        (b"/\x01\t\n\x1f", "file:///%01%09%0A%1F"),
        (b"/\x7f", "file:///%7F"),
        (b"/\xc3\xa9\xf0\x9f\x93\x81", "file:///%C3%A9%F0%9F%93%81"),
        (b"/\xff\x80\xc3", "file:///%FF%80%C3"),
    ] {
        let path = Path::new(OsStr::from_bytes(bytes));
        assert_eq!(file::write(path).as_deref(), Ok(uri), "{path:?}");
    }
    for bytes in [&b""[..], b"etc", b"./etc", b"~/etc"] {
        let path = Path::new(OsStr::from_bytes(bytes));
        assert_eq!(file::write(path), Err(file::NotAbsolute), "{path:?}");
    }
}

/// Verifies: REQ-FORMAT-248. Technique: partition, one row for each form
/// of scheme and host, each class of byte escaped and bare, and each shape
/// of path. Oracle: reference, GLib 2.84.4's `g_filename_from_uri`.
#[test]
fn a_file_uri_is_read_as_g_filename_from_uri_reads_it() {
    for (uri, host, path) in [
        // The scheme and the host.
        (
            "file://desk.example/srv/www",
            Host::Named("desk.example".to_owned()),
            &b"/srv/www"[..],
        ),
        ("file:/var/tmp", Host::Local, b"/var/tmp"),
        ("FiLe:///usr/lib", Host::Local, b"/usr/lib"),
        ("file:///boot/efi", Host::Local, b"/boot/efi"),
        // The shapes of a path.
        ("file:///", Host::Local, b"/"),
        ("file:/", Host::Local, b"/"),
        ("file:////srv", Host::Local, b"//srv"),
        ("file:///home/", Host::Local, b"/home/"),
        ("file:///a/./../b", Host::Local, b"/a/./../b"),
        ("file:///%2E%2e/b", Host::Local, b"/../b"),
        // Escapes, their digits in either case.
        ("file:///%7Bx%7d", Host::Local, b"/{x}"),
        ("file:///%41%7e%2d", Host::Local, b"/A~-"),
        ("file:///%21%3B%3d", Host::Local, b"/!;="),
        ("file:///%3A%3F%23%5B%5D%40", Host::Local, b"/:?#[]@"),
        ("file:///100%25", Host::Local, b"/100%"),
        ("file:///a%20b", Host::Local, b"/a b"),
        ("file:///%01%09%1F%7F", Host::Local, b"/\x01\t\x1f\x7f"),
        ("file:///%C3%A9%c3%a9", Host::Local, b"/\xc3\xa9\xc3\xa9"),
        ("file:///%FF%80%c3", Host::Local, b"/\xff\x80\xc3"),
        // Bytes left bare.
        ("file:///AZaz09-._~", Host::Local, b"/AZaz09-._~"),
        ("file:///!$&'()*+,;=", Host::Local, b"/!$&'()*+,;="),
        ("file:///:@[]", Host::Local, b"/:@[]"),
        ("file:///\"<>\\^`{|}", Host::Local, b"/\"<>\\^`{|}"),
        ("file:///a b", Host::Local, b"/a b"),
        ("file:///\t\x1f\x7f", Host::Local, b"/\t\x1f\x7f"),
        (
            "file:///\u{e9}\u{1f4c1}",
            Host::Local,
            b"/\xc3\xa9\xf0\x9f\x93\x81",
        ),
    ] {
        assert_eq!(
            file::read(uri)
                .as_ref()
                .map(|read| (&read.host, read.path.as_path())),
            Ok((&host, Path::new(OsStr::from_bytes(path)))),
            "{uri}"
        );
    }
}

/// Verifies: REQ-FORMAT-247. Technique: partition, one row for each
/// refusal of the reference tool. Oracle: reference, GLib 2.84.4's
/// `g_filename_from_uri`, which refuses every row.
#[test]
fn what_g_filename_from_uri_refuses_is_refused_at_its_byte() {
    for (uri, error) in [
        ("http://host/etc", Error::Scheme { offset: 0 }),
        ("filx:///etc", Error::Scheme { offset: 3 }),
        ("fil", Error::Scheme { offset: 3 }),
        ("file:", Error::Relative { offset: 5 }),
        ("file:etc", Error::Relative { offset: 5 }),
        ("file://", Error::Relative { offset: 7 }),
        ("file://otherhost", Error::Relative { offset: 16 }),
        ("file:///etc%2Fx", Error::Slash { offset: 11 }),
        ("file:///etc%2fx", Error::Slash { offset: 11 }),
        ("file:///etc%00x", Error::Zero { offset: 11 }),
        ("file:///etc%zz", Error::Escape { offset: 11 }),
        ("file:///etc%4", Error::Escape { offset: 11 }),
        ("file:///etc%", Error::Escape { offset: 11 }),
        ("file:///etc%+1", Error::Escape { offset: 11 }),
        ("file://ho st/x", Error::Host { offset: 7 }),
        ("file://host%61/x", Error::Host { offset: 7 }),
        ("file://host:80/x", Error::Host { offset: 7 }),
        ("file://user@host/x", Error::Host { offset: 7 }),
    ] {
        assert_eq!(file::read(uri), Err(error), "{uri}");
    }
}

/// Verifies: REQ-FORMAT-247, REQ-FORMAT-248. Technique: partition, what
/// RFC 8089 and RFC 3986 decide apart from GLib. Oracle: specification,
/// RFC 8089 section 2 and RFC 3986 section 3.2.2.
#[test]
fn a_query_a_fragment_and_a_zero_byte_are_refused_and_an_address_is_a_host() {
    // GLib drops a query and a fragment; neither is RFC 8089's.
    assert_eq!(
        file::read("file:///etc?x"),
        Err(Error::Delimiter { offset: 11 })
    );
    assert_eq!(
        file::read("file:///etc#x"),
        Err(Error::Delimiter { offset: 11 })
    );
    assert_eq!(
        file::read("file://h?/x"),
        Err(Error::Delimiter { offset: 8 })
    );
    assert_eq!(file::read("file:///a\0b"), Err(Error::Zero { offset: 9 }));
    // GLib holds a host to a DNS name; RFC 3986's host is an address too.
    for host in ["192.168.1.1", "a_b", "1a", "-a", "[::1]", "[2001:db8::7]"] {
        assert_eq!(
            file::read(&format!("file://{host}/x")).map(|uri| uri.host),
            Ok(Host::Named(host.to_owned())),
            "{host}"
        );
    }
    // Of the escapes, the first refused is the one said, a malformed one
    // or one that stands for a slash alike.
    assert_eq!(
        file::read("file:///%2F%zz"),
        Err(Error::Slash { offset: 8 })
    );
    assert_eq!(
        file::read("file:///%zz%2F"),
        Err(Error::Escape { offset: 8 })
    );
}

/// Verifies: REQ-FORMAT-248. Technique: partition, the host `localhost` in
/// lower, upper and mixed case. Oracle: specification, RFC 8089 section 2
/// and RFC 3986 section 3.2.2.
#[test]
fn localhost_in_any_case_names_this_machine() {
    // GLib hands a `localhost` host back as written; RFC 8089 names this
    // machine by it, in any case, as RFC 3986 compares a host's name.
    for (uri, path) in [
        ("file://localhost/run/user", &b"/run/user"[..]),
        ("file://LOCALHOST/opt", b"/opt"),
        ("file://LocalHost/srv", b"/srv"),
    ] {
        assert_eq!(
            file::read(uri)
                .as_ref()
                .map(|read| (&read.host, read.path.as_path())),
            Ok((&Host::Local, Path::new(OsStr::from_bytes(path)))),
            "{uri}"
        );
    }
}

/// Verifies: REQ-FORMAT-247. Technique: partition, each refusal. Oracle:
/// specification, the refusal's own words.
#[test]
fn each_refusal_says_what_and_where() {
    let said: Vec<String> = [
        Error::Scheme { offset: 4 },
        Error::Relative { offset: 5 },
        Error::Host { offset: 7 },
        Error::Delimiter { offset: 9 },
        Error::Escape { offset: 10 },
        Error::Slash { offset: 11 },
        Error::Zero { offset: 12 },
    ]
    .iter()
    .map(ToString::to_string)
    .collect();
    assert_eq!(
        said,
        [
            "a file URI begins with `file:`, and at byte 4 this one does not",
            "a file URI's path is absolute, and at byte 5 it is not",
            "the host at byte 7 is no host name or address",
            "a file URI has no query or fragment, and byte 9 begins one",
            "the `%` at byte 10 is not followed by two hexadecimal digits",
            "the escape at byte 11 is a slash, which only parts a path's segments",
            "byte 12 is a zero byte, escaped or not, which no path holds",
        ]
    );
}

/// Verifies: REQ-FORMAT-244, REQ-FORMAT-245. Technique: partition, RFC
/// 3986's own examples. Oracle: specification, RFC 3986 sections 2.1, 2.4
/// and 6.2.2.2.
#[test]
fn rfc_3986_s_examples_decode_and_encode_as_it_says() {
    // Section 2.1: "%20" is a space; section 6.2.2.2: "%7E" and "~" are
    // the same unreserved character, which a producer writes bare.
    assert_eq!(percent::read(b"%20"), Ok(b" ".to_vec()));
    assert_eq!(percent::read(b"%7Euser"), Ok(b"~user".to_vec()));
    assert_eq!(percent::write(b"~user", percent::UNRESERVED), "~user");
    // Section 2.4: a `%` in data is written "%25".
    assert_eq!(percent::write(b"100%", percent::UNRESERVED), "100%25");
    // Section 2.1: the hexadecimal digits are written in upper case.
    assert_eq!(percent::write(&[0xab], percent::UNRESERVED), "%AB");
}
