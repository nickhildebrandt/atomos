// SPDX-License-Identifier: MIT OR Apache-2.0

//! The codecs held to their references: RFC 3986's examples, and GLib
//! 2.84.4's `g_filename_to_uri` and `g_filename_from_uri` -- the functions
//! GIO names a local file by -- as they answered when run on Debian 13's
//! libglib2.0 2.84.4-3~deb13u5 (2026-12-25; the paths and URIs written
//! anew, atomos's own, again on 2026-12-31), each row their verdict.

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;

use atomos_uri::file::{self, Error, Host};
use atomos_uri::percent;

/// Verifies: REQ-FORMAT-246. Technique: partition, a path of each class
/// of byte RFC 3986 names -- unreserved, the subcomponent and the general
/// delimiters, the bytes it allows nowhere, controls and bytes beyond
/// ASCII, a name in Latin-1 and in UTF-8 -- each written as
/// `g_filename_to_uri` writes it. Oracle: reference, GLib 2.84.4's
/// `g_filename_to_uri`, each row's URI its answer, recorded on Debian 13
/// (the first eight rows on 2026-12-31, the rest on 2026-12-25).
#[test]
fn a_path_is_written_as_g_filename_to_uri_writes_it() {
    for (path, uri) in [
        (&b"/srv/data"[..], "file:///srv/data"),
        (b"/notes/caf\xe9", "file:///notes/caf%E9"),
        (b"/notes/caf\xc3\xa9", "file:///notes/caf%C3%A9"),
        (b"/a b#c%d", "file:///a%20b%23c%25d"),
        (
            b"/Report2026-final_v3.txt~",
            "file:///Report2026-final_v3.txt~",
        ),
        (b"/!$&'()*+,;=", "file:///!$&'()*+,%3B="),
        (b"/:@?#[]", "file:///:@%3F%23%5B%5D"),
        (
            b"/\"<>\\^`{|}\x7f",
            "file:///%22%3C%3E%5C%5E%60%7B%7C%7D%7F",
        ),
        (b"/a=b.txt", "file:///a=b.txt"),
        (b"/\x01\x1f", "file:///%01%1F"),
        (b"/\x80\xff", "file:///%80%FF"),
        (b"//x", "file:////x"),
        (b"/", "file:///"),
    ] {
        assert_eq!(
            file::write(Path::new(OsStr::from_bytes(path))).as_deref(),
            Ok(uri),
            "{path:?}"
        );
    }
    // g_filename_to_uri refuses a relative path, and an empty one.
    for relative in ["srv", "./srv", ""] {
        assert_eq!(
            file::write(Path::new(relative)),
            Err(file::NotAbsolute),
            "{relative:?}"
        );
    }
}

/// Verifies: REQ-FORMAT-248. Technique: partition, the forms GLib reads.
/// Oracle: reference, GLib 2.84.4's `g_filename_from_uri`.
#[test]
fn a_file_uri_is_read_as_g_filename_from_uri_reads_it() {
    for (uri, path, host) in [
        ("file:///srv", &b"/srv"[..], Host::Local),
        ("file:/srv", b"/srv", Host::Local),
        ("FILE:///srv", b"/srv", Host::Local),
        ("file://localhost/srv", b"/srv", Host::Local),
        ("file://LOCALHOST/srv", b"/srv", Host::Local),
        (
            "file://fileshare/srv",
            b"/srv",
            Host::Named("fileshare".to_owned()),
        ),
        ("file://a.b/x", b"/x", Host::Named("a.b".to_owned())),
        ("file:///a b", b"/a b", Host::Local),
        ("file:///a%20b", b"/a b", Host::Local),
        ("file:////x", b"//x", Host::Local),
        ("file:///%C3%A9", b"/\xc3\xa9", Host::Local),
        ("file:///%E5", b"/\xe5", Host::Local),
    ] {
        assert_eq!(
            file::read(uri).map(|read| (read.path.as_os_str().as_bytes().to_vec(), read.host)),
            Ok((path.to_vec(), host)),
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
        ("http://host/srv", Error::Scheme { offset: 0 }),
        ("filx:///srv", Error::Scheme { offset: 3 }),
        ("fil", Error::Scheme { offset: 3 }),
        ("file:", Error::Relative { offset: 5 }),
        ("file:srv", Error::Relative { offset: 5 }),
        ("file://", Error::Relative { offset: 7 }),
        ("file://fileshare", Error::Relative { offset: 16 }),
        ("file:///srv%2Fx", Error::Slash { offset: 11 }),
        ("file:///srv%2fx", Error::Slash { offset: 11 }),
        ("file:///srv%00x", Error::Zero { offset: 11 }),
        ("file:///srv%zz", Error::Escape { offset: 11 }),
        ("file:///srv%4", Error::Escape { offset: 11 }),
        ("file:///srv%", Error::Escape { offset: 11 }),
        ("file:///srv%+1", Error::Escape { offset: 11 }),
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
