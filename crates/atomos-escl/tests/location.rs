// SPDX-License-Identifier: Apache-2.0

//! A job's address from a scanner's `Location`: its path and query kept,
//! joined to the base's scheme, host and port, whatever host the scanner
//! named -- and refused where it is no path.

use atomos_escl::Malformed;
use atomos_escl::location::read;
use proptest::prelude::*;

const BASE: &str = "http://192.0.2.7:8080/eSCL";

#[test]
fn a_location_is_joined_to_the_base_whatever_host_it_names() {
    for (header, expected) in [
        ("/eSCL/ScanJobs/1", "http://192.0.2.7:8080/eSCL/ScanJobs/1"),
        (
            " /eSCL/ScanJobs/1/\t",
            "http://192.0.2.7:8080/eSCL/ScanJobs/1",
        ),
        (
            "http://localhost/eSCL/ScanJobs/7",
            "http://192.0.2.7:8080/eSCL/ScanJobs/7",
        ),
        (
            "https://[fe80::1]:443/eSCL/ScanJobs/a-b",
            "http://192.0.2.7:8080/eSCL/ScanJobs/a-b",
        ),
        (
            "//printer.local/ScanJobs/2?id=3#frag",
            "http://192.0.2.7:8080/ScanJobs/2?id=3",
        ),
        (
            "/eSCL//ScanJobs/4?",
            "http://192.0.2.7:8080/eSCL//ScanJobs/4",
        ),
        ("/", "http://192.0.2.7:8080/"),
        ("http://host:1/", "http://192.0.2.7:8080/"),
        ("x+y-z.1://host/a", "http://192.0.2.7:8080/a"),
        // Its dot segments removed, as RFC 3986 section 5.2 resolves it.
        (
            "/eSCL/./ScanJobs/../ScanJobs/5",
            "http://192.0.2.7:8080/eSCL/ScanJobs/5",
        ),
    ] {
        assert_eq!(
            read(BASE, header).as_deref().ok(),
            Some(expected),
            "{header:?}"
        );
    }
    assert_eq!(
        read("https://scanner.local", "/eSCL/ScanJobs/1")
            .ok()
            .as_deref(),
        Some("https://scanner.local/eSCL/ScanJobs/1")
    );
}

#[test]
fn what_is_no_path_is_refused() {
    for header in [
        "",
        "  ",
        "ScanJobs/1",
        "http://host",
        "http:/eSCL/1",
        "1http://host/a",
        "a b://host/x",
        "/eSCL/Scan Jobs/1",
        "/eSCL/\u{e9}",
        "/eSCL/\u{7f}",
        "/eSCL\r\n/1",
        "#/a",
    ] {
        assert!(
            matches!(read(BASE, header), Err(Malformed::Location)),
            "{header:?}"
        );
    }
    for base in ["ftp://host/eSCL", "http:///eSCL", "eSCL", ""] {
        assert!(matches!(read(base, "/a"), Err(Malformed::Base)), "{base:?}");
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn any_location_is_refused_or_on_the_bases_origin(header in any::<String>()) {
        if let Ok(location) = read(BASE, &header) {
            prop_assert!(location.starts_with("http://192.0.2.7:8080/"), "{}", location);
            prop_assert!(location.bytes().all(|byte| byte.is_ascii_graphic()), "{}", location);
        }
    }

    #[test]
    fn any_path_is_kept_as_it_is(path in "(/[A-Za-z0-9_~-][A-Za-z0-9._~-]{0,11}){1,5}") {
        prop_assert_eq!(read(BASE, &path).ok(), Some(format!("http://192.0.2.7:8080{path}")));
    }
}
