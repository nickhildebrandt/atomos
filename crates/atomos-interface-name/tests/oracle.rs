// SPDX-License-Identifier: MIT OR Apache-2.0

//! udev as Debian ships it, the oracle of the rule systemd.link(5)
//! publishes for an interface's name, asked as a black box (decision
//! 0077): a `.link` file whose `Name=` gives a dummy card each name of a
//! corpus, and the name `udevadm test-builtin net_setup_link` says it
//! would give the card (`ID_NET_NAME`). Where udev refuses a name, it
//! keeps the card's own. Each test runs itself again as root of a user,
//! mount and network namespace of its own, the pinned programs laid over
//! the machine's, its own `/run` and a `/sys` of its own network, so that
//! the card and the file are the test's alone.
//!
//! The reader refuses at least what udev refuses (CONTRIBUTING.md §5d
//! rule 17), one test per kind of udev's refusals: a byte, the length, a
//! reserved word and a number. A line feed and a carriage return are not
//! asked: they end the file's line, which then says another name.

use atomos_interface_name::InterfaceName;
use atomos_netlink::InfoKind;
use atomos_testkit::card;
use atomos_testkit::timeout::Timeout;

/// Set where a test runs inside its namespace.
const INSIDE: &str = "ATOMOS_INTERFACE_NAME_ORACLE_INSIDE";

/// The card udev is asked to name.
const PROBE: &str = "probe0";

/// Where udev reads the `.link` file that names the card: in `/run`, a
/// file system of the namespace's own, before every file of the machine's
/// by its name.
const LINK: &str = "/run/systemd/network/00-atomos-probe.link";

/// Runs `inside` as root of a user, mount and network namespace of its
/// own, the pinned programs laid over the machine's, `/run` and `/sys` the
/// namespace's: the test `name` runs itself again there.
fn namespaced(name: &str, inside: fn()) {
    if std::env::var_os(INSIDE).is_some() {
        inside();
        return;
    }
    let out = atomos_testkit::run::command("timeout")
        .arg(Timeout::Start.duration().as_secs().to_string())
        .args([
            "unshare",
            "--user",
            "--map-root-user",
            "--mount",
            "--net",
            "--pid",
            "--fork",
            "--kill-child",
            "--mount-proc",
            "sh",
            "-c",
        ])
        .arg(format!(
            "PATH=/usr/sbin:/usr/bin:/sbin:/bin; set -e; {}; mount -t tmpfs tmpfs /run; \
             mount -t sysfs sysfs /sys; mkdir -p /run/systemd/network; \
             exec \"$0\" --exact {name} --ignored --test-threads=1",
            atomos_testkit::oracle::laid_over()
        ))
        .arg(std::env::current_exe().expect("the test's own binary"))
        .env(INSIDE, "1")
        .output()
        .expect("timeout and unshare are installed");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "{said}");
    assert!(said.contains("1 passed"), "{said}");
}

/// Whether udev names the dummy card `name` when a `.link` file says so.
fn udev_names(name: &[u8]) -> bool {
    let mut file = b"[Match]\nOriginalName=probe0\n\n[Link]\nNamePolicy=\nName=".to_vec();
    file.extend(name);
    file.push(b'\n');
    std::fs::write(LINK, file)
        .unwrap_or_else(|error| panic!("{LINK}: {}", atomos_error::said(&error)));
    let out = atomos_testkit::run::command("udevadm")
        .args(["test-builtin", "net_setup_link"])
        .arg(format!("/sys/class/net/{PROBE}"))
        .output()
        .unwrap_or_else(|error| panic!("udevadm runs: {}", atomos_error::said(&error)));
    assert!(
        out.status.success(),
        "udevadm: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mut given = b"ID_NET_NAME=".to_vec();
    given.extend(name);
    let said = out
        .stdout
        .split(|&byte| byte == b'\n')
        .any(|line| line == given);
    let kept = out
        .stdout
        .split(|&byte| byte == b'\n')
        .any(|line| line == b"ID_NET_NAME=probe0");
    assert!(
        said != kept,
        "udevadm named the card neither so nor by its own: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    said
}

/// The names of `corpus` udev gives the card and the reader refuses: none
/// may it refuse and the reader take.
fn wider(corpus: &[Vec<u8>]) -> Vec<String> {
    card::made(PROBE, InfoKind::Dummy)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let mut wider = Vec::new();
    for name in corpus {
        let named = udev_names(name);
        let read = InterfaceName::read(name);
        assert!(
            named || read.is_err(),
            "udev refuses `{}`, which the reader takes",
            name.escape_ascii()
        );
        if named && read.is_err() {
            wider.push(String::from_utf8_lossy(name).into_owned());
        }
    }
    wider
}

/// Verifies: REQ-NET-870. Technique: partition over every byte between
/// two letters. Oracle: reference (udev's verdict).
#[test]
#[ignore = "an oracle: needs the pinned udevadm, and unshare, and the mechanism stage runs it"]
fn udev_refuses_no_byte_the_reader_takes() {
    namespaced("udev_refuses_no_byte_the_reader_takes", || {
        let corpus: Vec<Vec<u8>> = (1..=u8::MAX)
            .filter(|&byte| byte != b'\n' && byte != b'\r')
            .map(|byte| vec![b'x', byte, b'y'])
            .collect();
        assert_eq!(wider(&corpus), Vec::<String>::new());
    });
}

/// Verifies: REQ-NET-870. Technique: boundary over the length. Oracle:
/// reference (udev's verdict).
#[test]
#[ignore = "an oracle: needs the pinned udevadm, and unshare, and the mechanism stage runs it"]
fn udev_refuses_no_length_the_reader_takes() {
    namespaced("udev_refuses_no_length_the_reader_takes", || {
        let corpus: Vec<Vec<u8>> = (1..=17).map(|length| vec![b'n'; length]).collect();
        assert_eq!(wider(&corpus), Vec::<String>::new());
    });
}

/// Verifies: REQ-NET-870. Technique: partition: the reserved words and
/// their neighbours. Oracle: reference (udev's verdict).
#[test]
#[ignore = "an oracle: needs the pinned udevadm, and unshare, and the mechanism stage runs it"]
fn udev_refuses_no_word_the_reader_takes() {
    namespaced("udev_refuses_no_word_the_reader_takes", || {
        let corpus: Vec<Vec<u8>> = [
            ".", "..", "...", ".n", "n.", "all", "ALL", "all0", "default", "Default",
        ]
        .iter()
        .map(|word| word.as_bytes().to_vec())
        .collect();
        assert_eq!(wider(&corpus), Vec::<String>::new());
    });
}

/// Verifies: REQ-NET-870. Technique: partition over the notations of a
/// number and their neighbours. Oracle: reference (udev's verdict). The
/// reader refuses a number in every notation; udev takes four that no
/// index is: a negative number, nought signed, and one past an index's
/// range.
#[test]
#[ignore = "an oracle: needs the pinned udevadm, and unshare, and the mechanism stage runs it"]
fn udev_refuses_no_number_the_reader_takes_and_takes_four_it_refuses() {
    namespaced(
        "udev_refuses_no_number_the_reader_takes_and_takes_four_it_refuses",
        || {
            let corpus: Vec<Vec<u8>> = [
                "0",
                "00",
                "08",
                "007",
                "1234",
                "99999999999",
                "+5",
                "-5",
                "-0",
                "+0",
                "0x1f",
                "0X1",
                "0xffffffff",
                "0o7",
                "0b1",
                "0x",
                "0b",
                "0x1g",
                "1e3",
                "1_000",
                "1.2",
                "x1",
                "1x",
            ]
            .iter()
            .map(|number| number.as_bytes().to_vec())
            .collect();
            assert_eq!(wider(&corpus), ["-5", "-0", "+0", "0xffffffff"]);
        },
    );
}
