// SPDX-License-Identifier: MIT OR Apache-2.0

//! The reader's own tests, of its rule and of what each refusal says:
//! the crate's one module of tests, beside the root it reads.

use super::{Error, FIELD, InterfaceName};

/// The name `bytes` say, which the test expects to be one.
fn read(bytes: &[u8]) -> InterfaceName {
    InterfaceName::read(bytes)
        .unwrap_or_else(|error| panic!("{bytes:?}: {}", atomos_error::said(&error)))
}

/// Verifies: REQ-NET-868. Technique: boundary over the length, three
/// values at each end. Oracle: specification (netdevice(7)'s `IFNAMSIZ`,
/// systemd.link(5)'s `Name=`).
#[test]
fn a_name_has_one_to_fifteen_bytes() {
    assert_eq!(InterfaceName::read(b""), Err(Error::Empty));
    for length in [1, 2, 14, 15] {
        let name = vec![b'n'; length];
        assert_eq!(read(&name).as_bytes(), name);
    }
    for length in [16, 17] {
        assert_eq!(
            InterfaceName::read(&vec![b'n'; length]),
            Err(Error::Long { length })
        );
    }
    assert_eq!(InterfaceName::LONGEST, 15);
    assert_eq!(FIELD, 16);
}

/// Verifies: REQ-NET-868. Technique: partition over every byte, each
/// alone and between two letters. Oracle: specification (systemd.link(5):
/// 7-bit ASCII but control characters, `:`, `/` and `%`; the kernel's
/// white space).
#[test]
fn every_byte_but_printable_ascii_and_slash_colon_percent_is_refused_where_it_stands() {
    for byte in 0..=u8::MAX {
        let taken = (b'!'..=b'~').contains(&byte) && !b"/:%".contains(&byte);
        let between = [b'x', byte, b'y'];
        if taken {
            assert_eq!(read(&between).as_bytes(), between, "{byte:#04x}");
        } else {
            assert_eq!(
                InterfaceName::read(&between),
                Err(Error::Byte { byte, offset: 1 }),
                "{byte:#04x}"
            );
            assert_eq!(
                InterfaceName::read(&[byte]),
                Err(Error::Byte { byte, offset: 0 }),
                "{byte:#04x}"
            );
        }
    }
    // The first refused byte is the one named.
    assert_eq!(
        InterfaceName::read(b"a b/c"),
        Err(Error::Byte {
            byte: b' ',
            offset: 1
        })
    );
}

/// Verifies: REQ-NET-868. Technique: partition: the four words the kernel
/// reserves, and the names one byte or one letter's case from them.
/// Oracle: specification (systemd.link(5); the kernel, `tests/kernel.rs`).
#[test]
fn the_words_the_kernel_reserves_are_refused_and_their_neighbours_taken() {
    for word in [".", "..", "all", "default"] {
        assert_eq!(
            InterfaceName::read(word.as_bytes()),
            Err(Error::Reserved { word }),
            "{word}"
        );
    }
    for neighbour in [
        "...", ".a", "a.", "ALL", "All", "all0", "Default", "defaults",
    ] {
        assert_eq!(read(neighbour.as_bytes()).as_str(), neighbour);
    }
}

/// Verifies: REQ-NET-868. Technique: partition over the notations of a
/// number, each with its neighbours that are none. Oracle: specification
/// (systemd.link(5): no fully numeric name; udev's verdicts,
/// `tests/oracle.rs`).
#[test]
fn a_number_in_any_notation_of_an_index_is_refused_and_a_name_with_a_digit_taken() {
    for number in [
        "0",
        "7",
        "00",
        "007",
        "1234",
        "999999999999999",
        "+5",
        "-5",
        "+0",
        "0x1f",
        "0X1F",
        "0xffffffff",
        "-0x1",
        "0o7",
        "0O17",
        "0b1",
        "0B10",
    ] {
        assert_eq!(
            InterfaceName::read(number.as_bytes()),
            Err(Error::Number),
            "{number}"
        );
    }
    for name in [
        "+", "-", "0x", "0o", "0b", "0x1g", "0o8", "0b2", "1e3", "1.2", "1_000", "1x", "x1",
        "eth0", "+-1", "0xx1",
    ] {
        assert_eq!(read(name.as_bytes()).as_str(), name);
    }
}

/// Verifies: REQ-NET-868. Technique: partition over the kinds of names
/// the kernel and udev give cards. Oracle: specification (the kernel's
/// and udev's names, systemd.net-naming-scheme(7)).
#[test]
fn the_names_the_kernel_and_udev_give_are_taken_and_laid_into_the_field() {
    for name in [
        "lo",
        "eth0",
        "enp3s0f1",
        "wlp0s20f3",
        "wwan0",
        "veth4f2a91c",
        "eth0.100",
        "br-lan",
        "ip6_vti0",
        "enx0242ac110002",
    ] {
        let read = read(name.as_bytes());
        assert_eq!(read.to_string(), name);
        assert_eq!(name.parse(), Ok(read.clone()));
        let field = read.field();
        assert_eq!(&field[..name.len()], name.as_bytes());
        assert!(field[name.len()..].iter().all(|&byte| byte == 0), "{name}");
    }
    assert_eq!(InterfaceName::LOOPBACK, read(b"lo"));
    assert_eq!(
        &InterfaceName::LOOPBACK.field(),
        b"lo\0\0\0\0\0\0\0\0\0\0\0\0\0\0"
    );
}

/// Verifies: REQ-NET-868. Technique: partition over every refusal and
/// every class of byte. Oracle: specification (the reasons the crate's
/// documentation gives).
#[test]
fn each_refusal_says_what_refused_it_and_why() {
    for (bytes, said) in [
        (
            &b""[..],
            "an interface's name has one byte at least, and this has none",
        ),
        (
            &[b'a'; 17][..],
            "an interface's name has 15 bytes at most -- the kernel's field holds 16 with the \
             NUL that ends it -- and this has 17",
        ),
        (
            b"a/b",
            "`/` at offset 1 is in no interface's name: the kernel names a directory of each \
             interface after it, and a slash divides a path",
        ),
        (
            b"a:1",
            "`:` at offset 1 is in no interface's name: a colon divides an interface's name \
             from an IPv4 address's label (`lan0:1`)",
        ),
        (
            b"x%d",
            "`%` at offset 1 is in no interface's name: a percent sign divides an IPv6 \
             address from its interface (`fe80::1%lan0`), and the kernel reads `%d` in a name \
             as a number for it to choose",
        ),
        (
            b"lan 0",
            "` ` at offset 3 is in no interface's name: a name is one word, and white space \
             ends it",
        ),
        (
            b"lan\t0",
            "the byte 0x09 at offset 3 is in no interface's name: a name is printable, and a \
             control character is not",
        ),
        (
            b"lan\x7f",
            "the byte 0x7f at offset 3 is in no interface's name: a name is printable, and a \
             control character is not",
        ),
        (
            "l\u{e4}n".as_bytes(),
            "the byte 0xc3 at offset 1 is in no interface's name: a name is ASCII, the one \
             script every tool reads the same",
        ),
        (
            b".",
            "`.` is no interface's name: the kernel reserves it, as the directory of an \
             interface's own",
        ),
        (
            b"..",
            "`..` is no interface's name: the kernel reserves it, as the directory above an \
             interface's own",
        ),
        (
            b"all",
            "`all` is no interface's name: the kernel reserves it, as the settings of every \
             interface (`/proc/sys/net/ipv4/conf/all`)",
        ),
        (
            b"default",
            "`default` is no interface's name: the kernel reserves it, as the settings of each \
             interface made after (`/proc/sys/net/ipv4/conf/default`)",
        ),
        (
            b"42",
            "a number is no interface's name: a tool that takes an interface by its name or its \
             index would read it as an index",
        ),
    ] {
        let refusal = InterfaceName::read(bytes).expect_err("refused");
        assert_eq!(refusal.to_string(), said);
    }
}

/// Verifies: REQ-NET-868. Technique: partition: a constant of the
/// program's own, a name and none. Oracle: specification (the reader's
/// rule, judged alike).
#[test]
fn a_constant_is_judged_as_a_name_read_is() {
    const WIRE: InterfaceName = InterfaceName::new("wire");
    assert_eq!(WIRE, read(b"wire"));
    assert_eq!(WIRE.as_str(), "wire");
    // And made as the program runs, the same name.
    let made: fn(&'static str) -> InterfaceName = InterfaceName::new;
    assert_eq!(made("wire"), WIRE);
}

/// Verifies: REQ-NET-868. Technique: partition: a constant no name is,
/// made as the program runs. Oracle: specification (`new`'s panic, which
/// in a constant is the compiler's error).
#[test]
#[should_panic(expected = "an interface's name is one to fifteen bytes")]
fn a_constant_that_is_no_name_is_the_program_s_mistake() {
    let written: fn(&'static str) -> InterfaceName = InterfaceName::new;
    let _ = written("lan/0");
}
