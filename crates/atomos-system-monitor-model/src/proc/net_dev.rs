// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! `/proc/net/dev` (`proc_net_dev(5)`): each network interface's bytes
//! received and sent since it came up.

use super::{Error, fields, lines, number};

/// One interface's line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Interface {
    /// Its name: `eth0`, `wlp2s0`. The kernel refuses a name with a colon,
    /// a slash or white space in it (`dev_valid_name`).
    pub name: String,
    /// The bytes it received.
    pub received: u64,
    /// The bytes it sent.
    pub sent: u64,
}

/// Reads the file: its two lines of headings, which hold a `|`, passed
/// over, then one interface a line, in the order of their names.
///
/// # Errors
///
/// [`Error::Malformed`] where a line is not a name, a colon and sixteen
/// counts.
pub fn read(written: &[u8]) -> Result<Vec<Interface>, Error> {
    let malformed = || Error::Malformed {
        file: "/proc/net/dev",
        why: "a line is not an interface's name and its sixteen counts",
    };
    let mut interfaces = lines(written)
        .filter(|line| !line.contains(&b'|'))
        .map(|line| {
            let colon = line
                .iter()
                .position(|byte| *byte == b':')
                .ok_or_else(malformed)?;
            let name = fields(&line[..colon])
                .next()
                .filter(|name| name.len() == line[..colon].trim_ascii().len())
                .ok_or_else(malformed)?;
            let counts = fields(&line[colon + 1..])
                .map(number::<u64>)
                .collect::<Option<Vec<u64>>>()
                .filter(|counts| counts.len() == 16)
                .ok_or_else(malformed)?;
            Ok(Interface {
                name: String::from_utf8_lossy(name).into_owned(),
                received: counts[0],
                sent: counts[8],
            })
        })
        .collect::<Result<Vec<_>, Error>>()?;
    interfaces.sort_by(|one, other| one.name.cmp(&other.name));
    Ok(interfaces)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{prop_assert_eq, proptest};
    use proptest::sample::subsequence;
    use proptest::strategy::Strategy as _;

    use super::{Error, Interface, read};

    const HEADINGS: &str = "Inter-|   Receive                                                |  Transmit\n face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n";

    #[test]
    fn each_interface_s_bytes_are_read_in_the_order_of_names() {
        let written = format!(
            "{HEADINGS}  wlp2s0: 9000 10 0 0 0 0 0 0 7000 9 0 0 0 0 0 0\n    lo:1234567890 5 0 0 0 0 0 0 1234567890 5 0 0 0 0 0 0\n"
        );
        assert_eq!(
            read(written.as_bytes()).expect("a file"),
            [
                Interface {
                    name: "lo".to_owned(),
                    received: 1_234_567_890,
                    sent: 1_234_567_890,
                },
                Interface {
                    name: "wlp2s0".to_owned(),
                    received: 9000,
                    sent: 7000,
                },
            ]
        );
        assert_eq!(read(HEADINGS.as_bytes()).expect("a file"), []);
    }

    #[test]
    fn a_line_that_is_no_interface_s_is_refused() {
        for line in [
            "eth0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16",
            "eth0: 1 2 3",
            "eth0: x 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16",
            ": 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16",
            "eth 0: 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16",
        ] {
            assert_eq!(
                read(format!("{HEADINGS}{line}\n").as_bytes()),
                Err(Error::Malformed {
                    file: "/proc/net/dev",
                    why: "a line is not an interface's name and its sixteen counts",
                }),
                "{line}"
            );
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn the_order_is_the_names_whatever_the_file_s(
            names in subsequence(vec!["eth0", "lo", "wg0", "wlan0", "br0"], 0..=5).prop_shuffle(),
        ) {
            let lines = names
                .iter()
                .map(|name| format!("{name}: 1 0 0 0 0 0 0 0 2 0 0 0 0 0 0 0\n"))
                .collect::<Vec<String>>()
                .concat();
            let written = format!("{HEADINGS}{lines}");
            let mut sorted: Vec<String> = names.iter().map(|name| (*name).to_owned()).collect();
            sorted.sort();
            let read: Vec<String> = read(written.as_bytes()).expect("a file").into_iter().map(|interface| interface.name).collect();
            prop_assert_eq!(read, sorted);
        }
    }
}
