// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! `/proc/<pid>/net/unix` (`proc_net_unix(5)`, `net/unix/af_unix.c`,
//! `unix_seq_show`): the local sockets of a process's network namespace,
//! each by its inode, with the path it is bound to where it is bound to
//! one -- an abstract name written with a leading `@`.

use super::{Error, hexadecimal, leading, lines, number};

/// One local socket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Local {
    /// Its inode: the number its descriptor's link names it by.
    pub inode: u64,
    /// The path or abstract name it is bound to, made text lossily; none
    /// where it is bound to none.
    pub path: Option<String>,
}

/// Reads the file: a header line, then a socket a line,
/// `Num: RefCount Protocol Flags Type St Inode [Path]`.
///
/// # Errors
///
/// [`Error::Malformed`] where a socket's line is not one the kernel writes.
pub fn read(written: &[u8]) -> Result<Vec<Local>, Error> {
    lines(written)
        .skip(1)
        .map(|line| {
            socket(line).ok_or(Error::Malformed {
                file: "/proc/<pid>/net/unix",
                why: "a socket's line is not its counts and inode",
            })
        })
        .collect()
}

/// A socket's line.
fn socket(line: &[u8]) -> Option<Local> {
    let (parts, path) = leading(line, 7)?;
    let path = path.trim_ascii_end();
    if hexadecimal(parts[0].strip_suffix(b":")?).is_none()
        || parts[1..6].iter().any(|count| hexadecimal(count).is_none())
    {
        return None;
    }
    Some(Local {
        inode: number(parts[6])?,
        path: (!path.is_empty()).then(|| String::from_utf8_lossy(path).into_owned()),
    })
}

#[cfg(test)]
mod tests {
    use proptest::collection::vec;
    use proptest::prelude::{any, prop_assert_eq, proptest};

    use super::{Error, Local, read};

    const HEADER: &str = "Num       RefCount Protocol Flags    Type St Inode Path\n";

    #[test]
    fn bound_and_unbound_sockets_are_read() {
        let file = format!(
            "{HEADER}0000000000000000: 00000002 00000000 00010000 0001 01 23456 /run/user/1000/bus\n\
0000000000000000: 00000003 00000000 00000000 0001 03 7\n\
0000000000000000: 00000002 00000000 00010000 0001 01 8 @/tmp/.X11-unix/X0\n\
0000000000000000: 00000002 00000000 00010000 0001 01 9 /run/a\u{a0}\n"
        );
        assert_eq!(
            read(file.as_bytes()).expect("a file"),
            [
                Local {
                    inode: 23456,
                    path: Some("/run/user/1000/bus".to_owned()),
                },
                Local {
                    inode: 7,
                    path: None
                },
                Local {
                    inode: 8,
                    path: Some("@/tmp/.X11-unix/X0".to_owned()),
                },
                // A path's last character beyond ASCII is its own, white
                // space to Unicode or not: the reader takes off ASCII's
                // white space alone.
                Local {
                    inode: 9,
                    path: Some("/run/a\u{a0}".to_owned()),
                },
            ]
        );
    }

    #[test]
    fn a_line_the_kernel_would_not_write_is_refused() {
        for line in [
            "0000000000000000: 00000002 00000000 00010000 0001 01\n",
            "0000000000000000 00000002 00000000 00010000 0001 01 1\n",
            "zz: 00000002 00000000 00010000 0001 01 1\n",
            "0: 0000000x 00000000 00010000 0001 01 1\n",
            "0: 00000002 00000000 00010000 0001 01 x /a\n",
        ] {
            assert_eq!(
                read(format!("{HEADER}{line}").as_bytes()),
                Err(Error::Malformed {
                    file: "/proc/<pid>/net/unix",
                    why: "a socket's line is not its counts and inode",
                }),
                "{line}"
            );
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn a_path_written_is_read_back(
            inode in any::<u64>(),
            // Unicode's white space and a letter beyond ASCII beside the
            // kernel's blanks: the reader takes off ASCII's alone.
            path in "/[a-z0-9 ./\t\u{a0}\u{3000}\u{e9}]{0,30}",
        ) {
            let file = format!("{HEADER}0: 2 0 10000 1 1 {inode} {path}\n");
            let read = read(file.as_bytes()).expect("a file");
            prop_assert_eq!(read[0].inode, inode);
            prop_assert_eq!(read[0].path.as_deref(), Some(path.trim_ascii_end()));
        }

        #[test]
        fn any_local_socket_table_bytes_are_read_or_refused(bytes in vec(any::<u8>(), 0..256)) {
            let _ = read(&bytes);
        }
    }
}
