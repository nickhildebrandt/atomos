// SPDX-License-Identifier: Apache-2.0

//! The descriptors a program has open, as memcheck lists them: its answer
//! to `v.info open_fds` through `vgdb` at each checkpoint of
//! [`super::Memcheck::retention`], and its log's list at the program's end
//! -- each descriptor with its number, its kind, what it is open on and
//! the stack that opened it, or memcheck's word that the program was given
//! it ([`INHERITED`]). One reader for both, so that every test of
//! atomos judges a program's descriptors one way.

use super::{Unread, frame, numeral, of_memcheck};

/// What memcheck says under a descriptor the program was given at its
/// start, in place of the stack that opened it.
pub const INHERITED: &str = "<inherited from parent>";

/// A descriptor memcheck lists open: its number, how memcheck names it,
/// and the stack that opened it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Descriptor {
    /// Its number in the program.
    pub number: u32,
    /// Its kind, as memcheck says it: `file descriptor`, `AF_UNIX socket`,
    /// `AF_INET socket`, `pf-16 socket`.
    pub kind: String,
    /// What it is open on, as memcheck says it -- a file's path, a
    /// socket's addresses --; empty where memcheck says nothing of it.
    pub on: String,
    /// The stack that opened it -- or received it from another process --
    /// innermost first: each frame's function and where it is, without its
    /// address; none for one inherited.
    pub frames: Vec<String>,
    /// Whether memcheck says the program was given it at its start,
    /// [`INHERITED`]: a descriptor its starter handed down, none of its
    /// own.
    pub inherited: bool,
}

/// Reads `text`, the descriptors memcheck lists open -- its answer to
/// `v.info open_fds` through `vgdb`, or its log's list at the program's
/// end --: a head, `FILE DESCRIPTORS: <open> open (<standard> std)
/// <when>.`, then an entry for each descriptor open past the standard three,
/// `Open <kind> <number>` and, where memcheck names what it is open on,
/// `: <what>`, the frames of the stack that opened it under it -- `at`
/// and then `by`, or [`INHERITED`] -- to an empty line. Through `vgdb`,
/// memcheck says an entry's first line without its mark, `==<pid>== `, and
/// every other with it; lines of no mark that begin no entry -- `vgdb`'s
/// own -- are passed over.
///
/// # Errors
///
/// [`Unread`]: an entry's or the head's line said otherwise, no head, or
/// another number of entries than the head says.
pub fn read(text: &str) -> Result<Vec<Descriptor>, Unread> {
    let mut listed: Vec<Descriptor> = Vec::new();
    let mut headed: Option<usize> = None;
    let mut entry: Option<Descriptor> = None;
    for (index, line) in text.lines().enumerate() {
        let entered = line.trim_end();
        let Some(said) =
            of_memcheck(line).or_else(|| entered.starts_with("Open ").then_some(entered))
        else {
            continue;
        };
        let number = index + 1;
        if let Some(open) = entry.as_mut() {
            if let Some(frame) = frame(said) {
                open.frames.push(frame);
                continue;
            }
            if said.trim_start() == INHERITED {
                open.inherited = true;
                continue;
            }
            listed.extend(entry.take());
        }
        if let Some(rest) = said.strip_prefix("Open ") {
            entry = Some(entry_line(rest).ok_or_else(|| Unread::Descriptor {
                line: number,
                text: line.to_owned(),
            })?);
        } else if let Some(rest) = said.strip_prefix("FILE DESCRIPTORS: ") {
            headed = Some(head(rest).ok_or_else(|| Unread::Head {
                line: number,
                text: line.to_owned(),
            })?);
        }
    }
    listed.extend(entry);
    let said = headed.ok_or(Unread::Headless)?;
    if said == listed.len() {
        Ok(listed)
    } else {
        Err(Unread::Miscounted {
            said,
            listed: listed.len(),
        })
    }
}

/// The descriptors a list's head says it lists, from what follows
/// `FILE DESCRIPTORS: `, `<open> open (<standard> std) <when>.`: those open
/// past the standard ones; `None` where it says it otherwise.
fn head(rest: &str) -> Option<usize> {
    let (open, rest) = rest.split_once(" open (")?;
    let (standard, when) = rest.split_once(" std)")?;
    if !(numeral(open) && numeral(standard) && when.ends_with('.')) {
        return None;
    }
    open.parse::<usize>()
        .ok()?
        .checked_sub(standard.parse().ok()?)
}

/// The descriptor an entry's first line begins, from what follows `Open `,
/// `<kind> <number>` and, where memcheck names what it is open on,
/// `: <what>`; `None` where it says it otherwise.
fn entry_line(rest: &str) -> Option<Descriptor> {
    let (head, on) = rest
        .split_once(": ")
        .unwrap_or((rest.strip_suffix(':').unwrap_or(rest), ""));
    let (kind, number) = head.rsplit_once(' ')?;
    if kind.trim().is_empty() || !numeral(number) {
        return None;
    }
    Some(Descriptor {
        number: number.parse().ok()?,
        kind: kind.to_owned(),
        on: on.to_owned(),
        frames: Vec::new(),
        inherited: false,
    })
}

#[cfg(test)]
mod tests {
    use super::{Descriptor, read};
    use crate::retained::Unread;

    /// The descriptors a program has open, as memcheck answers `v.info
    /// open_fds` through `vgdb` (measured on the build VMs, 2026-12-25): its
    /// head and every frame marked, each entry's first line not; a file,
    /// a socket of a named family, one of a family memcheck names by its
    /// number, and one the program was given at its start.
    const OPEN: &str = "\
==1578675== FILE DESCRIPTORS: 7 open (3 std) .
Open file descriptor 9: /memfd:atomos-compositor-retained (deleted)
==1578675==    at 0x49A3E8B: recvmsg (recvmsg.c:28)
==1578675==    by 0x2FF491: atomos_wayland::socket::received (socket.rs:80)
==1578675== 
Open AF_UNIX socket 8: /run/user/1000/wayland-1
==1578675==    at 0x49B0AF7: accept4 (accept4.c:31)
==1578675== 
Open pf-16 socket 7
==1578675==    at 0x49B1B2B: socket (syscall-template.S:120)
==1578675== 
Open file descriptor 3: /dev/null
==1578675==    <inherited from parent>
==1578675== 
==1578675== 
";

    #[test]
    fn a_list_of_open_descriptors_reads_as_its_entries_and_the_stacks_that_opened_them() {
        let listed = read(OPEN).expect("a list");
        assert_eq!(
            listed,
            [
                Descriptor {
                    number: 9,
                    kind: "file descriptor".to_owned(),
                    on: "/memfd:atomos-compositor-retained (deleted)".to_owned(),
                    frames: vec![
                        "recvmsg (recvmsg.c:28)".to_owned(),
                        "atomos_wayland::socket::received (socket.rs:80)".to_owned(),
                    ],
                    inherited: false,
                },
                Descriptor {
                    number: 8,
                    kind: "AF_UNIX socket".to_owned(),
                    on: "/run/user/1000/wayland-1".to_owned(),
                    frames: vec!["accept4 (accept4.c:31)".to_owned()],
                    inherited: false,
                },
                Descriptor {
                    number: 7,
                    kind: "pf-16 socket".to_owned(),
                    on: String::new(),
                    frames: vec!["socket (syscall-template.S:120)".to_owned()],
                    inherited: false,
                },
                Descriptor {
                    number: 3,
                    kind: "file descriptor".to_owned(),
                    on: "/dev/null".to_owned(),
                    frames: Vec::new(),
                    inherited: true,
                },
            ]
        );
        // The list as memcheck's log has it at the program's end, every
        // line marked, reads alike; and so does the answer with vgdb's own
        // lines around it.
        let logged: String = OPEN
            .lines()
            .map(|line| {
                let line = line.replace(" .", " at exit.");
                if line.starts_with("Open ") {
                    format!("==1578675== {line}\n")
                } else {
                    format!("{line}\n")
                }
            })
            .collect();
        assert_eq!(read(&logged), Ok(listed.clone()));
        let around = format!("sending command v.info open_fds to pid 1578675\n{OPEN}vgdb: done\n");
        assert_eq!(read(&around), Ok(listed));
    }

    #[test]
    fn an_entry_is_ended_by_the_next_or_by_the_text_and_one_of_nothing_named_is_kept() {
        // No empty line between: the next entry's first line ends the
        // stack. An entry whose kind ends in a colon names nothing; and one
        // the text ends in is kept.
        let text = "==7== FILE DESCRIPTORS: 5 open (3 std) at exit.\n\
Open file descriptor 4:\n\
==7==    at 0x1: open (open64.c:41)\n\
Open file descriptor 5: /dev/null\n\
==7==    at 0x1: dup (dup.c:30)";
        let listed = read(text).expect("a list");
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[0].on, "");
        assert_eq!(listed[0].frames, ["open (open64.c:41)"]);
        assert_eq!(listed[1].frames, ["dup (dup.c:30)"]);
        // Neither is said to be inherited: their stacks are memcheck's.
        assert!(!listed[0].inherited && !listed[1].inherited);
        // Frames before any entry, and the mark of the inherited outside
        // one, belong to nothing; an entry of no stack and no mark is not
        // inherited.
        let stray = "==7== FILE DESCRIPTORS: 3 open (3 std) .\n\
==7==    at 0x1: open (open64.c:41)\n\
==7==    <inherited from parent>\n";
        assert_eq!(read(stray), Ok(Vec::new()));
        let unmarked =
            "==7== FILE DESCRIPTORS: 4 open (3 std) .\nOpen file descriptor 3: /dev/null\n";
        assert!(!read(unmarked).expect("a list")[0].inherited);
    }

    #[test]
    fn a_list_said_otherwise_is_refused_with_its_place() {
        for broken in [
            "Open 5",
            "Open 5: /dev/null",
            "Open file descriptor five: /dev/null",
            "Open file descriptor -1: /dev/null",
            "Open file descriptor 99999999999: /dev/null",
            "Open  4: /dev/null",
        ] {
            let text = format!("==7== FILE DESCRIPTORS: 4 open (3 std) .\n{broken}\n");
            assert_eq!(
                read(&text),
                Err(Unread::Descriptor {
                    line: 2,
                    text: broken.to_owned()
                }),
                "{broken}"
            );
        }
        for broken in [
            "==7== FILE DESCRIPTORS: 6 open",
            "==7== FILE DESCRIPTORS: 6 open (3 std)",
            "==7== FILE DESCRIPTORS: 6 open (3) .",
            "==7== FILE DESCRIPTORS: 2 open (3 std) .",
            "==7== FILE DESCRIPTORS: six open (3 std) .",
            "==7== FILE DESCRIPTORS: 6 open (-3 std) .",
            "==7== FILE DESCRIPTORS: 99999999999999999999999 open (3 std) .",
            "==7== FILE DESCRIPTORS: 6 open (99999999999999999999999 std) .",
        ] {
            assert_eq!(
                read(broken),
                Err(Unread::Head {
                    line: 1,
                    text: broken.to_owned()
                }),
                "{broken}"
            );
        }
        // No head: an empty answer, a list without one, or the words of a
        // memcheck started without following descriptors.
        assert_eq!(read(""), Err(Unread::Headless));
        assert_eq!(
            read("Open file descriptor 5: /dev/null\n"),
            Err(Unread::Headless)
        );
        // A head that says more than is listed, or fewer.
        assert_eq!(
            read(&OPEN.replace("7 open", "8 open")),
            Err(Unread::Miscounted { said: 5, listed: 4 })
        );
        assert_eq!(
            read(&OPEN.replace("7 open", "6 open")),
            Err(Unread::Miscounted { said: 3, listed: 4 })
        );
    }
}
