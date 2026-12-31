// SPDX-License-Identifier: Apache-2.0

//! A machine's hypervisor, asked over its machine protocol, QMP, on a socket
//! of the machine's own: the environment a test does things to (round 14,
//! W3) -- its power button and its reset button, the cables of its cards, a
//! disk whose writes fail (Q-499) -- and, on the virtual clock, how far its
//! clock is behind the host's (decision 0132).
//!
//! Not a QMP library: the few commands this needs, each written out, and an
//! answer read as a line that says `return` or `error`. Nothing here asserts.
//!
//! Each function is given the socket's address, as this process reaches it:
//! by its machine's directory's descriptor
//! ([`crate::directory::Directory::address`]), as its path may be longer than
//! a socket's address holds.

use std::io::{BufRead as _, BufReader, Write as _};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::machine::Node;

/// Why QEMU could not be asked, or did not do what it was asked.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The socket did not open in time.
    #[error("QMP at {}: {why}", socket.display())]
    Unconnected {
        /// The socket.
        socket: PathBuf,
        /// What the system said.
        why: std::io::Error,
    },
    /// The connection could not be set up or written to.
    #[error("QMP: {why}")]
    Unusable {
        /// What the system said.
        why: std::io::Error,
    },
    /// QEMU did not greet.
    #[error("QMP's greeting: {why}")]
    Ungreeted {
        /// What the system said.
        why: std::io::Error,
    },
    /// The answer to a command could not be read.
    #[error("QMP, answering {command}: {why}")]
    Unanswered {
        /// The command.
        command: String,
        /// What the system said.
        why: std::io::Error,
    },
    /// QEMU closed the connection before it answered.
    #[error("QMP closed before answering {command}")]
    Closed {
        /// The command.
        command: String,
    },
    /// QEMU refused the command.
    #[error("QMP refused {command}: {answer}")]
    Refused {
        /// The command.
        command: String,
        /// Its answer, on one line.
        answer: String,
    },
    /// An event waited for did not come: the time was over, or the
    /// connection could not be read.
    #[error("QMP, waiting for {event}: {why}")]
    Unheard {
        /// The event.
        event: String,
        /// What the system said: `WouldBlock` or `TimedOut` for the time
        /// over.
        why: std::io::Error,
    },
    /// QEMU closed the connection before the event came: the machine ended.
    #[error("QMP closed before {event} came")]
    Ended {
        /// The event.
        event: String,
    },
    /// A network, a device or an image that is no name QEMU takes as
    /// written, which would be read as more JSON.
    #[error("{name:?} is not a name QEMU takes")]
    Unnamed {
        /// What was given.
        name: String,
    },
    /// A share of failing writes that is none the failing disk makes:
    /// one in fewer than two, which is every write ([`Failing::Every`]) or
    /// none, or one in more than [`SHARE_LEAST`] allows.
    #[error(
        "one write in {one_in} is no share of a disk's writes; one in 2 to {} is",
        SHARE_LEAST
    )]
    Share {
        /// What was given.
        one_in: u16,
    },
    /// Failing places that are none the failing disk makes: no sector, more
    /// than [`SECTORS_MOST`], sectors no distance apart, or a last sector
    /// past [`SECTOR_LAST`].
    #[error(
        "{count} sectors {apart} apart from sector {first} are no failing places of a disk; \
         1 to {} sectors, 1 or more apart, the last at most sector {} are",
        SECTORS_MOST,
        SECTOR_LAST
    )]
    Sectors {
        /// The first sector given.
        first: u64,
        /// The distance given.
        apart: u64,
        /// How many were given.
        count: u16,
    },
}

/// Which writes of a disk fail, as a disk failing in its hardware fails
/// them: answered with an I/O error (`EIO`), what is read from it read as
/// it is. The failing disk is QEMU's `blkdebug`, put beneath the disk's
/// format, outside the machine: nothing in the machine injects anything
/// (the projectfailures study's report §4.2; Q-499).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failing {
    /// Every write.
    Every,
    /// About one write in every `n`, the others written: a disk whose
    /// medium takes some writes and not others. Spread over a cycle of
    /// [`SHARE_CYCLE`] writes by a fixed hash of each write's place in it,
    /// the same in every run: a write sent again after a
    /// fixed number of others meets a failing place a few times running at
    /// most, where a cycle of `n` would fail it every time it comes round
    /// (writefaultbound's first run: one in three by a cycle of three
    /// failed the same blocks a thousand times over).
    OneIn(u16),
    /// Every write that touches one of `count` sectors of 512 bytes,
    /// `apart` sectors from one another from `first` on; every other write
    /// taken: a disk whose medium has gone bad at fixed places. A block
    /// placed on such a place fails each time it is written there, and a
    /// disk whose bad places are not its labels' answers OpenZFS's probe
    /// of it, which writes only there (writefaultbound's fix round).
    Sectors {
        /// The first failing sector.
        first: u64,
        /// The sectors from one failing sector to the next, 1 or more.
        apart: u64,
        /// How many sectors fail, 1 to [`SECTORS_MOST`].
        count: u16,
    },
}

/// The most sectors [`Failing::Sectors`] fails: each is a rule of its own
/// that `blkdebug` holds against every write.
pub const SECTORS_MOST: u16 = 256;

/// The last sector [`Failing::Sectors`] fails: `blkdebug` takes a sector's
/// place in bytes as a signed 64-bit number.
pub const SECTOR_LAST: u64 = i64::MAX.unsigned_abs() / 512;

/// The writes [`Failing::OneIn`]'s places come round in: 251, a prime, so
/// that no number of writes between two of one block's but a multiple of
/// it brings the block back to its place.
pub const SHARE_CYCLE: u16 = 251;

/// The least share [`Failing::OneIn`] makes, one write in 16: 13 of
/// [`SHARE_CYCLE`]'s places fail, and every share up to it fails between
/// half and twice its places.
pub const SHARE_LEAST: u16 = 16;

/// Whether the write at `place` of [`SHARE_CYCLE`]'s -- 1 to 251 -- fails
/// where one in `one_in` does: where a 32-bit integer hash of the place
/// (Chris Wellons's `lowbias32`, two multiplications between three
/// shifts, which spread neighbouring places apart) is a multiple of
/// `one_in`.
fn fails_at(place: u16, one_in: u16) -> bool {
    let mut mixed = u32::from(place);
    mixed ^= mixed >> 16;
    mixed = mixed.wrapping_mul(0x7feb_352d);
    mixed ^= mixed >> 15;
    mixed = mixed.wrapping_mul(0x846c_a68b);
    mixed ^= mixed >> 16;
    one_in != 0 && mixed % u32::from(one_in) == 0
}

impl Failing {
    /// Its rules, as `blkdebug`'s options say them: every write's event
    /// (`pwritev`) arms the rule of the state the disk is in -- each of
    /// [`SHARE_CYCLE`]'s places a state, moved on by every write in turn.
    /// A rule armed stays armed until another is, so at a place that
    /// takes its write a rule that injects nothing is armed (an `errno` of
    /// 0, which `blkdebug` passes over), and at a failing one the error.
    /// Failing sectors are rules of no state, each armed by every write
    /// and failing those that touch its sector.
    fn rules(self) -> Result<String, Error> {
        const EIO: u8 = 5;
        let one_in = match self {
            Self::Every => {
                return Ok(format!(
                    r#""inject-error":[{{"event":"pwritev","iotype":"write","errno":{EIO}}}]"#
                ));
            }
            Self::OneIn(one_in) if !(2..=SHARE_LEAST).contains(&one_in) => {
                return Err(Error::Share { one_in });
            }
            Self::OneIn(one_in) => one_in,
            Self::Sectors {
                first,
                apart,
                count,
            } => {
                let last = u64::from(count.saturating_sub(1))
                    .checked_mul(apart)
                    .and_then(|span| first.checked_add(span));
                if apart == 0
                    || !(1..=SECTORS_MOST).contains(&count)
                    || last.is_none_or(|last| last > SECTOR_LAST)
                {
                    return Err(Error::Sectors {
                        first,
                        apart,
                        count,
                    });
                }
                let sectors: Vec<String> = (0..u64::from(count))
                    .map(|nth| {
                        format!(
                            r#"{{"event":"pwritev","iotype":"write","errno":{EIO},"sector":{}}}"#,
                            first + nth * apart
                        )
                    })
                    .collect();
                return Ok(format!(r#""inject-error":[{}]"#, sectors.join(",")));
            }
        };
        let places = 1..=SHARE_CYCLE;
        let moved: Vec<String> = places
            .clone()
            .map(|place| {
                format!(
                    r#"{{"event":"pwritev","state":{place},"new_state":{}}}"#,
                    place % SHARE_CYCLE + 1
                )
            })
            .collect();
        let armed: Vec<String> = places
            .map(|place| {
                format!(
                    r#"{{"event":"pwritev","state":{place},"iotype":"write","errno":{}}}"#,
                    if fails_at(place, one_in) { EIO } else { 0 }
                )
            })
            .collect();
        Ok(format!(
            r#""set-state":[{}],"inject-error":[{}]"#,
            moved.join(","),
            armed.join(",")
        ))
    }
}

/// What QMP is told to delete the `disk`th disk's failing disk.
fn deleted(disk: usize) -> String {
    format!(
        r#"{{"execute":"blockdev-del","arguments":{{"node-name":"{}"}}}}"#,
        Node::Failing.of(disk)
    )
}

/// What QMP is told to make the `disk`th disk's writes fail as `failing`
/// says, or, for none, to give the disk back as it was: the failing disk
/// added over the disk's file and put beneath its format in the file's
/// place -- the format's node opened again on it, which the block layer
/// does atomically --; and the file put back beneath the format, and the
/// failing disk deleted.
fn failing_told(disk: usize, failing: Option<Failing>) -> Result<Vec<String>, Error> {
    let format = Node::Format.of(disk);
    let file = Node::File.of(disk);
    let failed = Node::Failing.of(disk);
    let beneath = |child: &str| {
        format!(
            r#"{{"execute":"blockdev-reopen","arguments":{{"options":[{{"driver":"raw","node-name":"{format}","file":"{child}"}}]}}}}"#
        )
    };
    Ok(match failing {
        Some(failing) => vec![
            format!(
                r#"{{"execute":"blockdev-add","arguments":{{"driver":"blkdebug","node-name":"{failed}","image":"{file}",{}}}}}"#,
                failing.rules()?
            ),
            beneath(&failed),
        ],
        None => vec![beneath(&file), deleted(disk)],
    })
}

/// Make the writes of the machine's `disk`th disk -- in the order its
/// disks were given -- fail as `failing` says, at once, or, for none, end
/// them: the disk given back whole. Each write that failed stays unwritten.
/// A disk of the raw format whose writes are kept, as every member of a
/// pool is: QEMU refuses a qcow2 image, whose backing file the act would
/// have to name, and a disk whose writes are thrown away, whose nodes
/// nothing names. Where QEMU refuses to put the failing disk in place, it
/// is deleted again, so that the act can be asked anew.
///
/// # Errors
///
/// When QEMU cannot be asked, or refuses: a disk that is not there, or of
/// another kind; failing writes asked of a disk whose writes already fail,
/// or ended where none do -- the refusal said, or, where the failing disk
/// added could not be deleted again either, that. [`Error::Share`] for a
/// share that is none, and [`Error::Sectors`] for failing sectors that are
/// none, before QEMU is asked.
pub fn writes_failing(socket: &Path, disk: usize, failing: Option<Failing>) -> Result<(), Error> {
    let told = failing_told(disk, failing)?;
    let mut qmp = Qmp::connect(socket)?;
    for (step, command) in told.iter().enumerate() {
        if let Err(refused) = qmp.execute(command) {
            // The failing disk added (the first step) but not put in place.
            if failing.is_some() && step > 0 {
                qmp.execute(&deleted(disk))?;
            }
            return Err(refused);
        }
    }
    Ok(())
}

/// A connection to a machine's QMP socket, ready for commands: for those the
/// functions below do not write out, as the harness's screen and keys.
#[derive(Debug)]
pub struct Qmp {
    writer: UnixStream,
    reader: BufReader<UnixStream>,
    /// The events a command's answer was waited past, the newest
    /// [`PASSED_KEPT`], oldest first: for [`Qmp::awaited`] to find.
    passed: Vec<String>,
}

/// How many of the events a command's answer was waited past are kept: as
/// many as a few commands' events come to, so that a burst of others --
/// the real-time clock's, a device's children's -- leaves the one awaited.
const PASSED_KEPT: usize = 64;

impl Qmp {
    /// Connect, read the greeting and leave negotiation mode -- waiting for
    /// the socket while QEMU is still starting.
    ///
    /// # Errors
    ///
    /// [`Error`] when the socket does not open in time, or QEMU does not
    /// greet or negotiate.
    pub fn connect(socket: &Path) -> Result<Self, Error> {
        let deadline = Instant::now() + Duration::from_secs(10);
        let stream = loop {
            match UnixStream::connect(socket) {
                Ok(stream) => break stream,
                Err(error) if Instant::now() > deadline => {
                    return Err(Error::Unconnected {
                        socket: socket.to_owned(),
                        why: error,
                    });
                }
                #[expect(
                    clippy::disallowed_methods,
                    reason = "debt (ci/polls.tsv): a poll of QEMU's monitor socket while QEMU starts; the event would \
                              be none needed: a socket bound and listening, made here and handed \
                              to QEMU as its monitor's descriptor, is connected to at once"
                )]
                Err(_) => std::thread::sleep(Duration::from_millis(100)),
            }
        };
        Self::greeted(stream)
    }

    /// QMP over `stream`, connected: greeted, and its commands enabled.
    ///
    /// # Errors
    ///
    /// The connection cannot be set up, or QEMU does not greet.
    #[expect(
        clippy::disallowed_methods,
        reason = "atomos-qemu takes no crate of this project that reads a socket again; QMP is read by the standard library's read_line, which makes an interrupted read again (CONTRIBUTING.md §5d rule 38)"
    )]
    fn greeted(stream: UnixStream) -> Result<Self, Error> {
        let unusable = |why| Error::Unusable { why };
        stream
            .set_read_timeout(Some(Duration::from_secs(30)))
            .map_err(unusable)?;
        let writer = stream.try_clone().map_err(unusable)?;
        let mut qmp = Self {
            writer,
            reader: BufReader::new(stream),
            passed: Vec::new(),
        };
        let mut greeting = String::new();
        qmp.reader
            .read_line(&mut greeting)
            .map_err(|why| Error::Ungreeted { why })?;
        qmp.execute(r#"{"execute":"qmp_capabilities"}"#)?;
        Ok(qmp)
    }

    /// Send one command and wait for its answer, the events QEMU sends in
    /// between kept for [`Self::awaited`].
    ///
    /// # Errors
    ///
    /// [`Error`] when QEMU cannot be asked, refuses the command, or closes
    /// the connection before answering it.
    pub fn execute(&mut self, command: &str) -> Result<(), Error> {
        self.asked(command).map(drop)
    }

    /// Send one command and wait for its answer, as [`Self::execute`]
    /// does: the line that holds it, `{"return": ...}`, for what QEMU
    /// answers to be read -- the devices `query-pci` lists, say.
    ///
    /// # Errors
    ///
    /// As [`Self::execute`].
    pub fn asked(&mut self, command: &str) -> Result<String, Error> {
        // The line in one write: QEMU acts on a command at its last brace,
        // so a line's end written apart could meet a QEMU already ended by
        // it -- a `quit` said, and its write refused.
        self.writer
            .write_all(format!("{command}\n").as_bytes())
            .map_err(|why| Error::Unusable { why })?;
        loop {
            let mut line = String::new();
            let read = self
                .reader
                .read_line(&mut line)
                .map_err(|why| Error::Unanswered {
                    command: command.to_owned(),
                    why,
                })?;
            if read == 0 {
                return Err(Error::Closed {
                    command: command.to_owned(),
                });
            }
            if named(&line).is_some() {
                self.passed_over(&line);
            } else if line.contains("\"return\"") {
                return Ok(line.trim().to_owned());
            } else if line.contains("\"error\"") {
                return Err(Error::Refused {
                    command: command.to_owned(),
                    answer: line.trim().to_owned(),
                });
            }
        }
    }

    /// The event `line` kept, a command's answer waited past it: the
    /// oldest let go where [`PASSED_KEPT`] are kept.
    fn passed_over(&mut self, line: &str) {
        if self.passed.len() == PASSED_KEPT {
            self.passed.remove(0);
        }
        self.passed.push(line.trim().to_owned());
    }

    /// Tell QEMU to end, as `quit` does: what it wrote to its disks flushed
    /// and the process ended, rather than killed.
    ///
    /// QEMU answers, then ends the connection, and its end comes as a reset:
    /// it reads its monitor a byte at a time and acts on the command at its
    /// last brace, so it ends with the line's end still unread (measurement
    /// 0417, QEMU 10.0: 600 quits of 600 answered, then reset). So, to `quit`
    /// alone, the end of the connection is as good an answer as QEMU's own,
    /// whether it comes as an end or as a reset, and before the answer or
    /// after it; to any other command it is an error ([`Error::Closed`],
    /// [`Error::Unanswered`]). An end cannot tell a QEMU that took its leave
    /// from one that failed as it read the line: whether the process ended,
    /// and ended well, is its exit status's to say, which the owner of the
    /// process reads (atomos-testkit's `Machine::quit`).
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] when the command cannot be said -- QEMU ended
    /// before it was asked -- and [`Error::Refused`], or a read that fails
    /// otherwise, as [`Self::execute`].
    pub fn quit(mut self) -> Result<(), Error> {
        match self.asked(r#"{"execute":"quit"}"#) {
            Ok(_) | Err(Error::Closed { .. }) => Ok(()),
            Err(Error::Unanswered { why, .. })
                if why.kind() == std::io::ErrorKind::ConnectionReset =>
            {
                Ok(())
            }
            Err(error) => Err(error),
        }
    }
}

impl Qmp {
    /// Waits for the event `event` -- `SUSPEND`, `WAKEUP` -- for at most
    /// `within`, passing over the others QEMU sends before it: the line
    /// that says it. One QEMU sent while a command was answered on this
    /// connection is found first, the oldest of them, as kept
    /// (`PASSED_KEPT`); one sent before the connection is not, so a test
    /// connects before it does what the event follows.
    ///
    /// # Errors
    ///
    /// [`Error::Unheard`] when the time is over or the connection cannot be
    /// read, [`Error::Ended`] when QEMU closes it first.
    pub fn awaited(&mut self, event: &str, within: Duration) -> Result<String, Error> {
        self.heard(event, "", within)
    }

    /// [`Self::awaited`], of the event `event` whose line holds `holding`.
    #[expect(
        clippy::disallowed_methods,
        reason = "atomos-qemu takes no crate of this project that reads a socket again; QMP is read by the standard library's read_line, which makes an interrupted read again (CONTRIBUTING.md §5d rule 38)"
    )]
    fn heard(&mut self, event: &str, holding: &str, within: Duration) -> Result<String, Error> {
        let sought = |line: &str| named(line) == Some(event) && line.contains(holding);
        if let Some(at) = self.passed.iter().position(|line| sought(line)) {
            return Ok(self.passed.remove(at));
        }
        let deadline = Instant::now() + within;
        let unheard = |why| Error::Unheard {
            event: event.to_owned(),
            why,
        };
        let heard = loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break Err(unheard(std::io::ErrorKind::TimedOut.into()));
            }
            let mut line = String::new();
            let read = self
                .reader
                .get_ref()
                .set_read_timeout(Some(left))
                .and_then(|()| self.reader.read_line(&mut line));
            match read {
                Ok(0) => {
                    break Err(Error::Ended {
                        event: event.to_owned(),
                    });
                }
                Ok(_) if sought(&line) => break Ok(line.trim().to_owned()),
                Ok(_) => {}
                Err(why) => break Err(unheard(why)),
            }
        };
        // Commands are answered within the half minute again.
        let _ = self
            .reader
            .get_ref()
            .set_read_timeout(Some(Duration::from_secs(30)));
        heard
    }
}

/// `name` where it is a name QEMU takes -- letters, digits, `_` and `-`
/// --, so that nothing in it is read as more JSON.
fn taken(name: &str) -> Result<&str, Error> {
    if !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
    {
        Ok(name)
    } else {
        Err(Error::Unnamed {
            name: name.to_owned(),
        })
    }
}

impl Qmp {
    /// A USB stick plugged into the machine while it runs, as a person
    /// plugs one in: the raw image `image` made the block node `name`
    /// (`blockdev-add`, read and written through the host's page cache, as
    /// a file is) and a mass storage device of that name and serial number
    /// (`device_add usb-storage`, removable) on the machine's USB
    /// controller, `usb.0` -- the xHCI controller a machine with a USB port
    /// has. The guest's udev names its disk by the serial number:
    /// `/dev/disk/by-id/usb-QEMU_QEMU_HARDDISK_<name>-0:0`.
    ///
    /// # Errors
    ///
    /// [`Error::Unnamed`] where `name` is no name or `image` no path QEMU
    /// takes as written; else as [`Self::execute`].
    pub fn stick_plugged(&mut self, name: &str, image: &Path) -> Result<(), Error> {
        let name = taken(name)?;
        let image = image
            .to_str()
            .filter(|path| !path.contains(['"', '\\']) && !path.chars().any(char::is_control))
            .ok_or_else(|| Error::Unnamed {
                name: image.display().to_string(),
            })?;
        self.execute(&format!(
            r#"{{"execute":"blockdev-add","arguments":{{"driver":"raw","node-name":"{name}","file":{{"driver":"file","filename":"{image}"}}}}}}"#
        ))?;
        self.execute(&format!(
            r#"{{"execute":"device_add","arguments":{{"driver":"usb-storage","id":"{name}","bus":"usb.0","drive":"{name}","removable":true,"serial":"{name}"}}}}"#
        ))
    }

    /// The stick `name` pulled out, as a person pulls one: unplugged
    /// ([`Self::unplugged`]) within `within`, and its block node let go of
    /// (`blockdev-del`), so that QEMU has closed its image, which holds
    /// what the machine wrote to the stick before it went. The line of
    /// QEMU's `DEVICE_DELETED`.
    ///
    /// # Errors
    ///
    /// As [`Self::unplugged`] and [`Self::execute`].
    pub fn stick_pulled(&mut self, name: &str, within: Duration) -> Result<String, Error> {
        let deleted = self.unplugged(name, within)?;
        self.execute(&format!(
            r#"{{"execute":"blockdev-del","arguments":{{"node-name":"{name}"}}}}"#
        ))?;
        Ok(deleted)
    }

    /// The device `device` unplugged (`device_del`, answered as every
    /// command is), and QEMU's `DEVICE_DELETED` of it waited for, for at
    /// most `within` after the answer ([`Self::awaited`]): whether QEMU
    /// says the event before its answer -- as it does for a USB device,
    /// deleted at once -- or after it -- as for a card whose guest is asked
    /// to let it go first. The event's line.
    ///
    /// # Errors
    ///
    /// [`Error::Unnamed`] where `device` is no name; those of
    /// [`Self::execute`] -- [`Error::Refused`] where QEMU refuses -- and of
    /// [`Self::awaited`].
    pub fn unplugged(&mut self, device: &str, within: Duration) -> Result<String, Error> {
        let device = taken(device)?;
        self.execute(&format!(
            r#"{{"execute":"device_del","arguments":{{"id":"{device}"}}}}"#
        ))?;
        self.heard(
            "DEVICE_DELETED",
            &format!(r#""device": "{device}""#),
            within,
        )
    }
}

/// The name of the event a line of QMP says -- `{"timestamp": {...},
/// "event": "SUSPEND"}` -- or none for an answer, a greeting or anything
/// else.
#[must_use]
pub fn named(line: &str) -> Option<&str> {
    let (_, after) = line.split_once("\"event\"")?;
    let after = after.trim_start().strip_prefix(':')?.trim_start();
    let (name, _) = after.strip_prefix('"')?.split_once('"')?;
    Some(name)
}

/// Press the machine's power button: ACPI's, which a guest shuts down
/// cleanly on -- its filesystems committed and unmounted.
///
/// # Errors
///
/// When QEMU cannot be asked.
pub fn power_button(socket: &Path) -> Result<(), Error> {
    Qmp::connect(socket)?.execute(r#"{"execute":"system_powerdown"}"#)
}

/// Press the machine's reset button: it starts again at once, nothing shut
/// down and nothing committed -- a machine that lost its power for a moment.
///
/// # Errors
///
/// When QEMU cannot be asked.
pub fn reset(socket: &Path) -> Result<(), Error> {
    Qmp::connect(socket)?.execute(r#"{"execute":"system_reset"}"#)
}

/// Stop the machine where it is, or let it run on from there: stopped, its
/// processors and its clock stand still and its cards answer nothing -- to
/// the machines beside it, a machine gone -- and run on, it carries on as
/// though no time had passed.
///
/// # Errors
///
/// When QEMU cannot be asked.
pub fn paused(socket: &Path, paused: bool) -> Result<(), Error> {
    let command = if paused { "stop" } else { "cont" };
    Qmp::connect(socket)?.execute(&format!(r#"{{"execute":"{command}"}}"#))
}

/// What a reboot the guest asks for does: start it again in place, or -- as
/// for a machine started with `-no-reboot` -- end QEMU. In place for a
/// reboot a test asks for, and back to ending it after, so that a machine
/// that reboots when nobody asked it to still ends its test.
///
/// # Errors
///
/// When QEMU cannot be asked.
pub fn reboots_in_place(socket: &Path, in_place: bool) -> Result<(), Error> {
    let action = if in_place { "reset" } else { "shutdown" };
    Qmp::connect(socket)?.execute(&format!(
        r#"{{"execute":"set-action","arguments":{{"reboot":"{action}"}}}}"#
    ))
}

/// Plug the cable of the card on QEMU's network `netdev` in, or pull it out:
/// the machine sees its link come and go, as a real card's does.
///
/// # Errors
///
/// When QEMU cannot be asked, or has no such network -- or `netdev` is not a
/// name, which nothing in it is then read as more JSON for.
pub fn cable(socket: &Path, netdev: &str, plugged: bool) -> Result<(), Error> {
    let netdev = taken(netdev)?;
    Qmp::connect(socket)?.execute(&format!(
        r#"{{"execute":"set_link","arguments":{{"name":"{netdev}","up":{plugged}}}}}"#
    ))
}

/// How far the machine's clock is behind its host's, in milliseconds --
/// negative where it is ahead: QEMU's own account of a machine on its
/// virtual clock (`x-query-jit`, its line `Host - Guest clock`), whose time
/// leaps to its next timer whenever it idles and runs at its instructions'
/// pace while it works (measurement 0120). None where QEMU keeps no such
/// account: a machine whose processors are emulated on the host's clock.
///
/// QEMU walks every block of code it translated to answer, about 40 ms for
/// a machine that has run a while, its other work held meanwhile: asked
/// when a time is wanted, never in a loop of its own. Asked over `stream`,
/// connected to its socket by the caller -- one connection, which QEMU's
/// monitor serves one at a time.
///
/// # Errors
///
/// When QEMU cannot be asked, or refuses: a machine on KVM, which
/// translates no code and keeps the host's clock.
pub fn behind(stream: UnixStream) -> Result<Option<i64>, Error> {
    Qmp::greeted(stream)?
        .asked(r#"{"execute":"x-query-jit"}"#)
        .map(|answer| behind_in(&answer))
}

/// The milliseconds `x-query-jit`'s `answer` says the machine's clock is
/// behind the host's: the number after `Host - Guest clock`, before `ms`.
fn behind_in(answer: &str) -> Option<i64> {
    let (_, after) = answer.split_once("Host - Guest clock")?;
    let (number, _) = after.trim_start().split_once(" ms")?;
    number.parse().ok()
}

/// A hypervisor played on `listener` for a test of a module that asks QMP
/// ([`crate::timekeeping`]): each of `answers` given to a connection of its
/// own, the only one, after QMP's greeting and the negotiation answered.
#[cfg(test)]
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
pub(crate) fn played(
    listener: std::os::unix::net::UnixListener,
    answers: &[&'static str],
) -> std::thread::JoinHandle<()> {
    use std::io::{BufRead as _, BufReader, Write as _};

    let answers = answers.to_vec();
    std::thread::spawn(move || {
        for answer in answers {
            let (stream, _) = listener.accept().expect("connected");
            let mut writer = stream.try_clone().expect("cloned");
            let mut reader = BufReader::new(stream);
            writer
                .write_all(b"{\"QMP\": {\"version\": {}}}\n")
                .expect("greeted");
            for said in ["{\"return\": {}}", answer] {
                let mut line = String::new();
                reader.read_line(&mut line).expect("heard");
                writer
                    .write_all(format!("{said}\n").as_bytes())
                    .expect("said");
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead as _, BufReader, Read as _, Write as _};
    use std::net::Shutdown;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::time::Duration;

    use super::{
        Error, Failing, Qmp, SECTOR_LAST, SECTORS_MOST, SHARE_CYCLE, SHARE_LEAST, behind,
        behind_in, cable, failing_told, fails_at, named, paused, reset, taken, writes_failing,
    };

    /// QEMU's side, played ([`negotiated`]), and then, for each of
    /// `answers`, a line read and the answer said -- its lines, events among
    /// them, or nothing --; after the last, the connection shut down where
    /// `ends`, else read until the test's side has gone. The lines it read
    /// after the negotiation.
    fn qemu_saying(
        answers: &'static [&'static str],
        ends: bool,
    ) -> (
        atomos_testkit::shallow::Directory,
        std::path::PathBuf,
        std::thread::JoinHandle<Vec<String>>,
    ) {
        let directory =
            atomos_testkit::shallow::directory("qemu-qmp").expect("a directory of the test's own");
        let socket = directory.path().join("qmp.sock");
        let listener = UnixListener::bind(&socket).expect("bound");
        let qemu = std::thread::spawn(move || {
            let (mut writer, mut reader) = negotiated(&listener);
            let mut heard = Vec::new();
            for answer in answers {
                let mut line = String::new();
                reader.read_line(&mut line).expect("heard");
                heard.push(line);
                writer.write_all(answer.as_bytes()).expect("said");
            }
            if ends {
                writer.shutdown(Shutdown::Both).expect("ended");
            } else {
                // What the test's side said beyond, until it has gone.
                let mut rest = String::new();
                reader
                    .read_to_string(&mut rest)
                    .expect("read until the test's side has gone");
                heard.extend(rest.split_inclusive('\n').map(str::to_owned));
            }
            heard
        });
        (directory, socket, qemu)
    }

    /// QEMU's `DEVICE_DELETED` of the device `stick`, as QEMU 10 says it.
    const DELETED: &str = "{\"timestamp\": {\"seconds\": 1, \"microseconds\": 2}, \"event\": \"DEVICE_DELETED\", \"data\": {\"device\": \"stick\", \"path\": \"/machine/peripheral/stick\"}}";

    /// Verifies: a USB stick plugged in as a removable mass storage device
    /// on the machine's USB controller, its image a block node of its own
    /// name, and pulled out with its deletion heard and its node let go of
    /// (the TEST area's rows are owed, roadmap M0.129; roadmap M19.41's QMP
    /// hot-plug). Technique: scenario. Oracle: specification -- QEMU's QMP
    /// reference: each command as QEMU takes it, and the event's line.
    #[test]
    fn a_stick_is_plugged_in_as_mass_storage_and_pulled_out_with_its_image_let_go_of() {
        let (_directory, socket, qemu) = qemu_saying(
            &[
                "{\"return\": {}}\n",
                "{\"return\": {}}\n",
                // A USB device is deleted at once: its event before the
                // answer.
                "{\"timestamp\": {\"seconds\": 1, \"microseconds\": 1}, \"event\": \"DEVICE_DELETED\", \"data\": {\"path\": \"/machine/peripheral/stick/stick.0/legacy[0]\"}}\n{\"timestamp\": {\"seconds\": 1, \"microseconds\": 2}, \"event\": \"DEVICE_DELETED\", \"data\": {\"device\": \"stick\", \"path\": \"/machine/peripheral/stick\"}}\n{\"return\": {}}\n",
                "{\"return\": {}}\n",
            ],
            false,
        );
        let mut qmp = Qmp::connect(&socket).expect("greeted and negotiated");
        qmp.stick_plugged("stick", std::path::Path::new("/var/tmp/run/stick.raw"))
            .expect("plugged in");
        assert_eq!(
            qmp.stick_pulled("stick", Duration::from_secs(30))
                .expect("pulled out"),
            DELETED
        );
        drop(qmp);
        assert_eq!(
            qemu.join().expect("QEMU's side"),
            [
                "{\"execute\":\"blockdev-add\",\"arguments\":{\"driver\":\"raw\",\"node-name\":\"stick\",\"file\":{\"driver\":\"file\",\"filename\":\"/var/tmp/run/stick.raw\"}}}\n",
                "{\"execute\":\"device_add\",\"arguments\":{\"driver\":\"usb-storage\",\"id\":\"stick\",\"bus\":\"usb.0\",\"drive\":\"stick\",\"removable\":true,\"serial\":\"stick\"}}\n",
                "{\"execute\":\"device_del\",\"arguments\":{\"id\":\"stick\"}}\n",
                "{\"execute\":\"blockdev-del\",\"arguments\":{\"node-name\":\"stick\"}}\n",
            ]
        );
    }

    /// Verifies: a device's deletion heard whether QEMU says it before its
    /// answer or after, another device's passed over, and each way it can
    /// fail said (the TEST area's rows are owed, roadmap M0.129).
    /// Technique: partition, fault-injection. Oracle: specification.
    #[test]
    fn a_device_s_deletion_is_heard_before_or_after_its_answer_or_its_failure_said() {
        let deleted = |answers: &'static [&'static str], ends: bool, within: Duration| {
            let (_directory, socket, qemu) = qemu_saying(answers, ends);
            let mut qmp = Qmp::connect(&socket).expect("greeted and negotiated");
            let heard = qmp.unplugged("stick", within);
            drop(qmp);
            let said = qemu.join().expect("QEMU's side");
            assert_eq!(
                said.first().map(String::as_str),
                Some("{\"execute\":\"device_del\",\"arguments\":{\"id\":\"stick\"}}\n")
            );
            heard.map_err(|error| atomos_error::said(&error))
        };
        let patience = Duration::from_secs(30);
        // After its answer, another device's deletion passed over.
        assert_eq!(
            deleted(
                &[concat!(
                    "{\"return\": {}}\n",
                    "{\"event\": \"DEVICE_DELETED\", \"data\": {\"device\": \"card\", \"path\": \"/machine/peripheral/card\"}}\n",
                    "{\"timestamp\": {\"seconds\": 1, \"microseconds\": 2}, \"event\": \"DEVICE_DELETED\", \"data\": {\"device\": \"stick\", \"path\": \"/machine/peripheral/stick\"}}\n",
                )],
                false,
                patience
            ),
            Ok(DELETED.to_owned())
        );
        assert_eq!(
            deleted(
                &["{\"error\": {\"class\": \"DeviceNotFound\"}}\n"],
                false,
                patience
            ),
            Err(
                "QMP refused {\"execute\":\"device_del\",\"arguments\":{\"id\":\"stick\"}}: {\"error\": {\"class\": \"DeviceNotFound\"}}"
                    .to_owned()
            )
        );
        // Answered, and no event in time.
        let short = Duration::from_millis(200);
        let why = deleted(&["{\"return\": {}}\n"], false, short).expect_err("unheard");
        assert!(
            why.starts_with("QMP, waiting for DEVICE_DELETED: "),
            "{why}"
        );
        // QEMU ended after its answer, and before it.
        assert_eq!(
            deleted(&["{\"return\": {}}\n"], true, patience),
            Err("QMP closed before DEVICE_DELETED came".to_owned())
        );
        assert_eq!(
            deleted(&[""], true, patience),
            Err(
                "QMP closed before answering {\"execute\":\"device_del\",\"arguments\":{\"id\":\"stick\"}}"
                    .to_owned()
            )
        );
        // No time after the answer: the deletion said before it found, kept;
        // none said, unheard.
        assert_eq!(
            deleted(
                &[concat!(
                    "{\"timestamp\": {\"seconds\": 1, \"microseconds\": 2}, \"event\": \"DEVICE_DELETED\", \"data\": {\"device\": \"stick\", \"path\": \"/machine/peripheral/stick\"}}\n",
                    "{\"return\": {}}\n",
                )],
                false,
                Duration::ZERO
            ),
            Ok(DELETED.to_owned())
        );
        let why = deleted(&["{\"return\": {}}\n"], false, Duration::ZERO).expect_err("unheard");
        assert!(
            why.starts_with("QMP, waiting for DEVICE_DELETED: ") && why.contains("timed out"),
            "{why}"
        );
    }

    /// Verifies: an event QEMU says while a command is answered kept for a
    /// wait after the answer, the newest 64, the oldest let go (the TEST
    /// area's rows are owed, roadmap M0.129). Technique: boundary-value.
    /// Oracle: specification.
    #[test]
    fn an_event_said_while_a_command_was_answered_is_awaited_after_it() {
        let short = Duration::from_millis(200);
        let patience = Duration::from_secs(30);
        let answer = (0..70)
            .map(|n| format!("{{\"event\": \"E{n}\", \"data\": {{}}}}\n"))
            .chain(["{\"return\": {}}\n".to_owned()])
            .collect::<Vec<String>>()
            .concat();
        let answers: &'static [&'static str] = Box::leak(Box::new([&*answer.leak()]));
        let (_directory, socket, qemu) = qemu_saying(answers, false);
        let mut qmp = Qmp::connect(&socket).expect("greeted and negotiated");
        let stopped = qmp.execute(r#"{"execute":"stop"}"#);
        assert!(stopped.is_ok(), "{stopped:?}");
        // The newest and the oldest kept, found at once; one before them let go.
        for event in ["E69", "E6"] {
            assert_eq!(
                qmp.awaited(event, patience).ok(),
                Some(format!("{{\"event\": \"{event}\", \"data\": {{}}}}"))
            );
        }
        let gone = qmp.awaited("E5", short).expect_err("let go");
        let said = atomos_error::said(&gone);
        assert!(
            matches!(&gone, Error::Unheard { event, .. } if event == "E5"),
            "{said}"
        );
        drop(qmp);
        assert_eq!(
            qemu.join().expect("QEMU's side"),
            ["{\"execute\":\"stop\"}\n"]
        );
    }

    /// Verifies: a device's deletion that never comes said once its time
    /// is up, however many other events QEMU says meanwhile, and a command
    /// QEMU has gone before said unsaid (the TEST area's rows are owed,
    /// roadmap M0.129). Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_deletion_unheard_among_endless_events_or_unsaid_to_a_gone_qemu_is_said() {
        let short = Duration::from_millis(200);
        let patience = Duration::from_secs(30);
        // Other events without end, the deletion never among them: unheard
        // once the time is up, however many lines are still to be read --
        // the time over found between two reads, or a last read's.
        let directory =
            atomos_testkit::shallow::directory("qemu-qmp").expect("a directory of the test's own");
        let socket = directory.path().join("qmp.sock");
        let listener = UnixListener::bind(&socket).expect("bound");
        let qemu = std::thread::spawn(move || {
            let (mut writer, mut reader) = negotiated(&listener);
            let mut command = String::new();
            reader.read_line(&mut command).expect("heard");
            let mut said = writer.write_all(b"{\"return\": {}}\n");
            // Until the test's side has gone.
            while said.is_ok() {
                said =
                    writer.write_all(b"{\"event\": \"RTC_CHANGE\", \"data\": {\"offset\": 0}}\n");
            }
            command
        });
        let mut qmp = Qmp::connect(&socket).expect("greeted and negotiated");
        let unheard = qmp.unplugged("stick", short).expect_err("unheard");
        let said = atomos_error::said(&unheard);
        assert!(
            matches!(
                &unheard,
                Error::Unheard { event, why }
                    if event == "DEVICE_DELETED"
                        && matches!(why.kind(), std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock)
            ),
            "{said}"
        );
        drop(qmp);
        assert_eq!(
            qemu.join().expect("QEMU's side"),
            "{\"execute\":\"device_del\",\"arguments\":{\"id\":\"stick\"}}\n"
        );
        // QEMU gone before the command: the command never said, and so said.
        let (_gone, socket, qemu) = qemu_saying(&[], true);
        let mut qmp = Qmp::connect(&socket).expect("greeted and negotiated");
        assert_eq!(qemu.join().expect("QEMU's side"), Vec::<String>::new());
        let unsaid = qmp.unplugged("stick", patience).expect_err("unsaid");
        let said = atomos_error::said(&unsaid);
        assert!(
            matches!(&unsaid, Error::Unusable { why } if why.kind() == std::io::ErrorKind::BrokenPipe),
            "{said}"
        );
    }

    /// Verifies: a stick's or a device's name, and a stick's image, that
    /// would be read as more JSON refused before anything is said to QEMU
    /// (the TEST area's rows are owed, roadmap M0.129). Technique:
    /// partition. Oracle: specification.
    #[test]
    fn a_stick_is_a_name_and_its_image_a_plain_path_or_nothing_is_said() {
        let (_directory, socket, qemu) = qemu_saying(&[], false);
        let mut qmp = Qmp::connect(&socket).expect("greeted and negotiated");
        let image = std::path::Path::new("/var/tmp/stick.raw");
        for refused in ["", "stick\"", "stick,id:x", "a stick"] {
            assert_eq!(
                qmp.stick_plugged(refused, image)
                    .map_err(|error| error.to_string()),
                Err(format!("{refused:?} is not a name QEMU takes"))
            );
            assert_eq!(
                qmp.unplugged(refused, Duration::from_secs(30))
                    .map_err(|error| error.to_string()),
                Err(format!("{refused:?} is not a name QEMU takes"))
            );
        }
        for refused in [
            "/var/tmp/a\"b.raw",
            "/var/tmp/a\\b.raw",
            "/var/tmp/a\nb.raw",
        ] {
            assert_eq!(
                qmp.stick_plugged("stick", std::path::Path::new(refused))
                    .map_err(|error| error.to_string()),
                Err(format!("{refused:?} is not a name QEMU takes"))
            );
        }
        // QEMU's own names: letters, digits, `_` and `-`.
        assert_eq!(
            taken("atomos-test-headset_2").map_err(|error| error.to_string()),
            Ok("atomos-test-headset_2")
        );
        drop(qmp);
        assert_eq!(qemu.join().expect("QEMU's side"), Vec::<String>::new());
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn how_far_a_machine_s_clock_is_behind_is_read_from_qemu_s_account_of_it() {
        // QEMU 10's answer, as a JSON line: its text's lines escaped.
        let answer = r#"{"return": {"human-readable-text": "Accelerator settings:\nprecise single-step: no\nTranslation buffer state:\ngen code size       73207955/1073736704\n\nHost - Guest clock  -841385 ms\n"}}"#;
        assert_eq!(behind_in(answer), Some(-841_385));
        assert_eq!(
            behind_in(r#"{"return": {"human-readable-text": "Host - Guest clock  37 ms\n"}}"#),
            Some(37)
        );
        // No account: emulated on the host's clock, or a text that says
        // something else where the number is.
        assert_eq!(
            behind_in(r#"{"return": {"human-readable-text": "Translation buffer state:\n"}}"#),
            None
        );
        assert_eq!(behind_in("Host - Guest clock  soon ms"), None);
        assert_eq!(behind_in("Host - Guest clock  12"), None);
        // Asked of QEMU, played: greeted, negotiated, and answered.
        let directory =
            atomos_testkit::shallow::directory("qemu-qmp").expect("a directory of the test's own");
        let socket = directory.path().join("qmp.sock");
        let listener = UnixListener::bind(&socket).expect("bound");
        let qemu = std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("connected");
            let mut writer = stream.try_clone().expect("cloned");
            let mut reader = BufReader::new(stream);
            writer
                .write_all(b"{\"QMP\": {\"version\": {}}}\n")
                .expect("greeted");
            let mut heard = Vec::new();
            for said in ["{\"return\": {}}\n", &format!("{answer}\n")] {
                let mut line = String::new();
                reader.read_line(&mut line).expect("heard");
                heard.push(line);
                writer.write_all(said.as_bytes()).expect("said");
            }
            heard
        });
        let stream = std::os::unix::net::UnixStream::connect(&socket).expect("connected");
        assert_eq!(behind(stream).expect("asked"), Some(-841_385));
        assert_eq!(
            qemu.join().expect("QEMU's side").last().map(String::as_str),
            Some("{\"execute\":\"x-query-jit\"}\n")
        );
    }

    /// Verifies: a command answered past the events before its answer,
    /// refused, or never said to a QEMU that has ended (the TEST area's rows
    /// are owed, roadmap M0.129; measurement 0417). Technique: scenario,
    /// fault-injection. Oracle: specification.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn a_command_is_answered_past_the_events_between_or_refused_or_never_said_to_an_ended_qemu() {
        // QEMU's side, played: its greeting, the negotiation answered, then
        // an event before an answer, a refusal, and the connection ended.
        let directory =
            atomos_testkit::shallow::directory("qemu-qmp").expect("a directory of the test's own");
        let socket = directory.path().join("qmp.sock");
        let listener = UnixListener::bind(&socket).expect("bound");
        let qemu = std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("connected");
            let mut writer = stream.try_clone().expect("cloned");
            let mut reader = BufReader::new(stream);
            writer
                .write_all(b"{\"QMP\": {\"version\": {}}}\n")
                .expect("greeted");
            let mut heard = Vec::new();
            for answer in [
                "{\"return\": {}}\n",
                "{\"event\": \"RESUME\"}\n{\"return\": {\"status\": \"running\"}}\n",
                "{\"error\": {\"class\": \"CommandNotFound\"}}\n",
            ] {
                let mut line = String::new();
                reader.read_line(&mut line).expect("heard");
                heard.push(line);
                writer.write_all(answer.as_bytes()).expect("said");
            }
            // Its end said by shutting the connection down, which ends it
            // at once: a close ends it only when the socket's last holder
            // lets go, and another may hold it a moment longer -- a process
            // reading this one's `/proc/<pid>/fd`, which holds each file it
            // reads there for the read -- so that a line said meanwhile is
            // taken, and then reset unread (measurement 0417).
            let held = writer.try_clone().expect("held elsewhere");
            writer.shutdown(Shutdown::Both).expect("ended");
            (heard, held)
        });
        let mut qmp = Qmp::connect(&socket).expect("greeted and negotiated");
        assert_eq!(
            qmp.asked(r#"{"execute":"query-status"}"#)
                .expect("answered"),
            r#"{"return": {"status": "running"}}"#
        );
        let refused = qmp
            .execute(r#"{"execute":"nothing"}"#)
            .expect_err("refused");
        assert_eq!(
            refused.to_string(),
            r#"QMP refused {"execute":"nothing"}: {"error": {"class": "CommandNotFound"}}"#
        );
        let (heard, held) = qemu.join().expect("QEMU's side");
        assert_eq!(
            heard,
            [
                "{\"execute\":\"qmp_capabilities\"}\n",
                "{\"execute\":\"query-status\"}\n",
                "{\"execute\":\"nothing\"}\n",
            ]
        );
        // Its socket still held: what is asked now is never said, and
        // nothing came to it.
        let gone = qmp
            .execute(r#"{"execute":"query-status"}"#)
            .expect_err("gone");
        assert!(matches!(gone, Error::Unusable { .. }), "{gone:?}");
        assert_eq!(atomos_error::said(&gone), "QMP: Broken pipe (os error 32)");
        assert_eq!((&held).read(&mut [0; 1]).expect("read"), 0);
    }

    /// How QEMU's side, played, ends once it has answered the negotiation:
    /// by shutting the connection down, which ends it at once whoever else
    /// holds its socket, or by its close where the close is the point.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Ending {
        /// At once, before anything more is said to it.
        Before,
        /// Once it has said these lines unasked -- events -- at once.
        Saying(&'static str),
        /// Not at all: it says these lines unasked and waits until the test's
        /// side has gone.
        Waiting(&'static str),
        /// Once it has read the next line and answered it.
        Answered,
        /// Once it has read the next line and refused it.
        Refused,
        /// Once it has read the next line, which it leaves unanswered.
        Unanswered,
        /// Once it has read the next line and answered with bytes that are
        /// no UTF-8, which no line of QMP is read from.
        Undecodable,
        /// Once the next line has come, of which it read the first byte: its
        /// socket closed on the rest, which resets the connection, as QEMU's
        /// own does after `quit`.
        Unread,
    }

    /// QEMU's side, played: its first connection accepted, its greeting
    /// said and the negotiation answered: its two ends, to say and to read
    /// the next line. What [`qemu_ending`] and [`qemu_saying`] play first.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn negotiated(listener: &UnixListener) -> (UnixStream, BufReader<UnixStream>) {
        let (stream, _) = listener.accept().expect("connected");
        let mut writer = stream.try_clone().expect("cloned");
        let mut reader = BufReader::new(stream);
        writer
            .write_all(b"{\"QMP\": {\"version\": {}}}\n")
            .expect("greeted");
        let mut negotiation = String::new();
        reader.read_line(&mut negotiation).expect("negotiated");
        writer.write_all(b"{\"return\": {}}\n").expect("answered");
        (writer, reader)
    }

    /// QEMU's side, played ([`negotiated`]), and its end as `ending` says:
    /// what it read of the next line, joined.
    fn qemu_ending(
        ending: Ending,
    ) -> (
        atomos_testkit::shallow::Directory,
        std::path::PathBuf,
        std::thread::JoinHandle<String>,
    ) {
        let directory =
            atomos_testkit::shallow::directory("qemu-qmp").expect("a directory of the test's own");
        let socket = directory.path().join("qmp.sock");
        let listener = UnixListener::bind(&socket).expect("bound");
        let qemu = std::thread::spawn(move || {
            let (mut writer, mut reader) = negotiated(&listener);
            let mut heard = String::new();
            let answer = match ending {
                Ending::Before => None,
                Ending::Saying(said) => Some(said.as_bytes()),
                Ending::Waiting(said) => {
                    writer.write_all(said.as_bytes()).expect("said");
                    // Until the test's side has gone.
                    let _ = reader.read_line(&mut heard);
                    return heard;
                }
                Ending::Unread => {
                    // Read past the buffer, which holds nothing: one byte.
                    let mut first = [0; 1];
                    let read = reader.get_mut().read(&mut first).expect("its first byte");
                    heard.push_str(std::str::from_utf8(&first[..read]).expect("ASCII"));
                    return heard;
                }
                Ending::Answered => Some(&b"{\"return\": {}}\n"[..]),
                Ending::Refused => Some(&b"{\"error\": {\"class\": \"GenericError\"}}\n"[..]),
                Ending::Unanswered => Some(&b""[..]),
                Ending::Undecodable => Some(&b"{\"return\": \"\xff\"}\n"[..]),
            };
            if !matches!(ending, Ending::Before | Ending::Saying(_)) {
                reader.read_line(&mut heard).expect("heard");
            }
            writer.write_all(answer.unwrap_or_default()).expect("said");
            writer.shutdown(Shutdown::Both).expect("ended");
            heard
        });
        (directory, socket, qemu)
    }

    /// Verifies: QEMU's leave after `quit` is its answer or its end, read as
    /// an end or a reset, and no other command's (the TEST area's rows are
    /// owed, roadmap M0.129; measurement 0417, QEMU 10.0's own end after
    /// `quit`: answered, then reset). Technique: partition, fault-injection.
    /// Oracle: specification.
    #[test]
    fn qemu_s_end_answers_a_quit_and_no_other_command() {
        let quit = "{\"execute\":\"quit\"}\n";
        // Answered, ended unanswered, and ended with the line half read: each
        // is QEMU's leave taken.
        for (ending, heard) in [
            (Ending::Answered, quit),
            (Ending::Unanswered, quit),
            (Ending::Unread, "{"),
        ] {
            let (_directory, socket, qemu) = qemu_ending(ending);
            let qmp = Qmp::connect(&socket).expect("greeted and negotiated");
            qmp.quit()
                .unwrap_or_else(|why| panic!("{ending:?}: {}", atomos_error::said(&why)));
            assert_eq!(qemu.join().expect("QEMU's side"), heard, "{ending:?}");
        }
        // Refused, it stays refused; and QEMU gone before it is said, it is
        // never said.
        let (_directory, socket, qemu) = qemu_ending(Ending::Refused);
        let refused = Qmp::connect(&socket)
            .expect("greeted and negotiated")
            .quit()
            .expect_err("refused");
        assert_eq!(
            atomos_error::said(&refused),
            r#"QMP refused {"execute":"quit"}: {"error": {"class": "GenericError"}}"#
        );
        assert_eq!(qemu.join().expect("QEMU's side"), quit);
        let (_directory, socket, qemu) = qemu_ending(Ending::Before);
        let qmp = Qmp::connect(&socket).expect("greeted and negotiated");
        assert_eq!(qemu.join().expect("QEMU's side"), "");
        let unsaid = qmp.quit().expect_err("never said");
        assert_eq!(
            atomos_error::said(&unsaid),
            "QMP: Broken pipe (os error 32)"
        );
        // Its answer unreadable: no leave taken.
        let (_directory, socket, qemu) = qemu_ending(Ending::Undecodable);
        let unread = Qmp::connect(&socket)
            .expect("greeted and negotiated")
            .quit()
            .expect_err("unreadable");
        assert_eq!(
            atomos_error::said(&unread),
            r#"QMP, answering {"execute":"quit"}: stream did not contain valid UTF-8"#
        );
        assert_eq!(qemu.join().expect("QEMU's side"), quit);
        // Any other command: the same two ends are errors, each said.
        let status = r#"{"execute":"query-status"}"#;
        for (ending, said) in [
            (
                Ending::Unanswered,
                format!("QMP closed before answering {status}"),
            ),
            (
                Ending::Unread,
                format!("QMP, answering {status}: Connection reset by peer (os error 104)"),
            ),
        ] {
            let (_directory, socket, qemu) = qemu_ending(ending);
            let mut qmp = Qmp::connect(&socket).expect("greeted and negotiated");
            let lost = qmp.execute(status).expect_err("lost");
            assert_eq!(atomos_error::said(&lost), said, "{ending:?}");
            qemu.join().expect("QEMU's side");
        }
    }

    #[test]
    fn an_event_is_named_by_its_line_and_nothing_else_is_an_event() {
        for (line, name) in [
            (
                r#"{"timestamp": {"seconds": 1, "microseconds": 2}, "event": "SUSPEND"}"#,
                Some("SUSPEND"),
            ),
            (r#"{"event":"WAKEUP","timestamp":{}}"#, Some("WAKEUP")),
            (r#"{"event" :  "RESUME"}"#, Some("RESUME")),
            (r#"{"return": {"status": "suspended"}}"#, None),
            (r#"{"QMP": {"version": {}}}"#, None),
            (r#"{"event": 7}"#, None),
            (r#"{"event" "SUSPEND"}"#, None),
            (r#"{"event": "SUSPEND"#, None),
            ("", None),
        ] {
            assert_eq!(named(line), name, "{line}");
        }
    }

    #[test]
    fn a_suspend_and_a_wakeup_are_heard_in_turn_past_the_other_events() {
        let (_directory, socket, qemu) = qemu_ending(Ending::Saying(
            "{\"event\": \"RESUME\"}\n\
             {\"timestamp\": {}, \"event\": \"SUSPEND\"}\n\
             {\"timestamp\": {}, \"event\": \"WAKEUP\"}\n",
        ));
        let mut qmp = Qmp::connect(&socket).expect("greeted and negotiated");
        let within = Duration::from_secs(30);
        assert_eq!(
            qmp.awaited("SUSPEND", within).expect("suspended"),
            r#"{"timestamp": {}, "event": "SUSPEND"}"#
        );
        assert!(qmp.awaited("WAKEUP", within).is_ok());
        // QEMU gone before the next: the machine ended.
        let ended = qmp.awaited("SUSPEND", within).expect_err("ended");
        assert_eq!(ended.to_string(), "QMP closed before SUSPEND came");
        qemu.join().expect("QEMU's side");
    }

    #[test]
    fn an_event_that_does_not_come_in_time_is_said_unheard() {
        let (_directory, socket, qemu) = qemu_ending(Ending::Waiting("{\"event\": \"RESUME\"}\n"));
        let mut qmp = Qmp::connect(&socket).expect("greeted and negotiated");
        let unheard = qmp
            .awaited("WAKEUP", Duration::from_millis(200))
            .expect_err("not in time");
        assert!(matches!(unheard, Error::Unheard { .. }), "{unheard:?}");
        let said = atomos_error::said(&unheard);
        assert!(said.starts_with("QMP, waiting for WAKEUP: "), "{said}");
        // No time at all: said so before anything is read.
        let none = qmp.awaited("WAKEUP", Duration::ZERO).expect_err("no time");
        assert_eq!(none.to_string(), "QMP, waiting for WAKEUP: timed out");
        drop(qmp);
        qemu.join().expect("QEMU's side");
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn a_machine_is_stopped_where_it_is_and_run_on_from_there() {
        // QEMU's side, played: greeted, negotiated, and each command
        // answered, on a connection of its own.
        let directory =
            atomos_testkit::shallow::directory("qemu-qmp").expect("a directory of the test's own");
        let socket = directory.path().join("qmp.sock");
        let listener = UnixListener::bind(&socket).expect("bound");
        let qemu = std::thread::spawn(move || {
            let mut heard = Vec::new();
            for _ in 0..2 {
                let (stream, _) = listener.accept().expect("connected");
                let mut writer = stream.try_clone().expect("cloned");
                let mut reader = BufReader::new(stream);
                writer
                    .write_all(b"{\"QMP\": {\"version\": {}}}\n")
                    .expect("greeted");
                for _ in 0..2 {
                    let mut line = String::new();
                    reader.read_line(&mut line).expect("heard");
                    heard.push(line);
                    writer.write_all(b"{\"return\": {}}\n").expect("said");
                }
            }
            heard
        });
        paused(&socket, true).expect("stopped");
        paused(&socket, false).expect("run on");
        let heard = qemu.join().expect("QEMU's side");
        assert_eq!(
            heard,
            [
                "{\"execute\":\"qmp_capabilities\"}\n",
                "{\"execute\":\"stop\"}\n",
                "{\"execute\":\"qmp_capabilities\"}\n",
                "{\"execute\":\"cont\"}\n",
            ]
        );
    }

    #[test]
    fn a_socket_that_never_opens_is_said_by_its_path() {
        // Waited for as a QEMU that is starting is, and given up on when the
        // ten seconds are over.
        let nowhere = std::path::Path::new("/nonexistent/qmp.sock");
        let why = reset(nowhere).expect_err("no QEMU there").to_string();
        assert!(why.starts_with("QMP at /nonexistent/qmp.sock: "), "{why}");
    }

    /// Verifies: Q-499 -- a disk's writes fail from outside the machine,
    /// every one or about one in `n`, and the disk is given back whole.
    /// Technique: partition (every write, a share, the end; a share that
    /// is none). Oracle: specification: QEMU 10.0's `blkdebug` and
    /// `blockdev-reopen`, whose rules were measured to fail exactly these
    /// writes (writefaultbound's report: every write failed, reads
    /// answered; the writes of failing places failed, in turn, with a rule
    /// of `errno` 0 armed between; writes answered once given back).
    #[test]
    fn a_disk_s_writes_fail_every_one_or_one_in_n_and_end_with_the_disk_whole() {
        let reopened = |child: &str| {
            format!(
                r#"{{"execute":"blockdev-reopen","arguments":{{"options":[{{"driver":"raw","node-name":"disk2-format","file":"{child}"}}]}}}}"#
            )
        };
        assert_eq!(
            failing_told(2, Some(Failing::Every)).expect("told"),
            [
                r#"{"execute":"blockdev-add","arguments":{"driver":"blkdebug","node-name":"disk2-failing","image":"disk2-file","inject-error":[{"event":"pwritev","iotype":"write","errno":5}]}}"#.to_owned(),
                reopened("disk2-failing"),
            ]
        );
        // A share: each place moved on to the next, the last to the first,
        // and each place's rule its own, an error where it fails.
        let told = failing_told(2, Some(Failing::OneIn(3))).expect("told");
        let added = told.first().expect("the failing disk added");
        assert!(
            added.starts_with(
                r#"{"execute":"blockdev-add","arguments":{"driver":"blkdebug","node-name":"disk2-failing","image":"disk2-file","set-state":[{"event":"pwritev","state":1,"new_state":2},"#
            ),
            "{added}"
        );
        for place in 1..=SHARE_CYCLE {
            let moved = format!(
                r#"{{"event":"pwritev","state":{place},"new_state":{}}}"#,
                if place == SHARE_CYCLE { 1 } else { place + 1 }
            );
            let armed = format!(
                r#"{{"event":"pwritev","state":{place},"iotype":"write","errno":{}}}"#,
                if fails_at(place, 3) { 5 } else { 0 }
            );
            assert!(added.contains(&moved) && added.contains(&armed), "{place}");
        }
        assert_eq!(told.get(1), Some(&reopened("disk2-failing")));
        assert_eq!(
            failing_told(2, None).expect("told"),
            [
                reopened("disk2-file"),
                r#"{"execute":"blockdev-del","arguments":{"node-name":"disk2-failing"}}"#
                    .to_owned(),
            ]
        );
        // One in two to one in 16 are shares; one in one or none, and one
        // in 17, are none the cycle makes, refused before QEMU is asked.
        assert!(failing_told(0, Some(Failing::OneIn(2))).is_ok());
        assert!(failing_told(0, Some(Failing::OneIn(SHARE_LEAST))).is_ok());
        let nowhere = std::path::Path::new("/nonexistent/qmp.sock");
        for one_in in [0, 1, SHARE_LEAST + 1] {
            assert_eq!(
                writes_failing(nowhere, 0, Some(Failing::OneIn(one_in)))
                    .map_err(|error| error.to_string()),
                Err(format!(
                    "one write in {one_in} is no share of a disk's writes; one in 2 to 16 is"
                ))
            );
        }
    }

    /// Verifies: Q-499 -- a disk's writes fail where they touch its bad
    /// sectors, each a rule of its own, and failing places that are none
    /// are refused before QEMU is asked. Technique: boundary (one sector,
    /// the most, the last sector there is; none, one more than the most,
    /// no distance, a span past the last sector or past 64 bits). Oracle:
    /// specification: QEMU 10.0's `blkdebug` rule options `sector` (in
    /// sectors of 512 bytes) and its signed 64-bit offset.
    #[test]
    fn a_disk_s_writes_fail_at_its_bad_sectors_and_places_that_are_none_are_refused() {
        let added = |rules: &str| {
            format!(
                r#"{{"execute":"blockdev-add","arguments":{{"driver":"blkdebug","node-name":"disk1-failing","image":"disk1-file","inject-error":[{rules}]}}}}"#
            )
        };
        let rule = |sector: u64| {
            format!(r#"{{"event":"pwritev","iotype":"write","errno":5,"sector":{sector}}}"#)
        };
        let failing = |first, apart, count| {
            failing_told(
                1,
                Some(Failing::Sectors {
                    first,
                    apart,
                    count,
                }),
            )
        };
        let three = failing(4096, 2048, 3).expect("told");
        assert_eq!(
            three.first(),
            Some(&added(&[rule(4096), rule(6144), rule(8192)].join(",")))
        );
        assert_eq!(three.len(), 2);
        assert_eq!(
            failing(0, 1, 1).expect("told").first(),
            Some(&added(&rule(0)))
        );
        let most = failing(SECTOR_LAST - u64::from(SECTORS_MOST - 1), 1, SECTORS_MOST);
        let most = most.expect("told");
        let told = most.first().expect("added");
        assert!(
            told.ends_with(&format!("{}]}}}}", rule(SECTOR_LAST))),
            "{told}"
        );
        assert_eq!(
            told.matches(r#""sector":"#).count(),
            usize::from(SECTORS_MOST)
        );
        // None: no sector, one more than the most, no distance, a last
        // sector past the last there is, a span past 64 bits.
        let nowhere = std::path::Path::new("/nonexistent/qmp.sock");
        for (first, apart, count) in [
            (4096, 2048, 0),
            (0, 1, SECTORS_MOST + 1),
            (4096, 0, 2),
            (SECTOR_LAST, 1, 2),
            (0, u64::MAX, 3),
            (u64::MAX, 1, 2),
        ] {
            assert_eq!(
                writes_failing(
                    nowhere,
                    1,
                    Some(Failing::Sectors {
                        first,
                        apart,
                        count,
                    })
                )
                .map_err(|error| error.to_string()),
                Err(format!(
                    "{count} sectors {apart} apart from sector {first} are no failing places \
                     of a disk; 1 to 256 sectors, 1 or more apart, the last at most sector \
                     18014398509481983 are"
                ))
            );
        }
    }

    /// Verifies: Q-499 -- a share of failing writes is about the share
    /// asked, and a write sent again after a fixed number of others, as
    /// OpenZFS sends a failed block again, meets a failing place a few
    /// times running at most. Technique: exhaustive (every share, every
    /// place of the cycle, every distance up to 64 writes). Oracle:
    /// specification: between half and twice the share asked, at least
    /// one place failing and one taking its write; and no run of failing
    /// places longer than 13 along any such distance -- what a fair coin
    /// of one in two meets in 251 times 64 tries (writefaultbound's first
    /// run: a cycle of three failed one block 1,124 times running).
    #[test]
    fn a_share_of_failing_writes_is_the_share_asked_and_meets_no_write_sent_again_every_time() {
        let cycle = u32::from(SHARE_CYCLE);
        for one_in in 2..=SHARE_LEAST {
            let failing = u32::try_from(
                (1..=SHARE_CYCLE)
                    .filter(|place| fails_at(*place, one_in))
                    .count(),
            )
            .expect("a count of places");
            let share = u32::from(one_in);
            assert!(
                failing >= 1 && failing < cycle,
                "one in {one_in}: {failing} of {cycle}"
            );
            assert!(
                failing * share * 2 >= cycle && failing * share <= cycle * 2,
                "one in {one_in}: {failing} of {cycle}"
            );
            for distance in 1..=64 {
                for start in 1..=SHARE_CYCLE {
                    let mut place = start;
                    let mut running = 0;
                    while fails_at(place, one_in) && running < SHARE_CYCLE {
                        running += 1;
                        place = (place - 1 + distance) % SHARE_CYCLE + 1;
                    }
                    assert!(
                        running <= 13,
                        "one in {one_in}, every {distance} writes from {start}: {running}"
                    );
                }
            }
        }
    }

    /// Verifies: Q-499 -- the failing disk is put in place and taken out by
    /// QMP's commands in their order on one connection, a refusal ends the
    /// act where QEMU refused, and a failing disk added but refused its
    /// place is deleted again -- its own refusal said where that is refused
    /// too. Technique: scenario, fault-injection. Oracle: specification.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn a_disk_s_failing_writes_are_told_in_order_and_a_refusal_ends_the_act() {
        // QEMU's side, played: four connections, each command answered as
        // its list says, in turn.
        let answered = "{\"return\": {}}\n";
        let refused = "{\"error\": {\"class\": \"GenericError\", \"desc\": \"refused\"}}\n";
        let directory =
            atomos_testkit::shallow::directory("qemu-qmp").expect("a directory of the test's own");
        let socket = directory.path().join("qmp.sock");
        let listener = UnixListener::bind(&socket).expect("bound");
        let qemu = std::thread::spawn(move || {
            let mut heard = Vec::new();
            for answers in [
                &[answered, answered, answered][..],
                &[answered, refused][..],
                &[answered, answered, refused, answered][..],
                &[answered, answered, refused, refused][..],
            ] {
                let (stream, _) = listener.accept().expect("connected");
                let mut writer = stream.try_clone().expect("cloned");
                let mut reader = BufReader::new(stream);
                writer
                    .write_all(b"{\"QMP\": {\"version\": {}}}\n")
                    .expect("greeted");
                let mut told = Vec::new();
                for answer in answers {
                    let mut line = String::new();
                    reader.read_line(&mut line).expect("heard");
                    told.push(line.trim_end().to_owned());
                    writer.write_all(answer.as_bytes()).expect("said");
                }
                heard.push(told);
            }
            heard
        });
        let every = failing_told(1, Some(Failing::Every)).expect("told");
        let back = failing_told(1, None).expect("told");
        writes_failing(&socket, 1, Some(Failing::Every)).expect("failing");
        let not_back = writes_failing(&socket, 1, None).expect_err("refused");
        let not_placed = writes_failing(&socket, 1, Some(Failing::Every)).expect_err("refused");
        let not_deleted = writes_failing(&socket, 1, Some(Failing::Every)).expect_err("refused");
        // Each refused where QEMU refused it, said as QEMU said it.
        for (refusal, at) in [
            (&not_back, "blockdev-reopen"),
            (&not_placed, "blockdev-reopen"),
            (&not_deleted, "blockdev-del"),
        ] {
            let said = refusal.to_string();
            assert!(
                said.starts_with(&format!("QMP refused {{\"execute\":\"{at}\""))
                    && said.ends_with("\"desc\": \"refused\"}}"),
                "{said}"
            );
        }
        let capabilities = "{\"execute\":\"qmp_capabilities\"}".to_owned();
        let mut placed = vec![capabilities.clone()];
        placed.extend(every);
        let mut deleted_again = placed.clone();
        deleted_again.extend(back.last().cloned());
        let mut not_given_back = vec![capabilities];
        not_given_back.extend(back.first().cloned());
        assert_eq!(
            qemu.join().expect("QEMU's side"),
            [placed, not_given_back, deleted_again.clone(), deleted_again]
        );
    }

    #[test]
    fn a_network_is_a_name_and_nothing_that_would_be_read_as_more() {
        let nowhere = std::path::Path::new("/nonexistent/qmp.sock");
        for refused in ["", "card0\"", "card0,up:false", "card 0"] {
            assert_eq!(
                cable(nowhere, refused, false).map_err(|error| error.to_string()),
                Err(format!("{refused:?} is not a name QEMU takes"))
            );
        }
    }
}
