// SPDX-License-Identifier: Apache-2.0

//! The TPM 2.0 commands the harness asks a machine's TPM, as bytes (TPM 2.0
//! Library, Parts 2 and 3): each command written to the TPM as one write,
//! its response read whole, by the size its header says. One layer for
//! every asker: the claims of the TPM ([`commands`]) and the capture's
//! questions of what the TPM is ([`identity`]).
//!
//! The TPM is the kernel's resource manager, `/dev/tpmrm0`, on a machine,
//! and a software TPM's socket in a test ([`open`]): the same commands
//! either way, so that what a test proves of a software TPM is what the
//! machine is asked. Through the resource manager the harness shares the
//! TPM with every other program of the machine -- another system's too,
//! where it shares the chip -- so it makes nothing that outlives it:
//! objects in the null hierarchy, whose seed a TPM reset changes, and
//! public keys loaded for a signature's check, each flushed once used. It
//! never writes the TPM's non-volatile memory, never defines or persists
//! anything, never extends a PCR, and never asks for an authorization that
//! is not empty.
//!
//! Every object it makes carries `noDA`: no failed authorization of its
//! counts towards the TPM's dictionary-attack lockout, which on a TPM a
//! person's other system shares would lock that system out too. The one
//! object made otherwise is the endorsement key the privacy check reads
//! ([`identity::endorsement_keys`]): it is the key the TCG's own template
//! gives, made from the endorsement hierarchy's seed, and a template with
//! `noDA` set would give another key. It is never authorised -- its public
//! area is read and it is flushed at once -- and the endorsement
//! hierarchy's empty password it is made by is no authorization the
//! lockout counts (TPM 2.0 Part 4's `IsDAExempted`: every permanent handle
//! but `TPM_RH_LOCKOUT` is exempt).

pub mod commands;
pub mod identity;

use std::io::{Read, Write};
use std::path::Path;

/// The resource manager's device.
pub const DEVICE: &str = "/dev/tpmrm0";

/// The most a response is: the TPM's own `MAX_RESPONSE_SIZE` on every
/// chip that exists.
pub const MOST_RESPONSE: usize = 4_096;

/// The size of every command's and response's header: its tag, its size
/// and its code.
const HEADER: usize = 10;

/// `TPM_ST_NO_SESSIONS`: a command or response without an authorization
/// area.
const NO_SESSIONS: u16 = 0x8001;

/// `TPM_ST_SESSIONS`: a command or response with one.
const SESSIONS: u16 = 0x8002;

/// `TPM_RS_PW`: the password session, here always the empty password.
const PASSWORD: u32 = 0x4000_0009;

/// `continueSession`: the session stays loaded after the command.
const CONTINUE_SESSION: u8 = 0x01;

/// A TPM the harness reaches: a device or a socket, read and written.
pub trait Channel: Read + Write {}

impl<T: Read + Write> Channel for T {}

/// The TPM at `path`: a software TPM's socket where `path` is a socket, as
/// a test lays one where the machine has its device, else the device.
///
/// # Errors
///
/// What opening or connecting failed with.
pub fn open(path: &Path) -> Result<Box<dyn Channel>, std::io::Error> {
    use std::os::unix::fs::FileTypeExt as _;
    if std::fs::metadata(path)?.file_type().is_socket() {
        Ok(Box::new(std::os::unix::net::UnixStream::connect(path)?))
    } else {
        Ok(Box::new(
            std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(path)?,
        ))
    }
}

atomos_error::error! {
    /// Why the TPM was not asked, or what it answered does not read.
    #[derive(Debug)]
    pub enum Error {
        /// The device could not be written or read.
        #[error("the TPM could not be asked")]
        Reached(#[source] std::io::Error),
        /// The TPM answered with an error code.
        #[error("the TPM refused {command} with code {code:#x}")]
        Refused {
            /// The command.
            command: &'static str,
            /// `TPM_RC`.
            code: u32,
        },
        /// The TPM answered with a warning (TPM 2.0 Part 2, 6.6.3): it could
        /// not do it now -- no room for an object or a session, a command it
        /// yielded, a rate it keeps -- which says nothing of what it would
        /// answer once it can.
        #[error("the TPM could not do {command} now, its warning {code:#x}: ask again")]
        Warned {
            /// The command.
            command: &'static str,
            /// `TPM_RC`.
            code: u32,
        },
        /// What was read is not what the format says.
        #[error("the TPM's answer ends before its {0}")]
        Short(&'static str),
        /// The public area within is no `TPMT_PUBLIC`.
        #[error("the TPM's public area does not read")]
        Structure(#[from] atomos_attestation::Malformed),
        /// A key of a kind no endorsement key is.
        #[error("the key is of algorithm {0:#06x}, neither RSA nor ECC")]
        Algorithm(u16),
    }
}

/// A response code of format 1 (TPM 2.0 Part 2, 6.6.3): an error about a
/// handle, a parameter or a session, its number in bits 0 to 5 and which
/// handle, parameter or session above them.
const FORMAT_ONE: u32 = 0x080;

/// The error number of a format-1 response code.
const FORMAT_ONE_NUMBER: u32 = 0x03f;

/// The bits that tell a format-0 warning: `RC_VER1` and `RC_WARN` set,
/// the format-1 bit clear.
const WARNING_BITS: u32 = 0x980;

/// A format-0 warning's bits among [`WARNING_BITS`].
const WARNING: u32 = 0x900;

/// The error number of `code` where it is of format 1 -- the same whichever
/// handle, parameter or session it names -- and none where it is of
/// format 0.
#[must_use]
pub const fn error_number(code: u32) -> Option<u32> {
    if code & FORMAT_ONE == 0 {
        None
    } else {
        Some(code & FORMAT_ONE_NUMBER)
    }
}

/// Whether `code` is a format-0 warning.
#[must_use]
pub const fn is_warning(code: u32) -> bool {
    code & WARNING_BITS == WARNING
}

/// What a reader has read of a TPM structure.
pub(crate) struct Reader<'a> {
    /// What is left.
    pub(crate) bytes: &'a [u8],
}

impl<'a> Reader<'a> {
    /// The next `count` bytes, said as `what` where they are missing.
    pub(crate) fn take(&mut self, count: usize, what: &'static str) -> Result<&'a [u8], Error> {
        if self.bytes.len() < count {
            return Err(Error::Short(what));
        }
        let (taken, rest) = self.bytes.split_at(count);
        self.bytes = rest;
        Ok(taken)
    }

    /// The next byte.
    pub(crate) fn u8(&mut self, what: &'static str) -> Result<u8, Error> {
        Ok(self.take(1, what)?[0])
    }

    /// The next 16 bits.
    pub(crate) fn u16(&mut self, what: &'static str) -> Result<u16, Error> {
        let taken = self.take(2, what)?;
        Ok(u16::from_be_bytes([taken[0], taken[1]]))
    }

    /// The next 32 bits.
    pub(crate) fn u32(&mut self, what: &'static str) -> Result<u32, Error> {
        let taken = self.take(4, what)?;
        Ok(u32::from_be_bytes([taken[0], taken[1], taken[2], taken[3]]))
    }

    /// The next sized buffer, a `TPM2B`.
    pub(crate) fn sized(&mut self, what: &'static str) -> Result<&'a [u8], Error> {
        let size = self.u16(what)?;
        self.take(usize::from(size), what)
    }
}

/// `bytes` behind its size as 16 bits, a `TPM2B`. Every buffer the harness
/// writes is far below 64 KiB.
#[must_use]
pub fn sized(bytes: &[u8]) -> Vec<u8> {
    let mut sized = u16::try_from(bytes.len())
        .unwrap_or(u16::MAX)
        .to_be_bytes()
        .to_vec();
    sized.extend(bytes);
    sized
}

/// A command of `tag` and `code` with `body`: everything after the header.
#[must_use]
pub fn framed(tag: u16, code: u32, body: &[u8]) -> Vec<u8> {
    let size = u32::try_from(body.len() + HEADER).unwrap_or(u32::MAX);
    let mut command = tag.to_be_bytes().to_vec();
    command.extend(size.to_be_bytes());
    command.extend(code.to_be_bytes());
    command.extend(body);
    command
}

/// `TPM2_FlushContext` of `handle`.
#[must_use]
pub fn flush(handle: u32) -> Vec<u8> {
    framed(NO_SESSIONS, 0x0000_0165, &handle.to_be_bytes())
}

/// How a command is authorised: by its handles' empty passwords, or by a
/// policy session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Authorization {
    /// The password session with the empty password.
    Password,
    /// The policy session of this handle, kept loaded after the command.
    Policy(u32),
}

/// A command's parts, before it is framed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Command {
    /// `TPM_CC`.
    pub code: u32,
    /// Its name in the TPM 2.0 Library, as an error says it.
    pub name: &'static str,
    /// Its handles.
    pub handles: Vec<u32>,
    /// Its one authorization, where its first handle needs one.
    pub authorization: Option<Authorization>,
    /// Its parameters.
    pub parameters: Vec<u8>,
}

impl Command {
    /// The command as the TPM reads it: the header, the handles, the
    /// authorization area where there is one, the parameters (TPM 2.0 Part
    /// 1, 18.2).
    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        let mut body: Vec<u8> = self
            .handles
            .iter()
            .flat_map(|handle| handle.to_be_bytes())
            .collect();
        let tag = match self.authorization {
            None => NO_SESSIONS,
            Some(authorization) => {
                let session = match authorization {
                    Authorization::Password => PASSWORD,
                    Authorization::Policy(handle) => handle,
                };
                // The session, an empty nonce, its attributes and an empty
                // HMAC or password: a policy session without
                // `PolicyAuthValue` or `PolicyPassword` carries none.
                let mut area = session.to_be_bytes().to_vec();
                area.extend([0x00, 0x00, CONTINUE_SESSION, 0x00, 0x00]);
                body.extend(u32::try_from(area.len()).unwrap_or(0).to_be_bytes());
                body.extend(area);
                SESSIONS
            }
        };
        body.extend(&self.parameters);
        framed(tag, self.code, &body)
    }
}

/// What the TPM answered a command: the handles it returned and its
/// parameters, the authorization area left aside.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    /// The handles.
    pub handles: Vec<u32>,
    /// The parameters.
    pub parameters: Vec<u8>,
}

/// A response read to its answer: `handles` handles, then -- where it has
/// an authorization area -- the parameters' size and the parameters, else
/// everything left.
///
/// # Errors
///
/// [`Error::Warned`] for a format-0 warning and [`Error::Refused`] for any
/// other response code but success, named as `command`; [`Error::Short`]
/// where the response ends early.
pub fn answered(response: &[u8], command: &'static str, handles: usize) -> Result<Answer, Error> {
    let mut reader = Reader { bytes: response };
    let tag = reader.u16("tag")?;
    reader.take(4, "size")?;
    match reader.u32("response code")? {
        0 => {}
        code if is_warning(code) => return Err(Error::Warned { command, code }),
        code => return Err(Error::Refused { command, code }),
    }
    let handles = (0..handles)
        .map(|_| reader.u32("handle"))
        .collect::<Result<Vec<u32>, Error>>()?;
    let parameters = if tag == SESSIONS {
        let size = reader.u32("parameter size")?;
        reader
            .take(usize::try_from(size).unwrap_or(usize::MAX), "parameters")?
            .to_vec()
    } else {
        reader.bytes.to_vec()
    };
    Ok(Answer {
        handles,
        parameters,
    })
}

/// `command` written to `device` as one write, and its response read whole:
/// read until its header is there, then until the size the header says --
/// a device answers in one read, a socket in as many as it likes.
///
/// # Errors
///
/// [`Error::Reached`] where the device cannot be written, or read before
/// any of the response came; [`Error::Short`] where it ends before the
/// response does, and for a response whose header says less than a header
/// or more than [`MOST_RESPONSE`].
pub fn exchanged(
    device: &mut (impl Read + Write + ?Sized),
    command: &[u8],
) -> Result<Vec<u8>, Error> {
    device.write_all(command).map_err(Error::Reached)?;
    let mut response = vec![0_u8; MOST_RESPONSE];
    let mut length = 0;
    let mut wanted = HEADER;
    while length < wanted {
        // A channel that ends, or fails, once part of a response came,
        // answered short; one that fails before anything came was never
        // reached.
        let short = Error::Short(if length < HEADER {
            "header"
        } else {
            "response"
        });
        let read = match device.read(&mut response[length..]) {
            Ok(0) => return Err(short),
            Ok(read) => read,
            Err(error) if length == 0 => return Err(Error::Reached(error)),
            Err(_) => return Err(short),
        };
        length += read;
        if wanted == HEADER && length >= HEADER {
            let size = u32::from_be_bytes([response[2], response[3], response[4], response[5]]);
            wanted = usize::try_from(size)
                .ok()
                .filter(|size| (HEADER..=MOST_RESPONSE).contains(size))
                .ok_or(Error::Short("size its header says"))?;
        }
    }
    response.truncate(wanted);
    Ok(response)
}

/// `command` asked of `device`, its response read to its answer with
/// `handles` handles.
///
/// # Errors
///
/// As [`exchanged`] and [`answered`].
pub fn asked(
    device: &mut (impl Read + Write + ?Sized),
    command: &Command,
    handles: usize,
) -> Result<Answer, Error> {
    let response = exchanged(device, &command.bytes())?;
    answered(&response, command.name, handles)
}

#[cfg(test)]
pub(crate) mod tests {
    use std::io::Write as _;

    use super::{Answer, Authorization, Command, Error, MOST_RESPONSE, answered, asked, exchanged};

    /// A channel that answers each write with the next response, handed out
    /// in reads of at most `piece` bytes, as a socket may.
    struct Pieces {
        responses: Vec<Vec<u8>>,
        written: Vec<Vec<u8>>,
        pending: Vec<u8>,
        piece: usize,
    }

    impl std::io::Write for Pieces {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.written.push(bytes.to_vec());
            self.pending = if self.responses.is_empty() {
                Vec::new()
            } else {
                self.responses.remove(0)
            };
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl std::io::Read for Pieces {
        fn read(&mut self, into: &mut [u8]) -> std::io::Result<usize> {
            let count = self.piece.min(self.pending.len()).min(into.len());
            into[..count].copy_from_slice(&self.pending[..count]);
            self.pending.drain(..count);
            Ok(count)
        }
    }

    /// A channel whose reads fail: at once, or after two bytes came.
    struct Failing {
        answered: bool,
    }

    impl std::io::Write for Failing {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl std::io::Read for Failing {
        fn read(&mut self, into: &mut [u8]) -> std::io::Result<usize> {
            if self.answered {
                self.answered = false;
                into[..2].copy_from_slice(&[0x80, 0x01]);
                Ok(2)
            } else {
                Err(std::io::Error::other("gone"))
            }
        }
    }

    fn pieces(responses: Vec<Vec<u8>>, piece: usize) -> Pieces {
        Pieces {
            responses,
            written: Vec::new(),
            pending: Vec::new(),
            piece,
        }
    }

    #[test]
    fn a_command_with_a_policy_session_is_framed_as_part_1_lays_it_out() {
        // Oracle: TPM 2.0 Part 1, 18.2 and Part 3's TPM2_Unseal -- the
        // header with TPM_ST_SESSIONS, the item's handle, the area's size
        // (9), the session, an empty nonce, continueSession, an empty HMAC.
        let command = Command {
            code: 0x0000_015e,
            name: "TPM2_Unseal",
            handles: vec![0x8000_0001],
            authorization: Some(Authorization::Policy(0x0300_0000)),
            parameters: Vec::new(),
        };
        assert_eq!(
            command.bytes(),
            [
                0x80, 0x02, 0, 0, 0, 27, 0, 0, 0x01, 0x5e, 0x80, 0, 0, 0x01, 0, 0, 0, 9, 0x03, 0,
                0, 0, 0, 0, 0x01, 0, 0
            ]
        );
        // The password session names TPM_RS_PW; a command without one is
        // TPM_ST_NO_SESSIONS with its parameters after its handles.
        let password = Command {
            authorization: Some(Authorization::Password),
            ..command.clone()
        };
        assert_eq!(password.bytes()[18..22], [0x40, 0, 0, 0x09]);
        let bare = Command {
            authorization: None,
            parameters: vec![0xaa],
            ..command
        };
        assert_eq!(
            bare.bytes(),
            [
                0x80, 0x01, 0, 0, 0, 15, 0, 0, 0x01, 0x5e, 0x80, 0, 0, 0x01, 0xaa
            ]
        );
    }

    #[test]
    fn an_answer_takes_its_handles_and_its_parameters_by_their_size() {
        // Partition: a response with an authorization area (its parameters
        // by their size, the area after them left aside) and one without
        // (everything after the handles).
        let with = [
            0x80, 0x02, 0, 0, 0, 25, 0, 0, 0, 0, 0x80, 0, 0, 0x02, 0, 0, 0, 2, 0xaa, 0xbb, 0, 0, 1,
            0, 0,
        ];
        assert_eq!(
            answered(&with, "TPM2_Load", 1).expect("an answer"),
            Answer {
                handles: vec![0x8000_0002],
                parameters: vec![0xaa, 0xbb],
            }
        );
        let without = [0x80, 0x01, 0, 0, 0, 12, 0, 0, 0, 0, 0xcc, 0xdd];
        assert_eq!(
            answered(&without, "TPM2_PolicyGetDigest", 0).expect("an answer"),
            Answer {
                handles: Vec::new(),
                parameters: vec![0xcc, 0xdd],
            }
        );
        // A refusal is said with the command's name and its code; a
        // response that ends before its handle, or before the parameters
        // its size says, is short.
        let refused = [0x80, 0x01, 0, 0, 0, 10, 0, 0, 0x09, 0x9d];
        assert!(matches!(
            answered(&refused, "TPM2_Unseal", 0),
            Err(Error::Refused {
                command: "TPM2_Unseal",
                code: 0x99d
            })
        ));
        assert!(matches!(
            answered(&without[..10], "TPM2_Load", 1),
            Err(Error::Short("handle"))
        ));
        assert!(matches!(
            answered(&with[..19], "TPM2_Load", 1),
            Err(Error::Short("parameters"))
        ));
    }

    #[test]
    fn a_warning_is_no_refusal_and_a_refusal_s_number_is_the_same_whichever_parameter() {
        // Partition of response codes (TPM 2.0 Part 2, 6.6.3): format-0
        // warnings -- OBJECT_MEMORY, SESSION_MEMORY, YIELDED, NV_RATE -- say
        // the TPM could not, and are no refusal; a format-1 error's number
        // is the same whatever parameter, handle or session it names; a
        // format-0 error has no such number.
        for code in [0x902_u32, 0x903, 0x908, 0x920] {
            let mut warned = vec![0x80, 0x01, 0, 0, 0, 10];
            warned.extend(code.to_be_bytes());
            assert!(
                matches!(
                    answered(&warned, "TPM2_Load", 1),
                    Err(Error::Warned { command: "TPM2_Load", code: said }) if said == code
                ),
                "{code:#x}"
            );
            assert_eq!(
                (super::is_warning(code), super::error_number(code)),
                (true, None),
                "{code:#x}"
            );
        }
        assert_eq!(
            Error::Warned {
                command: "TPM2_Load",
                code: 0x902
            }
            .to_string(),
            "the TPM could not do TPM2_Load now, its warning 0x902: ask again"
        );
        for (code, number) in [(0x1c4, 0x04), (0x4c4, 0x04), (0x99d, 0x1d), (0x2db, 0x1b)] {
            assert_eq!(
                (super::is_warning(code), super::error_number(code)),
                (false, Some(number)),
                "{code:#x}"
            );
        }
        for code in [0x101, 0x143] {
            assert_eq!(
                (super::is_warning(code), super::error_number(code)),
                (false, None),
                "{code:#x}"
            );
        }
    }

    #[test]
    fn a_response_is_read_whole_however_the_channel_cuts_it() {
        // Boundary: a socket that hands the response out a byte at a time,
        // and one that hands it out whole, give the same response; the
        // command goes out as one write.
        let response = vec![0x80, 0x01, 0, 0, 0, 12, 0, 0, 0, 0, 0xcc, 0xdd];
        for piece in [1, 3, MOST_RESPONSE] {
            let mut channel = pieces(vec![response.clone()], piece);
            assert_eq!(
                exchanged(&mut channel, &[1, 2, 3]).expect("a response"),
                response
            );
            assert_eq!(channel.written, vec![vec![1, 2, 3]]);
        }
        let command = Command {
            code: 0x0000_0189,
            name: "TPM2_PolicyGetDigest",
            handles: vec![0x0300_0000],
            authorization: None,
            parameters: Vec::new(),
        };
        assert_eq!(
            asked(&mut pieces(vec![response], 5), &command, 0)
                .expect("an answer")
                .parameters,
            vec![0xcc, 0xdd]
        );
    }

    #[test]
    fn a_channel_that_ends_early_or_a_header_out_of_bounds_is_said() {
        // Boundary: a size below a header and above the most a TPM answers
        // are refused before anything is read by them; a channel that ends
        // before the response does is an error, never a loop.
        for size in [9_u8, 0x10] {
            let header = if size == 0x10 {
                vec![0x80, 0x01, 0, 0, 0x10, 1, 0, 0, 0, 0]
            } else {
                vec![0x80, 0x01, 0, 0, 0, size, 0, 0, 0, 0]
            };
            assert!(matches!(
                exchanged(&mut pieces(vec![header], MOST_RESPONSE), &[0]),
                Err(Error::Short("size its header says"))
            ));
        }
        assert!(matches!(
            exchanged(
                &mut pieces(vec![vec![0x80, 0x01, 0, 0, 0, 12, 0, 0]], MOST_RESPONSE),
                &[0]
            ),
            Err(Error::Short("header"))
        ));
        assert!(matches!(
            exchanged(
                &mut pieces(
                    vec![vec![0x80, 0x01, 0, 0, 0, 12, 0, 0, 0, 0, 1]],
                    MOST_RESPONSE
                ),
                &[0]
            ),
            Err(Error::Short("response"))
        ));
        assert!(matches!(
            exchanged(&mut Failing { answered: false }, &[0]),
            Err(Error::Reached(_))
        ));
        assert!(matches!(
            exchanged(&mut Failing { answered: true }, &[0]),
            Err(Error::Short("header"))
        ));
    }

    #[test]
    fn a_socket_or_a_device_is_opened_by_what_lies_at_its_path() {
        // Partition: a socket is connected to, a file opened for reading
        // and writing, a path where nothing lies refused.
        let directory = atomos_testkit::shallow::directory("harness-tpm")
            .expect("a directory of the test's own");
        let socket = directory.path().join("tpm");
        let _listening = std::os::unix::net::UnixListener::bind(&socket).expect("a socket");
        assert!(super::open(&socket).is_ok());
        let device = directory.path().join("device");
        std::fs::write(&device, b"").expect("a file");
        let mut opened = super::open(&device).expect("opened");
        opened.write_all(b"x").expect("writable");
        assert!(super::open(&directory.path().join("none")).is_err());
    }

    /// A TPM simulated for the harness's own tests: the commands the harness
    /// asks, read from their bytes as TPM 2.0 Part 3 lays them out, answered as
    /// a TPM answers them, with the policy rules that decide whether a sealed
    /// object opens -- `PolicyPCR`'s and `PolicyAuthorize`'s digests, the
    /// ticket of a checked signature, `Unseal`'s comparison of the session's
    /// digest with the object's policy -- and no cryptography beyond SHA-256: a
    /// key's signature is a digest of its Name and what it signs.
    ///
    /// What it proves is the harness's logic over a TPM's answers; that a real
    /// TPM answers so, swtpm's oracle tests and the machine prove. Like swtpm
    /// reached without a resource manager it holds three objects at once, so
    /// that a claim that would need more is caught here.
    pub(crate) mod simulated {
        use std::collections::BTreeMap;

        use atomos_cryptography::digest::Framed;
        use atomos_cryptography::tpm_policy::Pcr;

        use crate::tpm::Reader;
        use crate::tpm::commands::{LOCKOUT_COUNTER, NULL_HIERARCHY, rsa_asked};

        /// `TPM_RC_POLICY_FAIL` of the first session.
        pub(crate) const POLICY_FAIL: u32 = 0x99d;
        /// `TPM_RC_SIGNATURE` of the second parameter.
        pub(crate) const SIGNATURE: u32 = 0x2db;
        /// `TPM_RC_VALUE` of the fourth parameter: `PolicyAuthorize`'s
        /// `checkTicket`, which is not the ticket of the approval and reference
        /// offered (TPM 2.0 Library, part 3, 23.16).
        pub(crate) const CHECK_TICKET: u32 = 0x4c4;
        /// `TPM_RC_VALUE` of the first parameter: an approved policy that is not
        /// the session's.
        pub(crate) const VALUE: u32 = 0x1c4;
        /// `TPM_RC_KEY_SIZE` of the first parameter.
        pub(crate) const KEY_SIZE: u32 = 0x1c7;
        /// `TPM_RC_OBJECT_MEMORY`: no room for another object.
        pub(crate) const OBJECT_MEMORY: u32 = 0x902;
        /// `TPM_RC_FAILURE`, what a command [`Simulated::refusing`] names answers.
        pub(crate) const FAILURE: u32 = 0x101;
        /// `TPM_RC_YIELDED`, the warning a command [`Simulated::yielding`]
        /// names answers.
        pub(crate) const YIELDED: u32 = 0x908;
        /// `TPM_RC_HANDLE` of the first handle.
        const HANDLE: u32 = 0x18b;
        /// `TPM_RC_COMMAND_CODE`.
        const COMMAND_CODE: u32 = 0x143;

        /// The most objects loaded at once, as libtpms has.
        const MOST_OBJECTS: usize = 3;

        /// What the simulated TPM keeps at a handle.
        #[derive(Debug, Clone)]
        enum Kept {
            /// A key that signs, or one loaded to check a signature: its Name and
            /// the hierarchy it is in.
            Key { name: Vec<u8>, hierarchy: u32 },
            /// A storage key, a parent.
            Storage,
            /// A sealed object: its policy and what it holds.
            Sealed { policy: Vec<u8>, data: Vec<u8> },
        }

        /// A way the simulated TPM departs from the specification, as a broken
        /// TPM would.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub(crate) enum Misbehaviour {
            /// `Unseal` opens whatever the session's policy is.
            OpensAnything,
            /// Each refused `Unseal` counts towards the lockout, as an object
            /// without `noDA` would.
            CountsFailures,
            /// `TPM2_PolicyGetDigest` answers otherwise than the session's
            /// digest once a `PolicyAuthorize` changed it: a TPM whose
            /// arithmetic of an authorisation differs from the specification's.
            AuthorisationDiffers,
            /// `TPM2_CreatePrimary` answers a Name otherwise than its public
            /// area's SHA-256: a TPM whose Names a build cannot work out.
            Misnames,
        }

        /// A TPM simulated: what it holds, how it is set to misbehave, and what it
        /// was asked.
        #[derive(Debug, Clone)]
        pub(crate) struct Simulated {
            /// Its PCRs' values in the SHA-256 bank, noughts where not set.
            pub(crate) pcrs: BTreeMap<u8, [u8; 32]>,
            /// The dictionary-attack counter.
            pub(crate) lockout: u32,
            /// The `TPMT_PUBLIC_PARMS` it supports, as `TPM2_TestParms` asks them.
            pub(crate) supported: Vec<Vec<u8>>,
            /// Commands it refuses with [`FAILURE`], by their code.
            pub(crate) refusing: Vec<u32>,
            /// Commands it answers with the warning [`YIELDED`], by their code.
            pub(crate) yielding: Vec<u32>,
            /// The PCRs each `TPM2_PolicyPCR` selected, in order.
            pub(crate) selected: Vec<Vec<u8>>,
            /// Commands it answers nothing, by their code: a TPM gone in the middle
            /// of a claim.
            pub(crate) silent: Vec<u32>,
            /// How it departs from the specification.
            pub(crate) misbehaves: Vec<Misbehaviour>,
            /// The codes of the commands asked, in order.
            pub(crate) asked: Vec<u32>,
            objects: BTreeMap<u32, Kept>,
            sessions: BTreeMap<u32, [u8; 32]>,
            authorised: Vec<u32>,
            blobs: Vec<(Vec<u8>, Vec<u8>)>,
            next: u32,
            pending: Vec<u8>,
        }

        impl Simulated {
            /// A TPM that supports RSA of 2048 and 3072 bits and P-256, with PCR 7
            /// and PCR 11 holding `pcrs`' values.
            pub(crate) fn new(pcrs: &[(u8, [u8; 32])]) -> Self {
                Self {
                    pcrs: pcrs.iter().copied().collect(),
                    lockout: 0,
                    supported: vec![
                        rsa_asked(2048),
                        rsa_asked(3072),
                        crate::tpm::commands::ecc_asked(crate::tpm::commands::NIST_P256),
                    ],
                    refusing: Vec::new(),
                    yielding: Vec::new(),
                    selected: Vec::new(),
                    silent: Vec::new(),
                    misbehaves: Vec::new(),
                    asked: Vec::new(),
                    objects: BTreeMap::new(),
                    sessions: BTreeMap::new(),
                    authorised: Vec::new(),
                    blobs: Vec::new(),
                    next: 0,
                    pending: Vec::new(),
                }
            }

            /// How many objects and sessions are loaded: what a claim left behind.
            pub(crate) fn loaded(&self) -> usize {
                self.objects.len() + self.sessions.len()
            }

            /// A handle of `range`, never given before.
            fn handle(&mut self, range: u32) -> u32 {
                self.next += 1;
                range | self.next
            }

            /// `kept` loaded, where there is room.
            fn keep(&mut self, kept: Kept) -> Result<u32, u32> {
                if self.objects.len() >= MOST_OBJECTS {
                    return Err(OBJECT_MEMORY);
                }
                let handle = self.handle(0x8000_0000);
                self.objects.insert(handle, kept);
                Ok(handle)
            }

            /// The command `command` answered: its response's bytes.
            fn answer(&mut self, command: &[u8]) -> Vec<u8> {
                let mut reader = Reader { bytes: command };
                let parsed = reader
                    .take(6, "header")
                    .and_then(|_| reader.u32("code"))
                    .ok();
                let Some(code) = parsed else {
                    return refused(COMMAND_CODE);
                };
                self.asked.push(code);
                if self.refusing.contains(&code) {
                    return refused(FAILURE);
                }
                if self.yielding.contains(&code) {
                    return refused(YIELDED);
                }
                let handles = match code {
                    0x176 => 2,
                    0x167 | 0x165 | 0x17a | 0x18a => 0,
                    _ => 1,
                };
                let parsed: Option<(Vec<u32>, Option<u32>)> = (|| {
                    let handles = (0..handles)
                        .map(|_| reader.u32("handle"))
                        .collect::<Result<Vec<u32>, _>>()
                        .ok()?;
                    let session = if command.get(..2) == Some(&[0x80, 0x02]) {
                        let size = reader.u32("area").ok()?;
                        let area = reader.take(usize::try_from(size).ok()?, "area").ok()?;
                        Some(Reader { bytes: area }.u32("session").ok()?)
                    } else {
                        None
                    };
                    Some((handles, session))
                })();
                let Some((handles, session)) = parsed else {
                    return refused(COMMAND_CODE);
                };
                let parameters = reader.bytes;
                let answered = match code {
                    0x131 => self.create_primary(&handles, parameters),
                    0x153 => self.create(&handles, parameters),
                    0x157 => self.load(&handles, parameters),
                    0x167 => self.load_external(parameters),
                    0x15d => self.sign(&handles, parameters),
                    0x177 => self.verify(&handles, parameters),
                    0x176 => self.start(parameters),
                    0x17f => self.policy_pcr(&handles, parameters),
                    0x16a => self.policy_authorise(&handles, parameters),
                    0x189 => self.policy_digest(&handles),
                    0x15e => self.unseal(&handles, session),
                    0x165 => self.flush(parameters),
                    0x17a => self.capability(parameters),
                    0x18a => self.test_parameters(parameters),
                    _ => Err(COMMAND_CODE),
                };
                answered.unwrap_or_else(refused)
            }

            fn create_primary(
                &mut self,
                handles: &[u32],
                parameters: &[u8],
            ) -> Result<Vec<u8>, u32> {
                let mut reader = Reader { bytes: parameters };
                reader.sized("sensitive").map_err(|_| COMMAND_CODE)?;
                let template = reader.sized("template").map_err(|_| COMMAND_CODE)?.to_vec();
                let kind = u16::from_be_bytes([template[0], template[1]]);
                let kept = if kind == 0x0001 {
                    let policy = usize::from(u16::from_be_bytes([template[8], template[9]]));
                    let bits = u16::from_be_bytes([template[16 + policy], template[17 + policy]]);
                    if !self.supported.contains(&rsa_asked(bits)) {
                        return Err(KEY_SIZE);
                    }
                    Kept::Key {
                        name: name(&template),
                        hierarchy: handles[0],
                    }
                } else {
                    Kept::Storage
                };
                let handle = self.keep(kept)?;
                let mut given = name(&template);
                if self.misbehaves.contains(&Misbehaviour::Misnames) {
                    given[2] ^= 1;
                }
                let mut answer = crate::tpm::sized(&template);
                answer.extend(creation());
                answer.extend(crate::tpm::sized(&given));
                Ok(with_sessions(&[handle], &answer))
            }

            fn create(&mut self, handles: &[u32], parameters: &[u8]) -> Result<Vec<u8>, u32> {
                if !matches!(self.objects.get(&handles[0]), Some(Kept::Storage)) {
                    return Err(HANDLE);
                }
                let mut reader = Reader { bytes: parameters };
                let sensitive = reader.sized("sensitive").map_err(|_| COMMAND_CODE)?;
                let template = reader.sized("template").map_err(|_| COMMAND_CODE)?.to_vec();
                let mut inner = Reader { bytes: sensitive };
                inner.sized("authorization").map_err(|_| COMMAND_CODE)?;
                let data = inner.sized("data").map_err(|_| COMMAND_CODE)?.to_vec();
                let blob = u32::try_from(self.blobs.len()).unwrap_or(u32::MAX);
                self.blobs.push((template.clone(), data));
                let mut answer = crate::tpm::sized(&blob.to_be_bytes());
                answer.extend(crate::tpm::sized(&template));
                answer.extend(creation());
                Ok(with_sessions(&[], &answer))
            }

            fn load(&mut self, handles: &[u32], parameters: &[u8]) -> Result<Vec<u8>, u32> {
                if !matches!(self.objects.get(&handles[0]), Some(Kept::Storage)) {
                    return Err(HANDLE);
                }
                let mut reader = Reader { bytes: parameters };
                let private = reader.sized("private").map_err(|_| COMMAND_CODE)?;
                let (template, data) = Reader { bytes: private }
                    .u32("blob")
                    .ok()
                    .and_then(|id| self.blobs.get(usize::try_from(id).ok()?))
                    .cloned()
                    .ok_or(COMMAND_CODE)?;
                let policy_size = usize::from(u16::from_be_bytes([template[8], template[9]]));
                let policy = template[10..10 + policy_size].to_vec();
                let handle = self.keep(Kept::Sealed { policy, data })?;
                Ok(with_sessions(
                    &[handle],
                    &crate::tpm::sized(&name(&template)),
                ))
            }

            fn load_external(&mut self, parameters: &[u8]) -> Result<Vec<u8>, u32> {
                let mut reader = Reader { bytes: parameters };
                reader.sized("sensitive").map_err(|_| COMMAND_CODE)?;
                let public = reader.sized("public").map_err(|_| COMMAND_CODE)?.to_vec();
                let hierarchy = reader.u32("hierarchy").map_err(|_| COMMAND_CODE)?;
                let handle = self.keep(Kept::Key {
                    name: name(&public),
                    hierarchy,
                })?;
                let mut answer = handle.to_be_bytes().to_vec();
                answer.extend(crate::tpm::sized(&name(&public)));
                Ok(plain(&answer))
            }

            fn key(&self, handle: u32) -> Result<(Vec<u8>, u32), u32> {
                match self.objects.get(&handle) {
                    Some(Kept::Key { name, hierarchy }) => Ok((name.clone(), *hierarchy)),
                    _ => Err(HANDLE),
                }
            }

            fn sign(&mut self, handles: &[u32], parameters: &[u8]) -> Result<Vec<u8>, u32> {
                let (name, _) = self.key(handles[0])?;
                let digest = Reader { bytes: parameters }
                    .sized("digest")
                    .map_err(|_| COMMAND_CODE)?
                    .to_vec();
                Ok(with_sessions(&[], &signature(&name, &digest)))
            }

            fn verify(&mut self, handles: &[u32], parameters: &[u8]) -> Result<Vec<u8>, u32> {
                let (name, hierarchy) = self.key(handles[0])?;
                let mut reader = Reader { bytes: parameters };
                let digest = reader.sized("digest").map_err(|_| COMMAND_CODE)?.to_vec();
                if reader.bytes != signature(&name, &digest).as_slice() {
                    return Err(SIGNATURE);
                }
                let mut ticket = 0x8022_u16.to_be_bytes().to_vec();
                ticket.extend(hierarchy.to_be_bytes());
                ticket.extend(crate::tpm::sized(&ticketed(&digest, &name)));
                Ok(plain(&ticket))
            }

            fn start(&mut self, parameters: &[u8]) -> Result<Vec<u8>, u32> {
                let nonce = Reader { bytes: parameters }
                    .sized("nonce")
                    .map_err(|_| COMMAND_CODE)?;
                if nonce.len() < 16 {
                    return Err(0x1d5);
                }
                let handle = self.handle(0x0300_0000);
                self.sessions.insert(handle, [0; 32]);
                let mut answer = handle.to_be_bytes().to_vec();
                answer.extend(crate::tpm::sized(&[0x11; 32]));
                Ok(plain(&answer))
            }

            fn session(&self, handle: u32) -> Result<[u8; 32], u32> {
                self.sessions.get(&handle).copied().ok_or(HANDLE)
            }

            fn policy_pcr(&mut self, handles: &[u32], parameters: &[u8]) -> Result<Vec<u8>, u32> {
                let old = self.session(handles[0])?;
                let mut reader = Reader { bytes: parameters };
                reader.sized("digest").map_err(|_| COMMAND_CODE)?;
                let bitmap = reader.take(10, "selection").map_err(|_| COMMAND_CODE)?;
                let values: BTreeMap<Pcr, [u8; 32]> = (0..atomos_cryptography::tpm_policy::PCRS)
                    .filter(|pcr| bitmap[7 + usize::from(pcr / 8)] & (1 << (pcr % 8)) != 0)
                    .map(|pcr| {
                        (
                            Pcr::new(pcr).expect("a PCR of the bitmap"),
                            self.pcrs.get(&pcr).copied().unwrap_or([0; 32]),
                        )
                    })
                    .collect();
                self.selected
                    .push(values.keys().map(|pcr| pcr.index()).collect());
                self.sessions.insert(
                    handles[0],
                    atomos_cryptography::tpm_policy::pcr(&old, &values),
                );
                Ok(plain(&[]))
            }

            fn policy_authorise(
                &mut self,
                handles: &[u32],
                parameters: &[u8],
            ) -> Result<Vec<u8>, u32> {
                let old = self.session(handles[0])?;
                let mut reader = Reader { bytes: parameters };
                let mut field = |what| reader.sized(what).map(<[u8]>::to_vec);
                let approved = field("approved").map_err(|_| COMMAND_CODE)?;
                let reference = field("reference").map_err(|_| COMMAND_CODE)?;
                let key = field("name").map_err(|_| COMMAND_CODE)?;
                let ticket = reader.bytes;
                let approval = atomos_cryptography::tpm_policy::approval(
                    &<[u8; 32]>::try_from(approved.as_slice()).map_err(|_| COMMAND_CODE)?,
                    &reference,
                );
                let mut expected = 0x8022_u16.to_be_bytes().to_vec();
                expected.extend(0x4000_0001_u32.to_be_bytes());
                expected.extend(crate::tpm::sized(&ticketed(&approval, &key)));
                // The reference code's order: the approved policy held to the
                // session's first, then the ticket worked out again.
                if approved != old {
                    return Err(VALUE);
                }
                if ticket.get(2..6) == Some(&NULL_HIERARCHY.to_be_bytes())
                    || ticket != expected.as_slice()
                {
                    return Err(CHECK_TICKET);
                }
                self.sessions.insert(
                    handles[0],
                    atomos_cryptography::tpm_policy::authorise(&key, &reference),
                );
                self.authorised.push(handles[0]);
                Ok(plain(&[]))
            }

            fn policy_digest(&mut self, handles: &[u32]) -> Result<Vec<u8>, u32> {
                let mut digest = self.session(handles[0])?;
                if self
                    .misbehaves
                    .contains(&Misbehaviour::AuthorisationDiffers)
                    && self.authorised.contains(&handles[0])
                {
                    digest[0] ^= 1;
                }
                Ok(plain(&crate::tpm::sized(&digest)))
            }

            fn unseal(&mut self, handles: &[u32], session: Option<u32>) -> Result<Vec<u8>, u32> {
                let digest = self.session(session.ok_or(HANDLE)?)?;
                let Some(Kept::Sealed { policy, data }) = self.objects.get(&handles[0]).cloned()
                else {
                    return Err(HANDLE);
                };
                if policy != digest && !self.misbehaves.contains(&Misbehaviour::OpensAnything) {
                    if self.misbehaves.contains(&Misbehaviour::CountsFailures) {
                        self.lockout += 1;
                    }
                    return Err(POLICY_FAIL);
                }
                Ok(with_sessions(&[], &crate::tpm::sized(&data)))
            }

            fn flush(&mut self, parameters: &[u8]) -> Result<Vec<u8>, u32> {
                let handle = Reader { bytes: parameters }
                    .u32("handle")
                    .map_err(|_| COMMAND_CODE)?;
                let flushed = self.objects.remove(&handle).is_some()
                    || self.sessions.remove(&handle).is_some();
                if flushed { Ok(plain(&[])) } else { Err(HANDLE) }
            }

            fn capability(&mut self, parameters: &[u8]) -> Result<Vec<u8>, u32> {
                let mut reader = Reader { bytes: parameters };
                reader.u32("capability").map_err(|_| COMMAND_CODE)?;
                let property = reader.u32("property").map_err(|_| COMMAND_CODE)?;
                let value = if property == LOCKOUT_COUNTER {
                    self.lockout
                } else {
                    0
                };
                let mut answer = vec![0];
                answer.extend(6_u32.to_be_bytes());
                answer.extend(1_u32.to_be_bytes());
                answer.extend(property.to_be_bytes());
                answer.extend(value.to_be_bytes());
                Ok(plain(&answer))
            }

            fn test_parameters(&mut self, parameters: &[u8]) -> Result<Vec<u8>, u32> {
                if self
                    .supported
                    .iter()
                    .any(|supported| supported == parameters)
                {
                    Ok(plain(&[]))
                } else {
                    Err(KEY_SIZE)
                }
            }
        }

        /// The Name of the object whose public area is `public`.
        fn name(public: &[u8]) -> Vec<u8> {
            crate::tpm::commands::name(public)
        }

        /// What `TPM2_Create` and `TPM2_CreatePrimary` answer of the creation: an
        /// empty creation data and hash, and a null ticket.
        fn creation() -> Vec<u8> {
            let mut creation = vec![0, 0, 0, 0];
            creation.extend(0x8021_u16.to_be_bytes());
            creation.extend(NULL_HIERARCHY.to_be_bytes());
            creation.extend([0, 0]);
            creation
        }

        /// The simulated signature of the key named `name` over `digest`: a
        /// `TPMT_SIGNATURE` of RSASSA over SHA-256 holding a digest of both.
        pub(crate) fn signature(name: &[u8], digest: &[u8]) -> Vec<u8> {
            let mut signed = Framed::new("simulated TPM signature");
            signed.field(name).field(digest);
            let mut signature = vec![0x00, 0x14, 0x00, 0x0b];
            signature.extend(crate::tpm::sized(&signed.finish()));
            signature
        }

        /// The simulated ticket's digest of an approval checked by the key named
        /// `name`.
        fn ticketed(digest: &[u8], name: &[u8]) -> [u8; 32] {
            let mut ticket = Framed::new("simulated TPM ticket");
            ticket.field(digest).field(name);
            ticket.finish()
        }

        /// A response without an authorization area: `body` after the header.
        fn plain(body: &[u8]) -> Vec<u8> {
            crate::tpm::framed(0x8001, 0, body)
        }

        /// A response with an authorization area: the handles, the parameters'
        /// size, the parameters, and one empty session answer.
        fn with_sessions(handles: &[u32], parameters: &[u8]) -> Vec<u8> {
            let mut body: Vec<u8> = handles
                .iter()
                .flat_map(|handle| handle.to_be_bytes())
                .collect();
            body.extend(u32::try_from(parameters.len()).unwrap_or(0).to_be_bytes());
            body.extend(parameters);
            body.extend([0, 0, 0x01, 0, 0]);
            crate::tpm::framed(0x8002, 0, &body)
        }

        /// A refusal with `code`.
        fn refused(code: u32) -> Vec<u8> {
            crate::tpm::framed(0x8001, code, &[])
        }

        impl std::io::Write for Simulated {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                let code = bytes
                    .get(6..10)
                    .and_then(|code| <[u8; 4]>::try_from(code).ok())
                    .map(u32::from_be_bytes);
                self.pending = if code.is_some_and(|code| self.silent.contains(&code)) {
                    Vec::new()
                } else {
                    self.answer(bytes)
                };
                Ok(bytes.len())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        impl std::io::Read for Simulated {
            fn read(&mut self, into: &mut [u8]) -> std::io::Result<usize> {
                let count = self.pending.len().min(into.len());
                into[..count].copy_from_slice(&self.pending[..count]);
                self.pending.drain(..count);
                Ok(count)
            }
        }
    }
}
