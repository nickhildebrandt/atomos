// SPDX-License-Identifier: Apache-2.0

//! The guest's own programs of the store-key claim
//! (`tests/qemu/store_handed.rs`) and of the signer's exporter
//! (`tests/qemu/signer.rs`), one file with the standard library alone,
//! built by the test with `rustc` and written onto the machine:
//!
//! - `greeter <socket> <logins> <replies>`: the login screen, run in its
//!   unit, `atomos-greeter.service`. Each line written to the pipe
//!   `logins` is one login: the account, and the answers after it,
//!   separated by tabs. It is spoken to the login daemon at `socket` over
//!   Varlink, on a connection of its own -- `Begin` for the account, then
//!   `Answer` with each answer -- and each reply the daemon gave written to
//!   the pipe `replies` as a line of its own, the pipe closed after the
//!   last.
//! - `store <uid>`: a person's store, as its unit runs it: listening at
//!   `/run/atomos-credentials-store/<uid>/key`, it says systemd it is ready
//!   (`READY=1`) once it listens; each connection that hands it the byte
//!   the login daemon sends beside a key is answered with the byte that
//!   says it took it, and said on standard output.
//! - `idle`: a store that never listens: ready at once, and nothing after.
//! - `dictionary-attack <tries> <recovery> <lockout>`: the TPM's
//!   dictionary-attack protection set as REQ-VAULT-98 sets a machine's --
//!   what M8.21 lays, before which a TPM has its maker's --, by
//!   `TPM2_DictionaryAttackParameters` under the lockout hierarchy's empty
//!   authorization, sent to `/dev/tpmrm0` as bytes: the machine has no
//!   `tpm2-tools`.
//! - `lockout-authorization <text>`: the lockout hierarchy's
//!   authorization set to `text`, as a machine's is set (REQ-VAULT-98), by
//!   `TPM2_HierarchyChangeAuth` under its empty authorization, sent as
//!   bytes as above; after it the dictionary-attack protection can no
//!   longer be set here.
//! - `guessed`: one wrong authorization the TPM counts as a
//!   dictionary-attack failure -- of an NV index the program defines under
//!   a password of its own --; the hierarchies' are not counted.
//! - `failures`: the TPM's count of authorization failures,
//!   `TPM_PT_LOCKOUT_COUNTER`, asked by `TPM2_GetCapability` and printed.
//! - `created <parent> <attributes> <public> <private>`: an ECDSA key on
//!   P-256 with SHA-256, of the object attributes `attributes`, made by
//!   `TPM2_Create` under the persistent key at `parent` -- the storage key
//!   systemd puts at the TCG's handle --, both in hexadecimal, as bytes to
//!   `/dev/tpmrm0`, outside the signer and outside atomos's
//!   binding of the TPM's software stack -- the signer test's oracle; its
//!   two halves written as `TPM2B_PUBLIC` to `public` and `TPM2B_PRIVATE`
//!   to `private`, as `tpm2_create -u -r` writes them.

#[path = "../common/io_said.rs"]
mod io_said;

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::os::unix::net::{UnixDatagram, UnixListener, UnixStream};
use std::process::ExitCode;

use io_said::io_said;

/// What the login daemon sends beside a person's key
/// (`atomos_login::store_key::HANDING`).
const HANDING_BYTE: u8 = b'S';

/// What a store answers once it took the key
/// (`atomos_login::store_key::TAKEN`).
const TAKEN_BYTE: u8 = b'T';

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let ran = match arguments.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["greeter", socket, logins, replies] => greeter_logins(socket, logins, replies),
        ["store", uid] => store_listening(uid),
        ["idle"] => idle_store(),
        ["dictionary-attack", tries, recovery, lockout] => {
            dictionary_attack(tries, recovery, lockout)
        }
        ["lockout-authorization", text] => lockout_authorization(text),
        ["guessed"] => guessed_wrong(),
        ["failures"] => lockout_counter_said(),
        ["created", parent, attributes, public, private] => {
            made_by_the_tpm(parent, attributes, public, private)
        }
        _ => {
            eprintln!(
                "usage: guest greeter <socket> <logins> <replies> | store <uid> | idle | \
                 dictionary-attack <tries> <recovery> <lockout> | \
                 lockout-authorization <text> | guessed | failures | \
                 created <parent> <attributes> <public> <private>"
            );
            return ExitCode::from(2);
        }
    };
    match ran {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("guest: {}", io_said(&error));
            ExitCode::FAILURE
        }
    }
}

/// The login screen: each login read from `logins` spoken to the daemon at
/// `socket`, its replies written to `replies`, until the machine stops it.
fn greeter_logins(socket: &str, logins: &str, replies: &str) -> std::io::Result<()> {
    loop {
        let read = BufReader::new(std::fs::File::open(logins)?);
        for line in read.lines() {
            let line = line?;
            let mut fields = line.split('\t');
            let Some(account) = fields.next() else {
                continue;
            };
            let said = one_login(socket, account, fields)?;
            let mut out = std::fs::OpenOptions::new().write(true).open(replies)?;
            for reply in said {
                writeln!(out, "REPLY {reply}")?;
            }
        }
    }
}

/// One login of `account` on a connection of its own: `Begin`, then
/// `Answer` with each of `answers`; each reply as the daemon wrote it.
fn one_login<'a>(
    socket: &str,
    account: &str,
    answers: impl Iterator<Item = &'a str>,
) -> std::io::Result<Vec<String>> {
    let stream = UnixStream::connect(socket)?;
    let mut read = BufReader::new(stream.try_clone()?);
    let mut stream = stream;
    let mut said = Vec::new();
    let begin = format!(
        "{{\"method\":\"de.ts13.atomos.Login.Begin\",\"parameters\":{{\"account\":{}}}}}",
        json_string(account)
    );
    for call in std::iter::once(begin).chain(answers.map(|answer| {
        format!(
            "{{\"method\":\"de.ts13.atomos.Login.Answer\",\"parameters\":{{\"answer\":{}}}}}",
            json_string(answer)
        )
    })) {
        stream.write_all(call.as_bytes())?;
        stream.write_all(&[0])?;
        let mut reply = Vec::new();
        read.read_until(0, &mut reply)?;
        if reply.pop() != Some(0) {
            said.push("the daemon closed the connection".to_owned());
            break;
        }
        said.push(String::from_utf8_lossy(&reply).into_owned());
    }
    Ok(said)
}

/// `text` as a JSON string.
fn json_string(text: &str) -> String {
    let mut quoted = String::from("\"");
    for character in text.chars() {
        match character {
            '"' => quoted.push_str("\\\""),
            '\\' => quoted.push_str("\\\\"),
            control if u32::from(control) < 0x20 => {
                quoted.push_str(&format!("\\u{:04x}", u32::from(control)));
            }
            other => quoted.push(other),
        }
    }
    quoted.push('"');
    quoted
}

/// `READY=1` said to systemd at `$NOTIFY_SOCKET`: a path, or a name in the
/// abstract namespace where it begins with `@`.
fn ready() -> std::io::Result<()> {
    use std::os::linux::net::SocketAddrExt as _;
    let Some(place) = std::env::var_os("NOTIFY_SOCKET") else {
        return Ok(());
    };
    let place = place.to_string_lossy().into_owned();
    let address = match place.strip_prefix('@') {
        Some(name) => std::os::unix::net::SocketAddr::from_abstract_name(name.as_bytes())?,
        None => std::os::unix::net::SocketAddr::from_pathname(&place)?,
    };
    UnixDatagram::unbound()?.send_to_addr(b"READY=1", &address)?;
    Ok(())
}

/// The store of `uid`: listening at its place, ready, and each hand-over
/// answered and said.
fn store_listening(uid: &str) -> std::io::Result<()> {
    let place = format!("/run/atomos-credentials-store/{uid}/key");
    let listener = UnixListener::bind(&place)?;
    ready()?;
    for connection in listener.incoming() {
        let mut connection = connection?;
        let mut handing = [0_u8; 1];
        connection.read_exact(&mut handing)?;
        if handing == [HANDING_BYTE] {
            connection.write_all(&[TAKEN_BYTE])?;
            println!("STORE taken by the store of {uid} at {place}");
        } else {
            println!("STORE handed {handing:?}, not a key");
        }
    }
    Ok(())
}

/// A store that never listens: ready, and parked until it is stopped.
fn idle_store() -> std::io::Result<()> {
    ready()?;
    loop {
        std::thread::park();
    }
}

/// The TPM's resource manager.
const TPM: &str = "/dev/tpmrm0";

/// `command` sent to the TPM, its answer's parameters after the header
/// back, where it answered `TPM_RC_SUCCESS`.
fn asked_the_tpm(command: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut tpm = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(TPM)?;
    tpm.write_all(command)?;
    let mut answer = vec![0_u8; 4096];
    let length = tpm.read(&mut answer)?;
    answer.truncate(length);
    let code = word(&answer, 6);
    match code {
        Some(0) => Ok(answer.split_off(10)),
        _ => Err(std::io::Error::other(format!(
            "the TPM answered {answer:02x?}"
        ))),
    }
}

/// The big-endian word of `bytes` at `at`, where it has one.
fn word(bytes: &[u8], at: usize) -> Option<u32> {
    bytes
        .get(at..at + 4)
        .and_then(|word| <[u8; 4]>::try_from(word).ok())
        .map(u32::from_be_bytes)
}

/// A command of `code` with `body` after it, its header's tag `tag`.
fn tpm_command(tag: u16, code: u32, body: &[u8]) -> Vec<u8> {
    let size = u32::try_from(10 + body.len()).unwrap_or(u32::MAX);
    let mut command = Vec::new();
    command.extend_from_slice(&tag.to_be_bytes());
    command.extend_from_slice(&size.to_be_bytes());
    command.extend_from_slice(&code.to_be_bytes());
    command.extend_from_slice(body);
    command
}

/// `TPM2_DictionaryAttackParameters` (TPM 2.0 Part 3, §25.3) under
/// `TPM_RH_LOCKOUT`'s empty authorization: `tries`, `recovery` seconds,
/// `lockout` seconds.
fn dictionary_attack(tries: &str, recovery: &str, lockout: &str) -> std::io::Result<()> {
    let number = |text: &str| {
        text.parse::<u32>()
            .map_err(|_| std::io::Error::other(format!("not a number: {text}")))
    };
    let mut body = Vec::new();
    // TPM_RH_LOCKOUT.
    body.extend_from_slice(&0x4000_000A_u32.to_be_bytes());
    // One password session, TPM_RS_PW, with no nonce, no attributes and
    // the empty authorization: nine bytes.
    body.extend_from_slice(&9_u32.to_be_bytes());
    body.extend_from_slice(&0x4000_0009_u32.to_be_bytes());
    body.extend_from_slice(&[0, 0, 0, 0, 0]);
    for value in [number(tries)?, number(recovery)?, number(lockout)?] {
        body.extend_from_slice(&value.to_be_bytes());
    }
    // TPM_ST_SESSIONS, TPM_CC_DictionaryAttackParameters.
    asked_the_tpm(&tpm_command(0x8002, 0x0000_013A, &body))?;
    println!("DICTIONARY-ATTACK set");
    Ok(())
}

/// `TPM2_HierarchyChangeAuth` (TPM 2.0 Part 3, §24.8) of `TPM_RH_LOCKOUT`
/// under its empty authorization: its new authorization `text`.
fn lockout_authorization(text: &str) -> std::io::Result<()> {
    let size = u16::try_from(text.len())
        .ok()
        .filter(|size| *size <= 64)
        .ok_or_else(|| std::io::Error::other("an authorization of 64 bytes at most"))?;
    let mut body = Vec::new();
    // TPM_RH_LOCKOUT.
    body.extend_from_slice(&0x4000_000A_u32.to_be_bytes());
    // One password session, TPM_RS_PW, with the empty authorization, as
    // in `dictionary_attack`.
    body.extend_from_slice(&9_u32.to_be_bytes());
    body.extend_from_slice(&0x4000_0009_u32.to_be_bytes());
    body.extend_from_slice(&[0, 0, 0, 0, 0]);
    // newAuth, a TPM2B_AUTH.
    body.extend_from_slice(&size.to_be_bytes());
    body.extend_from_slice(text.as_bytes());
    // TPM_ST_SESSIONS, TPM_CC_HierarchyChangeAuth.
    asked_the_tpm(&tpm_command(0x8002, 0x0000_0129, &body))?;
    println!("LOCKOUT-AUTHORIZATION set");
    Ok(())
}

/// An NV index of the guest's own, under dictionary-attack protection.
const GUESSED_INDEX: u32 = 0x0100_5348;

/// One password session, `TPM_RS_PW`, with no nonce and no attributes,
/// under `authorization`: a command's authorization area, its size first.
fn password_session(authorization: &[u8]) -> Vec<u8> {
    let size = u16::try_from(authorization.len()).unwrap_or(u16::MAX);
    let mut area = Vec::new();
    area.extend_from_slice(&(9 + u32::from(size)).to_be_bytes());
    area.extend_from_slice(&0x4000_0009_u32.to_be_bytes());
    area.extend_from_slice(&[0, 0, 0]);
    area.extend_from_slice(&size.to_be_bytes());
    area.extend_from_slice(authorization);
    area
}

/// One wrong authorization the TPM counts: an NV index of one byte defined
/// under the owner's empty authorization (`TPM2_NV_DefineSpace`), its own
/// authorization `right` and no `TPMA_NV_NO_DA`, then written under
/// another (`TPM2_NV_Write`): refused, `TPM_RC_AUTH_FAIL` or
/// `TPM_RC_BAD_AUTH` of its one session.
fn guessed_wrong() -> std::io::Result<()> {
    let mut define = Vec::new();
    // TPM_RH_OWNER, under its empty authorization.
    define.extend_from_slice(&0x4000_0001_u32.to_be_bytes());
    define.extend_from_slice(&password_session(b""));
    // auth, a TPM2B_AUTH.
    define.extend_from_slice(&5_u16.to_be_bytes());
    define.extend_from_slice(b"right");
    // publicInfo: the index, SHA-256, TPMA_NV_AUTHWRITE | TPMA_NV_AUTHREAD,
    // no policy, one byte.
    let mut public = Vec::new();
    public.extend_from_slice(&GUESSED_INDEX.to_be_bytes());
    public.extend_from_slice(&0x000B_u16.to_be_bytes());
    public.extend_from_slice(&0x0004_0004_u32.to_be_bytes());
    public.extend_from_slice(&0_u16.to_be_bytes());
    public.extend_from_slice(&1_u16.to_be_bytes());
    let size = u16::try_from(public.len()).unwrap_or(u16::MAX);
    define.extend_from_slice(&size.to_be_bytes());
    define.extend_from_slice(&public);
    // TPM_ST_SESSIONS, TPM_CC_NV_DefineSpace.
    asked_the_tpm(&tpm_command(0x8002, 0x0000_012A, &define))?;
    let mut write = Vec::new();
    // authHandle and nvIndex, the index both.
    write.extend_from_slice(&GUESSED_INDEX.to_be_bytes());
    write.extend_from_slice(&GUESSED_INDEX.to_be_bytes());
    write.extend_from_slice(&password_session(b"wrong"));
    // data, one byte, at offset 0.
    write.extend_from_slice(&[0, 1, 0x2A, 0, 0]);
    let mut tpm = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(TPM)?;
    // TPM_ST_SESSIONS, TPM_CC_NV_Write.
    tpm.write_all(&tpm_command(0x8002, 0x0000_0137, &write))?;
    let mut answer = vec![0_u8; 4096];
    let length = tpm.read(&mut answer)?;
    answer.truncate(length);
    // A format-one code, its session's number and the parameter bit left
    // out; or TPM_RC_LOCKOUT, where the TPM was in its lockout already.
    match word(&answer, 6).map(|code| if code == 0x921 { code } else { code & 0x0BF }) {
        Some(0x08E | 0x0A2 | 0x921) => {
            println!("GUESSED refused");
            Ok(())
        }
        _ => Err(std::io::Error::other(format!(
            "the TPM answered {answer:02x?}"
        ))),
    }
}

/// `TPM_PT_LOCKOUT_COUNTER`, asked by `TPM2_GetCapability` (TPM 2.0 Part
/// 3, §30.2) and printed as `FAILURES <count>`.
fn lockout_counter_said() -> std::io::Result<()> {
    let mut body = Vec::new();
    // TPM_CAP_TPM_PROPERTIES, TPM_PT_LOCKOUT_COUNTER, one property.
    for value in [6_u32, 0x0000_020E, 1] {
        body.extend_from_slice(&value.to_be_bytes());
    }
    // TPM_ST_NO_SESSIONS, TPM_CC_GetCapability.
    let answer = asked_the_tpm(&tpm_command(0x8001, 0x0000_017A, &body))?;
    // moreData, the capability, the count, the property, its value.
    let value = word(&answer, 9)
        .filter(|property| *property == 0x0000_020E)
        .and_then(|_| word(&answer, 13))
        .ok_or_else(|| std::io::Error::other(format!("no lockout counter in {answer:02x?}")))?;
    println!("FAILURES {value}");
    Ok(())
}

/// `TPM2_Create` (TPM 2.0 Part 3, §12.1) under the empty authorization of
/// the persistent key at `parent`: an ECDSA key on NIST P-256 with
/// SHA-256, no symmetric part, no key derivation and no policy, of the
/// object attributes `attributes`, both in hexadecimal; its `outPublic`
/// written to `public` and its `outPrivate` to `private`, each as the
/// TPM2B it answered.
fn made_by_the_tpm(
    parent: &str,
    attributes: &str,
    public: &str,
    private: &str,
) -> std::io::Result<()> {
    let hexadecimal = |text: &str| {
        u32::from_str_radix(text.trim_start_matches("0x"), 16)
            .map_err(|_| std::io::Error::other(format!("not hexadecimal: {text}")))
    };
    let parent = hexadecimal(parent)?;
    let attributes = hexadecimal(attributes)?;
    let mut area = Vec::new();
    // TPM_ALG_ECC, nameAlg TPM_ALG_SHA256, the attributes, no authPolicy.
    area.extend_from_slice(&0x0023_u16.to_be_bytes());
    area.extend_from_slice(&0x000B_u16.to_be_bytes());
    area.extend_from_slice(&attributes.to_be_bytes());
    area.extend_from_slice(&0_u16.to_be_bytes());
    // TPMS_ECC_PARMS: symmetric TPM_ALG_NULL; scheme TPM_ALG_ECDSA of
    // TPM_ALG_SHA256; curve TPM_ECC_NIST_P256; kdf TPM_ALG_NULL.
    for value in [0x0010_u16, 0x0018, 0x000B, 0x0003, 0x0010] {
        area.extend_from_slice(&value.to_be_bytes());
    }
    // unique: a TPMS_ECC_POINT of two empty coordinates.
    area.extend_from_slice(&[0, 0, 0, 0]);
    let size = u16::try_from(area.len()).unwrap_or(u16::MAX);
    let mut body = Vec::new();
    body.extend_from_slice(&parent.to_be_bytes());
    body.extend_from_slice(&password_session(b""));
    // inSensitive: a TPM2B_SENSITIVE_CREATE of no userAuth and no data.
    body.extend_from_slice(&[0, 4, 0, 0, 0, 0]);
    // inPublic, a TPM2B_PUBLIC.
    body.extend_from_slice(&size.to_be_bytes());
    body.extend_from_slice(&area);
    // outsideInfo, empty; creationPCR, a TPML_PCR_SELECTION of none.
    body.extend_from_slice(&0_u16.to_be_bytes());
    body.extend_from_slice(&0_u32.to_be_bytes());
    // TPM_ST_SESSIONS, TPM_CC_Create.
    let answer = asked_the_tpm(&tpm_command(0x8002, 0x0000_0153, &body))?;
    // parameterSize, then outPrivate and outPublic, each a TPM2B.
    let sized = |at: usize| {
        answer
            .get(at..at + 2)
            .and_then(|size| <[u8; 2]>::try_from(size).ok())
            .map(|size| usize::from(u16::from_be_bytes(size)))
            .and_then(|size| answer.get(at..at + 2 + size))
            .ok_or_else(|| std::io::Error::other(format!("no TPM2B at {at} of {answer:02x?}")))
    };
    let made_private = sized(4)?;
    let made_public = sized(4 + made_private.len())?;
    std::fs::write(public, made_public)?;
    std::fs::write(private, made_private)?;
    println!("CREATED {attributes:#010x}");
    Ok(())
}
