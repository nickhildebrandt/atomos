// SPDX-License-Identifier: Apache-2.0

//! A software TPM a test asks as a program of atomos asks the machine's,
//! and the image's PCR-policy key a test signs a moment with (decision 0065):
//! `swtpm` on the loopback address -- the TPM Software Stack's swtpm TCTI
//! reaches an emulator over TCP alone, its control channel on the port after
//! the commands' --, `tpm2-tools` to give it a state, OpenSSL to make and
//! sign with a key of the run's own -- RSA for the image's PCR-policy key,
//! ECDSA P-256 for the seal's root's approvals. The programs are the test's oracles'
//! (§3): a test that starts one runs in the mechanism stage.

use std::io::Write as _;
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::{Arc, Mutex};

use atomos_cryptography::tls::Uninterrupted;

use crate::timeout::Timeout;

/// The two storage parents a machine may keep at the TCG's storage root
/// key handle: systemd's template (ECC P-256, `systemd-tpm2-setup`) and the
/// TCG's, which Windows persists (RSA-2048).
pub const PARENTS: [&str; 2] = ["ecc256:aes128cfb", "rsa2048:aes128cfb"];

/// A storage key's attributes, as both templates make them.
pub const STORAGE: &str =
    "fixedtpm|fixedparent|sensitivedataorigin|userwithauth|restricted|decrypt|noda";

/// The TCG's storage root key handle.
const STORAGE_ROOT_KEY: &str = "0x81000001";

/// A software TPM of a test's own, served on the loopback address.
#[derive(Debug)]
pub struct Emulator {
    /// The emulator's process.
    process: crate::run::Kept,
    /// Its state's directory.
    state: PathBuf,
    /// The port its commands are sent to; its control channel is the next.
    port: u16,
}

impl Emulator {
    /// A TPM started afresh in `directory`, as a firmware starts one.
    ///
    /// # Panics
    ///
    /// Where `swtpm` does not start, or does not listen within
    /// [`crate::timeout::Timeout::Start`].
    #[must_use]
    pub fn started(directory: &Path) -> Self {
        let state = directory.join("state");
        std::fs::create_dir_all(&state).expect("a directory");
        Self::on(state)
    }

    /// A TPM powered on afresh in `directory` and not started: it answers
    /// `TPM_RC_INITIALIZE` to every command until a `TPM2_Startup`, which a
    /// test sends as a firmware would.
    ///
    /// # Panics
    ///
    /// As [`Self::started`].
    #[must_use]
    pub fn unstarted(directory: &Path) -> Self {
        let state = directory.join("state");
        std::fs::create_dir_all(&state).expect("a directory");
        Self::powered(state, Startup::Left)
    }

    /// A TPM manufactured as a PC's in `directory` and started: `swtpm_setup`
    /// told what `atomos test` tells it for every machine
    /// (`atomos_qemu::tpm::Tpm::manufacture`) -- an RSA-2048 and an ECC
    /// P-384 endorsement key, each certified by a certificate authority of
    /// the run's own and kept at its handle, their certificates in NV at
    /// the TCG's indices, and the platform's --, then [`Self::on`] its
    /// state. The endorsement keys' maker the oracle an endorsement key
    /// atomos makes from a template is held to.
    ///
    /// # Panics
    ///
    /// Where the directory cannot be readied, or `swtpm_setup` fails.
    #[must_use]
    pub fn manufactured(directory: &Path) -> Self {
        use atomos_qemu::tpm::{MANUFACTURING_ENVIRONMENT, SWTPM_SETUP, Tpm};
        let tpm = Tpm::named(directory, "manufactured").expect("a TPM's name");
        tpm.manufacturer()
            .readied()
            .expect("the manufacturer readied");
        tpm.readied().expect("the TPM's directory readied");
        let mut setup = crate::run::command(SWTPM_SETUP);
        setup
            .args(tpm.manufacture())
            .current_dir(tpm.directory())
            .env_clear()
            .envs(MANUFACTURING_ENVIRONMENT);
        let out = setup.output().expect("swtpm_setup runs");
        assert!(
            out.status.success(),
            "swtpm_setup: {out:?}, its log: {}",
            std::fs::read_to_string(tpm.log()).unwrap_or_default()
        );
        Self::on(tpm.state())
    }

    /// The TPM whose state is in `state` started -- after a power loss,
    /// where it ran before: no `TPM2_Shutdown` was sent.
    ///
    /// # Panics
    ///
    /// As [`Self::started`].
    #[must_use]
    pub fn on(state: PathBuf) -> Self {
        Self::powered(state, Startup::Sent)
    }

    /// The TPM whose state is in `state` powered on, started as `startup`
    /// says.
    fn powered(state: PathBuf, startup: Startup) -> Self {
        // The commands' port is the one proven its own; the control
        // channel's is the next, and one taken there ends the emulator,
        // which is started again on another.
        let (process, port) = crate::listening::started(
            crate::listening::Transport::Tcp,
            |port| served_on(&state, port, startup),
            crate::run::Kept::id,
        )
        .expect("swtpm listens");
        Self {
            process,
            state,
            port,
        }
    }

    /// The port its commands are sent to.
    #[must_use]
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Its address, as `tpm2-tools` and systemd are told it.
    #[must_use]
    pub fn tcti(&self) -> String {
        format!("swtpm:host=127.0.0.1,port={}", self.port)
    }

    /// `tpm2-tools`' `program` run with `arguments` against this TPM, which
    /// must succeed.
    ///
    /// # Panics
    ///
    /// Where it does not.
    pub fn tool(&self, program: &str, arguments: &[&str]) {
        let _printed = self.asked(program, arguments);
    }

    /// What `tpm2-tools`' `program` printed, asked with `arguments` of this
    /// TPM, which must succeed.
    ///
    /// # Panics
    ///
    /// Where it does not.
    #[must_use]
    pub fn asked(&self, program: &str, arguments: &[&str]) -> Output {
        let out = crate::run::command(program)
            .env("TPM2TOOLS_TCTI", self.tcti())
            .args(arguments)
            .output()
            .expect("tpm2-tools run");
        assert!(out.status.success(), "{program} {arguments:?}: {out:?}");
        out
    }

    /// `pcr` extended with the SHA-256 of `event`, as a measurement is.
    pub fn extend(&self, pcr: u8, event: &[u8]) {
        self.tool(
            "tpm2_pcrextend",
            &[&format!(
                "{pcr}:sha256={}",
                atomos_hexadecimal::encode(atomos_cryptography::digest::standard(
                    atomos_cryptography::digest::Standard::TcgPcClientEvent,
                    event
                ))
            )],
        );
    }

    /// A storage key of `template` made and kept at the TCG's storage root
    /// key handle, as systemd's units or Windows keep one.
    pub fn with_parent(&self, template: &str, directory: &Path) {
        let context = directory.join("parent.ctx").display().to_string();
        self.tool(
            "tpm2_createprimary",
            &["-C", "o", "-G", template, "-a", STORAGE, "-c", &context],
        );
        self.tool(
            "tpm2_evictcontrol",
            &["-C", "o", "-c", &context, STORAGE_ROOT_KEY],
        );
        self.tool("tpm2_flushcontext", &["-t"]);
    }

    /// The emulator ended as power is lost -- no `TPM2_Shutdown` -- and its
    /// state's directory, to be started [`Self::on`] again.
    #[must_use]
    pub fn lost_power(mut self) -> PathBuf {
        self.ended();
        std::mem::take(&mut self.state)
    }

    /// The emulator ended, and waited for.
    fn ended(&mut self) {
        self.process.stop();
    }
}

impl Drop for Emulator {
    fn drop(&mut self) {
        self.ended();
    }
}

/// What `openssl` printed, run with `arguments`, which must succeed.
fn openssl(arguments: &[&str]) -> Vec<u8> {
    let out = crate::run::command("openssl")
        .args(arguments)
        .output()
        .expect("openssl runs");
    assert!(out.status.success(), "openssl {arguments:?}: {out:?}");
    out.stdout
}

/// Whether OpenSSL's own verifier, the reference, takes `signature` (DER)
/// as an ECDSA signature of `message` over `digest` (`sha256`, `sha384`)
/// by `key`, a `SubjectPublicKeyInfo` in DER -- each laid in `directory`.
///
/// # Panics
///
/// Where `directory` cannot be written.
#[must_use]
pub fn verified_by_openssl(
    key: &[u8],
    digest: &str,
    message: &[u8],
    signature: &[u8],
    directory: &Path,
) -> bool {
    let at = |name: &str, bytes: &[u8]| {
        let path = directory.join(name);
        std::fs::write(&path, bytes).expect("written");
        path.display().to_string()
    };
    let (key, message, signature) = (
        at("verified.der", key),
        at("verified.message", message),
        at("verified.signature", signature),
    );
    crate::run::command("openssl")
        .args([
            "dgst",
            &format!("-{digest}"),
            "-verify",
            &key,
            "-keyform",
            "DER",
        ])
        .args(["-signature", &signature, &message])
        .output()
        .expect("openssl runs")
        .status
        .success()
}

/// An image's PCR-policy key, made for the run by OpenSSL: RSA-2048 with
/// the exponent 65537, as decision 0065 has it.
#[derive(Debug)]
pub struct PolicyKey {
    /// The private key's file, PEM.
    private: PathBuf,
    /// The public half's file, PEM: what `.pcrpkey` carries.
    public: PathBuf,
}

impl PolicyKey {
    /// A key made in `directory` under `name`.
    #[must_use]
    pub fn made(directory: &Path, name: &str) -> Self {
        let private = directory.join(format!("{name}.pem"));
        let public = directory.join(format!("{name}.pub.pem"));
        let (private_path, public_path) =
            (private.display().to_string(), public.display().to_string());
        let _private = openssl(&[
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
            "-out",
            &private_path,
        ]);
        let _public = openssl(&[
            "pkey",
            "-in",
            &private_path,
            "-pubout",
            "-out",
            &public_path,
        ]);
        Self { private, public }
    }

    /// The public half's file.
    #[must_use]
    pub fn public(&self) -> &Path {
        &self.public
    }

    /// `approved`, a policy digest, signed as the build signs PCR 11's --
    /// RSASSA-PKCS1-v1_5 over SHA-256 of it -- and written as systemd-measure
    /// writes it, under `fingerprint`, the key's as `.pcrsig` names it.
    ///
    /// # Panics
    ///
    /// Where `directory` cannot be written, OpenSSL does not sign, or the
    /// JSON writer refuses the `.pcrsig`, saying its error whole.
    #[must_use]
    pub fn signed(&self, approved: &[u8; 32], fingerprint: &[u8; 32], directory: &Path) -> Vec<u8> {
        self.signed_under(approved, b"", fingerprint, directory)
    }

    /// `approved` signed under the policy reference `reference`: over
    /// SHA-256 of the policy followed by the reference (TPM 2.0 Part 3,
    /// §23.16's `aHash`) -- what [`Self::signed`] makes for the empty one --,
    /// written as [`Self::signed`] writes it.
    ///
    /// # Panics
    ///
    /// As [`Self::signed`].
    #[must_use]
    pub fn signed_under(
        &self,
        approved: &[u8; 32],
        reference: &[u8],
        fingerprint: &[u8; 32],
        directory: &Path,
    ) -> Vec<u8> {
        let signature = self.signature_under(approved, reference, directory);
        let signed = atomos_image::pcr::Signed {
            fingerprint: *fingerprint,
            policy: *approved,
            signature,
        };
        atomos_image::pcr::written(&[signed])
            .unwrap_or_else(|why| panic!(".pcrsig written: {}", atomos_error::said(&why)))
    }

    /// The signature [`Self::signed_under`] writes, as it is:
    /// RSASSA-PKCS1-v1_5 over SHA-256 of `approved` followed by
    /// `reference`, made by OpenSSL -- an approval as `TPM2_VerifySignature`
    /// takes it for `TPM2_PolicyAuthorize`.
    ///
    /// # Panics
    ///
    /// As [`Self::signed`].
    #[must_use]
    pub fn signature_under(
        &self,
        approved: &[u8; 32],
        reference: &[u8],
        directory: &Path,
    ) -> Vec<u8> {
        let policy = directory.join("approved");
        std::fs::write(&policy, [approved.as_slice(), reference].concat()).expect("written");
        openssl(&[
            "dgst",
            "-sha256",
            "-sign",
            &self.private.display().to_string(),
            &policy.display().to_string(),
        ])
    }
}

/// An ECDSA key of NIST P-256 made for the run by OpenSSL: a key that
/// approves a policy of the seal's root (`atomos_cryptography::tpm_policy::
/// root`) -- the project's top key's TPM form, a machine's authorising
/// key, an image signer or a one-time key -- as `TPM2_VerifySignature`
/// checks it.
#[derive(Debug)]
pub struct ApprovingKey {
    /// The private key's file, PEM.
    private: PathBuf,
    /// The public half, a `SubjectPublicKeyInfo` in DER.
    public: Vec<u8>,
}

impl ApprovingKey {
    /// A key made in `directory` under `name`.
    ///
    /// # Panics
    ///
    /// Where OpenSSL does not make it.
    #[must_use]
    pub fn made(directory: &Path, name: &str) -> Self {
        let private = directory.join(format!("{name}.pem"));
        let path = private.display().to_string();
        let _private = openssl(&[
            "genpkey",
            "-algorithm",
            "EC",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-out",
            &path,
        ]);
        let public = openssl(&["pkey", "-in", &path, "-pubout", "-outform", "DER"]);
        Self { private, public }
    }

    /// The public half, a `SubjectPublicKeyInfo` in DER.
    #[must_use]
    pub fn public(&self) -> &[u8] {
        &self.public
    }

    /// `digest` signed as it stands -- ECDSA over the digest given, no
    /// hash of it taken again, as `TPM2_VerifySignature` checks an
    /// approval's `aHash` --, laid in `directory`: the signature's `r`
    /// and `s`, big-endian.
    ///
    /// # Panics
    ///
    /// Where `directory` cannot be written, OpenSSL does not sign, or its
    /// signature is no DER `ECDSA-Sig-Value`.
    #[must_use]
    pub fn signed(&self, digest: &[u8; 32], directory: &Path) -> (Vec<u8>, Vec<u8>) {
        let input = directory.join("approval.digest");
        std::fs::write(&input, digest).expect("written");
        let signature = openssl(&[
            "pkeyutl",
            "-sign",
            "-inkey",
            &self.private.display().to_string(),
            "-in",
            &input.display().to_string(),
        ]);
        atomos_cryptography::public_key::ecdsa_integers(&signature).expect("an ECDSA signature")
    }
}

/// `TPM_CC_NV_Increment` (TPM 2.0 Part 2, §6.5.2).
pub const TPM_CC_NV_INCREMENT: u32 = 0x0000_0134;
/// `TPM_CC_NV_Write`.
pub const TPM_CC_NV_WRITE: u32 = 0x0000_0137;
/// `TPM_CC_NV_Read`.
pub const TPM_CC_NV_READ: u32 = 0x0000_014e;
/// `TPM_CC_Sign`.
pub const TPM_CC_SIGN: u32 = 0x0000_015d;
/// `TPM_CC_NV_ReadPublic`.
pub const TPM_CC_NV_READ_PUBLIC: u32 = 0x0000_0169;
/// `TPM_CC_StartAuthSession`.
pub const TPM_CC_START_AUTH_SESSION: u32 = 0x0000_0176;
/// `TPM_CC_GetCapability`.
pub const TPM_CC_GET_CAPABILITY: u32 = 0x0000_017a;
/// `TPM_CC_PCR_Extend`.
pub const TPM_CC_PCR_EXTEND: u32 = 0x0000_0182;
/// `TPM_RC_FAILURE`: the TPM is in failure mode (TPM 2.0 Part 2, §6.6.3).
pub const TPM_RC_FAILURE: u32 = 0x0000_0101;
/// `TPM_RC_PCR_CHANGED`: a PCR was measured while the policy session was
/// open, which the session's caller starts again.
pub const TPM_RC_PCR_CHANGED: u32 = 0x0000_0128;
/// `TPM_RC_TESTING`: the TPM is testing itself and cannot do the command
/// yet -- a warning the TPM stack sends the command again on, some times.
pub const TPM_RC_TESTING: u32 = 0x0000_090a;
/// `TPM_RC_NV_RATE`: the TPM limits its rate of NV writes, and refuses
/// this one for now.
pub const TPM_RC_NV_RATE: u32 = 0x0000_0920;
/// `TPM_RC_RETRY`: the TPM asks for the command again -- a warning the TPM
/// stack sends it again on, some times.
pub const TPM_RC_RETRY: u32 = 0x0000_0922;

/// What [`Interposed`] answers itself: for a command's code, the response
/// code it refuses it with, or nothing, where the emulator answers.
type Answering = Box<dyn FnMut(u32) -> Option<u32> + Send>;

/// What [`Interposed`] measures itself: for a command's code, the PCR it
/// extends before it hands the command on, or none.
type Measuring = Box<dyn FnMut(u32) -> Option<u8> + Send>;

/// What [`Interposed`] hands back in place of the TPM's answer: for the
/// command, as the wire carried it, and the TPM's answer, the answer the
/// program is sent.
type Rewriting = Box<dyn FnMut(&[u8], Vec<u8>) -> Vec<u8> + Send>;

/// Every answer the TPM behind an [`Interposed`] gave, by its command's
/// code, in order.
type Heard = Mutex<Vec<(u32, Vec<u8>)>>;

/// A TPM whose answers a test chooses: a stand-in on the loopback address
/// in front of an [`Emulator`], both its channels, handing each command on
/// and its answer back -- but a command [`Self::answering`] names, which it
/// answers itself with that response code alone, as a TPM refusing it does
/// (TPM 2.0 Part 1, §18: a response of ten bytes, `TPM_ST_NO_SESSIONS`, its
/// size and the code): the fault a sound emulator never answers, where the
/// program asks (fault injection). A refusal carries no session, so a
/// salted session's answers, which the emulator signs, are never forged.
/// And a PCR it extends itself before a command [`Self::measuring`] names,
/// as a kernel measuring beside the program does: the TPM itself then
/// answers the command as one measured into during its session does. And
/// an answer of the TPM's it rewrites before the program reads it, where
/// [`Self::rewriting`] says so: what an attacker on the bus between the
/// processor and the TPM can do to an answer no session protects.
pub struct Interposed {
    /// The port of its commands; its control channel is at the next.
    port: u16,
    /// The code of every command it was sent, in order.
    asked: Arc<Mutex<Vec<u32>>>,
    /// Every answer the TPM behind it gave, by its command's code.
    heard: Arc<Heard>,
    /// Every command it handed on, by its code, as the wire carried it.
    said: Arc<Heard>,
    /// What it answers itself.
    answering: Arc<Mutex<Answering>>,
    /// What it measures itself.
    measuring: Arc<Mutex<Measuring>>,
    /// What it rewrites of the TPM's answers.
    rewriting: Arc<Mutex<Rewriting>>,
}

impl Interposed {
    /// The stand-in in front of `emulator`, handing every command on.
    ///
    /// # Panics
    ///
    /// Where no two ports side by side are free on the loopback address.
    #[must_use]
    #[expect(
        clippy::disallowed_methods,
        reason = "a debt of ci/listeners.tsv, 06-servingusers6's to move (decision 0381)"
    )]
    pub fn before(emulator: &Emulator) -> Self {
        let (commands, control) = crate::listening::side_by_side();
        let port = commands.local_addr().expect("bound").port();
        let behind = emulator.port();
        let asked = Arc::new(Mutex::new(Vec::new()));
        let heard = Arc::new(Mutex::new(Vec::new()));
        let said_on = Arc::new(Mutex::new(Vec::new()));
        let answering: Arc<Mutex<Answering>> = Arc::new(Mutex::new(Box::new(|_| None)));
        let measuring: Arc<Mutex<Measuring>> = Arc::new(Mutex::new(Box::new(|_| None)));
        let rewriting: Arc<Mutex<Rewriting>> =
            Arc::new(Mutex::new(Box::new(|_: &[u8], answer: Vec<u8>| answer)));
        let (said, answers, measures, rewrites, logged, carried) = (
            Arc::clone(&asked),
            Arc::clone(&answering),
            Arc::clone(&measuring),
            Arc::clone(&rewriting),
            Arc::clone(&heard),
            Arc::clone(&said_on),
        );
        std::thread::spawn(move || {
            for client in commands.incoming().map_while(Result::ok) {
                let tpm = connected(behind);
                let (said, answers, measures, rewrites, logged, carried) = (
                    Arc::clone(&said),
                    Arc::clone(&answers),
                    Arc::clone(&measures),
                    Arc::clone(&rewrites),
                    Arc::clone(&logged),
                    Arc::clone(&carried),
                );
                std::thread::spawn(move || {
                    handed_on(
                        client,
                        tpm,
                        (&answers, &measures, &rewrites),
                        (&said, &logged, &carried),
                    );
                });
            }
        });
        std::thread::spawn(move || {
            for client in control.incoming().map_while(Result::ok) {
                relayed(&client, &connected(behind + 1));
            }
        });
        Self {
            port,
            asked,
            heard,
            said: said_on,
            answering,
            measuring,
            rewriting,
        }
    }

    /// The port its commands are sent to, as to an [`Emulator`]'s.
    #[must_use]
    pub fn port(&self) -> u16 {
        self.port
    }

    /// From now on, `answer` decides which commands it answers itself: for
    /// each command's code, in the order they are sent, the response code
    /// to refuse it with, or none.
    ///
    /// # Panics
    ///
    /// Where a thread handing a command on panicked.
    pub fn answering(&self, answer: impl FnMut(u32) -> Option<u32> + Send + 'static) {
        *self.answering.lock().expect("held") = Box::new(answer);
    }

    /// From now on, `measure` decides before which commands it extends a
    /// PCR itself, as a kernel measuring a module it loads beside the
    /// program does: for each command's code it hands on, in the order they
    /// are sent, the PCR to extend first -- on the TPM's channel the command
    /// then goes, with the SHA-256 of an event of its own, by the PCR's empty
    /// authorization --, or none. Each extension's answer is heard as
    /// [`TPM_CC_PCR_EXTEND`]'s ([`Self::heard`]).
    ///
    /// # Panics
    ///
    /// As [`Self::answering`].
    pub fn measuring(&self, measure: impl FnMut(u32) -> Option<u8> + Send + 'static) {
        *self.measuring.lock().expect("held") = Box::new(measure);
    }

    /// From now on, `rewrite` decides what the program is sent for each
    /// answer of the TPM's: for the command, as the wire carried it, and
    /// the TPM's answer, the answer handed back. [`Self::heard`] keeps the
    /// TPM's own.
    ///
    /// # Panics
    ///
    /// As [`Self::answering`].
    pub fn rewriting(&self, rewrite: impl FnMut(&[u8], Vec<u8>) -> Vec<u8> + Send + 'static) {
        *self.rewriting.lock().expect("held") = Box::new(rewrite);
    }

    /// Every answer the TPM behind it gave to a command of `code`, as the
    /// wire carried it.
    ///
    /// # Panics
    ///
    /// As [`Self::answering`].
    #[must_use]
    pub fn heard(&self, code: u32) -> Vec<Vec<u8>> {
        self.heard
            .lock()
            .expect("held")
            .iter()
            .filter(|(heard, _)| *heard == code)
            .map(|(_, answer)| answer.clone())
            .collect()
    }

    /// Every command of `code` it handed on to the TPM behind it, in order,
    /// as the wire carried it: what a bus between the processor and the TPM
    /// shows of the command.
    ///
    /// # Panics
    ///
    /// As [`Self::answering`].
    #[must_use]
    pub fn said(&self, code: u32) -> Vec<Vec<u8>> {
        self.said
            .lock()
            .expect("held")
            .iter()
            .filter(|(said, _)| *said == code)
            .map(|(_, command)| command.clone())
            .collect()
    }

    /// How many commands of `code` it was sent, and forgets every command
    /// it was sent.
    ///
    /// # Panics
    ///
    /// As [`Self::answering`].
    #[must_use]
    pub fn asked(&self, code: u32) -> usize {
        let [count] = self.asked_each([code]);
        count
    }

    /// How many commands of each of `codes` it was sent, in their order,
    /// and forgets every command it was sent.
    ///
    /// # Panics
    ///
    /// As [`Self::answering`].
    #[must_use]
    pub fn asked_each<const N: usize>(&self, codes: [u32; N]) -> [usize; N] {
        let mut asked = self.asked.lock().expect("held");
        let counts = codes.map(|code| asked.iter().filter(|&&asked| asked == code).count());
        asked.clear();
        counts
    }
}

impl std::fmt::Debug for Interposed {
    /// Its port: what it answers itself is a closure of the test's.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Interposed")
            .field("port", &self.port)
            .finish_non_exhaustive()
    }
}

/// Whether the emulator sends itself `TPM2_Startup` when it powers on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Startup {
    /// It does (`startup-clear`), as a firmware would have.
    Sent,
    /// It does not: the test sends it.
    Left,
}

/// A connection to the emulator's channel at `port`.
fn connected(port: u16) -> TcpStream {
    TcpStream::connect(("127.0.0.1", port)).expect("the emulator listens")
}

/// One command or response from `stream`, whole: its ten bytes of header,
/// then as many as its size says; none where the stream ends first.
#[must_use]
pub fn message(stream: &mut impl std::io::Read) -> Option<Vec<u8>> {
    let mut whole = vec![0; 10];
    stream.read_exact(&mut whole).ok()?;
    let size =
        usize::try_from(u32::from_be_bytes([whole[2], whole[3], whole[4], whole[5]])).ok()?;
    whole.resize(size.max(10), 0);
    stream.read_exact(&mut whole[10..]).ok()?;
    Some(whole)
}

/// Each command `client` sends, handed on to `tpm` and its answer back, or
/// answered as `answering` says -- a PCR extended first where `measuring`
/// names one, each answer of the TPM's kept in `heard` and handed back as
/// `rewriting` makes it; ends where either side does.
fn handed_on(
    mut client: TcpStream,
    tpm: TcpStream,
    (answering, measuring, rewriting): (&Mutex<Answering>, &Mutex<Measuring>, &Mutex<Rewriting>),
    (asked, heard, said): (&Mutex<Vec<u32>>, &Heard, &Heard),
) {
    let mut tpm = Uninterrupted::new(tpm, Timeout::Answer.duration());
    while let Some(command) = message(&mut client) {
        let code = u32::from_be_bytes([command[6], command[7], command[8], command[9]]);
        asked.lock().expect("held").push(code);
        let refused = (answering.lock().expect("held"))(code);
        let answer = if let Some(code) = refused {
            Some(refusal(code))
        } else {
            if let Some(pcr) = (measuring.lock().expect("held"))(code) {
                let extended = tpm
                    .write_all(&extension(pcr))
                    .ok()
                    .and_then(|()| message(&mut tpm));
                if let Some(extended) = extended {
                    heard
                        .lock()
                        .expect("held")
                        .push((TPM_CC_PCR_EXTEND, extended));
                }
            }
            said.lock().expect("held").push((code, command.clone()));
            let answer = tpm
                .write_all(&command)
                .ok()
                .and_then(|()| message(&mut tpm));
            if let Some(answer) = &answer {
                heard.lock().expect("held").push((code, answer.clone()));
            }
            answer.map(|answer| (rewriting.lock().expect("held"))(&command, answer))
        };
        let answered = answer.and_then(|answer| client.write_all(&answer).ok());
        let Some(()) = answered else { break };
    }
}

/// `TPM2_PCR_Extend` of `pcr` in the SHA-256 bank with the digest of an
/// event of the stand-in's own, as TPM 2.0 Part 3, §22.2 has it: a command
/// with one session -- the password session (`TPM_RS_PW`), the PCR's
/// authorization empty, as every PCR's is -- of 65 bytes.
fn extension(pcr: u8) -> Vec<u8> {
    let digest = atomos_cryptography::digest::standard(
        atomos_cryptography::digest::Standard::TcgPcClientEvent,
        b"a module the kernel loaded beside the command",
    );
    [
        &[0x80, 0x02][..],
        &65_u32.to_be_bytes(),
        &TPM_CC_PCR_EXTEND.to_be_bytes(),
        &u32::from(pcr).to_be_bytes(),
        // The authorization area: nine bytes, TPM_RS_PW, no nonce, no
        // attributes, an empty password.
        &9_u32.to_be_bytes(),
        &0x4000_0009_u32.to_be_bytes(),
        &[0, 0, 0, 0, 0],
        // TPML_DIGEST_VALUES: one digest, TPM_ALG_SHA256.
        &1_u32.to_be_bytes(),
        &[0x00, 0x0b],
        &digest[..],
    ]
    .concat()
}

/// A TPM's refusal with `code`: `TPM_ST_NO_SESSIONS`, a size of ten bytes,
/// the response code.
fn refusal(code: u32) -> Vec<u8> {
    [&[0x80, 0x01, 0, 0, 0, 10][..], &code.to_be_bytes()].concat()
}

/// The control channel's bytes copied both ways until either side ends,
/// each wait for a side bounded.
fn relayed(client: &TcpStream, tpm: &TcpStream) {
    let within = Timeout::Answer.duration();
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let _copied = std::io::copy(
                &mut Uninterrupted::new(tpm, within),
                &mut Uninterrupted::new(client, within),
            );
            let _ended = client.shutdown(std::net::Shutdown::Write);
        });
        let _copied = std::io::copy(
            &mut Uninterrupted::new(client, within),
            &mut Uninterrupted::new(tpm, within),
        );
        let _ended = tpm.shutdown(std::net::Shutdown::Write);
    });
}

/// `swtpm` started with its state in `state`, its commands at `port` and
/// its control channel at the next port, where `tpm2-tools` and the TPM
/// stack look for it, sending itself `TPM2_Startup` as `startup` says;
/// refused, `swtpm` never started, where `port` has no next.
fn served_on(
    state: &Path,
    port: u16,
    startup: Startup,
) -> Result<crate::run::Kept, std::io::Error> {
    let control = port.checked_add(1).ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::AddrNotAvailable, "no port after it")
    })?;
    let flags = match startup {
        Startup::Sent => "not-need-init,startup-clear",
        Startup::Left => "not-need-init",
    };
    crate::run::Kept::started(
        "/usr/bin/swtpm",
        [
            "socket".to_owned(),
            "--tpm2".to_owned(),
            "--flags".to_owned(),
            flags.to_owned(),
            format!("--tpmstate=dir={}", state.display()),
            format!("--server=type=tcp,port={port},bindaddr=127.0.0.1"),
            format!("--ctrl=type=tcp,port={control},bindaddr=127.0.0.1"),
        ],
    )
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{Startup, served_on};

    #[test]
    fn the_last_port_is_refused_for_want_of_a_control_channel_and_nothing_started() {
        // Requirement: the emulator's control channel is at the port after
        // its commands' (the TPM stack's swtpm TCTI). Technique: boundary,
        // the highest port. Oracle: specification.
        let refused =
            served_on(Path::new("/nonexistent"), u16::MAX, Startup::Sent).expect_err("refused");
        assert_eq!(refused.kind(), std::io::ErrorKind::AddrNotAvailable);
        assert_eq!(refused.to_string(), "no port after it");
    }

    /// Requirement: REQ-TPM-38 -- one policy module holds every policy's
    /// numbers (the coordinator's ruling of 2027-01-01 12:26 on
    /// archreview-r184 R184-8 (a)). Technique: differential. Oracle: the
    /// one policy module, `atomos_cryptography::tpm_policy`.
    ///
    /// The command code the QEMU claims find a policy session's opening by
    /// is the one the policies are worked out with; the emulator's
    /// constant changed alone, the test is red (its breaker).
    #[test]
    fn the_claims_find_the_policy_pcr_command_by_the_policy_module_s_code() {
        assert_eq!(
            atomos_qemu::tpm_commands::POLICY_PCR,
            atomos_cryptography::tpm_policy::POLICY_PCR
        );
    }
}
