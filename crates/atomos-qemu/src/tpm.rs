// SPDX-License-Identifier: Apache-2.0

//! Every machine's TPM 2.0: `swtpm`, the emulator QEMU's `emulator` backend
//! speaks to, on a socket of the machine's own (decision 0063, Q-343) -- in
//! `atomos test` and in the harness alike, told the same way by both.
//!
//! What is here says where a TPM's state and socket are and what `swtpm`
//! and `swtpm_setup` are told of them -- QEMU is told of its socket by
//! [`crate::machine`] -- and binds the socket; it starts nothing. Each is started by the side that starts QEMU, from
//! [`Tpm::directory`] -- every option is a name in that directory, never a
//! path: `swtpm` 0.7 splits an option's value at every comma and has no
//! escape for one, so a directory with a comma in its path would be
//! refused or, worse, read as another option.
//!
//! ## Manufactured as a PC's TPM is
//!
//! A TPM in a PC leaves its maker with an endorsement key, a certificate
//! for it and one for the platform in its NV memory, and the PCR banks its
//! firmware measures into: the TCG PC Client Platform TPM Profile's. A
//! state `swtpm` starts on afresh has none of that, and every bank of
//! libtpms active, SHA-1 among them. So each TPM is manufactured once,
//! before its first start, by `swtpm_setup` ([`Tpm::manufacture`]): the
//! RSA and the ECC endorsement keys made and kept at their TCG handles,
//! each certified, and the platform, by the run's [`Manufacturer`] -- a
//! certificate authority of the run's own, never the host's
//! `/var/lib/swtpm-localca` -- their NV indices locked, and the banks
//! [`BANKS`] alone active: SHA-256, which atomos's policies name
//! (decision 0065), and SHA-384, with no SHA-1.
//!
//! Each machine is manufactured on its own rather than copied from one
//! state made once: the seeds and the endorsement key are what tells one
//! TPM from another, and two machines of a run with one endorsement key
//! would be one TPM to whatever attests them. What is made once per run is
//! the authority, which is what costs: about 0.35 s, against about 50 ms a
//! machine (measured on Debian 13's `swtpm` 0.7.1, 2026-12-17).
//!
//! ## Its socket, bound by the side that starts it
//!
//! The socket QEMU connects to is bound and listened on by the side that
//! starts `swtpm` ([`Tpm::listening`]), which hands `swtpm` the listening
//! socket as its standard input: QEMU can connect the moment `swtpm` is
//! started -- there is no wait for it to listen, and no moment between its
//! bind and its listen where a connection is refused -- and no path is
//! told to `swtpm` at all. It is bound through its directory's descriptor
//! ([`crate::directory`]), as a run's directory under a deep cache and a
//! long machine name together are longer than a socket's address holds.

use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};

use crate::directory::Directory;

/// Where Debian's `swtpm` installs the emulator: by its absolute path, as
/// QEMU is started, never along `PATH`.
pub const SWTPM: &str = "/usr/bin/swtpm";

/// Where Debian's `swtpm-tools` installs what manufactures a TPM.
pub const SWTPM_SETUP: &str = "/usr/bin/swtpm_setup";

/// Where Debian's `swtpm-tools` installs the certificate authority
/// [`SWTPM_SETUP`] has certify a TPM's keys.
pub const SWTPM_LOCALCA: &str = "/usr/bin/swtpm_localca";

/// The PCR banks a TPM is manufactured with active: SHA-256, the bank
/// atomos's PCR policy is signed for (decision 0065) and the PC Client
/// profile requires, and SHA-384 -- and not SHA-1, which a TPM that
/// offers it lets a firmware measure into a broken hash.
pub const BANKS: &str = "sha256,sha384";

/// The name of the [`Manufacturer`]'s directory beside the TPMs it makes,
/// which no TPM can be called.
pub const MANUFACTURER: &str = "tpm-manufacturer";

/// A name a TPM cannot be given.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[error(
    "a TPM cannot be called {0:?}: its name is a file's in its directory, without a slash, \
     not its manufacturer's, and swtpm takes no comma in an option"
)]
pub struct Unnamed(pub String);

/// A machine's TPM: its state, a directory, and the socket QEMU connects
/// to, both in one directory and named after it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tpm {
    directory: PathBuf,
    name: String,
}

impl Tpm {
    /// The TPM called `name` in `directory`: its state in `<name>/`, its
    /// socket `<name>.sock` and what it says `<name>.log` beside it.
    ///
    /// # Errors
    ///
    /// Where `name` is empty, `.`, `..` or [`MANUFACTURER`], or holds a
    /// slash or a comma.
    pub fn named(directory: &Path, name: &str) -> Result<Self, Unnamed> {
        if name.is_empty()
            || name == "."
            || name == ".."
            || name == MANUFACTURER
            || name.contains(['/', ','])
        {
            return Err(Unnamed(name.to_owned()));
        }
        Ok(Self {
            directory: directory.to_owned(),
            name: name.to_owned(),
        })
    }

    /// The directory `swtpm` and `swtpm_setup` are started in.
    #[must_use]
    pub fn directory(&self) -> &Path {
        &self.directory
    }

    /// Its state: what `swtpm` keeps of the TPM -- its seeds, its NV
    /// indices, its counters -- a directory.
    #[must_use]
    pub fn state(&self) -> PathBuf {
        self.directory.join(&self.name)
    }

    /// The socket QEMU connects to.
    #[must_use]
    pub fn socket(&self) -> PathBuf {
        self.directory.join(self.socket_name())
    }

    /// What its manufacture and the emulator say, one file.
    #[must_use]
    pub fn log(&self) -> PathBuf {
        self.directory.join(self.log_name())
    }

    /// The manufacturer of the TPMs of its directory.
    #[must_use]
    pub fn manufacturer(&self) -> Manufacturer {
        Manufacturer::of(&self.directory)
    }

    /// What `swtpm_setup` is told, started in [`Self::directory`] with
    /// [`MANUFACTURING_ENVIRONMENT`] alone, once [`Self::readied`]:
    /// a TPM 2.0 manufactured as a PC's (the module says how) into its
    /// state, by `swtpm` at its absolute path, and nothing done where a TPM
    /// was manufactured there before -- a state kept is never made again.
    /// What it says goes to [`Self::log`].
    #[must_use]
    pub fn manufacture(&self) -> [String; 17] {
        [
            "--tpm2".to_owned(),
            "--tpm-state".to_owned(),
            self.name.clone(),
            "--tpm".to_owned(),
            format!("{SWTPM} socket"),
            "--config".to_owned(),
            format!("{MANUFACTURER}/{SETUP}"),
            "--pcr-banks".to_owned(),
            BANKS.to_owned(),
            "--create-ek-cert".to_owned(),
            "--create-platform-cert".to_owned(),
            "--lock-nvram".to_owned(),
            "--not-overwrite".to_owned(),
            "--logfile".to_owned(),
            self.log_name(),
            // The RSA endorsement key of the PC Client profile; the ECC
            // one, P-384, comes with it.
            "--rsa-keysize".to_owned(),
            "2048".to_owned(),
        ]
    }

    /// What `swtpm` is told, started in [`Self::directory`] with the
    /// socket [`Self::listening`] gave as its standard input: a TPM
    /// 2.0, its state in [`Self::state`], its control channel that socket
    /// -- QEMU speaks the TPM's commands over the same one -- ended
    /// once QEMU lets go of it.
    #[must_use]
    pub fn emulator(&self) -> [String; 7] {
        [
            "socket".to_owned(),
            "--tpm2".to_owned(),
            "--terminate".to_owned(),
            "--tpmstate".to_owned(),
            format!("dir={}", self.name),
            "--ctrl".to_owned(),
            "type=unixio,fd=0".to_owned(),
        ]
    }

    /// What `swtpm` is told after [`Self::emulator`] where a test asks what
    /// a machine gave its TPM: every command it is given and its answer
    /// written to [`Self::commands`]. A test's alone -- the test kit's
    /// machines -- never a product's: a machine's every command, a
    /// megabyte over two boots, is no product's to keep.
    #[must_use]
    pub fn recording(&self) -> [String; 2] {
        [
            "--log".to_owned(),
            format!("file={},level={COMMANDS_LEVEL}", self.commands_name()),
        ]
    }

    /// Every command the emulator was given and its answer, each in
    /// bytes as the TPM's interface carries them, where it was told
    /// [`Self::recording`]: what a machine asked of its TPM, in order -- a
    /// policy session started and the PCRs extended while it was open
    /// among it.
    #[must_use]
    pub fn commands(&self) -> PathBuf {
        self.directory.join(self.commands_name())
    }

    /// What `swtpm` is told, started in [`Self::directory`], to be asked by
    /// a tool rather than by a machine -- `tpm2-tools` through
    /// [`Self::served_by`]: already started up, as a machine's firmware
    /// starts it up, its commands on one socket and its control on the
    /// other, each listened on already ([`Self::served_listening`]) and
    /// handed to it, the commands' as its standard input and the control's
    /// as its standard output: no path is told to `swtpm`.
    #[must_use]
    pub fn served(&self) -> [String; 10] {
        [
            "socket".to_owned(),
            "--tpm2".to_owned(),
            "--flags".to_owned(),
            "not-need-init,startup-clear".to_owned(),
            "--tpmstate".to_owned(),
            format!("dir={}", self.name),
            "--server".to_owned(),
            "type=unixio,fd=0".to_owned(),
            "--ctrl".to_owned(),
            "type=unixio,fd=1".to_owned(),
        ]
    }

    /// The sockets of [`Self::served`], the commands' then the control's,
    /// named in its directory for a tool to ask.
    #[must_use]
    pub fn served_sockets(&self) -> [PathBuf; 2] {
        [
            self.directory.join(self.served_name()),
            self.directory.join(format!("{}.ctrl", self.served_name())),
        ]
    }

    /// What `tpm2-tools`, started in [`Self::directory`], are told in
    /// `TPM2TOOLS_TCTI` to ask a TPM [`Self::served`].
    #[must_use]
    pub fn served_by(&self) -> String {
        format!("swtpm:path={}", self.served_name())
    }

    /// Made ready to be manufactured and started: its state's directory
    /// there, only this user's, and its [`Manufacturer`] beside it.
    ///
    /// # Errors
    ///
    /// Where either cannot be made.
    pub fn readied(&self) -> Result<(), std::io::Error> {
        use std::os::unix::fs::DirBuilderExt as _;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(self.state())?;
        self.manufacturer().readied()
    }

    /// Its socket bound and listened on -- one an emulator left before
    /// taken away first -- for `swtpm` to be handed as its standard input:
    /// through its directory's descriptor, however deep the directory lies.
    ///
    /// # Errors
    ///
    /// Where it cannot be bound, or its directory not opened.
    pub fn listening(&self) -> Result<UnixListener, std::io::Error> {
        absent(std::fs::remove_file(self.socket()))?;
        let directory = Directory::open(&self.directory)?;
        UnixListener::bind(directory.address(&self.socket())?)
    }

    /// The sockets of [`Self::served`] bound and listened on -- ones a
    /// served TPM left before taken away first -- the commands' then the
    /// control's, for `swtpm` to be handed as its standard input and its
    /// standard output: a tool can ask the moment `swtpm` is started, with
    /// no wait for it to listen.
    ///
    /// # Errors
    ///
    /// Where either cannot be bound, or its directory not opened.
    pub fn served_listening(&self) -> Result<[UnixListener; 2], std::io::Error> {
        let directory = Directory::open(&self.directory)?;
        let bound = |socket: PathBuf| {
            absent(std::fs::remove_file(&socket))?;
            UnixListener::bind(directory.address(&socket)?)
        };
        let [commands, control] = self.served_sockets();
        Ok([bound(commands)?, bound(control)?])
    }

    /// Taken away, state, socket and the commands it recorded, where a
    /// machine's TPM lives no longer than the machine: nothing a TPM kept
    /// is there for the next to find, nor added to -- `swtpm` appends to
    /// [`Self::commands`].
    ///
    /// # Errors
    ///
    /// Where any is there and cannot be removed.
    pub fn removed(&self) -> Result<(), std::io::Error> {
        absent(std::fs::remove_dir_all(self.state()))?;
        absent(std::fs::remove_file(self.socket()))?;
        absent(std::fs::remove_file(self.commands()))
    }

    fn socket_name(&self) -> String {
        format!("{}.sock", self.name)
    }

    fn log_name(&self) -> String {
        format!("{}.log", self.name)
    }

    fn commands_name(&self) -> String {
        format!("{}.commands.log", self.name)
    }

    fn served_name(&self) -> String {
        format!("{}.served", self.name)
    }
}

/// The emulator's log level its commands are written at: swtpm(8) names
/// no level for them, only libtpms' own debugging from 5 on. At this one
/// Debian 13's `swtpm` 0.7.1 wrote every command and answer it carried and
/// nothing else -- 1.3 MB across the two boots of the sealed test, which
/// [`crate::tpm_commands`] reads (2026-12-27).
const COMMANDS_LEVEL: u8 = 20;

/// What [`SWTPM_SETUP`] is started with, and nothing else: `swtpm_localca`
/// finds `certtool` and `swtpm_cert` along `PATH`, so `PATH` is where
/// Debian installs them alone; and its files of a moment are made in the
/// directory it is started in -- the run's, only this user's -- rather
/// than in a `/tmp` every user shares.
pub const MANUFACTURING_ENVIRONMENT: [(&str, &str); 2] = [("PATH", "/usr/bin"), ("TMPDIR", ".")];

/// The configuration of [`SWTPM_SETUP`], in the [`Manufacturer`]'s
/// directory.
const SETUP: &str = "swtpm_setup.conf";

/// The configuration of [`SWTPM_LOCALCA`], beside it.
const AUTHORITY: &str = "swtpm-localca.conf";

/// What [`SWTPM_LOCALCA`] is told of the platform it certifies, beside it.
const PLATFORM: &str = "swtpm-localca.options";

/// The manufacturer of the TPMs of one directory -- a run's: the
/// certificate authority that certifies their endorsement keys and their
/// platform, made by [`SWTPM_LOCALCA`] the first time it certifies one and
/// kept, its key only this user's, and the configuration that names it.
/// It lives in [`MANUFACTURER`] beside the TPMs, and nothing outside the
/// run trusts it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manufacturer {
    directory: PathBuf,
}

impl Manufacturer {
    /// The manufacturer of the TPMs in `directory`.
    #[must_use]
    pub fn of(directory: &Path) -> Self {
        Self {
            directory: directory.join(MANUFACTURER),
        }
    }

    /// Where it keeps its configuration and its authority.
    #[must_use]
    pub fn directory(&self) -> &Path {
        &self.directory
    }

    /// Its configuration, each file's name and what it says. Every path is
    /// relative to the directory `swtpm_setup` is started in, which holds
    /// the manufacturer: no path of the run's is written down.
    #[must_use]
    pub fn configuration() -> [(&'static str, String); 3] {
        [
            (
                SETUP,
                format!(
                    "# Written by atomos: how a TPM of this run is manufactured.\n\
                     create_certs_tool = {SWTPM_LOCALCA}\n\
                     create_certs_tool_config = {MANUFACTURER}/{AUTHORITY}\n\
                     create_certs_tool_options = {MANUFACTURER}/{PLATFORM}\n\
                     active_pcr_banks = {BANKS}\n"
                ),
            ),
            (
                AUTHORITY,
                format!(
                    "# Written by atomos: the run's certificate authority.\n\
                     statedir = {MANUFACTURER}\n\
                     signingkey = {MANUFACTURER}/signkey.pem\n\
                     issuercert = {MANUFACTURER}/issuercert.pem\n\
                     certserial = {MANUFACTURER}/certserial\n"
                ),
            ),
            (
                PLATFORM,
                "--platform-manufacturer atomos\n\
                 --platform-version 2.1\n\
                 --platform-model QEMU\n"
                    .to_owned(),
            ),
        ]
    }

    /// Made ready to manufacture: its directory, only this user's, and its
    /// configuration written there. What it made before -- its authority --
    /// is kept.
    ///
    /// # Errors
    ///
    /// Where either cannot be done.
    pub fn readied(&self) -> Result<(), std::io::Error> {
        use std::io::Write as _;
        use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&self.directory)?;
        for (name, said) in Self::configuration() {
            std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(self.directory.join(name))?
                .write_all(said.as_bytes())?;
        }
        Ok(())
    }
}

/// `removing`, where what it removes was not there to begin with: done.
fn absent(removing: Result<(), std::io::Error>) -> Result<(), std::io::Error> {
    match removing {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use proptest::prelude::*;

    use super::{MANUFACTURER, MANUFACTURING_ENVIRONMENT, Manufacturer, Tpm, Unnamed};

    #[test]
    fn swtpm_is_told_names_in_its_directory_where_its_socket_is_too() {
        let tpm = Tpm::named(Path::new("/run/a,b"), "image.tpm").expect("a name");
        assert_eq!(tpm.directory(), Path::new("/run/a,b"));
        assert_eq!(tpm.state(), Path::new("/run/a,b/image.tpm"));
        assert_eq!(tpm.socket(), Path::new("/run/a,b/image.tpm.sock"));
        assert_eq!(tpm.log(), Path::new("/run/a,b/image.tpm.log"));
        assert_eq!(
            tpm.manufacturer().directory(),
            Path::new("/run/a,b/tpm-manufacturer")
        );
        // No path at all: the comma in the directory never reaches swtpm,
        // and its socket is the one it is handed.
        assert_eq!(
            tpm.emulator(),
            [
                "socket",
                "--tpm2",
                "--terminate",
                "--tpmstate",
                "dir=image.tpm",
                "--ctrl",
                "type=unixio,fd=0",
            ]
        );
        // Its commands recorded where a test asks, never by itself.
        assert_eq!(
            tpm.recording(),
            ["--log", "file=image.tpm.commands.log,level=20"]
        );
        assert_eq!(tpm.commands(), Path::new("/run/a,b/image.tpm.commands.log"));
    }

    #[test]
    fn a_tpm_is_manufactured_as_a_pc_s_by_the_run_s_authority_once() {
        let tpm = Tpm::named(Path::new("/run/a,b"), "image.tpm").expect("a name");
        assert_eq!(
            tpm.manufacture(),
            [
                "--tpm2",
                "--tpm-state",
                "image.tpm",
                "--tpm",
                "/usr/bin/swtpm socket",
                "--config",
                "tpm-manufacturer/swtpm_setup.conf",
                // SHA-256 and SHA-384, and no SHA-1.
                "--pcr-banks",
                "sha256,sha384",
                // Its endorsement keys, certified, and its platform.
                "--create-ek-cert",
                "--create-platform-cert",
                "--lock-nvram",
                // A state kept is never made again.
                "--not-overwrite",
                "--logfile",
                "image.tpm.log",
                "--rsa-keysize",
                "2048"
            ]
        );
        // Its helpers by Debian's directory alone, its files of a moment in
        // the run's.
        assert_eq!(
            MANUFACTURING_ENVIRONMENT,
            [("PATH", "/usr/bin"), ("TMPDIR", ".")]
        );
        let [setup, authority, platform] = Manufacturer::configuration();
        assert_eq!(
            setup,
            (
                "swtpm_setup.conf",
                "# Written by atomos: how a TPM of this run is manufactured.\n\
                 create_certs_tool = /usr/bin/swtpm_localca\n\
                 create_certs_tool_config = tpm-manufacturer/swtpm-localca.conf\n\
                 create_certs_tool_options = tpm-manufacturer/swtpm-localca.options\n\
                 active_pcr_banks = sha256,sha384\n"
                    .to_owned()
            )
        );
        // The authority in the manufacturer's directory, never the host's.
        assert_eq!(
            authority,
            (
                "swtpm-localca.conf",
                "# Written by atomos: the run's certificate authority.\n\
                 statedir = tpm-manufacturer\n\
                 signingkey = tpm-manufacturer/signkey.pem\n\
                 issuercert = tpm-manufacturer/issuercert.pem\n\
                 certserial = tpm-manufacturer/certserial\n"
                    .to_owned()
            )
        );
        assert_eq!(
            platform,
            (
                "swtpm-localca.options",
                "--platform-manufacturer atomos\n--platform-version 2.1\n--platform-model QEMU\n"
                    .to_owned()
            )
        );
    }

    #[test]
    fn a_tool_asks_a_tpm_on_sockets_named_in_its_directory() {
        let tpm = Tpm::named(Path::new("/run/a,b"), "tpm").expect("a name");
        assert_eq!(
            tpm.served(),
            [
                "socket",
                "--tpm2",
                "--flags",
                "not-need-init,startup-clear",
                "--tpmstate",
                "dir=tpm",
                "--server",
                "type=unixio,fd=0",
                "--ctrl",
                "type=unixio,fd=1"
            ]
        );
        assert_eq!(
            tpm.served_sockets(),
            [
                Path::new("/run/a,b/tpm.served"),
                Path::new("/run/a,b/tpm.served.ctrl")
            ]
        );
        assert_eq!(tpm.served_by(), "swtpm:path=tpm.served");
    }

    #[test]
    fn a_name_that_is_no_file_s_in_the_directory_or_has_a_comma_is_refused() {
        for name in ["", ".", "..", "a/b", "a,b", MANUFACTURER] {
            assert_eq!(
                Tpm::named(Path::new("/run"), name),
                Err(Unnamed(name.to_owned())),
                "{name:?}"
            );
        }
        let refused = Unnamed("a,b".to_owned()).to_string();
        assert!(
            refused.starts_with("a TPM cannot be called \"a,b\""),
            "{refused}"
        );
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn a_served_tpm_s_sockets_are_listened_on_afresh_before_it_starts() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let tpm = Tpm::named(temporary.path(), "tpm").expect("a name");
        let [commands, control] = tpm.served_sockets();
        std::fs::write(&control, b"left behind").expect("written");
        let listening = tpm.served_listening().expect("listening");
        // Connected to at once, each: what a tool finds the moment swtpm
        // starts, on the socket it is handed for each.
        for (socket, listener) in [commands, control].iter().zip(&listening) {
            let connected = std::os::unix::net::UnixStream::connect(socket);
            assert!(connected.is_ok(), "{}: {connected:?}", socket.display());
            assert!(
                std::os::unix::net::UnixListener::accept(listener).is_ok(),
                "{}",
                socket.display()
            );
        }
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn a_tpm_is_readied_listening_afresh_of_a_socket_left_and_removed_whole() {
        use std::os::unix::fs::PermissionsExt as _;
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let tpm = Tpm::named(temporary.path(), "tpm").expect("a name");
        // Nothing there yet: removed is nothing to do.
        tpm.removed().expect("nothing to remove");
        tpm.readied().expect("readied");
        assert!(
            tpm.manufacturer()
                .directory()
                .join("swtpm_setup.conf")
                .is_file()
        );
        std::fs::write(tpm.socket(), b"left behind").expect("written");
        let listening = tpm.listening().expect("listening");
        // Connected to at once: what QEMU finds the moment swtpm starts.
        let connected = std::os::unix::net::UnixStream::connect(tpm.socket());
        assert!(connected.is_ok(), "{connected:?}");
        assert!(std::os::unix::net::UnixListener::accept(&listening).is_ok());
        let mode = std::fs::metadata(tpm.state())
            .expect("its state")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o700, "{mode:o}");
        drop(listening);
        // Readied again, where its state is kept: kept.
        std::fs::write(tpm.state().join("tpm2-00.permall"), b"kept").expect("written");
        tpm.readied().expect("readied again");
        assert!(tpm.state().join("tpm2-00.permall").is_file());
        // What it recorded goes with it: swtpm would add to it.
        std::fs::write(tpm.commands(), b" SWTPM_IO_Read: length 10\n").expect("written");
        tpm.removed().expect("removed");
        assert!(!tpm.state().exists() && !tpm.socket().exists());
        assert!(!tpm.commands().exists(), "its commands left to be added to");
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn a_tpm_under_a_directory_deeper_than_an_address_listens_for_a_long_machine_name() {
        // A run's directory under a deep cache, and the longest name of a
        // machine's, a label's 63 bytes: its socket's path alone is longer
        // than a socket's address holds.
        let (_temporary, run) = crate::directory::tests::deep();
        let deep = run.join("beside");
        let tpm = Tpm::named(&deep, &format!("{}.tpm", "m".repeat(63))).expect("a name");
        assert!(tpm.socket().as_os_str().len() > crate::directory::ADDRESS_LENGTH);
        tpm.readied().expect("readied");
        let listening = tpm.listening().expect("listening");
        assert!(tpm.socket().exists(), "bound where its directory is");
        // Connected to as QEMU connects, started in the directory -- here by
        // the directory's descriptor.
        let directory = crate::directory::Directory::open(&deep).expect("opened");
        let connected = std::os::unix::net::UnixStream::connect(
            directory.address(&tpm.socket()).expect("an address"),
        );
        assert!(connected.is_ok(), "{connected:?}");
        assert!(std::os::unix::net::UnixListener::accept(&listening).is_ok());
        tpm.removed().expect("removed");
        assert!(!tpm.socket().exists());
    }

    #[test]
    fn what_cannot_be_readied_or_removed_is_said() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        // A file where its directory would be.
        let blocked = temporary.path().join("file");
        std::fs::write(&blocked, b"").expect("written");
        let tpm = Tpm::named(&blocked, "tpm").expect("a name");
        assert!(tpm.readied().is_err());
        assert!(Manufacturer::of(&blocked).readied().is_err());
        // A file where its manufacturer would be.
        let elsewhere = temporary.path().join("elsewhere");
        std::fs::create_dir(&elsewhere).expect("made");
        std::fs::write(elsewhere.join(MANUFACTURER), b"").expect("written");
        assert!(
            Tpm::named(&elsewhere, "tpm")
                .expect("a name")
                .readied()
                .is_err()
        );
        // A directory where its socket would be: neither removed.
        let tpm = Tpm::named(temporary.path(), "busy").expect("a name");
        std::fs::create_dir_all(tpm.socket().join("inside")).expect("made");
        assert!(tpm.listening().is_err());
        assert!(tpm.removed().is_err());
        // Its directory gone: nothing to bind in, said as the system says.
        let gone = Tpm::named(&temporary.path().join("gone"), "tpm").expect("a name");
        assert_eq!(
            gone.listening().expect_err("no directory").kind(),
            std::io::ErrorKind::NotFound
        );
        // A name so long that even the descriptor's path cannot hold it.
        let long = Tpm::named(temporary.path(), &"n".repeat(100)).expect("a name");
        let refused = long.listening().expect_err("too long an address");
        assert_eq!(refused.kind(), std::io::ErrorKind::InvalidInput);
        assert!(
            refused
                .to_string()
                .contains("and a socket's address holds 107"),
            "{}",
            atomos_error::said(&refused)
        );
        // Its state a file: not a directory to remove.
        let tpm = Tpm::named(temporary.path(), "file").expect("a name");
        assert!(tpm.removed().is_err());
        // A directory where its commands would be: not removed.
        let tpm = Tpm::named(temporary.path(), "recorded").expect("a name");
        std::fs::create_dir_all(tpm.commands().join("inside")).expect("made");
        assert!(tpm.removed().is_err());
        // A directory where the manufacturer's configuration would be.
        let manufacturer = Manufacturer::of(temporary.path());
        std::fs::create_dir_all(manufacturer.directory().join("swtpm_setup.conf")).expect("made");
        assert!(manufacturer.readied().is_err());
    }

    #[test]
    fn a_manufacturer_is_readied_its_own_and_keeps_its_authority() {
        use std::os::unix::fs::PermissionsExt as _;
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let manufacturer = Manufacturer::of(temporary.path());
        let mode =
            |path: &Path| std::fs::metadata(path).expect("there").permissions().mode() & 0o777;
        manufacturer.readied().expect("readied");
        assert_eq!(mode(manufacturer.directory()), 0o700);
        for (name, said) in Manufacturer::configuration() {
            let file = manufacturer.directory().join(name);
            assert_eq!(std::fs::read_to_string(&file).expect("written"), said);
            assert_eq!(mode(&file), 0o600, "{name}");
        }
        // Its authority, once made, kept through every readying after.
        let key = manufacturer.directory().join("signkey.pem");
        std::fs::write(&key, b"the run's").expect("written");
        manufacturer.readied().expect("readied again");
        assert_eq!(std::fs::read(&key).expect("kept"), b"the run's");
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn whatever_a_tpm_is_called_it_lives_in_its_directory_and_swtpm_is_told_no_path(
            name in "[^/,\u{0}]{1,40}"
        ) {
            let directory = Path::new("/run/the run,s");
            let Ok(tpm) = Tpm::named(directory, &name) else {
                // Refused: only the names no file can have, or the
                // manufacturer's.
                prop_assert!(name == "." || name == ".." || name == MANUFACTURER);
                return Ok(());
            };
            for path in [tpm.state(), tpm.socket(), tpm.log(), tpm.commands()] {
                prop_assert_eq!(path.parent(), Some(directory));
            }
            let [commands, control] = tpm.served_sockets();
            prop_assert_eq!(commands.parent(), Some(directory));
            prop_assert_eq!(control.parent(), Some(directory));
            let told: Vec<String> = tpm
                .emulator()
                .into_iter()
                .chain(tpm.manufacture())
                .chain(tpm.served())
                .collect();
            for argument in &told {
                // The directory never: swtpm is started in it.
                prop_assert!(!argument.contains("the run"), "{}", argument);
            }
            // Each option's value has the commas the description puts in it
            // alone.
            for (option, commas) in [
                ("dir=", 0),
                ("type=unixio,fd=", 1),
                ("not-need-init,", 1),
                ("file=", 1),
            ] {
                for argument in told.iter().filter(|told| told.starts_with(option)) {
                    prop_assert_eq!(argument.matches(',').count(), commas, "{}", argument);
                }
            }
        }
    }
}
