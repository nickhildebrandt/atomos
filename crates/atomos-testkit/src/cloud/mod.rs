// SPDX-License-Identifier: Apache-2.0

//! A vendor's cloud image booted as a foreign host
//! ([`atomos_qemu::machine::foreign`]): a machine of another system's own, new at
//! every boot, on which a rehearsal does what a person does on a computer
//! of their own -- the README's way to atomos, a gate host's slots, a
//! release installed -- over SSH, as that person would.
//!
//! ## One way, every part the project's own
//!
//! - **Launched as every machine is**, by [`atomos_qemu::launch::launch`]:
//!   the description is [`atomos_qemu::machine::foreign::Host::machine`]'s, its
//!   firmware's store a copy of Debian's that enrols nothing, and QEMU
//!   started by the one start of it, under its own system call filter.
//! - **Its disk is an overlay of the pinned image**, written by
//!   `atomos-image`'s qcow2 writer ([`atomos_image::qcow2::overlay`]) as
//!   large as the rehearsal asks: the image beneath it stays as pinned, and
//!   cloud-init grows the machine's partition into the rest at its first
//!   boot.
//! - **Its seed is a FAT volume labelled `CIDATA`**, written by the one
//!   FAT implementation ([`atomos_fat::write`]) -- the `NoCloud`
//!   data source's (cloud-init's documentation, `NoCloud`): a file
//!   system labelled `cidata` or `CIDATA` holding `meta-data` and
//!   `user-data` at its root. The user data ([`Seed::user_data`]) makes the
//!   one account `t`, who may use sudo and logs in by a key made for the
//!   run; hands the machine a host key made for the run as well, so that
//!   SSH knows whom it should meet on the forwarded port and refuses
//!   anything else answering there; keeps the name its image gives it; and
//!   has cloud-init say [`FINISHED`] when it is done.
//! - **Its SSH is a port of the loopback proven QEMU's**
//!   ([`crate::listening::started`]): QEMU binds the forwarded port itself,
//!   and is started again on another where it could not.
//! - **One wait, on what the machine says**: its serial line, followed as
//!   QEMU writes it ([`atomos_qemu::launch::Launched::watch`]), until
//!   cloud-init says [`FINISHED`] -- never a look at its SSH again after a
//!   pause. Then cloud-init is asked once how it ended, and a machine
//!   whose setup failed at anything is refused.
//!
//! Nothing is downloaded here (docs/downloads.md): an image that is not
//! there, or not the one pinned, is refused with the command that fetches
//! and checks it ([`Image::pinned`]).

use std::fmt::Write as _;
use std::fs::File;
use std::num::{NonZeroU32, NonZeroU64};
use std::ops::ControlFlow;
use std::os::unix::fs::{FileExt as _, MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::process::Output;

use atomos_qemu::launch::{self, Launched, Unsaid, said_last};
use atomos_qemu::machine::foreign::{Host, SERIAL};

use crate::listening::{self, Transport};
use crate::run::Run;
use crate::timeout::Timeout;

/// A vendor's cloud image, pinned by its SHA-256.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Image {
    /// Its file's name, in the images' directory ([`IMAGES`]).
    pub name: &'static str,
    /// Its SHA-256, in lowercase hexadecimal.
    pub sha256: &'static str,
    /// Where its vendor publishes it.
    pub url: &'static str,
}

/// Debian 13's generic cloud image of 2026-12-09, by its SHA-256; Debian
/// publishes its SHA-512 beside it, which it was checked against when
/// pinned. Until 1.0, Debian 13 is the one system atomos is installed on
/// (decision 0069).
pub const DEBIAN_13: Image = Image {
    name: "debian-13-genericcloud-amd64-20261209-2687.qcow2",
    sha256: "003af4aaabaa9d85652a235b56ee2a15c8cfc2eb8f2c933d4d4223358e7e0bf0",
    url: "https://cloud.debian.org/images/cloud/trixie/20261209-2687/\
          debian-13-genericcloud-amd64-20261209-2687.qcow2",
};

/// The variable naming the directory the images are in.
pub const IMAGES: &str = "ATOMOS_DISTRO_IMAGES";

/// The images' directory where [`IMAGES`] names none: on a disk, as a
/// test's workspace is.
pub const IMAGES_BY_DEFAULT: &str = "/var/tmp/atomos-distros/images";

/// What cloud-init says on the machine's console when it has set the
/// machine up -- the seed's `final_message`, followed by its time up.
pub const FINISHED: &str = "atomos-cloud: cloud-init has set the machine up after";

/// What cloud-init's own last word begins and holds -- `Cloud-init v.
/// <version> finished at <time>. Datasource <source>.` -- which it says in
/// place of the seed's where it set the machine up without the seed's
/// user data: no seed found (`DataSourceNone`), or user data it did not
/// take.
const UNSEEDED: (&str, &str) = ("Cloud-init v. ", " finished at ");

/// The line in which cloud-init said its own last word ([`UNSEEDED`]),
/// none where it has not.
fn unseeded(words: &str) -> Option<&str> {
    let (begins, holds) = UNSEEDED;
    words.lines().find_map(|line| {
        line.find(begins)
            .filter(|&at| line[at..].contains(holds))
            .map(|at| line[at..].trim_end())
    })
}

/// What a look at the machine's console found: cloud-init's last word, the
/// seed's ([`FINISHED`]) or its own ([`UNSEEDED`]) with its line, or
/// neither yet.
fn looked(words: &str) -> launch::Look<Option<String>> {
    if words.contains(FINISHED) {
        ControlFlow::Break(None)
    } else if let Some(line) = unseeded(words) {
        ControlFlow::Break(Some(line.to_owned()))
    } else {
        ControlFlow::Continue(None)
    }
}

/// How the wait for cloud-init's last word ended, judged: the seed's, or
/// why the machine is not set up.
fn judged(watched: Result<Option<String>, Unsaid>) -> Result<(), Unbooted> {
    match watched {
        Ok(None) => Ok(()),
        Ok(Some(line)) => Err(Unbooted::Unseeded(line)),
        Err(unsaid) => Err(Unbooted::Unsaid(unsaid)),
    }
}

/// How a wait ended without the word it looked for, in words.
fn how_unsaid(unsaid: &Unsaid) -> String {
    match unsaid {
        Unsaid::Ended(status) => format!("QEMU ended ({status})"),
        Unsaid::Halted => "the machine halted".to_owned(),
        Unsaid::Spent(spent) => format!("its patience was spent: {spent}"),
    }
}

/// The file of a machine's directory QEMU says what it says in.
const QEMU_LOG: &str = "qemu.log";

/// Why a machine did not come up set up ([`Machine::booted`]).
#[derive(Debug, thiserror::Error)]
enum Unbooted {
    /// Its image is not the one pinned.
    #[error(transparent)]
    Unpinned(#[from] Unpinned),
    /// QEMU listened on no port of its own for the machine's SSH.
    #[error("QEMU holds no port of its own for the machine's SSH")]
    Unlaunched(#[from] listening::NotListening),
    /// Its serial line could not be followed or watched.
    #[error("the machine's serial line cannot be watched")]
    Unwatched(#[from] launch::Error),
    /// cloud-init said its own last word, in this line, not the seed's.
    #[error(
        "cloud-init set the machine up without the seed's user data -- it said its own last \
         word, not the seed's ({FINISHED:?}): {0}"
    )]
    Unseeded(String),
    /// The wait for cloud-init's last word ended without it.
    #[error("the machine did not say it was set up ({FINISHED:?}): {}", how_unsaid(.0))]
    Unsaid(Unsaid),
}

/// What a machine that did not come up set up is refused with: why, and
/// what it and QEMU said last, read from their files in its `directory`.
fn told(unbooted: &Unbooted, directory: &Path) -> String {
    let last = |file: &str, label: &str| {
        said_last(
            &std::fs::read_to_string(directory.join(file)).unwrap_or_default(),
            label,
        )
    };
    let why = atomos_error::said(unbooted);
    match unbooted {
        Unbooted::Unpinned(_) | Unbooted::Unwatched(_) => why,
        Unbooted::Unlaunched(_) => format!("{why}{}", last(QEMU_LOG, "QEMU said")),
        Unbooted::Unseeded(_) => format!("{why}{}", last(SERIAL, "it said")),
        Unbooted::Unsaid(_) => format!(
            "{why}{}{}",
            last(SERIAL, "it said"),
            last(QEMU_LOG, "QEMU said")
        ),
    }
}

/// The account the seed makes, who may use sudo and logs in by the run's
/// key.
pub const ACCOUNT: &str = "t";

/// The seed's volume: 320 MiB of 512-byte sectors, above the floor FAT32
/// counts clusters from (65 525 clusters of 4 KiB); written sparse, its
/// files a few kilobytes of it.
const SEED_SECTORS: u32 = 320 * 2048;

/// Why an image could not be used.
#[derive(Debug, thiserror::Error)]
pub enum Unpinned {
    /// It is not there, or not the image pinned.
    #[error(
        "{} is not there, or not the image pinned (SHA-256 {}); nothing is downloaded by a \
         test (docs/downloads.md) -- fetch and check it: {}",
        .path.display(),
        .image.sha256,
        fetching(.image, .path)
    )]
    Absent {
        /// The image.
        image: Image,
        /// Where it was looked for.
        path: PathBuf,
    },
    /// The directory it is in, or the one that holds that, is not a
    /// directory of this user's alone: what is checked there against its
    /// pin could be another's by the time it is booted -- renamed away and
    /// put back, or a link turned elsewhere.
    #[error(
        "{} is no directory of this user's alone (owner {owner}, mode {mode:o}): the images \
         are in a directory, itself in a directory, that nobody else writes to, neither of \
         them a link",
        .directory.display()
    )]
    Shared {
        /// The directory.
        directory: PathBuf,
        /// Its owner's ID.
        owner: u32,
        /// Its mode.
        mode: u32,
    },
    /// The directory or the image could not be read.
    #[error("{} could not be read", .path.display())]
    Unread {
        /// What could not be read.
        path: PathBuf,
        /// Why not.
        #[source]
        source: std::io::Error,
    },
}

/// The directory that holds `directory`: its parent, the working directory
/// for a name without one.
fn holder(directory: &Path) -> &Path {
    directory
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

/// The command that makes the images' directories, fetches `image` to
/// `path` in them and checks it against its pin.
fn fetching(image: &Image, path: &Path) -> String {
    let images = holder(path);
    format!(
        "install -d -m 0700 '{}' '{}' && curl -fLo '{}' '{}' && echo '{}  {}' | sha256sum \
         --check",
        holder(images).display(),
        images.display(),
        path.display(),
        image.url,
        image.sha256,
        path.display()
    )
}

impl Image {
    /// Its file in `images`, held to its SHA-256: the directory, and the
    /// one that holds it, directories of this user's alone -- owned by them,
    /// written by nobody else and no link, so that nobody else can rename
    /// either away between the check and the boot -- and the file there with
    /// the digest pinned.
    ///
    /// # Errors
    ///
    /// [`Unpinned`]: a directory is another's, shared or a link, or the image
    /// is not there or not the one pinned -- with the command that makes the
    /// directories, fetches the image and checks it.
    pub fn pinned(&self, images: &Path) -> Result<PathBuf, Unpinned> {
        let unread = |path: &Path| {
            let path = path.to_owned();
            move |source| Unpinned::Unread { path, source }
        };
        let path = images.join(self.name);
        let absent = || Unpinned::Absent {
            image: *self,
            path: path.clone(),
        };
        for held in [holder(images), images] {
            let directory = match std::fs::symlink_metadata(held) {
                Ok(directory) => directory,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    return Err(absent());
                }
                Err(error) => return Err(unread(held)(error)),
            };
            let mode = directory.mode() & 0o7777;
            if !directory.is_dir()
                || directory.uid() != atomos_syscall::process::getuid().as_raw()
                || mode & 0o022 != 0
            {
                return Err(Unpinned::Shared {
                    directory: held.to_owned(),
                    owner: directory.uid(),
                    mode,
                });
            }
        }
        let mut file = match File::open(&path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Err(absent()),
            Err(error) => return Err(unread(&path)(error)),
        };
        let mut digest = atomos_cryptography::digest::Hashing::content();
        digest.update_from(&mut file).map_err(unread(&path))?;
        if atomos_hexadecimal::encode(digest.finish()) == self.sha256 {
            Ok(path)
        } else {
            Err(absent())
        }
    }
}

/// What a machine is set up from at its first boot: the `NoCloud` data
/// source's two files, written onto a volume labelled `CIDATA`.
#[derive(Clone, Copy)]
pub struct Seed<'a> {
    /// The instance's ID, `meta-data`'s `instance-id`: a new ID is a new
    /// instance to cloud-init, which sets it up.
    pub instance: &'a str,
    /// The line of `authorized_keys` the account `t` logs in by: an
    /// ed25519 key's public half, as `ssh-keygen` writes it.
    pub authorised: &'a str,
    /// The machine's own host key, its private half as OpenSSH writes the
    /// file.
    pub host_private: &'a str,
    /// Its public half, as `ssh-keygen` writes it.
    pub host_public: &'a str,
}

/// Why a seed could not be written: a value the user data cannot carry as
/// written, or the volume not written.
#[derive(Debug, thiserror::Error)]
pub enum Unseeded {
    /// A value that is not what its field holds: an instance's ID of other
    /// than letters, digits and `-`, a key's line not one line of
    /// printable ASCII, or a private key not OpenSSH's armour.
    #[error("{field} {value:?} cannot be written into the seed as it is")]
    Value {
        /// The field.
        field: &'static str,
        /// What it was given.
        value: String,
    },
    /// The volume could not be laid out.
    #[error("the seed's volume could not be laid out")]
    Volume(#[from] atomos_fat::write::Error),
    /// The volume's file could not be written.
    #[error("{} could not be written", .file.display())]
    Unwritten {
        /// The file.
        file: PathBuf,
        /// Why not.
        #[source]
        source: std::io::Error,
    },
}

/// Whether `line` is one line of printable ASCII, no `#` in it -- what a
/// plain scalar of YAML holds as written, after `- ` or `key: `.
fn plain(line: &str) -> bool {
    !line.is_empty()
        && !line.starts_with(' ')
        && line
            .bytes()
            .all(|byte| byte.is_ascii_graphic() || byte == b' ')
        && !line.contains(" #")
        && !line.contains(": ")
}

impl std::fmt::Debug for Seed<'_> {
    /// Every field but the host key's private half, which it withholds.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Seed")
            .field("instance", &self.instance)
            .field("authorised", &self.authorised)
            .field("host_private", &"(withheld)")
            .field("host_public", &self.host_public)
            .finish()
    }
}

impl Seed<'_> {
    /// `meta-data`: the instance's ID.
    #[must_use]
    pub fn meta_data(&self) -> String {
        format!("instance-id: {}\n", self.instance)
    }

    /// `user-data`, a cloud-config: the one account [`ACCOUNT`], with
    /// Bash, sudo without a password and the run's key; the image's host
    /// keys deleted and the run's ed25519 host key in their place; the name
    /// the image gives it kept; and [`FINISHED`] said when cloud-init is
    /// done.
    ///
    /// # Errors
    ///
    /// [`Unseeded::Value`] where a value cannot be written as it is.
    pub fn user_data(&self) -> Result<String, Unseeded> {
        let refused = |field: &'static str, value: &str| Unseeded::Value {
            field,
            value: value.to_owned(),
        };
        if self.instance.is_empty()
            || !self
                .instance
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return Err(refused("the instance's ID", self.instance));
        }
        for (field, line) in [
            ("the key the account logs in by", self.authorised.trim_end()),
            ("the host key's public half", self.host_public.trim_end()),
        ] {
            if !plain(line) {
                return Err(refused(field, line));
            }
        }
        let private = self.host_private.trim_end();
        if !private.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----")
            || !private.ends_with("-----END OPENSSH PRIVATE KEY-----")
            || !private.lines().all(plain)
        {
            return Err(refused("the host key's private half", "(its armour)"));
        }
        let mut data = String::from("#cloud-config\n");
        let _ = write!(
            data,
            "users:\n  - name: {ACCOUNT}\n    shell: /bin/bash\n    sudo: ALL=(ALL) NOPASSWD:ALL\n    \
             ssh_authorized_keys:\n      - {}\n",
            self.authorised.trim_end()
        );
        data.push_str("preserve_hostname: true\nssh_deletekeys: true\nssh_keys:\n");
        data.push_str("  ed25519_private: |\n");
        for line in private.lines() {
            let _ = writeln!(data, "    {line}");
        }
        let _ = writeln!(data, "  ed25519_public: {}", self.host_public.trim_end());
        let _ = writeln!(data, "final_message: \"{FINISHED} $UPTIME s\"");
        Ok(data)
    }

    /// The seed written to `file`, made new and read by this user alone: a
    /// FAT32 volume labelled `CIDATA` holding `meta-data` and `user-data`,
    /// written sparse -- every piece of it that holds anything at its
    /// place, the rest left as a hole that reads as zeroes.
    ///
    /// # Errors
    ///
    /// [`Unseeded`]: a value cannot be written, the volume not laid out, or
    /// the file not made or written.
    pub fn written(&self, file: &Path) -> Result<(), Unseeded> {
        let unwritten = |source| Unseeded::Unwritten {
            file: file.to_owned(),
            source,
        };
        let user_data = self.user_data()?;
        let meta_data = self.meta_data();
        // FAT32 at clusters of four kibibytes, as every ESP atomos writes,
        // labelled `CIDATA`: in the boot sector and as the root directory's
        // volume entry, where blkid, and so cloud-init, reads it.
        let volume = atomos_fat::write::write(
            &[
                atomos_fat::write::File {
                    path: "meta-data",
                    contents: meta_data.as_bytes(),
                },
                atomos_fat::write::File {
                    path: "user-data",
                    contents: user_data.as_bytes(),
                },
            ],
            atomos_fat::write::Layout {
                hidden: 0,
                sectors: SEED_SECTORS,
                sector: atomos_fat::boot::Sector::Bytes512,
            },
            &atomos_fat::write::Format {
                label: *b"CIDATA     ",
                ..atomos_fat::write::Format::ESP
            },
        )?;
        let written = File::options()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(file)
            .map_err(unwritten)?;
        written.set_len(volume.bytes).map_err(unwritten)?;
        for piece in &volume.pieces {
            written
                .write_all_at(&piece.bytes, piece.at)
                .map_err(unwritten)?;
        }
        Ok(())
    }
}

/// What a foreign host is given: its processors, its memory, and the size
/// of the disk it starts from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Size {
    /// Its logical processors.
    pub processors: NonZeroU32,
    /// Its memory, in mebibytes.
    pub memory: NonZeroU64,
    /// The disk it starts from, in gibibytes: the image's own, and the
    /// room cloud-init grows its partition into.
    pub disk: u64,
}

/// A foreign host booted from a vendor's cloud image and set up by its
/// seed, reached over SSH as [`ACCOUNT`] ([`Machine::reach`]) -- powered
/// off, and its QEMU stopped, when this is dropped.
#[derive(Debug)]
pub struct Machine {
    launched: Launched,
    /// The directory QEMU was started in, which holds its files.
    directory: PathBuf,
    /// How it is reached: SSH and scp, trusting its host key alone.
    reach: Reach,
}

/// What a machine is given before it starts, made in its directory: the
/// key its account logs in by, the public half of the host key it is
/// handed, and its seed.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Keyed {
    /// The private half of the key [`ACCOUNT`] logs in by.
    key: PathBuf,
    /// The public half of the machine's host key, as `ssh-keygen` wrote it.
    host_public: String,
    /// The seed's volume.
    seed: PathBuf,
}

impl Machine {
    /// A machine of `image` from the images' directory `images` (the
    /// rehearsals' is [`IMAGES`]'s, or [`IMAGES_BY_DEFAULT`]), `size`, its files in `directory`, named `name` in its keys and its
    /// instance's ID: its keys made, its seed and its disk written, its
    /// firmware's store a copy of Debian's, launched on a port of the
    /// loopback proven QEMU's, and waited for until cloud-init has said it
    /// set the machine up ([`FINISHED`]) -- within [`Timeout::Boot`] of
    /// QEMU's own time -- and asked, once, that it did so without a fault.
    ///
    /// # Panics
    ///
    /// Where the image is not the one pinned (with the command that fetches
    /// it), a file cannot be written, the machine cannot be launched, or it
    /// did not come up set up -- each with what it said last, its serial
    /// line kept in `directory`.
    #[must_use]
    pub fn booted(name: &str, image: &Image, images: &Path, size: Size, directory: &Path) -> Self {
        Self::started(name, image, images, size, directory)
            .unwrap_or_else(|unbooted| panic!("{}", told(&unbooted, directory)))
    }

    /// [`Machine::booted`]'s machine, or why it did not come up set up.
    fn started(
        name: &str,
        image: &Image,
        images: &Path,
        size: Size,
        directory: &Path,
    ) -> Result<Self, Unbooted> {
        let pinned = image.pinned(images)?;
        let keyed = keyed(&OPENSSH, name, directory);
        let disk = directory.join("disk.qcow2");
        let described = |ssh| Host {
            directory: directory.to_owned(),
            disk: disk.clone(),
            seed: keyed.seed.clone(),
            processors: size.processors,
            memory: size.memory,
            ssh,
        };
        let variables = described(0).machine().variables;
        let log = directory.join(QEMU_LOG);
        let started = listening::started(
            Transport::Tcp,
            |port| {
                // A disk and a store of its own at each start: one that an
                // attempt stopped for its port began to write is no first
                // boot, and cloud-init would not set it up again.
                removed(&disk)?;
                removed(&variables)?;
                overlaid(&pinned, &disk, size.disk)?;
                std::fs::copy(atomos_qemu::VARIABLES, &variables)?;
                launch::launch(
                    &described(port).machine(),
                    crate::qemu::cleared_environment(),
                    &log,
                    launch::Commands::Unrecorded,
                    &Timeout::Answer,
                )
                .map_err(std::io::Error::other)
            },
            Launched::pid,
        );
        let (launched, port) = started?;
        let machine = Self {
            launched,
            directory: directory.to_owned(),
            reach: Reach::trusting(&OPENSSH, directory, &keyed.key, &keyed.host_public, port),
        };
        machine.set_up()?;
        Ok(machine)
    }

    /// Waited for until cloud-init said it set the machine up, and asked
    /// whether it did so without a fault.
    ///
    /// # Errors
    ///
    /// Where its serial line cannot be watched, or it did not say so
    /// within [`Timeout::Boot`] of QEMU's own time -- at once where
    /// cloud-init said its own last word in place of the seed's
    /// ([`UNSEEDED`]).
    ///
    /// # Panics
    ///
    /// Where cloud-init says it failed at anything.
    fn set_up(&self) -> Result<(), Unbooted> {
        let _starting = crate::evidence::started(self.launched.serial(), self.directory());
        let mut log = self.launched.followed()?;
        let watched = self
            .launched
            .watch((&mut log, &mut []), &Timeout::Boot, &[], |log, _| {
                Ok::<_, launch::Error>(looked(&crate::qemu::plain(&log.lines())))
            })?;
        judged(watched)?;
        // Its last word is said inside its last stage, before the stage
        // records how its modules ended: asked to wait, it answers once
        // the stage has.
        let status = self
            .reach
            .run("cloud-init status --wait --long", Timeout::Boot);
        assert!(
            status.status.success(),
            "cloud-init set the machine up with a fault ({}):\n{}{}",
            status.status,
            String::from_utf8_lossy(&status.stdout),
            String::from_utf8_lossy(&status.stderr)
        );
        Ok(())
    }

    /// The directory QEMU was started in: its serial line's log, QEMU's
    /// own and its files.
    #[must_use]
    pub fn directory(&self) -> &Path {
        &self.directory
    }

    /// How it is reached: SSH and scp as [`ACCOUNT`], trusting its host
    /// key alone.
    #[must_use]
    pub fn reach(&self) -> &Reach {
        &self.reach
    }
}

impl Drop for Machine {
    /// Powered off as its account would, and waited for until QEMU ended,
    /// within [`Timeout::Start`] of QEMU's own time; stopped where it did
    /// not end -- a machine left running holds its memory until somebody
    /// notices.
    fn drop(&mut self) {
        let _ = self.reach.ssh("sudo poweroff").output();
        let _ = self.launched.followed().map(|mut log| {
            self.launched
                .watch((&mut log, &mut []), &Timeout::Start, &[], |_, _| {
                    Ok::<_, launch::Error>(ControlFlow::<(), _>::Continue(None))
                })
        });
        self.launched.stopped();
    }
}

/// A machine reached at a port of this host's loopback as [`ACCOUNT`]: the
/// words SSH and scp are started with, the run's key alone, no question
/// asked, and the machine's host key pinned in a `known_hosts` that holds
/// it alone -- whatever else answers there is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reach {
    /// The programs it starts.
    programs: OpenSsh,
    /// The words SSH is started with, before the command.
    ssh: Vec<String>,
    /// The words scp is started with, before what it copies.
    scp: Vec<String>,
}

/// The programs of OpenSSH a machine's keys are made and it is reached by,
/// each by its name on the `PATH` or by its path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpenSsh {
    /// `ssh`.
    pub ssh: &'static str,
    /// `scp`.
    pub scp: &'static str,
    /// `ssh-keygen`.
    pub keygen: &'static str,
}

/// OpenSSH's programs on the `PATH`, as Debian's `openssh-client` installs
/// them (`ci/tools.tsv`).
pub const OPENSSH: OpenSsh = OpenSsh {
    ssh: "ssh",
    scp: "scp",
    keygen: "ssh-keygen",
};

impl Reach {
    /// The reach by `programs` of the machine whose host key's public half
    /// is `host_public`, at `port` of this host's loopback, logged into by
    /// `key`, its `known_hosts` written in `directory`.
    ///
    /// # Panics
    ///
    /// Where the host key is no key, or the file could not be written.
    fn trusting(
        programs: &OpenSsh,
        directory: &Path,
        key: &Path,
        host_public: &str,
        port: u16,
    ) -> Self {
        let known = directory.join("known_hosts");
        let mut fields = host_public.split_whitespace();
        let (kind, public) = (fields.next(), fields.next());
        let (Some(kind), Some(public)) = (kind, public) else {
            panic!("the host key's public half is no key: {host_public:?}");
        };
        std::fs::write(&known, format!("[127.0.0.1]:{port} {kind} {public}\n"))
            .unwrap_or_else(|error| panic!("{}: {}", known.display(), atomos_error::said(&error)));
        let trusted = [
            "-i".to_owned(),
            key.display().to_string(),
            "-o".to_owned(),
            "BatchMode=yes".to_owned(),
            "-o".to_owned(),
            "StrictHostKeyChecking=yes".to_owned(),
            "-o".to_owned(),
            format!("UserKnownHostsFile={}", known.display()),
            "-q".to_owned(),
        ];
        let mut ssh = trusted.to_vec();
        ssh.extend([
            "-p".to_owned(),
            port.to_string(),
            format!("{ACCOUNT}@127.0.0.1"),
        ]);
        let mut scp = trusted.to_vec();
        scp.extend(["-P".to_owned(), port.to_string(), "-r".to_owned()]);
        Self {
            programs: *programs,
            ssh,
            scp,
        }
    }

    /// `command` run on the machine as [`ACCOUNT`], by the shell their
    /// account names, as SSH runs a command: started, not yet run -- the
    /// caller gives it its input, its category and how it says what it
    /// says.
    #[must_use]
    pub fn ssh(&self, command: &str) -> Run {
        Run::new(self.programs.ssh).args(&self.ssh).args([command])
    }

    /// `command` run to its end within `within`, what it says on either
    /// stream apart; SSH's own status, 255, where it reached no machine.
    ///
    /// # Panics
    ///
    /// Where SSH cannot be started or the command did not end within
    /// `within`.
    #[must_use]
    pub fn run(&self, command: &str, within: Timeout) -> Output {
        self.ssh(command)
            .timeout(within)
            .output()
            .unwrap_or_else(|error| panic!("{command}: {}", atomos_error::said(&error)))
    }

    /// `from`, a file or a directory of this host's, copied to `to` on the
    /// machine, a path of [`ACCOUNT`]'s home or an absolute one.
    ///
    /// # Panics
    ///
    /// Where it could not be copied within [`Timeout::Start`].
    pub fn copy(&self, from: &Path, to: &str) {
        let copied = Run::new(self.programs.scp)
            .args(&self.scp)
            .args([
                from.as_os_str(),
                format!("{ACCOUNT}@127.0.0.1:{to}").as_ref(),
            ])
            .timeout(Timeout::Start)
            .stderr_to_stdout()
            .output()
            .unwrap_or_else(|error| panic!("{}: {}", from.display(), atomos_error::said(&error)));
        assert!(
            copied.status.success(),
            "{} copied to the machine's {to}: {}",
            from.display(),
            String::from_utf8_lossy(&copied.stdout)
        );
    }
}

/// The keys of the machine named `name` made in `directory` by `programs`'
/// `ssh-keygen` -- the one its account logs in by, `key`, and the host key
/// it is handed, `host` -- and its seed written there, `seed.raw`, holding
/// both.
///
/// # Panics
///
/// Where a key could not be made or read, or the seed written.
fn keyed(programs: &OpenSsh, name: &str, directory: &Path) -> Keyed {
    let key = directory.join("key");
    let host = directory.join("host");
    made_key(programs.keygen, &key, &format!("atomos-{name}"));
    made_key(programs.keygen, &host, &format!("atomos-{name}-host"));
    let read = |file: &Path| {
        std::fs::read_to_string(file)
            .unwrap_or_else(|error| panic!("{}: {}", file.display(), atomos_error::said(&error)))
    };
    let host_public = read(&host.with_extension("pub"));
    let seed = directory.join("seed.raw");
    Seed {
        instance: &format!("atomos-{name}"),
        authorised: &read(&key.with_extension("pub")),
        host_private: &read(&host),
        host_public: &host_public,
    }
    .written(&seed)
    .unwrap_or_else(|error| panic!("the seed: {}", atomos_error::said(&error)));
    Keyed {
        key,
        host_public,
        seed,
    }
}

/// An ed25519 key made at `file` by `keygen`, OpenSSH's `ssh-keygen`, with
/// no passphrase and `comment`: its public half beside it, `<file>.pub`.
///
/// # Panics
///
/// Where `keygen` could not be started or made no key.
fn made_key(keygen: &str, file: &Path, comment: &str) {
    let made = Run::new(keygen)
        .args(["-q", "-t", "ed25519", "-N", "", "-C", comment, "-f"])
        .args([file])
        .stderr_to_stdout()
        .output()
        .unwrap_or_else(|error| panic!("{keygen}: {}", atomos_error::said(&error)));
    assert!(
        made.status.success(),
        "ssh-keygen made no key at {}: {}",
        file.display(),
        String::from_utf8_lossy(&made.stdout)
    );
}

/// `file` gone, whether it was there or not.
///
/// # Errors
///
/// Where it is there and could not be removed.
fn removed(file: &Path) -> Result<(), std::io::Error> {
    match std::fs::remove_file(file) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

/// An overlay of `image`, a qcow2, written to `file`: a disk of
/// `gibibytes`, every byte of it the image's where the image has one, and
/// what the machine writes the overlay's; made anew, never over a file.
///
/// # Errors
///
/// Where it is there already, or could not be written.
fn overlaid(image: &Path, file: &Path, gibibytes: u64) -> Result<(), std::io::Error> {
    let mut out = File::options()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(file)?;
    atomos_image::qcow2::overlay(
        &atomos_image::sparse::Disk {
            sectors: gibibytes << 30 >> 9,
            extents: &[],
        },
        &atomos_image::qcow2::Backing {
            file: image,
            format: "qcow2",
            covered: 0..0,
        },
        &mut out,
    )
    .map(drop)
    .map_err(std::io::Error::other)
}

#[cfg(test)]
mod tests;
