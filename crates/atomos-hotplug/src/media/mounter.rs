// SPDX-License-Identifier: Apache-2.0

//! The mounter, `atomos-hotplug mounter`, and the media service's way to
//! it ([`Client`]).
//!
//! The media service decides; the mounter acts. It is the one of the two
//! that holds a capability: root, `CAP_SYS_ADMIN` and `CAP_CHOWN`, in the
//! machine's mount namespace, so that what it mounts below `/run/media`
//! is every process's -- Files' among them. It opens no socket: systemd
//! listens on [`atomos_media_interface::MOUNTER`], a `SOCK_SEQPACKET`
//! socket only the media service's account may reach, and hands it over
//! as its standard input (`StandardInput=socket`, `Accept=no`); so
//! decision 0327's rule for a case of root's that opens a local socket
//! does not reach it, and the manager's private socket stays out of its
//! reach by construction. It accepts on it by
//! atomos-serving's [`Accepting`] on the event loop: a connection it has
//! no descriptor for (`EMFILE`) pauses the socket, said at each doubling
//! of the pause, and is taken once a descriptor is free -- never the end
//! of the mounter (coretech-r83 D-11). **Only the media service is
//! answered**: each connection's user as the kernel names it
//! (`SO_PEERCRED`) must be the account the mounter is told the service
//! runs as ([`Mounter::new`]), whatever the socket's mode lets in --
//! root's process too is refused.
//!
//! **It believes nothing of a request but who and which.** A mount names
//! the volume by the kernel's name and the person; the mounter finds the
//! volume itself, as the service does ([`super::volumes::found`]): a
//! volume of a person's drive with udev's record, its file system on the
//! owner's list, mounted nowhere yet, of no disk the system uses, mounted
//! with the list's type, flags and options ([`super::hands::Machine`]).
//! The person -- their name, account and group -- it takes on the
//! service's word, as it cannot ask logind (it opens no socket): root's
//! account is refused, and a person's directory is never given to another
//! group, so a service that lied could mount a stick for the wrong person
//! below that person's own directory, and no more. An unmount names a
//! place, which must be a person's mount's directory below `/run/media`; a
//! drive let go is found by its disk's name, its switches read from sysfs,
//! a card reader's port left on for its other slots and an optical
//! drive's tray left to its button.

use std::convert::Infallible;
use std::os::fd::OwnedFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Component, Path, PathBuf};
use std::rc::Rc;
use std::time::Duration;

use atomos_error::said;
use atomos_event_loop::{EventLoop, Generic, RegistrationToken};
use atomos_journal::{Journal, Said};
use atomos_media_interface::protocol::{Answer, Request};
use atomos_serving::accepting::{Accepted, Accepting};
use atomos_syscall::net::SocketAddrUnix;
use atomos_syscall::process::Uid;

use super::hands::{Failure, Hands};
use super::volumes::{self, Drive, Volume};
use crate::presence::Person;

/// The longest record either side writes, with room to spare.
const RECORD: usize = 2048;

/// How long the service waits for the mounter's answer: a mount of a
/// slow card, its journal replayed, takes seconds.
const PATIENCE: Duration = Duration::from_secs(60);

/// What the mounter's socket is called in what is said of it.
const SOCKET: &str = "the media service's mounter's socket";

/// The mounter: its hands, where it finds the machine's volumes and its
/// mounts, and whom it answers.
#[derive(Debug)]
pub struct Mounter<H> {
    hands: H,
    sys: PathBuf,
    records: PathBuf,
    media: PathBuf,
    table: PathBuf,
    service: Uid,
}

/// What a turn of the mounter's loop brought: the connections accepted,
/// the lines to say, and whether the socket was shut.
#[derive(Debug, Default)]
struct Turn {
    connections: Vec<UnixStream>,
    said: Vec<Said>,
    shut: bool,
}

/// Whether `name` is one part of a path a person's name or a directory
/// may be: not empty, no `/`, not `.` or `..`.
fn one_part(name: &str) -> bool {
    !name.is_empty() && !name.contains('/') && name != "." && name != ".."
}

impl<H: Hands> Mounter<H> {
    /// The mounter acting by `hands` on the machine whose sysfs is `sys`,
    /// whose udev records are in `records`, whose people's media are
    /// mounted below `media` and whose mount table is at `table`, for the
    /// media service alone, which runs as `service`.
    pub fn new(
        hands: H,
        sys: &Path,
        records: &Path,
        media: &Path,
        table: &Path,
        service: Uid,
    ) -> Self {
        Self {
            hands,
            sys: sys.to_path_buf(),
            records: records.to_path_buf(),
            media: media.to_path_buf(),
            table: table.to_path_buf(),
            service,
        }
    }

    /// The answer to `request`, asked by a process of the user `asker`:
    /// refused, nothing done, unless that is the media service's account.
    pub fn answer(&mut self, request: Request, asker: Uid) -> Answer {
        if asker != self.service {
            return Answer::Refused(format!(
                "user {} is not the media service's account, the one the mounter answers",
                asker.as_raw()
            ));
        }
        match request {
            Request::Mount {
                device,
                number,
                uuid,
                uid,
                gid,
                person,
                read_only,
            } => {
                if !one_part(&person) {
                    return Answer::Refused(format!("{person:?} is no person's name"));
                }
                if uid == 0 || gid == 0 {
                    return Answer::Refused(format!("{person} is root's account, no person's"));
                }
                let Ok(mounts) = atomos_mounts::table_at(&self.table) else {
                    return Answer::Refused(
                        "the kernel's mount table could not be read".to_owned(),
                    );
                };
                let found = volumes::found(&self.sys, &self.records);
                let Some(volume) = found.volumes.get(&device) else {
                    return Answer::Refused(format!("{device:?} is no medium of a person's"));
                };
                if let Some(refused) = not_the_judged(volume, number, &uuid) {
                    return refused;
                }
                let number = format!("{}:{}", volume.number.0, volume.number.1);
                if mounts.iter().any(|mount| mount.device == number) {
                    return Answer::Refused(format!("{device} is mounted already"));
                }
                if found
                    .in_the_system_s_use(&mounts, &self.media)
                    .contains(&volume.disk)
                {
                    return Answer::Refused(format!("{device} is of a disk the system uses"));
                }
                let Some(file_system) = volume
                    .signature
                    .as_deref()
                    .and_then(atomos_media_interface::of)
                else {
                    return Answer::Refused(format!("{device} holds no file system atomos mounts"));
                };
                let person = Person {
                    uid,
                    gid,
                    name: person,
                };
                match self.hands.mount(volume, file_system, read_only, &person) {
                    Ok(place) => Answer::Mounted(place),
                    Err(failure) => Answer::Refused(said(&failure)),
                }
            }
            Request::Unmount { place, gone } => {
                let below = Path::new(&place).strip_prefix(&self.media);
                let parts: Vec<Component<'_>> =
                    below.map_or_else(|_| Vec::new(), |below| below.components().collect());
                let a_mount_s = matches!(
                    parts.as_slice(),
                    [Component::Normal(_), Component::Normal(_)]
                );
                if !a_mount_s {
                    return Answer::Refused(format!("{place:?} is no mount of a person's"));
                }
                match self.hands.unmount(&place, gone) {
                    Ok(()) => Answer::Done,
                    Err(failure) => Answer::Refused(said(&failure)),
                }
            }
            Request::PowerOff { disk } => {
                let Ok(mounts) = atomos_mounts::table_at(&self.table) else {
                    return Answer::Refused(
                        "the kernel's mount table could not be read".to_owned(),
                    );
                };
                let found = volumes::found(&self.sys, &self.records);
                let Some(drive) = found.alone(&disk) else {
                    return Answer::Refused(format!("{disk:?} is no drive of a person's"));
                };
                if found
                    .in_the_system_s_use(&mounts, &self.media)
                    .contains(&disk)
                {
                    return Answer::Refused(format!("{disk} is a disk the system uses"));
                }
                match self.hands.power_off(&drive) {
                    Ok(()) => Answer::Done,
                    Err(failure) => Answer::Refused(said(&failure)),
                }
            }
        }
    }

    /// Every connection on `listener`, systemd's socket, answered in turn,
    /// a record for a record, each as asked by its user as the kernel
    /// names it; a record that is no request ends its connection. A
    /// connection that cannot be accepted -- no descriptor free -- pauses
    /// the socket, said, and is taken once one is ([`Accepting`]). Returns
    /// only where the socket was shut, or the loop cannot run, said.
    pub fn serve(&mut self, listener: OwnedFd, journal: &mut dyn Journal) {
        if let Err(error) = self.accepting(listener, journal) {
            crate::journal::mounter_unusable(journal, said(&error));
        }
    }

    /// [`Mounter::serve`]'s loop: until the socket is shut, or the loop
    /// fails.
    fn accepting(
        &mut self,
        listener: OwnedFd,
        journal: &mut dyn Journal,
    ) -> Result<(), atomos_event_loop::Error> {
        let listener = UnixListener::from(listener);
        listener
            .set_nonblocking(true)
            .map_err(Box::from)
            .map_err(atomos_event_loop::Error::Source)?;
        let mut event_loop = EventLoop::<Turn>::new()?;
        event_loop.handle().insert_source(
            Accepting::new(listener, SOCKET),
            |accepted, turn: &mut Turn| match accepted {
                Accepted::Connection(connection) => turn.connections.push(connection),
                Accepted::Resumed(said) => turn.said.push(said),
                // A failure one of a run of them says, or one it does not.
                Accepted::Refused { said, .. } => turn.said.extend(said),
                Accepted::Shut(said) => {
                    turn.said.push(said);
                    turn.shut = true;
                }
            },
        )?;
        let mut turn = Turn::default();
        while !turn.shut {
            let dispatched = event_loop.dispatch(None, &mut turn);
            for (priority, message, line) in turn.said.drain(..) {
                journal.say(priority, message, line);
            }
            for connection in std::mem::take(&mut turn.connections) {
                self.answered(&connection);
            }
            dispatched?;
        }
        Ok(())
    }

    /// `connection`'s records answered, one after another, as asked by its
    /// user as the kernel named it at `connect(2)`, until it ends or sends
    /// what is no request.
    fn answered(&mut self, connection: &UnixStream) {
        // A connection that fails ends: its service asks again on a new one.
        let _ = self.answering(connection);
    }

    /// [`Mounter::answered`]'s records, until one is no request, or the
    /// connection fails.
    fn answering(&mut self, connection: &UnixStream) -> Result<(), std::io::Error> {
        // Accepted from a socket that does not wait, the connection itself
        // waits for the service's next record.
        connection.set_nonblocking(false)?;
        // Who asks, as the kernel named them at connect(2), read by the one
        // reader of it (coretech-r148 A148-4).
        let asker = asker_of(connection).ok_or(std::io::ErrorKind::InvalidData)?;
        let mut record = [0_u8; RECORD];
        loop {
            let length = std::io::Read::read(&mut &*connection, &mut record)?;
            let Ok(request) = Request::read(&record[..length]) else {
                return Ok(());
            };
            let answer = self.answer(request, asker).encoded();
            std::io::Write::write_all(&mut &*connection, &answer)?;
        }
    }
}

/// The user the kernel names at `connection`'s other end, as it was at its
/// `connect(2)`, read by atomos-peer (decision 0216); none where it does
/// not name one.
fn asker_of(connection: &UnixStream) -> Option<Uid> {
    let user = atomos_peer::User::of(connection).ok()?;
    Uid::new(user.uid()).ok()
}

/// The media service's way to the mounter: a connection to its socket,
/// made again whenever it failed, its answers waited for on an event loop
/// of its own (decision 0149) that it keeps: made at its first ask, so that
/// a connection made anew later takes no descriptor but its own -- the
/// descriptor a full table leaves is enough for it.
#[derive(Debug)]
pub struct Client {
    socket: PathBuf,
    connection: Option<Connected>,
    /// The loop its answers are waited for in; gone once a wait of it
    /// failed, which ends a loop.
    waiting: Option<EventLoop<bool>>,
    /// How long an answer is waited for: [`PATIENCE`].
    patience: Duration,
}

/// A connection to the mounter, shared with the source of [`Client`]'s
/// loop that waits for its answers.
#[derive(Debug)]
struct Connected {
    stream: Rc<UnixStream>,
    source: RegistrationToken,
}

impl Client {
    /// The mounter, reached at `socket` ([`atomos_media_interface::MOUNTER`]
    /// on a machine) once it is first asked.
    #[must_use]
    pub fn at(socket: &Path) -> Self {
        Self {
            socket: socket.to_path_buf(),
            connection: None,
            waiting: None,
            patience: PATIENCE,
        }
    }

    /// `request` asked of the mounter and its answer read, the connection
    /// made first where there is none; a failed one let go.
    fn ask(&mut self, request: &Request) -> Result<Answer, Failure> {
        let asked = self.asked(request);
        // A failed connection let go, the next ask made on a new one.
        if asked.is_err() {
            self.let_go();
        }
        asked.map_err(|source| Failure::Mounter {
            socket: self.socket.clone(),
            source,
        })
    }

    /// [`Client::ask`]'s answer, or why there is none.
    fn asked(&mut self, request: &Request) -> Result<Answer, std::io::Error> {
        let waiting = match self.waiting.take() {
            Some(waiting) => waiting,
            None => EventLoop::new().map_err(std::io::Error::other)?,
        };
        let waiting = self.waiting.insert(waiting);
        let connection = match self.connection.take() {
            Some(connection) => connection,
            None => over(waiting, connected(&self.socket, self.patience)?)?,
        };
        let stream = Rc::clone(&connection.stream);
        self.connection = Some(connection);
        std::io::Write::write_all(&mut &*stream, &request.encoded())?;
        answered(waiting, &stream, self.patience)
    }

    /// The connection let go, its source taken out of the loop; the loop
    /// too where that fails, as it does once a wait of it failed.
    fn let_go(&mut self) {
        let Some(connection) = self.connection.take() else {
            return;
        };
        let removed = self
            .waiting
            .as_ref()
            .map(|waiting| waiting.handle().remove(connection.source));
        self.waiting = self
            .waiting
            .take()
            .filter(|_| matches!(removed, Some(Ok(()))));
    }
}

/// `stream` as [`Client`]'s connection, its answers waited for in
/// `waiting`.
fn over(waiting: &EventLoop<bool>, stream: UnixStream) -> Result<Connected, std::io::Error> {
    let stream = Rc::new(stream);
    let source = waiting
        .handle()
        .insert_source(
            Generic::<Rc<UnixStream>, Infallible>::new(Rc::clone(&stream)),
            super::ready,
        )
        .map_err(std::io::Error::other)?;
    Ok(Connected { stream, source })
}

/// A connection to the mounter's socket at `socket`, made within
/// `patience`: a mounter whose queue of connections stays full holds the
/// service no longer (coretech-r143 A143-5; CONTRIBUTING.md §5d rule 38).
fn connected(socket: &Path, patience: Duration) -> Result<UnixStream, std::io::Error> {
    let address = SocketAddrUnix::new(socket)?;
    let fd = atomos_syscall::net::sockopt::connect_unix_seqpacket_within(&address, patience)?;
    Ok(UnixStream::from(fd))
}

/// `connection`'s next record, waited for `patience` at most in `waiting`,
/// where its source is.
fn answered(
    waiting: &mut EventLoop<bool>,
    connection: &UnixStream,
    patience: Duration,
) -> Result<Answer, std::io::Error> {
    let mut came = false;
    waiting
        .dispatch(Some(patience), &mut came)
        .map_err(std::io::Error::other)?;
    if !came {
        return Err(std::io::ErrorKind::TimedOut.into());
    }
    let mut record = [0_u8; RECORD];
    let length = std::io::Read::read(&mut &*connection, &mut record)?;
    Answer::read(&record[..length])
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))
}

impl Hands for Client {
    fn mount(
        &mut self,
        volume: &Volume,
        _file_system: &'static atomos_media_interface::FileSystem,
        read_only: bool,
        person: &Person,
    ) -> Result<String, Failure> {
        let request = Request::Mount {
            device: volume.name.clone(),
            number: volume.number,
            uuid: volume.uuid.clone().unwrap_or_default(),
            uid: person.uid,
            gid: person.gid,
            person: person.name.clone(),
            read_only,
        };
        match self.ask(&request)? {
            Answer::Mounted(place) => Ok(place),
            answer => Err(refused(&request, said_of(&answer))),
        }
    }

    fn unmount(&mut self, place: &str, gone: bool) -> Result<(), Failure> {
        let request = Request::Unmount {
            place: place.to_owned(),
            gone,
        };
        match self.ask(&request)? {
            Answer::Done => Ok(()),
            answer => Err(refused(&request, said_of(&answer))),
        }
    }

    fn power_off(&mut self, drive: &Drive) -> Result<(), Failure> {
        let request = Request::PowerOff {
            disk: drive.disk.clone(),
        };
        match self.ask(&request)? {
            Answer::Done => Ok(()),
            answer => Err(refused(&request, said_of(&answer))),
        }
    }
}

/// The refusal of `volume` where it is not the very medium the service
/// judged, of the number `number` and the UUID `uuid`: one put in its
/// place since may be named the same by the kernel (the mediamounts
/// review, finding 3); none where it is.
fn not_the_judged(volume: &Volume, number: (u32, u32), uuid: &str) -> Option<Answer> {
    let found = volume.uuid.as_deref().unwrap_or_default();
    (volume.number != number || found != uuid).then(|| {
        Answer::Refused(format!(
            "{} is not the medium the media service judged ({}:{} {uuid:?}): it is {}:{} \
             {found:?} now",
            volume.name, number.0, number.1, volume.number.0, volume.number.1
        ))
    })
}

/// What `answer`, no answer its request expects, says.
fn said_of(answer: &Answer) -> String {
    match answer {
        Answer::Refused(why) => why.clone(),
        Answer::Done => "done, where a place was expected".to_owned(),
        Answer::Mounted(place) => format!("mounted at {place}, where nothing was"),
    }
}

/// The mounter's refusal of `request`, for the reason `why`.
fn refused(request: &Request, why: String) -> Failure {
    Failure::Refused {
        asked: match request {
            Request::Mount { device, .. } => format!("mount {device}"),
            Request::Unmount { place, .. } => format!("unmount {place}"),
            Request::PowerOff { disk } => format!("let {disk} go"),
        },
        why,
    }
}

#[cfg(test)]
mod tests {
    use std::io::ErrorKind::{InvalidData, TimedOut};
    use std::os::fd::{AsFd as _, OwnedFd};
    use std::path::Path;
    use std::sync::{Arc, Mutex};

    use atomos_journal::Recorded;
    use atomos_media_interface::FileSystem;
    use atomos_media_interface::protocol::{Answer, Request};
    use atomos_syscall::net::{AddressFamily, SocketAddrUnix, SocketType};
    use atomos_syscall::process::Uid;

    use super::{Client, Mounter};
    use crate::media::hands::{Failure, Hands};
    use crate::media::volumes::tests::{laid, recorded};
    use crate::media::volumes::{Drive, Volume};
    use crate::presence::Person;

    /// `stream` taken as `client`'s connection, as if it had connected.
    fn taken(client: &mut Client, stream: std::os::unix::net::UnixStream) {
        let waiting = client
            .waiting
            .get_or_insert_with(|| atomos_event_loop::EventLoop::new().expect("a loop"));
        client.connection = Some(super::over(waiting, stream).expect("watched"));
    }

    /// Hands that record what they are asked, and fail where told.
    #[derive(Clone, Default)]
    struct Recorder {
        acts: Arc<Mutex<Vec<String>>>,
        failing: bool,
    }

    impl Recorder {
        fn acts(&self) -> Vec<String> {
            self.acts.lock().expect("the acts").clone()
        }

        fn done(&self, act: String) -> Result<(), Failure> {
            if self.failing {
                return Err(Failure::Refused {
                    asked: act,
                    why: "told to fail".to_owned(),
                });
            }
            self.acts.lock().expect("the acts").push(act);
            Ok(())
        }
    }

    impl Hands for Recorder {
        fn mount(
            &mut self,
            volume: &Volume,
            file_system: &'static FileSystem,
            read_only: bool,
            person: &Person,
        ) -> Result<String, Failure> {
            self.done(format!(
                "mount {} {}{} for {} {}:{}",
                volume.name,
                file_system.kernel,
                if read_only { " read-only" } else { "" },
                person.name,
                person.uid,
                person.gid
            ))?;
            Ok(format!("/run/media/{}/{}", person.name, volume.name))
        }

        fn unmount(&mut self, place: &str, gone: bool) -> Result<(), Failure> {
            self.done(format!("unmount {place} {gone}"))
        }

        fn power_off(&mut self, drive: &Drive) -> Result<(), Failure> {
            self.done(format!("power off {}", drive.disk))
        }
    }

    /// A machine with a removable vfat stick `sdb1` and a JFS one `sdc1`.
    /// The UUID of [`machine`]'s stick `sdb1`'s file system.
    const STICK_UUID: &str = "1A2B-3C4D";

    /// A mount table that holds the machine's root alone.
    const ROOT_ALONE: &str = "1 0 259:2 / / rw,relatime shared:1 - ext4 /dev/nvme0n1p2 rw\n";

    fn machine(root: &Path) -> (std::path::PathBuf, std::path::PathBuf, std::path::PathBuf) {
        let sys = root.join("sys");
        let records = root.join("udev");
        laid(
            &sys,
            "devices/virtual/sdb",
            "sdb",
            "8:16",
            &[("removable", "1\n")],
        );
        laid(
            &sys,
            "devices/virtual/sdb/sdb1",
            "sdb1",
            "8:17",
            &[("partition", "1\n")],
        );
        recorded(&records, "8:16", "E:ID_PART_TABLE_TYPE=dos\n");
        recorded(
            &records,
            "8:17",
            &format!("E:ID_FS_TYPE=vfat\nE:ID_FS_UUID={STICK_UUID}\n"),
        );
        laid(
            &sys,
            "devices/virtual/sdb/sdb2",
            "sdb2",
            "8:18",
            &[("partition", "2\n")],
        );
        recorded(&records, "8:18", "E:ID_FS_TYPE=vfat\n");
        laid(
            &sys,
            "devices/virtual/sdc",
            "sdc",
            "8:32",
            &[("removable", "1\n")],
        );
        recorded(&records, "8:32", "E:ID_FS_TYPE=jfs\n");
        let table = root.join("mountinfo");
        std::fs::write(&table, ROOT_ALONE).expect("a table");
        (sys, records, table)
    }

    /// The media service's account as the tests run it: the test's own
    /// user, who connects to the socket the tests listen on.
    fn service_account() -> Uid {
        atomos_syscall::process::getuid()
    }

    /// `request` asked of `mounter` by the media service.
    fn as_service(mounter: &mut Mounter<Recorder>, request: Request) -> Answer {
        mounter.answer(request, service_account())
    }

    /// The number and the UUID of the volume `device` of [`machine`], as
    /// the service judged it.
    fn judged(device: &str) -> ((u32, u32), String) {
        match device {
            "sdb" => ((8, 16), String::new()),
            "sdb1" => ((8, 17), STICK_UUID.to_owned()),
            "sdb2" => ((8, 18), String::new()),
            "sdc" => ((8, 32), String::new()),
            _ => ((8, 1), String::new()),
        }
    }

    fn mount(device: &str, person: &str) -> Request {
        let (number, uuid) = judged(device);
        Request::Mount {
            device: device.to_owned(),
            number,
            uuid,
            uid: 1000,
            gid: 1000,
            person: person.to_owned(),
            read_only: false,
        }
    }

    fn read_only(device: &str, person: &str) -> Request {
        let (number, uuid) = judged(device);
        Request::Mount {
            device: device.to_owned(),
            number,
            uuid,
            uid: 1000,
            gid: 1000,
            person: person.to_owned(),
            read_only: true,
        }
    }

    /// Verifies: REQ-PERIPHERAL-136, REQ-PERIPHERAL-139. Technique: decision-table. Oracle: specification.
    /// The mounter takes a request's person on the service's word alone,
    /// and finds the rest itself: a volume of a person's drive of the
    /// owner's list is mounted; a device that is no person's medium, a JFS
    /// stick, a person's name that is no one part of a path, a place that
    /// is no person's mount's directory, a drive unknown -- each refused,
    /// nothing done.
    #[test]
    fn the_mounter_does_only_what_it_finds_itself_to_be_a_person_s() {
        let root = tempfile::tempdir().expect("a directory");
        let (sys, records, table) = machine(root.path());
        let media = Path::new("/run/media");
        let recorder = Recorder::default();
        let mut mounter = Mounter::new(
            recorder.clone(),
            &sys,
            &records,
            media,
            &table,
            service_account(),
        );
        assert_eq!(
            as_service(&mut mounter, mount("sdb1", "anna")),
            Answer::Mounted("/run/media/anna/sdb1".to_owned())
        );
        assert_eq!(
            as_service(&mut mounter, read_only("sdb1", "anna")),
            Answer::Mounted("/run/media/anna/sdb1".to_owned()),
            "read-only, as asked"
        );
        let refused = |answer: Answer, wanted: &str| {
            assert!(
                matches!(&answer, Answer::Refused(why) if why.contains(wanted)),
                "{answer:?}"
            );
        };
        refused(
            as_service(&mut mounter, mount("sda1", "anna")),
            "no medium of a person's",
        );
        refused(
            as_service(&mut mounter, mount("sdc", "anna")),
            "no file system atomos mounts",
        );
        refused(
            as_service(&mut mounter, mount("sdb", "anna")),
            "no file system atomos mounts",
        );
        for person in ["", ".", "..", "a/b"] {
            refused(
                as_service(&mut mounter, mount("sdb1", person)),
                "no person's name",
            );
        }
        assert_eq!(
            as_service(
                &mut mounter,
                Request::Unmount {
                    place: "/run/media/anna/FOTOS".to_owned(),
                    gone: true
                }
            ),
            Answer::Done
        );
        for place in [
            "/run/media/anna",
            "/run/media/anna/FOTOS/deeper",
            "/run/media/anna/../root",
            "/etc",
            "relative/place",
        ] {
            refused(
                as_service(
                    &mut mounter,
                    Request::Unmount {
                        place: place.to_owned(),
                        gone: false,
                    },
                ),
                "no mount of a person's",
            );
        }
        assert_eq!(
            as_service(
                &mut mounter,
                Request::PowerOff {
                    disk: "sdb".to_owned()
                }
            ),
            Answer::Done
        );
        refused(
            as_service(
                &mut mounter,
                Request::PowerOff {
                    disk: "nvme0n1".to_owned(),
                },
            ),
            "no drive of a person's",
        );
        assert_eq!(
            recorder.acts(),
            [
                "mount sdb1 vfat for anna 1000:1000",
                "mount sdb1 vfat read-only for anna 1000:1000",
                "unmount /run/media/anna/FOTOS true",
                "power off sdb"
            ]
        );
    }

    /// Verifies: REQ-PERIPHERAL-138. Technique: fault-injection. Oracle: specification.
    /// Its hands' failure, for each request, is said as the answer.
    #[test]
    fn the_mounter_says_its_hands_failure() {
        let root = tempfile::tempdir().expect("a directory");
        let (sys, records, table) = machine(root.path());
        let media = Path::new("/run/media");
        let refused = |answer: Answer, wanted: &str| {
            assert!(
                matches!(&answer, Answer::Refused(why) if why.contains(wanted)),
                "{answer:?}"
            );
        };
        let failing = Recorder {
            failing: true,
            ..Recorder::default()
        };
        let mut mounter = Mounter::new(failing, &sys, &records, media, &table, service_account());
        refused(
            as_service(&mut mounter, mount("sdb1", "anna")),
            "told to fail",
        );
        refused(
            as_service(
                &mut mounter,
                Request::Unmount {
                    place: "/run/media/anna/FOTOS".to_owned(),
                    gone: false,
                },
            ),
            "told to fail",
        );
        refused(
            as_service(
                &mut mounter,
                Request::PowerOff {
                    disk: "sdb".to_owned(),
                },
            ),
            "told to fail",
        );
    }

    /// A listening `SOCK_SEQPACKET` socket at `path`, as systemd makes the
    /// mounter's.
    fn listening(path: &Path) -> OwnedFd {
        let socket = atomos_syscall::net::socket(AddressFamily::UNIX, SocketType::SEQPACKET, None)
            .expect("a socket");
        atomos_syscall::net::bind(&socket, &SocketAddrUnix::new(path).expect("an address"))
            .expect("bound");
        atomos_syscall::net::listen(&socket, 4).expect("listening");
        socket
    }

    /// Verifies: REQ-PERIPHERAL-137, REQ-PERIPHERAL-138. Technique: fault-injection. Oracle: specification.
    /// The stick the service judged pulled and a stranger's put in its
    /// place, which the kernel names `sdb1` again, between the service's
    /// round and its mount (the mediamounts review, finding 3): the request
    /// names the number and the UUID the service judged, and the mounter
    /// refuses a volume of another number or another UUID under that name,
    /// nothing done; the one judged is mounted. The breaker: the name
    /// alone, looked up afresh by the mounter, which mounts the stranger's.
    #[test]
    fn the_mounter_mounts_only_the_very_medium_the_service_judged() {
        let root = tempfile::tempdir().expect("a directory");
        let (sys, records, table) = machine(root.path());
        let recorder = Recorder::default();
        let mut mounter = Mounter::new(
            recorder.clone(),
            &sys,
            &records,
            Path::new("/run/media"),
            &table,
            service_account(),
        );
        let judged = |number: (u32, u32), uuid: &str| Request::Mount {
            device: "sdb1".to_owned(),
            number,
            uuid: uuid.to_owned(),
            uid: 1000,
            gid: 1000,
            person: "anna".to_owned(),
            read_only: false,
        };
        for (number, uuid) in [((8, 33), STICK_UUID), ((8, 17), "5E6F-7A8B"), ((8, 17), "")] {
            let answer = as_service(&mut mounter, judged(number, uuid));
            assert!(
                matches!(&answer, Answer::Refused(why) if why.contains("not the medium")),
                "{number:?} {uuid:?}: {answer:?}"
            );
        }
        assert_eq!(recorder.acts(), Vec::<String>::new(), "nothing done");
        assert_eq!(
            as_service(&mut mounter, judged((8, 17), STICK_UUID)),
            Answer::Mounted("/run/media/anna/sdb1".to_owned())
        );
    }

    /// Verifies: REQ-PERIPHERAL-138. Technique: scenario. Oracle: specification.
    /// Verifies: REQ-PERIPHERAL-139. Technique: decision-table. Oracle: specification.
    /// What the mounter reads of the machine's mounts itself, whatever the
    /// service asked: root named as the person, a volume mounted already,
    /// one of a disk whose other volume the system mounted outside the
    /// people's place, that disk let go, and a mount table that cannot be
    /// read -- each refused, nothing done.
    #[test]
    fn the_mounter_refuses_what_the_machine_s_mounts_forbid() {
        let root = tempfile::tempdir().expect("a directory");
        let (sys, records, table) = machine(root.path());
        let recorder = Recorder::default();
        let mut mounter = Mounter::new(
            recorder.clone(),
            &sys,
            &records,
            Path::new("/run/media"),
            &table,
            service_account(),
        );
        let refused = |answer: Answer, wanted: &str| {
            assert!(
                matches!(&answer, Answer::Refused(why) if why.contains(wanted)),
                "{answer:?}"
            );
        };
        let root_s = Request::Mount {
            device: "sdb1".to_owned(),
            number: (8, 17),
            uuid: STICK_UUID.to_owned(),
            uid: 0,
            gid: 0,
            person: "anna".to_owned(),
            read_only: false,
        };
        refused(as_service(&mut mounter, root_s), "root's account");
        std::fs::write(
            &table,
            format!("{ROOT_ALONE}36 1 8:17 / /efi rw,relatime shared:2 - vfat /dev/sdb1 rw\n"),
        )
        .expect("a table");
        refused(
            as_service(&mut mounter, mount("sdb1", "anna")),
            "mounted already",
        );
        refused(
            as_service(&mut mounter, mount("sdb2", "anna")),
            "a disk the system uses",
        );
        refused(
            as_service(
                &mut mounter,
                Request::PowerOff {
                    disk: "sdb".to_owned(),
                },
            ),
            "a disk the system uses",
        );
        std::fs::remove_file(&table).expect("gone");
        refused(
            as_service(&mut mounter, mount("sdb2", "anna")),
            "mount table could not be read",
        );
        refused(
            as_service(
                &mut mounter,
                Request::PowerOff {
                    disk: "sdb".to_owned(),
                },
            ),
            "mount table could not be read",
        );
        assert_eq!(recorder.acts(), Vec::<String>::new());
    }

    /// The service's way to its mounter over a socket as systemd hands it:
    /// a mount, an unmount and a drive let go asked and answered; a
    /// refusal said as the mounter said it; a record that is no request
    /// ends the connection, and the next ask makes it again; a mounter
    /// that is not there is said; and a socket shut ends the mounter,
    /// said.
    #[test]
    fn the_service_asks_its_mounter_over_its_socket() {
        let root = atomos_testkit::shallow::directory("asked").expect("a directory");
        let (sys, records, table) = machine(root.path());
        let socket = root.path().join("mounter");
        let listener = listening(&socket);
        let stopper = listener.try_clone().expect("its twin");
        let recorder = Recorder::default();
        let hands = recorder.clone();
        let (entries, heard) = std::sync::mpsc::channel();
        let serving = std::thread::spawn(move || {
            let mut journal = atomos_journal::Sending(entries);
            Mounter::new(
                hands,
                &sys,
                &records,
                Path::new("/run/media"),
                &table,
                service_account(),
            )
            .serve(listener, &mut journal);
        });
        let mut client = Client::at(&socket);
        let person = Person {
            uid: 1000,
            gid: 1000,
            name: "anna".to_owned(),
        };
        let volume = |name: &str| Volume {
            name: name.to_owned(),
            disk: "sdb".to_owned(),
            number: (8, 17),
            signature: Some("vfat".to_owned()),
            label: None,
            uuid: Some(STICK_UUID.to_owned()),
            first_handled: None,
            port: None,
            serial: None,
        };
        let vfat = atomos_media_interface::of("vfat").expect("listed");
        assert_eq!(
            client
                .mount(&volume("sdb1"), vfat, false, &person)
                .expect("mounted"),
            "/run/media/anna/sdb1"
        );
        client
            .unmount("/run/media/anna/sdb1", false)
            .expect("unmounted");
        let drive = Drive {
            disk: "sdb".to_owned(),
            scsi: None,
            usb: None,
        };
        client.power_off(&drive).expect("let go");
        let refused = client
            .mount(&volume("sdz1"), vfat, false, &person)
            .expect_err("unknown");
        assert_eq!(
            refused.to_string(),
            "the mounter refused to mount sdz1: \"sdz1\" is no medium of a person's"
        );
        assert!(client.unmount("/etc", false).is_err());
        let unknown = Drive {
            disk: "sdz".to_owned(),
            ..drive.clone()
        };
        assert!(client.power_off(&unknown).is_err());
        // A record that is no request: the mounter ends the connection, and
        // the next ask is made on a new one.
        let connection = client.connection.as_ref().expect("connected");
        std::io::Write::write_all(&mut &*connection.stream, &[9]).expect("written");
        assert!(client.power_off(&drive).is_err(), "the connection ended");
        client.power_off(&drive).expect("asked again");
        assert_eq!(recorder.acts().len(), 4);
        let absent = Client::at(&root.path().join("nowhere")).power_off(&drive);
        assert!(
            absent
                .expect_err("not there")
                .to_string()
                .ends_with("nowhere could not be asked")
        );
        // The mounter answers one connection at a time: the service's
        // closed, it waits on its socket again, where the shutdown ends it.
        drop(client);
        atomos_syscall::net::shutdown(stopper.as_fd(), atomos_syscall::net::Shutdown::Both)
            .expect("shut down");
        serving.join().expect("ended");
        let said: Vec<Recorded> = heard.try_iter().collect();
        assert!(
            said.iter().any(|entry| entry.message.is_some_and(
                |message| message.id == atomos_journal::message::journal::SOCKET_SHUT.id
            )),
            "{said:?}"
        );
    }

    /// Verifies: REQ-PERIPHERAL-138. Technique: fault-injection. Oracle:
    /// specification (coretech-r143 A143-5; CONTRIBUTING.md §5d rule 38).
    /// A mounter whose queue of connections stays full holds the service's
    /// ask no longer than its patience, said as a mounter not reached; the
    /// breaker, an unbounded connect, waits on.
    #[test]
    fn a_mounter_whose_queue_stays_full_holds_the_ask_no_longer_than_its_patience() {
        let root = atomos_testkit::shallow::directory("full-queue").expect("a directory");
        let socket = root.path().join("mounter");
        let listener =
            atomos_syscall::net::socket(AddressFamily::UNIX, SocketType::SEQPACKET, None)
                .expect("a socket");
        let address = SocketAddrUnix::new(&socket).expect("an address");
        atomos_syscall::net::bind(&listener, &address).expect("bound");
        atomos_syscall::net::listen(&listener, 0).expect("listening");
        let answer = atomos_testkit::timeout::Timeout::Answer.duration();
        let _waiting =
            atomos_syscall::net::sockopt::connect_unix_seqpacket_within(&address, answer)
                .expect("one waits in the queue");
        // A patience of a three-hundredth of an answer's bound: the bounded
        // connect starts, waits in the full queue for the patience and ends
        // there, where an unbounded one waits for as long as it stays full.
        let patience = answer / 300;
        let mut client = Client {
            socket,
            connection: None,
            waiting: None,
            patience,
        };
        let drive = Drive {
            disk: "sdb".to_owned(),
            scsi: None,
            usb: None,
        };
        let started = std::time::Instant::now();
        let refused = client.power_off(&drive).expect_err("not reached");
        let took = started.elapsed();
        assert!(
            matches!(&refused, Failure::Mounter { source, .. } if source.kind() == TimedOut),
            "{refused:?}"
        );
        assert!(took >= patience && took < answer, "{took:?}");
    }

    /// Verifies: REQ-PERIPHERAL-138. Technique: fault-injection. Oracle:
    /// specification.
    /// A mounter's answer that is no answer fails the ask, as one that
    /// never came does; and a mounter handed a descriptor that is no
    /// listening socket says it cannot serve, and returns.
    #[test]
    fn an_answer_that_is_no_answer_and_a_socket_that_is_none_are_said() {
        let root = tempfile::tempdir().expect("a directory");
        let mut client = Client::at(&root.path().join("mounter"));
        // The mounter's end of the connection, its answer waiting there
        // before it is asked.
        let (asking, garbling) = std::os::unix::net::UnixStream::pair().expect("a pair");
        std::io::Write::write_all(&mut &garbling, &[9]).expect("garbled");
        taken(&mut client, asking);
        let drive = Drive {
            disk: "sdb".to_owned(),
            scsi: None,
            usb: None,
        };
        let garbled = client.power_off(&drive).expect_err("no answer");
        assert!(
            matches!(&garbled, Failure::Mounter { source, .. } if source.kind() == InvalidData),
            "{garbled:?}"
        );
        assert!(client.connection.is_none(), "the connection let go");
        // A mounter that never answers: waited for its patience alone.
        let (asking, _silent) = std::os::unix::net::UnixStream::pair().expect("a pair");
        taken(&mut client, asking);
        client.patience = std::time::Duration::ZERO;
        let unanswered = client.power_off(&drive).expect_err("no answer");
        assert!(
            matches!(&unanswered, Failure::Mounter { source, .. } if source.kind() == TimedOut),
            "{unanswered:?}"
        );
        let (sys, records, table) = machine(root.path());
        let file = std::fs::File::create(root.path().join("no-socket")).expect("a file");
        let (entries, heard) = std::sync::mpsc::channel();
        let mut journal = atomos_journal::Sending(entries);
        Mounter::new(
            Recorder::default(),
            &sys,
            &records,
            Path::new("/run/media"),
            &table,
            service_account(),
        )
        .serve(OwnedFd::from(file), &mut journal);
        let said: Vec<Recorded> = heard.try_iter().collect();
        assert!(
            said.iter()
                .any(|entry| entry.message.is_some_and(|message| message.id
                    == atomos_journal::message::hotplug::MEDIA_MOUNTER_UNUSABLE.id)),
            "{said:?}"
        );
    }

    /// Verifies: REQ-PERIPHERAL-138. Technique: decision-table. Oracle:
    /// specification (homeplaces f3-1: the mounter answers the media
    /// service's account alone).
    /// A request of any other user -- a person's, root's -- is refused
    /// before anything of it is looked at, nothing done; the same request
    /// of the service's account is answered.
    #[test]
    fn the_mounter_answers_the_media_service_s_account_alone() {
        let root = tempfile::tempdir().expect("a directory");
        let (sys, records, table) = machine(root.path());
        let recorder = Recorder::default();
        let account = Uid::new(997).expect("an ID");
        let mut mounter = Mounter::new(
            recorder.clone(),
            &sys,
            &records,
            Path::new("/run/media"),
            &table,
            account,
        );
        for (asker, number) in [(1000, "1000"), (0, "0"), (998, "998")] {
            let asker = Uid::new(asker).expect("an ID");
            for request in [
                mount("sdb1", "anna"),
                Request::Unmount {
                    place: "/run/media/anna/sdb1".to_owned(),
                    gone: false,
                },
                Request::PowerOff {
                    disk: "sdb".to_owned(),
                },
            ] {
                assert_eq!(
                    mounter.answer(request, asker),
                    Answer::Refused(format!(
                        "user {number} is not the media service's account, the one the \
                         mounter answers"
                    ))
                );
            }
        }
        assert_eq!(recorder.acts(), Vec::<String>::new());
        assert_eq!(
            mounter.answer(mount("sdb1", "anna"), account),
            Answer::Mounted("/run/media/anna/sdb1".to_owned())
        );
    }

    /// The variable that tells a test it runs in a child of its own.
    const ALONE: &str = "ATOMOS_HOTPLUG_MOUNTER_ALONE";

    /// Whether the test `name` was run again in a child of its own, alone,
    /// and passed there -- for a test that holds the process's table of
    /// descriptors full, which no other test of the run may meet; false
    /// in that child, which runs the test itself.
    fn run_alone(name: &str) -> bool {
        if std::env::var_os(ALONE).is_some() {
            return false;
        }
        let exact = format!("media::mounter::tests::{name}");
        let output =
            atomos_testkit::run::Run::new(std::env::current_exe().expect("the test binary"))
                .args(["--exact", exact.as_str(), "--test-threads=1"])
                .env(ALONE, "1")
                .timeout(atomos_testkit::timeout::Timeout::Answer)
                .stderr_to_stdout()
                .output()
                .expect("the test again");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stdout)
        );
        true
    }

    /// Verifies: REQ-PERIPHERAL-138. Technique: fault-injection, the
    /// process's table of descriptors held full in a child of its own.
    /// Oracle: accept(2)'s `EMFILE`, and atomos-serving's pauses and lines
    /// (coretech-r83 D-11).
    /// A connection the mounter has no descriptor for does not end it: the
    /// failure is said, the socket waits, and once descriptors are free
    /// again the waiting service is taken and answered, the run's end
    /// said.
    #[test]
    fn the_mounter_keeps_serving_after_its_descriptors_ran_out_and_came_back() {
        if run_alone("the_mounter_keeps_serving_after_its_descriptors_ran_out_and_came_back") {
            return;
        }
        let root = atomos_testkit::shallow::directory("descriptors").expect("a directory");
        let (sys, records, table) = machine(root.path());
        let socket = root.path().join("mounter");
        let listener = listening(&socket);
        let stopper = listener.try_clone().expect("its twin");
        let recorder = Recorder::default();
        let hands = recorder.clone();
        let (entries, heard) = std::sync::mpsc::channel();
        let serving = std::thread::spawn(move || {
            let mut journal = atomos_journal::Sending(entries);
            Mounter::new(
                hands,
                &sys,
                &records,
                Path::new("/run/media"),
                &table,
                service_account(),
            )
            .serve(listener, &mut journal);
        });
        let drive = Drive {
            disk: "sdb".to_owned(),
            scsi: None,
            usb: None,
        };
        // The mounter's loop up and answering, before the table is full;
        // its end of that connection let go too, before the table is held
        // full -- else the descriptor it frees after lets the next in.
        let sockets = || {
            std::fs::read_dir("/proc/self/fd")
                .expect("its descriptors")
                .filter_map(Result::ok)
                .filter_map(|entry| std::fs::read_link(entry.path()).ok())
                .filter(|target| target.to_string_lossy().starts_with("socket:"))
                .count()
        };
        let before = sockets();
        // One client asks twice, as the service does: once now, and once
        // the table is full, on a new connection -- its loop kept from the
        // first ask, so that the connection takes the one descriptor left.
        let patience = atomos_testkit::timeout::Timeout::Answer.duration();
        let (once, asked_once) = std::sync::mpsc::channel();
        let (again, told_again) = std::sync::mpsc::channel::<()>();
        let (asked, asked_drive) = (socket.clone(), drive.clone());
        let asking = std::thread::spawn(move || {
            let mut client = Client::at(&asked);
            let first = client.power_off(&asked_drive);
            client.let_go();
            once.send(first).expect("told");
            told_again
                .recv_timeout(patience)
                .expect("told to ask again");
            client.power_off(&asked_drive)
        });
        asked_once
            .recv_timeout(patience)
            .expect("asked once")
            .expect("let go");
        let deadline = std::time::Instant::now() + patience;
        let after = std::iter::repeat_with(sockets)
            .take_while(|_| std::time::Instant::now() < deadline)
            .find(|count| *count <= before);
        assert_eq!(after, Some(before), "the connection kept");
        // The service's one descriptor kept free while every other is held.
        let spare = std::fs::File::open("/dev/null").expect("/dev/null");
        let full = atomos_testkit::descriptors::Full::held();
        drop(spare);
        again.send(()).expect("told");
        let is = |entry: &Recorded, message: &atomos_catalogue::Entry| {
            entry.message.is_some_and(|said| said.id == message.id)
        };
        let refused = std::iter::from_fn(|| {
            heard
                .recv_timeout(atomos_testkit::timeout::Timeout::Answer.duration())
                .ok()
        })
        .find(|entry| {
            is(
                entry,
                &atomos_journal::message::journal::CONNECTION_NOT_ACCEPTED,
            )
        })
        .expect("the failure to accept said");
        assert!(
            refused.text.contains("Too many open files"),
            "{}",
            refused.text
        );
        // Descriptors free again: the service is taken, and answered.
        drop(full);
        asking
            .join()
            .expect("asked")
            .expect("answered once a descriptor was free");
        assert_eq!(recorder.acts(), ["power off sdb", "power off sdb"]);
        atomos_syscall::net::shutdown(stopper.as_fd(), atomos_syscall::net::Shutdown::Both)
            .expect("shut down");
        serving.join().expect("ended");
        let said: Vec<Recorded> = heard.try_iter().collect();
        assert!(
            said.iter()
                .any(|entry| is(entry, &atomos_journal::message::journal::ACCEPTING_AGAIN)),
            "{said:?}"
        );
    }

    /// Verifies: REQ-PERIPHERAL-138. Technique: fault-injection. Oracle: specification.
    /// An answer that is not the one its request expects -- done for a
    /// mount, mounted for an unmount -- is a refusal said as such.
    #[test]
    fn an_answer_its_request_does_not_expect_is_said() {
        assert_eq!(
            super::said_of(&Answer::Done),
            "done, where a place was expected"
        );
        assert_eq!(
            super::said_of(&Answer::Mounted("/x".to_owned())),
            "mounted at /x, where nothing was"
        );
    }

    /// Verifies: REQ-PERIPHERAL-138. Technique: fault-injection. Oracle: specification.
    /// A mounter that takes the request and never answers: the service
    /// waits its patience out and says so, rather than waiting for ever.
    #[test]
    fn a_mounter_that_never_answers_is_waited_out() {
        let root = atomos_testkit::shallow::directory("unanswered").expect("a directory");
        let socket = root.path().join("mounter");
        let listener = listening(&socket);
        let mut client = Client::at(&socket);
        // No patience at all: the wait ends at once, so no wall clock
        // decides the verdict, and the same failure is said.
        client.patience = std::time::Duration::ZERO;
        let drive = Drive {
            disk: "sdb".to_owned(),
            scsi: None,
            usb: None,
        };
        let failed = client.power_off(&drive).expect_err("no answer");
        assert!(
            std::error::Error::source(&failed)
                .is_some_and(|source| source.to_string().contains("timed out")),
            "{failed:?}"
        );
        assert!(client.connection.is_none(), "let go");
        drop(listener);
    }
}
