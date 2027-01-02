// SPDX-License-Identifier: Apache-2.0

//! The media service's run driven by a test (the coordinator's R31-11,
//! attack-r13): a machine's sysfs and udev's records laid in a test's own
//! directory, logind played on a test's system bus, and the service's acts
//! recorded at their seam -- a stick plugged in while its person is
//! present is mounted, listed on the bus, unmounted, mounted and ejected
//! on the person's request and refused to anyone else; a stick of a file
//! system atomos does not mount is listed and never handed to the kernel;
//! one taken out while mounted is detached; the person's logout unmounts
//! what is theirs.

mod common;

use std::io::Write as _;
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Instant;

use atomos_dbus::connection::Connection;
use atomos_dbus::message::{Flags, Message};
use atomos_dbus::value::Value;
use atomos_hotplug::kernel;
use atomos_hotplug::media::bus::{self, Places};
use atomos_hotplug::media::hands::{Failure, Hands};
use atomos_hotplug::media::volumes::{Drive, Volume};
use atomos_hotplug::presence::Person;
use atomos_hotplug::presence::logind::LOGIND;
use atomos_hotplug::program::{Announcements, SPACING};
use atomos_journal::message::hotplug::{
    LOGIND_LOST, MEDIA_BUS_UNUSABLE, MEDIA_EJECT_FAILED, MEDIA_MARKS_NOT_KEPT, MEDIA_MOUNTED,
    MEDIA_NOT_MOUNTED, MEDIA_REQUEST_REFUSED, MEDIA_UNMOUNT_FAILED, MEDIA_UNMOUNTED,
    PRESENCE_LATCH_NOT_KEPT,
};
use atomos_journal::{Priority, Recorded, Sending};
use atomos_media_interface::{FileSystem, NAME, PATH};
use atomos_testkit::bus::{Bus, Configuration};
use atomos_testkit::timeout::Timeout;

use common::logind::{Logind, PERSON, Seat};
use common::{closed, heard_until, is};

/// The acts the service asked of the machine, as the test records them;
/// whether a mount is late: asked, recorded, and failed as the service's
/// patience with its mounter runs out, the mount made all the same once
/// the test writes it into the kernel's table; and whether an unmount and
/// a drive let go are refused, recorded all the same.
#[derive(Clone, Default)]
struct Recorder(Arc<Mutex<Vec<String>>>, Arc<AtomicBool>, Arc<AtomicBool>);

impl Recorder {
    /// The act `asked` refused where the test refuses it.
    fn refused(&self, asked: &str) -> Result<(), Failure> {
        if self.2.load(Ordering::SeqCst) {
            return Err(Failure::Refused {
                asked: asked.to_owned(),
                why: "the test refuses it".to_owned(),
            });
        }
        Ok(())
    }
}

impl Recorder {
    fn acts(&self) -> Vec<String> {
        self.0.lock().expect("the acts").clone()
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
        let place = format!("/run/media/{}/{}", person.name, volume.name);
        let file_system = if read_only {
            file_system.read_only()
        } else {
            *file_system
        };
        self.0.lock().expect("the acts").push(format!(
            "mount {} {}{} {}",
            volume.name,
            file_system.kernel,
            if read_only { " read-only" } else { "" },
            file_system.data(person.uid, person.gid)
        ));
        if self.1.load(Ordering::SeqCst) {
            return Err(Failure::Refused {
                asked: format!("mount {}", volume.name),
                why: "the mounter did not answer within its patience".to_owned(),
            });
        }
        Ok(place)
    }

    fn unmount(&mut self, place: &str, gone: bool) -> Result<(), Failure> {
        self.0.lock().expect("the acts").push(format!(
            "unmount {place}{}",
            if gone { " gone" } else { "" }
        ));
        self.refused("unmount")
    }

    fn power_off(&mut self, drive: &Drive) -> Result<(), Failure> {
        self.0
            .lock()
            .expect("the acts")
            .push(format!("power off {}", drive.disk));
        self.refused("power off")
    }
}

/// A machine's sysfs and udev's records, in a test's own directory.
struct Machine {
    root: tempfile::TempDir,
}

impl Machine {
    fn new() -> Self {
        let root = tempfile::tempdir().expect("a directory");
        std::fs::create_dir_all(root.path().join("sys/class/block")).expect("the class");
        std::fs::create_dir_all(root.path().join("udev")).expect("the records");
        // The machine's root, and a file system at the service's place
        // itself: neither below it, neither any volume's.
        std::fs::write(
            root.path().join("mountinfo"),
            format!(
                "1 0 0:1 / / rw - ext4 /dev/vda2 rw\n2 1 0:2 / {} rw - tmpfs tmpfs rw\n",
                root.path().join("media").display()
            ),
        )
        .expect("the mount table");
        Self { root }
    }

    fn sys(&self) -> PathBuf {
        self.root.path().join("sys")
    }

    /// A removable disk `disk` with one partition holding `signature`,
    /// udev's record of each written, as udev writes it before it
    /// announces them.
    fn plug(&self, disk: &str, minor: u32, signature: &str) {
        let place = self.sys().join("devices/virtual").join(disk);
        let partition = place.join(format!("{disk}1"));
        std::fs::create_dir_all(&partition).expect("the partition");
        std::fs::write(place.join("dev"), format!("8:{minor}\n")).expect("its number");
        std::fs::write(place.join("removable"), "1\n").expect("removable");
        std::fs::write(partition.join("dev"), format!("8:{}\n", minor + 1)).expect("its number");
        std::fs::write(partition.join("partition"), "1\n").expect("a partition");
        let class = self.sys().join("class/block");
        std::os::unix::fs::symlink(&place, class.join(disk)).expect("its link");
        std::os::unix::fs::symlink(&partition, class.join(format!("{disk}1"))).expect("its link");
        let records = self.root.path().join("udev");
        std::fs::write(
            records.join(format!("b8:{minor}")),
            "E:ID_PART_TABLE_TYPE=dos\n",
        )
        .expect("a record");
        // Stamped with the monotonic clock's microseconds, as udev stamps
        // the time it first handled a device.
        let now = atomos_syscall::time::clock_gettime(atomos_syscall::time::ClockId::Monotonic)
            .expect("the monotonic clock");
        let stamp = now.tv_sec * 1_000_000 + now.tv_nsec / 1_000;
        std::fs::write(
            records.join(format!("b8:{}", minor + 1)),
            format!("I:{stamp}\nE:ID_FS_TYPE={signature}\nE:ID_FS_LABEL=FOTOS\n"),
        )
        .expect("a record");
    }

    /// A stick, a USB device on the port `port` (`2-1`) holding the disk
    /// `disk` with one partition of `signature`, as [`Machine::plug`] lays
    /// one, and the device in the bus's list with udev's record of it,
    /// stamped as udev stamps the time it first handled a device.
    fn plug_on_port(&self, disk: &str, minor: u32, signature: &str, port: &str) {
        let device = self.sys().join("devices/pci0000:00/usb2").join(port);
        let place = device.join(format!("{port}:1.0/host6/target6:0:0/6:0:0:0/block/{disk}"));
        let partition = place.join(format!("{disk}1"));
        std::fs::create_dir_all(&partition).expect("the partition");
        // The disk's `device`, as sysfs links it: its SCSI device.
        std::os::unix::fs::symlink(
            place
                .parent()
                .and_then(Path::parent)
                .expect("its SCSI device"),
            place.join("device"),
        )
        .expect("its device");
        std::fs::write(device.join("idVendor"), "0781\n").expect("its vendor");
        std::fs::write(device.join("remove"), "").expect("its switch");
        std::fs::write(device.join("dev"), format!("189:{minor}\n")).expect("its number");
        std::fs::write(place.join("dev"), format!("8:{minor}\n")).expect("its number");
        std::fs::write(place.join("removable"), "1\n").expect("removable");
        std::fs::write(partition.join("dev"), format!("8:{}\n", minor + 1)).expect("its number");
        std::fs::write(partition.join("partition"), "1\n").expect("a partition");
        let class = self.sys().join("class/block");
        std::os::unix::fs::symlink(&place, class.join(disk)).expect("its link");
        std::os::unix::fs::symlink(&partition, class.join(format!("{disk}1"))).expect("its link");
        let listed = self.sys().join("bus/usb/devices");
        std::fs::create_dir_all(&listed).expect("the bus's list");
        std::os::unix::fs::symlink(&device, listed.join(port)).expect("its link");
        let records = self.root.path().join("udev");
        let now = atomos_syscall::time::clock_gettime(atomos_syscall::time::ClockId::Monotonic)
            .expect("the monotonic clock");
        let stamp = now.tv_sec * 1_000_000 + now.tv_nsec / 1_000;
        std::fs::write(
            records.join(format!("c189:{minor}")),
            format!("I:{stamp}\n"),
        )
        .expect("a record");
        std::fs::write(
            records.join(format!("b8:{minor}")),
            "E:ID_PART_TABLE_TYPE=dos\n",
        )
        .expect("a record");
        std::fs::write(
            records.join(format!("b8:{}", minor + 1)),
            format!("I:{stamp}\nE:ID_FS_TYPE={signature}\nE:ID_SERIAL=Stick_{minor}\n"),
        )
        .expect("a record");
    }

    /// The stick on `port` taken out.
    fn unplug_port(&self, disk: &str, port: &str) {
        self.unplug(disk);
        std::fs::remove_file(self.sys().join("bus/usb/devices").join(port)).expect("its link");
    }

    /// The disk `disk` taken out.
    fn unplug(&self, disk: &str) {
        let class = self.sys().join("class/block");
        std::fs::remove_file(class.join(disk)).expect("its link");
        std::fs::remove_file(class.join(format!("{disk}1"))).expect("its link");
    }

    /// The machine's places, its bus at `bus`; logind's records and the
    /// control groups say the test's own account, the person, has a session
    /// in front of the first seat, which every caller of the test is
    /// judged by.
    fn places(&self, bus: &str) -> Places {
        let uid = common::logind::person_uid();
        let peers = self.root.path().join("peers");
        let written = atomos_testkit::peers::written(&peers, (uid, 1), &[], None);
        atomos_testkit::peers::session(
            &written,
            "c1",
            uid,
            "CLASS=user\nSERVICE=atomos-desktop\nLEADER=7\nSTATE=active\nSEAT=seat0\nREMOTE=0\n",
            &[std::process::id()],
        );
        Places {
            sys: self.sys(),
            records: self.root.path().join("udev"),
            table: self.root.path().join("mountinfo"),
            media: self.root.path().join("media"),
            runtime: self.root.path().join("runtime"),
            bus: bus.to_owned(),
            peers: atomos_peer::Roots {
                groups: written.groups,
                users: written.users,
                sessions: written.sessions,
            },
        }
    }
}

/// The service run on a thread at `places`, once it said it is ready: the
/// test's end of its announcements and its journal.
fn serving_media(places: Places, hands: Recorder) -> (UnixStream, mpsc::Receiver<Recorded>) {
    let (wake, told) = UnixStream::pair().expect("a pair");
    let announcements = Timed(told, Arc::default());
    (wake, serving_on(places, hands, announcements))
}

/// The service run on a thread at `places`, woken by `announcements`, once
/// it said it is ready: its journal.
fn serving_on(places: Places, hands: Recorder, announcements: Timed) -> mpsc::Receiver<Recorded> {
    let (ready, readied) = mpsc::channel();
    let (entries, heard) = mpsc::channel::<Recorded>();
    std::thread::spawn(move || {
        let mut journal = Sending(entries);
        bus::serve(
            &places,
            "seat0",
            &announcements,
            hands,
            &mut || ready.send(()).expect("told"),
            &mut journal,
        );
    });
    readied
        .recv_timeout(Timeout::Answer.duration())
        .expect("ready");
    heard
}

/// A test's announcements: a socket the test writes a byte to for each.
/// A drain reads every byte waiting, as the service's drain of udev's
/// socket reads every announcement waiting, and one that made a round due
/// is timed.
struct Timed(UnixStream, Arc<Mutex<Vec<Instant>>>);

impl AsFd for Timed {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

impl Announcements for Timed {
    /// A byte or more read is a round due; the test's end of the socket
    /// closed ends the run, as a socket udev no longer serves would.
    fn drained(&self) -> Result<bool, kernel::Error> {
        let mut bytes = [0_u8; 4096];
        self.0.set_nonblocking(true).map_err(|_| closed())?;
        let due = match std::io::Read::read(&mut &self.0, &mut bytes) {
            Ok(0) => Err(closed()),
            Ok(_) => Ok(true),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => Ok(false),
            Err(_) => Err(closed()),
        }?;
        if due {
            self.1.lock().expect("the times").push(Instant::now());
        }
        Ok(due)
    }
}

/// A test's system bus where logind and the media service may own their
/// names.
fn system_bus(topic: &str) -> Bus {
    Bus::configured(
        topic,
        Configuration::system().owning(LOGIND).owning(NAME.word()),
    )
}

/// The service asked `member` with `body` by `connection`: its answer, or
/// the text of the error it answered with.
fn ask(connection: &mut Connection, member: &str, body: Vec<Value>) -> Result<Message, String> {
    let call = Message::method_call(PATH, member)
        .and_then(|call| call.with_interface(NAME))
        .and_then(|call| call.with_destination(NAME.word()))
        .and_then(|call| call.with_body(body))
        .expect("a call");
    match connection.call(&call, Timeout::Answer.duration()) {
        Ok(answer) => Ok(answer),
        Err(atomos_dbus::connection::Error::Refused { text, .. }) => Err(text),
        Err(error) => panic!("unanswered: {}", atomos_error::said(&error)),
    }
}

/// What `Volumes` answers, each volume `name state said`.
fn volumes(connection: &mut Connection) -> Vec<String> {
    let answer = ask(connection, "Volumes", Vec::new()).expect("listed");
    answer.body().expect("a body")[0]
        .array()
        .expect("an array")
        .items()
        .iter()
        .map(|volume| {
            let fields: Vec<&str> = volume
                .fields()
                .expect("a struct")
                .iter()
                .map(|field| field.string().expect("a string"))
                .collect();
            format!("{} {} {}", fields[0], fields[4], fields[5])
        })
        .collect()
}

/// Waits until `recorder` holds `count` acts, or the test's patience is
/// spent, waking the service with an announcement each time.
fn acted(recorder: &Recorder, wake: &mut UnixStream, count: usize) -> Vec<String> {
    let deadline = std::time::Instant::now() + Timeout::Answer.duration();
    while recorder.acts().len() < count && std::time::Instant::now() < deadline {
        wake.write_all(b"x").expect("announced");
        std::thread::yield_now();
    }
    recorder.acts()
}

/// An entry of `message`.
fn of(message: &'static atomos_catalogue::Entry) -> impl Fn(&Recorded) -> bool {
    move |entry| entry.message.is_some_and(|said| said.id == message.id)
}

/// Verifies: REQ-PERIPHERAL-138, REQ-PERIPHERAL-136, REQ-PERIPHERAL-139. Technique: state-transition. Oracle: specification.
/// A stick's life through the run: plugged in while its person is present
/// -- mounted as `vfat` with the person's numbers, listed mounted --,
/// unmounted and mounted again on the person's request, ejected -- its
/// volume unmounted, then the drive let go --, and a request of the person
/// refused once the seat locks (the coordinator's R31-11; the brief's
/// breaker: a mount for a person not at the active seat refused).
#[test]
fn a_stick_plugged_in_while_present_is_mounted_listed_and_ejected_on_request() {
    let bus = system_bus("media-life");
    let seat = Seat::unlocked();
    let logind = Logind::start(&bus, seat.clone());
    let machine = Machine::new();
    let recorder = Recorder::default();
    let (mut wake, heard) = serving_media(machine.places(bus.address()), recorder.clone());
    let mut journal = Vec::new();
    machine.plug("sdb", 16, "vfat");
    let uid = common::logind::person_uid();
    let gid = atomos_syscall::process::getgid().as_raw();
    let mounted =
        format!("mount sdb1 vfat uid={uid},gid={gid},shortname=mixed,utf8=1,showexec,flush");
    assert_eq!(
        acted(&recorder, &mut wake, 1),
        std::slice::from_ref(&mounted)
    );
    assert!(heard_until(&heard, &mut journal, of(&MEDIA_MOUNTED)));
    let mut person = bus.connect();
    assert_eq!(
        volumes(&mut person),
        [format!("sdb1 mounted /run/media/{PERSON}/sdb1")],
        "the disk's partition table is no volume to list"
    );
    let why = ask(&mut person, "Mount", vec!["sdb1".into()]).expect_err("mounted");
    assert!(why.contains("mounted already"), "{why}");
    ask(&mut person, "Unmount", vec!["sdb1".into()]).expect("unmounted");
    let again = ask(&mut person, "Mount", vec!["sdb1".into()]).expect("mounted again");
    assert_eq!(
        again.body().expect("a body")[0].string(),
        Some(format!("/run/media/{PERSON}/sdb1").as_str())
    );
    ask(&mut person, "Eject", vec!["sdb".into()]).expect("ejected");
    assert_eq!(
        recorder.acts(),
        [
            mounted.clone(),
            format!("unmount /run/media/{PERSON}/sdb1"),
            mounted,
            format!("unmount /run/media/{PERSON}/sdb1"),
            "power off sdb".to_owned(),
        ]
    );
    let why = ask(&mut person, "Mount", vec![7_u32.into()]).expect_err("not a name");
    assert!(why.contains("takes one string"), "{why}");
    let why = ask(&mut person, "Frobnicate", Vec::new()).expect_err("no such method");
    assert!(why.contains("no method"), "{why}");
    seat.locked.store(true, Ordering::SeqCst);
    let why = ask(&mut person, "Mount", vec!["sdb1".into()]).expect_err("locked");
    assert!(why.contains("only the person present"), "{why}");
    assert!(heard_until(
        &heard,
        &mut journal,
        of(&MEDIA_REQUEST_REFUSED)
    ));
    assert_eq!(recorder.acts().len(), 5, "nothing more done");
    drop(wake);
    logind.stop();
}

/// Verifies: REQ-PERIPHERAL-136, REQ-PERIPHERAL-137. Technique: scenario. Oracle: specification.
/// attack-r13's items 1 and 2 through the run: a stick there when the
/// service starts is listed and not mounted; a stick of JFS plugged in
/// while present is listed, its type said, and never handed to the
/// kernel; one plugged in while the seat is locked is not mounted once it
/// is unlocked; and one mounted read-only at her word is asked of the
/// mounter so.
#[test]
fn only_a_stick_of_the_owner_s_file_systems_that_came_while_present_is_mounted_by_itself() {
    let bus = system_bus("media-types");
    let seat = Seat::unlocked();
    let logind = Logind::start(&bus, seat.clone());
    let machine = Machine::new();
    machine.plug("sdb", 16, "vfat");
    let recorder = Recorder::default();
    let (mut wake, heard) = serving_media(machine.places(bus.address()), recorder.clone());
    let mut journal = Vec::new();
    machine.plug("sdc", 32, "jfs");
    wake.write_all(b"x").expect("announced");
    assert!(heard_until(&heard, &mut journal, |entry| {
        is(entry, &MEDIA_NOT_MOUNTED, Priority::Notice, &[])
            && entry.text.contains("sdc1 holds jfs")
    }));
    seat.locked.store(true, Ordering::SeqCst);
    wake.write_all(b"x").expect("announced");
    let mut person = bus.connect();
    // Locked, the list is no one's to read.
    let deadline = std::time::Instant::now() + Timeout::Answer.duration();
    while ask(&mut person, "Volumes", vec![]).is_ok() {
        assert!(
            std::time::Instant::now() < deadline,
            "the lock was never heard"
        );
        wake.write_all(b"x").expect("announced");
    }
    // Plugged in while she is away: whenever the round that finds it
    // comes -- before the unlock or after it -- udev handled it before
    // her presence began again.
    machine.plug("sdd", 48, "exfat");
    seat.locked.store(false, Ordering::SeqCst);
    wake.write_all(b"x").expect("announced");
    let deadline = std::time::Instant::now() + Timeout::Answer.duration();
    while !ask(&mut person, "Volumes", vec![]).is_ok_and(|_| {
        volumes(&mut person)
            .iter()
            .any(|line| line.starts_with("sdd1"))
    }) {
        assert!(
            std::time::Instant::now() < deadline,
            "sdd1 was never listed"
        );
        wake.write_all(b"x").expect("announced");
    }
    let listed = volumes(&mut person);
    assert!(listed.contains(&"sdb1 unmounted ".to_owned()), "{listed:?}");
    assert!(listed.contains(&"sdd1 unmounted ".to_owned()), "{listed:?}");
    assert!(
        listed.contains(&"sdc1 not-mounted sdc1 holds jfs, which atomos does not mount".to_owned()),
        "{listed:?}"
    );
    let why = ask(&mut person, "Mount", vec!["sdc1".into()]).expect_err("JFS");
    assert!(why.contains("holds jfs"), "{why}");
    assert!(recorder.acts().is_empty(), "{:?}", recorder.acts());
    ask(&mut person, "Mount", vec!["sdd1".into()]).expect("the person's act");
    assert_eq!(recorder.acts().len(), 1);
    // Read-only at her word (acts-r9 item 1): the mounter is asked so.
    ask(&mut person, "MountReadOnly", vec!["sdb1".into()]).expect("read-only");
    let acts = recorder.acts();
    assert_eq!(acts.len(), 2, "{acts:?}");
    assert!(
        acts.last()
            .is_some_and(|act| act.starts_with("mount sdb1 vfat read-only ")),
        "{acts:?}"
    );
    drop(wake);
    logind.stop();
}

/// Verifies: REQ-PERIPHERAL-127. Technique: scenario. Oracle: specification.
/// The media round keeps the program's spacing (simpler-r77 finding 6): an
/// announcement is read at once and makes a round due; one that comes just
/// after it is left unread until [`SPACING`] passed since the first was
/// read. Without the spacing, the breaker, it is read as soon as it comes.
#[test]
fn an_announcement_within_the_spacing_after_a_round_is_heard_at_its_end() {
    let bus = system_bus("media-spacing");
    let logind = Logind::start(&bus, Seat::unlocked());
    let machine = Machine::new();
    let (mut wake, told) = UnixStream::pair().expect("a pair");
    let drains = Arc::new(Mutex::new(Vec::new()));
    let announcements = Timed(told, Arc::clone(&drains));
    let _heard = serving_on(
        machine.places(bus.address()),
        Recorder::default(),
        announcements,
    );
    let read = |count: usize| {
        let deadline = Instant::now() + Timeout::Answer.duration();
        while drains.lock().expect("the times").len() < count {
            assert!(Instant::now() < deadline, "never read: {count}");
            std::thread::yield_now();
        }
    };
    wake.write_all(b"x").expect("announced");
    read(1);
    // Read, and a round due: the next is left unread for the spacing.
    wake.write_all(b"x").expect("announced again");
    read(2);
    let drains = drains.lock().expect("the times").clone();
    let spaced = matches!(
        drains.as_slice(),
        [first, second, ..] if second.saturating_duration_since(*first) >= SPACING
    );
    assert!(spaced, "{drains:?}");
    drop(wake);
    logind.stop();
}

/// Verifies: REQ-PERIPHERAL-138. Technique: state-transition. Oracle: specification.
/// A stick taken out while mounted is detached, and a stick mounted for a
/// person who then logs out is unmounted (the coordinator's R31-11).
#[test]
fn a_stick_taken_out_is_detached_and_a_logout_unmounts() {
    let bus = system_bus("media-out");
    let seat = Seat::unlocked();
    let logind = Logind::start(&bus, seat.clone());
    let machine = Machine::new();
    let recorder = Recorder::default();
    let (mut wake, heard) = serving_media(machine.places(bus.address()), recorder.clone());
    let mut journal = Vec::new();
    machine.plug("sdb", 16, "ext4");
    assert_eq!(acted(&recorder, &mut wake, 1).len(), 1);
    machine.unplug("sdb");
    let acts = acted(&recorder, &mut wake, 2);
    assert_eq!(acts[1], format!("unmount /run/media/{PERSON}/sdb1 gone"));
    machine.plug("sdc", 32, "btrfs");
    assert_eq!(acted(&recorder, &mut wake, 3)[2], "mount sdc1 btrfs ");
    seat.logged_out.store(true, Ordering::SeqCst);
    let acts = acted(&recorder, &mut wake, 4);
    assert_eq!(acts[3], format!("unmount /run/media/{PERSON}/sdc1"));
    assert!(heard_until(&heard, &mut journal, |entry| {
        of(&MEDIA_UNMOUNTED)(entry) && entry.text.contains("logged out")
    }));
    drop(wake);
    logind.stop();
}

/// Verifies: REQ-PERIPHERAL-138, REQ-PERIPHERAL-139. Technique: fault-injection. Oracle: specification.
/// A mount its mounter finished after the service stopped waiting for it
/// (the mediamounts review, finding 2: a slow card, a long journal
/// replayed): the service's next round finds it in the kernel's table,
/// lists the volume mounted, refuses her second mount as mounted already,
/// and her logout unmounts it. The breaker: the table read only at the
/// service's start, which lists the stick unmounted for ever and leaves
/// it mounted after she is gone.
#[test]
fn a_mount_finished_after_the_service_s_patience_is_taken_as_its_own() {
    let bus = system_bus("media-late");
    let seat = Seat::unlocked();
    let logind = Logind::start(&bus, seat.clone());
    let machine = Machine::new();
    let places = machine.places(bus.address());
    let (table, place) = (places.table.clone(), places.media.join(PERSON).join("sdb1"));
    let recorder = Recorder::default();
    recorder.1.store(true, Ordering::SeqCst);
    let (mut wake, _heard) = serving_media(places, recorder.clone());
    machine.plug("sdb", 16, "ext4");
    assert_eq!(acted(&recorder, &mut wake, 1).len(), 1, "a mount asked");
    let mut person = bus.connect();
    assert_eq!(volumes(&mut person), ["sdb1 unmounted "]);
    // The mount lands late, as the kernel's table then says.
    std::fs::write(
        &table,
        format!(
            "36 25 8:17 / {} rw,nosuid,nodev,noexec,relatime shared:1 - ext4 /dev/sdb1 rw\n",
            place.display()
        ),
    )
    .expect("the mount table");
    let mounted = format!("sdb1 mounted {}", place.display());
    let deadline = std::time::Instant::now() + Timeout::Answer.duration();
    while volumes(&mut person) != [mounted.clone()] {
        assert!(
            std::time::Instant::now() < deadline,
            "the late mount was never taken: {:?}",
            volumes(&mut person)
        );
        wake.write_all(b"x").expect("announced");
    }
    let why = ask(&mut person, "Mount", vec!["sdb1".into()]).expect_err("mounted");
    assert!(why.contains("mounted already"), "{why}");
    seat.logged_out.store(true, Ordering::SeqCst);
    let acts = acted(&recorder, &mut wake, 2);
    assert_eq!(acts[1], format!("unmount {}", place.display()));
    drop(wake);
    logind.stop();
}

/// Verifies: REQ-PERIPHERAL-138, REQ-PERIPHERAL-139. Technique: fault-injection. Oracle: specification.
/// A mount its mounter finishes after the service stopped waiting, and
/// after its person logged out (the mediamounts interdiff review, finding
/// 1): the service takes it for the session it was asked for, gone, and
/// unmounts it at once -- never left mounted with nobody at the seat. The
/// breaker: the late mount taken for nobody's session, which no logout
/// ever ends.
#[test]
fn a_mount_finished_after_its_person_logged_out_is_unmounted_at_once() {
    let bus = system_bus("media-late-out");
    let seat = Seat::unlocked();
    let logind = Logind::start(&bus, seat.clone());
    let machine = Machine::new();
    let places = machine.places(bus.address());
    let (table, place) = (places.table.clone(), places.media.join(PERSON).join("sdb1"));
    let recorder = Recorder::default();
    recorder.1.store(true, Ordering::SeqCst);
    let (mut wake, _heard) = serving_media(places, recorder.clone());
    machine.plug("sdb", 16, "ext4");
    assert_eq!(acted(&recorder, &mut wake, 1).len(), 1, "a mount asked");
    // She logs out, nobody is at the seat, and then the mount lands.
    seat.logged_out.store(true, Ordering::SeqCst);
    *seat.active.lock().expect("the seat") = "/";
    std::fs::write(
        &table,
        format!(
            "36 25 8:17 / {} rw,nosuid,nodev,noexec,relatime shared:1 - ext4 /dev/sdb1 rw\n",
            place.display()
        ),
    )
    .expect("the mount table");
    let acts = acted(&recorder, &mut wake, 2);
    assert_eq!(
        acts.get(1),
        Some(&format!("unmount {}", place.display())),
        "the late mount of a person gone was left mounted: {acts:?}"
    );
    drop(wake);
    logind.stop();
}

/// Verifies: REQ-PERIPHERAL-138, REQ-PERIPHERAL-139. Technique: fault-injection. Oracle: specification.
/// The same through the person's own `Mount`, as Files asks it (the
/// mediamounts interdiff review 2, finding 1): a stick in at the start,
/// which nothing mounts by itself, asked to be mounted by her; the mount
/// outlasts the service's patience, she logs out, nobody is at the seat,
/// and then it lands -- the service takes it for the session she asked in,
/// gone, and unmounts it at once. The breaker: her request's session not
/// kept, which takes the late mount for nobody's session, never ended.
#[test]
fn a_mount_she_asked_for_finished_after_she_logged_out_is_unmounted_at_once() {
    let bus = system_bus("media-late-asked");
    let seat = Seat::unlocked();
    let logind = Logind::start(&bus, seat.clone());
    let machine = Machine::new();
    machine.plug("sdb", 16, "ext4");
    let places = machine.places(bus.address());
    let (table, place) = (places.table.clone(), places.media.join(PERSON).join("sdb1"));
    let recorder = Recorder::default();
    recorder.1.store(true, Ordering::SeqCst);
    let (mut wake, _heard) = serving_media(places, recorder.clone());
    let mut person = bus.connect();
    assert_eq!(
        volumes(&mut person),
        ["sdb1 unmounted "],
        "in at the start, not mounted by itself"
    );
    assert_eq!(recorder.acts(), Vec::<String>::new());
    let why = ask(&mut person, "Mount", vec!["sdb1".into()]).expect_err("timed out");
    assert!(why.contains("within its patience"), "{why}");
    assert_eq!(recorder.acts().len(), 1, "her mount asked");
    // She logs out, nobody is at the seat, and then the mount lands.
    seat.logged_out.store(true, Ordering::SeqCst);
    *seat.active.lock().expect("the seat") = "/";
    std::fs::write(
        &table,
        format!(
            "36 25 8:17 / {} rw,nosuid,nodev,noexec,relatime shared:1 - ext4 /dev/sdb1 rw\n",
            place.display()
        ),
    )
    .expect("the mount table");
    let acts = acted(&recorder, &mut wake, 2);
    assert_eq!(
        acts.get(1),
        Some(&format!("unmount {}", place.display())),
        "the late mount she asked for was left mounted: {acts:?}"
    );
    drop(wake);
    logind.stop();
}

/// Verifies: REQ-PERIPHERAL-138. Technique: fault-injection. Oracle: specification.
/// The service's name owned by another: said, and media plugged in while
/// the person is present are mounted all the same.
#[test]
fn a_name_owned_by_another_is_said_and_media_are_mounted_all_the_same() {
    let bus = system_bus("media-taken");
    let logind = Logind::start(&bus, Seat::unlocked());
    let mut other = bus.connect();
    assert_eq!(
        other
            .request_name(NAME, 4, Timeout::Answer.duration())
            .expect("its name"),
        1
    );
    let machine = Machine::new();
    let recorder = Recorder::default();
    let (mut wake, heard) = serving_media(machine.places(bus.address()), recorder.clone());
    let mut journal = Vec::new();
    assert!(heard_until(&heard, &mut journal, of(&MEDIA_BUS_UNUSABLE)));
    machine.plug("sdb", 16, "exfat");
    assert_eq!(acted(&recorder, &mut wake, 1).len(), 1);
    drop(wake);
    logind.stop();
}

/// Verifies: REQ-PERIPHERAL-138. Technique: scenario. Oracle: specification.
/// The bus's own questions: introspection says the interface, a ping is
/// answered, and the policy lets root alone own the name.
#[test]
fn the_service_says_its_interface_and_answers_a_ping() {
    let bus = system_bus("media-introspect");
    let logind = Logind::start(&bus, Seat::unlocked());
    let machine = Machine::new();
    let (wake, _heard) = serving_media(machine.places(bus.address()), Recorder::default());
    let mut person = bus.connect();
    let call = Message::method_call(PATH, "Introspect")
        .and_then(|call| call.with_interface(atomos_dbus::specified::INTROSPECTABLE))
        .and_then(|call| call.with_destination(NAME.word()))
        .expect("a call");
    let answer = person
        .call(&call, Timeout::Answer.duration())
        .expect("answered");
    assert_eq!(
        answer.body().expect("a body")[0].string(),
        Some(bus::DESCRIBED)
    );
    let ping = Message::method_call("/", "Ping")
        .and_then(|call| call.with_interface(atomos_dbus::specified::PEER))
        .and_then(|call| call.with_destination(NAME.word()))
        .expect("a call");
    assert!(person.call(&ping, Timeout::Answer.duration()).is_ok());
    drop(wake);
    logind.stop();
}

/// Waits until `Volumes` lists `name`, or the test's patience is spent,
/// waking the service with an announcement each time: the volumes listed.
fn listed_with(person: &mut Connection, wake: &mut UnixStream, name: &str) -> Vec<String> {
    let deadline = std::time::Instant::now() + Timeout::Answer.duration();
    loop {
        let listed = volumes(person);
        if listed.iter().any(|line| line.starts_with(name)) {
            return listed;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "{name} was never listed"
        );
        wake.write_all(b"x").expect("announced");
    }
}

/// Verifies: REQ-PERIPHERAL-137. Technique: state-transition. Oracle: specification.
/// attack-r27-1 through the run: a stick plugged into USB port 2-1 while
/// the seat is locked marks the port, kept in the service's runtime
/// directory; after the unlock it is listed and not mounted, and so is
/// another stick put into the same port in its place -- a new device,
/// named anew by the kernel. Her own mount of it takes the mark away, and
/// the next stick there is mounted by itself. A medium whose act the
/// journal of acts names is listed, never mounted, and her mount of it
/// refused with the act said (acts-r9, item 2).
#[test]
fn a_port_a_stick_came_to_while_locked_holds_the_next_stick_until_her_act() {
    let bus = system_bus("media-port");
    let seat = Seat::unlocked();
    let logind = Logind::start(&bus, seat.clone());
    let machine = Machine::new();
    let places = machine.places(bus.address());
    let marks = places.runtime.join("absent");
    let acts = places.runtime.join("acts");
    std::fs::create_dir_all(&acts).expect("the journal of acts");
    std::fs::write(acts.join("Stick_80"), "format\n").expect("an act begun");
    let recorder = Recorder::default();
    let (mut wake, _heard) = serving_media(places, recorder.clone());
    let mut person = bus.connect();
    seat.locked.store(true, Ordering::SeqCst);
    wake.write_all(b"x").expect("announced");
    let deadline = std::time::Instant::now() + Timeout::Answer.duration();
    while ask(&mut person, "Volumes", vec![]).is_ok() {
        assert!(
            std::time::Instant::now() < deadline,
            "the lock was never heard"
        );
        wake.write_all(b"x").expect("announced");
    }
    machine.plug_on_port("sdb", 16, "vfat", "2-1");
    wake.write_all(b"x").expect("announced");
    seat.locked.store(false, Ordering::SeqCst);
    wake.write_all(b"x").expect("announced");
    let deadline = std::time::Instant::now() + Timeout::Answer.duration();
    while ask(&mut person, "Volumes", vec![]).is_err() {
        assert!(
            std::time::Instant::now() < deadline,
            "the unlock was never heard"
        );
        wake.write_all(b"x").expect("announced");
    }
    let listed = listed_with(&mut person, &mut wake, "sdb1");
    assert!(listed.contains(&"sdb1 unmounted ".to_owned()), "{listed:?}");
    assert!(marks.join("2-1").exists(), "the mark kept");
    machine.unplug_port("sdb", "2-1");
    machine.plug_on_port("sdc", 32, "vfat", "2-1");
    let listed = listed_with(&mut person, &mut wake, "sdc1");
    assert!(listed.contains(&"sdc1 unmounted ".to_owned()), "{listed:?}");
    assert!(recorder.acts().is_empty(), "{:?}", recorder.acts());
    ask(&mut person, "Mount", vec!["sdc1".into()]).expect("her act");
    assert!(!marks.join("2-1").exists(), "the mark taken away");
    ask(&mut person, "Unmount", vec!["sdc1".into()]).expect("unmounted");
    machine.unplug_port("sdc", "2-1");
    machine.plug_on_port("sdd", 48, "vfat", "2-1");
    let done = acted(&recorder, &mut wake, 3);
    assert_eq!(done.len(), 3, "{done:?}");
    assert!(done[2].starts_with("mount sdd1 vfat"), "{done:?}");
    machine.plug_on_port("sde", 80, "vfat", "2-2");
    let listed = listed_with(&mut person, &mut wake, "sde1");
    assert!(listed.contains(&"sde1 unmounted ".to_owned()), "{listed:?}");
    let why = ask(&mut person, "Mount", vec!["sde1".into()]).expect_err("in an act");
    assert!(why.contains("in an act (format)"), "{why}");
    assert_eq!(recorder.acts().len(), 3, "nothing more done");
    drop(wake);
    logind.stop();
}

/// Verifies: REQ-PERIPHERAL-138. Technique: fault-injection. Oracle: specification.
/// The machine refusing what the service asks: an unmount and a drive let
/// go the person asked for are refused to her as failed, said, the volume
/// still listed mounted; an unmount her logout makes is said; a volume or
/// a drive of no name known is refused as no such one.
#[test]
fn an_unmount_or_a_drive_the_machine_refuses_is_said_and_refused() {
    let bus = system_bus("media-refused");
    let seat = Seat::unlocked();
    let logind = Logind::start(&bus, seat.clone());
    let machine = Machine::new();
    let recorder = Recorder::default();
    let (mut wake, heard) = serving_media(machine.places(bus.address()), recorder.clone());
    let mut journal = Vec::new();
    machine.plug("sdb", 16, "vfat");
    assert_eq!(acted(&recorder, &mut wake, 1).len(), 1, "mounted");
    let mut person = bus.connect();
    let why = ask(&mut person, "Mount", vec!["sdz9".into()]).expect_err("unknown");
    assert!(why.contains("sdz9"), "{why}");
    let why = ask(&mut person, "Eject", vec!["sdz".into()]).expect_err("unknown");
    assert!(why.contains("sdz"), "{why}");
    recorder.2.store(true, Ordering::SeqCst);
    let why = ask(&mut person, "Unmount", vec!["sdb1".into()]).expect_err("refused");
    assert!(why.contains("the test refuses it"), "{why}");
    assert!(heard_until(&heard, &mut journal, of(&MEDIA_UNMOUNT_FAILED)));
    assert_eq!(
        volumes(&mut person),
        [format!("sdb1 mounted /run/media/{PERSON}/sdb1")]
    );
    recorder.2.store(false, Ordering::SeqCst);
    ask(&mut person, "Unmount", vec!["sdb1".into()]).expect("unmounted");
    recorder.2.store(true, Ordering::SeqCst);
    let why = ask(&mut person, "Eject", vec!["sdb".into()]).expect_err("refused");
    assert!(why.contains("the test refuses it"), "{why}");
    assert!(heard_until(&heard, &mut journal, of(&MEDIA_EJECT_FAILED)));
    recorder.2.store(false, Ordering::SeqCst);
    ask(&mut person, "Mount", vec!["sdb1".into()]).expect("mounted again");
    recorder.2.store(true, Ordering::SeqCst);
    journal.clear();
    seat.logged_out.store(true, Ordering::SeqCst);
    wake.write_all(b"x").expect("announced");
    assert!(heard_until(&heard, &mut journal, of(&MEDIA_UNMOUNT_FAILED)));
    drop(wake);
    logind.stop();
}

/// Verifies: REQ-PERIPHERAL-138. Technique: fault-injection. Oracle: specification.
/// A runtime directory the service cannot use -- a file in its place --:
/// the latch it cannot read taken as lost, and the marks and the latch it
/// cannot keep said, the service ready all the same.
#[test]
fn a_runtime_directory_the_service_cannot_use_is_said_and_it_serves_all_the_same() {
    let bus = system_bus("media-runtime");
    let logind = Logind::start(&bus, Seat::unlocked());
    let machine = Machine::new();
    let places = machine.places(bus.address());
    std::fs::write(&places.runtime, "").expect("a file in its way");
    let (wake, heard) = serving_media(places, Recorder::default());
    let mut journal = Vec::new();
    assert!(heard_until(&heard, &mut journal, of(&MEDIA_MARKS_NOT_KEPT)));
    assert!(heard_until(
        &heard,
        &mut journal,
        of(&PRESENCE_LATCH_NOT_KEPT)
    ));
    drop(wake);
    logind.stop();
}

/// Verifies: REQ-PERIPHERAL-138. Technique: fault-injection. Oracle: specification.
/// A bus whose policy refuses the service its name, said; the bus ended
/// under the service, logind's loss said.
#[test]
fn a_bus_that_refuses_the_name_or_ends_is_said() {
    let mut bus = Bus::configured("media-refusing", Configuration::system().owning(LOGIND));
    let logind = Logind::start(&bus, Seat::unlocked());
    let machine = Machine::new();
    let (wake, heard) = serving_media(machine.places(bus.address()), Recorder::default());
    let mut journal = Vec::new();
    assert!(heard_until(&heard, &mut journal, of(&MEDIA_BUS_UNUSABLE)));
    bus.stop();
    assert!(heard_until(&heard, &mut journal, of(&LOGIND_LOST)));
    drop(wake);
    logind.stop();
}

/// Verifies: REQ-PERIPHERAL-138. Technique: fault-injection. Oracle: specification.
/// A call that wants no answer is given none, and one whose caller left
/// before the bus could say who asked is answered to nobody; the next
/// caller's call is answered all the same.
#[test]
fn a_call_that_wants_no_answer_or_whose_caller_left_is_passed_over() {
    let bus = system_bus("media-unanswered");
    let logind = Logind::start(&bus, Seat::unlocked());
    let machine = Machine::new();
    let (wake, _heard) = serving_media(machine.places(bus.address()), Recorder::default());
    let listing = || {
        Message::method_call(PATH, "Volumes")
            .and_then(|call| call.with_interface(NAME))
            .and_then(|call| call.with_destination(NAME.word()))
            .expect("a call")
    };
    let mut person = bus.connect();
    person
        .send(
            &listing().with_flags(Flags::NO_REPLY_EXPECTED),
            Timeout::Answer.duration(),
        )
        .expect("sent");
    let mut gone = bus.connect();
    gone.send(&listing(), Timeout::Answer.duration())
        .expect("sent");
    drop(gone);
    assert_eq!(volumes(&mut person), Vec::<String>::new());
    drop(wake);
    logind.stop();
}
