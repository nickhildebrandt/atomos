// SPDX-License-Identifier: Apache-2.0

//! The machine's one switch for detail (decision 0352): what the build
//! writes where the image raises components' detail, and that it writes
//! nothing where it does not. Whether systemd gives each service the signal,
//! and the record listens, is the booted machine's to say: the claims
//! `diagnostics:` ask it.

mod common;

use std::time::SystemTime;

use atomos_journal::entry::Entry;
use atomos_journal::message::journal::ENTRIES_LEFT_OUT;
use atomos_journal::{Journal, Priority};
use atomos_modulekit::rootfs::Rootfs;
use atomos_testkit::run::Answer;
use atomos_testkit::timeout::Timeout;
use atomos_vault::administrator::Day;

use common::build;
use common::files::text;
use common::sandboxes::Nothing;

const DROP_IN: &str = "50-atomos-diagnostics.conf";
const RECORD: &str = "/etc/systemd/journald@atomos-record.conf";
const MAIN: &str = "/etc/systemd/journald.conf.d/atomos.conf";
const NOT_TO_SYSLOG: &str = "/etc/systemd/journald.conf.d/syslog.conf";
const MANAGER: &str = "/etc/systemd/system.conf.d/50-atomos-diagnostics.conf";
const SOCKETS: &str = "/etc/systemd/system/sockets.target.d/50-atomos-diagnostics.conf";
const RECORD_SERVICE: &str =
    "/etc/systemd/system/systemd-journald@atomos-record.service.d/50-atomos-record.conf";

/// The block raising `debug`, until a month after today.
fn diagnostics_block(debug: &str) -> String {
    format!(
        "diagnostics:\n  debug: {debug}\n  expires: {}\n",
        Day::of(SystemTime::now()).days_later(30)
    )
}

/// The services of `image` whose detail the build raised.
fn raised(image: &Rootfs) -> Vec<String> {
    image
        .entries()
        .keys()
        .filter_map(|path| {
            let unit = path
                .strip_prefix("etc/systemd/system/")?
                .strip_suffix(&format!(".d/{DROP_IN}"))?;
            unit.ends_with(".service").then(|| unit.to_owned())
        })
        .collect()
}

#[test]
fn an_image_without_the_block_raises_nothing() {
    let image = build("", &Nothing);
    assert_eq!(raised(&image), Vec::<String>::new());
    for path in [RECORD, MANAGER, SOCKETS] {
        assert!(!image.exists(path), "{path}");
    }
}

#[test]
fn a_raised_component_s_services_are_given_the_signal_and_no_other_s() {
    let image = build(&diagnostics_block("[time]"), &Nothing);
    let ends = Day::of(SystemTime::now()).days_later(30);
    let units = raised(&image);
    assert!(
        units.iter().any(|unit| unit.starts_with("atomos-time")),
        "{units:?}"
    );
    assert!(
        !units.contains(&"smartmontools.service".to_owned()),
        "the system's services are not the time's: {units:?}"
    );
    for unit in &units {
        let drop_in = text(&image, &format!("/etc/systemd/system/{unit}.d/{DROP_IN}"));
        assert!(
            drop_in.contains("[Service]\nEnvironment=DEBUG_INVOCATION=1\n"),
            "{unit}: {drop_in}"
        );
        // The day and its first second, worked out by the build: the
        // journal reads the second and keeps no calendar (decision 0107).
        assert!(
            drop_in.contains(&format!("Environment=ATOMOS_DIAGNOSTICS_EXPIRES={ends}\n"))
                && drop_in.contains(&format!(
                    "Environment=ATOMOS_DIAGNOSTICS_ENDS={}\n",
                    ends.first_second()
                )),
            "{unit}: {drop_in}"
        );
    }
    assert!(
        !image.exists(MANAGER),
        "the manager is the system's, not raised"
    );
    assert!(
        text(&image, SOCKETS).contains("Wants=systemd-journald@atomos-record.socket\n"),
        "{}",
        text(&image, SOCKETS)
    );
    let record = text(&image, RECORD);
    assert!(record.contains("Storage=volatile\n"), "{record}");
}

/// A component whose modules declare their work, not plan legacy steps:
/// raised by the units another module's step writes for them.
#[test]
fn a_component_of_declaring_modules_is_raised_by_their_units() {
    let units = raised(&build(&diagnostics_block("[dns]"), &Nothing));
    assert!(units.contains(&"unbound.service".to_owned()), "{units:?}");
    let units = raised(&build(&diagnostics_block("[networks]"), &Nothing));
    for unit in [
        "NetworkManager.service",
        "atomos-kea@.service",
        "kea-dhcp4-server.service",
    ] {
        assert!(units.contains(&unit.to_owned()), "{unit}: {units:?}");
    }
}

#[test]
fn everything_raises_every_component_and_the_manager() {
    let everything = build(&diagnostics_block("[everything]"), &Nothing);
    let time = raised(&build(&diagnostics_block("[time]"), &Nothing));
    let all = raised(&everything);
    assert!(
        time.iter().all(|unit| all.contains(unit)),
        "{time:?} in {all:?}"
    );
    assert!(all.contains(&"smartmontools.service".to_owned()), "{all:?}");
    assert!(
        text(&everything, MANAGER).contains("[Manager]\n")
            && text(&everything, MANAGER).contains("\nLogLevel=debug\n"),
        "{}",
        text(&everything, MANAGER)
    );
    let system = build(&diagnostics_block("[system]"), &Nothing);
    assert!(system.exists(MANAGER));
    assert!(
        raised(&system).contains(&"smartmontools.service".to_owned()),
        "{:?}",
        raised(&system)
    );
    assert!(
        raised(&system)
            .iter()
            .all(|unit| !unit.starts_with("atomos-time")),
        "{:?}",
        raised(&system)
    );
}

/// Verifies: decision 0352 (the review's finding 2). Technique:
/// equivalence-partitioning: kept on a pool, kept in memory. Oracle:
/// specification, systemd.exec(5)'s `LogsDirectory=`.
///
/// systemd refuses a link as a service's directory of logs, and the
/// record's directory in the journal's is one: where the record is kept on
/// a pool, its journald is given the record's dataset itself, its list of
/// directories emptied first, by a drop-in that raises nobody's detail;
/// in memory it keeps the package's.
#[test]
fn the_record_s_journald_is_given_its_dataset_where_it_is_kept_on_a_pool() {
    let pooled = format!(
        "pools:\n  - name: data\n    disks: 2\n    datasets:\n      - name: srv\n        \
         path: /srv\n{}",
        diagnostics_block("[time]")
    );
    let image = build(&pooled, &Nothing);
    let given = text(&image, RECORD_SERVICE);
    assert!(
        given.contains(
            "[Service]\nLogsDirectory=\nLogsDirectory=atomos-record\nLogsDirectoryMode=2755\n"
        ),
        "{given}"
    );
    assert!(
        !raised(&image).contains(&"systemd-journald@atomos-record.service".to_owned()),
        "{:?}",
        raised(&image)
    );
    let in_memory = build(&diagnostics_block("[time]"), &Nothing);
    assert!(!in_memory.exists(RECORD_SERVICE));
}

/// What the journalds of a namespace of their own say, and what they
/// were told: the main one reading `main`, journald's own files as the
/// build writes them, and the record's reading `record` -- each the
/// image's, Debian's pinned and laid over the machine's (decision 0077) --
/// started together, each ready by its own word (`READY=1` on a socket of
/// the test's), then told an entry of every level by `atomos-journal`'s own
/// journal at debug, synced (`journalctl --sync`, each), and read back:
/// the priorities each journal holds under the oracle's identifier, after
/// `MAIN` and after `RECORD`, up to `READ`, before what the journalds say
/// as they are stopped. Their places are the test's own directories,
/// bound where journald looks, so that the test reaches their sockets.
fn journalds(main: &[(&str, String)], record: &str) -> String {
    // Shallow, as the sockets the test reaches have paths of at most 107
    // bytes (§5d rule 31).
    let temporary =
        atomos_testkit::shallow::directory("journalds").expect("a directory of the test's own");
    let directory = temporary.path().to_owned();
    for place in ["run", "log/journal", "etc/journald.conf.d"] {
        std::fs::create_dir_all(directory.join(place)).expect("a directory");
    }
    for (name, contents) in main {
        std::fs::write(directory.join("etc/journald.conf.d").join(name), contents)
            .expect("written");
    }
    std::fs::write(directory.join("etc/journald@atomos-record.conf"), record).expect("written");
    let ready = |name: &str| {
        std::os::unix::net::UnixDatagram::bind(directory.join(name))
            .expect("a socket of the test's own")
    };
    let (main_ready, record_ready) = (ready("notify-main"), ready("notify-record"));
    let at = directory.clone();
    let mut told = false;
    let script = format!(
        "{}; mount --bind \"$1\"/run /run && mount --bind \"$1\"/log /var/log && mount \
         --bind \"$1\"/etc /etc/systemd || exit 1; NOTIFY_SOCKET=\"$1\"/notify-main \
         /usr/lib/systemd/systemd-journald 2>&1 & main=$!; \
         NOTIFY_SOCKET=\"$1\"/notify-record /usr/lib/systemd/systemd-journald atomos-record \
         2>&1 & record=$!; echo started; read told; journalctl --sync; journalctl \
         --namespace=atomos-record --sync; echo MAIN; journalctl --quiet --no-pager \
         --output=export SYSLOG_IDENTIFIER={IDENTIFIER} | grep ^PRIORITY=; echo RECORD; \
         journalctl --namespace=atomos-record --quiet --no-pager --output=export \
         SYSLOG_IDENTIFIER={IDENTIFIER} | grep ^PRIORITY=; echo READ; kill $main $record; wait",
        atomos_testkit::oracle::laid_over()
    );
    let ran = atomos_testkit::run::Run::new("unshare")
        .args([
            "--map-root-user",
            "--mount",
            "--pid",
            "--fork",
            "--kill-child",
            "--mount-proc",
            "sh",
            "-c",
        ])
        .args([script.as_str(), "sh"])
        .args([&directory])
        .env("SYSTEMD_LOG_TARGET", "console")
        .env("LANG", "C")
        .stderr_to_stdout()
        .timeout(Timeout::Start)
        .answering(move |said| {
            if told || !said.lines().any(|line| line == "started") {
                return Answer::Waiting;
            }
            told = true;
            for (name, socket) in [("main", &main_ready), ("record", &record_ready)] {
                if let Err(why) = said_ready(socket) {
                    return Answer::Last(format!("the {name} journald is not ready: {why}\n"));
                }
            }
            let mut journal = atomos_journal::System::recording(
                &at.join("run/systemd/journal/socket"),
                &at.join("run/systemd/journal.atomos-record/socket"),
                IDENTIFIER,
            )
            .expect("the main journald's socket takes a datagram");
            for priority in Priority::ALL {
                if Some(priority) == Priority::of_level(7) {
                    atomos_journal::debug_to(&mut journal, "told at debug", Vec::new);
                } else {
                    journal.record(&Entry::new(priority, &ENTRIES_LEFT_OUT, "told"));
                }
            }
            Answer::Last("told\n".to_owned())
        })
        .output()
        .expect("unshare runs; the mechanism stage checks that it is installed");
    String::from_utf8_lossy(&ran.stdout).into_owned()
}

/// Whether journald said `READY=1` on `socket` -- its sockets open
/// (`sd_notify(3)`) -- each word within [`Timeout::Start`]; and otherwise
/// what kept it.
fn said_ready(socket: &std::os::unix::net::UnixDatagram) -> Result<(), String> {
    let mut word = [0_u8; 4096];
    loop {
        if !atomos_testkit::peers::readable(socket, Timeout::Start) {
            return Err(format!(
                "nothing said within {:?}",
                Timeout::Start.duration()
            ));
        }
        let length = socket
            .recv(&mut word)
            .map_err(|error| atomos_error::said(&error))?;
        if word[..length]
            .split(|byte| *byte == b'\n')
            .any(|line| line == b"READY=1")
        {
            return Ok(());
        }
    }
}

/// The identifier the oracle tells its entries under.
const IDENTIFIER: &str = "atomos-oracle";

/// systemd itself, reading what this build writes (§7): journald and the
/// record's journald, each with the build's files, an entry of every level
/// told by `atomos-journal` at debug detail, read back from the right one
/// -- debug from the record alone, every other level from the journal alone
/// (decision 0352; the review's finding 7). Neither journald has anything
/// to say about its file, and one that does is heard: a setting journald
/// does not know is named, the file and the line.
#[test]
#[ignore = "an oracle: needs the pinned systemd-journald, and unshare, and the mechanism stage runs it"]
fn each_level_is_read_back_from_the_journal_it_belongs_in() {
    let image = build(&diagnostics_block("[everything]"), &Nothing);
    let main = [
        ("atomos.conf", text(&image, MAIN)),
        ("syslog.conf", text(&image, NOT_TO_SYSLOG)),
    ];
    let record = text(&image, RECORD);
    let said = journalds(&main, &record);
    let (_, read) = said
        .split_once("\nMAIN\n")
        .unwrap_or_else(|| panic!("the journals were not read back:\n{said}"));
    let (in_main, in_record) = read
        .split_once("\nRECORD\n")
        .and_then(|(in_main, rest)| Some((in_main, rest.split_once("\nREAD\n")?.0)))
        .unwrap_or_else(|| panic!("the record was not read back:\n{said}"));
    assert_eq!(
        in_main.lines().collect::<Vec<_>>(),
        (0..7)
            .map(|level| format!("PRIORITY={level}"))
            .collect::<Vec<_>>(),
        "{said}"
    );
    assert_eq!(
        in_record.lines().collect::<Vec<_>>(),
        ["PRIORITY=7"],
        "{said}"
    );
    for file in [
        "journald@atomos-record.conf:",
        "atomos.conf:",
        "syslog.conf:",
    ] {
        assert!(
            !said.contains(file),
            "journald had something to say about {file}\n{said}"
        );
    }
    let said = journalds(&main, &format!("{record}NoSuchSetting=1\n"));
    assert!(
        said.contains("journald@atomos-record.conf:") && said.contains("NoSuchSetting"),
        "{said}"
    );
}
