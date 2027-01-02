// SPDX-License-Identifier: Apache-2.0

//! The units the acceptance tests' fixtures lay at rest, which the daemon
//! starts and stops on its line (decision 0414, points 2 and 4; roadmap
//! M3.387): the journal's flood and its measurement, a compositor taken
//! over, and the ballast a test lays in a person's slice. Each is the
//! test's own file, laid over the root by the test image's files
//! (`atomos_test_image::fitting::Fitting::Laid`), as a test's other units
//! are: the unit module's builder of the test's units
//! (`atomos_modules::systemd::tested`) has no case for them -- a
//! template's instance logging into a namespace of journald's, a drop-in
//! that runs another program in a unit's place, a unit of a person's own
//! service manager.

use atomos_test_image::fitting::Laid;
use atomos_test_world::TEST_SLICE;
use atomos_test_world::fitted::TakenOver;

/// Where the daemon is laid, which each unit runs.
const DAEMON: &str = atomos_config::expectations::reading::TESTD;

/// The file at `path` that holds `text`, as a unit's file, which anyone
/// reads.
fn unit_file(path: &str, text: &str) -> Laid {
    Laid::file(path, 0o644, text.as_bytes().to_vec()).expect("a place of the root's")
}

/// The units that measure what each of the journal's file sizes
/// `mebibytes` costs a reader, each a namespace of journald's own the test
/// image lays (`atomos_test_image::fitting::Fitting::JournalSizes`), laid
/// at rest and started on the daemon's line: a template whose instance of
/// a namespace logs there and floods it with `lines` lines; and the unit
/// that floods each namespace by its unit, one after another, and reads
/// each whole by turns, `rounds` times, saying what it measured on the
/// console. Root's, the flood in a PID namespace of its own and the
/// measurement, which asks systemd's manager, in the machine's, saying why;
/// each stopped by the one signal that reaches it wherever it runs; in the
/// test's slice, as every unit of the test's.
pub(crate) fn flood_and_measurement(mebibytes: &[u32], lines: u32, rounds: u32) -> Vec<Laid> {
    journal_units(mebibytes, lines, rounds)
        .iter()
        .map(|(path, text)| unit_file(path, text))
        .collect()
}

/// The paths and texts of [`flood_and_measurement`]'s units.
fn journal_units(mebibytes: &[u32], lines: u32, rounds: u32) -> Vec<(String, String)> {
    use atomos_config::accounts::MACHINE_PIDS;
    use atomos_journal::STREAM;
    use atomos_test_world::fitted::{FLOOD, FLOOD_MOST, FLOOD_VERB, MEASURE, MEASURE_VERB};

    let flood_most = FLOOD_MOST.as_secs();
    let sizes: Vec<String> = mebibytes.iter().map(u32::to_string).collect();
    vec![
        (
            format!("/etc/systemd/system/{FLOOD}"),
            format!(
                "[Unit]\n\
                 Description=Flood the journal's namespace %i for a measurement\n\
                 Documentation=file:///usr/share/doc/atomos/testd.md\n\
                 \n\
                 [Service]\n\
                 Type=oneshot\n\
                 Slice={TEST_SLICE}\n\
                 PrivatePIDs=yes\n\
                 KillSignal=SIGKILL\n\
                 # Its lines into the namespace's journal alone, every one of them.\n\
                 LogNamespace=%i\n\
                 LogRateLimitIntervalSec=0\n\
                 # A oneshot's run is its start: bounded as one.\n\
                 TimeoutStartSec={flood_most}\n\
                 StandardOutput=journal\n\
                 StandardError=journal+console\n\
                 # By its stream (decision 0256): its program ends by itself.\n\
                 UnsetEnvironment={STREAM}\n\
                 ExecStart={DAEMON} {FLOOD_VERB} {lines}\n"
            ),
        ),
        (
            format!("/etc/systemd/system/{MEASURE}"),
            format!(
                "[Unit]\n\
                 Description=Measure what each file size of the journal costs a reader\n\
                 Documentation=file:///usr/share/doc/atomos/testd.md\n\
                 \n\
                 [Service]\n\
                 Type=exec\n\
                 Slice={TEST_SLICE}\n\
                 {MACHINE_PIDS}=it starts each flood by systemd's manager, whose private socket \
                 a client reads the pid of and refuses where it is not seen (ENODATA)\n\
                 KillSignal=SIGKILL\n\
                 StandardOutput=journal+console\n\
                 StandardError=journal+console\n\
                 # By its stream (decision 0256): its program ends by itself.\n\
                 UnsetEnvironment={STREAM}\n\
                 ExecStart={DAEMON} {MEASURE_VERB} {rounds} {lines} {}\n",
                sizes.join(" ")
            ),
        ),
    ]
}

/// The drop-in over the person's session's unit for a compositor taken
/// over: the daemon's stand-in run the `way` it names in the compositor's
/// place, in the session's own unit -- in the person's name, with the
/// session's PAM and logind's session -- from the machine's start, one way
/// of letting the console go a boot, laid at rest -- never over a running
/// unit (decision 0293, rule 2; decision 0414, point 2). Named after the
/// unit's own drop-ins, so that it is read last and its `ExecStart=` is the
/// one that stands; the rest of the unit as shipped, its watchdog among it,
/// which the stand-in feeds.
pub(crate) fn taken_over(way: TakenOver) -> Laid {
    let (path, text) = taken_over_drop_in(way);
    unit_file(&path, &text)
}

/// The path and text of [`taken_over`]'s drop-in.
fn taken_over_drop_in(way: TakenOver) -> (String, String) {
    (
        format!(
            "/etc/systemd/system/{}.service.d/96-atomos-test-taken-over.conf",
            atomos_config::schema::desktop::SESSION
        ),
        format!(
            "# Written by atomos for a test: a compositor taken over (decision 0293).\n\
             [Service]\n\
             # It says READY=1, feeds the watchdog and holds the console.\n\
             ExecStart=\n\
             ExecStart={DAEMON} {} {}\n",
            atomos_test_world::fitted::TAKEN_OVER_VERB,
            way.word()
        ),
    )
}

/// The ballast a breaker of a memory budget lays in a person's slice:
/// units of every person's own service manager (`/etc/systemd/user`), at
/// rest until the daemon asks for it -- a socket unit her manager listens
/// on from each of its starts (`sockets.target`), in her runtime directory
/// and hers and root's alone ([`atomos_test_world::fitted::line_of`]), and
/// the load, an instance of which her manager starts by itself for each
/// connection it accepts, the connection its standard input and output
/// (systemd.socket(5), `Accept=yes`). The daemon connects as root, asks no
/// manager of hers and takes on no one's identity (decision 0414, points 2
/// and 4; CONTRIBUTING §7). The ballast holds as many MiB as root says on
/// the line -- bytes no compressor shrinks, so that zram keeps none of it
/// for less --, says so there, is started once it holds them all
/// (`Type=notify`), and ends once the line's input ends.
pub(crate) fn ballast() -> Vec<Laid> {
    let [(socket, listening), (service, holding)] = ballast_units();
    vec![
        unit_file(&socket, &listening),
        Laid::link(&ballast_link(), &socket).expect("a place of the root's"),
        unit_file(&service, &holding),
    ]
}

/// Where the link that has every person's sockets want the ballast's lies.
fn ballast_link() -> String {
    format!(
        "/etc/systemd/user/sockets.target.wants/{}",
        atomos_test_world::fitted::BALLAST
    )
}

/// The paths and texts of [`ballast`]'s socket and service.
fn ballast_units() -> [(String, String); 2] {
    use atomos_journal::STREAM;
    use atomos_test_world::fitted::{BALLAST, BALLAST_SERVICE, line_of};

    [
        (
            format!("/etc/systemd/user/{BALLAST}"),
            format!(
                "[Unit]\n\
                 Description=Hear the test's daemon ask for a ballast in the person's slice\n\
                 Documentation=file:///usr/share/doc/atomos/testd.md\n\
                 \n\
                 [Socket]\n\
                 ListenStream=%t/{line}\n\
                 SocketMode=0600\n\
                 Accept=yes\n\
                 MaxConnections=1\n",
                line = line_of(BALLAST),
            ),
        ),
        (
            format!("/etc/systemd/user/{BALLAST_SERVICE}"),
            format!(
                "[Unit]\n\
                 Description=Ballast of the MiB the test's daemon asks in the person's slice, \
                 for a breaker of a memory budget\n\
                 Documentation=file:///usr/share/doc/atomos/testd.md\n\
                 \n\
                 [Service]\n\
                 Type=notify\n\
                 NotifyAccess=main\n\
                 StandardInput=socket\n\
                 StandardOutput=socket\n\
                 StandardError=journal\n\
                 # By its stream (decision 0256): its program ends by itself.\n\
                 UnsetEnvironment={STREAM}\n\
                 ExecStart={DAEMON} fill-memory --held-as-asked\n"
            ),
        ),
    ]
}

/// The text laid at `path` among `laid`.
fn text_at(laid: &[(String, String)], path: &str) -> String {
    laid.iter().find(|(at, _)| at == path).map_or_else(
        || panic!("{path} is not laid: {laid:?}"),
        |(_, text)| text.clone(),
    )
}

/// Verifies: decision 0414 point 2, decisions 0094 and 0100, roadmap
/// M3.387. Technique: example-based. Oracle: specification:
/// systemd.exec(5)'s `LogNamespace=`, systemd.service(5).
///
/// The flood and the measurement are laid at rest -- no link that starts
/// one --, in the test's slice: the flood the first of a PID namespace of
/// its own, the measurement in the machine's, saying why.
#[test]
fn the_journal_s_flood_and_its_measurement_are_laid_at_rest() {
    let laid = journal_units(&[8, 1], 600, 2);
    assert_eq!(
        laid.iter()
            .map(|(path, _)| path.as_str())
            .collect::<Vec<_>>(),
        [
            "/etc/systemd/system/atomos-test-flood@.service",
            "/etc/systemd/system/atomos-test-journals-measured.service",
        ]
    );
    let flood = text_at(&laid, "/etc/systemd/system/atomos-test-flood@.service");
    for line in [
        "Type=oneshot\n",
        "LogNamespace=%i\n",
        "LogRateLimitIntervalSec=0\n",
        "TimeoutStartSec=2400\n",
        &format!("ExecStart={DAEMON} flood-journal 600\n"),
    ] {
        assert!(flood.contains(line), "{line:?} in:\n{flood}");
    }
    let measure = text_at(
        &laid,
        "/etc/systemd/system/atomos-test-journals-measured.service",
    );
    assert!(
        measure.contains(&format!("ExecStart={DAEMON} measure-journals 2 600 8 1\n")),
        "{measure}"
    );
    assert!(flood.contains("PrivatePIDs=yes\n"), "{flood}");
    assert!(!measure.contains("PrivatePIDs="), "{measure}");
    assert!(
        measure.contains(&format!(
            "{}=it starts each flood by systemd's manager",
            atomos_config::accounts::MACHINE_PIDS
        )),
        "{measure}"
    );
    for unit in [flood, measure] {
        for line in [
            format!("Slice={TEST_SLICE}\n"),
            "KillSignal=SIGKILL\n".to_owned(),
        ] {
            assert!(unit.contains(&line), "{line:?} in:\n{unit}");
        }
        assert!(!unit.contains("User="), "root's:\n{unit}");
    }
}

/// Verifies: decision 0414 point 2, decision 0293 rule 2, roadmap M3.387.
/// Technique: exhaustive over the ways of a compositor taken over, and the
/// one load in a person's slice. Oracle: specification: systemd.unit(5)'s
/// drop-in directory, and the user manager's `/etc/systemd/user`.
#[test]
fn a_compositor_taken_over_and_a_person_s_ballast_are_laid_where_systemd_reads_them() {
    for way in TakenOver::ALL {
        let taken = [taken_over_drop_in(way)];
        let drop_in = "/etc/systemd/system/atomos-desktop.service.d/96-atomos-test-taken-over.conf";
        assert!(
            text_at(&taken, drop_in).ends_with(&format!(
                "[Service]\n# It says READY=1, feeds the watchdog and holds the console.\n\
                 ExecStart=\nExecStart={DAEMON} stand-in-compositor {}\n",
                way.word()
            )),
            "{taken:?}"
        );
    }
    let loads = ballast_units();
    let (socket, service) = (
        "/etc/systemd/user/atomos-test-ballast.socket",
        "/etc/systemd/user/atomos-test-ballast@.service",
    );
    assert_eq!(
        ballast()[1],
        Laid::link(
            "/etc/systemd/user/sockets.target.wants/atomos-test-ballast.socket",
            socket
        )
        .expect("a place of the root's")
    );
    assert_eq!(
        ballast_link(),
        "/etc/systemd/user/sockets.target.wants/atomos-test-ballast.socket"
    );
    // Her manager hears the daemon on a socket of hers and root's alone,
    // and starts the ballast by itself for the connection it accepts.
    assert!(
        text_at(&loads, socket).ends_with(
            "[Socket]\nListenStream=%t/atomos-test-ballast.line\nSocketMode=0600\nAccept=yes\n\
             MaxConnections=1\n"
        ),
        "{loads:?}"
    );
    for line in [
        "Type=notify\n".to_owned(),
        "NotifyAccess=main\n".to_owned(),
        "StandardInput=socket\n".to_owned(),
        "StandardOutput=socket\n".to_owned(),
        format!("ExecStart={DAEMON} fill-memory --held-as-asked\n"),
    ] {
        assert!(
            text_at(&loads, service).contains(&line),
            "{line:?} in {loads:?}"
        );
    }
}
