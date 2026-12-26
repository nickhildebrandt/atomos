// SPDX-License-Identifier: Apache-2.0

//! `hardware-seen <unit> <record>` (docs/boot/testd.md, decision 0099): the
//! reader of the machine's hardware, started again in its unit, ends well
//! -- the machine recorded -- and what it recorded is what the same
//! reader reads of the machine here, outside the unit's confinement, line
//! for line. A confinement that hides from the reader what the machine has
//! -- its TPM, its firmware's variables, its disks -- makes a record the
//! machine contradicts, which the writer would hold every update to; this
//! is the claim that it does not, on every machine. The reading here is the reader's own
//! ([`atomos_hardware::inventory::Inventory::of`]), never a second one.
//!
//! The machine so read is then judged by the hardware's rules
//! ([`atomos_hardware::fitness::RULES`]) as the image that runs, which
//! takes the processors' microcode and uses every function of a device --
//! the strictest reading, every flaw the kernel says and every device the
//! image's drivers do not take judged (D-20261224-0220, M8.46): a virtual
//! machine -- any sign of a hypervisor -- holds no finding of its
//! processor's flaws, and they are its host's, or the claim fails; the
//! answer names the machine a virtual one by its signs, or one of its own,
//! with what was found, what was not judged, and each device the image has
//! no driver for, as its drivers were read here
//! ([`atomos_hardware::devices`]).

use std::path::Path;
use std::time::Duration;

use crate::answer::{Answer, output_within};

/// The kind it answers.
pub(crate) const KIND: &str = "hardware-seen";

/// How long the reader's unit is given to start and end: a oneshot that
/// reads a few files of the kernel's.
const PATIENCE: Duration = Duration::from_secs(60);

/// What the machine is asked by: the command that starts a unit and waits
/// for its end, followed by the unit, and how long it is given; the
/// journal, which says what the unit said once it is started
/// ([`crate::journal::said_since`]); and the root the reader reads the
/// machine under.
struct Asking<'a> {
    starting: &'a [&'a str],
    within: Duration,
    journal: crate::journal::Asking<'a>,
    root: &'a Path,
}

/// The machine's own: systemd's, given [`PATIENCE`], the journal's, and
/// `/`.
fn machine() -> Asking<'static> {
    Asking {
        starting: &["systemctl", "start"],
        within: PATIENCE,
        journal: crate::journal::Asking::machine(),
        root: Path::new("/"),
    }
}

/// `hardware-seen` asked with `fields`: none where they are not a unit and
/// a record.
pub(crate) fn about(kind: &str, fields: &[&str]) -> Option<Answer> {
    match (kind, fields) {
        (KIND, [unit, record]) => Some(seen(unit, Path::new(record), &machine())),
        _ => None,
    }
}

/// The reader's `unit` started again and ended well, and its record at
/// `record` what the reader reads of the machine as `asking` asks it --
/// refused, the unit never started, where the record is no path of the
/// machine's tree: the daemon's working directory is no place a unit
/// records in.
fn seen(unit: &str, record: &Path, asking: &Asking<'_>) -> Answer {
    if !record.is_absolute() {
        return Answer::Failed(format!(
            "`{}` is no absolute path: a unit's record is a file of the machine's tree",
            record.display()
        ));
    }
    // Where the journal ends before the start: what the unit says is read
    // after it, every line of this start and no other, by no count of lines
    // -- a line said by datagram as the reader ended may come without its
    // unit, and is read by its writer (decision 0256 §1).
    let cursor = crate::journal::cursor(asking.journal.journalctl, crate::answer::PATIENCE);
    let said = || {
        cursor
            .as_deref()
            .map_err(Clone::clone)
            .and_then(|cursor| {
                crate::journal::said_since(
                    asking.journal,
                    unit,
                    (cursor, None),
                    crate::answer::PATIENCE,
                )
            })
            .map_or_else(
                |why| format!("its journal was not read: {why}"),
                |said| folded(&said),
            )
    };
    let mut starting = asking.starting.to_vec();
    starting.push(unit);
    match output_within(&starting, asking.within) {
        Ok(started) if started.worked => {}
        Ok(_) => return Answer::Failed(format!("{unit} did not end well: {}", said())),
        // Unstarted, or not ended within its patience: no answer.
        Err(why) => {
            return Answer::from(why).reworded(|why| format!("{unit} was not started: {why}"));
        }
    }
    let recorded = match std::fs::read_to_string(record) {
        Ok(recorded) => recorded,
        Err(error) => {
            return Answer::failed_by(
                error.kind(),
                format!(
                    "{unit} ended well and recorded nothing at {}: {}",
                    record.display(),
                    said()
                ),
            );
        }
    };
    let processor = atomos_hardware::cpuid::Processor::detected();
    let command_line = atomos_hardware::vulnerability::command_line_under(asking.root);
    let inventory = match atomos_hardware::inventory::Inventory::of(
        asking.root,
        Some(&command_line),
        &processor,
    ) {
        Ok(read) => read,
        Err(error) => {
            return Answer::Failed(format!(
                "the machine was not read here: {}",
                atomos_error::said(&error)
            ));
        }
    };
    let read = inventory.lines();
    let only = |of: &str, not_in: &str| -> Vec<String> {
        of.lines()
            .filter(|line| !not_in.lines().any(|other| other == *line))
            .map(|line| format!("`{line}`"))
            .collect()
    };
    let (recorded_only, read_only) = (only(&recorded, &read), only(&read, &recorded));
    if recorded.lines().eq(read.lines()) {
        judged(
            &atomos_hardware::hypervisor::signs(asking.root, processor.hypervisor),
            &inventory,
            &atomos_hardware::devices::read(asking.root),
        )
    } else if recorded_only.is_empty() && read_only.is_empty() {
        Answer::Failed(format!(
            "{unit} recorded the lines the machine shows, but not line for line: in another \
             order, or one of them more than once"
        ))
    } else {
        Answer::Failed(format!(
            "{unit} recorded {} where the machine shows {}: its confinement hides from the \
             reader what the machine has",
            or_nothing(&recorded_only),
            or_nothing(&read_only)
        ))
    }
}

/// The machine `inventory` says, whose signs of a hypervisor are `signs`
/// and whose devices the running system's drivers make `devices` of,
/// judged by the hardware's rules as the image that runs, takes the
/// processors' microcode and uses every function of a device: a virtual
/// machine fails where it holds a finding but a device without a driver,
/// which is the guest's own, or a fact only a host can have is not its
/// host's -- its flaws, whether its memory is encrypted, the kernel's use
/// of AMD's SME -- and is named a virtual one by its signs; a machine of its
/// own is named so. Either says what was found, which is its
/// acknowledgement's to answer, not this claim's, what was not judged, and
/// each device without a driver.
fn judged(
    signs: &[atomos_hardware::hypervisor::Sign],
    inventory: &atomos_hardware::inventory::Inventory,
    devices: &atomos_hardware::fact::Reading<atomos_hardware::devices::Devices>,
) -> Answer {
    use atomos_hardware::fitness::{self, Configuration, Image, Running, Uses};
    let image = Image {
        configuration: &Configuration {
            microcode: true,
            uses: Uses::ALL,
            ..Configuration::default()
        },
        running: Running::TheImage,
        drivers: devices,
    };
    let (findings, not_judged) = fitness::judged_by(fitness::RULES, &image, inventory);
    let found: Vec<String> = findings.iter().map(fitness::Finding::said).collect();
    let unknown: Vec<String> = not_judged.iter().map(ToString::to_string).collect();
    let listed = |said: &[String]| {
        if said.is_empty() {
            "nothing".to_owned()
        } else {
            said.join("; ")
        }
    };
    let driverless = match (devices.known(), devices.why_not()) {
        (Some(known), _) if known.driverless.is_empty() => "none".to_owned(),
        (Some(known), _) => known
            .driverless
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", "),
        (None, why) => why.unwrap_or_default(),
    };
    if signs.is_empty() {
        return Answer::Measured(format!(
            "judged a machine of its own: found {}; not judged {}; without a driver {driverless}",
            listed(&found),
            listed(&unknown)
        ));
    }
    let named: Vec<String> = signs.iter().map(ToString::to_string).collect();
    let hosts = [
        ("its processor's flaws", inventory.flaws.word()),
        (
            "its memory's encryption",
            inventory.memory_encryption.word(),
        ),
        ("its kernel's use of SME", inventory.kernel_sme.word()),
    ];
    let own: Vec<String> = hosts
        .iter()
        .filter(|(_, word)| *word != "host")
        .map(|(fact, word)| format!("{fact} read `{word}`"))
        .collect();
    // A device without a driver is the guest's own: the image's drivers
    // for the devices its host gave it (M8.46), no fact of the host's.
    let hosts_found = findings
        .iter()
        .any(|finding| finding.rule().id() != fitness::DEVICE_WITHOUT_DRIVER.id());
    if hosts_found || !own.is_empty() {
        return Answer::Failed(format!(
            "judged a virtual machine ({}) by what only its host can have: {} where each is \
             `host`, and found {}",
            named.join(", "),
            or_nothing(&own),
            listed(&found)
        ));
    }
    Answer::Measured(format!(
        "judged a virtual machine ({}): found {}; not judged {}; without a driver {driverless}",
        named.join(", "),
        listed(&found),
        listed(&unknown)
    ))
}

/// The lines, apart by commas, or that there are none.
fn or_nothing(lines: &[String]) -> String {
    if lines.is_empty() {
        "nothing more".to_owned()
    } else {
        lines.join(", ")
    }
}

/// What a unit said, `said`, on one line: its lines and runs of ASCII
/// white space folded to one space each, every other character kept -- the
/// no-break space between a quantity and its unit among them, which the
/// one formatter of sizes writes (`atomos_quantity_notation`) and the
/// answer says as the unit said it (`plane_floor`'s QEMU row, 2026-12-31:
/// `split_whitespace` took `U+00A0` for white space and "16 GiB" lost it).
fn folded(said: &str) -> String {
    said.split_ascii_whitespace().collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{Asking, KIND, about, seen};
    use crate::answer::Answer;

    #[test]
    fn a_unit_s_words_are_folded_to_one_line_and_its_no_break_spaces_kept() {
        // Requirement: the answer says what the unit said, on one line.
        // Technique: partition -- ASCII white space of each kind, and a
        // no-break space. Oracle: the unit's own words.
        assert_eq!(
            super::folded(
                "memory: 16\u{a0}GiB at the minimum,\n  and\tthe machine has 8\u{a0}GiB\r\n"
            ),
            "memory: 16\u{a0}GiB at the minimum, and the machine has 8\u{a0}GiB"
        );
    }

    /// What the reader reads of this machine, as its record says it.
    fn this_machine() -> String {
        atomos_hardware::inventory::Inventory::of(
            Path::new("/"),
            Some(&atomos_hardware::vulnerability::command_line_under(
                Path::new("/"),
            )),
            &atomos_hardware::cpuid::Processor::detected(),
        )
        .expect("this machine, read")
        .lines()
    }

    /// A `journalctl` that answers as journald would of a unit that said
    /// `own` under its unit and `unattributed`, JSON lines, under none: its
    /// cursor `before`, `--sync` written, the unit's lines read whole as
    /// JSON with nothing of them, and the unit's own after the cursor.
    fn journal(own: &str, unattributed: &str) -> (tempfile::TempDir, String) {
        crate::journal::tests::counting(
            "journalctl",
            &format!(
                "echo \"$*\" >> \"$(dirname \"$0\")/calls\"\n\
                 case \"$*\" in\n\
                 *--show-cursor*) echo '-- cursor: before';;\n\
                 --sync) ;;\n\
                 *_TRANSPORT=*) cat <<'EOF'\n{unattributed}EOF\n;;\n\
                 *--output=json*) ;;\n\
                 *) cat <<'EOF'\n{own}EOF\n;;\n\
                 esac"
            ),
        )
    }

    /// The machine asked with a unit that ends as `ended` says, and whose
    /// journal is `journalctl`, under `root`.
    fn asking<'a>(ended: &'a [&'a str], journalctl: &'a str, root: &'a Path) -> Asking<'a> {
        Asking {
            starting: ended,
            within: super::PATIENCE,
            journal: crate::journal::tests::asking(journalctl),
            root,
        }
    }

    fn asked(record: Option<&str>, ended: &[&str], root: &Path) -> Answer {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let at = directory.path().join("inventory");
        if let Some(record) = record {
            std::fs::write(&at, record).expect("written");
        }
        let (_journal, journalctl) = journal("the unit said\n", "");
        seen("reader.service", &at, &asking(ended, &journalctl, root))
    }

    #[test]
    fn a_record_that_is_what_the_machine_shows_holds_and_is_judged() {
        let answer = asked(Some(&this_machine()), &["true"], Path::new("/"));
        let Answer::Measured(said) = &answer else {
            panic!("{answer:?}");
        };
        assert!(said.starts_with("judged a "), "{said}");
    }

    /// A machine whose flaws are said by `flaws`, as its record writes them,
    /// its memory's facts the host's, read back as the reader reads a
    /// record.
    fn of_flaws(flaws: &str) -> atomos_hardware::inventory::Inventory {
        of_facts(flaws, "host", "host")
    }

    /// A machine of nothing whose flaws, memory's encryption and kernel's
    /// use of SME read `flaws`, `memory` and `sme`, as a record writes each.
    fn of_facts(flaws: &str, memory: &str, sme: &str) -> atomos_hardware::inventory::Inventory {
        let nothing = atomos_hardware::inventory::Inventory::default().lines();
        let record = nothing
            .replace("flaws not-reported:not\\x20read", &format!("flaws {flaws}"))
            .replace(
                "memory-encryption known none",
                &format!("memory-encryption {memory}"),
            )
            .replace("kernel-sme known not-offered", &format!("kernel-sme {sme}"));
        assert!(record.contains(&format!(
            "flaws {flaws}\nmemory-encryption {memory}\nkernel-sme {sme}\n"
        )));
        atomos_hardware::inventory::read(&record).expect("a record")
    }

    /// Verifies: D-20261224-0220, M4.202. Technique: decision-table. Oracle: specification.
    ///
    /// No false alarm, by construction (the review of 2026-12-25): a virtual
    /// machine's judgement names it a virtual one and holds no finding only
    /// a host can have -- its flaws, whether its memory is encrypted, the
    /// kernel's use of SME. Inputs: the signs (none, two) and each such
    /// fact the host's or read as the machine's own. Decided by: the
    /// hardware's rule table ([`atomos_hardware::fitness::RULES`]) and the
    /// kernel's lines as a machine of its own writes them. The breakers: a
    /// reader blind to the signs, which reads the guest's flaws, or its
    /// memory's encryption (KVM hides SME's bit: `none`), as its own.
    #[test]
    fn a_virtual_machine_is_named_so_and_holds_no_finding_only_its_host_can_have() {
        use atomos_hardware::hypervisor::Sign;
        let virtual_machine = [Sign::Processor, Sign::Firmware("sys_vendor")];
        let drivers = devices(&["alias pci:v00001234d00001111sv*sd*bc*sc*i* bochs\n"]);
        assert_eq!(
            super::judged(&virtual_machine, &of_flaws("host"), &drivers),
            Answer::Measured(
                "judged a virtual machine (the processor's hypervisor bit, the firmware's \
                 sys_vendor): found nothing; not judged the processor's flaws, for \
                 processor-vulnerable: a virtual machine: its host has it, and lets the guest \
                 see it only in part; whether the processor encrypts memory, for \
                 memory-readable-after-reset: a virtual machine: its host has it, and lets the \
                 guest see it only in part; without a driver none"
                    .to_owned()
            )
        );
        // The breaker: the same virtual machine with its flaws read as its
        // own -- what a reader blind to the signs would make of it.
        let read_as_its_own = super::judged(
            &virtual_machine,
            &of_flaws("known mds:Vulnerable"),
            &drivers,
        );
        let Answer::Failed(why) = &read_as_its_own else {
            panic!("{read_as_its_own:?}");
        };
        assert!(
            why.contains(
                "its processor's flaws read `known` where each is `host`, and found the kernel \
                 says the processor is affected"
            ),
            "{why}"
        );
        let Answer::Failed(why) =
            super::judged(&virtual_machine, &of_flaws("not-reported:none"), &drivers)
        else {
            panic!("held");
        };
        assert!(
            why.ends_with(
                "its processor's flaws read `not-reported` where each is `host`, and found nothing"
            ),
            "{why}"
        );
        // The breaker of memory encryption: a guest of KVM read as its own
        // says no way offered -- known, raising nothing, yet only its
        // host's to say.
        let encryption_its_own = of_facts("host", "known none", "known not-offered");
        assert_eq!(
            super::judged(&virtual_machine, &encryption_its_own, &drivers),
            Answer::Failed(
                "judged a virtual machine (the processor's hypervisor bit, the firmware's \
                 sys_vendor) by what only its host can have: its memory's encryption read \
                 `known`, its kernel's use of SME read `known` where each is `host`, and found \
                 nothing"
                    .to_owned()
            )
        );
        assert_eq!(
            super::judged(
                &virtual_machine,
                &of_facts("host", "host", "known not-offered"),
                &drivers,
            ),
            Answer::Failed(
                "judged a virtual machine (the processor's hypervisor bit, the firmware's \
                 sys_vendor) by what only its host can have: its kernel's use of SME read \
                 `known` where each is `host`, and found nothing"
                    .to_owned()
            )
        );
        // A machine of its own: named so, and what was found said, never
        // failed -- a finding is its acknowledgement's to answer.
        assert_eq!(
            super::judged(
                &[],
                &of_facts("known mds:Vulnerable", "known none", "known not-offered"),
                &drivers
            ),
            Answer::Measured(
                "judged a machine of its own: found the kernel says the processor is affected, \
                 and no mitigation in effect, by mds (Vulnerable); not judged nothing; without a \
                 driver none"
                    .to_owned()
            )
        );
        // Drivers not read: not judged, and said so.
        let Answer::Measured(said) = super::judged(
            &[],
            &of_facts("known", "known none", "known not-offered"),
            &atomos_hardware::fact::Reading::NotReported("no tables".into()),
        ) else {
            panic!("measured");
        };
        assert_eq!(
            said,
            "judged a machine of its own: found nothing; not judged the devices' drivers, for \
             device-without-driver: not reported: no tables; without a driver not reported: no \
             tables"
        );
    }

    /// The drivers of a machine whose one device is a display function of
    /// QEMU's standard VGA, 1234:1111, and whose running kernel's
    /// `modules.alias` says `aliases`, as the reader reads them under a
    /// root of the test's own.
    fn devices(
        aliases: &[&str],
    ) -> atomos_hardware::fact::Reading<atomos_hardware::devices::Devices> {
        let root = tempfile::tempdir().expect("a directory of the test's own");
        let put = |path: &str, said: &str| {
            let at = root.path().join(path);
            std::fs::create_dir_all(at.parent().expect("a parent")).expect("made");
            std::fs::write(at, said).expect("written");
        };
        put("proc/sys/kernel/osrelease", "6.12.63+deb13-amd64\n");
        put(
            "usr/lib/modules/6.12.63+deb13-amd64/modules.alias",
            &aliases.concat(),
        );
        let vga = "sys/bus/pci/devices/0000:00:01.0";
        for (file, said) in [
            ("class", "0x030000\n"),
            ("vendor", "0x1234\n"),
            ("device", "0x1111\n"),
            ("revision", "0x02\n"),
            (
                "modalias",
                "pci:v00001234d00001111sv00001AF4sd00001100bc03sc00i00\n",
            ),
        ] {
            put(&format!("{vga}/{file}"), said);
        }
        atomos_hardware::devices::read(root.path())
    }

    /// Requirement: M8.46 (a device the image has no module for is held
    /// where its function is used) -- the QEMU claim's breaker
    /// (`judged::a_virtual_machine_judges_itself_one_and_holds_no_finding_only_its_host_can_have`
    /// asks "found nothing" of a guest whose devices the image drives).
    /// Technique: the claim's judgement over a machine with QEMU's standard
    /// VGA and the running kernel's `modules.alias` with its alias, then
    /// without it. Oracle: Debian 6.12's alias of `bochs` for it, and the
    /// rule table's `device-without-driver`.
    #[test]
    fn a_device_the_image_has_no_module_for_is_found_and_one_it_has_is_not() {
        use atomos_hardware::hypervisor::Sign;
        let guest = [Sign::Processor];
        let driven = super::judged(
            &guest,
            &of_flaws("host"),
            &devices(&["alias pci:v00001234d00001111sv*sd*bc*sc*i* bochs\n"]),
        );
        let Answer::Measured(said) = &driven else {
            panic!("{driven:?}");
        };
        assert!(
            said.contains("): found nothing; not judged ")
                && said.ends_with("without a driver none"),
            "{said}"
        );
        // The breaker: the fixture's table without the alias.
        let blind = super::judged(&guest, &of_flaws("host"), &devices(&[]));
        let Answer::Measured(said) = &blind else {
            panic!("{blind:?}");
        };
        assert!(
            said.contains(
                "): found the image has no driver for the display controller 1234:1111 at PCI \
                 0000:00:01.0: no module of its kernel matches it"
            ) && said
                .ends_with("without a driver the display controller 1234:1111 at PCI 0000:00:01.0"),
            "{said}"
        );
    }

    #[test]
    fn a_record_the_machine_contradicts_fails_naming_each_line() {
        // A TPM hidden from the reader: its capability missing from the
        // record, and the line the machine shows in its place.
        let read = this_machine();
        let hidden = read.replace("capabilities ", "capabilities hidden,");
        let Answer::Failed(why) = asked(Some(&hidden), &["true"], Path::new("/")) else {
            panic!("held");
        };
        assert!(
            why.starts_with("reader.service recorded `capabilities hidden,")
                && why.contains(" where the machine shows `capabilities ")
                && why.ends_with("its confinement hides from the reader what the machine has"),
            "{why}"
        );
        // A line more in the machine's reading than in the record.
        let short = read.split_once('\n').expect("more than one line").1;
        let Answer::Failed(why) = asked(Some(short), &["true"], Path::new("/")) else {
            panic!("held");
        };
        assert!(
            why.starts_with("reader.service recorded nothing more where the machine shows `"),
            "{why}"
        );
    }

    #[test]
    fn a_unit_that_fails_or_records_nothing_fails_with_what_it_said() {
        assert_eq!(
            asked(Some(&this_machine()), &["false"], Path::new("/")),
            Answer::Failed("reader.service did not end well: the unit said".to_owned())
        );
        let Answer::Failed(why) = asked(None, &["true"], Path::new("/")) else {
            panic!("held");
        };
        assert!(
            why.starts_with("reader.service ended well and recorded nothing at ")
                && why.ends_with(": the unit said"),
            "{why}"
        );
        let Answer::Failed(why) = asked(None, &["/nonexistent/starter"], Path::new("/")) else {
            panic!("held");
        };
        assert!(why.starts_with("reader.service was not started: "), "{why}");
        // Started, and never ended within its patience: no answer
        // (M3.226).
        let waiting = tempfile::tempdir().expect("a directory of the test's own");
        let (_journal, journalctl) = journal("the unit said\n", "");
        let waited = seen(
            "reader.service",
            &waiting.path().join("inventory"),
            &Asking {
                within: std::time::Duration::ZERO,
                ..asking(&["sh", "-c", "exec sleep 30"], &journalctl, Path::new("/"))
            },
        );
        let Answer::Silent(why) = waited else {
            panic!("a start that never ended was answered: {waited:?}");
        };
        assert_eq!(
            why,
            "reader.service was not started: sh -c exec sleep 30 reader.service did not answer \
             within 0 seconds"
        );
        // A journal that could not be asked says so in its place.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let unread = seen(
            "reader.service",
            &directory.path().join("inventory"),
            &asking(&["false"], "/nonexistent/journal", Path::new("/")),
        );
        let Answer::Failed(why) = unread else {
            panic!("held");
        };
        assert!(
            why.starts_with("reader.service did not end well: its journal was not read: "),
            "{why}"
        );
    }

    /// Requirement: decision 0256 §1 and 0099 -- a reader that ends says
    /// its last lines by datagram, which may come without its unit.
    /// Technique: equivalence partitions -- a line under the unit, one of
    /// no unit by its writer, one of no unit by another. Oracle: the
    /// reason the claim gives, and the words the journal was asked.
    #[test]
    fn a_failed_start_says_every_line_after_the_cursor_and_those_of_no_unit_by_its_writer() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let (journal_at, journalctl) = journal(
            "Starting reader.service\nreader.service: Main process exited\n",
            "{\"MESSAGE\":\"short of the floor: memory 16384 MiB\",\"SYSLOG_IDENTIFIER\":\"reader\",\
             \"_PID\":\"9\"}\n\
             {\"MESSAGE\":\"another's\",\"SYSLOG_IDENTIFIER\":\"other\",\"_PID\":\"10\"}\n",
        );
        let answer = seen(
            "reader.service",
            &directory.path().join("inventory"),
            &asking(&["false"], &journalctl, Path::new("/")),
        );
        assert_eq!(
            answer,
            Answer::Failed(
                "reader.service did not end well: Starting reader.service reader.service: Main \
                 process exited short of the floor: memory 16384 MiB (said as reader by process \
                 9, with no unit)"
                    .to_owned()
            )
        );
        let calls: Vec<String> = std::fs::read_to_string(journal_at.path().join("calls"))
            .expect("it was asked")
            .lines()
            .map(str::to_owned)
            .collect();
        // The cursor before the start, taken once the queue is written
        // (`journal::cursor`), the queue written again after the start, and
        // the unit's lines after the cursor by no count.
        assert_eq!(calls[0], "--sync", "{calls:?}");
        assert!(calls[1].contains("--show-cursor"), "{calls:?}");
        assert!(calls.contains(&"--sync".to_owned()), "{calls:?}");
        assert!(
            calls.contains(
                &"--boot --quiet --output=cat --unit=reader.service --after-cursor=before"
                    .to_owned()
            ),
            "{calls:?}"
        );
        assert!(
            !calls
                .iter()
                .any(|words| words.contains("--unit") && words.contains("--lines")),
            "{calls:?}"
        );
    }

    /// Requirement: decision 0256 §1 -- the unit's lines after the cursor
    /// that could not be read are said so, never taken for none.
    /// Technique: error guessing. Oracle: the reason the claim gives.
    #[test]
    fn a_journal_that_will_not_read_the_unit_s_lines_says_so_in_their_place() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let (_journal, journalctl) = crate::journal::tests::counting(
            "journalctl",
            "case \"$*\" in\n\
             *--show-cursor*) echo '-- cursor: before';;\n\
             --sync) ;;\n\
             *) echo 'no journal files were found' >&2; exit 1;;\n\
             esac",
        );
        let Answer::Failed(why) = seen(
            "reader.service",
            &directory.path().join("inventory"),
            &asking(&["false"], &journalctl, Path::new("/")),
        ) else {
            panic!("held");
        };
        assert!(
            why.starts_with("reader.service did not end well: its journal was not read: ")
                && why.contains("--unit=reader.service --after-cursor=before exited with ")
                && why.contains("no journal files were found"),
            "{why}"
        );
    }

    #[test]
    fn a_machine_that_cannot_be_read_here_fails_saying_so() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let Answer::Failed(why) = asked(Some("memory 1\n"), &["true"], directory.path()) else {
            panic!("held");
        };
        assert!(why.starts_with("the machine was not read here: "), "{why}");
    }

    #[test]
    fn a_record_that_is_no_path_of_the_machine_s_tree_is_refused_before_any_unit_starts() {
        // Asked as the daemon asks every claim: a relative record would be
        // read from wherever the daemon runs, so nothing is started.
        assert_eq!(
            crate::answer::about(&crate::claim::Claim {
                id: "updates:hardware".to_owned(),
                live: false,
                origin: "administrators:1".to_owned(),
                kind: KIND.to_owned(),
                fields: vec!["reader.service".to_owned(), "inventory".to_owned()],
            }),
            Answer::Failed(
                "`inventory` is no absolute path: a unit's record is a file of the machine's tree"
                    .to_owned()
            )
        );
    }

    #[test]
    fn the_machine_is_asked_by_systemd_its_journal_and_its_root() {
        let asking = super::machine();
        assert_eq!(asking.starting, ["systemctl", "start"]);
        assert_eq!(asking.journal.journalctl, "journalctl");
        assert_eq!(asking.journal.systemctl, "systemctl");
        assert_eq!(asking.root, Path::new("/"));
    }

    #[test]
    fn a_record_of_the_machine_s_lines_in_another_order_or_twice_fails() {
        let read = this_machine();
        let mut reversed: Vec<&str> = read.lines().collect();
        reversed.reverse();
        let doubled = format!("{read}{}\n", read.lines().next().expect("a line"));
        for record in [reversed.join("\n"), doubled] {
            assert_eq!(
                asked(Some(&record), &["true"], Path::new("/")),
                Answer::Failed(
                    "reader.service recorded the lines the machine shows, but not line for \
                     line: in another order, or one of them more than once"
                        .to_owned()
                ),
                "{record}"
            );
        }
    }

    #[test]
    fn it_answers_its_kind_with_a_unit_and_a_record_alone() {
        assert_eq!(about(KIND, &["reader.service"]), None);
        assert_eq!(about("bpf-unheld", &["a", "b"]), None);
    }
}
