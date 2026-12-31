// SPDX-License-Identifier: Apache-2.0

//! `slices-laid-at-reload <directory> <drop-in> <slice>
//! <property>=<number> ... [<slice> <property>=<number> ...]`
//! (docs/boot/testd.md): once systemd's manager has reloaded its units --
//! which empties its generators' first directory, `<directory>`, and runs
//! every generator again (systemd.generator(7)) -- each slice named loads
//! the drop-in `<directory>/<slice>.d/<drop-in>` again, among its
//! `DropInPaths`, and its manager says each property named after it at the
//! number of decision 0152's layers named beside it: `floor`, `high`,
//! `most`, `swap` or `tasks`, the fields of the layers' memory
//! (`atomos_layer_memory::Memory`).
//!
//! The reload is asked of the manager, and each slice's drop-ins and
//! properties read of it, by atomos's one client of it on the manager's
//! own socket, and judged here, never by a shell's words
//! (D-20261227-1526-3). The numbers are worked out by the layers' one
//! arithmetic (`atomos_layer_memory::of`) from what the generator works
//! them out from: the machine's `MemTotal`, as `/proc/meminfo` says it --
//! the count `sysinfo(2)` gives the generator --, what the image's other
//! slices keep and what the machine holds of its own, read of the image as
//! the generator reads them. What the kind holds is that a reload lays them
//! again; that they are the numbers decision 0152 says, worked out apart
//! from that arithmetic, the claims `layers:floor` and
//! `layers:workload_bounded` hold at the start.

use std::path::Path;
use std::time::Duration;

use atomos_dbus::peer_to_peer::PeerConnection;
use atomos_error::said;
use atomos_layer_memory::Memory;
use atomos_systemd_client::manager::{self, Instance};
use atomos_systemd_client::{slice, unit};

use crate::answer::Answer;

/// The kind of the claim it answers.
pub(crate) const KIND: &str = "slices-laid-at-reload";

/// How long the manager is given to reload its units, its answer sent once
/// the reload is done: it runs every generator and reads every unit again,
/// a second or two on the machines tested -- the 30 s `systemctl
/// daemon-reload` was given when the claim was a shell's.
const RELOADING: Duration = Duration::from_secs(30);

/// How long the manager is given to answer each other call, and its
/// connection to be made: it answers at once.
const PATIENCE: Duration = Duration::from_secs(10);

/// The kernel's account of the machine's memory.
const MEMINFO: &str = "/proc/meminfo";

/// What systemd says of a property of a slice's resource control that
/// bounds nothing (`CGROUP_LIMIT_MAX`).
const UNBOUNDED: u64 = u64::MAX;

/// A number of decision 0152's layers, as a claim names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Number {
    /// The base's floor ([`Memory::floor`]).
    Floor,
    /// Where the workload is throttled ([`Memory::high`]).
    High,
    /// Where the workload is stopped ([`Memory::most`]).
    Most,
    /// What the workload may swap ([`Memory::swap`]).
    Swap,
    /// The most tasks the workload may hold ([`Memory::tasks`]).
    Tasks,
}

impl Number {
    /// Every number.
    const ALL: [Self; 5] = [Self::Floor, Self::High, Self::Most, Self::Swap, Self::Tasks];

    /// The word a claim names it by: its field's name in [`Memory`].
    fn word(self) -> &'static str {
        match self {
            Self::Floor => "floor",
            Self::High => "high",
            Self::Most => "most",
            Self::Swap => "swap",
            Self::Tasks => "tasks",
        }
    }

    /// What it is, as a failure says it.
    fn said(self) -> &'static str {
        match self {
            Self::Floor => "the base's floor",
            Self::High => "the workload's throttle",
            Self::Most => "the workload's bound",
            Self::Swap => "the workload's swap",
            Self::Tasks => "the workload's bound of tasks",
        }
    }

    /// Its value in `memory`.
    fn of(self, memory: &Memory) -> u64 {
        match self {
            Self::Floor => memory.floor,
            Self::High => memory.high,
            Self::Most => memory.most,
            Self::Swap => memory.swap,
            Self::Tasks => memory.tasks,
        }
    }
}

/// The claim, as its fields say it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Asked<'a> {
    /// The generators' first directory: `/run/systemd/generator`.
    directory: &'a str,
    /// The drop-in's name in each slice's directory of drop-ins there.
    drop_in: &'a str,
    /// Each slice, with what is laid over it, in the claim's order.
    slices: Vec<Laid<'a>>,
}

/// A slice of the claim, and the properties laid over it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Laid<'a> {
    /// The slice, a unit's name: `base.slice`.
    slice: &'a str,
    /// Each property laid over it, as systemd names it, and its number.
    properties: Vec<(&'a str, Number)>,
}

/// A slice as its manager says it after the reload.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Read {
    /// The drop-ins it loaded (`DropInPaths`).
    drop_ins: Vec<String>,
    /// Each property asked, in the order asked: `u64::MAX` where it bounds
    /// nothing ([`UNBOUNDED`]).
    values: Vec<u64>,
}

/// `slices-laid-at-reload` asked with `fields`: none for a claim of
/// another kind.
pub(crate) fn about(kind: &str, fields: &[&str]) -> Option<Answer> {
    (kind == KIND).then(|| match asked_of(fields) {
        Ok(asked) => held(&asked),
        Err(why) => Answer::Failed(why),
    })
}

/// The claim `fields` say, or why they say none: refused before anything
/// is asked, the manager's reload among it.
fn asked_of<'a>(fields: &[&'a str]) -> Result<Asked<'a>, String> {
    let &[directory, drop_in, ref rest @ ..] = fields else {
        return Err(format!(
            "{} field(s) are no directory, drop-in and slice",
            fields.len()
        ));
    };
    let graphic = |field: &str| field.bytes().all(|byte| byte.is_ascii_graphic());
    let absolute = directory.strip_prefix('/').is_some_and(|rest| {
        rest.split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..")
    }) && graphic(directory);
    if !absolute {
        return Err(format!("`{directory}` is no directory's absolute path"));
    }
    let named = drop_in.len() > ".conf".len()
        && drop_in.ends_with(".conf")
        && !drop_in.starts_with('.')
        && !drop_in.contains('/')
        && graphic(drop_in);
    if !named {
        return Err(format!("`{drop_in}` is no drop-in's name"));
    }
    let mut slices: Vec<Laid<'a>> = Vec::new();
    for &field in rest {
        let Some((property, word)) = field.split_once('=') else {
            crate::slice_units::slice_group(field)?;
            slices.push(Laid {
                slice: field,
                properties: Vec::new(),
            });
            continue;
        };
        let Some(laid) = slices.last_mut() else {
            return Err(format!("`{field}` is laid over no slice named before it"));
        };
        if property.is_empty() || !property.bytes().all(|byte| byte.is_ascii_alphanumeric()) {
            return Err(format!("`{property}` is no property of a slice's"));
        }
        let number = Number::ALL
            .into_iter()
            .find(|number| number.word() == word)
            .ok_or_else(|| {
                format!("`{word}` is no number of the layers': floor, high, most, swap or tasks")
            })?;
        laid.properties.push((property, number));
    }
    if slices.is_empty() {
        return Err("no slice is named".to_owned());
    }
    if let Some(bare) = slices.iter().find(|laid| laid.properties.is_empty()) {
        return Err(format!("{} is named with nothing laid over it", bare.slice));
    }
    Ok(Asked {
        directory,
        drop_in,
        slices,
    })
}

/// The claim asked of this machine: the manager's units reloaded, the
/// numbers worked out ([`worked_out`]), and each slice read of the manager
/// and judged ([`judged`]) -- all on one connection to its own socket.
fn held(asked: &Asked<'_>) -> Answer {
    let mut bus = match PeerConnection::open(manager::PRIVATE_SOCKET, PATIENCE) {
        Ok(bus) => bus,
        Err(error) => {
            return Answer::Failed(format!(
                "systemd's manager could not be reached: {}",
                said(&error)
            ));
        }
    };
    let reloaded = manager::reload(Instance::System)
        .and_then(|call| call.on(&mut bus, RELOADING))
        .map_err(|error| said(&error));
    judged(
        asked,
        reloaded,
        worked_out(Path::new("/"), Path::new(MEMINFO)),
        |slice, properties| read(&mut bus, slice, properties),
    )
}

/// The layers' memory on the machine whose image is under `root` and whose
/// kernel's account of its memory is at `meminfo`, as the generator works it
/// out: or why it could not be.
fn worked_out(root: &Path, meminfo: &Path) -> Result<Memory, String> {
    let shown = meminfo.display();
    let written = std::fs::read(meminfo).map_err(|error| format!("{shown}: {}", said(&error)))?;
    let total = atomos_syscall_process::meminfo::read(&written)
        .map_err(|error| format!("{shown}: {}", said(&error)))?
        .total()
        .ok_or_else(|| format!("{shown} says no MemTotal in kB"))?;
    let kept = atomos_layer_memory::kept(root).map_err(|error| {
        format!(
            "what the image's other slices keep could not be read: {}",
            said(&error)
        )
    })?;
    let own = atomos_layer_memory::own(root).map_err(|error| {
        format!(
            "what the machine holds of its own could not be read: {}",
            said(&error)
        )
    })?;
    Ok(atomos_layer_memory::of(total, kept, own.within(total)))
}

/// `slice`'s drop-ins and `properties`, read of its manager on `bus`.
fn read(bus: &mut PeerConnection, slice: &str, properties: &[&str]) -> Result<Read, String> {
    let asked = |error: atomos_systemd_client::Error| said(&error);
    let path = manager::unit(Instance::System, slice)
        .and_then(|call| call.on(bus, PATIENCE))
        .map_err(asked)?;
    let drop_ins = unit::described(Instance::System, &path)
        .and_then(|call| call.on(bus, PATIENCE))
        .map_err(asked)?
        .drop_ins;
    let values = properties
        .iter()
        .map(|property| {
            slice::resource(Instance::System, &path, property)
                .and_then(|call| call.on(bus, PATIENCE))
                .map_err(asked)
        })
        .collect::<Result<_, _>>()?;
    Ok(Read { drop_ins, values })
}

/// A property's value as systemd writes it: `infinity` for
/// [`UNBOUNDED`].
fn written(value: u64) -> String {
    if value == UNBOUNDED {
        "infinity".to_owned()
    } else {
        value.to_string()
    }
}

/// `asked` judged: the reload as `reloaded` says it, the numbers as
/// `memory` works them out, and each slice as `read` reads it of its
/// manager, in the claim's order. Failed with the first that does not
/// hold: a reload refused, numbers that could not be worked out, a slice
/// that could not be read, one that did not load the drop-in, or a
/// property at another value than its number.
fn judged(
    asked: &Asked<'_>,
    reloaded: Result<(), String>,
    memory: Result<Memory, String>,
    mut read: impl FnMut(&str, &[&str]) -> Result<Read, String>,
) -> Answer {
    if let Err(why) = reloaded {
        return Answer::Failed(format!("systemd did not reload its units: {why}"));
    }
    let memory = match memory {
        Ok(memory) => memory,
        Err(why) => {
            return Answer::Failed(format!(
                "the numbers laid over the slices could not be worked out: {why}"
            ));
        }
    };
    let mut loaded = Vec::with_capacity(asked.slices.len());
    for laid in &asked.slices {
        let slice = laid.slice;
        let names: Vec<&str> = laid.properties.iter().map(|(name, _)| *name).collect();
        let read = match read(slice, &names) {
            Ok(read) if read.values.len() == names.len() => read,
            Ok(read) => {
                return Answer::Failed(format!(
                    "{slice} was read with {} of its {} properties",
                    read.values.len(),
                    names.len()
                ));
            }
            Err(why) => {
                return Answer::Failed(format!(
                    "{slice} could not be read of its manager after the reload: {why}"
                ));
            }
        };
        let drop_in = format!("{}/{slice}.d/{}", asked.directory, asked.drop_in);
        if !read.drop_ins.iter().any(|path| *path == drop_in) {
            let loaded = if read.drop_ins.is_empty() {
                "none".to_owned()
            } else {
                read.drop_ins.join(" ")
            };
            return Answer::compared(
                false,
                format!("nothing was laid over {slice} at the reload: it loads {loaded}"),
                drop_in,
                loaded,
            );
        }
        for (&(property, number), &value) in laid.properties.iter().zip(&read.values) {
            let expected = number.of(&memory);
            if value != expected {
                return Answer::compared(
                    false,
                    format!(
                        "after the reload {slice} holds {property} at {}, not {expected}, {} \
                         of a machine of {} bytes",
                        written(value),
                        number.said(),
                        memory.total
                    ),
                    expected.to_string(),
                    written(value),
                );
            }
        }
        loaded.push(format!(
            "{slice} loads {drop_in}, {}",
            laid.properties
                .iter()
                .zip(&read.values)
                .map(|((property, _), value)| format!("{property}={value}"))
                .collect::<Vec<_>>()
                .join(" ")
        ));
    }
    Answer::Measured(format!(
        "after the reload {}: the numbers of a machine of {} bytes",
        loaded.join("; "),
        memory.total
    ))
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_layer_memory::{Memory, of};

    use super::{Asked, KIND, Laid, Number, Read, about, asked_of, judged, worked_out, written};
    use crate::answer::Answer;

    /// The claim `layers:laid_at_every_reload` makes, its fields.
    const FIELDS: [&str; 9] = [
        "/run/systemd/generator",
        "50-atomos-memory.conf",
        "base.slice",
        "MemoryMin=floor",
        "workload.slice",
        "MemoryHigh=high",
        "MemoryMax=most",
        "MemorySwapMax=swap",
        "TasksMax=tasks",
    ];

    /// A machine of 4 GiB that keeps nothing beside and holds nothing of
    /// its own.
    fn four() -> Memory {
        of(4 << 30, 0, 0)
    }

    /// What its manager says of `slice` after a reload the generator ran
    /// in, as `memory` has it: its drop-ins, the image's and the
    /// generator's, and each property at its number.
    fn laid_by_the_generator(memory: &Memory, slice: &str, properties: &[&str]) -> Read {
        Read {
            drop_ins: vec![
                format!("/etc/systemd/system/{slice}.d/10-atomos.conf"),
                format!("/run/systemd/generator/{slice}.d/50-atomos-memory.conf"),
            ],
            values: properties
                .iter()
                .map(|property| match *property {
                    "MemoryMin" => memory.floor,
                    "MemoryHigh" => memory.high,
                    "MemoryMax" => memory.most,
                    "MemorySwapMax" => memory.swap,
                    "TasksMax" => memory.tasks,
                    other => panic!("no property {other} is laid"),
                })
                .collect(),
        }
    }

    /// Technique: syntax -- the claim's own fields read slice by slice,
    /// each property beside its slice. Oracle: specification,
    /// docs/boot/testd.md.
    #[test]
    fn the_claim_s_fields_are_read_slice_by_slice() {
        assert_eq!(
            asked_of(&FIELDS),
            Ok(Asked {
                directory: "/run/systemd/generator",
                drop_in: "50-atomos-memory.conf",
                slices: vec![
                    Laid {
                        slice: "base.slice",
                        properties: vec![("MemoryMin", Number::Floor)],
                    },
                    Laid {
                        slice: "workload.slice",
                        properties: vec![
                            ("MemoryHigh", Number::High),
                            ("MemoryMax", Number::Most),
                            ("MemorySwapMax", Number::Swap),
                            ("TasksMax", Number::Tasks),
                        ],
                    },
                ],
            })
        );
    }

    /// Verifies: REQ-BOOT-259. Technique: error guessing -- each field of
    /// the claim made into what no claim of the kind can say. Oracle:
    /// specification, docs/boot/testd.md: refused before anything is
    /// asked, the manager's reload among it.
    #[test]
    fn what_no_claim_of_the_kind_can_say_is_refused_before_the_reload() {
        for (fields, refused) in [
            (
                &["/run/systemd/generator"][..],
                "1 field(s) are no directory, drop-in and slice",
            ),
            (
                &[
                    "run/systemd/generator",
                    "a.conf",
                    "base.slice",
                    "MemoryMin=floor",
                ][..],
                "`run/systemd/generator` is no directory's absolute path",
            ),
            (
                &["/run/../etc", "a.conf", "base.slice", "MemoryMin=floor"][..],
                "`/run/../etc` is no directory's absolute path",
            ),
            (
                &["/run", "../a.conf", "base.slice", "MemoryMin=floor"][..],
                "`../a.conf` is no drop-in's name",
            ),
            (
                &["/run", ".conf", "base.slice", "MemoryMin=floor"][..],
                "`.conf` is no drop-in's name",
            ),
            (
                &["/run", "a.conf", "MemoryMin=floor"][..],
                "`MemoryMin=floor` is laid over no slice named before it",
            ),
            (
                &["/run", "a.conf", "base.service", "MemoryMin=floor"][..],
                "`base.service` is no slice's name",
            ),
            (
                &["/run", "a.conf", "base.slice", "Memory-Min=floor"][..],
                "`Memory-Min` is no property of a slice's",
            ),
            (
                &["/run", "a.conf", "base.slice", "MemoryMin=ceiling"][..],
                "`ceiling` is no number of the layers': floor, high, most, swap or tasks",
            ),
            (&["/run", "a.conf"][..], "no slice is named"),
            (
                &[
                    "/run",
                    "a.conf",
                    "base.slice",
                    "MemoryMin=floor",
                    "workload.slice",
                ][..],
                "workload.slice is named with nothing laid over it",
            ),
        ] {
            assert_eq!(asked_of(fields), Err(refused.to_owned()), "{fields:?}");
            assert_eq!(
                about(KIND, fields),
                Some(Answer::Failed(refused.to_owned())),
                "{fields:?}"
            );
        }
        assert_eq!(about("slice-units-hold", &FIELDS), None);
    }

    /// Verifies: REQ-BOOT-259. Technique: equivalence partitioning -- the
    /// generator's drop-ins loaded with the numbers worked out; either
    /// slice's drop-in not loaded; each of the five numbers alone another,
    /// systemd's `infinity` among them; the reload refused; the numbers
    /// not worked out; a slice not read. Oracle: systemd.generator(7) (a
    /// generator runs at every reload, its first directory
    /// `/run/systemd/generator`), and the numbers of
    /// `atomos_layer_memory::of`, the generator's.
    #[test]
    fn each_slice_is_held_to_the_drop_in_and_the_numbers_laid_again_at_the_reload() {
        let asked = asked_of(&FIELDS).expect("the claim");
        let memory = four();
        let judged_with = |changed: Option<(&str, &str, Option<u64>)>| {
            judged(&asked, Ok(()), Ok(memory), |slice, properties| {
                let mut read = laid_by_the_generator(&memory, slice, properties);
                match changed {
                    Some((on, "DropInPaths", _)) if on == slice => {
                        read.drop_ins.retain(|path| !path.starts_with("/run/"));
                    }
                    Some((on, property, Some(value))) if on == slice => {
                        let at = properties
                            .iter()
                            .position(|asked| *asked == property)
                            .expect("asked");
                        read.values[at] = value;
                    }
                    _ => {}
                }
                Ok(read)
            })
        };
        let laid = judged_with(None);
        assert!(laid.holds(), "{laid:?}");
        let Answer::Measured(said) = &laid else {
            panic!("{laid:?}");
        };
        assert!(
            said.starts_with(
                "after the reload base.slice loads \
                 /run/systemd/generator/base.slice.d/50-atomos-memory.conf, MemoryMin="
            ),
            "{said}"
        );
        assert!(
            said.ends_with(&format!(
                ": the numbers of a machine of {} bytes",
                4_u64 << 30
            )),
            "{said}"
        );
        for (changed, why) in [
            (
                ("base.slice", "DropInPaths", None),
                "nothing was laid over base.slice at the reload: it loads \
                 /etc/systemd/system/base.slice.d/10-atomos.conf"
                    .to_owned(),
            ),
            (
                ("workload.slice", "DropInPaths", None),
                "nothing was laid over workload.slice at the reload: it loads \
                 /etc/systemd/system/workload.slice.d/10-atomos.conf"
                    .to_owned(),
            ),
            (
                ("base.slice", "MemoryMin", Some(0)),
                format!(
                    "after the reload base.slice holds MemoryMin at 0, not {}, the base's \
                     floor of a machine of {} bytes",
                    memory.floor,
                    4_u64 << 30
                ),
            ),
            (
                ("workload.slice", "MemoryHigh", Some(u64::MAX)),
                format!(
                    "after the reload workload.slice holds MemoryHigh at infinity, not {}, \
                     the workload's throttle of a machine of {} bytes",
                    memory.high,
                    4_u64 << 30
                ),
            ),
            (
                ("workload.slice", "MemoryMax", Some(u64::MAX)),
                format!(
                    "after the reload workload.slice holds MemoryMax at infinity, not {}, the \
                     workload's bound of a machine of {} bytes",
                    memory.most,
                    4_u64 << 30
                ),
            ),
            (
                ("workload.slice", "MemorySwapMax", Some(u64::MAX)),
                format!(
                    "after the reload workload.slice holds MemorySwapMax at infinity, not {}, \
                     the workload's swap of a machine of {} bytes",
                    memory.swap,
                    4_u64 << 30
                ),
            ),
            (
                ("workload.slice", "TasksMax", Some(memory.tasks + 1)),
                format!(
                    "after the reload workload.slice holds TasksMax at {}, not {}, the \
                     workload's bound of tasks of a machine of {} bytes",
                    memory.tasks + 1,
                    memory.tasks,
                    4_u64 << 30
                ),
            ),
        ] {
            let answer = judged_with(Some(changed));
            assert!(!answer.holds(), "{changed:?}: {answer:?}");
            let Answer::Compared(compared) = &answer else {
                panic!("{changed:?}: {answer:?}");
            };
            assert_eq!(compared.why, why, "{changed:?}");
        }
        assert_eq!(
            judged(
                &asked,
                Err("the call was denied to its caller: Access denied".to_owned()),
                Ok(memory),
                |_, _| panic!("no slice is read after a refused reload"),
            ),
            Answer::Failed(
                "systemd did not reload its units: the call was denied to its caller: Access \
                 denied"
                    .to_owned()
            )
        );
        assert_eq!(
            judged(
                &asked,
                Ok(()),
                Err("/proc/meminfo says no MemTotal in kB".to_owned()),
                |_, _| panic!("no slice is read without the numbers"),
            ),
            Answer::Failed(
                "the numbers laid over the slices could not be worked out: /proc/meminfo says \
                 no MemTotal in kB"
                    .to_owned()
            )
        );
        assert_eq!(
            judged(&asked, Ok(()), Ok(memory), |slice, _| Err(format!(
                "Unit {slice} not loaded."
            ))),
            Answer::Failed(
                "base.slice could not be read of its manager after the reload: Unit base.slice \
                 not loaded."
                    .to_owned()
            )
        );
        assert_eq!(
            judged(&asked, Ok(()), Ok(memory), |_, _| Ok(Read {
                drop_ins: Vec::new(),
                values: Vec::new(),
            })),
            Answer::Failed("base.slice was read with 0 of its 1 properties".to_owned())
        );
    }

    /// Technique: example -- a property that bounds nothing. Oracle:
    /// systemctl(1), which shows `u64::MAX` as `infinity`.
    #[test]
    fn a_property_that_bounds_nothing_is_written_infinity() {
        assert_eq!(written(u64::MAX), "infinity");
        assert_eq!(written(682), "682");
    }

    /// Verifies: REQ-BOOT-259. Technique: equivalence partitioning -- an
    /// image of no other slices and a text of what the machine holds of its
    /// own, and the kernel's account without `MemTotal`. Oracle: the
    /// generator's own reading (`atomos_layers_generator`'s `lay`): the
    /// numbers of `atomos_layer_memory::of` for the `MemTotal` counted.
    #[test]
    fn the_numbers_are_worked_out_of_memtotal_and_the_image_as_the_generator_does() {
        let directory = tempfile::tempdir().expect("a directory");
        let root = directory.path();
        let meminfo = root.join("meminfo");
        std::fs::write(&meminfo, "MemTotal:        4194304 kB\nMemFree: 1 kB\n").expect("written");
        let units = atomos_layer_memory::under(root, atomos_layer_memory::UNITS);
        std::fs::create_dir_all(&units).expect("the image's units");
        let own = atomos_layer_memory::under(root, atomos_layer_memory::OWN_MEMORY_TEXT);
        std::fs::create_dir_all(own.parent().expect("a directory")).expect("made");
        std::fs::write(&own, "held 0\nabove 9223372036854775807 0\nbefore 0 0 0\n")
            .expect("written");
        let total = 4_u64 << 30;
        let held = atomos_layer_memory::own(root).expect("read").within(total);
        assert_eq!(
            worked_out(root, &meminfo),
            Ok(of(total, 0, held)),
            "the generator's numbers"
        );
        std::fs::write(&meminfo, "MemFree: 1 kB\n").expect("written");
        assert_eq!(
            worked_out(root, &meminfo),
            Err(format!("{} says no MemTotal in kB", meminfo.display()))
        );
        assert!(
            worked_out(root, Path::new("/nonexistent/meminfo"))
                .is_err_and(|why| why.starts_with("/nonexistent/meminfo: ")),
        );
    }
}
