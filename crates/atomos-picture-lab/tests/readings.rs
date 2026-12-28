// SPDX-License-Identifier: Apache-2.0

//! A run's readings held to the corpus and the engines: each as its row
//! says, the run's facts, the tasks' words, and each kind of wrong row --
//! bytes that are not the picture's first -- refused at its table and line.

mod common;

use atomos_pdf_lab::manifest::Digest;
use atomos_picture_lab::engines::Refused;
use atomos_picture_lab::readings::{Intent, LEAST_RUNS, Output, Readings, Scale, Table, Task, Why};

use common::{PHOTO, RELEASES, SUITE, engines, manifest, reading, runs};

/// The derived pictures of the tests: a crop of the photo, and a file
/// encoded from the crop.
fn derived() -> String {
    format!(
        "derived/crop.png\t{}\t5\tphotos/big.jpg\ta 2 by 2 crop\n\
         derived/crop-q85.jpg\t{}\t6\tderived/crop.png\tlibjpeg-turbo 3.2.0, quality 85\n\
         derived/icon.png\t{}\t4\t-\tdrawn by the run, 2 by 2\n",
        Digest::of(b"crop!"),
        Digest::of(b"crop85"),
        Digest::of(b"icon"),
    )
}

/// Verifies: REQ-FORMAT-266. Technique: partition. Oracle: specification.
/// The tasks, the outputs and the pictures partitioned; the readings'
/// definition (the module's documentation) gives each
/// reading as its row says, of a corpus file or a derived picture; a
/// derived picture made from either; the run's facts from its comment
/// lines.
#[test]
fn every_reading_reads_as_its_row_says() {
    let cpu = runs(1_000, 10, 15);
    let text = format!(
        "# run:\tmachine\tStandard_D16as_v6, AMD EPYC 9V74\n\
         # run:\tload\t0.12\n\
         {}{}\
         zune-jpeg\t0.5.17\tencode-q85\tfile\tderived/crop.png\t{}\t2\t2\t1\t{cpu}\t{cpu}\t-\t6\t88.5\t0.71\n\
         {RELEASES}",
        reading(
            ("zune-jpeg", "0.5.17"),
            ("decode", "rgb8", "photos/big.jpg"),
            1,
            &cpu,
            "48000000"
        ),
        reading(
            ("libjpeg-turbo", "3.2.0"),
            ("decode-eighth", "yuv", "photos/big.jpg"),
            8,
            &cpu,
            "-"
        ),
        Digest::of(b"crop!"),
    );
    let read = Readings::read(&text, &derived(), &manifest(), &engines()).expect("the readings");
    assert_eq!(
        read.fact("machine"),
        Some("Standard_D16as_v6, AMD EPYC 9V74")
    );
    assert_eq!(read.fact("load"), Some("0.12"));
    assert_eq!(read.fact("date"), None);
    assert_eq!(read.fact("release jpegli"), Some("2".repeat(64).as_str()));
    let manifest = manifest();
    assert!(read.holds("photos/big.jpg", &manifest));
    assert!(read.holds("derived/icon.png", &manifest));
    assert!(!read.holds("derived/none.png", &manifest));
    let readings = read.readings();
    assert_eq!(readings.len(), 3);
    let first = &readings[0];
    assert_eq!(
        (first.engine.as_str(), first.task.clone(), first.output),
        ("zune-jpeg", Task::Decode(Scale::Whole), Output::Rgb8)
    );
    assert_eq!(first.digest, Digest::of(PHOTO));
    assert_eq!((first.width, first.height, first.threads), (4000, 3000, 1));
    assert_eq!(first.cpu.len(), 15);
    assert_eq!(first.cpu[14], 1_140);
    assert_eq!(first.wall, first.cpu);
    assert_eq!(first.peak, Some(48_000_000));
    assert_eq!(first.size, 36_000_000);
    assert_eq!(first.ssimulacra2, None);
    assert_eq!(readings[1].task, Task::Decode(Scale::Eighth));
    assert_eq!(readings[1].peak, None);
    assert_eq!(readings[2].task, Task::Encode("q85".to_owned()));
    assert_eq!(readings[2].ssimulacra2, Some(88.5));
    assert_eq!(readings[2].butteraugli, Some(0.71));
    let crop = read
        .derived("derived/crop-q85.jpg")
        .expect("the encoded crop");
    assert_eq!(crop.from.as_deref(), Some("derived/crop.png"));
    let icon = read.derived("derived/icon.png").expect("the drawn icon");
    assert_eq!(icon.from, None);
    assert_eq!(crop.size, 6);
    assert!(read.derived("derived/none.png").is_none());
}

/// Verifies: REQ-FORMAT-266. Technique: partition. Oracle: relation.
/// The tasks' words partitioned: every task written reads back as itself;
/// each wrong word reads as none.
#[test]
fn every_task_written_reads_back() {
    let mut tasks = vec![
        Task::Decode(Scale::Whole),
        Task::Decode(Scale::Half),
        Task::Decode(Scale::Quarter),
        Task::Decode(Scale::Eighth),
        Task::Encode("q85.optimize".to_owned()),
        Task::Encode("z1".to_owned()),
    ];
    for intent in Intent::ALL {
        for depth in [8, 16] {
            tasks.push(Task::Transform {
                depth,
                intent,
                source: "p3".to_owned(),
            });
        }
    }
    for task in tasks {
        assert_eq!(Task::read(&task.to_string()), Some(task.clone()), "{task}");
    }
    assert_eq!(
        Task::Transform {
            depth: 16,
            intent: Intent::Relative,
            source: "adobergb".to_owned()
        }
        .to_string(),
        "transform-16-relative-adobergb"
    );
    for wrong in [
        "",
        "decode-twelfth",
        "encode-",
        "encode-Q85",
        "encode-q 85",
        "transform-12-relative-p3",
        "transform-8-vivid-p3",
        "transform-8-relative-",
        "transform-8-relative",
        "transform-8-relative-display-p3",
        "resize",
    ] {
        assert_eq!(Task::read(wrong), None, "{wrong:?}");
    }
    for output in Output::ALL {
        assert_eq!(Output::named(output.word()), Some(output));
    }
    assert_eq!(Output::named("rgb"), None);
}

/// Wrong readings of the photo's good row `good`, of processor times
/// `cpu`, and why each is refused: its engine, its picture and its words.
fn wrong_names(good: &str, cpu: &str) -> Vec<(String, Why)> {
    let decode = |engine: (&str, &str), picture: &str, cpu: &str| {
        reading(engine, ("decode", "rgb8", picture), 1, cpu, "-")
    };
    let other = Digest::of(b"another photo");
    vec![
        (
            good.replace(&Digest::of(PHOTO).to_string(), &other.to_string()),
            Why::Differs {
                picture: "photos/big.jpg".to_owned(),
                measured: other,
                pinned: Digest::of(PHOTO),
            },
        ),
        (
            decode(("zune-jpeg", "0.5.18"), "photos/big.jpg", cpu),
            Why::Engine(Refused::Version {
                engine: "zune-jpeg".to_owned(),
                reported: "0.5.18".to_owned(),
                pinned: "0.5.17".to_owned(),
            }),
        ),
        (
            decode(("mozjpeg", "4.1.5"), "photos/big.jpg", cpu),
            Why::Engine(Refused::Unknown("mozjpeg".to_owned())),
        ),
        (
            good.replace("photos/big.jpg", "photos/none.jpg"),
            Why::Picture("photos/none.jpg".to_owned()),
        ),
        (
            good.replace("\tdecode\t", "\tresize\t"),
            Why::Task("resize".to_owned()),
        ),
        (
            good.replace("\trgb8\t", "\trgb\t"),
            Why::Output("rgb".to_owned()),
        ),
        (
            decode(
                ("zune-jpeg", "0.5.17"),
                "photos/big.jpg",
                &runs(1_000, 10, 14),
            ),
            Why::Runs(LEAST_RUNS - 1),
        ),
        (
            good.replacen(&format!("\t{cpu}\t"), &format!("\t{cpu},2000\t"), 1),
            Why::Counts { cpu: 16, wall: 15 },
        ),
    ]
}

/// Wrong readings of the photo's good row `good`, and why each is
/// refused: a task and an output that do not go together, a distance
/// below nought.
fn wrong_pairs(good: &str) -> Vec<(String, Why)> {
    vec![
        (
            good.replace("\trgb8\t", "\tfile\t"),
            Why::Pair {
                task: "decode".to_owned(),
                output: "file",
            },
        ),
        (
            good.replace("\tdecode\trgb8\t", "\tencode-q85\trgb8\t"),
            Why::Pair {
                task: "encode-q85".to_owned(),
                output: "rgb8",
            },
        ),
        (
            good.replace("\tdecode\trgb8\t", "\ttransform-16-relative-p3\trgb8\t"),
            Why::Pair {
                task: "transform-16-relative-p3".to_owned(),
                output: "rgb8",
            },
        ),
        (
            good.replace("\tdecode\trgb8\t", "\tencode-q85\tfile\t")
                .replace("\t-\t-\n", "\t90\t-1\n"),
            Why::Number {
                column: "butteraugli",
                written: "-1".to_owned(),
                kind: "distance of nought or more",
            },
        ),
    ]
}

/// Wrong readings of the photo's good row `good`, and why each is
/// refused: its figures.
fn wrong_figures(good: &str) -> Vec<(String, Why)> {
    vec![
        (
            good.replace("\t4000\t", "\t4k\t"),
            Why::Number {
                column: "width",
                written: "4k".to_owned(),
                kind: "count above nought",
            },
        ),
        (
            good.replace("\t3000\t", "\t0\t"),
            Why::Number {
                column: "height",
                written: "0".to_owned(),
                kind: "count above nought",
            },
        ),
        (
            good.replace("\t3000\t1\t", "\t3000\t+1\t"),
            Why::Number {
                column: "threads",
                written: "+1".to_owned(),
                kind: "count above nought",
            },
        ),
        (
            good.replace("\t36000000\t", "\t0\t"),
            Why::Number {
                column: "size",
                written: "0".to_owned(),
                kind: "size in bytes above nought",
            },
        ),
        (
            good.replace("\t-\t36000000\t", "\t+5\t36000000\t"),
            Why::Number {
                column: "peak_bytes",
                written: "+5".to_owned(),
                kind: "count",
            },
        ),
        (
            good.replacen("1000,", "1000.5,", 1),
            Why::Number {
                column: "cpu_ns",
                written: "1000.5".to_owned(),
                kind: "count",
            },
        ),
        (
            good.replace("\t-\t-\n", "\tNaN\t-\n"),
            Why::Number {
                column: "ssimulacra2",
                written: "NaN".to_owned(),
                kind: "finite number",
            },
        ),
        (good.replace("\t-\t-\n", "\t90\t-\n"), Why::Score),
        (
            good.replace(&Digest::of(PHOTO).to_string(), "PHOTO"),
            Why::Digest("PHOTO".to_owned()),
        ),
    ]
}

/// Verifies: REQ-FORMAT-266. Technique: fault-injection. Oracle: specification.
/// A wrong row of each kind. The brief's rule and the readings'
/// definition: a reading whose measured bytes have another digest than
/// the corpus file's is refused, naming both digests; so is a reading of
/// an engine not pinned or of another version, of a picture not pinned,
/// of too few runs or unequal counts, of a number that does not read, a
/// side or a number of threads of nought, a size of nought, or a score on
/// no encoder's file, each at its line.
#[test]
fn a_wrong_reading_is_refused_at_its_line() {
    let cpu = runs(1_000, 10, 15);
    let decode = |engine: (&str, &str), picture: &str, cpu: &str| {
        reading(engine, ("decode", "rgb8", picture), 1, cpu, "-")
    };
    let good = decode(("zune-jpeg", "0.5.17"), "photos/big.jpg", &cpu);
    let cases = [
        wrong_names(&good, &cpu),
        wrong_figures(&good),
        wrong_pairs(&good),
    ]
    .concat();
    for (row, why) in cases {
        let text = format!(
            "{}{row}{RELEASES}",
            decode(("jpegli", "0.12.0"), "suite/basn0g01.png", &cpu)
        );
        let refused =
            Readings::read(&text, "", &manifest(), &engines()).expect_err(&format!("{row:?}"));
        assert_eq!(
            (refused.table, refused.line, &refused.why),
            (Table::Readings, 2, &why),
            "{row:?}"
        );
        let said = atomos_error::said(&refused);
        assert!(said.starts_with("readings.tsv, line 2: "), "{said}");
    }
    // The good row reads, and the suite file's reading beside it.
    let text = format!(
        "{good}{}{RELEASES}",
        decode(("jpegli", "0.12.0"), "suite/basn0g01.png", &cpu)
    );
    let read = Readings::read(&text, "", &manifest(), &engines()).expect("the readings");
    assert_eq!(read.readings()[1].digest, Digest::of(SUITE));
}

/// Verifies: REQ-FORMAT-265, REQ-FORMAT-266. Technique: decision-table. Oracle: specification.
/// The rules over the run's facts: a fact line not of its form is
/// refused; a reading of an engine whose release
/// the run does not name, or names with another digest than the pinned
/// one, is refused; a fact said twice is refused at its second line; a
/// second reading of one engine, task, output, picture and number of
/// threads is refused at its line.
#[test]
fn the_run_s_facts_and_each_reading_are_said_once() {
    let cpu = runs(1_000, 10, 15);
    let good = reading(
        ("zune-jpeg", "0.5.17"),
        ("decode", "rgb8", "photos/big.jpg"),
        1,
        &cpu,
        "-",
    );
    let pinned = Digest::read(&"3".repeat(64)).expect("a digest");
    let unnamed = Readings::read(&good, "", &manifest(), &engines()).expect_err("unnamed");
    assert_eq!(
        (unnamed.line, unnamed.why),
        (
            1,
            Why::Release {
                engine: "zune-jpeg".to_owned(),
                named: None,
                pinned,
            }
        )
    );
    let other = format!("{good}# run:\trelease zune-jpeg\t{}\n", "4".repeat(64));
    let refused = Readings::read(&other, "", &manifest(), &engines()).expect_err("another");
    assert_eq!(
        refused.why,
        Why::Release {
            engine: "zune-jpeg".to_owned(),
            named: Some("4".repeat(64)),
            pinned,
        }
    );
    for (line, malformed) in [
        (4, "# run:\tmachine\n"),
        (4, "# run: machine\tx\n"),
        (4, "# run:\t\tx\n"),
    ] {
        let text = format!("{RELEASES}{malformed}{good}");
        let refused = Readings::read(&text, "", &manifest(), &engines()).expect_err(malformed);
        // The line by its number, never its text.
        let said = atomos_error::said(&refused);
        assert!(!said.contains("machine"), "{said}");
        assert_eq!((refused.line, refused.why), (line, Why::FactForm));
    }
    let twice = format!("{RELEASES}# run:\tload\t1\n# run:\tload\t2\n{good}");
    let refused = Readings::read(&twice, "", &manifest(), &engines()).expect_err("twice");
    assert_eq!(
        (refused.line, refused.why),
        (5, Why::Fact("load".to_owned()))
    );
    let again = format!("{good}{good}{RELEASES}");
    let refused = Readings::read(&again, "", &manifest(), &engines()).expect_err("again");
    assert_eq!(
        (refused.line, refused.why),
        (
            2,
            Why::Again("zune-jpeg decode rgb8 of photos/big.jpg on 1 threads".to_owned())
        )
    );
    // Another number of threads is another reading.
    let eight = reading(
        ("zune-jpeg", "0.5.17"),
        ("decode", "rgb8", "photos/big.jpg"),
        8,
        &cpu,
        "-",
    );
    let read = Readings::read(
        &format!("{good}{eight}{RELEASES}"),
        "",
        &manifest(),
        &engines(),
    )
    .expect("two readings");
    assert_eq!(read.readings().len(), 2);
}

/// Verifies: REQ-FORMAT-266. Technique: fault-injection. Oracle: specification.
/// The derived pictures' definition: a name not `derived/<name>`,
/// a picture given twice, one made from a picture that is neither a corpus
/// file nor derived before it, a digest that is none and a size of
/// nought, each refused at its line.
#[test]
fn a_wrong_derived_picture_is_refused_at_its_line() {
    let digest = Digest::of(b"x");
    let cases = [
        (
            format!("crop.png\t{digest}\t1\tphotos/big.jpg\tx\n"),
            1,
            Why::Name("crop.png".to_owned()),
        ),
        (
            format!(
                "{}derived/crop.png\t{digest}\t1\tphotos/big.jpg\tx\n",
                derived()
            ),
            4,
            Why::Twice("derived/crop.png".to_owned()),
        ),
        (
            format!(
                "derived/a.png\t{digest}\t1\tderived/b.png\tx\nderived/b.png\t{digest}\t1\tphotos/big.jpg\tx\n"
            ),
            1,
            Why::Origin {
                picture: "derived/a.png".to_owned(),
                from: "derived/b.png".to_owned(),
            },
        ),
        (
            "derived/a.png\tabc\t1\tphotos/big.jpg\tx\n".to_owned(),
            1,
            Why::Digest("abc".to_owned()),
        ),
        (
            "derived/a.png\tabc\n".to_owned(),
            1,
            Why::Form(atomos_tsv::Misfit::Missing("size")),
        ),
        (
            format!("derived/a.png\t{digest}\t0\tphotos/big.jpg\tx\n"),
            1,
            Why::Number {
                column: "size",
                written: "0".to_owned(),
                kind: "size in bytes above nought",
            },
        ),
    ];
    for (text, line, why) in cases {
        let refused =
            Readings::read("", &text, &manifest(), &engines()).expect_err(&format!("{text:?}"));
        assert_eq!(
            (refused.table, refused.line, &refused.why),
            (Table::Derived, line, &why),
            "{text:?}"
        );
        let said = atomos_error::said(&refused);
        assert!(
            said.starts_with(&format!("derived.tsv, line {line}: ")),
            "{said}"
        );
    }
}

/// Verifies: REQ-FORMAT-266. Technique: fault-injection. Oracle: specification.
/// The run's facts' definition: a release fact of an engine engines.tsv
/// does not pin is refused at its line, as no reading could be held to it.
#[test]
fn a_release_of_an_engine_not_pinned_is_refused() {
    let text = format!("{RELEASES}# run:\trelease libjpeg\t{}\n", "5".repeat(64));
    let refused = Readings::read(&text, "", &manifest(), &engines()).expect_err("not pinned");
    assert_eq!(
        (refused.line, refused.why),
        (4, Why::Unpinned("libjpeg".to_owned()))
    );
}
