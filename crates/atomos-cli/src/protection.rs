// SPDX-License-Identifier: Apache-2.0

//! `atomos protection show [-p <path>] [-m <name>]...`: each machine's
//! protection matrix, per network and flow class (Q-494, roadmap M5.69;
//! research network-isolation §7.5).
//!
//! `protection` is the noun of the matrix, and `show` the standard's verb
//! for one thing in full that changes nothing (CLI-001, CLI-010), as
//! `atomos coverage show` stands beside it. The project is scope, `-p`
//! (CLI-022), and so are its machines, `-m` (CLI-023). It reads the
//! configuration as every command does, binds it by the one binding
//! `validate` and a build given no `--keys` or settings file make
//! ([`crate::claiming::bound`]) -- which computes the matrix, and refuses a
//! cell nothing accounts for -- and writes nothing: the steps on standard
//! error, the matrix of each machine on standard output, the command's
//! answer.

use anyhow::Error;
use atomos_output::{Output, Summary};

use crate::command_line::arguments::{ProtectionShowArguments, Protections};
use crate::reading::{self, Reading};

/// `atomos protection <verb>`.
pub(crate) fn command(what: &Protections, output: &Output) -> Result<(), Error> {
    match what {
        Protections::Show(arguments) => show(arguments, output),
    }
}

/// `atomos protection show`: the matrix of each machine named, or of every
/// machine of the project.
fn show(arguments: &ProtectionShowArguments, output: &Output) -> Result<(), Error> {
    let ProtectionShowArguments { project, machines } = arguments;
    let reading::Located {
        places, reminders, ..
    } = reading::located(project.project.as_deref())?;
    let places = reading::chosen(places, machines)?;
    let mut answer = Vec::new();
    for place in &places {
        let route = output.route(format!(
            "Show the protection matrix of {}",
            place.file().display()
        ));
        let reading = Reading::on(&route);
        let (display, mut read) = reading::checked(place, &route, &reading)?;
        // Bound as `validate` binds it, by the build's one function: the
        // matrix of the image a build given no `--keys` or settings file
        // makes (Q-052), read off the claims `validate` lists.
        let (claimed, ()) = crate::claiming::bound(
            &display,
            &mut read,
            &crate::claiming::Binding::beside(place, None),
            |_| Ok(()),
        )?;
        route.plan();
        answer.push(shown(&display, &claimed.protection));
    }
    reading::remind(output, &reminders);
    for summary in &answer {
        output.summary(summary);
    }
    Ok(())
}

/// One machine's matrix as the command answers it, under its file: a table
/// of the layers of a flow, each named in words, a flow on a line of its own
/// above its cells in their short form; then each flow's cells said in full,
/// a section a flow.
fn shown(display: &str, matrix: &atomos_config::protection::matrix::Matrix) -> Summary {
    use atomos_config::protection::Layer;
    let mut summary = Summary::new(format!("Protection matrix of {display}"));
    if matrix.rows.is_empty() {
        summary.line("No flow passes a network of this machine's.");
        return summary;
    }
    let mut table = summary.table(Layer::FLOW.map(Layer::named));
    for row in &matrix.rows {
        table.line(row.flow.to_string());
        table.row(Layer::FLOW.map(|layer| {
            row.cells
                .iter()
                .find(|(of, _)| *of == layer)
                .map_or_else(|| "-".to_owned(), |(_, cell)| cell.short())
        }));
    }
    for row in &matrix.rows {
        summary.section(format!("{} ({})", row.flow, row.flow.class.named()));
        for (layer, cell) in &row.cells {
            summary.row([layer.named().to_owned(), cell.said()]);
        }
    }
    summary
}

/// The protection matrix in a summary, the build report's view of it: for
/// each layer of a flow, what its cells are -- held by a claim, known at
/// run time, not built yet and by which rows, absent by design or another
/// machine's, and each gap with the finding that opens it. The cells
/// themselves are `atomos protection show`'s.
pub(crate) fn summed(
    matrix: &atomos_config::protection::matrix::Matrix,
    summary: &mut atomos_output::Summary,
) {
    use atomos_config::protection::matrix::Cell;
    if matrix.rows.is_empty() {
        return;
    }
    summary.section("Protection");
    for layer in atomos_config::protection::Layer::FLOW {
        let cells: Vec<&Cell> = matrix
            .rows
            .iter()
            .flat_map(|row| &row.cells)
            .filter(|(of, _)| *of == layer)
            .map(|(_, cell)| cell)
            .collect();
        if cells.is_empty() {
            continue;
        }
        let count = |kind: fn(&Cell) -> bool| cells.iter().filter(|cell| kind(cell)).count();
        let rows = |kind: fn(&Cell) -> Option<&'static str>| {
            let rows: std::collections::BTreeSet<&str> =
                cells.iter().filter_map(|cell| kind(cell)).collect();
            rows.into_iter().collect::<Vec<_>>().join(", ")
        };
        let mut said = Vec::new();
        let held = count(|cell| matches!(cell, Cell::Present { .. }));
        if held > 0 {
            said.push(format!("{held} held"));
        }
        let later = count(|cell| matches!(cell, Cell::AtRunTime(_)));
        if later > 0 {
            let row = rows(|cell| match cell {
                Cell::AtRunTime(row) => Some(row),
                _ => None,
            });
            said.push(format!("{later} at run time ({row})"));
        }
        let unbuilt = count(|cell| matches!(cell, Cell::NotBuilt(_)));
        if unbuilt > 0 {
            let row = rows(|cell| match cell {
                Cell::NotBuilt(row) => Some(row),
                _ => None,
            });
            said.push(format!("{unbuilt} not built ({row})"));
        }
        let elsewhere = count(|cell| matches!(cell, Cell::AbsentByDesign(_) | Cell::HeldBy(_)));
        if elsewhere > 0 {
            said.push(format!("{elsewhere} by design or another machine's"));
        }
        let gaps: std::collections::BTreeSet<&str> = cells
            .iter()
            .filter_map(|cell| match cell {
                Cell::Gap(weakening) => Some(weakening.entry.id),
                _ => None,
            })
            .collect();
        let opened = count(|cell| matches!(cell, Cell::Gap(_)));
        if opened > 0 {
            said.push(format!(
                "{opened} {} ({})",
                if opened == 1 { "gap" } else { "gaps" },
                gaps.into_iter().collect::<Vec<_>>().join(", ")
            ));
        }
        summary.row([layer.named(), &said.join(", ")]);
    }
    // Counted here; each cell, with its claim or why, is the command's.
    summary.row(["Each cell", "atomos protection show"]);
}

#[cfg(test)]
mod tests {
    use atomos_config::protection::Layer;
    use atomos_config::protection::matrix::{Cell, Class, Flow, Matrix, Row};

    use super::shown;

    #[test]
    fn a_machine_s_matrix_is_answered_under_its_file_and_one_without_flows_says_so() {
        // Technique: equivalence partitioning over a machine's matrix: no
        // row, a row. Oracle: research network-isolation §7.5 (the matrix
        // per machine) and the answer's documented form.
        use atomos_output::Summary;
        let empty = Matrix { rows: Vec::new() };
        let mut nothing = Summary::new("Protection matrix of desk.atomos.yaml");
        nothing.line("No flow passes a network of this machine's.");
        assert_eq!(shown("desk.atomos.yaml", &empty), nothing);
        let one = Matrix {
            rows: vec![Row {
                flow: Flow {
                    class: Class::Discovery,
                    network: "lan".to_owned(),
                    toward: "its announcers".to_owned(),
                },
                cells: vec![(Layer::Isolation, Cell::AtRunTime("M5.74"))],
            }],
        };
        // Every layer of a flow a column, named in words; the flow on a
        // line of its own above its cells; a cell the flow's class does not
        // ask for a dash; then the flow's cells in full.
        let mut expected = Summary::new("Protection matrix of gw.atomos.yaml");
        expected
            .table([
                "Admission",
                "Isolation",
                "Firewall",
                "Threat lists",
                "Ingress program",
                "Intrusion detection",
                "Decoys",
                "Rate limits",
                "Destination host",
            ])
            .line("C12 lan: its announcers")
            .row([
                "-".to_owned(),
                Cell::AtRunTime("M5.74").short(),
                "-".to_owned(),
                "-".to_owned(),
                "-".to_owned(),
                "-".to_owned(),
                "-".to_owned(),
                "-".to_owned(),
                "-".to_owned(),
            ]);
        expected
            .section("C12 lan: its announcers (discovery, mDNS and SSDP)")
            .row(["Isolation".to_owned(), Cell::AtRunTime("M5.74").said()]);
        assert_eq!(shown("gw.atomos.yaml", &one), expected);
    }

    #[test]
    fn the_build_report_counts_each_layer_s_cells_by_kind_and_names_each_gap_s_finding() {
        // Technique: equivalence partitioning over the kinds of cell, a gap
        // once and twice, a layer no flow asks of, and a machine with no
        // flow. Oracle: research network-isolation §7.5, the build report
        // prints the matrix per machine, folded by layer.
        use atomos_config::protection::matrix::Weakening;
        use atomos_output::Summary;
        let gap = || {
            Cell::Gap(Weakening {
                entry: &atomos_config::warnings::CLIENTS_NOT_ISOLATED,
                subject: Some("lan".to_owned()),
            })
        };
        let row = |class, cells| Row {
            flow: Flow {
                class,
                network: "lan".to_owned(),
                toward: "its other clients".to_owned(),
            },
            cells,
        };
        let matrix = Matrix {
            rows: vec![
                row(
                    Class::ClientToClient,
                    vec![
                        (Layer::Isolation, gap()),
                        (Layer::Firewall, gap()),
                        (
                            Layer::Ingress,
                            Cell::Present {
                                mechanism: "the program",
                                claim: atomos_config::expectations::subjects::Id::of(
                                    "ingress:attached/lan",
                                ),
                            },
                        ),
                        (Layer::Ids, Cell::NotBuilt("M5.58")),
                    ],
                ),
                row(
                    Class::Discovery,
                    vec![
                        (Layer::Isolation, Cell::AtRunTime("M5.74")),
                        (Layer::Firewall, gap()),
                        (Layer::RateLimit, Cell::AbsentByDesign("why")),
                        (Layer::Host, Cell::HeldBy("its provider".to_owned())),
                    ],
                ),
            ],
        };
        let mut said = Summary::new("Configuration valid");
        super::summed(&matrix, &mut said);
        let mut expected = Summary::new("Configuration valid");
        expected.section("Protection");
        expected.row([
            "Isolation",
            "1 at run time (M5.74), 1 gap (clients-not-isolated)",
        ]);
        expected.row(["Firewall", "2 gaps (clients-not-isolated)"]);
        expected.row(["Ingress program", "1 held"]);
        expected.row(["Intrusion detection", "1 not built (M5.58)"]);
        expected.row(["Rate limits", "1 by design or another machine's"]);
        expected.row(["Destination host", "1 by design or another machine's"]);
        // The counts name the command that shows each cell.
        expected.row(["Each cell", "atomos protection show"]);
        assert_eq!(said, expected);
        let mut none = Summary::new("Configuration valid");
        super::summed(&Matrix { rows: Vec::new() }, &mut none);
        assert_eq!(none, Summary::new("Configuration valid"));
    }
}
