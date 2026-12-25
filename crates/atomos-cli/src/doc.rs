// SPDX-License-Identifier: Apache-2.0

//! `atomos doc protection [-p <path>] [-m <name>]...`: each machine's
//! protection matrix, per network and flow class (Q-494, roadmap M5.69;
//! research network-isolation §7.5).
//!
//! The noun `doc` is the project's documentation generated from its
//! configuration (Q-318, R-69: `doc`, never `docs`); `protection` its one
//! verb so far, a part of the documentation shown in full, changing nothing
//! (the command-line standard's verb table). The project is scope, `-p`
//! (CLI-022), and so are its machines, `-m` (CLI-023), as for `atomos
//! coverage show`. It reads the configuration as every command does -- which
//! computes the matrix, and refuses a cell nothing accounts for -- binds it
//! on the sockets it names as a build with no settings file does, and
//! writes nothing: the steps on standard error, the matrix of each machine
//! on standard output, the command's answer.

use anyhow::Error;
use atomos_output::Output;

use crate::command_line::arguments::{DocProtectionArguments, Docs};
use crate::reading::{self, Reading};

/// `atomos doc <verb>`.
pub(crate) fn command(what: &Docs, output: &Output) -> Result<(), Error> {
    match what {
        Docs::Protection(arguments) => protection(arguments, output),
    }
}

/// `atomos doc protection`: the matrix of each machine named, or of every
/// machine of the project.
fn protection(arguments: &DocProtectionArguments, output: &Output) -> Result<(), Error> {
    let DocProtectionArguments { project, machines } = arguments;
    let reading::Located {
        places, reminders, ..
    } = reading::located(project.as_deref())?;
    let places = reading::chosen(places, machines)?;
    let mut answer = String::new();
    for place in &places {
        let route = output.route(format!(
            "Show the protection matrix of {}",
            place.file().display()
        ));
        let reading = Reading::on(&route);
        let (display, mut read) = reading::checked(place, &route, &reading)?;
        // Bound as a build with no settings file binds it, on the sockets
        // it names: the matrix of the image that build makes (Q-052).
        crate::build::bound_where_asked(&route, &display, &mut read, None)?;
        let claimed = reading::derived(&display, &read.config)?;
        route.plan();
        answer.push_str(&said(&display, &claimed.protection));
    }
    reading::remind(output, &reminders);
    atomos_output::answer(&answer);
    Ok(())
}

/// One machine's matrix as the command answers it: its file, then the
/// matrix.
fn said(display: &str, matrix: &atomos_config::protection::matrix::Matrix) -> String {
    if matrix.rows.is_empty() {
        format!("# {display}\n\nNo flow passes a network of this machine's.\n\n")
    } else {
        format!("# {display}\n\n{}\n", matrix.said())
    }
}

#[cfg(test)]
mod tests {
    use atomos_config::protection::Layer;
    use atomos_config::protection::matrix::{Cell, Class, Flow, Matrix, Row};

    use super::said;

    #[test]
    fn a_machine_s_matrix_is_answered_under_its_file_and_one_without_flows_says_so() {
        // Technique: equivalence partitioning over a machine's matrix: no
        // row, a row. Oracle: research network-isolation §7.5 (the matrix
        // per machine) and the answer's documented form.
        let empty = Matrix { rows: Vec::new() };
        assert_eq!(
            said("desk.atomos.yaml", &empty),
            "# desk.atomos.yaml\n\nNo flow passes a network of this machine's.\n\n"
        );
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
        let answered = said("gw.atomos.yaml", &one);
        assert!(
            answered.starts_with("# gw.atomos.yaml\n\nFlow"),
            "{answered}"
        );
        assert!(answered.contains("C12 lan: its announcers"), "{answered}");
        assert!(answered.contains("run M5.74"), "{answered}");
    }
}
