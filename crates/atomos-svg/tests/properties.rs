// SPDX-License-Identifier: Apache-2.0

//! The reader and the conversion held to invariants over generated paths:
//! commands written back as text in any of the grammar's manners read as
//! themselves; one path written in absolute and in relative coordinates
//! converts into one geometry; an arc drawn from an ellipse converts into
//! curves on that ellipse; and any text at all is read or refused within
//! its budget, never a panic.

use std::f64::consts::{PI, TAU};

use atomos_budget::{Budget, Limits, Resource};
use atomos_geometry::{PathEl, Point};
use atomos_svg::{Command, Coordinates, Error, Pair, Parameters, read};
use atomos_testkit::floats;
use proptest::prelude::*;

/// Any finite double, or one of the eighths within half a thousand.
fn number() -> impl Strategy<Value = f64> {
    prop_oneof![
        any::<f64>().prop_filter("finite", |value| value.is_finite()),
        (-4096_i32..=4096).prop_map(|eighths| f64::from(eighths) / 8.0),
    ]
}

/// A coordinate pair of [`number`]s.
fn pair() -> impl Strategy<Value = Pair> {
    (number(), number()).prop_map(|(x, y)| Pair { x, y })
}

/// Any of the ten commands, its numbers [`number`]s.
fn parameters() -> impl Strategy<Value = Parameters> {
    prop_oneof![
        pair().prop_map(|to| Parameters::Move { to }),
        Just(Parameters::Close),
        pair().prop_map(|to| Parameters::Line { to }),
        number().prop_map(|x| Parameters::Horizontal { x }),
        number().prop_map(|y| Parameters::Vertical { y }),
        (pair(), pair(), pair()).prop_map(|(first, second, to)| Parameters::Cubic {
            first,
            second,
            to
        }),
        (pair(), pair()).prop_map(|(second, to)| Parameters::SmoothCubic { second, to }),
        (pair(), pair()).prop_map(|(control, to)| Parameters::Quadratic { control, to }),
        pair().prop_map(|to| Parameters::SmoothQuadratic { to }),
        (pair(), number(), any::<bool>(), any::<bool>(), pair()).prop_map(
            |(radii, rotation, large_arc, sweep, to)| Parameters::Arc {
                radii,
                rotation,
                large_arc,
                sweep,
                to,
            }
        ),
    ]
}

/// How a command is written, of the grammar's choices.
#[derive(Debug, Clone, Copy)]
struct Manner {
    /// Its letter left out where the command before is one it repeats.
    implied: bool,
    /// A space before its letter and after it.
    spaced: bool,
    /// What stands between two of its numbers: a space, a comma, a comma
    /// between spaces, or nothing where the grammar lets the next number
    /// end the one before.
    separator: u8,
    /// How its numbers are written.
    numeral: Numeral,
}

/// How a number is written, of the forms that read back as it.
#[derive(Debug, Clone, Copy)]
enum Numeral {
    /// Without an exponent.
    Plain,
    /// With an exponent.
    Exponent,
    /// Without an exponent, a nought before its point left out.
    BarePoint,
}

/// Any [`Manner`].
fn manner() -> impl Strategy<Value = Manner> {
    let numeral = prop_oneof![
        Just(Numeral::Plain),
        Just(Numeral::Exponent),
        Just(Numeral::BarePoint),
    ];
    (any::<bool>(), any::<bool>(), 0_u8..4, numeral).prop_map(
        |(implied, spaced, separator, numeral)| Manner {
            implied,
            spaced,
            separator,
            numeral,
        },
    )
}

/// A command as the generator writes it.
type Written = (Parameters, Coordinates, Manner);

/// Commands a path may hold: a moveto first, then any.
fn commands() -> impl Strategy<Value = Vec<Written>> {
    let coordinates = || prop_oneof![Just(Coordinates::Absolute), Just(Coordinates::Relative)];
    (
        pair(),
        coordinates(),
        manner(),
        prop::collection::vec((parameters(), coordinates(), manner()), 0..24),
    )
        .prop_map(|(to, coordinates, manner, rest)| {
            let mut all = vec![(Parameters::Move { to }, coordinates, manner)];
            all.extend(rest);
            all
        })
}

/// `number` written in `manner`: the shortest text that reads back as it,
/// with an exponent or without, its nought before a point left out where
/// the manner says so.
fn numeral(number: f64, manner: Manner) -> String {
    let text = match manner.numeral {
        Numeral::Exponent => return format!("{number:e}"),
        Numeral::Plain | Numeral::BarePoint => format!("{number}"),
    };
    if matches!(manner.numeral, Numeral::BarePoint) {
        if let Some(rest) = text.strip_prefix("0.") {
            return format!(".{rest}");
        }
        if let Some(rest) = text.strip_prefix("-0.") {
            return format!("-.{rest}");
        }
    }
    text
}

/// What is written between the token `previous` and the number `next`
/// in `manner`: nothing only where `next`'s sign or point ends `previous`.
fn between(previous: &str, next: &str, manner: Manner) -> &'static str {
    let joins =
        next.starts_with(['-', '+']) || (next.starts_with('.') && previous.contains(['.', 'e']));
    match manner.separator {
        0 => " ",
        1 => ",",
        2 => " , ",
        _ if joins => "",
        _ => " ",
    }
}

/// The tokens of `parameters`: each number as [`numeral`] writes it, a
/// flag as `0` or `1`, and whether the token is a flag.
fn tokens(parameters: Parameters, manner: Manner) -> Vec<(String, bool)> {
    let flags = matches!(parameters, Parameters::Arc { .. });
    parameters
        .numbers()
        .enumerate()
        .map(|(place, number)| {
            if flags && (place == 3 || place == 4) {
                (if number == 0.0 { "0" } else { "1" }.to_owned(), true)
            } else {
                (numeral(number, manner), false)
            }
        })
        .collect()
}

/// Whether a command of `next` may repeat `before` by numbers alone.
fn repeats(before: Parameters, next: Parameters) -> bool {
    match before {
        Parameters::Close => false,
        Parameters::Move { .. } => matches!(next, Parameters::Line { .. }),
        _ => before.letter() == next.letter(),
    }
}

/// `commands` written as path data, each in its manner, and the commands
/// the text says: each at the byte its letter, or where implied its first
/// number, is written at.
fn written_back(commands: &[Written]) -> (String, Vec<Command>) {
    let mut text = String::new();
    let mut said = Vec::new();
    let mut before: Option<(Parameters, Coordinates)> = None;
    let mut last = String::new();
    for &(parameters, coordinates, manner) in commands {
        let implied = manner.implied
            && !matches!(parameters, Parameters::Close)
            && before.is_some_and(|(previous, case)| {
                case == coordinates && repeats(previous, parameters)
            });
        let tokens = tokens(parameters, manner);
        let offset = if implied {
            let (first, _) = &tokens[0];
            text.push_str(between(&last, first, manner));
            text.len()
        } else {
            if manner.spaced {
                text.push(' ');
            }
            let offset = text.len();
            let letter = parameters.letter();
            text.push(match coordinates {
                Coordinates::Absolute => letter,
                Coordinates::Relative => letter.to_ascii_lowercase(),
            });
            if manner.spaced {
                text.push(' ');
            }
            last = String::new();
            offset
        };
        for (place, (token, _)) in tokens.iter().enumerate() {
            if place > 0 {
                let after_flag = tokens[place - 1].1;
                // A flag ends where it begins, so what follows it needs no
                // separator; before the first flag, `between` writes one,
                // as a flag begins with no sign or point.
                text.push_str(if after_flag && manner.separator == 3 {
                    ""
                } else {
                    between(&last, token, manner)
                });
            }
            text.push_str(token);
            last.clone_from(token);
        }
        said.push(Command {
            offset,
            implied,
            coordinates,
            parameters,
        });
        before = Some((parameters, coordinates));
    }
    (text, said)
}

/// The commands `text` reads as, under a budget that refuses nothing.
fn read_back(text: &str) -> Result<Vec<Command>, String> {
    read(text, &Budget::new(Limits::UNLIMITED))
        .map(|data| data.commands().to_vec())
        .map_err(|error| atomos_error::said(&error))
}

/// A drawn path in absolute coordinates whose every number is an eighth
/// within a hundred thousand, so that every sum and difference of them
/// is exact.
fn exact_path() -> impl Strategy<Value = Vec<Parameters>> {
    let eighth = || (-800_000_i32..=800_000).prop_map(|eighths| f64::from(eighths) / 8.0);
    let point = move || (eighth(), eighth()).prop_map(|(x, y)| Pair { x, y });
    let drawing = prop_oneof![
        Just(Parameters::Close),
        point().prop_map(|to| Parameters::Move { to }),
        point().prop_map(|to| Parameters::Line { to }),
        eighth().prop_map(|x| Parameters::Horizontal { x }),
        eighth().prop_map(|y| Parameters::Vertical { y }),
        (point(), point(), point()).prop_map(|(first, second, to)| Parameters::Cubic {
            first,
            second,
            to
        }),
        (point(), point()).prop_map(|(second, to)| Parameters::SmoothCubic { second, to }),
        (point(), point()).prop_map(|(control, to)| Parameters::Quadratic { control, to }),
        point().prop_map(|to| Parameters::SmoothQuadratic { to }),
        (point(), eighth(), any::<bool>(), any::<bool>(), point()).prop_map(
            |(radii, rotation, large_arc, sweep, to)| Parameters::Arc {
                radii,
                rotation,
                large_arc,
                sweep,
                to,
            }
        ),
    ];
    (point(), prop::collection::vec(drawing, 0..24)).prop_map(|(to, rest)| {
        let mut all = vec![Parameters::Move { to }];
        all.extend(rest);
        all
    })
}

/// `path`, absolute, made relative: each point an offset from the current
/// point where its command begins.
fn made_relative(path: &[Parameters]) -> Vec<Parameters> {
    let mut current = Pair { x: 0.0, y: 0.0 };
    let mut start = current;
    path.iter()
        .map(|&parameters| {
            let from = current;
            let off = |pair: Pair| Pair {
                x: pair.x - from.x,
                y: pair.y - from.y,
            };
            let (relative, end) = match parameters {
                Parameters::Move { to } => {
                    start = to;
                    (Parameters::Move { to: off(to) }, to)
                }
                Parameters::Close => (Parameters::Close, start),
                Parameters::Line { to } => (Parameters::Line { to: off(to) }, to),
                Parameters::Horizontal { x } => (
                    Parameters::Horizontal { x: x - from.x },
                    Pair { x, y: from.y },
                ),
                Parameters::Vertical { y } => (
                    Parameters::Vertical { y: y - from.y },
                    Pair { x: from.x, y },
                ),
                Parameters::Cubic { first, second, to } => (
                    Parameters::Cubic {
                        first: off(first),
                        second: off(second),
                        to: off(to),
                    },
                    to,
                ),
                Parameters::SmoothCubic { second, to } => (
                    Parameters::SmoothCubic {
                        second: off(second),
                        to: off(to),
                    },
                    to,
                ),
                Parameters::Quadratic { control, to } => (
                    Parameters::Quadratic {
                        control: off(control),
                        to: off(to),
                    },
                    to,
                ),
                Parameters::SmoothQuadratic { to } => {
                    (Parameters::SmoothQuadratic { to: off(to) }, to)
                }
                Parameters::Arc {
                    radii,
                    rotation,
                    large_arc,
                    sweep,
                    to,
                } => (
                    Parameters::Arc {
                        radii,
                        rotation,
                        large_arc,
                        sweep,
                        to: off(to),
                    },
                    to,
                ),
            };
            current = end;
            relative
        })
        .collect()
}

/// `path` in `coordinates` written plainly, each number after a space.
fn plain(path: &[Parameters], coordinates: Coordinates) -> String {
    let manner = Manner {
        implied: false,
        spaced: true,
        separator: 0,
        numeral: Numeral::Plain,
    };
    let written: Vec<Written> = path
        .iter()
        .map(|&parameters| (parameters, coordinates, manner))
        .collect();
    written_back(&written).0
}

/// The elements `text` converts into within `tolerance`.
fn geometry_of(text: &str, tolerance: f64) -> Vec<PathEl> {
    let unbounded = Budget::new(Limits::UNLIMITED);
    let data = read(text, &unbounded)
        .unwrap_or_else(|error| panic!("{text:?} is refused: {}", atomos_error::said(&error)));
    let (path, _held) = data
        .converted(tolerance, &unbounded)
        .unwrap_or_else(|error| {
            panic!("{text:?} is unconvertible: {}", atomos_error::said(&error))
        });
    path.elements().to_vec()
}

/// The points of `element`.
fn points_of(element: PathEl) -> Vec<Point> {
    match element {
        PathEl::MoveTo(to) | PathEl::LineTo(to) => vec![to],
        PathEl::QuadTo(control, to) => vec![control, to],
        PathEl::CurveTo(first, second, to) => vec![first, second, to],
        PathEl::ClosePath => vec![],
    }
}

/// The point of the cubic curve from `from` through `first` and `second`
/// to `to` at `t`.
fn on_cubic(from: Point, first: Point, second: Point, to: Point, t: f64) -> Point {
    let rest = 1.0 - t;
    let weights = [
        rest * rest * rest,
        3.0 * rest * rest * t,
        3.0 * rest * t * t,
        t * t * t,
    ];
    let corners = [from, first, second, to];
    Point::new(
        weights
            .iter()
            .zip(corners)
            .map(|(weight, corner)| weight * corner.x)
            .sum(),
        weights
            .iter()
            .zip(corners)
            .map(|(weight, corner)| weight * corner.y)
            .sum(),
    )
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-SVG-1, REQ-SVG-2. Technique: property. Oracle: relation (commands written back as text in any of the grammar's manners -- spaces, commas, numbers ending one another, exponents, bare points, flags run together, implied letters -- read as themselves, each at its byte).
    #[test]
    fn commands_written_back_read_as_themselves(commands in commands()) {
        let (text, said) = written_back(&commands);
        prop_assert_eq!(read_back(&text), Ok(said), "{:?}", text);
    }

    /// Verifies: REQ-SVG-4. Technique: metamorphic. Oracle: relation (one path written in absolute and in relative coordinates converts into the same geometry within 1e-9; its numbers eighths, so that every offset is exact).
    #[test]
    fn absolute_and_relative_forms_convert_alike(path in exact_path()) {
        let absolute = geometry_of(&plain(&path, Coordinates::Absolute), 0.25);
        let relative = geometry_of(&plain(&made_relative(&path), Coordinates::Relative), 0.25);
        prop_assert_eq!(absolute.len(), relative.len());
        for (one, other) in absolute.iter().zip(&relative) {
            prop_assert_eq!(
                std::mem::discriminant(one),
                std::mem::discriminant(other),
                "{:?} and {:?}", one, other
            );
            for (a, b) in points_of(*one).into_iter().zip(points_of(*other)) {
                prop_assert!((a.x - b.x).abs() <= 1e-9 && (a.y - b.y).abs() <= 1e-9, "{:?} and {:?}", a, b);
            }
        }
    }

    /// Verifies: REQ-SVG-4. Technique: property. Oracle: specification (an arc of a drawn ellipse, its flags read off its sweep, converts into curves that start and end at its endpoints exactly, lie within the tolerance of the ellipse, and turn through its sweep).
    #[test]
    fn an_arc_converts_into_curves_on_its_ellipse(
        centre in (floats::within(-1000.0..=1000.0_f64), floats::within(-1000.0..=1000.0_f64)),
        radii in (floats::within(1.0..=1000.0_f64), floats::within(1.0..=1000.0_f64)),
        rotation in floats::within(0.0..360.0_f64),
        start in floats::within(0.0..TAU),
        turn in floats::within(0.05..=PI - 0.05),
        large in any::<bool>(),
        positive in any::<bool>(),
        tolerance in floats::within(0.001..=1.0_f64),
    ) {
        let sweep = if large { TAU - turn } else { turn } * if positive { 1.0 } else { -1.0 };
        let (sin, cos) = rotation.to_radians().sin_cos();
        let on = |angle: f64| {
            let (u, v) = (radii.0 * angle.cos(), radii.1 * angle.sin());
            Point::new(centre.0 + u * cos - v * sin, centre.1 + u * sin + v * cos)
        };
        let (from, to) = (on(start), on(start + sweep));
        let text = format!(
            "M{:e} {:e} A{:e} {:e} {:e} {} {} {:e} {:e}",
            from.x, from.y, radii.0, radii.1, rotation, u8::from(large), u8::from(positive), to.x, to.y
        );
        let elements = geometry_of(&text, tolerance);
        prop_assert_eq!(elements[0], PathEl::MoveTo(from));
        let last = elements.last().copied();
        prop_assert!(matches!(last, Some(PathEl::CurveTo(_, _, end)) if end == to), "{:?}", last);
        let angle_of = |point: Point| {
            let (dx, dy) = (point.x - centre.0, point.y - centre.1);
            let (u, v) = ((dx * cos + dy * sin) / radii.0, (-dx * sin + dy * cos) / radii.1);
            (u.hypot(v), v.atan2(u))
        };
        let mut from = from;
        let mut turned = 0.0;
        let mut previous = angle_of(from).1;
        for element in &elements[1..] {
            let PathEl::CurveTo(first, second, end) = *element else {
                return Err(TestCaseError::fail(format!("{element:?} is no cubic curve")));
            };
            for step in 1..=8 {
                let point = on_cubic(from, first, second, end, f64::from(step) / 8.0);
                let (reach, angle) = angle_of(point);
                let off = (reach - 1.0).abs() * radii.0.max(radii.1);
                prop_assert!(off <= tolerance * 1.05 + 1e-9, "{:?} is {} off the ellipse", point, off);
                let mut delta = angle - previous;
                if delta > PI {
                    delta -= TAU;
                } else if delta < -PI {
                    delta += TAU;
                }
                turned += delta;
                previous = angle;
            }
            from = end;
        }
        prop_assert!((turned - sweep).abs() < 1e-3, "turned {} of {}", turned, sweep);
    }

    /// Verifies: REQ-SVG-5, REQ-SVG-1. Technique: property. Oracle: invariant (any text is read or refused within its budget, never a panic: a refusal's byte within the text, the commands before it begun before it, every command's byte within the text and after the last's; what is read converts or is refused within its budget).
    #[test]
    fn any_text_is_read_or_refused_within_its_budget(
        text in prop_oneof![
            "[MmZzLlHhVvCcSsQqTtAa0-9eE+\\-., \t\n\r\u{c}]{0,96}",
            any::<String>(),
        ],
    ) {
        let budget = Budget::new(Limits { bytes: 4096, work: 64 });
        let commands = match read(&text, &budget) {
            Ok(data) => {
                prop_assert!(budget.drawn(Resource::Bytes) <= 4096);
                let converting = Budget::new(Limits { bytes: 1 << 16, work: 4096 });
                let converted = data.converted(0.25, &converting);
                prop_assert!(converting.drawn(Resource::Work) <= 4096);
                if let Ok((path, _held)) = converted {
                    let finite = path
                        .elements()
                        .iter()
                        .flat_map(|element| points_of(*element))
                        .all(|point| point.x.is_finite() && point.y.is_finite());
                    prop_assert!(finite, "every point of the path is finite");
                }
                data.commands().to_vec()
            }
            Err(Error::Malformed { malformed, before }) => {
                prop_assert!(malformed.offset <= text.len());
                prop_assert!(before.commands().iter().all(|command| command.offset < malformed.offset));
                before.commands().to_vec()
            }
            Err(Error::Stopped(_)) => vec![],
        };
        prop_assert!(commands.windows(2).all(|pair| pair[0].offset < pair[1].offset));
        prop_assert!(commands.iter().all(|command| command.offset < text.len()));
    }
}
