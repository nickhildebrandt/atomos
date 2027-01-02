// SPDX-License-Identifier: GPL-3.0-or-later

//! What the Calculator may ask Giac: the commands of the allow-list
//! (decision 0204), each over expressions of the person's language, and
//! the one text each is printed as.
//!
//! A [`Request`] names the command and writes its expressions and its
//! variables as the person wrote them. [`print()`] reads each expression with
//! the Calculator's own lexer and parser, lowers it into the algebra's
//! tree, and prints the command in Giac's language with every symbol
//! renamed `v0`, `v1`, ...: no text of the person's reaches Giac, and no
//! name of theirs can call one of Giac's commands. Nothing but the
//! allow-list is printed, never an assignment, never a `=` outside an
//! equation solved.

use crate::algebra::expression::Expression;
use crate::algebra::lowering::{self, Lowering};
use crate::algebra::printing::{Dialect, written};
use crate::budget::Budget;
use crate::equation::Environment;
use crate::number::AngleUnit;

/// The most derivatives taken at once, and the highest order of a series.
pub const HIGHEST_ORDER: u32 = 64;

/// A point a limit approaches, or a bound of an integral or a sum.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Point<T> {
    /// A finite point.
    Finite(T),
    /// Positive infinity.
    PositiveInfinity,
    /// Negative infinity.
    NegativeInfinity,
}

/// From which side a limit approaches its point.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Side {
    /// From both.
    Both,
    /// From above, `x -> a+`.
    Above,
    /// From below, `x -> a-`.
    Below,
}

/// A command of the allow-list, over expressions of type `T`: the person's
/// texts in a [`Request`], the algebra's trees once lowered. A variable is
/// a name in a request and the index of its symbol once lowered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command<T, V> {
    /// The `order`-th derivative by a variable (`diff`).
    Differentiate {
        /// What is differentiated.
        expression: T,
        /// By what.
        variable: V,
        /// How often, from one to [`HIGHEST_ORDER`].
        order: u32,
    },
    /// An antiderivative, or the integral between two bounds
    /// (`integrate`).
    Integrate {
        /// The integrand.
        expression: T,
        /// The variable of integration.
        variable: V,
        /// The lower and the upper bound, for a definite integral.
        bounds: Option<(Point<T>, Point<T>)>,
    },
    /// A limit (`limit`).
    Limit {
        /// What approaches it.
        expression: T,
        /// The variable that approaches the point.
        variable: V,
        /// The point.
        point: Point<T>,
        /// From which side.
        side: Side,
    },
    /// A series expansion to an order (`series`).
    Series {
        /// What is expanded.
        expression: T,
        /// The variable.
        variable: V,
        /// The point it is expanded at.
        point: T,
        /// The highest power kept, up to [`HIGHEST_ORDER`].
        order: u32,
    },
    /// The solutions of an equation (`solve`).
    Solve {
        /// The equation's left side.
        left: T,
        /// Its right side.
        right: T,
        /// What it is solved for.
        variable: V,
    },
    /// A factorisation over the rationals (`factor`).
    Factor {
        /// What is factored.
        expression: T,
    },
    /// A partial fraction decomposition (`partfrac`).
    PartialFractions {
        /// The rational function.
        expression: T,
        /// Its variable.
        variable: V,
    },
    /// A simplification (`simplify`).
    Simplify {
        /// What is simplified.
        expression: T,
    },
    /// A rational function as one fraction in lowest terms (`normal`).
    Normal {
        /// The rational function.
        expression: T,
    },
    /// A sum over an index between two bounds (`sum`).
    Sum {
        /// The summand.
        expression: T,
        /// The index.
        index: V,
        /// Its first value.
        from: T,
        /// Its last value, or infinity.
        to: Point<T>,
    },
    /// The Laplace transform (`laplace`), or its inverse (`ilaplace`).
    Laplace {
        /// What is transformed.
        expression: T,
        /// Its variable: of time, or of the transform where it is the
        /// inverse.
        variable: V,
        /// The variable it is transformed into.
        transform: V,
        /// Whether it is the inverse transform.
        inverse: bool,
    },
}

/// A command as the person writes it: expressions and variables as text.
pub type Request = Command<String, String>;

/// A command lowered: the algebra's trees, and variables by the index of
/// their symbol.
pub type Lowered = Command<Expression, usize>;

/// A command printed for Giac.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Printed {
    /// The setting of the angle unit Giac is to evaluate the command in,
    /// handed to it first.
    pub angle_setting: &'static str,
    /// The command in Giac's language.
    pub command: String,
    /// The person's name of each symbol, by index.
    pub symbols: Vec<String>,
    /// The command lowered, which the answer is checked against.
    pub lowered: Lowered,
}

atomos_error::error! {
    /// Why a command cannot be printed.
    #[derive(Debug, Clone, PartialEq)]
    pub enum Error {
        /// One of its expressions has no algebraic meaning.
        #[error(transparent)]
        Lowering(#[from] lowering::Error),
        /// Its variable is no name of the language.
        #[error("{name:?} is no variable: a variable is a name of letters")]
        Variable {
            /// What was given.
            name: String,
        },
        /// It declares one variable twice, as a transform into its own
        /// variable.
        #[error("{name} is declared twice: the variables of a command differ")]
        Repeated {
            /// The variable.
            name: String,
        },
        /// Its order is zero or beyond [`HIGHEST_ORDER`].
        #[error("the order {order} is not between 1 and {HIGHEST_ORDER}")]
        Order {
            /// The order given.
            order: u32,
        },
    }
}

/// The command lowered and printed in Giac's language, in the
/// environment's angle unit.
///
/// # Errors
///
/// A variable is no name, an order is out of range, or an expression has no
/// algebraic meaning.
pub fn print(
    request: &Request,
    environment: &Environment<'_>,
    budget: &mut Budget,
) -> Result<Printed, Error> {
    let declared = request.variables();
    for (position, name) in declared.iter().enumerate() {
        if name.is_empty() || !crate::functions::user::is_name_valid(name) {
            return Err(Error::Variable { name: name.clone() });
        }
        if declared[..position].contains(name) {
            return Err(Error::Repeated { name: name.clone() });
        }
    }
    if let Some(order) = request.order()
        && !(1..=HIGHEST_ORDER).contains(&order)
    {
        return Err(Error::Order { order });
    }
    let mut lowering = Lowering::new(environment, declared.clone(), budget)?;
    let index = |name: &String| {
        declared
            .iter()
            .position(|declared| declared == name)
            .unwrap_or(0)
    };
    let lowered = request.map(&mut |text: &String| lowering.lower(text), &index)?;
    let symbols = lowering.symbols;
    let angle_setting = match environment.settings.angle {
        AngleUnit::Degrees => "angle_radian(0)",
        _ => "angle_radian(1)",
    };
    Ok(Printed {
        angle_setting,
        command: giac_command(&lowered),
        symbols,
        lowered,
    })
}

impl<T, V: Clone> Command<T, V> {
    /// Its variables, in the order they are declared.
    fn variables(&self) -> Vec<V> {
        match self {
            Self::Differentiate { variable, .. }
            | Self::Integrate { variable, .. }
            | Self::Limit { variable, .. }
            | Self::Series { variable, .. }
            | Self::Solve { variable, .. }
            | Self::PartialFractions { variable, .. } => vec![variable.clone()],
            Self::Sum { index, .. } => vec![index.clone()],
            Self::Laplace {
                variable,
                transform,
                ..
            } => vec![variable.clone(), transform.clone()],
            Self::Factor { .. } | Self::Simplify { .. } | Self::Normal { .. } => Vec::new(),
        }
    }

    /// Its order, where it has one.
    const fn order(&self) -> Option<u32> {
        match self {
            Self::Differentiate { order, .. } | Self::Series { order, .. } => Some(*order),
            _ => None,
        }
    }

    /// The same command over other expressions and variables.
    fn map<U, W, E>(
        &self,
        lower: &mut impl FnMut(&T) -> Result<U, E>,
        name: &impl Fn(&V) -> W,
    ) -> Result<Command<U, W>, E> {
        Ok(match self {
            Self::Differentiate {
                expression: x,
                variable: by,
                order,
            } => Command::Differentiate {
                expression: lower(x)?,
                variable: name(by),
                order: *order,
            },
            Self::Integrate {
                expression: x,
                variable: by,
                bounds,
            } => Command::Integrate {
                expression: lower(x)?,
                variable: name(by),
                bounds: match bounds {
                    Some((from, to)) => Some((mapped(from, lower)?, mapped(to, lower)?)),
                    None => None,
                },
            },
            Self::Limit {
                expression: x,
                variable: by,
                point,
                side,
            } => Command::Limit {
                expression: lower(x)?,
                variable: name(by),
                point: mapped(point, lower)?,
                side: *side,
            },
            Self::Series {
                expression: x,
                variable: by,
                point,
                order,
            } => Command::Series {
                expression: lower(x)?,
                variable: name(by),
                point: lower(point)?,
                order: *order,
            },
            Self::Solve {
                left,
                right,
                variable: by,
            } => Command::Solve {
                left: lower(left)?,
                right: lower(right)?,
                variable: name(by),
            },
            Self::Factor { expression: x } => Command::Factor {
                expression: lower(x)?,
            },
            Self::PartialFractions {
                expression: x,
                variable: by,
            } => Command::PartialFractions {
                expression: lower(x)?,
                variable: name(by),
            },
            Self::Simplify { expression: x } => Command::Simplify {
                expression: lower(x)?,
            },
            Self::Normal { expression: x } => Command::Normal {
                expression: lower(x)?,
            },
            Self::Sum {
                expression: x,
                index,
                from,
                to,
            } => Command::Sum {
                expression: lower(x)?,
                index: name(index),
                from: lower(from)?,
                to: mapped(to, lower)?,
            },
            Self::Laplace {
                expression: x,
                variable: by,
                transform,
                inverse,
            } => Command::Laplace {
                expression: lower(x)?,
                variable: name(by),
                transform: name(transform),
                inverse: *inverse,
            },
        })
    }
}

/// A point over another kind of expression.
fn mapped<T, U, E>(
    point: &Point<T>,
    expression: &mut impl FnMut(&T) -> Result<U, E>,
) -> Result<Point<U>, E> {
    Ok(match point {
        Point::Finite(value) => Point::Finite(expression(value)?),
        Point::PositiveInfinity => Point::PositiveInfinity,
        Point::NegativeInfinity => Point::NegativeInfinity,
    })
}

/// A lowered command in Giac's language.
fn giac_command(command: &Lowered) -> String {
    let giac = |expression: &Expression| written(expression, Dialect::Giac);
    let symbol = |index: &usize| format!("v{index}");
    let point = |point: &Point<Expression>| match point {
        Point::Finite(value) => giac(value),
        Point::PositiveInfinity => "+infinity".to_owned(),
        Point::NegativeInfinity => "-infinity".to_owned(),
    };
    match command {
        Command::Differentiate {
            expression,
            variable,
            order,
        } => {
            let by = vec![symbol(variable); usize::try_from(*order).unwrap_or(1)].join(",");
            format!("diff({},{by})", giac(expression))
        }
        Command::Integrate {
            expression,
            variable,
            bounds,
        } => match bounds {
            None => format!("integrate({},{})", giac(expression), symbol(variable)),
            Some((lower, upper)) => format!(
                "integrate({},{},{},{})",
                giac(expression),
                symbol(variable),
                point(lower),
                point(upper)
            ),
        },
        Command::Limit {
            expression,
            variable,
            point: at,
            side,
        } => {
            let side = match side {
                Side::Both => "",
                Side::Above => ",1",
                Side::Below => ",-1",
            };
            format!(
                "limit({},{},{}{side})",
                giac(expression),
                symbol(variable),
                point(at)
            )
        }
        Command::Series {
            expression,
            variable,
            point: at,
            order,
        } => format!(
            "series({},{}={},{order})",
            giac(expression),
            symbol(variable),
            giac(at)
        ),
        Command::Solve {
            left,
            right,
            variable,
        } => format!("solve({}={},{})", giac(left), giac(right), symbol(variable)),
        Command::Factor { expression } => format!("factor({})", giac(expression)),
        Command::PartialFractions {
            expression,
            variable,
        } => format!("partfrac({},{})", giac(expression), symbol(variable)),
        Command::Simplify { expression } => format!("simplify({})", giac(expression)),
        Command::Normal { expression } => format!("normal({})", giac(expression)),
        Command::Sum {
            expression,
            index,
            from,
            to,
        } => format!(
            "sum({},{},{},{})",
            giac(expression),
            symbol(index),
            giac(from),
            point(to)
        ),
        Command::Laplace {
            expression,
            variable,
            transform,
            inverse,
        } => format!(
            "{}({},{},{})",
            if *inverse { "ilaplace" } else { "laplace" },
            giac(expression),
            symbol(variable),
            symbol(transform)
        ),
    }
}
