// SPDX-License-Identifier: GPL-3.0-or-later

//! A person's expression, read by the Calculator's own lexer and parser,
//! lowered into the algebra's [`Expression`]: each node of the tree given
//! the meaning the evaluator gives it (`evaluation.rs`), so that what Giac
//! is asked is what the person wrote and what the Calculator would compute.
//!
//! A name is looked up as the evaluator looks it up -- a parameter of the
//! function being inlined, then the request's declared symbols, then a
//! constant, `_`, a variable -- and a name the scope does not hold is a
//! symbol of its own, as in every algebra system: `a*x^2+b*x` names three.
//! A name of several letters that is not defined is the product of its
//! letters, as the evaluator takes it. A variable's value is its exact
//! fraction; a variable without one (a value rounded in an earlier
//! calculation) is refused, so that no rounded number reaches the algebra
//! unannounced. A function the person defined is inlined, its parameters
//! bound to the arguments' expressions.
//!
//! What the algebra has no meaning for -- bitwise operations, conversions,
//! assignments, `rand`, the statistics -- is refused with its name.

use atomos_multiprecision::{Integer, Rational};

use crate::algebra::expression::{Constant, Expression, Function};
use crate::budget::Budget;
use crate::constants::{self, Definition};
use crate::equation::Environment;
use crate::evaluation::Scope;
use crate::functions::Function as Callable;
use crate::lexer::{self, Names, TokenKind};
use crate::number::{AngleUnit, literal};
use crate::parser::{self, Argument, NodeId, NodeKind, Tree};

/// Why an expression has no algebraic meaning.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum Error {
    /// It is not of the Calculator's language, or the budget ran out while
    /// it was read.
    #[error("{}", .0.text)]
    Language(crate::error::Error),
    /// It uses what the algebra has no meaning for.
    #[error("{what} has no meaning in the algebra")]
    Unsupported {
        /// What it uses.
        what: String,
    },
    /// A name stands for a value that is rounded, not exact.
    #[error("{name} holds a rounded value, which the algebra does not take")]
    Inexact {
        /// The name.
        name: String,
    },
    /// A function is called with a number of arguments other than its own.
    #[error("{function} takes {expected} argument(s), not {given}")]
    Arguments {
        /// The function's name.
        function: String,
        /// How many it takes.
        expected: usize,
        /// How many it was given.
        given: usize,
    },
    /// The angles are gradians, which Giac does not know.
    #[error("the algebra computes with angles in radians or degrees, not gradians")]
    Gradians,
    /// Functions the person defined call one another deeper than the
    /// budget allows.
    #[error("{function} calls functions deeper than the budget allows")]
    Depth {
        /// The function called too deep.
        function: String,
    },
}

impl From<crate::error::Error> for Error {
    fn from(error: crate::error::Error) -> Self {
        Self::Language(error)
    }
}

/// The names an expression of the algebra may use: the evaluator's, and
/// every other name a symbol of its own, where the evaluator knows it as
/// no variable and refuses it.
struct SymbolicNames<'a>(Scope<'a>);

impl Names for SymbolicNames<'_> {
    fn is_function(&self, name: &str) -> bool {
        self.0.is_function(name)
    }

    fn is_unit(&self, name: &str) -> bool {
        self.0.is_unit(name)
    }

    fn is_variable(&self, _name: &str) -> bool {
        true
    }

    fn is_conversion_keyword(&self, lowered: &str) -> bool {
        self.0.is_conversion_keyword(lowered)
    }
}

/// What lowering an expression keeps: the scope it is read in, the
/// request's symbols, the names found free, and the budget.
pub(crate) struct Lowering<'e, 'b> {
    /// What names are looked up in.
    environment: &'e Environment<'e>,
    /// The request's symbols by index: the declared ones first, then each
    /// free name in the order it was met.
    pub(crate) symbols: Vec<String>,
    /// How many of the symbols the request declared.
    declared: usize,
    /// The budget every node is charged to.
    budget: &'b mut Budget,
    /// How deep inlined user functions are.
    calls: usize,
}

/// A tree being lowered: its parameters bound to expressions, and the base
/// of its numbers.
struct Frame<'t> {
    tree: &'t Tree,
    parameters: &'t [String],
    arguments: &'t [Expression],
    base: u32,
}

impl<'e, 'b> Lowering<'e, 'b> {
    /// A lowering in an environment, with the request's declared symbols.
    ///
    /// # Errors
    ///
    /// The environment's angles are gradians.
    pub(crate) fn new(
        environment: &'e Environment<'e>,
        declared: Vec<String>,
        budget: &'b mut Budget,
    ) -> Result<Self, Error> {
        if environment.settings.angle == AngleUnit::Gradians {
            return Err(Error::Gradians);
        }
        Ok(Self {
            environment,
            declared: declared.len(),
            symbols: declared,
            budget,
            calls: 0,
        })
    }

    /// The expression a text writes.
    ///
    /// # Errors
    ///
    /// The text is not of the language, or uses what the algebra has no
    /// meaning for.
    pub(crate) fn lower(&mut self, text: &str) -> Result<Expression, Error> {
        let parameters = self.symbols[..self.declared].to_vec();
        let names = SymbolicNames(Scope {
            environment: self.environment,
            parameters: &parameters,
            random: false,
        });
        self.budget.check_input(text)?;
        let lexed = lexer::lex(text, self.environment.settings.base, &names, self.budget)?;
        self.budget.check_tokens(lexed.tokens.len())?;
        let tree = parser::read(lexed.tokens, &lexed.failures, &names, self.budget, 0)?;
        let frame = Frame {
            tree: &tree,
            parameters: &[],
            arguments: &[],
            base: self.environment.settings.base,
        };
        self.tree(&frame)
    }

    /// The expression of a whole tree, unless its lexer noted a failure.
    fn tree(&mut self, frame: &Frame<'_>) -> Result<Expression, Error> {
        if let Some(failure) = &frame.tree.failure {
            return Err(Error::Language(failure.clone()));
        }
        let root = Self::operand(frame.tree.root)?;
        self.node(frame, root)
    }

    /// An operand a parsed node always has.
    fn operand(node: Option<NodeId>) -> Result<NodeId, Error> {
        node.ok_or_else(|| Error::Language(crate::error::Error::malformed()))
    }

    /// The expression of a node.
    fn node(&mut self, frame: &Frame<'_>, id: NodeId) -> Result<Expression, Error> {
        self.budget.charge(1)?;
        let tree = frame.tree;
        let node = tree.node(id);
        let unary = |this: &mut Self| this.node(frame, Self::operand(node.right)?);
        Ok(match &node.kind {
            NodeKind::Constant => self.constant(frame, id)?,
            // A superscript power's digits, `\u{b2}` of `x\u{b2}` and the
            // base of the nested `2\u{b2} \u{b2}`, as the evaluator reads them.
            NodeKind::Name => Expression::Number(Rational::from(literal::superscript_value(
                token_text(tree, id),
            ))),
            NodeKind::Variable => self.variable(frame, id, None)?,
            NodeKind::VariableWithPower => {
                let power = literal::superscript_value(node.value.as_deref().unwrap_or_default());
                self.variable(frame, id, Some(&power))?
            }
            NodeKind::Function => self.function(frame, id)?,
            NodeKind::UnaryMinus => Expression::Negation(Box::new(unary(self)?)),
            NodeKind::Absolute => Expression::Call(Function::Absolute, vec![unary(self)?]),
            NodeKind::Floor => Expression::Call(Function::Floor, vec![unary(self)?]),
            NodeKind::Ceiling => Expression::Call(Function::Ceiling, vec![unary(self)?]),
            NodeKind::FractionalPart => {
                Expression::Call(Function::FractionalPart, vec![unary(self)?])
            }
            NodeKind::Round => Expression::Call(Function::Round, vec![unary(self)?]),
            NodeKind::Percent => {
                Expression::Quotient(Box::new(unary(self)?), Box::new(Expression::integer(100)))
            }
            NodeKind::Factorial => Expression::Factorial(Box::new(unary(self)?)),
            NodeKind::Root {
                degree,
                degree_token,
            } => {
                let degree = root_degree(tree, *degree, *degree_token)?;
                let radicand = unary(self)?;
                if degree == 2 {
                    Expression::Call(Function::SquareRoot, vec![radicand])
                } else {
                    Expression::Call(
                        Function::RealRoot,
                        vec![radicand, Expression::integer(degree)],
                    )
                }
            }
            NodeKind::Add { percentage } | NodeKind::Subtract { percentage } => {
                let subtract = matches!(node.kind, NodeKind::Subtract { .. });
                let left = self.node(frame, Self::operand(node.left)?)?;
                let right = self.node(frame, Self::operand(node.right)?)?;
                if *percentage {
                    let share =
                        Expression::Quotient(Box::new(right), Box::new(Expression::integer(100)));
                    let share = if subtract {
                        Expression::Negation(Box::new(share))
                    } else {
                        share
                    };
                    Expression::Product(vec![
                        left,
                        Expression::Sum(vec![Expression::integer(1), share]),
                    ])
                } else if subtract {
                    Expression::Sum(vec![left, Expression::Negation(Box::new(right))])
                } else {
                    Expression::Sum(vec![left, right])
                }
            }
            NodeKind::Multiply => Expression::Product(vec![
                self.node(frame, Self::operand(node.left)?)?,
                self.node(frame, Self::operand(node.right)?)?,
            ]),
            NodeKind::Divide => Expression::Quotient(
                Box::new(self.node(frame, Self::operand(node.left)?)?),
                Box::new(self.node(frame, Self::operand(node.right)?)?),
            ),
            NodeKind::Power | NodeKind::PowerInteger => Expression::power(
                self.node(frame, Self::operand(node.left)?)?,
                self.node(frame, Self::operand(node.right)?)?,
            ),
            other => {
                return Err(Error::Unsupported {
                    what: unsupported(other).to_owned(),
                });
            }
        })
    }

    /// A number literal: its exact fraction.
    fn constant(&mut self, frame: &Frame<'_>, id: NodeId) -> Result<Expression, Error> {
        let text = token_text(frame.tree, id);
        let number = literal::read(text, frame.base, self.environment.settings.precision)
            .map_err(|_| Error::Language(crate::error::Error::malformed()))?;
        number
            .exact()
            .map(|exact| Expression::Number(exact.clone()))
            .ok_or_else(|| Error::Inexact {
                name: written_number(text),
            })
    }

    /// A variable, or the product of its letters, to a superscript power
    /// where it has one: of the whole name where it names a value, of its
    /// last letter where it is a product.
    fn variable(
        &mut self,
        frame: &Frame<'_>,
        id: NodeId,
        power: Option<&Integer>,
    ) -> Result<Expression, Error> {
        let name = token_text(frame.tree, id);
        let raised = |base: Expression| match power {
            Some(power) => Expression::Power(
                Box::new(base),
                Box::new(Expression::Number(Rational::from(power))),
            ),
            None => base,
        };
        if let Some(value) = self.lookup(frame, name)? {
            return Ok(raised(value));
        }
        let letters: Vec<char> = name.chars().collect();
        if letters.len() == 1 {
            return Ok(raised(self.free(name)));
        }
        let mut factors = Vec::with_capacity(letters.len());
        for (position, letter) in letters.iter().enumerate() {
            self.budget.charge(1)?;
            let letter = letter.to_string();
            let factor = match self.lookup(frame, &letter)? {
                Some(value) => value,
                None => self.free(&letter),
            };
            factors.push(if position + 1 == letters.len() {
                raised(factor)
            } else {
                factor
            });
        }
        Ok(Expression::Product(factors))
    }

    /// What a whole name stands for, where the scope holds it.
    fn lookup(&mut self, frame: &Frame<'_>, name: &str) -> Result<Option<Expression>, Error> {
        if let Some(index) = frame
            .parameters
            .iter()
            .position(|parameter| parameter == name)
        {
            return Ok(frame.arguments.get(index).cloned());
        }
        if let Some(index) = self.symbols[..self.declared]
            .iter()
            .position(|symbol| symbol == name)
        {
            return Ok(Some(Expression::Symbol(index)));
        }
        if let Some(definition) = constants::definition(name) {
            return Ok(Some(Self::named_constant(definition)));
        }
        if name.eq_ignore_ascii_case("rand") {
            return Err(Error::Unsupported {
                what: name.to_owned(),
            });
        }
        let value = if name == "_" {
            self.environment.answer
        } else {
            self.environment.variables.get(name)
        };
        value
            .map(|value| {
                value
                    .exact()
                    .map(|exact| Expression::Number(exact.clone()))
                    .ok_or_else(|| Error::Inexact {
                        name: name.to_owned(),
                    })
            })
            .transpose()
    }

    /// A constant's expression: symbolic where it is irrational, its exact
    /// fraction where it is a decimal.
    fn named_constant(definition: Definition) -> Expression {
        match definition {
            Definition::Pi => Expression::Constant(Constant::Pi),
            Definition::Euler => Expression::Constant(Constant::Euler),
            Definition::ImaginaryUnit => Expression::Constant(Constant::ImaginaryUnit),
            Definition::Tau => Expression::Product(vec![
                Expression::integer(2),
                Expression::Constant(Constant::Pi),
            ]),
            Definition::GoldenRatio => Expression::Quotient(
                Box::new(Expression::Sum(vec![
                    Expression::integer(1),
                    Expression::Call(Function::SquareRoot, vec![Expression::integer(5)]),
                ])),
                Box::new(Expression::integer(2)),
            ),
            Definition::Decimal(significand, exponent) => {
                let scale = Rational::from(Integer::from(10).power(exponent.unsigned_abs()));
                let significand = Rational::from(significand);
                Expression::Number(if exponent < 0 {
                    significand / scale
                } else {
                    significand * scale
                })
            }
        }
    }

    /// The symbol of a free name, made the first time it is met.
    fn free(&mut self, name: &str) -> Expression {
        if let Some(index) = self.symbols.iter().position(|symbol| symbol == name) {
            return Expression::Symbol(index);
        }
        self.symbols.push(name.to_owned());
        Expression::Symbol(self.symbols.len() - 1)
    }

    /// A function call: its arguments, the function, and a superscript
    /// power of the result.
    fn function(&mut self, frame: &Frame<'_>, id: NodeId) -> Result<Expression, Error> {
        let tree = frame.tree;
        let node = tree.node(id);
        let (name_node, arguments_node) = (Self::operand(node.left)?, Self::operand(node.right)?);
        let mut name = tree.node(name_node).value.clone().unwrap_or_default();
        let mut power = node
            .value
            .as_deref()
            .map_or_else(|| Integer::from(1), literal::superscript_value);
        let inverse = format!("{name}\u{207b}\u{b9}");
        if power.is_negative() && self.environment.functions.is_defined(&inverse) {
            name = inverse;
            power = -power;
        }
        let mut arguments = self.arguments(frame, arguments_node)?;
        if let Some(base) = name
            .to_lowercase()
            .strip_prefix("log")
            .filter(|digits| !digits.is_empty())
            .and_then(literal::subscript_value)
        {
            arguments.push(Expression::Number(Rational::from(base)));
            "log".clone_into(&mut name);
        }
        let called = self.call(&name, arguments)?;
        Ok(if power == 1 {
            called
        } else {
            Expression::Power(
                Box::new(called),
                Box::new(Expression::Number(Rational::from(power))),
            )
        })
    }

    /// The expressions of a call's arguments, and the base `log 2 (8)`
    /// writes; or the one argument written without brackets.
    fn arguments(&mut self, frame: &Frame<'_>, id: NodeId) -> Result<Vec<Expression>, Error> {
        let NodeKind::FunctionArguments { arguments, base } = &frame.tree.node(id).kind else {
            return Ok(vec![self.node(frame, id)?]);
        };
        let mut lowered = Vec::with_capacity(arguments.len() + 1);
        for argument in arguments {
            lowered.push(self.argument(frame, argument)?);
        }
        if let Some(written) = base {
            let base = literal::read(written, frame.base, self.environment.settings.precision)
                .map_err(|_| Error::Language(crate::error::Error::malformed()))?;
            let exact = base.exact().cloned().ok_or_else(|| Error::Inexact {
                name: written_number(written),
            })?;
            lowered.push(Expression::Number(exact));
        }
        Ok(lowered)
    }

    /// One argument's expression.
    fn argument(&mut self, frame: &Frame<'_>, argument: &Argument) -> Result<Expression, Error> {
        let tree = argument
            .as_ref()
            .map_err(|error| Error::Language(error.clone()))?;
        let inner = Frame { tree, ..*frame };
        self.tree(&inner)
    }

    /// A call of a function by its name: a built-in function's expression,
    /// or a user function inlined.
    fn call(&mut self, name: &str, arguments: Vec<Expression>) -> Result<Expression, Error> {
        match self.environment.functions.get(name) {
            Some(Callable::User(function)) => {
                let definition = function.definition();
                expect_arguments(name, definition.parameters.len(), arguments.len())?;
                if self.calls >= self.budget.limits().call_depth {
                    return Err(Error::Depth {
                        function: name.to_owned(),
                    });
                }
                let frame = Frame {
                    tree: function.body(),
                    parameters: &definition.parameters,
                    arguments: &arguments,
                    base: definition.base,
                };
                self.calls += 1;
                let body = self.tree(&frame);
                self.calls -= 1;
                body
            }
            other => builtin_call(other.as_ref().map_or(name, Callable::name), arguments),
        }
    }
}

/// A built-in function's expression of its arguments.
fn builtin_call(name: &str, mut arguments: Vec<Expression>) -> Result<Expression, Error> {
    if name == "log" {
        if arguments.is_empty() || arguments.len() > 2 {
            return Err(Error::Arguments {
                function: name.to_owned(),
                expected: 1,
                given: arguments.len(),
            });
        }
        let base = arguments.get(1).cloned().unwrap_or(Expression::integer(10));
        let logarithm = |value| Expression::Call(Function::NaturalLogarithm, vec![value]);
        return Ok(Expression::Quotient(
            Box::new(logarithm(arguments.remove(0))),
            Box::new(logarithm(base)),
        ));
    }
    let function = match name {
        "sin" => Function::Sine,
        "cos" => Function::Cosine,
        "tan" => Function::Tangent,
        "sin\u{207b}\u{b9}" | "asin" => Function::InverseSine,
        "cos\u{207b}\u{b9}" | "acos" => Function::InverseCosine,
        "tan\u{207b}\u{b9}" | "atan" => Function::InverseTangent,
        "sinh" => Function::HyperbolicSine,
        "cosh" => Function::HyperbolicCosine,
        "tanh" => Function::HyperbolicTangent,
        "sinh\u{207b}\u{b9}" | "asinh" => Function::InverseHyperbolicSine,
        "cosh\u{207b}\u{b9}" | "acosh" => Function::InverseHyperbolicCosine,
        "tanh\u{207b}\u{b9}" | "atanh" => Function::InverseHyperbolicTangent,
        "conj" => Function::Conjugate,
        "re" => Function::RealPart,
        "im" => Function::ImaginaryPart,
        "round" => Function::Round,
        "floor" => Function::Floor,
        "ceil" => Function::Ceiling,
        "frac" => Function::FractionalPart,
        "ln" => Function::NaturalLogarithm,
        "sqrt" => Function::SquareRoot,
        "abs" => Function::Absolute,
        "sgn" => Function::Sign,
        "ncr" => Function::Combination,
        "npr" => Function::Permutation,
        other => {
            return Err(Error::Unsupported {
                what: other.to_owned(),
            });
        }
    };
    expect_arguments(name, function.arity(), arguments.len())?;
    Ok(Expression::Call(function, arguments))
}

/// A call's count of arguments held to the function's.
fn expect_arguments(function: &str, expected: usize, given: usize) -> Result<(), Error> {
    if expected == given {
        Ok(())
    } else {
        Err(Error::Arguments {
            function: function.to_owned(),
            expected,
            given,
        })
    }
}

/// The degree of a root: fixed, or as its sub- or superscript token writes
/// it, as the evaluator reads it.
fn root_degree(tree: &Tree, degree: i64, degree_token: Option<usize>) -> Result<i64, Error> {
    let Some(token) = degree_token.map(|token| &tree.tokens[token]) else {
        return Ok(degree);
    };
    let written = if token.kind == TokenKind::Superscript {
        literal::superscript_value(&token.text)
    } else {
        literal::subscript_value(&token.text).unwrap_or_default()
    };
    match written.to_i64() {
        Some(degree) if degree != 0 => Ok(degree),
        _ => Err(Error::Unsupported {
            what: format!("a root of degree {written}"),
        }),
    }
}

/// A number literal named in a message: by its length, as one too long to
/// hold exactly is longer than any message should be.
fn written_number(text: &str) -> String {
    format!("the number of {} characters", text.chars().count())
}

/// The text of a node's first token.
fn token_text(tree: &Tree, id: NodeId) -> &str {
    tree.first_token(id).map_or("", |token| token.text.as_str())
}

/// What a node the algebra has no meaning for is called.
const fn unsupported(kind: &NodeKind) -> &'static str {
    match kind {
        NodeKind::Assign | NodeKind::AssignFunction => "an assignment",
        NodeKind::Modulus => "the modulus",
        NodeKind::Shift => "a shift",
        NodeKind::Not
        | NodeKind::And
        | NodeKind::Nand
        | NodeKind::Or
        | NodeKind::Nor
        | NodeKind::Xor
        | NodeKind::Xnor => "a bitwise operation",
        NodeKind::ConvertBase | NodeKind::ConvertNumber => "a conversion",
        _ => "a name standing where a value belongs",
    }
}

#[cfg(test)]
mod tests {
    use super::unsupported;
    use crate::parser::NodeKind;

    #[test]
    fn a_name_of_a_function_is_no_value() {
        for kind in [NodeKind::FunctionName, NodeKind::FunctionDescription] {
            assert_eq!(unsupported(&kind), "a name standing where a value belongs");
        }
    }
}
