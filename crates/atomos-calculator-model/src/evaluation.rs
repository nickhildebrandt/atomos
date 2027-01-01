// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-calculator`: `lib/equation-parser.vala`, `lib/function-manager.vala`,
//! `lib/math-function.vala`; ported to Rust, the first failure ending the evaluation and a
//! function's trees made once.
//!
//! The value of a tree: the `solve` methods of lib/equation-parser.vala's
//! nodes, and the calls of lib/function-manager.vala's
//! `evaluate_function` and lib/math-function.vala's `MathFunction.evaluate`.
//!
//! A node is solved as upstream solves it, its budget charged at the same
//! points, its failure reported over the same characters: an operation
//! over the leftmost to the rightmost leaf of its operands, a division over
//! its divisor, a function over its arguments. Upstream solved on after a
//! failure and kept the failure noted last; here the first failure ends the
//! evaluation, which reports the same failure unless an expression fails
//! twice. A node that upstream answered with nothing and no failure -- a
//! name standing where a value belongs -- is [`Stop::Silent`], which the
//! expression reports as malformed, or as the failure its lexer noted.
//!
//! Three things differ from upstream, each a correction of the porting
//! specification's section 13. A function's arguments are the trees the
//! parser made of them, not their text parsed again (#7). A user function's
//! expression is the tree made when it was defined, its names bound then
//! (#4, #7); a call deeper than the budget's `call_depth` fails. And
//! `a\u{207f} mod m` with a superscript power is a modular exponentiation,
//! as `a^n mod m` is (#14).

use std::ops::Range;

use atomos_multiprecision::{Integer, Rational};

use crate::budget::{Budget, exhausted};
use crate::constants;
use crate::equation::{Effect, Environment, LastOperation};
use crate::error::{Error, Kind};
use crate::form::Form;
use crate::functions::Function;
use crate::functions::builtin::{self, Context};
use crate::functions::user::{Definition, UserFunction};
use crate::lexer::{self, Names, TokenKind};
use crate::number::{self, Number, RandomStream, literal};
use crate::parser::{self, NodeId, NodeKind, Tree};
use crate::text::{self, Text};
use crate::units;

/// The names an expression may use, as the lexer and the parser ask: the
/// environment's, and a user function's parameters.
pub(crate) struct Scope<'a> {
    /// What the names are looked up in.
    pub(crate) environment: &'a Environment<'a>,
    /// The parameters of the function whose expression is read.
    pub(crate) parameters: &'a [String],
    /// Whether `rand` is a variable.
    pub(crate) random: bool,
}

impl Names for Scope<'_> {
    fn is_function(&self, name: &str) -> bool {
        self.environment.functions.is_defined(name)
    }

    fn is_unit(&self, name: &str) -> bool {
        base_of(name).is_some() || self.environment.units.is_defined(name)
    }

    fn is_variable(&self, name: &str) -> bool {
        if self.parameters.iter().any(|parameter| parameter == name) || constants::is_constant(name)
        {
            return true;
        }
        let lowered = name.to_lowercase();
        (lowered == "rand" && self.random)
            || (lowered == "_" && self.environment.answer.is_some())
            || self.environment.variables.contains(name)
    }

    fn is_conversion_keyword(&self, lowered: &str) -> bool {
        self.environment.keywords.contains(&lowered)
    }
}

/// The base a name of `x in hex` converts to.
fn base_of(name: &str) -> Option<u32> {
    match name {
        "hex" | "hexadecimal" => Some(16),
        "dec" | "decimal" => Some(10),
        "oct" | "octal" => Some(8),
        "bin" | "binary" => Some(2),
        _ => None,
    }
}

/// Why a node has no value.
#[derive(Debug)]
enum Stop {
    /// It is no value, and nothing failed (upstream's `null` without an
    /// error).
    Silent,
    /// It failed.
    Failed(Error),
}

impl From<Error> for Stop {
    fn from(error: Error) -> Self {
        Self::Failed(error)
    }
}

/// A node's value, or why it has none.
type Solved = Result<Number, Stop>;

/// An operand a parsed operator always has, or a silent stop.
fn operand(node: Option<NodeId>) -> Result<NodeId, Stop> {
    node.ok_or(Stop::Silent)
}

/// A failure of a number operation, reported over `span` unless it is
/// reported already (upstream's `check_flags` and `set_number_error`).
fn spanned(error: Error, span: Range<usize>) -> Error {
    if error.kind == Kind::Mathematical && error.span.is_none() {
        error.at(span)
    } else {
        error
    }
}

/// The text of a node's first token.
fn token_text(tree: &Tree, id: NodeId) -> &str {
    tree.first_token(id).map_or("", |token| token.text.as_str())
}

/// One tree being solved: its parameters bound to arguments, the base of
/// its numbers, and whether it is the expression itself, whose
/// assignments, definitions and base conversions count.
struct Frame<'t> {
    tree: &'t Tree,
    parameters: &'t [String],
    arguments: &'t [Number],
    base: u32,
    root: bool,
}

/// What evaluating an expression's tree came to.
pub(crate) struct Outcome {
    /// The value.
    pub(crate) value: Number,
    /// The base `x in hex` asks the value to be shown in.
    pub(crate) representation_base: Option<u32>,
    /// The form the function the expression is one call of shows its
    /// result in ([`crate::functions::builtin::Builtin::form`]).
    pub(crate) form: Form,
    /// What the expression asks to change.
    pub(crate) effect: Option<Effect>,
    /// The operation `=` repeats.
    pub(crate) last_operation: Option<LastOperation>,
}

/// Evaluates the tree of an expression.
pub(crate) fn evaluate(
    tree: &Tree,
    environment: &Environment<'_>,
    random: Option<&mut RandomStream>,
    budget: &mut Budget,
) -> Result<Outcome, Error> {
    let mut evaluator = Evaluator {
        environment,
        random,
        budget,
        depth: 0,
        calls: 0,
        representation_base: None,
        form: Form::Decimal,
        effect: None,
        last_operation: None,
    };
    let frame = Frame {
        tree,
        parameters: &[],
        arguments: &[],
        base: environment.settings.base,
        root: true,
    };
    let value = evaluator.tree_value(&frame)?;
    Ok(Outcome {
        value,
        representation_base: evaluator.representation_base,
        form: evaluator.form,
        effect: evaluator.effect,
        last_operation: evaluator.last_operation,
    })
}

/// Makes a user function of a definition, its expression parsed with its
/// parameters, the constants and the environment's names in scope
/// (`add_function_with_properties` and `MathFunction.validate`).
pub(crate) fn define(
    definition: Definition,
    environment: &Environment<'_>,
    budget: &mut Budget,
) -> Result<UserFunction, Error> {
    if !definition.has_valid_names()
        || matches!(
            environment.functions.get(&definition.name),
            Some(Function::Builtin(_))
        )
    {
        return Err(Error::malformed());
    }
    let scope = Scope {
        environment,
        parameters: &definition.parameters,
        random: true,
    };
    let parsed = read(&definition.expression, definition.base, &scope, budget);
    match parsed {
        Ok(body) => Ok(UserFunction::new(definition, body)),
        Err(error) if matches!(error.kind, Kind::TimedOut | Kind::ResourceLimit) => Err(error),
        Err(_) => Err(Error::malformed()),
    }
}

/// Lexes and parses an expression within the budget's bounds
/// (`create_parse_tree`).
pub(crate) fn read(
    input: &str,
    base: u32,
    scope: &Scope<'_>,
    budget: &mut Budget,
) -> Result<Tree, Error> {
    budget.check_input(input)?;
    let lexed = lexer::lex(input, base, scope, budget)?;
    budget.check_tokens(lexed.tokens.len())?;
    parser::read(lexed.tokens, &lexed.failures, scope, budget, 0)
}

/// The state of one evaluation.
struct Evaluator<'e, 'r> {
    environment: &'e Environment<'e>,
    random: Option<&'r mut RandomStream>,
    budget: &'r mut Budget,
    depth: usize,
    calls: usize,
    representation_base: Option<u32>,
    form: Form,
    effect: Option<Effect>,
    last_operation: Option<LastOperation>,
}

impl Evaluator<'_, '_> {
    /// The precision numbers are made at: the settings', within the bounds
    /// a number may have.
    fn precision(&self) -> u32 {
        number::bounded_precision(self.environment.settings.precision)
    }

    /// The value of a whole tree (`Parser.parse` after the tree is made):
    /// its root's, unless the lexer noted a failure.
    fn tree_value(&mut self, frame: &Frame<'_>) -> Result<Number, Error> {
        self.budget.charge(1)?;
        let solved = frame
            .tree
            .root
            .map_or(Err(Stop::Silent), |root| self.solve(frame, root));
        match (solved, &frame.tree.failure) {
            (Ok(value), None) => Ok(value),
            (Err(Stop::Failed(error)), _) => Err(error),
            (Ok(_) | Err(Stop::Silent), Some(failure)) => Err(failure.clone()),
            (Err(Stop::Silent), None) => Err(Error::malformed()),
        }
    }

    /// The value of a node, one level deeper.
    fn solve(&mut self, frame: &Frame<'_>, id: NodeId) -> Solved {
        self.depth += 1;
        let solved = match self.budget.check_depth(self.depth) {
            Ok(()) => self.solve_node(frame, id),
            Err(error) => Err(Stop::Failed(error)),
        };
        self.depth -= 1;
        solved
    }

    /// The value of a node by its kind.
    fn solve_node(&mut self, frame: &Frame<'_>, id: NodeId) -> Solved {
        match &frame.tree.node(id).kind {
            NodeKind::Constant => self.constant(frame, id),
            NodeKind::Name
            | NodeKind::FunctionName
            | NodeKind::FunctionArguments { .. }
            | NodeKind::FunctionDescription => {
                self.budget.charge(1)?;
                Err(Stop::Silent)
            }
            NodeKind::Variable => self.variable(frame, id),
            NodeKind::VariableWithPower => self.variable_with_power(frame, id),
            NodeKind::Function => self.function(frame, id),
            NodeKind::Assign => self.assign(frame, id),
            NodeKind::AssignFunction => self.assign_function(frame, id),
            NodeKind::UnaryMinus => self.unary(frame, id, |_, value| Ok(value.negate())),
            NodeKind::Absolute => self.unary(frame, id, |_, value| Ok(value.absolute())),
            NodeKind::Floor => self.unary(frame, id, |_, value| value.floor()),
            NodeKind::Ceiling => self.unary(frame, id, |_, value| value.ceiling()),
            NodeKind::FractionalPart => self.unary(frame, id, |_, value| value.fractional_part()),
            NodeKind::Round => self.unary(frame, id, |_, value| value.round()),
            NodeKind::Percent => self.unary(frame, id, |_, value| Ok(value.quotient_integer(100))),
            NodeKind::Factorial => {
                self.unary(frame, id, |this, value| value.factorial(this.budget))
            }
            NodeKind::Not => self.unary(frame, id, |this, value| {
                value.not(this.environment.settings.word_size, this.budget)
            }),
            NodeKind::Root {
                degree,
                degree_token,
            } => {
                let (degree, degree_token) = (*degree, *degree_token);
                self.unary(frame, id, |this, value| {
                    let degree = Self::root_degree(frame.tree, degree, degree_token)?;
                    value.root(degree, this.budget)
                })
            }
            NodeKind::Modulus => self.modulus(frame, id),
            NodeKind::PowerInteger => self.power_integer(frame, id),
            NodeKind::ConvertBase => self.convert_base(frame, id),
            NodeKind::ConvertNumber => self.convert_number(frame, id),
            NodeKind::Add { .. }
            | NodeKind::Subtract { .. }
            | NodeKind::Multiply
            | NodeKind::Divide
            | NodeKind::Shift
            | NodeKind::Power
            | NodeKind::And
            | NodeKind::Nand
            | NodeKind::Or
            | NodeKind::Nor
            | NodeKind::Xor
            | NodeKind::Xnor => self.binary(frame, id),
        }
    }

    /// A number literal (`ConstantNode`).
    fn constant(&mut self, frame: &Frame<'_>, id: NodeId) -> Solved {
        self.budget.charge(1)?;
        literal::read(token_text(frame.tree, id), frame.base, self.precision())
            .map_err(|_| Stop::Silent)
    }

    /// The value of a name: a parameter, a constant, `rand`, `_` or a
    /// variable (`get_variable` along upstream's chain of parsers).
    fn lookup(&mut self, frame: &Frame<'_>, name: &str) -> Option<Number> {
        if let Some(index) = frame
            .parameters
            .iter()
            .position(|parameter| parameter == name)
        {
            return frame.arguments.get(index).cloned();
        }
        let precision = self.precision();
        if let Some(value) = constants::value(name, precision) {
            return Some(value);
        }
        let lowered = name.to_lowercase();
        if lowered == "rand"
            && let Some(stream) = self.random.as_deref_mut()
        {
            return Some(Number::random(precision, stream));
        }
        if lowered == "_"
            && let Some(answer) = self.environment.answer
        {
            return Some(answer.clone());
        }
        self.environment.variables.get(name).cloned()
    }

    /// A name's value, as [`Evaluator::lookup`] finds it, refused where it
    /// is an infinity or not a number -- what a store's file may hold.
    fn finite_lookup(
        &mut self,
        frame: &Frame<'_>,
        id: NodeId,
        name: &str,
    ) -> Result<Option<Number>, Stop> {
        self.lookup(frame, name)
            .map(|value| {
                value
                    .checked()
                    .map_err(|error| Stop::Failed(error.at(frame.tree.span(id))))
            })
            .transpose()
    }

    /// "Unknown variable" about a node.
    fn unknown_variable(frame: &Frame<'_>, id: NodeId, name: &str) -> Stop {
        Stop::Failed(
            Error::new(
                Kind::UnknownVariable,
                Text::with(text::UNKNOWN_VARIABLE, &[name]),
            )
            .at(frame.tree.span(id)),
        )
    }

    /// A variable, or the product of the one-letter variables its letters
    /// name (`VariableNode`).
    fn variable(&mut self, frame: &Frame<'_>, id: NodeId) -> Solved {
        self.budget.charge(1)?;
        let name = token_text(frame.tree, id);
        if let Some(value) = self.finite_lookup(frame, id, name)? {
            return Ok(value);
        }
        let mut value = Number::integer(self.precision(), 1);
        for letter in name.chars() {
            self.budget.charge(1)?;
            let factor = self
                .finite_lookup(frame, id, letter.encode_utf8(&mut [0; 4]))?
                .ok_or_else(|| Self::unknown_variable(frame, id, name))?;
            value = value.multiply(&factor);
        }
        Ok(value)
    }

    /// A variable to a superscript power: where it is a product of
    /// one-letter variables, its last letter alone (`VariableWithPowerNode`).
    fn variable_with_power(&mut self, frame: &Frame<'_>, id: NodeId) -> Solved {
        self.budget.charge(1)?;
        let tree = frame.tree;
        let power = literal::superscript_value(tree.node(id).value.as_deref().unwrap_or_default());
        let name = token_text(tree, id);
        if let Some(value) = self.finite_lookup(frame, id, name)? {
            return Ok(value.power_integral(&power, self.budget)?);
        }
        let mut value = Number::integer(self.precision(), 1);
        let mut letters = name.chars().peekable();
        while let Some(letter) = letters.next() {
            self.budget.charge(1)?;
            let mut factor = self
                .finite_lookup(frame, id, letter.encode_utf8(&mut [0; 4]))?
                .ok_or_else(|| Self::unknown_variable(frame, id, name))?;
            if letters.peek().is_none() {
                factor = factor.power_integral(&power, self.budget)?;
            }
            value = value.multiply(&factor);
        }
        Ok(value)
    }

    /// `name = expression` (`AssignNode`): the value, and in the
    /// expression itself the assignment, unless the name is a constant.
    fn assign(&mut self, frame: &Frame<'_>, id: NodeId) -> Solved {
        self.budget.charge(1)?;
        let tree = frame.tree;
        let node = tree.node(id);
        let target = operand(node.left)?;
        let name = token_text(tree, target);
        if tree
            .first_token(target)
            .is_some_and(|token| token.kind == TokenKind::Function)
        {
            let error = Error::new(
                Kind::Invalid,
                Text::with(text::ASSIGNMENT_TO_FUNCTION, &[name]),
            );
            return Err(Stop::Failed(error.at(tree.span(target))));
        }
        let right = operand(node.right)?;
        let value = self.solve(frame, right)?;
        self.budget.charge(1)?;
        if frame.root && !constants::is_constant(name) {
            self.effect = Some(Effect::Assignment {
                name: name.to_owned(),
                value: value.clone(),
            });
        }
        Ok(value)
    }

    /// `name(a; b) = expression @ description` (`AssignFunctionNode`):
    /// zero, and in the expression itself the definition.
    fn assign_function(&mut self, frame: &Frame<'_>, id: NodeId) -> Solved {
        self.budget.charge(1)?;
        let tree = frame.tree;
        let node = tree.node(id);
        let signature = tree.node(operand(node.left)?);
        let value_of = |id: Option<NodeId>| -> Result<&str, Stop> {
            Ok(tree.node(operand(id)?).value.as_deref().unwrap_or_default())
        };
        let written = format!(
            "{}({})={}",
            value_of(signature.left)?,
            value_of(signature.right)?,
            value_of(node.right)?
        );
        let definition = Definition::read(&written, frame.base).ok_or_else(Error::malformed)?;
        let function = define(definition, self.environment, self.budget)?;
        if frame.root {
            self.effect = Some(Effect::Definition(function));
        }
        Ok(Number::integer(self.precision(), 0))
    }

    /// A node of one operand (`RNode`): its operand, then the operation.
    fn unary(
        &mut self,
        frame: &Frame<'_>,
        id: NodeId,
        operation: impl FnOnce(&mut Self, &Number) -> Result<Number, Error>,
    ) -> Solved {
        self.budget.charge(1)?;
        let tree = frame.tree;
        let right = operand(tree.node(id).right)?;
        let value = self.solve(frame, right)?;
        self.budget.charge(1)?;
        let result = operation(self, &value).and_then(Number::checked);
        result.map_err(|error| Stop::Failed(spanned(error, tree.operands_span(right, right))))
    }

    /// The degree of a root: fixed, or as its sub- or superscript token
    /// writes it (`RootNode.solve_r`).
    fn root_degree(tree: &Tree, degree: i64, degree_token: Option<usize>) -> Result<i64, Error> {
        let Some(token) = degree_token.map(|token| &tree.tokens[token]) else {
            return Ok(degree);
        };
        // The lexer makes a sub- or superscript token of such digits alone.
        let written = if token.kind == TokenKind::Superscript {
            literal::superscript_value(&token.text)
        } else {
            literal::subscript_value(&token.text).unwrap_or_default()
        };
        let Some(degree) = written.to_i64() else {
            return Err(exhausted(text::ROOT_TOO_LARGE).at(token.span.clone()));
        };
        if degree == 0 {
            return Err(Error::mathematical(text::ZEROTH_ROOT).at(token.span.clone()));
        }
        Ok(degree)
    }

    /// A node of two operands (`LRNode`).
    fn binary(&mut self, frame: &Frame<'_>, id: NodeId) -> Solved {
        self.budget.charge(1)?;
        let tree = frame.tree;
        let node = tree.node(id);
        let (left, right) = (operand(node.left)?, operand(node.right)?);
        let left_value = self.solve(frame, left)?;
        self.budget.charge(1)?;
        let right_value = self.solve(frame, right)?;
        self.budget.charge(1)?;
        let repeatable = match node.kind {
            NodeKind::Add { .. }
            | NodeKind::Subtract { .. }
            | NodeKind::Divide
            | NodeKind::Shift => true,
            NodeKind::Multiply => !node.tokens.is_empty(),
            _ => false,
        };
        if frame.root && repeatable && tree.root == Some(id) {
            let operator = token_text(tree, id).to_owned();
            self.last_operation = Some(LastOperation {
                operator,
                operand: right_value.clone(),
            });
        }
        let result = match node.kind {
            NodeKind::Divide => left_value
                .divide(&right_value)
                .map_err(|error| spanned(error, tree.operands_span(right, right))),
            _ => self.apply_binary(frame, id, &left_value, &right_value),
        };
        result
            .and_then(Number::checked)
            .map_err(|error| Stop::Failed(spanned(error, tree.operands_span(left, right))))
    }

    /// The operation of a node of two operands (`solve_lr`).
    fn apply_binary(
        &mut self,
        frame: &Frame<'_>,
        id: NodeId,
        left: &Number,
        right: &Number,
    ) -> Result<Number, Error> {
        let word_size = self.environment.settings.word_size;
        let precision = self.precision();
        match &frame.tree.node(id).kind {
            NodeKind::Add { percentage: false } => Ok(left.add(right)),
            NodeKind::Add { percentage: true } => Ok(left.multiply(
                &right
                    .add(&Number::integer(precision, 100))
                    .quotient_integer(100),
            )),
            NodeKind::Subtract { percentage: false } => Ok(left.subtract(right)),
            NodeKind::Subtract { percentage: true } => Ok(left.multiply(
                &right
                    .add(&Number::integer(precision, -100))
                    .quotient_integer(-100),
            )),
            NodeKind::Multiply => Ok(left.multiply(right)),
            NodeKind::Shift => match frame.tree.first_token(id).map(|token| token.kind) {
                Some(TokenKind::ShiftLeft) => left.shift_left(right, word_size),
                Some(TokenKind::ShiftRight) => left.shift_right(right, word_size),
                _ => left.shift_right_unsigned(right, word_size),
            },
            NodeKind::Power => left.power(right, self.budget),
            NodeKind::And => left.and(right, self.budget),
            NodeKind::Nand => left.nand(right, word_size, self.budget),
            NodeKind::Or => left.or(right, self.budget),
            NodeKind::Nor => left.nor(right, word_size, self.budget),
            NodeKind::Xor => left.xor(right, self.budget),
            _ => left.xnor(right, word_size, self.budget),
        }
    }

    /// `x mod y`, and `a^n mod m` as a modular exponentiation
    /// (`ModulusDivideNode`).
    fn modulus(&mut self, frame: &Frame<'_>, id: NodeId) -> Solved {
        self.budget.charge(1)?;
        let tree = frame.tree;
        let node = tree.node(id);
        let (left, right) = (operand(node.left)?, operand(node.right)?);
        let result = if let Some((base, exponent)) = Self::power_operands(tree, left) {
            let base = self.solve(frame, base)?;
            self.budget.charge(1)?;
            let exponent = match exponent {
                Exponent::Node(exponent) => self.solve(frame, exponent)?,
                Exponent::Superscript(power) => {
                    Number::of_rational(self.precision(), Rational::from(power))
                }
            };
            self.budget.charge(1)?;
            let modulus = self.solve(frame, right)?;
            base.modular_exponentiation(&exponent, &modulus, self.budget)
        } else {
            let left_value = self.solve(frame, left)?;
            self.budget.charge(1)?;
            let right_value = self.solve(frame, right)?;
            left_value.modulus(&right_value)
        };
        result
            .and_then(Number::checked)
            .map_err(|error| Stop::Failed(spanned(error, tree.operands_span(left, right))))
    }

    /// The base and exponent of a power left of `mod`: `a^n`, or `a` to a
    /// superscript power.
    fn power_operands(tree: &Tree, id: NodeId) -> Option<(NodeId, Exponent)> {
        let power = tree.node(id);
        let (base, exponent) = (power.left?, power.right?);
        match power.kind {
            NodeKind::Power => Some((base, Exponent::Node(exponent))),
            NodeKind::PowerInteger if tree.node(exponent).kind == NodeKind::Name => Some((
                base,
                Exponent::Superscript(literal::superscript_value(token_text(tree, exponent))),
            )),
            _ => None,
        }
    }

    /// `x` to a superscript power (`XPowYIntegerNode`): where `x` is no
    /// value, as in `2\u{b2}\u{b2}`, its superscript is.
    fn power_integer(&mut self, frame: &Frame<'_>, id: NodeId) -> Solved {
        self.budget.charge(1)?;
        let tree = frame.tree;
        let node = tree.node(id);
        let (left, right) = (operand(node.left)?, operand(node.right)?);
        let base = match self.solve(frame, left) {
            Err(Stop::Silent) => Number::of_rational(
                self.precision(),
                Rational::from(literal::superscript_value(token_text(tree, left))),
            ),
            solved => solved?,
        };
        let power = match tree.first_token(right) {
            Some(token) => literal::superscript_value(&token.text),
            None => self.solve(frame, right)?.to_big_integer(),
        };
        let result = base
            .power_integral(&power, self.budget)
            .and_then(Number::checked);
        result.map_err(|error| Stop::Failed(spanned(error, tree.operands_span(left, right))))
    }

    /// A function call (`FunctionNode`): its arguments, the function, and
    /// a superscript power of the result.
    fn function(&mut self, frame: &Frame<'_>, id: NodeId) -> Solved {
        self.budget.charge(1)?;
        let tree = frame.tree;
        let node = tree.node(id);
        let (name_node, arguments_node) = (operand(node.left)?, operand(node.right)?);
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
        let span = tree.span(arguments_node);
        let arguments = self.arguments(frame, arguments_node, &span)?;
        if arguments.is_empty() {
            let error = Error::new(
                Kind::Mathematical,
                Text::with(text::FUNCTION_MISSING_ARGUMENTS, &[&name]),
            );
            return Err(Stop::Failed(error.at(tree.span(name_node))));
        }
        let value = self.call(&name, arguments, tree.span(name_node), &span)?;
        if frame.root
            && tree.root == Some(id)
            && power == 1
            && let Some(Function::Builtin(builtin)) = self.environment.functions.get(&name)
        {
            self.form = builtin.form;
        }
        let result = if power == 1 {
            Ok(value)
        } else {
            value.power_integral(&power, self.budget)
        };
        result
            .and_then(Number::checked)
            .map_err(|error| Stop::Failed(spanned(error, span)))
    }

    /// The values of a call's arguments: each argument tree's, and the
    /// base `log 2 (8)` writes; or the value of the one argument written
    /// without brackets.
    fn arguments(
        &mut self,
        frame: &Frame<'_>,
        id: NodeId,
        span: &Range<usize>,
    ) -> Result<Vec<Number>, Stop> {
        let NodeKind::FunctionArguments { arguments, base } = &frame.tree.node(id).kind else {
            return Ok(vec![self.solve(frame, id)?]);
        };
        let mut values = Vec::with_capacity(arguments.len() + 1);
        for argument in arguments {
            self.budget.charge(1)?;
            let value = match argument {
                Ok(tree) => {
                    let inner = Frame {
                        tree,
                        root: false,
                        ..*frame
                    };
                    self.tree_value(&inner)
                }
                Err(error) => Err(error.clone()),
            };
            values.push(value.map_err(|error| error.at(span.clone()))?);
        }
        if let Some(base) = base {
            let value =
                literal::read(base, frame.base, self.precision()).map_err(|_| Stop::Silent)?;
            values.push(value);
        }
        Ok(values)
    }

    /// Calls a function by name with its arguments' count checked
    /// (`FunctionManager.evaluate_function`).
    fn call(
        &mut self,
        name: &str,
        mut arguments: Vec<Number>,
        name_span: Range<usize>,
        span: &Range<usize>,
    ) -> Solved {
        let environment = self.environment;
        let lowered = name.to_lowercase();
        let mut name = name;
        if let Some(base) = lowered
            .strip_prefix("log")
            .filter(|digits| !digits.is_empty())
            .and_then(literal::subscript_value)
        {
            if arguments.len() > 1 {
                return Err(Stop::Failed(Error::new(
                    Kind::Mathematical,
                    Text::with(text::FUNCTION_ONE_ARGUMENT, &[name]),
                )));
            }
            arguments.push(Number::of_rational(self.precision(), Rational::from(base)));
            name = "log";
        }
        let Some(function) = environment.functions.get(name) else {
            let error = Error::new(
                Kind::UnknownFunction,
                Text::with(text::FUNCTION_NOT_DEFINED, &[name]),
            );
            return Err(Stop::Failed(error.at(name_span)));
        };
        let (count, open) = function.arity();
        let message = if lowered == "log" {
            (arguments.len() > 2).then(|| Text::with(text::FUNCTION_ONE_OR_TWO_ARGUMENTS, &[name]))
        } else if lowered == "stdev" || lowered == "var" {
            (arguments.len() == 1)
                .then(|| Text::with(text::FUNCTION_TWO_ARGUMENTS_AT_LEAST, &[name]))
        } else {
            (arguments.len() != count && count != 0 && !open).then(|| Text {
                message: text::FUNCTION_ARGUMENT_COUNT,
                count: Some(u64::try_from(count).unwrap_or(u64::MAX)),
                arguments: vec![name.to_owned(), count.to_string()],
            })
        };
        if let Some(message) = message {
            return Err(Stop::Failed(Error::new(Kind::Mathematical, message)));
        }
        match function {
            Function::Builtin(function) => {
                let settings = &environment.settings;
                let context = Context {
                    angle: settings.angle,
                    word_size: settings.word_size,
                };
                Ok(builtin::evaluate(
                    function,
                    &arguments,
                    context,
                    self.budget,
                )?)
            }
            Function::User(function) => self.call_user(function, &arguments, span),
        }
    }

    /// Calls a user function: its expression's tree, its parameters bound
    /// to the arguments, one call deeper (`MathFunction.evaluate`).
    fn call_user(
        &mut self,
        function: &UserFunction,
        arguments: &[Number],
        span: &Range<usize>,
    ) -> Solved {
        if self.calls >= self.budget.limits().call_depth {
            let error = Error::new(
                Kind::ResourceLimit,
                Text::with(text::FUNCTION_RECURSION, &[function.name()]),
            );
            return Err(Stop::Failed(error.at(span.clone())));
        }
        let definition = function.definition();
        let frame = Frame {
            tree: function.body(),
            parameters: &definition.parameters,
            arguments,
            base: definition.base,
            root: false,
        };
        self.calls += 1;
        let value = self.tree_value(&frame);
        self.calls -= 1;
        value.map_err(|error| Stop::Failed(error.at(span.clone())))
    }

    /// `x in hex` (`ConvertBaseNode`): the value, and in the expression
    /// itself the base it is to be shown in.
    fn convert_base(&mut self, frame: &Frame<'_>, id: NodeId) -> Solved {
        self.budget.charge(1)?;
        let tree = frame.tree;
        let node = tree.node(id);
        let (left, right) = (operand(node.left)?, operand(node.right)?);
        let Some(base) = base_of(token_text(tree, right)) else {
            let error = Error::new(Kind::UnknownConversion, Text::of(text::UNKNOWN_CONVERSION));
            return Err(Stop::Failed(error.at(tree.span(id))));
        };
        if frame.root {
            self.representation_base = Some(base);
        }
        self.solve(frame, left)
    }

    /// `x unit in unit` (`ConvertNumberNode`).
    fn convert_number(&mut self, frame: &Frame<'_>, id: NodeId) -> Solved {
        self.budget.charge(1)?;
        let tree = frame.tree;
        let node = tree.node(id);
        let (from, to) = (operand(node.left)?, operand(node.right)?);
        let value = self.solve(frame, operand(tree.node(from).left)?)?;
        let (from_symbol, to_symbol) = (token_text(tree, from), token_text(tree, to));
        match self
            .environment
            .units
            .convert(&value, from_symbol, to_symbol)
        {
            Ok(converted) => Ok(converted.checked()?),
            Err(units::Error::UnknownUnit { symbol }) => {
                let at = if symbol == from_symbol { from } else { to };
                let error = Error::new(
                    Kind::UnknownUnit,
                    Text::with(text::UNKNOWN_UNIT, &[&symbol]),
                );
                Err(Stop::Failed(error.at(tree.span(at))))
            }
            Err(units::Error::Incompatible) => Err(Stop::Failed(Error::new(
                Kind::UnknownConversion,
                Text::of(text::UNKNOWN_CONVERSION),
            ))),
        }
    }
}

/// The exponent of a power left of `mod`.
enum Exponent {
    /// The node of `a^n`'s `n`.
    Node(NodeId),
    /// A superscript's value.
    Superscript(Integer),
}
