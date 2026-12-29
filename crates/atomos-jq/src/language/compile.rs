// SPDX-License-Identifier: Apache-2.0
//
// From jaq-core 3.1.2's `src/compile.rs` by Michael Faerber, under the MIT
// licence, whose notice is in this crate's ATTRIBUTION.md; adopted and
// changed for atomos as roadmap M24.46 records.

//! Follows `jaq-core`: `src/compile.rs`; module files refused, patterns' names
//! written out, and an object's entries and a string's parts summed as a
//! balanced tree.
//!
//! Program compilation.

use std::collections::{BTreeMap, BTreeSet};

use crate::language::load::lex::StrPart;
use crate::language::load::{self, parse};
use crate::language::{Bind as Arg, ops, path};

type NativeId = usize;
type ModId = usize;
type VarId = usize;
type VarSkip = usize;
type Arity = usize;

/// Function from a value to a stream of value results.
#[derive(Debug, Clone)]
pub(crate) struct Filter<F> {
    /// Program graph, implemented as lookup table
    pub(crate) lut: Lut<F>,
    /// Entry point into the program graph
    pub(crate) id: TermId,
}

/// Index of a term in the look-up table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct TermId(
    /// The index of the term in [`Lut::terms`].
    pub(crate) usize,
);

/// Look-up table for terms and functions.
#[derive(Debug, Clone)]
pub(crate) struct Lut<F> {
    /// `terms[tid]` yields the term corresponding to the term ID `tid`
    pub(crate) terms: Vec<Term>,
    /// `funs[nid]` yields the native function with the native ID `nid`
    pub(crate) funs: Vec<F>,
}

impl<F> Lut<F> {
    fn map_funs<F2>(self, f: impl Fn(F) -> F2) -> Lut<F2> {
        Lut {
            funs: self.funs.into_iter().map(f).collect(),
            terms: self.terms,
        }
    }

    fn insert_term(&mut self, t: Term) -> TermId {
        let tid = self.terms.len();
        self.terms.push(t);
        TermId(tid)
    }
}

/// How to call a filter implemented by definition.
///
/// This is important to achieve tail-call optimisation (TCO).
/// In particular, a *tail call* is any call to an ancestor from
/// a position where the output is returned as-is by the ancestor.
///
/// See
/// [`Compiler::term`] for a list of filters that return outputs of sub-filters as-is, and
/// [`Locals::call`] for how the [`CallType`] is determined.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CallType {
    /// Run filter and return its outputs as-is
    Inline,
    /// Return exception that encodes filter ID, arguments and input (tail call)
    Throw,
    /// Run filter and expand thrown exceptions that match the filter ID
    CatchOne,
    /// Run filter and expand thrown exceptions
    CatchAll,
}

/// A compiled term, whose sub-terms are of type `T`.
#[derive(Debug, Clone, Default)]
pub(crate) enum Term<T = TermId> {
    #[default]
    /// Identity (`.`)
    Id,
    /// Recursion (`..`)
    Recurse,
    /// Conversion of the input to a string, as in string interpolation (`"\(.)"`)
    ToString,

    /// Integer
    Int(isize),
    /// Number that is no integer, as written
    Num(String),
    /// String
    Str(String),
    /// Array construction (`[f]`)
    Arr(T),
    /// Empty object (`{}`)
    ObjEmpty,
    /// Singleton object (`{f: g}`)
    ObjSingle(T, T),

    /// Bound variable (`$x`), label (`label $x`), or filter argument (`a`)
    Var(VarId),

    /// Call to a filter (`filter`, `filter(...)`)
    CallDef(TermId, Box<[Arg<T>]>, VarSkip, CallType),

    /// Call to a native filter
    Native(NativeId, Box<[Arg<T>]>),

    /// Binding of a break label (`label $x | f`)
    Label(T),
    /// Negation operation (`-f`)
    Neg(T),
    /// Variable binding (`f as $x | g`) if identifier (`x`) is given, otherwise
    /// application (`f | g`)
    Pipe(T, Option<Pattern<T>>, T),
    /// Concatenation (`f, g`)
    Comma(T, T),
    /// Assignment (`f = g`)
    Assign(T, T),
    /// Update-assignment (`f |= g`)
    Update(T, T),
    /// Arithmetical update-assignment (`f += g`, `f -= g`, `f *= g`, `f /= g`, `f %= g`)
    UpdateMath(T, ops::Math, T),
    /// Alternation update-assignment (`f //= g`)
    UpdateAlt(T, T),
    /// Logical operation (`f and g`, `f or g`)
    Logic(T, bool, T),
    /// Arithmetical operation (`f + g`, `f - g`, `f * g`, `f / g`, `f % g`)
    Math(T, ops::Math, T),
    /// Comparison operation (`f < g`, `f <= g`, `f > g`, `f >= g`, `f == g`, `f != g`)
    Cmp(T, ops::Cmp, T),
    /// Alternation (`f // g`)
    Alt(T, T),
    /// Try-catch (`try f catch g`)
    TryCatch(T, T),
    /// If-then-else (`if f then g else h end`)
    Ite(T, T, T),
    /// `reduce` and `foreach`
    ///
    ///  Assuming that `xs` evaluates to `x0`, `x1`, ..., `xn`,
    /// `reduce xs as $x (init; f)` evaluates to
    ///
    /// ~~~ text
    /// init
    /// | x0 as $x | f
    /// | ...
    /// | xn as $x | f
    /// ~~~
    ///
    /// and `foreach xs as $x (init; f; project)` evaluates to
    ///
    /// ~~~ text
    /// init |
    /// x0 as $x | f | project,
    /// ...
    /// xn as $x | f | project,
    /// empty
    /// ~~~
    Fold(T, Pattern<T>, T, T, Fold<T>),
    /// Path (`f[g]`, `f.a?`)
    Path(T, path::Path<T>),
}

/// Which fold a [`Term::Fold`] is.
#[derive(Debug, Clone)]
pub(crate) enum Fold<T> {
    /// `reduce`
    Reduce,
    /// `foreach`, with its projection if it has one
    Foreach(Option<T>),
}

/// A pattern that binds variables, such as `$x` or `[$x, {a: $y}]`.
#[derive(Debug, Clone)]
pub(crate) enum Pattern<F> {
    /// A variable, bound to the whole value
    Var,
    /// An array or object pattern: each index with the pattern its value is bound to
    Index(Vec<(F, Self)>),
}

/// Compilation error.
pub(crate) type Error<S> = (S, Undefined);

/// Compilation errors.
pub(crate) type Errors<S, P> = load::Errors<S, P, Vec<Error<S>>>;

/// Type of an undefined symbol.
#[derive(Debug)]
pub(crate) enum Undefined {
    /// module
    Mod,
    /// variable
    Var,
    /// label variable
    Label,
    /// filter with arity
    Filter(Arity),
}

impl Undefined {
    /// String representation of an unexpected symbol type.
    pub(crate) fn as_str(&self) -> &'static str {
        match self {
            Self::Var => "variable",
            Self::Mod => "module",
            Self::Label => "label",
            Self::Filter(_arity) => "filter",
        }
    }
}

/// jq program compiler.
///
/// This contains strings of type `S` and native functions of type `F`.
pub(crate) struct Compiler<S, F> {
    lut: Lut<(Sig<S>, F)>,

    /// `mod_map[mid]` yields all top-level definitions contained inside a module with ID `mid`
    mod_map: Vec<Vec<Def<S>>>,

    /// the modules the module being compiled includes; no module is imported,
    /// as no module is read from files ([`load::Unsupported`])
    included_mods: Vec<ModId>,

    global_vars: Vec<S>,

    locals: Locals<S>,

    errs: Vec<Error<S>>,
}

type Def<S> = (Sig<S>, TermId, Tr);

impl<S, F> Default for Compiler<S, F> {
    fn default() -> Self {
        Self {
            lut: Lut {
                terms: Vec::new(),
                funs: Vec::new(),
            },
            mod_map: Vec::new(),
            included_mods: Vec::new(),
            global_vars: Vec::new(),
            locals: Locals::default(),
            errs: Vec::new(),
        }
    }
}

#[derive(Debug, Clone)]
struct Sig<S, A = Arg> {
    name: S,
    // we could analyse for each argument whether it is TR, and
    // use this when converting args at callsite
    args: Box<[A]>,
}

fn bind_from<T>(s: &str, x: T) -> Arg<T> {
    if s.starts_with('$') {
        Arg::Var(x)
    } else {
        Arg::Fun(x)
    }
}

/// Bind the arguments `args` of a call as its definition binds them, by `binds`.
///
/// A call is only resolved to a definition of as many arguments as it has.
fn binds<T, U: Copy>(binds: &[Arg<T>], args: &[U]) -> Box<[Arg<U>]> {
    let args = binds.iter().zip(args);
    args.map(|(bind, id)| bind.as_ref().map(|_| *id)).collect()
}

impl<S: Eq, A> Sig<S, A> {
    fn matches(&self, name: &S, args: &[TermId]) -> bool {
        *name == self.name && args.len() == self.args.len()
    }
}

/// Store a map of vectors plus the sum of the lengths of all vectors.
struct MapVecLen<S> {
    bound: MapVec<S, usize>,
    total: usize,
}

impl<S> Default for MapVecLen<S> {
    fn default() -> Self {
        Self {
            bound: MapVec::default(),
            total: 0,
        }
    }
}

impl<S: Ord> MapVecLen<S> {
    fn push(&mut self, name: S) {
        self.total += 1;
        self.bound.push(name, self.total);
    }

    fn pop(&mut self, name: &S) {
        self.bound.pop(name);
        self.total -= 1;
    }
}

enum Fun<S> {
    Arg,
    Parent(Box<[Arg<S>]>, TermId),
    /// Tr stores which tail-recursive calls the sibling can return
    Sibling(Box<[Arg<S>]>, TermId, Tr),
}

/// Single binding.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Bind<V, L = V, F = V> {
    /// binding to a variable
    Var(V),
    /// binding to a break label
    Label(L),
    /// binding to a filter
    Fun(F),
}

struct Locals<S> {
    // usize = number of vars
    funs: MapVec<(S, Arity), (Fun<S>, usize)>,
    vars: MapVecLen<Bind<S>>,
}

impl<S> Default for Locals<S> {
    fn default() -> Self {
        Self {
            funs: MapVec::default(),
            vars: MapVecLen::default(),
        }
    }
}

/// Mapping from `K` to sequence of `V`.
struct MapVec<K, V>(BTreeMap<K, Vec<V>>);

impl<K, V> Default for MapVec<K, V> {
    fn default() -> Self {
        Self(BTreeMap::new())
    }
}

impl<K: Ord, V> MapVec<K, V> {
    fn push(&mut self, k: K, v: V) {
        self.0.entry(k).or_default().push(v);
    }

    fn pop(&mut self, k: &K) -> Option<V> {
        let vs = self.0.get_mut(k)?;
        let v = vs.pop()?;
        if vs.is_empty() {
            self.0.remove(k);
        }
        Some(v)
    }

    fn get_last(&self, k: &K) -> Option<&V> {
        self.0.get(k)?.last()
    }
}

impl<S: Copy + Ord> Locals<S> {
    fn push_sibling(&mut self, name: S, args: Box<[Arg<S>]>, id: TermId, tr: Tr) {
        self.funs.push(
            (name, args.len()),
            (Fun::Sibling(args, id, tr), self.vars.total),
        );
    }

    /// Remove the sibling `name` of `arity` arguments, the latest bound by that name and arity.
    fn pop_sibling(&mut self, name: S, arity: Arity) {
        self.funs.pop(&(name, arity));
    }

    fn push_parent(&mut self, name: S, args: Box<[Arg<S>]>, id: TermId) {
        let vars = self.vars.total;

        for arg in &args {
            match arg {
                Arg::Var(v) => self.vars.push(Bind::Var(*v)),
                Arg::Fun(f) => self.push_arg(*f),
            }
        }

        self.funs
            .push((name, args.len()), (Fun::Parent(args, id), vars));
    }

    /// Remove the parent `name` and the arguments `args` it bound, as [`Self::push_parent`]
    /// bound them.
    fn pop_parent(&mut self, name: S, args: &[Arg<S>]) {
        self.funs.pop(&(name, args.len()));
        for arg in args.iter().rev() {
            match arg {
                Arg::Var(v) => self.vars.pop(&Bind::Var(*v)),
                Arg::Fun(f) => self.pop_arg(*f),
            }
        }
    }

    fn push_arg(&mut self, name: S) {
        self.vars.push(Bind::Fun(name));
        self.funs.push((name, 0), (Fun::Arg, self.vars.total));
    }

    fn pop_arg(&mut self, name: S) {
        self.funs.pop(&(name, 0));
        self.vars.pop(&Bind::Fun(name));
    }

    /// Call `f(f_1; ...; f_n)`, allowing tail-recursive calls to `tr`.
    fn call(&self, name: S, args: &[TermId], tr: &Tr) -> Option<(Term, Tr)> {
        Some(match self.funs.get_last(&(name, args.len()))? {
            (Fun::Arg, vars) => (Term::Var(self.vars.total - *vars), Tr::new()),
            // we   may only return tail-recursive calls to `tr` and call a sibling
            // that may only return tail-recursive calls to `tr_`
            (Fun::Sibling(args_, id, tr_), vars) => {
                let mut tr_ = tr_.clone();
                // does the sibling return tail-recursive calls to itself?
                let rec = tr_.remove(id);
                // are all remaining tail-recursive calls from the sibling permitted?
                let typ = if tr_.is_subset(tr) {
                    if rec {
                        CallType::CatchOne
                    } else {
                        CallType::Inline
                    }
                } else {
                    tr_ = Tr::new();
                    CallType::CatchAll
                };
                let vars = self.vars.total - *vars;
                (Term::CallDef(*id, binds(args_, args), vars, typ), tr_)
            }
            (Fun::Parent(args_, id), vars) => {
                // if we can return a tail-recursive call to the parent
                let (typ, tr_) = if tr.contains(id) {
                    (CallType::Throw, Tr::from([*id]))
                } else {
                    (CallType::CatchAll, Tr::new())
                };
                let vars = self.vars.total - *vars;
                (Term::CallDef(*id, binds(args_, args), vars, typ), tr_)
            }
        })
    }
}

// any ID in Tr is an ID of a function f, and
// any call to some `f` in Tr from the current position is *not* tail-recursive
type Tr = BTreeSet<TermId>;

impl<'s, F> Compiler<&'s str, F> {
    /// Supply functions with given signatures.
    pub(crate) fn with_funs(
        mut self,
        funs: impl IntoIterator<Item = (&'s str, Box<[Arg]>, F)>,
    ) -> Self {
        self.lut.funs = funs
            .into_iter()
            .map(|(name, args, f)| (Sig { name, args }, f))
            .collect();
        self
    }

    /// Assume the existence of global variables with given names.
    ///
    /// The names all have to start with `$`.
    /// For execution, the corresponding values have to be provided via
    /// [`crate::language::Ctx::new`].
    pub(crate) fn with_global_vars(self, global_vars: impl IntoIterator<Item = &'s str>) -> Self {
        Self {
            global_vars: global_vars.into_iter().collect(),
            ..self
        }
    }

    /// Compile the given modules.
    pub(crate) fn compile<P>(
        mut self,
        mods: load::Modules<&'s str, P>,
    ) -> Result<Filter<F>, Errors<&'s str, P>> {
        let mut errs = Vec::new();
        for (file, module) in mods.deps {
            let defs = self.open_module(module);
            let defs = self.module(defs);
            self.mod_map.push(defs);
            self.close_module(file, &mut errs);
        }
        let (file, module) = mods.main;
        let main = self.open_module(module);
        let id = self.iterm(main);
        self.close_module(file, &mut errs);

        let lut = self.lut.map_funs(|(_sig, f)| f);
        if errs.is_empty() {
            Ok(Filter { lut, id })
        } else {
            Err(errs)
        }
    }

    fn with_label<T>(&mut self, label: &'s str, f: impl FnOnce(&mut Self) -> T) -> T {
        self.locals.vars.push(Bind::Label(label));
        let y = f(self);
        self.locals.vars.pop(&Bind::Label(label));
        y
    }

    fn with_vars<T>(&mut self, vars: &[&'s str], f: impl FnOnce(&mut Self) -> T) -> T {
        for v in vars {
            self.locals.vars.push(Bind::Var(*v));
        }
        let y = f(self);
        for v in vars.iter().rev() {
            self.locals.vars.pop(&Bind::Var(*v));
        }
        y
    }

    fn open_module<B>(&mut self, m: load::Module<B>) -> B {
        self.included_mods = m.mods;
        m.body
    }

    fn close_module<P>(&mut self, file: load::File<&'s str, P>, errs: &mut Errors<&'s str, P>) {
        if !self.errs.is_empty() {
            errs.push((file, std::mem::take(&mut self.errs)));
        }
    }

    /// Compile a definition and bind it as a sibling of the definitions that follow it.
    fn open_def(&mut self, def: parse::Def<&'s str>, tr: &Tr) -> Def<&'s str> {
        let args: Box<[_]> = def.args.iter().map(|a| bind_from(a, *a)).collect();
        let (sig, id, tr_) = self.def(def, tr);
        self.locals.push_sibling(sig.name, args, id, tr_.clone());
        (sig, id, tr_)
    }

    /// Unbind a sibling that [`Self::open_def`] bound.
    fn close_def(&mut self, (sig, ..): &Def<&'s str>) {
        self.locals.pop_sibling(sig.name, sig.args.len());
    }

    fn module(&mut self, defs: Vec<parse::Def<&'s str>>) -> Vec<Def<&'s str>> {
        let siblings = defs.into_iter().map(|def| self.open_def(def, &Tr::new()));
        let siblings: Vec<_> = siblings.collect();
        for sibling in siblings.iter().rev() {
            self.close_def(sibling);
        }
        siblings
    }

    /// Compile a definition LHS.
    fn def(&mut self, d: parse::Def<&'s str>, tr: &Tr) -> (Sig<&'s str>, TermId, Tr) {
        // insert placeholder
        let id = self.lut.insert_term(Term::default());
        let args: Box<[_]> = d.args.iter().map(|a| bind_from(a, *a)).collect();

        self.locals.push_parent(d.name, args.clone(), id);
        let mut tr = tr.clone();
        // any function can call itself tail-recursively
        tr.insert(id);
        let (body, tr_) = self.term(d.body, &tr);
        self.lut.terms[id.0] = body;
        self.locals.pop_parent(d.name, &args);
        let sig = Sig {
            name: d.name,
            args: d.args.iter().map(|a| bind_from(a, ())).collect(),
        };
        (sig, id, tr_)
    }

    /// Compile a term that may call any function in `tr` tail-recursively.
    ///
    /// Returns which of the functions in `tr` it actually calls tail-recursively.
    /// The output `Tr` must be a subset of the input `Tr`.
    ///
    /// The following filters return the outputs of the filters `F` or `G` as-is:
    ///
    /// - `F, G`
    /// - `f // G`
    /// - `f as ... | G`
    /// - `f        | G`
    /// - `if p then F else G end`
    /// - `foreach fx as ... (init; f; G)`
    /// - `def x: f; G`
    ///
    /// All other filters do not return outputs of sub-filters as-is.
    fn term(&mut self, t: parse::Term<&'s str>, tr: &Tr) -> (Term, Tr) {
        use parse::Term::{
            Arr, BinOp, Break, Call, Def, Fold, Id, IfThenElse, Label, Neg, Num, Obj, Path,
            Recurse, Str, TryCatch, Var,
        };
        let t = match t {
            Id => Term::Id,
            Recurse => Term::Recurse,
            Arr(t) => Term::Arr(self.iterm(t.map_or_else(|| Call("!empty", Vec::new()), |t| *t))),
            Neg(t) => Term::Neg(self.iterm(*t)),
            Label(x, t) => Term::Label(self.with_label(x, |c| c.iterm(*t))),
            Break(x) => self.break_(x),
            IfThenElse(if_thens, else_) => return self.if_then_else(if_thens, else_, tr),
            Var(x) => self.var(x),
            Call(name, args) => {
                let args: Box<[_]> = args.into_iter().map(|t| self.iterm(t)).collect();
                if let Some((module, _name)) = name.split_once("::") {
                    self.call_mod(module)
                } else {
                    return self.call(name, &args, tr);
                }
            }
            Def(defs, t) => {
                let siblings: Vec<_> = defs.into_iter().map(|def| self.open_def(def, tr)).collect();
                let (t, tr_) = self.term(*t, tr);
                for sibling in siblings.iter().rev() {
                    self.close_def(sibling);
                }

                return (t, tr_);
            }
            Num(n) => n.parse().map_or_else(|_| Term::Num(n.into()), Term::Int),
            TryCatch(try_, catch) => {
                let catch = catch.map_or_else(|| Call("!empty", Vec::new()), |t| *t);
                Term::TryCatch(self.iterm(*try_), self.iterm(catch))
            }
            Fold(name, xs, pat, args) => return self.fold(name, *xs, pat, args, tr),
            BinOp(l, op, r) => return self.bin_op(*l, op, *r, tr),
            Path(t, path) => {
                let t = self.iterm(*t);
                let path = path.0.into_iter();
                let path = path.map(|(p, opt)| (p.map(|f| self.iterm(f)), opt));
                Term::Path(t, path::Path(path.collect()))
            }
            Str(fmt, parts) => self.str_(fmt, parts),
            Obj(o) => {
                let kvs = o.into_iter().map(|(k, v)| self.obj_entry(k, v)).collect();
                self.sum_or(|| Term::ObjEmpty, kvs)
            }
        };
        (t, Tr::new())
    }

    /// Compile `if if_1 then then_1 elif ... else else_ end`.
    fn if_then_else(
        &mut self,
        if_thens: Vec<(parse::Term<&'s str>, parse::Term<&'s str>)>,
        else_: Option<Box<parse::Term<&'s str>>>,
        tr: &Tr,
    ) -> (Term, Tr) {
        let f = |(if_, then_)| (self.iterm(if_), self.iterm_tr(then_, tr));
        let if_thens: Vec<_> = if_thens.into_iter().map(f).collect();
        let else_ = else_.map_or((Term::Id, Tr::new()), |else_| self.term(*else_, tr));
        if_thens.into_iter().rev().fold(else_, |acc, (if_, then_)| {
            let else_ = self.lut.insert_term(acc.0);
            let tr_ = then_.1.union(&acc.1).copied().collect();
            (Term::Ite(if_, then_.0, else_), tr_)
        })
    }

    /// Compile `reduce xs as pat (init; update)` or `foreach xs as pat (init; update; proj)`.
    fn fold(
        &mut self,
        name: &'s str,
        xs: parse::Term<&'s str>,
        pat: parse::Pattern<&'s str>,
        args: Vec<parse::Term<&'s str>>,
        tr: &Tr,
    ) -> (Term, Tr) {
        let arity = args.len();
        let mut args = args.into_iter();
        let (Some(init), Some(update)) = (args.next(), args.next()) else {
            return (self.fail(name, Undefined::Filter(arity)), Tr::new());
        };
        let vars: Vec<_> = pat.vars().copied().collect();
        let xs = self.iterm(xs);
        let pat = self.pattern(pat);
        let init = self.iterm(init);
        let update = self.with_vars(&vars, |c| c.iterm(update));

        match (name, args.next(), args.next()) {
            ("reduce", None, None) => (Term::Fold(xs, pat, init, update, Fold::Reduce), Tr::new()),
            ("foreach", proj, None) => {
                let (proj, tr_) = proj
                    .map(|p| self.with_vars(&vars, |c| c.iterm_tr(p, tr)))
                    .unzip();
                let tr_ = tr_.unwrap_or_default();
                (Term::Fold(xs, pat, init, update, Fold::Foreach(proj)), tr_)
            }
            _ => (self.fail(name, Undefined::Filter(arity)), Tr::new()),
        }
    }

    /// Compile a binary operation `l op r`.
    fn bin_op(
        &mut self,
        l: parse::Term<&'s str>,
        op: parse::BinaryOp<&'s str>,
        r: parse::Term<&'s str>,
        tr: &Tr,
    ) -> (Term, Tr) {
        use parse::BinaryOp::{
            Alt, And, Assign, Cmp, Comma, Math, Or, Pipe, Update, UpdateAlt, UpdateMath,
        };
        let (l, (r, tr_)) = match op {
            Comma => {
                let (l, tr_left) = self.iterm_tr(l, tr);
                let (r, tr_right) = self.iterm_tr(r, tr);
                (l, (r, tr_left.union(&tr_right).copied().collect()))
            }
            Alt => (self.iterm(l), self.iterm_tr(r, tr)),
            Pipe(ref pat) => {
                let l = self.iterm(l);
                let vars: Vec<_> = pat.iter().flat_map(parse::Pattern::vars).copied().collect();
                (l, self.with_vars(&vars, |c| c.iterm_tr(r, tr)))
            }
            _ => (self.iterm(l), (self.iterm(r), Tr::new())),
        };
        let t = match op {
            Pipe(pat) => Term::Pipe(l, pat.map(|pat| self.pattern(pat)), r),
            Comma => Term::Comma(l, r),
            Math(op) => Term::Math(l, op, r),
            Assign => Term::Assign(l, r),
            Update => Term::Update(l, r),
            UpdateMath(op) => Term::UpdateMath(l, op, r),
            Cmp(op) => Term::Cmp(l, op, r),
            Or => Term::Logic(l, true, r),
            And => Term::Logic(l, false, r),
            Alt => Term::Alt(l, r),
            UpdateAlt => Term::UpdateAlt(l, r),
        };
        (t, tr_)
    }

    /// Compile a string `@fmt "..."`, whose interpolated terms are formatted by `fmt`.
    fn str_(
        &mut self,
        fmt: Option<&'s str>,
        parts: Vec<StrPart<&'s str, parse::Term<&'s str>>>,
    ) -> Term {
        let fmt = match fmt {
            Some(fmt) => self.iterm(parse::Term::Call(fmt, Vec::new())),
            None => self.lut.insert_term(Term::ToString),
        };
        let parts = parts.into_iter().map(|part| match part {
            StrPart::Str(s) => Term::Str(s.into()),
            StrPart::Char(c) => Term::Str(c.into()),
            StrPart::Term(f) => Term::Pipe(self.iterm(f), None, fmt),
        });
        let parts = parts.collect();
        self.sum_or(|| Term::Str(String::new()), parts)
    }

    /// Compile a term in a context that does *not* permit tail-recursion.
    ///
    /// One example of such a term is `t` in `1 + t` or `t | .+1`.
    fn iterm(&mut self, t: parse::Term<&'s str>) -> TermId {
        self.iterm_tr(t, &Tr::new()).0
    }

    fn iterm_tr(&mut self, t: parse::Term<&'s str>, tr: &Tr) -> (TermId, Tr) {
        let id = self.lut.insert_term(Term::default());
        let (t, tr_) = self.term(t, tr);
        self.lut.terms[id.0] = t;
        (id, tr_)
    }

    fn pattern(&mut self, p: parse::Pattern<&'s str>) -> Pattern<TermId> {
        match p {
            parse::Pattern::Var(_) => Pattern::Var,
            parse::Pattern::Arr(a) => {
                let iter = a.into_iter().enumerate().map(|(i, p)| {
                    let index =
                        isize::try_from(i).map_or_else(|_| Term::Num(i.to_string()), Term::Int);
                    (self.lut.insert_term(index), self.pattern(p))
                });
                Pattern::Index(iter.collect())
            }
            parse::Pattern::Obj(o) => {
                let iter = o.into_iter().map(|(k, p)| (self.iterm(k), self.pattern(p)));
                Pattern::Index(iter.collect())
            }
        }
    }

    fn fail(&mut self, name: &'s str, undef: Undefined) -> Term {
        self.errs.push((name, undef));
        Term::default()
    }

    fn call_mod_id(&self, mid: ModId, name: &'s str, args: &[TermId]) -> Option<Term> {
        let mut sig_defs = self.mod_map[mid].iter().rev();
        let (sig, id, tr) = sig_defs.find(|(sig, ..)| sig.matches(&name, args))?;
        let typ = if tr.contains(id) {
            CallType::CatchOne
        } else {
            CallType::Inline
        };
        let vars = self.locals.vars.total;
        Some(Term::CallDef(*id, binds(&sig.args, args), vars, typ))
    }

    /// Resolve call to `mod::filter(a1, ..., an)`: no module is imported, as no module is
    /// read from files ([`load::Unsupported`]), so the module is undefined.
    fn call_mod(&mut self, module: &'s str) -> Term {
        self.fail(module, Undefined::Mod)
    }

    /// Resolve call to `filter(a1, ..., an)`.
    fn call(&mut self, name: &'s str, args: &[TermId], tr: &Tr) -> (Term, Tr) {
        if let Some(t) = self.locals.call(name, args, tr) {
            return t;
        }
        for mid in self.included_mods.iter().rev() {
            if let Some(call) = self.call_mod_id(*mid, name, args) {
                return (call, Tr::new());
            }
        }
        for (nid, (sig, _f)) in self.lut.funs.iter().enumerate() {
            if sig.matches(&name, args) {
                return (Term::Native(nid, binds(&sig.args, args)), Tr::new());
            }
        }

        (self.fail(name, Undefined::Filter(args.len())), Tr::new())
    }

    fn var(&mut self, x: &'s str) -> Term {
        let i = self.locals.vars.total;

        if let Some(v) = self.locals.vars.bound.get_last(&Bind::Var(x)) {
            return Term::Var(i - v);
        }
        if let Some(n) = self.global_vars.iter().rev().position(|x_| x == *x_) {
            return Term::Var(i + n);
        }
        self.fail(x, Undefined::Var)
    }

    fn break_(&mut self, x: &'s str) -> Term {
        if let Some(l) = self.locals.vars.bound.get_last(&Bind::Label(x)) {
            return Term::Var(self.locals.vars.total - l);
        }
        self.fail(x, Undefined::Label)
    }

    fn obj_entry(&mut self, k: parse::Term<&'s str>, v: Option<parse::Term<&'s str>>) -> Term {
        let (k, v) = match (k, v) {
            (parse::Term::Var(x), None) => (
                self.lut.insert_term(Term::Str(x[1..].into())),
                self.iterm(parse::Term::Var(x)),
            ),
            (k, None) => {
                let k = self.iterm(k);
                let path = path::Path::from(path::Part::Index(k));
                let path = Term::Path(self.lut.insert_term(Term::Id), path);
                (k, self.lut.insert_term(path))
            }
            (k, Some(v)) => (self.iterm(k), self.iterm(v)),
        };
        Term::ObjSingle(k, v)
    }

    /// The sum of `terms`, or `f`'s term if there are none.
    ///
    /// The sum is grouped as a balanced tree, neighbours paired pass after
    /// pass, so that an object of a million entries or a string of a million
    /// parts nests some twenty levels deep where the interpreter runs it,
    /// not a million: `+` of objects and of strings is associative, and the
    /// order of the terms is kept.
    fn sum_or(&mut self, f: impl FnOnce() -> Term, mut terms: Vec<Term>) -> Term {
        use ops::Math::Add;
        while terms.len() > 1 {
            let mut rest = terms.into_iter();
            let mut paired = Vec::new();
            while let Some(lhs) = rest.next() {
                paired.push(match rest.next() {
                    Some(rhs) => {
                        Term::Math(self.lut.insert_term(lhs), Add, self.lut.insert_term(rhs))
                    }
                    None => lhs,
                });
            }
            terms = paired;
        }
        terms.pop().unwrap_or_else(f)
    }
}

#[cfg(test)]
mod tests {
    use super::CallType::{CatchAll, CatchOne, Inline, Throw};
    use super::{CallType, Compiler, Term};
    use crate::language::load::{self, File, Loader, lex, parse};

    /// The call types of the calls to definitions in `terms`, in their order.
    fn call_types(terms: &[Term]) -> Vec<CallType> {
        let calls = terms.iter().filter_map(|term| match term {
            Term::CallDef(.., typ) => Some(*typ),
            _ => None,
        });
        calls.collect()
    }

    /// The call types of the calls to definitions in `filter`, in the order they are compiled.
    fn calls_in(filter: &str) -> Vec<CallType> {
        let tokens = lex::Lexer::new(filter).lex().unwrap();
        let term = parse::Parser::new(&tokens).term().unwrap();
        let mut compiler = Compiler::<_, ()>::default();
        let _id = compiler.iterm(term);
        call_types(&compiler.lut.terms)
    }

    /// Verifies: REQ-JQ-1. Technique: partition. Oracle: specification (a call
    /// to a definition of an included module that calls itself in its tail
    /// catches its own tail calls, as a call to such a sibling does).
    #[test]
    fn a_call_to_a_prelude_definition_that_calls_itself_catches_its_own_tail_calls() {
        let prelude = "def f: if . > 0 then . - 1 | f else . end;";
        let prelude = load::read(prelude, |p| p.defs()).into_iter().flatten();
        let modules = Loader::new(prelude).load(File {
            code: "f",
            path: (),
        });
        let filter = modules
            .ok()
            .and_then(|modules| Compiler::<_, ()>::default().compile(modules).ok());
        let calls = filter.map(|filter| call_types(&filter.lut.terms));
        assert_eq!(calls, Some(Vec::from([Throw, CatchOne])));
    }

    /// Verifies: REQ-JQ-1. Technique: partition, a filter that defines
    /// nothing. Oracle: specification, jaq-core 3.1.2's upstream test `tco`
    /// (no definition, so no call to one).
    #[test]
    fn a_filter_without_definitions_calls_none() {
        assert_eq!(calls_in("1+1"), Vec::new());
    }

    // The call to `f` in `.+1 | f` is a tail call ([`CallType::Throw`]), because:
    //
    // - `|` returns all outputs of the right-hand side as-is, and
    // - `f` is an ancestor of the filter `.+1 | f`.
    //
    // We can analyse tail call behaviour of filters by annotating each
    // definition by what tail calls it might return.
    /// Verifies: REQ-JQ-1, REQ-JQ-6. Technique: partition, a call to an
    /// ancestor in tail position. Oracle: specification, jaq-core 3.1.2's
    /// upstream test `tco`, the rules its comments apply by hand.
    #[test]
    fn a_call_to_an_ancestor_on_the_right_of_a_pipe_is_thrown() {
        let f = r"
          def f:
            .+1 | f;  # f    -> {f} (f is called with Throw)
          f           # main -> { } (f is called with CatchOne)
        ";
        assert_eq!(calls_in(f), [CatchOne, Throw]);
    }

    // In contexts where actual filter outputs are required,
    // filters that may return tail calls need to be called with [`CallType::CatchAll`].
    // This leads to a stack overflow in jaq and an OOM error in jq.
    /// Verifies: REQ-JQ-1, REQ-JQ-6. Technique: partition, a call whose
    /// outputs an operator takes. Oracle: specification, jaq-core 3.1.2's
    /// upstream test `tco`, the rules its comments apply by hand.
    #[test]
    fn a_call_whose_outputs_are_needed_catches_every_tail_call() {
        let f = r"
          def f:
            f+1;  # f    -> {} (f is called with CatchAll)
          f       # main -> {} (f is called with Inline)
        ";
        assert_eq!(calls_in(f), [Inline, CatchAll]);
    }

    // Here, it is very important that
    // CatchOne is used instead of CatchAll ---
    // using the latter in the call to `g` would prevent
    // tail-recursive calls to `f` being handled by the outer call to `f`,
    // and would thus lead to a stack overflow.
    /// Verifies: REQ-JQ-1, REQ-JQ-6. Technique: partition, a nested
    /// definition that calls itself and its parent in tail position.
    /// Oracle: specification, jaq-core 3.1.2's upstream test `tco`, the
    /// rules its comments apply by hand.
    #[test]
    fn a_sibling_that_calls_itself_catches_only_its_own_tail_calls() {
        let f = r"
          def f:
            def g:
              f, g;  # g    -> {f, g} (f and g are called with Throw)
            g;       # f    -> {f   } (g is called with CatchOne)
          f          # main -> {    } (f is called with CatchOne)
        ";
        assert_eq!(calls_in(f), [CatchOne, CatchOne, Throw, Throw]);
    }

    // Here, we do not need to catch outputs from `g` when we call it in `f`, because:
    //
    // - `g` does not return tail-calls to itself and
    // - at the call site of `g`, we may return tail calls to `f`,
    //   which is what `g` returns
    /// Verifies: REQ-JQ-1, REQ-JQ-6. Technique: partition, a nested
    /// definition that calls only its parent in tail position. Oracle:
    /// specification, jaq-core 3.1.2's upstream test `tco`, the rules its
    /// comments apply by hand.
    #[test]
    fn a_sibling_that_throws_only_to_the_caller_s_ancestor_is_inlined() {
        let f = r"
          def f:
            def g:
              f;     # g    -> {f} (f is called with Throw)
            g;       # f    -> {f} (g is called with *Inline*)
          f          # main -> { } (f is called with CatchOne)
        ";
        assert_eq!(calls_in(f), [CatchOne, Inline, Throw]);
    }

    // If a definition is at a place that prohibits tail calls to a parent,
    // then calls to the parent are wrapped with [`CallType::CatchAll`]:
    /// Verifies: REQ-JQ-1, REQ-JQ-6. Technique: partition, a definition in
    /// an operand, where no tail call may pass. Oracle: specification,
    /// jaq-core 3.1.2's upstream test `tco`, the rules its comments apply by
    /// hand.
    #[test]
    fn a_definition_where_tail_calls_are_barred_handles_its_own() {
        let f = r"
          def f:
            1 + (
              def g:
                g;   # g    -> {g} (g is called with Throw)
              g      #             (g is called with CatchOne)
            );       # f    -> { }
          f          # main -> { } (f is called with Inline)
        ";
        assert_eq!(calls_in(f), [Inline, CatchOne, Throw]);
    }

    /// Verifies: REQ-JQ-1, REQ-JQ-6. Technique: partition, a call on the
    /// left of a pipe and one on its right. Oracle: specification, jaq-core
    /// 3.1.2's upstream test `tco`, the rules its comments apply by hand.
    #[test]
    fn a_call_on_the_left_of_a_pipe_catches_every_tail_call() {
        let f = r"
          def f:
            f | f;   # f    -> {f} (f is called with CatchAll and Throw)
          f          # main -> { } (f is called with CatchOne)
        ";
        assert_eq!(calls_in(f), [CatchOne, CatchAll, Throw]);
    }
}
