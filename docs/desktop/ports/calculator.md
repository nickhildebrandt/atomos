# Porting GNOME Calculator 51.1

The porting specification of `atomos-calculator` and
`atomos-calculator-model` ([the playbook](../porting.md), step 0.2): the map
of upstream's files to Rust modules, and the list of upstream's bugs and
weaknesses the port fixes (**F**) or leaves to a product decision (**D**).
It was written from the 51.1 release, its issues and its tests before the
first line of the port; the crates' own documentation says what each module
is now, and `ATTRIBUTION.md` beside each manifest what it ports. Where the
port departs from this plan, the crate's documentation is right and this
page is the record of what was planned.

## 1. Architecture map

### 1.1 Upstream structure (51.1)
- `lib/` = static library `libcalculator` (lib/meson.build) linked by the app, gcalccmd, search provider and tests. Dependencies: gio, glib, gobject, **gtk4, gtksourceview-5, libadwaita** (only for MathEquation), libsoup-3 + libxml-2 (only currency providers), mpc, mpfr, gmp, posix.
- `src/` = the app (`gnome-calculator`) + `gcalccmd`. Upstream build requires gtk4 >= 4.17.0, libadwaita >= 1.8.alpha, gtksourceview-5 >= 5.3.0, glib >= 2.72, gee-0.8 (meson.build:113,126,127).
- Global mutable state upstream (must disappear in Rust): `Number.precision` (static, default 1000 bits, set to settings `precision` = 2000 at window creation, gnome-calculator.vala:70), `Number.error` / `Number.error_code` (static error channel, read/written by the solver thread and the UI thread), `Serializer.fixed_max` (static, 2^precision), `Parser.CONSTANTS` (static table), `FunctionManager`/`UnitManager`/`CurrencyManager` singletons, MPFR global flags (never cleared, see 13).

### 1.2 File -> Rust module map

| Upstream file (lines) | Content | Rust target | Notes |
|---|---|---|---|
| lib/equation-lexer.vala (821) | `LexerTokenType` (44 kinds), `PreLexer` (char classifier), `LexerToken {text,start_index,end_index,type}`, `Lexer` (scan, maximal-munch with rollback, name classification by callbacks into the parser) | model `lexer.rs` (`TokenKind`, `Token {kind, span: Range<usize> (char offsets)}`, `fn lex(&str, &dyn NameResolver, base) -> Vec<Token>`) | classification needs function/unit/literal-base predicates -> trait `NameResolver` |
| lib/equation-parser.vala (2463) | `Precedence`, `Associativity`, `ParseNode` + 33 node subclasses with `solve()`, `Parser` (precedence-climbing tree insertion with `depth_level`, recursive-descent `statement/expression/expression_1/expression_2/variable/term/term_2/function_invocation/function_definition/conversion`), constants table | model `parser.rs` (grammar -> `Ast`), `ast.rs` (enum `Node`), `eval.rs` (`fn eval(&Ast, &mut Context) -> Result<Value, EvalError>`), `constants.rs` | replace class-per-node with one enum; keep the precedence-insertion algorithm or re-express as Pratt parser with *identical* precedence table (2.4) and the same special cases (2.5) |
| lib/equation.vala (279) | `ErrorCode` enum, `sub_atoi`, `super_atoi`, `Equation` (base, wordlen, angle_units, parse, last-operation memory), `EquationParser` (binds CONSTANTS, FunctionManager, UnitManager, literal bases 0x/0b/0o, base names hex/dec/oct/bin) | model `equation.rs` (`Evaluator` config struct `{base, word_size, angle_unit, budget}`), `error.rs` | |
| lib/evaluation-budget.vala (159) | `EvaluationBudget`: deadline, cancel flag, step counter, input/token/output/factorial/power/modexp/permutation limits; `for_search()` preset | model `budget.rs` | upstream app never uses it (only search provider). Port: the app MUST use it (13) |
| lib/number.vala (2170) | `Number` = MPC complex + `force_float` + `finite` flag + exact GMP rational shadow; all arithmetic; `mp_set_from_string`, `set_from_sexagesimal`, `parse_literal_prefix` | model `number.rs` (`Number { c: Complex, exact: Option<Rational>, force_float: bool }`, the types of `atomos-multiprecision`), `number/parse.rs`, `number/bits.rs`, `number/trig.rs`, `number/stats.rs`, `number/factor.rs` | precision becomes a field of an `Ctx`/`Precision` value, not a static |
| lib/mpfr-glue.vala (28) + libmpfr/ | `MPFRG.RealRef` compact wrapper (vapi glue) | dropped (`atomos-multiprecision`, decision 0131) | |
| lib/serializer.vala (596) | `DisplayFormat`, `Serializer` (fixed/automatic/scientific/engineering, radix + thousands separator from `nl_langinfo`, base suffix subscripts, DMS) | model `serializer.rs` (`Format`, `SerializerOptions`, `Locale {radix, tsep, tsep_count}`) | locale injected, not read from libc inside the model |
| lib/unit.vala (515) | `UnitManager` (13 categories incl. currency + numberbase), `UnitCategory`, `Unit` (from/to formulas as *expression strings* evaluated by a nested parser), symbol lookup (case-sensitive pass, then insensitive) | model `units.rs` (static table, conversions as exact affine maps, see 5) | currency category dropped |
| lib/financial.vala (249) | `FinancialDialog` enum, 10 `calc_*` formulas, `do_finc_expression` writes result into MathEquation | model `financial.rs` (pure fns returning `Result<Number, FinancialError>`) | |
| lib/function-manager.vala (424) | `FunctionCategory`, built-in catalogue (48 names), custom function file I/O, arity checks, `log₂` style subscript bases, autocompletion list | model `functions/registry.rs`, `functions/builtin.rs`, `functions/store.rs` | |
| lib/math-function.vala (354) | `MathFunction` (name, args, expression, description; validate), `ExpressionParser` (nested parser inheriting the root's resolver), `FunctionParser` (binds parameters), `BuiltInMathFunction`, `evaluate_built_in_function` switch | model `functions/user.rs`, `functions/builtin.rs` | parse once, store AST; recursion depth limit |
| lib/math-variables.vala (170) | `MathVariables` (HashTable name->Number, file `registers`, signals added/edited/deleted) | model `variables.rs` (+ `Store` trait for persistence) | |
| lib/math-equation.vala (1809) | `MathEquation extends GtkSource.Buffer`: display text, ans marks/tag, undo/redo stacks of `MathEquationState`, number mode, insert rules, thousands-separator reformatting, threaded solve, factorize, toggle_bit, word-size masking, copy/paste (Gdk.Clipboard), style scheme switching (Adw.StyleManager) ; `MEquation` (binds `_`, `rand`, MathVariables) | **split**: model `editor/state.rs` (pure), `editor/insert.rs`, `editor/format.rs`, `editor/history.rs` (undo), `session.rs` (solve state machine); app `display/buffer.rs` (GtkSourceBuffer adapter) | see 1.3 |
| lib/currency.vala, currency-provider.vala, providers/*.vala (≈ 1100) | CurrencyManager, 68 currencies, 4 providers (ECB, IMF, UN Treasury, Bank of Canada, via exchange-api.gnome.org mirror), libsoup download, cache | **dropped** | also drops UNIT token kind CURRENCY, `ErrorCode.UNKNOWN_RATE`, `currency_is_defined`, `currency_has_rate` |
| src/gnome-calculator.vala (374) | `Calculator : Adw.Application` (options, app actions, accels, settings load/store, about, help, quit dialog) | app `application.rs` | |
| src/math-window.vala (421) | `MathWindow : Adw.ApplicationWindow` (win actions, mode switching, history tape persistence, key handling) | app `window.rs` | |
| src/math-display.vala (877) | `MathDisplay` (GtkSourceView, status/info label, key handling, completion providers `Function/Builtin/Currency/Variable`) | app `display/mod.rs`, `display/completion.rs` (Currency provider dropped) | |
| src/math-buttons.vala (303) | `ButtonMode` enum, `MathButtons : Adw.Bin` (panel switching, base/word size handling, `programming_base`) | app `buttons/mod.rs` | |
| src/buttons-basic.vala (30), buttons-advanced.vala (91), buttons-financial.vala (195), buttons-programming.vala (389), buttons-conversion.vala (212) | panels (templates) | app `buttons/{basic,advanced,financial,programming,conversion}.rs` | conversion panel: currency parts dropped |
| src/math-converter.vala (922) | `MathConverter` (category/unit dropdowns, two editable TextViews, swap, numeric conversion via `UnitCategory.convert` in both directions, currency display & favourites) | app `converter.rs` (≈ 500 lines without currency) | |
| src/math-history.vala (158) | `HistoryView`, `HistoryEntry` | model `history` (adding, the cap, the tape's order, search); app `history` (the window's list), `history_view` (the pane), `history_entry` (a row), `history_item` | the tape became a pane, §15 |
| src/math-popover.vala (166), math-function-popover.vala (199), math-variable-popover.vala (229) | generic list popover, function and variable popovers | app `popovers/{mod,function,variable}.rs` | |
| src/math-preferences.vala (326) | `MathPreferencesDialog : Adw.PreferencesDialog` | app `preferences.rs` (currency rows dropped) | |
| src/gcalccmd.vala (98) | REPL / one-shot CLI | optional binary `atomos-calc` in app crate or a `--solve`-only path (10) | |
| src/ui/*.blp (14) | Blueprint templates | app `resources/ui/*.ui` (GtkBuilder XML, hand-written or blueprint-compiled once and checked in) | |

### 1.3 The MathEquation split (GTK-free core + thin buffer adapter)
Upstream `MathEquation` mixes four concerns into a `GtkSource.Buffer` subclass and overrides `insert_text`/`delete_range` to infer undo states. Proposal:

**model `editor::EquationState` (pure, no GTK):**
- `text: String` (display text including thousands separators), `cursor: usize` and `selection: Option<Range<usize>>` (char offsets), `ans: Option<AnsSpan {range, value: Number, base}>` (replaces the two TextMarks with inverted gravity + bold tag), `number_mode: NumberMode {Normal, Superscript, Subscript}`, `can_super_minus: bool`, `status: String`, `error_span: Option<Range<usize>>`, `state_ans: Number`, `is_real_ans: bool`, `undo: Vec<Snapshot>`, `redo: Vec<Snapshot>`, settings mirror (`base`, `word_size`, `angle_unit`, serializer options).
- Operations = every public MathEquation method, each returning a `Vec<Edit>` (or the new text + cursor) so the GTK layer applies it: `insert`, `insert_between(start,end,gravity)`, `insert_brackets(open,close)`, `insert_function(name, force_brackets)`, `insert_symbol(symbol, after)`, `insert_alpha`, `insert_square`, `insert_nth_root`, `insert_logarithm`, `insert_digit(d)`, `insert_numeric_point`, `insert_number`, `insert_exponent(base)`, `insert_subtract`, `backspace`, `delete_next`, `clear`, `undo`, `redo`, `set(text)`, `set_number(x, history, repr_base)`, `set_number_as_input(x)`, `store(name)`, `toggle_bit(bit)`, `apply_word_size`, `copy_text()` (returns string without thousands separators), `paste(text)` (newlines -> spaces), property getters `display`, `equation` (ans span -> `_ `, separators stripped, radix -> `.`), `number`, `is_empty`, `is_result`, `is_sign_radix`, `error_token_start/end` (ans-length corrected).
- `reformat_separators()` and `reformat_ans()` as pure functions on (text, ans span, serializer) -> new text + mapped cursor.
- Undo semantics to reproduce: a snapshot is pushed *before* every user-originated insert or delete (upstream `push_undo_stack` from `insert_text`/`delete_range`, suppressed during reformat and during the delete half of a replace, detected via an idle-cleared `in_delete` flag). In the pure model: push once per user command (a replace = one step), which is what upstream approximates.
- `Session` solve state machine: `Idle -> Solving{job_id, started} -> Idle`; `solve()` = if empty: nothing; if `is_result`: (if `is_real_ans` undo) then repeat last operation (re-parse the restored equation, take `last_operator` + serialized `last_operand`, `redo`, append, solve again); else spawn job. Results: `Ok(Number, repr_base)` -> `set_number(.., history=true)` + emit history entry `(expression with "\cdot"→"×", answer, base, repr_base)`; `Err(msg, span)` -> status + error span fixed for thousands separators and parentheses (`error_token_fix_thousands_separator`, `error_token_fix_parenthesis`, math-equation.vala:1437-1530). "Calculating" status after 100 ms (`show_in_progress`). Clear cancels.
- Factorize is a second job kind producing text `f1×f2×…` set via `set(text)` (not as ans).

**app `display::EquationBuffer` (thin):** owns the `GtkSource.Buffer`, mirrors `EquationState.text`, applies the ans bold `TextTag` (`weight=BOLD`) over `ans.range`, the error highlight, cursor/selection sync both ways (user typing in the GtkSourceView becomes `insert(text)` commands via `insert-text`/`delete-range` handlers that call `stop_emission` and route through the model, or via a guard flag), style scheme "Classic" / "Classic-dark" following `AdwStyleManager:dark`, clipboard (Gdk) for copy/paste.
- Solve jobs run on a worker thread with an `EvaluationBudget` (cancel flag + deadline); the worker receives an immutable snapshot (`equation` string, variables map clone, ans, settings) — never the buffer (upstream reads the GtkTextBuffer from the worker thread, math-equation.vala:1271). Variable assignments and function definitions are returned as effects and applied on the main thread.

## 13. Improvement list (bugs and weaknesses the port should fix)

Legend: **F** = fix silently (bug, no visible design change), **D** = needs a product decision (behaviour visible to users). Issue links: https://gitlab.gnome.org/GNOME/gnome-calculator/-/issues/N. "48.1" = observed on the build VM, "insp." = by code inspection of 51.1.

### 13.1 Correctness and robustness of the engine
1. **F** MPFR overflow/underflow flags are never cleared -> after one overflow every later result is "Overflow error" (insp., number.vala:355, no `mpfr_clear_flags` anywhere). Clear per evaluation / evaluate per thread / test results instead of global flags.
2. **F** Thread safety: the solve thread reads the GtkTextBuffer (`equation` property) and MathVariables, writes variables (file I/O + GObject signals into GTK) and shares the static `Number.error` with the UI thread (math-equation.vala:1267-1340, 1797-1801). Port: immutable job snapshot, `Result<_, EvalError>` everywhere, effects (assignments, function definitions) applied on the main thread.
3. **F** No cancellation, no bounds in the app: `Esc` only hides "Calculating" while the thread keeps burning CPU (#131), `^` in hex mode froze with 100 % CPU (#377), `aaaaaaaaaaaaa!`, `9^9^9^9`, `factorize` of large semiprimes. Port: EvaluationBudget with cancel flag on every evaluation (Clear, new input, window close cancel), memory-safety bounds on exact rationals and exponents, "Calculating…" with a visible spinner, budget messages shown as such (upstream maps TIMED_OUT/RESOURCE_LIMIT to "Malformed expression").
4. **F** Unbounded recursion in user functions: `f(x)=g(x)`, `g(x)=f(x)` -> stack overflow SIGSEGV (confirmed earlier on 48.1). Call-depth limit + parser nesting limit (deeply nested brackets also recurse).
5. **F** Function definitions typed in the display are re-assembled from tokens without spaces and with variables parenthesised (equation-parser.vala:1675): descriptions are mangled (`@my note` -> `(my)(note)`), `2 3` becomes `23`. Keep the source substring verbatim.
6. **F** `log <n> (…)` appends `;n` at every `)` inside the argument list (equation-parser.vala:2356), breaking nested brackets (insp.).
7. **F** Function arguments are re-lexed and re-parsed per call from a space-joined token string (quadratic in nesting, error spans cover the whole list); parse once into the AST (the earlier run measured O(n²) scaling of some inputs on 48.1).
8. **D** Multi-letter variable products are formed at evaluation time, so a superscript or `^` applies to the whole run: `4xe^4` = 4(xe)^4 (#307). Split undefined multi-letter names into single-letter factors in the lexer.
9. **F** Names that are unit symbols or hex letters fail as variables in some positions: `b=0`, `c=0` "Malformed expression" (#233). Classify unit symbols only next to `in`/`to` (upstream's post-pass does this only partially) and test every single-letter name.
10. **F** Hexadecimal real numbers with a letter before and after the radix fail (`20F,A1` in base 16, #238).
11. **D** Percent rule surprises: `1000×(70%+65%)` = 1155 (#508) because `x + y%` means x·(1+y/100) even when x is itself a percentage; feature request #378 for a switch. Proposal: keep `x ± y%` = x·(1 ± y/100) only when x is not a bare percent term; document the rule in the manual.
12. **F** Complex residues: `e^(i pi)` shows `−12.831950997i×10⁻⁶⁰³` in scientific/engineering format (#255); `√(−2)` reported wrong (#438). Use `mpc_sqrt` for square roots, exact `i·√|x|` for even roots of negative reals, and snap a component to zero when it is below 2^−(prec−guard) relative to the other component before formatting.
13. **F** `permutation`/`combination` use `to_integer()` (i64, saturating) -> wrong above 2^63 (insp.); use `Integer` of `atomos-multiprecision` (and GMP `mpz_bin_ui`/factorials) for exact integer results.
14. **F** `modexp` / `a^b mod m`: negative exponents use a non-integer reciprocal, `m = 0` is not rejected; superscript powers (`2¹⁰ mod 7`) skip modular exponentiation. Use `Integer::power_modulo` with proper errors (the inverse where it exists).
15. **F** Factorize: trivial Miller-Rabin bases 0 and 1, trial division with 2000-bit floats above 2^64, unbounded time. Use `Integer::is_probably_prime` (30 rounds) + Pollard-Brent rho / trial division with budget and cancellation.
16. **F** `mpfr_root` is deprecated in MPFR 4 -> `mpfr_rootn_ui` (`Float::root` of `atomos-multiprecision`), check −0 handling.
17. **F** `f^-n x` for trig functions means (f^-1 x)^n, not 1/f(x)^n (insp.) — document or restrict to `^-1`.
18. **F** Error token NULL prints “(null)” (`Function “(null)” is not defined`, FunctionNode, equation-parser.vala:409); lexer errors show the raw token as the message (`1e5` -> "e5", 48.1). Give every error a proper message (new msgid e.g. "Invalid number “%s”").
19. **F** `rand` uses GLib's global PRNG seeded with the current microsecond (10^6 possible streams). Seed from the OS.
20. **F** 32-bit platforms: the vapi passes `int64` as C `long` (`mpc_set_si_si`, `mpz` via `long`) -> truncation and test failures on i586/armv7 (#503). `atomos-multiprecision` declares the libraries for amd64's LP64 alone and converts `i64`/`u64` explicitly; still run the tests on 32-bit if atomos ships 32-bit.
21. **F** A digit group separator that an edit leaves outside a number stays in the display (found by calculatorbound, 2026-12-24; open): in `11,111`, select the `,` and type `+`, and the display is `11+,111` -- the replacement deletes the separator, the regrouping after the deletion puts it back (the digits are one number again), and the `+` is inserted before it, after which a separator outside a number is kept as the base's separator (math-equation.vala:1686-1763 regroup after every edit, and `reformat_separators` keeps one outside a number). `=` then reads a separator after an operator, which no number holds. Proposed mend: a group separator that no longer stands between two digits goes, in `reformat_separators`, with tests in each locale's separator (`,`, `.`, the narrow no-break space). The bound counts the separator as the character it is (`editor::bound`), so it is no way past the bound.

- **Bounded input, one-pass grouping, failures said** (archreview-r31 R31-10, 2026-12-23; measurement 0244): every way into the display -- typing, a drop, a paste, a button, `--equation` -- is bounded by the bound an evaluation keeps (`Limits::interactive().input_characters`, counted in the equation's characters, a digit group's separator none and a shown answer `_ `), and refused whole with "Expression is too long" (`editor::bound`); before, a paste alone was bounded, by its own length. The digit grouping (`reformat_separators`) lists its separator edits in one reading and the buffer makes them in one pass (`Buffer::rewrite`), where upstream's edited one separator at a time, each edit moving the whole text: a paste of 65,535 digits about 20 ms to 0.43 ms, a digit typed after it about 49 ms to 3.5 ms. The converter's reader is the engine's (`units::value`), and an entry that is no number, a value too long and a clipboard without text are said on a status line in the converter's own card (an accessible status; a message belongs to the view that caused it, so leaving the Conversion view, which hides the display's line, ends it), each by its message, where the converter wrote "Error" into the other entry and dropped a long paste silently; its context menu's paste changes the entry only once the clipboard's text has come. Two departures from the code before: the converter reads past the person's decimal digit group separator in every display base, where it read past the display's own (a narrow no-break space outside decimal) and so refused a decimal entry's groups while the display was in another base; and the grouping skips the answer's span by the offsets of the text as it was read, where the one-at-a-time edits compared moved offsets with a span read before them. A button the bound refuses leaves the number mode as it was (the whole command is taken back, the mode it set with it). Open, a regression of this change not yet proven by a test: a drag that moves text within the display, made within its own length of the bound -- GTK inserts the dropped text before it deletes the source, so the insertion is refused and the deletion made, which undo takes back; a move judged as one edit needs the drop's action, which the buffer's signals do not carry.
- **The bound judges what an edit leaves** (calculatorbound, 2026-12-24; measurement 0244's amendment): the bound weighed an edit before it was made, and a replacement passed it -- QA's property test found it on develop: a replacement is a deletion and an insertion, each regrouped, and the regrouping after deleting a digit group's separator puts that separator back, the insertion lands before it, and it stays after an operator, outside a number, where the equation counts it (65,537 characters from 65,516 and 20 typed). Now every command of the editor -- typing, a drop, a deletion and a cut, a paste, a button, `--equation`, a number from the history or a conversion, an answer shown, undo and redo -- is made and then judged in one place (`Editor::command`), by the equation's characters as the evaluation counts them: one that leaves the expression longer than the bound and longer than it was is taken back whole -- the text, cursor and selection, the answer, the number mode, undo and redo (`Stack`, a stack with a savepoint, so that neither history is copied whole) -- with "Expression is too long"; nothing is cut. A deletion inside a shown answer, which makes its digits plain text, is judged too and refused where they do not fit, where it was let through for the evaluation to refuse. A text from outside whose characters other than digit group separators are more than the bound and the expression now is refused before it is taken in, the verdict the judgement would give, so that a clipboard of megabytes costs a count, not an edit taken back. A change of a setting is not judged (`Editor::setting`): a new base writes the typed number in the new base (in binary at most one digit more than the precision's bits), and the old base's group separators that no longer stand between two digits -- between hexadecimal letters made decimal -- become characters; the evaluation refuses what is too long, and every edit after it may shorten the expression and none lengthen it, undo included. The bound guards the display and its editing, nothing beyond: the evaluation counts the same characters itself (`Budget::check_input`), the parser's depth has bounds of its own (`nesting`, `call_depth`, `depth`), a worksheet's file a size of its own. Seen and open: the separator a replacement puts back stays in the display after the operator, outside a number (item 21 of §13.1, with its proposed mend).

Found after the list was numbered (archreview-r23 R23-2, 2026-12-23); numbered on from 43, so that the items code cites keep their numbers:

44. **F** `log(x; b)`, `log x` and `log_b x` are `ln x / ln b`, three roundings (number.vala, `logarithm`), so an exact power misses its exponent: of 1,064 powers `b^k` (b 2, 3, 10, 16; k 2 to 39; 53 to 4,096 bits) the quotient misses `k` in 171 and falls below it in 119, and `floor(log(3^27;3))` is 26 on 51.1's `--solve`, `floor(log(3^39;3))` 38, `floor(log(10^31;10))` 30. Port (`number::logarithm`): exact where the logarithm is rational -- decided exactly from the operands' powers of two and odd parts, by a continued fraction of GMP's divisions -- and otherwise rounded once: MPFR's `log2` and `log10` for the bases 2 and 10, Ziv's loop on the quotient for any other base; `ctrm` and `term` take the same function.
45. **F** `tan` and `tanh` of a complex number keep the evaluation inside one call of MPC 1.3.1 for seconds to minutes as the imaginary (for `tanh` the real) part grows -- 11 s at 10^6, a minute at 10^7 on a loaded build machine -- which no cancel reaches (mpc-1.3.1 src/tan.c). Port: that part is bounded at 2^16 (`budget::TANGENT_PART`, measurement 0233), beyond which the operand is refused as too large; an interim bound until the Calculator links MPC 1.4.1 (1.4.0 leaks).
46. **F** `gcd` and `lcm` fold their arguments in a loop with no budget step, so `lcm` of thousands of large integers runs on after a cancel. Port: one step of the budget for each argument folded in.
47. **F** A complex quotient whose operands' parts lie far apart keeps the evaluation inside one call of MPC for seconds to minutes -- `(1+i)/(2^(10^9)+i)` 111 s at 2,000 bits on MPC 1.3.1 (archreview-r53), past a minute on 1.4.1 too (archreview-r43) -- which no cancel reaches: MPC widens its working precision until it decides each part's rounding, about as many bits as the parts lie apart (mpc-1.3.1 src/div.c). Port: the binades between the dividend's parts and twice those between the divisor's are bounded at 2^23 (`budget::QUOTIENT_SPREAD`, `number::quotient_spread`, measurement 0233), beyond which the operand is refused as too large -- for `/`, a reciprocal, a root of a negative degree, a negative power and a complex logarithm to a base; a real or imaginary divisor, which MPC divides part by part, and a dividend of zero are never refused. MPC's other complex functions of an argument whose parts lie far apart stay open (measurement 0233, its amendment of 2026-12-25).

### 13.2 Units, financial, persistence
21. **F** Unit factors approximated (mph, knot, ft/s, ft², gallon, quart, pint, ounce, stone, point, rack unit, inHg, psi, parsec; list in 5.2); temperature fine. Use exact definitions as rationals; keep display names.
22. **F** Symbols that can never be typed (`in` = keyword, symbols containing spaces or `/`) — accept them in the converter only, document; `pt` ambiguity documented.
23. **D** `unit-symbols` are translatable; translated symbol lists replace the English ones, which broke conversions in some locales (#239, #469, #420). Always accept the canonical English symbols plus translated aliases; give translators context comments.
24. **F** DDB: inverted error condition shows "Error: the number of periods must be positive" for every valid input (financial.vala:110); financial results ignore Number errors (shows 0); an invalid last entry activated by Enter passes NULL -> crash (buttons-financial.vala:160ff). Validate entries visibly (`error` style + a11y INVALID), evaluate entries as expressions.
25. **F** Variables file loses complex values and precision beyond ~51 digits, writes the whole file on every assignment from the solver thread; custom-functions file breaks on `@`/`=` in descriptions. Versioned exact format, writes on the main thread or a writer task (7.2/7.3).

### 13.3 Application, settings, command line
- **D-Bus activation** (decision 0239, row M22.134): upstream runs every launch `NON_UNIQUE`, in a process of its own, which no launcher reaches on the bus. The port registers under its identifier, so a later launch, the dock or the bus reaches the one instance that keeps the windows: its activation presents the newest window, and a later launch's view or equation opens a tab there (M12.54); `--solve` and `--version` end in the launching process.
- **Command line** (D-20261223-0659-4): the command line's tree is declared in the model, `atomos_calculator_model::command_line`: the program's words as GNU's `getopt_long` reads them -- `-m`/`--view=VIEW` (upstream's `--mode`, its words the views': `basic`, `scientific`, `programming`, `financial`, `conversion`), `-e`/`--equation=EQUATION` and `-s`/`--solve=EQUATION` -- with `--help` written from the tree in English as every atomos command line's (CLI-074), and `--version`; and the launch they ask: `--solve`, answered by the launching process without a window or a display before any other option; or the view and the equation, to be handed to the instance that keeps the windows as one action of the app's, its parameter both, each maybe (the view's word, the equation), its name the own application library's to give (05-uiapplication1); or, naming neither, an activation. The app reads its words by this tree once the desktop's own application library takes the hand-over to the one instance; until then GLib reads the command line as before. What the tree says differently: upstream's `-v` goes, the version being GNU's `--version` alone; a word that names no view is refused in GNU's words, the views' words listed, with status 2, where the port takes it for the basic view; a view is named by a prefix of its word that names it alone (gnulib's `argmatch`); any other refused command line ends with status 2 too, where GLib's option parser ends with 1; and GLib's own option `--gapplication-service` is not taken.
26. **F** `settings.delay()` + `apply()` only at shutdown: preference changes are lost on crash and invisible to other processes (gnome-calculator.vala:117,189). Write immediately.
27. **F** `--mode` is persisted as the next default mode (#499): do not save a mode that came from the command line until the user changes it.
28. **F** `--solve`: deletes all spaces when THOUSEP is empty (C/POSIX locale: `ln e`, `1 m in cm` fail, 48.1), prints `Error: ErrorCode.UNKNOWN_VARIABLE` (untranslated enum names), initialises the currency manager (cache warnings on stderr, 48.1), uses 1000-bit precision unlike the GUI (2000). Same evaluator, messages and precision as the GUI; exit code 1 on error (gcalccmd always exits 0).
29. **F** `--equation "14/4"` keeps `/` while typing maps it to `÷` (#543): normalise all inserted text (command line, paste, history, completion) through one input mapping.
30. **F** History: unbounded `history-tape` in dconf; rows not activatable by keyboard (8.G); click regression #506. Cap the tape, make rows `activatable` (Enter inserts), keep Alt+Left/Right. *Done in the history pane (§15): the engine's `history` holds at most 100 calculations, newest first, and so does the tape; a row is used by a click, Enter or Space; Alt+Left and Alt+Right walk the same list.*
31. **F** `gtk_show_uri` deprecated -> `GtkUriLauncher`; help URI `help:gnome-calculator` -> atomos manual; Flatpak/host Yelp mismatch (#538) irrelevant on atomos but use the atomos help mechanism. *Done as the kit's `app.help` (the rulebook, R23.11): F1 and the primary menu's Help open the Calculator's page of the manual installed on the machine, `/usr/share/doc/atomos/html/desktop/calculator.html`, offline in the default browser; there is no online manual and no Help app. The port's own help action, its online address and the metainfo's `<url type="help">` are gone.*
32. **F** Style scheme ids `"Classic"`/`"Classic-dark"` probably do not exist in GtkSourceView 5 (ids are lowercase, 8.F); use the Adwaita-following schemes.
33. **F** Paste crashes reported for Shift+Insert with a selection (#442) and pasting numbers (#298, closed); route all paste paths through the model's `paste()` and fuzz it (cargo-fuzz target on the editor state machine).
34. **D** Numpad decimal key: `KP_Decimal`/`KP_Separator` should always insert the locale radix (#429, #423, #425); locales whose decimal mark differs from the keypad key get confusing results today.
35. **D** Word size is ignored by ordinary arithmetic in programming mode (#65, #171: 200+200 at 8 bit = 400). Option: wrap-around two's-complement arithmetic when the word size is set (opt-in).
36. **D** Locale operator glyphs (`:` for division in Norwegian, `·` for multiplication; #44). Accept `:` and `·`/`⋅` as input aliases at least (no clash with existing tokens).
37. **D** Automatic format switches to exponential above 12 integer digits regardless of window width (#415). Option: derive `leading_digits` from the display width.

### 13.4 Accessibility and keyboard
38. **F** No button has an accessible label; screen readers read glyphs such as "yx" for y^x, "ex", "↑n" (8.G); accessible names were never localized (#30). Set accessible label = tooltip text without the key hint, description = key hint; translatable.
39. **F** Results are announced only when solved with the `=` button, not with Enter/`=` key; financial/converter results, mode/base/angle changes and bit toggles are not announced (8.G). Announce every new result (`gtk_accessible_announce`, polite) and state changes; set the display's `INVALID` state + error-message relation when the status line shows an error.
40. **F** Bit toggles are labelled "0"/"1" with a bare index tooltip; expose them as toggle buttons named "Bit N" with checked state.
41. **F** Every action reachable by keyboard: history rows, popover rows, completion, bit panel (arrow navigation), financial dialogs (already). Own shortcuts dialog (Adw 1.7: 8.F) listing every accelerator of 8.C.

### 13.5 Startup and footprint
42. **F** Startup freezes and crashes caused by synchronous currency downloads/parsing (#452, #466, #467, #359, #366, #317) disappear with the currency drop; keep startup free of I/O except GSettings, the variables and functions files (read asynchronously after the first frame).
43. **F** 145 MB RSS on launch (#346, 43.0): measure the port's RSS and time-to-first-frame in CI (atomos "performance always"); build button panels lazily (upstream already defers non-active panels), avoid creating all financial/programming dialogs at startup (upstream instantiates every dialog in the templates).

### 13.6 Against the rulebook's later rules

The rulebook grew after the port (round 2 of DESK-1). Where the
Calculator does not yet meet a rule, it is open here:

| Rule | State |
|---|---|
| R16.3, R22.9 budgets | fails on the build VM's llvmpipe (236.6 ms warm, 167.1 MiB), as upstream does; inside with Cairo (108.9 ms, 42.4 MiB); the verdict waits for hardware (DQ-8; measurement 0103) |
| R20.3, R22.12 fluidity | no fluidity harness exists yet (FL-3, DQ-7); the reference interaction will be typing into the display and switching modes |
| R22.14, R22.15 sandbox | its app profile is laid with every section at the closed end ([the app profile](../app-profile.md)); no right in it and no seccomp list until the sandbox (M22.3) |

## 14. Size estimate of the Rust port

Upstream reference (without currency/search/GCalc/gci): lib ≈ 9 800 Vala lines (of which MathEquation 1 809), src ≈ 4 400 Vala lines, 14 Blueprint files ≈ 6 950 lines, CSS 399, tests (kept parts) ≈ 2 440 Vala lines + 59 GCalc-derived cases.

| Crate / module | Content | Est. Rust lines (code) | Est. test lines |
|---|---|---|---|
| model `lexer` | char classes, maximal munch, name resolver trait | 450 | 250 |
| model `parser` (+`ast`) | precedence insertion, recursive descent, special cases | 800 | (in equation tables) |
| model `eval` | node semantics, scopes, budget charging, error spans | 600 | |
| model `number` (`mod`, `parse`, `trig`, `bits`, `stats`, `factor`) | Number on `atomos-multiprecision` with exact rational shadow | 1 400 | 1 300 (test-number grid port + gaps of 11.3) |
| model `serializer` | formats, rounding, grouping, DMS | 450 | 300 |
| model `units` | static table (exact factors), lookup, conversion | 450 | 200 |
| model `financial` | 10 formulas | 150 | 150 |
| model `functions` (`registry`, `builtin`, `user`, `store`) | catalogue, arity, user functions, persistence | 550 | 250 |
| model `variables` (+ store) | map, persistence | 200 | 120 |
| model `budget`, `error`, `messages` (gettext ids) | | 350 | 80 |
| model `editor` (`state`, `insert`, `format`, `history`, `session`) | pure MathEquation | 1 200 | 900 (incl. fuzz target) |
| model equation tables (test-equation 804 rows + 55 GCalc-derived) | data-driven | — | 1 200 |
| **model total** | | **≈ 6 600** | **≈ 4 750** |
| app `application`, `window`, `actions` | GApplication, options, accels, settings, about/help/quit | 800 | |
| app `display` (view, buffer adapter, keys, status, completion ×3) | | 1 000 | |
| app `buttons` (mod + 5 panels incl. bit panel, character-code dialog, financial dialogs) | | 1 300 | |
| app `converter` (no currency) | | 500 | |
| app `history`, `popovers` (generic, function, variable), `preferences`, `shortcuts` dialog | | 1 200 | |
| app `a11y` helpers, `locale` (nl_langinfo radix/grouping) | | 200 | |
| **app Rust total** | | **≈ 5 000** | GTK widget tests (behave scenarios ported, 11.8) ≈ 900 |
| app UI resources | GtkBuilder XML for 13 templates (blp ≈ 6 950 lines -> XML ≈ 1.5×, minus currency rows) + own shortcuts dialog | ≈ 9 500 XML (or ≈ 6 500 Blueprint + build step) | |
| app CSS | port of style.css minus unused `.arrow-button` | ≈ 380 | |
| CLI (`--solve`, optional REPL) | | 150 | 150 |
| **Overall** | | **≈ 11 750 Rust + ≈ 9 900 XML/CSS** | **≈ 5 800** |
Relative effort: the engine (lexer/parser/eval/number/serializer) is the high-risk part because of bug-compatibility with 800+ upstream test rows; the editor state machine is the second risk (undo, ans span, separators, cursor mapping); the UI is large but mechanical.

## 15. Interaction review

The Calculator against the rulebook's §23 and against upstream main
(gnome-calculator 1ae29b4, 2026-12-18, as `hig.md` of the desktop
unification read it), written with step 1 of the desktop unification.

| Pattern | Upstream main | The port | State |
|---|---|---|---|
| Header (R23.1) | title: the "Mode Selection" menu button; start: undo, redo; end: Main Menu; raised top bar | title: the view picker (below), titled with the selected tab's view; start: Undo, Redo and, while there are two tabs or more below the narrow width, the tab button; end: Main Menu and, on its inner side (R23.1), the history pane's toggle (`sidebar-show-right-symbolic`, "History", F9), which the Conversion view hides, in a slot (`history_slot`) the compact width hides; at the narrow width (`max-width: 600sp`, R23.7) Redo leaves the header and keeps Ctrl+Shift+Z, at the compact width (`max-width: 400sp`) the history's toggle leaves it too and keeps F9 and the edge swipe, so that the title is never cut. The tab button sits at the start, where Redo left room, and only with two tabs or more, as the tab bar shows itself: with one, the title "Programming" keeps its room at 360 beside the window's three controls | kept; compact header fixed |
| Primary menu (R23.2) | New Window · Clear History · Result Format ▸ (Automatic, Fixed, Scientific, Engineering) · Preferences, Keyboard Shortcuts, Help, About Calculator | New Window, New Tab · Clear History · the kit's standard group (Preferences, Keyboard Shortcuts, Help, About Calculator), which the kit adds when the window is realized | fixed: the Result Format radio items left the menu; New Tab added with the tabs |
| Result Format | radio items in the primary menu | a combo row "Result Format" first in the preferences' General group, bound to the `number-format` setting, which every tab's equation follows; its items are upstream's menu messages, shown without their access keys, so that every translation applies | departure from upstream, by R23.2 and R23.10; the title has no access key, since upstream's catalogues translate "Result Format" without one |
| Preferences (R23.10) | `win.preferences`, Ctrl+, | the kit's `app.preferences` (`Program::preferences`), Ctrl+, | fixed |
| Quit (R7.1) | `app.quit` asks "Close All?" where several windows are open | the Calculator's `app.quit` replaces the kit's: it has the session keep every window and quits through the kit's `program::quit`, which closes each window's dialogs before the window, and asks nothing: the session opens every window again, so that quitting loses nothing | fixed: upstream's question guarded windows that were lost, which they no longer are |
| Help (R23.11) | `app.help`, F1: `help:gnome-calculator` in Yelp | the kit's `app.help`, F1: the local manual's page `desktop/calculator` | fixed |
| About (R23.12) | `Adw.AboutDialog` with upstream's developers, documenters and an exchange-rate legal section | the kit's about dialog: atomos, Nick Hildebrandt, upstream's five developers credited by name (without Robert Roth's address), GNOME Calculator 51.1's GPL-3.0-or-later, and the libraries GMP, MPFR, MPC and GtkSourceView with their Debian copyright files; the exchange-rate section is gone with the currencies | fixed |
| Keys (R7.3, R23.9) | AdwShortcutsDialog from `math-shortcuts.blp` | one table (`keys::TABLE`, the kit's `Shortcut`), which the kit sets and builds the dialog from; it lists every common key with the kit's key, Preferences' and F10, F9 for the history pane, the tabs' keys (Ctrl+T, Ctrl+W the tab, and on a window's only tab the window, as its close button, Shift+Ctrl+T, Ctrl+Page Up/Down), the views' (Ctrl+Alt+B, S, P, F, C) and the keypad's (Ctrl+Alt+K) | fixed; Ctrl+T opens a tab (R23.9) and so no longer writes τ, which the constants' list and the word `tau` still do; the tabs keep libadwaita's keys but Alt+1..0, which write subscript digits, and Ctrl+Home, Ctrl+End and their Shift forms, the display's: a named departure from R23.3. Amended 2026-12-28 (the desktop's one key table, R23.9, `atomos_desktop_vocabulary::table`): the common rows are the catalogue's acts by name and key; Ctrl+R (square root), Ctrl+P (pi) and Ctrl+F (factorise) are Refresh, Print and Find in every window and so left to the window, the three keeping their buttons, whose tooltips no longer name a key; Ctrl+O, Ctrl+H, Ctrl+0, Ctrl+-, Alt+Left and Alt+Right keep their meanings as the Calculator's named exceptions |
| Breakpoints (R23.7) | `max-width: 699px` on the advanced, financial and programming keypads | the desktop's two-column width (`atomos_layout::Breakpoint::TwoColumn`), `max-width: 720sp`, on the keypads; the window's narrow and compact widths (`max-width: 600sp`, `400sp`) for the header and the tabs, and no breakpoint of its own for the history: the kit's utility pane follows the window's widths by itself (R23.7, roadmap M22.184), beside the keys above the two-column width, over them below it and a bottom sheet from the narrow width down, in both hidden until asked for. A wide mode's default width is 740sp for the keys and 280sp for the pane, and the window's clamp lets the keys grow to 740, so that a wide mode opens with its keys in two columns beside the history, as upstream's 700 opened wider than its 699px | fixed |
| Smallest size (R23.7) | `height-request` 616 | 360 by 294 in every view: the keys scroll below the display, which stays in sight; the window opens at its content's height, and takes each view's while the person has not sized it | fixed, see below |
| Window state (R23.13) | `window-size` (ii) and `window-maximized` | the session (`crate::session`): each window's selected tab and tabs, each tab a worksheet, in `windows` under the user's data directory's `atomos-calculator`, written a second after a change, off the main thread, and read as the first window opens; each window's place, size and maximised state are the compositor's, which keeps every window's (R23.13, decision 0361) | fixed; a chosen view still sets the width, selecting a tab does not. Open: the Text Editor's session (`atomos-text-editor::session`) keeps its windows by the same means -- a write after the changes settle, off the main thread, replaced atomically, an unreadable file set aside, written as the program quits -- in a format of its own; one kit module of these means for every app that keeps windows is a follow-up the coordinator is to number (review of 2026-12-21, finding 4) |
| Search (R23.4) | none | a `GtkSearchBar` at the top of the history pane: typing while the pane has the focus starts it (`key-capture-widget`), and Escape ends it; once the history holds more than a screenful (eight calculations) the bar shows by itself and stays, Escape clearing the query, and shows without taking the focus from the display (GTK's search bar, revealed, gives its entry the focus); it keeps the calculations whose equation or answer holds the query, case and accents aside by the desktop's one folding (`atomos_matching::folded`, decision 0205; 2026-12-22), the units and functions the engine looks up never folded, and says "No Results" in the list's place where none does | departure: no Ctrl+F and no `edit-find-symbolic` toggle. Ctrl+F was upstream's Factorize, kept until 2026-12-28, when it left the key to the desktop's Find (R23.9) and the history's search is not yet bound to it; a search toggle beside the history's own would cut the mode's title ("Programming" needs 430 beside Redo and one toggle), and the search is of the pane, which has no header of its own |
| History pane | the tape, a list box above the display: each solve a row, the equation and the answer side by side, a click on the equation putting it in the display and one on the answer inserting it | the kit's utility pane (`atomos_desktop_kit::utility_pane`, R23.7) at the end of the window, under the header bar, which spans the window: beside the keys above the two-column width, over them below it, and a bottom sheet from the narrow width down (roadmap M22.184; until 2026-12-24 an `AdwOverlaySplitView` of the window's own, which overlaid the keys at every width below the two-column one). Each calculation a row of a `GtkListView` over the window's list, newest first: the answer the title in tabular figures, the equation under it dimmed, the whole calculation, `equation = answer`, its tooltip and its accessible name. A click, Enter or Space inserts the answer at the cursor (`win.insert-answer`) and gives the display the focus; over the keys the pane then closes (`UtilityPane::close_after_use`). Its menu (a secondary click, a long press, the Menu key, Shift+F10) has Copy Result and Copy Calculation, and Ctrl+C on a row with the focus copies its answer. The pane is open by default beside the keys; hiding it there is kept (`show-history`, the pane's `open-beside`, written by the window as the person toggles it there), the width hiding it is not, so that a pane hidden wide stays hidden after the window narrows and widens. The conversion mode has no pane, as upstream's tape was the display's and the mode has no display: the pane is not available there (`UtilityPane::set_available`), and its toggle, F9 and the insertion leave with the display, and the setting stays. Copy, Paste, Undo and Redo while a text entry has the focus (the search, a popover's name) are the entry's own, since GTK runs the application's keys before the entry's. The empty history is a status page, "No History", "Solved calculations appear here". The tape in the display is gone, so that the history lives in one place | added (the owner, 2026-12-20, "results to copy and reuse"); departure from the unification's design (§5.1), which named the kit's sidebar, K9: K9 is a navigation sidebar of single selection whose first item is chosen, and a sidebar moves the primary menu into its header (R23.1); a history is content subordinate to the keys, the HIG's utility pane, which leaves the header alone and sits at the end. Clicking a row no longer puts its equation in the display: Alt+Left does |
| Views (M12.53) | the "Mode Selection" menu: Basic, Advanced, Financial, Programming, Keyboard, Conversion | the view picker, a popover under the title: the group "Calculate" with Basic, Scientific (upstream's Advanced), Programming, Financial and Conversion, each with its own symbolic icon (`data/resources/`, decision 0109) and what it is for, the selected one checked; below them the Keypad switch. A view chosen gives the window its default width, as upstream's mode did | departure: upstream's Keyboard mode is the keypad switch, which every view has; the views are a workspace's, not the window's |
| Workspace (M12.54) | one window's mode, angle unit, word size, base and units in the settings; the names app-wide in two files | each tab one workspace: its view, keypad, angle unit, base, word size, converter units, variables, functions and history, written as a worksheet (`atomos_calculator_model::workspace::worksheet`); a definition that would call itself through other functions is refused with its circle. The preferences keep what is the person's: result format, decimals, trailing zeroes, digit groups | departure: upstream's angle unit and word size rows left the preferences for the views that use them |
| Result forms (Q-601) | none: every result a decimal | an exact result that is no integer, written in decimal, is switched between its decimal, its improper fraction and its mixed number (`1.75`, `7⁄4`, `1 3⁄4`; a proper fraction has no mixed number, an integer and a value without its exact rational no fraction) by a flat circular button in the display's row, between the text and Backspace -- shown only while the display shows such a result, its tooltip and its name the form it switches to ("Show as Fraction", "Show as Mixed Number", "Show as Decimal") -- and by Shift+Ctrl+F (`win.switch-form`, in the keys' table and the shortcuts dialog); a switch is one step of undo, every new result starts as a decimal, and the history's newest calculation and the worksheet keep the form shown, through undo and redo too, the calculation found by the solve that made it; the Conversion view, which shows no display, ignores the key. A fraction is written as Unicode writes one, U+2044 FRACTION SLASH between the numerator and the denominator and U+2009 THIN SPACE after a mixed number's whole part, the sign once in front, so that the text copied or typed in reads back as the value; where a locale sets its digit groups apart by a space, a mixed number's digits are not grouped, the thin space its only space, and the history's search finds U+2044 by the `/` one types. A result whose text is not its value -- a decimal rounded to its digits, or a value without its exact rational, whose float may be a rounding however short its digits -- is marked "≈" before the display's text and before the history row's answer (tooltip and accessible description "Approximately"), and Copy Calculation writes `equation ≈ answer` | added (the owner, 2026-12-20, Q-601); departure from GNOME Calculator, which has neither the forms nor the marker nor a key for them. Shift+Ctrl+F: F for the fraction, shifted since Ctrl+F factorises as upstream's does, and a key no text view binds. The decimal comma of a German locale is proven by the engine's tests (`tests/form.rs`); the window tests run in the C locale's way of writing numbers until the test kit's locale has German numbers (M12.107) |
| Long work (R23.5) | none | none: a calculation says "Calculating…" in the display's status line, bounded by the engine's budget | nothing to do: no work outlasts a second outside a calculation |
| Tabs (R23.3) | none | tabs, each a workspace (the owner, 2026-12-20 22:17): `AdwTabView` in an `AdwTabOverview`, the bar shown while there are two tabs or more, the tab button and overview below the narrow width; a tab's menu: Move to New Window, Close; tabs dragged between windows; titled "Worksheet 1", "Worksheet 2", the lowest free number, and marked with their view's icon | added |

**The smallest size.** Every mode works at the kit's 360 by 294, the
window's size request in every mode; choosing a mode in a window the
person has sized never changes its height (the mode still sets its default
width, as upstream's).

*Upstream.* GNOME Calculator 48.0 (`src/ui/math-window.ui`) and main
(`src/ui/math-window.blp`) set the window's `height-request` to 616 and
the keys' to 260 (48.0: `MathButtons`, `set_size_request (360, 260)`;
main: the advanced, financial and programming panels' `AdwBreakpointBin`s,
360 by 260; in both, the basic keypad's grid five 44px rows by its
stylesheet). Neither has any behaviour for a short window:
there is no height breakpoint, no scrolling of the keys, and no compact
keypad; the only adaptation is the width breakpoint that turns the wide
modes' keys into a carousel of pages, and the `.small` rules of its
stylesheet are for the clamp's narrow class, not for height. The window
simply never gets shorter than 616, which a phone in landscape or a
laptop's 600 high work area cannot give it.

*The choice: a keypad that scrolls below a display that stays in sight.*
The panel stack sits in a vertical `GtkScrolledWindow` (`keys` in
`window.ui`) that propagates its natural height, its viewport giving the
panel its natural height (`vscroll-policy` natural). Where the window has
room, the keys are their natural height, as without the scrolled window:
the scrolled window changes no picture or layout of a window with room,
and only the accessibility trees gain the scrolled window and its viewport
(two `Generic` nodes). Where it has not, the keys scroll, each at its full
size; the viewport scrolls a key the focus reaches into view. The
reasons:

- The expression and the result are the display, which never scrolls
  away, so that what a key does is always seen.
- Every key keeps the size it has in a basic window of upstream's 616
  (40px drawn, in the stylesheet's 44px rows): a compact keypad with fewer or
  smaller keys would fall below it, or need a height breakpoint, which the
  desktop's one table does not have (`atomos_layout::Breakpoint`: only
  `max-width: 400sp`, `600sp` and `720sp`).
- Moving a mode's extra functions to a page or a popover would make every
  mode's keys differ from upstream's at every size, for the sake of the
  smallest one; a scrolled keypad changes nothing above it.
- A breakpoint bin's minimum is its own size request, not its keys', so a
  panel squeezed to 260 warned that its keys exceed it (the programming
  keys in two columns need 325); given its natural height inside a
  scrolled window, no panel is ever smaller than its keys.

The conversion mode keeps the converter's two values and their units in
sight: upstream's 12px top padding and 36px between the two values, which
CSS margins made fixed, are two `Gap` widgets (`crate::gap`) whose natural
height is upstream's and whose minimum is none, so that a short window
takes them before the keys, and a window of upstream's 616 draws them as
upstream. At 294 high the conversion mode shows its first row of keys
below the converter, and its others by scrolling.

*The opening height: the content's.* Upstream's 616 is filled by its
history tape, a scrolled list above the display that expands
(`src/ui/history-view.blp`, `vexpand`). Here the history is the pane
beside the keys, and a window of upstream's height was a quarter empty
below the keys: about 250 pixels in the basic view, seen on the
demonstration desktop of 2026-12-21. The window therefore opens at its
content's natural height, and takes each view's content's height after a
view is chosen, while the person has not sized it
(`Window::follow_content`): the header, the display or the converter,
and the keys whole, nothing empty below them. The height is measured after
every layout, since the clamp's size class, which sets the margins, and
the panels' breakpoints follow the width only once the parts are laid out
at it; the window is laid out at the content's height in the next frame.
A window the person sized, or the compositor gave the size it keeps for
it (R23.13), keeps its height through every view, as above; one the
session opened takes its content's height as a new one does. The window
test holds both (`a_window_not_sized_by_the_person_is_as_tall_as_its_content`);
every view's picture is drawn at its content's height. The preferences in
a basic window, now shorter than they are, scroll, as in any window of
that height.

The window test holds this: every mode fits 360 by 294
(`layout::fits`), with a picture at that size
(`tests/golden/<mode>/narrowest.png`); at 294 high, at 360 and 740 wide,
the display or the converter's values are as tall as at the opening
height, above the keys; no key is smaller than a basic window's; the last
row of keys is out of sight at first and the focus moved to it scrolls it
into sight; and a mode chosen in a window 450 or 294 high keeps its height
(the review's case: the conversion mode in a basic window 450 high forced
it to 542).

**Departures left, for later steps.**

- The kit's shortcuts dialog is drawn of libadwaita 1.7's widgets until
  Debian has libadwaita 1.8's `AdwShortcutsDialog`, which upstream main
  uses.
