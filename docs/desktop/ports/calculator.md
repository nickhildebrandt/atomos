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
| lib/number.vala (2170) | `Number` = MPC complex + `force_float` + `finite` flag + exact GMP rational shadow; all arithmetic; `mp_set_from_string`, `set_from_sexagesimal`, `parse_literal_prefix` | model `number.rs` (`Number { c: rug::Complex, exact: Option<rug::Rational>, force_float: bool }`), `number/parse.rs`, `number/bits.rs`, `number/trig.rs`, `number/stats.rs`, `number/factor.rs` | precision becomes a field of an `Ctx`/`Precision` value, not a static |
| lib/mpfr-glue.vala (28) + libmpfr/ | `MPFRG.RealRef` compact wrapper (vapi glue) | dropped (rug) | |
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
| src/math-history.vala (158) | `HistoryView`, `HistoryEntry` | app `history.rs` | |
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
13. **F** `permutation`/`combination` use `to_integer()` (i64, saturating) -> wrong above 2^63 (insp.); use `rug::Integer` (and GMP `mpz_bin_ui`/factorials) for exact integer results.
14. **F** `modexp` / `a^b mod m`: negative exponents use a non-integer reciprocal, `m = 0` is not rejected; superscript powers (`2¹⁰ mod 7`) skip modular exponentiation. Use `Integer::pow_mod` with proper errors (inverse via `invert` when it exists).
15. **F** Factorize: trivial Miller-Rabin bases 0 and 1, trial division with 2000-bit floats above 2^64, unbounded time. Use `Integer::is_probably_prime(30)` + Pollard-Brent rho / trial division with budget and cancellation.
16. **F** `mpfr_root` is deprecated in MPFR 4 -> `mpfr_rootn_ui` (rug `Float::root`), check −0 handling.
17. **F** `f^-n x` for trig functions means (f^-1 x)^n, not 1/f(x)^n (insp.) — document or restrict to `^-1`.
18. **F** Error token NULL prints “(null)” (`Function “(null)” is not defined`, FunctionNode, equation-parser.vala:409); lexer errors show the raw token as the message (`1e5` -> "e5", 48.1). Give every error a proper message (new msgid e.g. "Invalid number “%s”").
19. **F** `rand` uses GLib's global PRNG seeded with the current microsecond (10^6 possible streams). Seed from the OS.
20. **F** 32-bit platforms: the vapi passes `int64` as C `long` (`mpc_set_si_si`, `mpz` via `long`) -> truncation and test failures on i586/armv7 (#503). rug with explicit `i64`/`u64` conversions avoids this; still run the tests on 32-bit if atomos ships 32-bit.

### 13.2 Units, financial, persistence
21. **F** Unit factors approximated (mph, knot, ft/s, ft², gallon, quart, pint, ounce, stone, point, rack unit, inHg, psi, parsec; list in 5.2); temperature fine. Use exact definitions as rationals; keep display names.
22. **F** Symbols that can never be typed (`in` = keyword, symbols containing spaces or `/`) — accept them in the converter only, document; `pt` ambiguity documented.
23. **D** `unit-symbols` are translatable; translated symbol lists replace the English ones, which broke conversions in some locales (#239, #469, #420). Always accept the canonical English symbols plus translated aliases; give translators context comments.
24. **F** DDB: inverted error condition shows "Error: the number of periods must be positive" for every valid input (financial.vala:110); financial results ignore Number errors (shows 0); an invalid last entry activated by Enter passes NULL -> crash (buttons-financial.vala:160ff). Validate entries visibly (`error` style + a11y INVALID), evaluate entries as expressions.
25. **F** Variables file loses complex values and precision beyond ~51 digits, writes the whole file on every assignment from the solver thread; custom-functions file breaks on `@`/`=` in descriptions. Versioned exact format, writes on the main thread or a writer task (7.2/7.3).

### 13.3 Application, settings, command line
26. **F** `settings.delay()` + `apply()` only at shutdown: preference changes are lost on crash and invisible to other processes (gnome-calculator.vala:117,189). Write immediately.
27. **F** `--mode` is persisted as the next default mode (#499): do not save a mode that came from the command line until the user changes it.
28. **F** `--solve`: deletes all spaces when THOUSEP is empty (C/POSIX locale: `ln e`, `1 m in cm` fail, 48.1), prints `Error: ErrorCode.UNKNOWN_VARIABLE` (untranslated enum names), initialises the currency manager (cache warnings on stderr, 48.1), uses 1000-bit precision unlike the GUI (2000). Same evaluator, messages and precision as the GUI; exit code 1 on error (gcalccmd always exits 0).
29. **F** `--equation "14/4"` keeps `/` while typing maps it to `÷` (#543): normalise all inserted text (command line, paste, history, completion) through one input mapping.
30. **F** History: unbounded `history-tape` in dconf; rows not activatable by keyboard (8.G); click regression #506. Cap the tape, make rows `activatable` (Enter inserts), keep Alt+Left/Right.
31. **F** `gtk_show_uri` deprecated -> `GtkUriLauncher`; help URI `help:gnome-calculator` -> atomos manual; Flatpak/host Yelp mismatch (#538) irrelevant on atomos but use the atomos help mechanism.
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
| R11.6 contrast | no high-contrast, dark-style or text-scale tests yet |
| R16.3, R22.9 budgets | fails on the build VM's llvmpipe (236.6 ms warm, 167.1 MiB), as upstream does; inside with Cairo (108.9 ms, 42.4 MiB); the verdict waits for hardware (DQ-8; measurement 0111) |
| R20.3, R22.12 fluidity | no fluidity harness exists yet (FL-3, DQ-7); the reference interaction will be typing into the display and switching modes |
| R22.14, R22.15 sandbox | no `sandbox.toml` and no seccomp list: the sandbox helper and its profile format do not exist yet |

## 14. Size estimate of the Rust port

Upstream reference (without currency/search/GCalc/gci): lib ≈ 9 800 Vala lines (of which MathEquation 1 809), src ≈ 4 400 Vala lines, 14 Blueprint files ≈ 6 950 lines, CSS 399, tests (kept parts) ≈ 2 440 Vala lines + 59 GCalc-derived cases.

| Crate / module | Content | Est. Rust lines (code) | Est. test lines |
|---|---|---|---|
| model `lexer` | char classes, maximal munch, name resolver trait | 450 | 250 |
| model `parser` (+`ast`) | precedence insertion, recursive descent, special cases | 800 | (in equation tables) |
| model `eval` | node semantics, scopes, budget charging, error spans | 600 | |
| model `number` (`mod`, `parse`, `trig`, `bits`, `stats`, `factor`) | rug-backed Number with exact rational shadow | 1 400 | 1 300 (test-number grid port + gaps of 11.3) |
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
