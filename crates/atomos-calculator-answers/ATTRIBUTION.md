# Attribution

This crate, the answers helper of the Calculator of the atomos Desktop,
carries the part of the port of **GNOME Calculator 51** (repository
<https://gitlab.gnome.org/GNOME/gnome-calculator>) that answers GNOME
Shell's search: `search-provider/search-provider.vala` ran
`gnome-calculator --solve` for each query, in a process of its own,
unconfined, under `EvaluationBudget.for_search` (`lib/evaluation-budget.vala`).
GNOME is named here as the origin only.

Here one helper answers every question for as long as it runs, confined by
`atomos-confinement`'s layers before it reads one (decision 0139), the
engine being `atomos-calculator-model`'s port of upstream's `libcalculator`
under `Limits::search`. What it takes from upstream is the behaviour -- a
query evaluated as one expression, under the search's budget -- rather
than any code; its channel's messages
(`atomos_calculator_model::answers`), its list of system calls
(`data/system-calls`, the trace of its reference work) and its tests are
the port's own.

GNOME Calculator is licensed GPL-3.0-or-later; this crate is
GPL-3.0-or-later.
