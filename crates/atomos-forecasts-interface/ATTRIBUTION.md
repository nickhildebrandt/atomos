# Attribution

This crate, the interface between the forecast service and the Weather
(decision 0206), is atomos' own: no program's code is taken into it. What
it holds of others' is data, in its tests' fixtures alone; nothing that
links it ships any of it.

## Data

- `tests/fixtures/symbols/legends.json`: MET Norway's legend of its weather
  symbols (`metno/weathericons`, `weather/legend.csv`, MIT), converted to
  JSON on 2026-12-21, as its `_source` says. The test of the symbols' form
  holds every code of it, with each of its heights of the sun, to the form
  both sides take; neither holds a list of the codes as a bound.
