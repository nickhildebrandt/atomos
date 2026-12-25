# Attribution

This crate, the forecast service of the atomos Desktop (decision 0206), is
atomos' own: no program's code is taken into it. What it holds of others'
is data, in its tests' fixtures alone; the program ships none of it.

## Data

- `tests/fixtures/met/oslo-complete.json`: MET Norway's
  `locationforecast/2.0/complete` for 59.91 N, 10.75 E, fetched on
  2026-12-21 at 01:31 UTC and trimmed to the first eleven entries of its
  time series and its last by `make-fixtures.py` beside it -- data of the
  Norwegian Meteorological Institute (MET Norway), licensed under CC BY
  4.0. The service's tests read it as MET's answer.

## Forecasts at run time

Every forecast the service fetches and serves is MET Norway's, under CC BY
4.0; the Weather, which shows them, credits MET Norway as its terms ask.
