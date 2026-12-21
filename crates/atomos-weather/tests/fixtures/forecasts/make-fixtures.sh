#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
#
# The forecast the window tests' fake service answers: the engine's own
# fixture, the forecast service's answer for Oslo of 21 December 2026 as
# atomos-weather-model's tests/fixtures/forecast/make-fixtures.py makes it
# from MET Norway's live answer. Run from this directory after the engine's
# fixture changes.
set -eu
cp ../../../../atomos-weather-model/tests/fixtures/forecast/oslo.json oslo.json
