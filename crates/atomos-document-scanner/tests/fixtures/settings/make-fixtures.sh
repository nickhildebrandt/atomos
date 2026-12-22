#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Compiles the Document Scanner's schema
# (data/de.ts13.atomos.DocumentScanner.gschema.xml) into gschemas.compiled
# beside this script, the file GLib reads from GSETTINGS_SCHEMA_DIR in the UI
# tests (§5d rule 32). The oracle test compiles it again and holds the
# committed file to the result.
set -eu
cd "$(dirname "$0")"
/usr/bin/glib-compile-schemas --strict --targetdir . ../../../data
