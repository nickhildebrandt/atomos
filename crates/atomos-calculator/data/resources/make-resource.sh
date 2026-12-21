#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Compiles the Calculator's own icons, as de.ts13.atomos.Calculator.gresource.xml
# lists them, into calculator.gresource beside this script (decision 0109). A
# developer's step, run when an icon changes and never by a build: the
# program embeds the committed file with include_bytes!, and the oracle test
# compiles it again and holds the committed file to the result, as the
# settings fixture's (R8.4). The icons' xml-stripblanks runs xmllint, named
# here so that a missing one fails.
set -eu
cd "$(dirname "$0")"
XMLLINT=/usr/bin/xmllint /usr/bin/glib-compile-resources --sourcedir . \
    --target calculator.gresource de.ts13.atomos.Calculator.gresource.xml
