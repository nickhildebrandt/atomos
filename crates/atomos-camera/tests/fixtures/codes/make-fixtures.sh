#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Makes the QR codes the tests' camera shows in the code mode: a link the
# Camera offers to open, and a Wi-Fi network's text it offers only to copy.
# qrencode 4.1.1 (Debian's qrencode), eight pixels a module, a quiet zone of
# four modules.
set -eu
cd "$(dirname "$0")"
qrencode -o link.png -s 8 -m 4 'https://example.org/atomos'
qrencode -o text.png -s 8 -m 4 'WIFI:T:WPA;S:atomos;P:camera;;'
