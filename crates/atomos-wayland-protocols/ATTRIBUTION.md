# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| wayland | git+https://gitlab.freedesktop.org/wayland/wayland | 1.26.0 | - | MIT |
| wayland-protocols | git+https://gitlab.freedesktop.org/wayland/wayland-protocols | 1.50 | - | MIT |
| wlroots | git+https://gitlab.freedesktop.org/wlroots/wlroots | 0.20.3 | - | MIT |

This crate's code under `src/generated/` is generated from the XML in
`protocols/` by `atomos-wayland-scanner`, which is adopted from
wayland-scanner 0.31.11 (see that crate's ATTRIBUTION.md); each generated
file carries the protocols' documentation as their XML writes it. The XML
is upstream's, byte for byte as each release pinned in
`protocols/pins.yaml` publishes it, and keeps its own notices -- but for
atomos's own `atomos-desktop-shell-v1.xml`,
`atomos-clipboard-history-v1.xml`, `atomos-motion-v1.xml`,
`atomos-keys-v1.xml` and `atomos-protected-surface-v1.xml`.

## wayland-scanner

The generated code's shape is wayland-scanner's, licensed MIT:

    Copyright (c) 2015 Elinor Berger

    Permission is hereby granted, free of charge, to any person obtaining a copy
    of this software and associated documentation files (the "Software"), to deal
    in the Software without restriction, including without limitation the rights
    to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
    copies of the Software, and to permit persons to whom the Software is
    furnished to do so, subject to the following conditions:

    The above copyright notice and this permission notice shall be included in
    all copies or substantial portions of the Software.

    THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
    IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
    FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
    AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
    LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
    OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
    THE SOFTWARE.

## The protocols

Each protocol's notice is the one its XML holds in its `<copyright>`, which
the generated code does not repeat; the release each XML is from is the
one `protocols/pins.yaml` names, and an update whose XML changes a
`<copyright>` changes this list with it, in the same diff:

- `protocols/wayland.xml`, from wayland: Copyright © 2008-2011
  Kristian Høgsberg, © 2010-2011 Intel Corporation, © 2012-2013 Collabora,
  Ltd.
- `protocols/xdg-shell.xml`, from wayland-protocols: Copyright ©
  2008-2013 Kristian Høgsberg, © 2013 Rafael Antognolli, © 2013 Jasper St.
  Pierre, © 2010-2013 Intel Corporation, © 2015-2017 Samsung Electronics
  Co., Ltd, © 2015-2017 Red Hat Inc.
- `protocols/ext-idle-notify-v1.xml`, from wayland-protocols: Copyright ©
  2015 Martin Gräßlin, © 2022 Simon Ser.
- `protocols/text-input-unstable-v3.xml`, from wayland-protocols:
  Copyright © 2012, 2013 Intel Corporation, © 2015, 2016 Jan Arne
  Petersen, © 2017, 2018 Red Hat, Inc., © 2018 Purism SPC; under its own
  permission, below.
- `protocols/input-method-unstable-v2.xml`: Copyright © 2008-2011
  Kristian Høgsberg, © 2010-2011 Intel Corporation, © 2012-2013 Collabora,
  Ltd., © 2012, 2013 Intel Corporation, © 2015, 2016 Jan Arne Petersen,
  © 2017, 2018 Red Hat, Inc., © 2018 Purism SPC.
- `protocols/virtual-keyboard-unstable-v1.xml`: Copyright © 2008-2011
  Kristian Høgsberg, © 2010-2013 Intel Corporation, © 2012-2013 Collabora,
  Ltd., © 2018 Purism SPC.
- `protocols/viewporter.xml`, from wayland-protocols: Copyright ©
  2013-2016 Collabora, Ltd.
- `protocols/presentation-time.xml`, from wayland-protocols: Copyright ©
  2013-2014 Collabora, Ltd.
- `protocols/fractional-scale-v1.xml`, from wayland-protocols: Copyright
  © 2022 Kenny Levinsen.
- `protocols/xdg-activation-v1.xml`, from wayland-protocols: Copyright ©
  2020 Aleix Pol Gonzalez, © 2020 Carlos Garnacho.
- `protocols/security-context-v1.xml`, from wayland-protocols: Copyright
  © 2021 Simon Ser.
- `protocols/ext-session-lock-v1.xml`, from wayland-protocols: Copyright
  2021 Isaac Freund; its permission is the one below without the words
  "(including the next paragraph)".
- `protocols/linux-dmabuf-v1.xml`, from wayland-protocols: Copyright ©
  2014, 2015 Collabora, Ltd.
- `protocols/primary-selection-unstable-v1.xml`, from wayland-protocols:
  Copyright © 2015, 2016 Red Hat.
- `protocols/ext-data-control-v1.xml`, from wayland-protocols: Copyright
  © 2018 Simon Ser, © 2019 Ivan Molodetskikh, © 2024 Neal Gompa.
- `protocols/pointer-gestures-unstable-v1.xml`, from wayland-protocols:
  Copyright © 2015, 2021 Red Hat Inc.; under text-input-v3's permission,
  below.
- `protocols/fifo-v1.xml`, from wayland-protocols: Copyright © 2023
  Valve Corporation.
- `protocols/commit-timing-v1.xml`, from wayland-protocols: Copyright ©
  2023 Valve Corporation.
- `protocols/tearing-control-v1.xml`, from wayland-protocols: Copyright
  © 2021 Xaver Hugl.
- `protocols/xdg-toplevel-tag-v1.xml`, from wayland-protocols: Copyright
  © 2024 Xaver Hugl.
- `protocols/xdg-session-management-v1.xml`, from wayland-protocols:
  Copyright 2018 Mike Blumenkrantz, 2018 Samsung Electronics Co., Ltd,
  2018 Red Hat Inc.
- `protocols/single-pixel-buffer-v1.xml`, from wayland-protocols:
  Copyright © 2022 Simon Ser.
- `protocols/alpha-modifier-v1.xml`, from wayland-protocols: Copyright ©
  2024 Xaver Hugl.
- `protocols/pointer-constraints-unstable-v1.xml`, from
  wayland-protocols: Copyright © 2014 Jonas Ådahl, © 2015 Red Hat Inc.
- `protocols/relative-pointer-unstable-v1.xml`, from wayland-protocols:
  Copyright © 2014 Jonas Ådahl, © 2015 Red Hat Inc.

The input method's two protocols come from wlroots, whose `protocol/`
directory carries them and no release of wayland or wayland-protocols
does (decision 0222): each file byte for byte the one in the wlroots
release `protocols/pins.yaml` names, its tarball signed by a key
`protocols/keys/wlroots.pgp` holds.

All but text-input-v3, ext-data-control-v1 and pointer-gestures under the
same permission, word for word from wayland.xml:

    Permission is hereby granted, free of charge, to any person
    obtaining a copy of this software and associated documentation files
    (the "Software"), to deal in the Software without restriction,
    including without limitation the rights to use, copy, modify, merge,
    publish, distribute, sublicense, and/or sell copies of the Software,
    and to permit persons to whom the Software is furnished to do so,
    subject to the following conditions:

    The above copyright notice and this permission notice (including the
    next paragraph) shall be included in all copies or substantial
    portions of the Software.

    THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
    EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
    MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
    NONINFRINGEMENT.  IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS
    BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN
    ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
    CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
    SOFTWARE.

text-input-v3, ext-data-control-v1 and pointer-gestures under their own,
the same in all three, word for word from their XML:

    Permission to use, copy, modify, distribute, and sell this
    software and its documentation for any purpose is hereby granted
    without fee, provided that the above copyright notice appear in
    all copies and that both that copyright notice and this permission
    notice appear in supporting documentation, and that the name of
    the copyright holders not be used in advertising or publicity
    pertaining to distribution of the software without specific,
    written prior permission.  The copyright holders make no
    representations about the suitability of this software for any
    purpose.  It is provided "as is" without express or implied
    warranty.

    THE COPYRIGHT HOLDERS DISCLAIM ALL WARRANTIES WITH REGARD TO THIS
    SOFTWARE, INCLUDING ALL IMPLIED WARRANTIES OF MERCHANTABILITY AND
    FITNESS, IN NO EVENT SHALL THE COPYRIGHT HOLDERS BE LIABLE FOR ANY
    SPECIAL, INDIRECT OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
    WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN
    AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION,
    ARISING OUT OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF
    THIS SOFTWARE.

## The signing keys

`protocols/keys/<project>.pgp` holds the primary key of each person who
signs a project's releases, as the update verifies them: the key packets
alone, taken from the keyrings Debian's maintainers keep of each project
(`debian/upstream/signing-key.asc` of Debian's wayland and
wayland-protocols packages) and limited to the keys that signed a release
of the two years before 2026-12-21. `protocols/pins.yaml` pins each by the
SHA-256 of its key packet. wlroots' releases are signed by Simon Ser's key,
34FF9526CFEF0E97A340E2E40FDE7BE0E88F5E48, which signs wayland's and
wayland-protocols' releases too: `keys/wlroots.pgp` is that key's packet,
byte for byte as `keys/wayland-protocols.pgp` holds it, and wlroots 0.20.3's
signature was verified by it as the update verifies every release
(2026-12-22).
