# Attribution

This crate's code under `src/generated/` is generated from the XML in
`protocols/` by `atomos-wayland-scanner`, which is adopted from
wayland-scanner 0.31.11 (see that crate's ATTRIBUTION.md); each generated
file carries the protocols' documentation as their XML writes it. The XML
is upstream's, byte for byte as each release pinned in
`protocols/pins.yaml` publishes it, and keeps its own notices.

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

All under the same permission, word for word from wayland.xml:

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

## The signing keys

`protocols/keys/<project>.pgp` holds the primary key of each person who
signs a project's releases, as the update verifies them: the key packets
alone, taken from the keyrings Debian's maintainers keep of each project
(`debian/upstream/signing-key.asc` of Debian's wayland and
wayland-protocols packages) and limited to the keys that signed a release
of the two years before 2026-12-21. `protocols/pins.yaml` pins each by the
SHA-256 of its key packet.
