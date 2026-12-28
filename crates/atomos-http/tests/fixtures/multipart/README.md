# What the readers servers read multipart bodies and forms with read

The reference the differential tests of `atomos_http::multipart`
(`tests/readers.rs`) and of `atomos_uri::form` (`atomos-uri`'s
`tests/form.rs`) are held to (roadmap M5.223, REQ-FORMAT-271 to -277): what
the readers of the frameworks behind a web guard read of each body of a
corpus. No reader is installed on a build machine or called by a test: the
readings were recorded once, on 2026-12-28, in a throwaway Debian 13 guest,
and the tests read them from these tables.

- `corpus.tsv`: the multipart bodies, a row a case: its name, its kind, its
  content type and its body in hexadecimal. The forms are
  `crates/atomos-uri/tests/fixtures/forms/corpus.tsv`, in the same form.
- `readings.tsv`: a row a case and reader: `refused` (an error, also one
  beside parts read), or `read` and the parts it read, sorted, each
  `name:filename:content` in hexadecimal, `-` for a part that is no file.
  The forms' readings are `crates/atomos-uri/tests/fixtures/forms/readings.tsv`.
- `versions.tsv`: the guest's packages and the readers' versions, as the
  guest said them.

## The readers

Each from Debian 13's archive (`versions.tsv`), each called as its
framework calls it:

| Reader | Framework | Version | Called |
| --- | --- | --- | --- |
| `werkzeug` | Flask | Werkzeug 3.1.3 | `werkzeug.formparser.parse_form_data`, its defaults; an error it silences is a refusal |
| `python-multipart` | FastAPI | python-multipart 0.0.20 | `python_multipart.parse_form` with callbacks (multipart only) |
| `starlette` | FastAPI | Starlette 0.46.1 | `Request.form()` |
| `go` | Gin, Coraza | Go 1.24.4 | `ParseForm`, `ParseMultipartForm(32 << 20)` |
| `php` | Laravel | PHP 8.4.29 | `php -S` with a router, `$_POST` and `$_FILES`, each body sent by curl |
| `busboy` | Express | busboy 1.6.0 on Node 20.19.2 | `busboy({headers})`, its defaults |
| `urlsearchparams` | the URL Standard | Node 20.19.2 | `new URLSearchParams(body)` (forms only) |

## Recording again

In a throwaway Debian 13 guest (the `genericcloud` image, 4 processors,
4 GiB, reached over SSH as root; nothing of it kept), from the repository's
root:

    mkdir -p guest/goreader
    awk '/^File `guest\//{split($2,a,"`"); name=a[2]; next}
         /^```/{if(name!=""&&!inside){inside=1;next} if(inside){inside=0;name="";next}}
         inside{print > name}' crates/atomos-http/tests/fixtures/multipart/README.md
    cp crates/atomos-http/tests/fixtures/multipart/corpus.tsv guest/corpus-multipart.tsv
    cp crates/atomos-uri/tests/fixtures/forms/corpus.tsv guest/corpus-forms.tsv

then `guest/` copied into the guest as `/root/guest`, and in it:

    bash /root/guest/provision.sh
    bash /root/guest/run.sh

and the guest's `/root/guest/out/multipart-readings.tsv`,
`out/forms-readings.tsv` and `out/versions.tsv` copied back as this
directory's `readings.tsv`, the forms' `readings.tsv` and `versions.tsv`.
Every reader runs under an 8 GiB address-space cap; `run.sh` says each
step's exit code. A reader that reads a body otherwise after an upgrade
shows as a changed row of `readings.tsv`, and the differential tests say
whether atomos still reads every part it reads alike.

## The programs

File `guest/provision.sh`:

```sh
#!/bin/bash
# The guest's readers, from Debian 13's archive (npm only where Debian has no busboy).
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -y -q python3-werkzeug python3-multipart golang-go php-cli nodejs curl ca-certificates >/dev/null
echo "core packages installed"
apt-get install -y -q node-busboy >/dev/null && echo "node-busboy installed" || echo "node-busboy: not installed"
apt-get install -y -q python3-starlette >/dev/null && echo "python3-starlette installed" || echo "python3-starlette: not installed"
if ! (cd / && node -e "require('busboy')" 2>/dev/null); then
    echo "busboy not loadable from Debian; npm busboy@1.6.0"
    apt-get install -y -q npm >/dev/null
    mkdir -p /root/npm && cd /root/npm && npm install --no-audit --no-fund busboy@1.6.0
fi
echo provisioned
```

File `guest/run.sh`:

```sh
#!/bin/bash
# Every reader over the corpus, each under the address-space soft cap; STEP lines carry exit codes.
set -uo pipefail
cd /root/guest
mkdir -p out
python3 -I tables.py corpus corpus-forms.tsv corpus-multipart.tsv corpus.json
echo "STEP corpus exit=$?"
CAP=(prlimit --as=8589934592:unlimited)
# The cap refuses a 9 GiB allocation (checked once before the readers run).
"${CAP[@]}" python3 -I -c 'import resource; print("RLIMIT_AS soft", resource.getrlimit(resource.RLIMIT_AS)[0]); bytearray(9 * 1024**3)' > out/capcheck.log 2>&1
echo "STEP capcheck exit=$? (non-zero expected: $(tail -1 out/capcheck.log))"; head -1 out/capcheck.log

step() {
    local name=$1; shift
    timeout 600 "$@" > "out/$name.log" 2>&1
    local rc=$?
    echo "STEP $name exit=$rc"
    if [ "$rc" -ne 0 ]; then echo "--- tail of $name"; tail -40 "out/$name.log"; else tail -3 "out/$name.log"; fi
}

for r in werkzeug python-multipart python-multipart-querystring; do
    step "$r" "${CAP[@]}" python3 -I pyreaders.py "$r" corpus.json "out/$r.json"
done
if python3 -I -c 'import starlette' 2>/dev/null; then
    step starlette "${CAP[@]}" python3 -I pyreaders.py starlette corpus.json out/starlette.json
else
    echo "STEP starlette skipped: python3-starlette not installed"
fi

export GOTOOLCHAIN=local GOFLAGS= GOPATH=/root/go GOCACHE=/root/.cache/go-build
step go-build bash -c 'cd /root/guest/goreader && "$@" go build -o /root/goreader-bin main.go' _ "${CAP[@]}"
step go "${CAP[@]}" /root/goreader-bin corpus.json out/go.json

step node "${CAP[@]}" node nodereader.js corpus.json out/busboy.json out/urlsearchparams.json

mkdir -p /root/phproot && cp router.php /root/phproot/router.php
port=18080
"${CAP[@]}" timeout 900 php -d display_errors=1 -d html_errors=0 -d error_reporting=E_ALL -S 127.0.0.1:$port -t /root/phproot /root/phproot/router.php > out/php-server.log 2>&1 &
php_pid=$!
up=no
for _ in $(seq 100); do
    if curl -s -o /dev/null --max-time 2 "http://127.0.0.1:$port/"; then up=yes; break; fi
    sleep 0.2
done
echo "php server up: $up (pid $php_pid)"
if [ "$up" = yes ]; then
    step php python3 -I phpdriver.py "$port" corpus.json out/php.json /root/phpbodies
else
    echo "STEP php exit=1 (server not answering)"; tail -40 out/php-server.log
fi
kill "$php_pid" 2>/dev/null; wait "$php_pid" 2>/dev/null
echo "--- php server log tail"; tail -15 out/php-server.log

{
    dpkg-query -W -f '${Package}\t${Version}\n' python3 python3-werkzeug python3-multipart python3-python-multipart python3-starlette golang-go 'golang-1.*-go' php-cli 'php8.*-cli' nodejs node-busboy curl 2>/dev/null
    echo "go	$(go version)"
    echo "php	$(php -r 'echo PHP_VERSION;')"
    echo "node	$(node -v)"
    echo "python	$(python3 -V)"
    python3 -I -c 'import importlib.metadata as m
for d in ("werkzeug", "python-multipart", "multipart", "starlette"):
    try: print(f"pydist-{d}\t{m.version(d)}")
    except Exception as e: print(f"pydist-{d}\tnone")'
    [ -f /root/npm/node_modules/busboy/package.json ] && echo "npm-busboy	$(python3 -I -c 'import json; print(json.load(open("/root/npm/node_modules/busboy/package.json"))["version"])')"
    pm=$(python3 -I -c 'import python_multipart; print(python_multipart.__file__)' 2>&1)
    echo "python_multipart-module	$pm	$(dpkg -S "$(dirname "$pm")" 2>&1 | head -1)"
    m=$(python3 -I -c 'import multipart; print(multipart.__file__)' 2>&1)
    echo "multipart-module	$m	$(dpkg -S "$m" 2>&1 | head -1)"
    echo "busboy-module	$(dpkg -S /usr/share/nodejs/busboy 2>&1 | head -1)"
    echo "debian	$(cat /etc/debian_version)"
    echo "kernel	$(uname -r)"
} > out/versions.tsv 2>&1
cat out/versions.tsv
python3 -I tables.py readings corpus.json out out/forms-readings.tsv out/multipart-readings.tsv
echo "STEP readings exit=$?"
echo "run done"
```

File `guest/tables.py`:

```python
#!/usr/bin/python3 -I
"""The corpus's tables and the readings' tables, in the guest.

  tables.py corpus <corpus.tsv>... <corpus.json>
      the drivers' corpus from the repository's tables: each row a case's id,
      kind (form or multipart), content type and body in hexadecimal.
  tables.py readings <corpus.json> <outdir> <forms.tsv> <multipart.tsv>
      each reader's reading of each case, from <outdir>/<reader>.json, as the
      tests read it: a row per case and reader, `refused` (an error, also one
      beside parts read) or `read` and the parts, sorted, each
      name:filename:content in hexadecimal, `-` for a part that is no file.
"""
import base64
import json
import os
import sys

READERS = {
    "form": ["werkzeug", "starlette", "go", "php", "busboy", "urlsearchparams"],
    "multipart": ["werkzeug", "python-multipart", "starlette", "go", "php", "busboy"],
}


def corpus(tables, out):
    cases = []
    for table in tables:
        for line in open(table, encoding="ascii").read().splitlines()[1:]:
            case_id, kind, content_type, body = line.split("\t")
            cases.append({"id": case_id, "kind": kind, "content_type": content_type,
                          "body_b64": base64.b64encode(bytes.fromhex(body)).decode()})
    json.dump(cases, open(out, "w"), indent=1)


def name_bytes(name):
    """A name as the drivers write it, text whose bytes that were no UTF-8 are \\xNN; none empty."""
    if name is None:
        return b""
    data = bytearray()
    index = 0
    while index < len(name):
        if name.startswith("\\x", index) and index + 4 <= len(name):
            try:
                data.append(int(name[index + 2:index + 4], 16))
                index += 4
                continue
            except ValueError:
                pass
        data.extend(name[index].encode())
        index += 1
    return bytes(data)


def reading(entry):
    if entry.get("error") or entry.get("silenced_error"):
        return ["refused"]
    parts = []
    for name, value in entry.get("fields", []):
        parts.append((name_bytes(name), None, base64.b64decode(value) if value else b""))
    for name, filename, _, content in entry.get("files", []):
        parts.append((name_bytes(name), name_bytes(filename) if filename is not None else b"",
                      base64.b64decode(content) if content else b""))
    parts.sort(key=lambda part: (part[0], part[1] is not None, part[1] or b"", part[2]))
    return ["read"] + [
        f"{name.hex()}:{'-' if filename is None else filename.hex()}:{content.hex()}"
        for name, filename, content in parts
    ]


def readings(corpus_json, outdir, forms, multipart):
    read = {}
    for reader in sorted({r for names in READERS.values() for r in names}):
        path = os.path.join(outdir, f"{reader}.json")
        if os.path.exists(path):
            read[reader] = json.load(open(path))
    tables = {"form": open(forms, "w"), "multipart": open(multipart, "w")}
    for table in tables.values():
        table.write("case\treader\treading\n")
    for case in json.load(open(corpus_json)):
        for reader in READERS[case["kind"]]:
            entry = read.get(reader, {}).get(case["id"])
            if entry is not None:
                tables[case["kind"]].write("\t".join([case["id"], reader] + reading(entry)) + "\n")
    for table in tables.values():
        table.close()


if __name__ == "__main__":
    if sys.argv[1:2] == ["corpus"] and len(sys.argv) >= 4:
        corpus(sys.argv[2:-1], sys.argv[-1])
    elif sys.argv[1:2] == ["readings"] and len(sys.argv) == 6:
        readings(*sys.argv[2:])
    else:
        sys.exit(__doc__)
```

File `guest/pyreaders.py`:

```python
#!/usr/bin/python3 -I
"""Python readers over the corpus: pyreaders.py <reader> <corpus.json> <out.json>.

reader: werkzeug | python-multipart | python-multipart-querystring | starlette
Names, file names and content types are text: bytes that are no UTF-8 are written as \\xNN.
Values and file contents are base64 of the bytes the reader gave (str values as UTF-8)."""
import asyncio
import base64
import io
import json
import sys
import traceback


def b64(x):
    if x is None:
        return None
    if isinstance(x, str):
        x = x.encode("utf-8", "surrogatepass")
    return base64.b64encode(x).decode()


def text(x):
    if x is None:
        return None
    if isinstance(x, bytes):
        return x.decode("utf-8", "backslashreplace")
    return x


def err(e):
    return f"{type(e).__name__}: {e}"


def werkzeug_read(case, body):
    from werkzeug.formparser import parse_form_data

    def environ():
        return {"REQUEST_METHOD": "POST", "CONTENT_TYPE": case["content_type"], "CONTENT_LENGTH": str(len(body)),
                "wsgi.input": io.BytesIO(body), "SERVER_NAME": "localhost", "SERVER_PORT": "80",
                "wsgi.url_scheme": "http", "SERVER_PROTOCOL": "HTTP/1.1", "PATH_INFO": "/", "QUERY_STRING": ""}

    # Flask's reading: parse_form_data with its defaults (silent=True: a parse error leaves the form empty).
    _stream, form, files = parse_form_data(environ())
    rec = {"fields": [[text(k), b64(v)] for k, v in form.items(multi=True)],
           "files": [[text(k), text(f.filename), text(f.content_type), b64(f.read())] for k, f in files.items(multi=True)]}
    # The error the default silences, from the same call with silent=False (recorded beside, not instead).
    try:
        parse_form_data(environ(), silent=False)
    except Exception as e:  # noqa: BLE001
        rec["silenced_error"] = err(e)
    return rec


def pm_module():
    try:
        import python_multipart as pm
    except ImportError:
        import multipart as pm
    return pm


def pm_read(case, body):
    pm = pm_module()
    fields, files = [], []

    def on_field(f):
        fields.append([text(f.field_name), b64(f.value)])

    def on_file(f):
        fo = f.file_object
        fo.seek(0)
        files.append([text(f.field_name), text(f.file_name), text(getattr(f, "content_type", None)), b64(fo.read())])

    headers = {"Content-Type": case["content_type"], "Content-Length": str(len(body))}
    pm.parse_form(headers, io.BytesIO(body), on_field, on_file)
    return {"fields": fields, "files": files}


def pm_qs_read(case, body):
    pm = pm_module()
    fields = []
    cur = {}

    def on_field_start():
        cur.clear()
        cur["name"], cur["data"], cur["has_data"] = [], [], False

    def on_field_name(data, start, end):
        cur["name"].append(data[start:end])

    def on_field_data(data, start, end):
        cur["has_data"] = True
        cur["data"].append(data[start:end])

    def on_field_end():
        fields.append([text(b"".join(cur["name"])), b64(b"".join(cur["data"])) if cur["has_data"] else None])

    p = pm.QuerystringParser({"on_field_start": on_field_start, "on_field_name": on_field_name,
                              "on_field_data": on_field_data, "on_field_end": on_field_end})
    p.write(body)
    p.finalize()
    return {"fields": fields, "files": []}


def starlette_read(case, body):
    from starlette.datastructures import UploadFile
    from starlette.requests import Request

    scope = {"type": "http", "method": "POST", "path": "/", "raw_path": b"/", "query_string": b"",
             "headers": [(b"content-type", case["content_type"].encode("latin-1")),
                         (b"content-length", str(len(body)).encode())]}
    sent = []

    async def receive():
        if not sent:
            sent.append(1)
            return {"type": "http.request", "body": body, "more_body": False}
        return {"type": "http.disconnect"}

    async def go():
        req = Request(scope, receive)
        form = await req.form()
        fields, files = [], []
        for k, v in form.multi_items():
            if isinstance(v, UploadFile):
                files.append([text(k), text(v.filename), text(v.content_type), b64(await v.read())])
            else:
                fields.append([text(k), b64(v)])
        await form.close()
        return {"fields": fields, "files": files}

    return asyncio.run(go())


READERS = {"werkzeug": werkzeug_read, "python-multipart": pm_read,
           "python-multipart-querystring": pm_qs_read, "starlette": starlette_read}


def main():
    reader, corpus, out = sys.argv[1], sys.argv[2], sys.argv[3]
    fn = READERS[reader]
    res = {}
    for case in json.load(open(corpus)):
        if reader == "python-multipart-querystring" and case["kind"] != "form":
            continue
        body = base64.b64decode(case["body_b64"])
        try:
            res[case["id"]] = fn(case, body)
        except Exception as e:  # noqa: BLE001
            res[case["id"]] = {"error": err(e)}
            tb = traceback.format_exc().strip().splitlines()
            res[case["id"]]["where"] = tb[-3:-1] if len(tb) > 2 else tb
    json.dump(res, open(out, "w"), indent=1)
    if reader.startswith("python-multipart"):
        m = pm_module()
        print("module", m.__name__, m.__file__, getattr(m, "__version__", "?"))
    print(reader, "cases", len(res), "errors", sum(1 for v in res.values() if "error" in v))


if __name__ == "__main__":
    main()
```

File `guest/goreader/main.go`:

```go
// net/http's form readers over the corpus: goreader <corpus.json> <out.json>.
// form cases: ParseForm(); multipart cases: ParseMultipartForm(32 << 20).
// Go's url.Values and MultipartForm maps lose the order between names: names are
// written sorted, the values of one name in the reader's order. Every error returned
// is recorded beside what the request holds after it.
package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime"
	"sort"
	"strings"
	"unicode/utf8"
)

type Case struct {
	ID   string `json:"id"`
	Kind string `json:"kind"`
	CT   string `json:"content_type"`
	Body string `json:"body_b64"`
}

func text(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		r, n := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && n <= 1 {
			fmt.Fprintf(&b, "\\x%02x", s[i])
			i++
			continue
		}
		b.WriteString(s[i : i+n])
		i += n
	}
	return b.String()
}

func b64(s []byte) string { return base64.StdEncoding.EncodeToString(s) }

func sortedKeys[V any](m map[string]V) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

func read(c Case) map[string]any {
	body, err := base64.StdEncoding.DecodeString(c.Body)
	if err != nil {
		return map[string]any{"error": "corpus: " + err.Error()}
	}
	req, err := http.NewRequest("POST", "http://localhost/", bytes.NewReader(body))
	if err != nil {
		return map[string]any{"error": "NewRequest: " + err.Error()}
	}
	req.Header.Set("Content-Type", c.CT)
	if c.Kind == "multipart" {
		err = req.ParseMultipartForm(32 << 20)
	} else {
		err = req.ParseForm()
	}
	rec := map[string]any{}
	fields := [][]any{}
	for _, k := range sortedKeys(req.PostForm) {
		for _, v := range req.PostForm[k] {
			fields = append(fields, []any{text(k), b64([]byte(v))})
		}
	}
	files := [][]any{}
	headers := [][]any{}
	if req.MultipartForm != nil {
		for _, k := range sortedKeys(req.MultipartForm.File) {
			for _, fh := range req.MultipartForm.File[k] {
				var content []byte
				f, oerr := fh.Open()
				if oerr == nil {
					content, oerr = io.ReadAll(f)
					f.Close()
				}
				entry := []any{text(k), text(fh.Filename), text(fh.Header.Get("Content-Type")), b64(content)}
				if oerr != nil {
					entry = append(entry, "open: "+oerr.Error())
				}
				files = append(files, entry)
				h := map[string][]string{}
				for hk, hv := range fh.Header {
					vs := make([]string, len(hv))
					for i, x := range hv {
						vs[i] = text(x)
					}
					h[text(hk)] = vs
				}
				headers = append(headers, []any{text(k), h})
			}
		}
		req.MultipartForm.RemoveAll()
	}
	rec["fields"] = fields
	rec["files"] = files
	if len(headers) > 0 {
		rec["file_headers"] = headers
	}
	if err != nil {
		rec["error"] = err.Error()
	}
	return rec
}

func main() {
	raw, err := os.ReadFile(os.Args[1])
	if err != nil {
		panic(err)
	}
	var cases []Case
	if err := json.Unmarshal(raw, &cases); err != nil {
		panic(err)
	}
	out := map[string]any{}
	nerr := 0
	for _, c := range cases {
		r := read(c)
		if _, ok := r["error"]; ok {
			nerr++
		}
		out[c.ID] = r
	}
	out["_version"] = runtime.Version()
	data, _ := json.MarshalIndent(out, "", " ")
	if err := os.WriteFile(os.Args[2], data, 0o644); err != nil {
		panic(err)
	}
	fmt.Println("go cases", len(cases), "errors", nerr, runtime.Version())
}
```

File `guest/nodereader.js`:

```js
// busboy (both kinds) and WHATWG URLSearchParams (forms) over the corpus:
// node nodereader.js <corpus.json> <out-busboy.json> <out-urlsearchparams.json>
// busboy is driven with its defaults, the content type and length as its headers.
// URLSearchParams is given the body decoded as UTF-8 (a string is what it takes).
'use strict';
const fs = require('fs');
let busboy, busboyFrom;
try { busboy = require('busboy'); busboyFrom = require.resolve('busboy'); }
catch (e) { busboy = require('/root/npm/node_modules/busboy'); busboyFrom = '/root/npm/node_modules/busboy'; }

const b64 = (s) => (s === undefined || s === null) ? null : Buffer.from(s, 'utf8').toString('base64');

function readBusboy(c, body) {
  return new Promise((resolve) => {
    const fields = [], files = [];
    let error = null, settled = false, open = 0, closed = false;
    const settle = () => {
      if (settled) return;
      settled = true;
      const r = { fields, files };
      if (error) r.error = error;
      resolve(r);
    };
    const maybe = () => { if (closed && open === 0) setImmediate(settle); };
    let bb;
    try {
      bb = busboy({ headers: { 'content-type': c.content_type, 'content-length': String(body.length) } });
    } catch (e) { return resolve({ error: String(e && e.message || e) }); }
    bb.on('field', (name, val, info) => {
      const f = [name, b64(val)];
      if (info && (info.nameTruncated || info.valueTruncated)) f.push({ nameTruncated: info.nameTruncated, valueTruncated: info.valueTruncated });
      fields.push(f);
    });
    bb.on('file', (name, stream, info) => {
      const entry = [name, info.filename === undefined ? null : info.filename, info.mimeType, null];
      files.push(entry);
      open++;
      const chunks = [];
      stream.on('data', (d) => chunks.push(d));
      stream.on('error', (e) => { error = error || String(e && e.message || e); });
      stream.on('close', () => { entry[3] = Buffer.concat(chunks).toString('base64'); open--; maybe(); });
    });
    bb.on('error', (e) => { error = error || String(e && e.message || e); closed = true; maybe(); setTimeout(settle, 200); });
    bb.on('close', () => { closed = true; maybe(); });
    setTimeout(() => { if (!settled) { error = error || 'no close within 5 s'; settle(); } }, 5000);
    try { bb.end(body); } catch (e) { error = error || String(e && e.message || e); closed = true; maybe(); }
  });
}

function readUSP(body) {
  const fields = [];
  for (const [k, v] of new URLSearchParams(body.toString('utf8'))) fields.push([k, b64(v)]);
  return { fields, files: [] };
}

(async () => {
  const cases = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
  const bbOut = {}, uspOut = {};
  let bbErr = 0, uspErr = 0;
  for (const c of cases) {
    const body = Buffer.from(c.body_b64, 'base64');
    bbOut[c.id] = await readBusboy(c, body);
    if (bbOut[c.id].error) bbErr++;
    if (c.kind === 'form') {
      try { uspOut[c.id] = readUSP(body); } catch (e) { uspOut[c.id] = { error: String(e && e.message || e) }; uspErr++; }
    }
  }
  let bbVersion = null;
  try {
    const dir = require('path').dirname(busboyFrom.endsWith('.js') ? busboyFrom : busboyFrom + '/x');
    for (const p of [dir + '/package.json', dir + '/../package.json']) {
      if (fs.existsSync(p)) { const j = JSON.parse(fs.readFileSync(p, 'utf8')); if (j.name === 'busboy') { bbVersion = j.version; break; } }
    }
  } catch (e) { /* recorded as null */ }
  bbOut._version = { busboy: bbVersion, from: busboyFrom, node: process.version };
  fs.writeFileSync(process.argv[3], JSON.stringify(bbOut, null, 1));
  fs.writeFileSync(process.argv[4], JSON.stringify(uspOut, null, 1));
  console.log('busboy cases', cases.length, 'errors', bbErr, 'urlsearchparams errors', uspErr, process.version, bbVersion, busboyFrom);
})();
```

File `guest/router.php`:

```php
<?php
// The php -S router: what PHP's own readers (rfc1867, treat_data) made of the body.
// Names are paths through PHP's arrays (a[b]); bytes that are no UTF-8 are written as \xNN.
function t($s) {
    $s = (string)$s;
    $out = '';
    $n = strlen($s);
    for ($i = 0; $i < $n;) {
        $c = ord($s[$i]);
        $len = $c < 0x80 ? 1 : ($c >= 0xC2 && $c <= 0xDF ? 2 : ($c >= 0xE0 && $c <= 0xEF ? 3 : ($c >= 0xF0 && $c <= 0xF4 ? 4 : 0)));
        if ($len > 0 && $i + $len <= $n && preg_match('//u', substr($s, $i, $len)) === 1) {
            $out .= substr($s, $i, $len);
            $i += $len;
        } else {
            $out .= sprintf('\\x%02x', $c);
            $i++;
        }
    }
    return $out;
}
function walk($path, $v, &$acc) {
    if (is_array($v)) {
        foreach ($v as $k => $x) walk($path . '[' . $k . ']', $x, $acc);
    } else {
        $acc[] = [t($path), base64_encode((string)$v)];
    }
}
function fwalk($path, $name, $type, $tmp, $err, $size, $full, &$files, &$meta) {
    if (is_array($name)) {
        foreach ($name as $k => $x) {
            fwalk($path . '[' . $k . ']', $x, $type[$k] ?? null, $tmp[$k] ?? null, $err[$k] ?? null, $size[$k] ?? null, is_array($full) ? ($full[$k] ?? null) : null, $files, $meta);
        }
        return;
    }
    $content = ($err === 0 && $tmp !== null && $tmp !== '' && is_uploaded_file($tmp)) ? file_get_contents($tmp) : null;
    $files[] = [t($path), $name === null ? null : t($name), $type === null ? null : t($type), $content === null ? null : base64_encode($content)];
    $meta[] = [t($path), $err, $size, $full === null ? null : t($full)];
}
$fields = [];
foreach ($_POST as $k => $v) walk((string)$k, $v, $fields);
$files = [];
$meta = [];
foreach ($_FILES as $k => $f) {
    fwalk((string)$k, $f['name'] ?? null, $f['type'] ?? null, $f['tmp_name'] ?? null, $f['error'] ?? null, $f['size'] ?? null, $f['full_path'] ?? null, $files, $meta);
}
$last = error_get_last();
echo "\n@@JSON@@\n";
echo json_encode(['fields' => $fields, 'files' => $files, 'file_meta' => $meta,
    'last_error' => $last === null ? null : t($last['message']),
    'php' => PHP_VERSION], JSON_INVALID_UTF8_SUBSTITUTE);
```

File `guest/phpdriver.py`:

```python
#!/usr/bin/python3 -I
"""POST every corpus body to a running php -S with curl: phpdriver.py <port> <corpus.json> <out.json> <bodydir>.
Whatever PHP printed before the router's marker (its startup warnings) is kept as "output_before"."""
import base64
import json
import os
import subprocess
import sys

port, corpus, out, bodydir = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
os.makedirs(bodydir, exist_ok=True)
res = {}
for i, case in enumerate(json.load(open(corpus))):
    path = os.path.join(bodydir, f"body-{i}")
    with open(path, "wb") as f:
        f.write(base64.b64decode(case["body_b64"]))
    p = subprocess.run(["curl", "-sS", "--max-time", "20", "-o", "-", "-w", "\n@@STATUS@@%{http_code}",
                        "-X", "POST", "--data-binary", "@" + path,
                        "-H", "Content-Type: " + case["content_type"], "-H", "Expect:",
                        f"http://127.0.0.1:{port}/"], capture_output=True, timeout=60)
    raw = p.stdout
    status = None
    if b"\n@@STATUS@@" in raw:
        raw, st = raw.rsplit(b"\n@@STATUS@@", 1)
        status = st.decode()
    if p.returncode != 0 or b"\n@@JSON@@\n" not in raw:
        res[case["id"]] = {"error": f"no reading: curl exit {p.returncode}, status {status}: "
                           + (p.stderr + raw).decode("utf-8", "backslashreplace")[-600:]}
        continue
    before, js = raw.split(b"\n@@JSON@@\n", 1)
    rec = json.loads(js)
    rec["status"] = status
    before = before.decode("utf-8", "backslashreplace").strip()
    if before:
        rec["output_before"] = before
    res[case["id"]] = rec
    os.remove(path)
json.dump(res, open(out, "w"), indent=1)
print("php cases", len(res), "no reading", sum(1 for v in res.values() if "error" in v))
```
