# SPDX-License-Identifier: Apache-2.0
"""Reads a GitHub attestation bundle (.jsonl, Sigstore bundle per line):
prints its subjects, checks that the given sha256 is one of them, writes
the leaf certificate (DER), the DSSE pre-authentication encoding and the
signature into the given directory for openssl to verify."""
import base64
import json
import sys

bundle, want, out = sys.argv[1], sys.argv[2], sys.argv[3]
found = False
with open(bundle) as handle:
    for number, line in enumerate(handle):
        if not line.strip():
            continue
        record = json.loads(line)
        envelope = record["dsseEnvelope"]
        payload = base64.b64decode(envelope["payload"])
        statement = json.loads(payload)
        print("predicateType:", statement.get("predicateType"))
        for subject in statement["subject"]:
            digest = subject["digest"].get("sha256")
            mark = "  <- ours" if digest == want else ""
            print("subject:", subject["name"], digest, mark)
            found = found or digest == want
        material = record["verificationMaterial"]
        certificate = material.get("certificate", {}).get("rawBytes") or material[
            "x509CertificateChain"
        ]["certificates"][0]["rawBytes"]
        open(f"{out}/leaf{number}.der", "wb").write(base64.b64decode(certificate))
        kind = envelope["payloadType"].encode()
        pae = b"DSSEv1 %d %s %d %s" % (len(kind), kind, len(payload), payload)
        open(f"{out}/pae{number}", "wb").write(pae)
        open(f"{out}/sig{number}", "wb").write(base64.b64decode(envelope["signatures"][0]["sig"]))
        entries = material.get("tlogEntries", [])
        for entry in entries:
            print("rekor log index:", entry.get("logIndex"), "integrated:", entry.get("integratedTime"))
print("sha256 among the subjects:", found)
sys.exit(0 if found else 1)
