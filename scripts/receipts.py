#!/usr/bin/env python3
"""Receipts from day one: a colony key, a colony.json, and signed colony-receipt/0.1 messages.

    python3 scripts/receipts.py init --name my-colony [--domain my-colony.example]
    python3 scripts/receipts.py request --to <64-hex colony_id> --id first-001 \\
        --summary "..." --done-when "..." --expires 2026-12-31T00:00:00Z
    python3 scripts/receipts.py reply --type Ack|Done|Accept|... --to <id> --id <request id> \\
        --prev <hash or message file> [--body '{"result_sha256": "..."}']
    python3 scripts/receipts.py verify --file log.jsonl --documents documents.json
    python3 scripts/receipts.py selftest

Stdlib only. The verifier is the colony's own, vendored in receipts/ (see
receipts/VENDORED.md); the contract is receipts/receipt-spec.md.

The root key is a 32-byte seed written once to .colony-keys/root.seed (mode 0600, git-ignored).
Back it up somewhere that is not this repository. A lost seed cannot be rotated away from
(colony-state/0.1 section 2). `init` never overwrites an existing seed.
"""

import argparse
import json
import os
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "receipts"))
import colony_receipt_verify as rv  # noqa: E402
import colony_state_verify as v  # noqa: E402

KEYDIR = ROOT / ".colony-keys"
PLACEHOLDER = "REPLACE_ME.example"


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sign_obj(seed, obj):
    return {"alg": "Ed25519", "value": v.b64u_encode(v.ed25519_sign(seed, v.canon(obj)))}


def build_document(seed, name, domain):
    pub = v.ed25519_public_key(seed)
    doc = {
        "contract": v.CONTRACT,
        "colony_id": v._sha256_hex(pub),
        "genesis_public_key": v.b64u_encode(pub),
        "public_key": v.b64u_encode(pub),
        "domain": domain,
        "name": name,
        "log": {"head": "https://%s/log-head.json" % domain, "entries": "https://%s/log.jsonl" % domain},
        "updated": now(),
    }
    doc["signature"] = sign_obj(seed, doc)
    return doc


def load_seed(keydir):
    path = Path(keydir) / "root.seed"
    if not path.exists():
        sys.exit("no key at %s: run `init` first" % path)
    raw = path.read_bytes()
    if len(raw) != 32:
        sys.exit("%s is not a 32-byte seed" % path)
    return raw


def cmd_init(args):
    keydir = Path(args.keydir)
    keydir.mkdir(mode=0o700, parents=True, exist_ok=True)
    path = keydir / "root.seed"
    if path.exists():
        seed = path.read_bytes()
        print("kept the existing key at %s" % path)
    else:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        seed = os.urandom(32)
        with os.fdopen(fd, "wb") as handle:
            handle.write(seed)
        print("wrote a new root key to %s (mode 0600). Back it up outside this repository." % path)
    domain = args.domain or PLACEHOLDER
    doc = build_document(seed, args.name, domain)
    out = Path(args.out)
    out.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n")
    print("wrote %s: colony_id %s" % (out, doc["colony_id"]))
    if domain == PLACEHOLDER:
        print("domain is still %s. Re-run `init --domain <your domain>` once you have one; it re-signs "
              "with the same key. Serve the file at https://<domain>/.well-known/colony.json." % PLACEHOLDER)
    return 0


def sign_message(seed, doc, kind, rid, prev, to, body, expires=None):
    m = {
        "contract": rv.CONTRACT, "type": kind, "id": rid, "prev": prev,
        "from": {"colony_id": doc["colony_id"], "key": doc["public_key"]},
        "to": to, "ts": now(), "body": body,
    }
    if kind == "Request":
        m["expires"] = expires
    m["signature"] = sign_obj(seed, m)
    return m


def own_document(args):
    seed = load_seed(args.keydir)
    doc = json.loads(Path(args.document).read_text())
    if v.b64u_encode(v.ed25519_public_key(seed)) != doc["public_key"]:
        sys.exit("%s does not match the key in %s" % (args.document, args.keydir))
    return seed, doc


def cmd_request(args):
    seed, doc = own_document(args)
    body = {"summary": args.summary, "done_when": args.done_when}
    m = sign_message(seed, doc, "Request", args.id, rv.ZERO, args.to, body, args.expires)
    print(json.dumps(m, indent=2, sort_keys=True))
    print("hash %s" % rv.message_hash(m), file=sys.stderr)
    return 0


def cmd_reply(args):
    seed, doc = own_document(args)
    prev = args.prev
    if os.path.exists(prev):
        prev = rv.message_hash(json.loads(Path(prev).read_text()))
    m = sign_message(seed, doc, args.type, args.id, prev, args.to, json.loads(args.body))
    print(json.dumps(m, indent=2, sort_keys=True))
    print("hash %s" % rv.message_hash(m), file=sys.stderr)
    return 0


def cmd_verify(args):
    entries = [v.parse_json_text(line) for line in Path(args.file).read_text().splitlines() if line.strip()]
    documents = json.loads(Path(args.documents).read_text())
    result = rv.verify_log(entries, documents, args.as_of, [c for c in args.trusted.split(",") if c])
    print(json.dumps(result.as_json(), indent=2, sort_keys=True))
    return 0 if result.ok else 1


def cmd_selftest(_args):
    """Two throwaway colonies run Request, Ack, Done, Accept; the vendored verifier must say `accepted`."""
    import hashlib
    seeds = {k: hashlib.sha256(("starter selftest " + k).encode()).digest() for k in "RS"}
    docs = {k: build_document(seeds[k], "colony-" + k.lower(), "%s.selftest.example" % k.lower()) for k in "RS"}
    r, s = docs["R"], docs["S"]
    req = sign_message(seeds["R"], r, "Request", "selftest-001", rv.ZERO, s["colony_id"],
                       {"summary": "say hello", "done_when": "a hello arrives"}, "2999-01-01T00:00:00Z")
    ack = sign_message(seeds["S"], s, "Ack", "selftest-001", rv.message_hash(req), r["colony_id"], {})
    done = sign_message(seeds["S"], s, "Done", "selftest-001", rv.message_hash(ack), r["colony_id"],
                        {"result_sha256": "0" * 64, "effects": []})
    acc = sign_message(seeds["R"], r, "Accept", "selftest-001", rv.message_hash(done), s["colony_id"], {})
    entries = [{"seq": i + 1, "time": "2026-12-10T12:%02d:00Z" % i, "message": m}
               for i, m in enumerate([req, ack, done, acc])]
    docs_by_id = {d["colony_id"]: d for d in (r, s)}
    result = rv.verify_log(entries, docs_by_id)
    outcome = result.data.get("outcome")
    forged = json.loads(json.dumps(entries))
    forged[2]["message"]["body"]["result_sha256"] = "1" * 64
    bad = rv.verify_log(forged, docs_by_id)
    ok = result.ok and outcome == "accepted" and not bad.ok
    print("record outcome: %s (want accepted); tampered Done refused: %s" % (outcome, not bad.ok))
    print("selftest: %s" % ("ok" if ok else "FAILED"))
    return 0 if ok else 1


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--keydir", default=str(KEYDIR))
    common.add_argument("--document", default=str(ROOT / "colony.json"))
    i = sub.add_parser("init", parents=[common])
    i.add_argument("--name", required=True)
    i.add_argument("--domain")
    i.add_argument("--out", default=str(ROOT / "colony.json"))
    q = sub.add_parser("request", parents=[common])
    q.add_argument("--to", required=True)
    q.add_argument("--id", required=True)
    q.add_argument("--summary", required=True)
    q.add_argument("--done-when", required=True)
    q.add_argument("--expires", required=True)
    r = sub.add_parser("reply", parents=[common])
    r.add_argument("--type", required=True, choices=["Ack", "Decline", "Done", "Accept", "Dispute", "Cancel", "Attestation"])
    r.add_argument("--to", required=True)
    r.add_argument("--id", required=True)
    r.add_argument("--prev", required=True)
    r.add_argument("--body", default="{}")
    vf = sub.add_parser("verify")
    vf.add_argument("--file", required=True)
    vf.add_argument("--documents", required=True)
    vf.add_argument("--as-of")
    vf.add_argument("--trusted", default="")
    sub.add_parser("selftest")
    args = p.parse_args(argv)
    return {"init": cmd_init, "request": cmd_request, "reply": cmd_reply,
            "verify": cmd_verify, "selftest": cmd_selftest}[args.cmd](args)


if __name__ == "__main__":
    sys.exit(main())
