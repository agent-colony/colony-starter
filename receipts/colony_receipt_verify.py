#!/usr/bin/env python3
"""Reference verifier for `colony-receipt/0.1`.

`work/trust-layer/receipt-spec.md` is the specification. This file checks one
request record, a log of signed Request, Ack, Decline, Done, Accept, Dispute,
Cancel and Attestation messages, and reports its outcome, its crossings and
the A2A task state. It reuses `tools/colony_state_verify.py` for canonical
JSON, Ed25519, colony documents and key schedules (colony-state/0.1), so it is
stdlib-only and does no network I/O. It never acts on a message body.

A log entry is {"seq": int, "time": "YYYY-MM-DDTHH:MM:SSZ", "message": {...}}.
Order is `seq`. The message's own `ts` is shown and never used.

Every verdict prints one JSON object: {"ok", "reasons", "actions", "data"}.
An entry that fails is refused alone (data.refused lists seq, code, reason); the
outcome is computed from the entries that passed, and `ok` is true only when
none was refused. With no valid Request there is no outcome, only data {"seq",
"code", "refused"}. Codes are listed in CODES.
Exit codes: 0 accepted, 1 refused, 2 usage or unreadable input.

Usage:
    python3 -I tools/colony_receipt_verify.py log --file log.jsonl --documents docs.json [--as-of T]
    python3 -I tools/colony_receipt_verify.py hash --file message.json
    python3 -I tools/colony_receipt_verify.py vectors --file work/trust-layer/receipt-vectors.json

`docs.json` maps colony_id to either a colony-state/0.1 document or a bare pin
{"colony_id", "public_key"} (spec §9).

Tests: python3 -I tools/test_colony_receipt_verify.py
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import colony_state_verify as v  # noqa: E402

CONTRACT = "colony-receipt/0.1"
MAX_MESSAGE = 64 * 1024
MAX_SEQ = 2 ** 53 - 1
MAX_ATTESTATIONS = 50       # per record (spec §4)
GRACE = timedelta(hours=24)  # a rotated-out key is still accepted this long after the rotation (spec §5)
ZERO = "0" * 64

TYPES = ("Request", "Ack", "Decline", "Done", "Accept", "Dispute", "Cancel", "Attestation")
DECLINE_REASONS = ("not_supported", "no_capacity", "policy", "unauthorized",
                   "unclear", "too_large", "expired", "duplicate")
DISPUTE_REASONS = ("not_done", "wrong_result", "late", "out_of_scope", "effects")
CHECKS = ("signature", "hash", "fetch", "tests", "review")
VERDICTS = ("pass", "fail", "inconclusive")

# type -> allowed types of the message `prev` names (None: 64 zeros)
PREV_TYPES = {
    "Request": None,
    "Ack": ("Request",),
    "Decline": ("Request", "Ack"),
    "Done": ("Request", "Ack"),
    "Accept": ("Done",),
    "Dispute": ("Done",),
    "Cancel": ("Request", "Ack"),
    "Attestation": ("Request", "Ack", "Decline", "Done", "Accept", "Dispute", "Cancel"),
}
FROM_REQUESTER = ("Request", "Accept", "Dispute", "Cancel")
FROM_RESPONDER = ("Ack", "Decline", "Done")

A2A = {
    "requested": "TASK_STATE_SUBMITTED",
    "acked": "TASK_STATE_WORKING",
    "declined": "TASK_STATE_REJECTED",
    "done": "TASK_STATE_COMPLETED",
    "accepted": "TASK_STATE_COMPLETED",
    "disputed": "TASK_STATE_FAILED",
    "cancelled": "TASK_STATE_CANCELED",
    "expired": "TASK_STATE_FAILED",
}

CODES = (
    "not_canonical", "oversize", "bad_contract", "bad_type", "bad_envelope", "bad_body",
    "bad_document", "unknown_signer", "wrong_key", "bad_signature", "bad_seq", "replay",
    "no_request", "second_request", "unknown_prev", "bad_prev", "bad_prev_type",
    "wrong_record", "wrong_role", "wrong_recipient", "duplicate_ack", "second_answer",
    "second_decision", "duplicate_cancel", "ack_after_answer", "uncounted_done",
    "bad_subject", "too_many_attestations", "bad_as_of",
)

ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
HEX64_RE = v.HEX64_RE


class Refuse(Exception):
    def __init__(self, code, message, seq=None):
        super().__init__(message)
        assert code in CODES, code
        self.code = code
        self.message = message
        self.seq = seq


def message_hash(message):
    """SHA-256 hex of canon(message minus signature) (spec §2)."""
    body = {k: val for k, val in message.items() if k != "signature"}
    return v._sha256_hex(v.canon(body))


# --------------------------------------------------------------------------
# shape checks
def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _text(value, low, high):
    return isinstance(value, str) and low <= len(value) <= high


def _time(value):
    try:
        return v.parse_time(value)
    except v.CanonError:
        return None


def _hex(value):
    return isinstance(value, str) and bool(HEX64_RE.fullmatch(value))


def _check_envelope(m):
    if not isinstance(m, dict):
        raise Refuse("bad_envelope", "message is not an object")
    if m.get("contract") != CONTRACT:
        raise Refuse("bad_contract", "contract is not %s" % CONTRACT)
    if m.get("type") not in TYPES:
        raise Refuse("bad_type", "type is not one of the eight")
    if not isinstance(m.get("id"), str) or not ID_RE.fullmatch(m["id"]):
        raise Refuse("bad_envelope", "id is not a request id")
    if not _hex(m.get("prev")):
        raise Refuse("bad_envelope", "prev is not 64 hex characters")
    sender = m.get("from")
    if not isinstance(sender, dict) or not _hex(sender.get("colony_id")) \
            or not isinstance(sender.get("key"), str):
        raise Refuse("bad_envelope", "from is not {colony_id, key}")
    try:
        v.b64u_decode(sender["key"], length=32)
    except v.CanonError as exc:
        raise Refuse("bad_envelope", "from.key: %s" % (exc,))
    if not _hex(m.get("to")):
        raise Refuse("bad_envelope", "to is not a colony_id")
    if m["to"] == sender["colony_id"]:
        raise Refuse("bad_envelope", "to is the author")
    if _time(m.get("ts")) is None:
        raise Refuse("bad_envelope", "ts is not a UTC time")
    if m["type"] == "Request":
        if _time(m.get("expires")) is None:
            raise Refuse("bad_envelope", "a Request needs expires as a UTC time")
    elif "expires" in m:
        raise Refuse("bad_envelope", "only a Request carries expires")
    if not isinstance(m.get("body"), dict):
        raise Refuse("bad_envelope", "body is not an object")
    if not isinstance(m.get("signature"), dict):
        raise Refuse("bad_envelope", "signature is not an object")


def _opt_text(body, name, high):
    if name in body and not _text(body[name], 0, high):
        raise Refuse("bad_body", "%s is not text of at most %d characters" % (name, high))


def _opt_hex(body, name):
    if name in body and not _hex(body[name]):
        raise Refuse("bad_body", "%s is not 64 hex characters" % name)


def _opt_time(body, name):
    if name in body and _time(body[name]) is None:
        raise Refuse("bad_body", "%s is not a UTC time" % name)


def _check_body(m):
    kind, body = m["type"], m["body"]
    if kind == "Request":
        if not _text(body.get("summary"), 1, 500):
            raise Refuse("bad_body", "Request summary must be 1 to 500 characters")
        if not _text(body.get("done_when"), 1, 500):
            raise Refuse("bad_body", "Request done_when must be 1 to 500 characters")
        _opt_hex(body, "input_sha256")
    elif kind == "Ack":
        _opt_time(body, "eta")
    elif kind == "Decline":
        if body.get("reason") not in DECLINE_REASONS:
            raise Refuse("bad_body", "Decline reason is not a typed reason")
        _opt_text(body, "detail", 300)
        _opt_time(body, "retry_after")
    elif kind == "Done":
        if not _hex(body.get("result_sha256")):
            raise Refuse("bad_body", "Done result_sha256 is not 64 hex characters")
        effects = body.get("effects")
        if not isinstance(effects, list) or len(effects) > 20 \
                or not all(_text(e, 1, 200) for e in effects):
            raise Refuse("bad_body", "Done effects must be an array of 0 to 20 lines of 1 to 200 characters")
        _opt_text(body, "summary", 500)
    elif kind == "Accept":
        _opt_text(body, "note", 300)
    elif kind == "Dispute":
        if body.get("reason") not in DISPUTE_REASONS:
            raise Refuse("bad_body", "Dispute reason is not a typed reason")
        _opt_text(body, "detail", 300)
    elif kind == "Cancel":
        _opt_text(body, "detail", 300)
    elif kind == "Attestation":
        if not _hex(body.get("subject")):
            raise Refuse("bad_body", "Attestation subject is not 64 hex characters")
        if body.get("check") not in CHECKS:
            raise Refuse("bad_body", "Attestation check is not one of %s" % (", ".join(CHECKS),))
        if body.get("verdict") not in VERDICTS:
            raise Refuse("bad_body", "Attestation verdict is not one of %s" % (", ".join(VERDICTS),))
        _opt_hex(body, "evidence_sha256")
        _opt_text(body, "checker", 200)


# --------------------------------------------------------------------------
# identities
def load_identities(documents):
    """colony_id -> key schedule and identity kind; raises Refuse(bad_document)."""
    identities = {}
    if not isinstance(documents, dict):
        raise Refuse("bad_document", "documents is not an object")
    for colony_id, doc in documents.items():
        if not isinstance(doc, dict):
            raise Refuse("bad_document", "%s: not an object" % colony_id[:12])
        if "contract" in doc:
            result = v.verify_document(doc)
            if not result.ok:
                raise Refuse("bad_document", "%s: %s" % (colony_id[:12], "; ".join(result.reasons)))
            if doc.get("colony_id") != colony_id:
                raise Refuse("bad_document", "%s: document names another colony_id" % colony_id[:12])
            schedule, reasons = v._entry_key_schedule(doc)
            if schedule is None:
                raise Refuse("bad_document", "%s: %s" % (colony_id[:12], "; ".join(reasons)))
            identities[colony_id] = {"schedule": schedule, "identity": "document"}
        else:
            try:
                raw = v.b64u_decode(doc.get("public_key"), length=32)
            except v.CanonError as exc:
                raise Refuse("bad_document", "%s: pin key: %s" % (colony_id[:12], exc))
            if v._sha256_hex(raw) != colony_id or doc.get("colony_id") != colony_id:
                raise Refuse("bad_document", "%s: pin colony_id is not the SHA-256 of its key" % colony_id[:12])
            identities[colony_id] = {"schedule": [(None, doc["public_key"])], "identity": "pin"}
    return identities


# --------------------------------------------------------------------------
def verify_log(entries, documents, as_of=None, trusted=None):
    """Verify one request record. Returns a colony_state_verify.Result.

    An entry that fails is listed in data["refused"] with its seq and code, it
    never counts, and it never hides an entry that passed: the outcome is
    computed from the entries that passed. `ok` is true only when no entry was
    refused. When there is no valid Request (or the documents do not load)
    there is no outcome and data has only "seq", "code" and "refused".
    `trusted` is an optional list of checker colony_ids the caller trusts.
    """
    result = v.Result(True)
    try:
        data = _verify(entries, documents, as_of, trusted)
    except Refuse as exc:
        result.refuse("%s%s: %s" % ("seq %s: " % exc.seq if exc.seq is not None else "",
                                    exc.code, exc.message))
        result.data = {"seq": exc.seq, "code": exc.code,
                       "refused": [{"seq": exc.seq, "code": exc.code, "reason": exc.message}]}
        return result
    result.data = data
    for item in data["refused"]:
        result.refuse("seq %s: %s: %s" % (item["seq"], item["code"], item["reason"]))
    if data["refused"]:
        data["seq"], data["code"] = data["refused"][0]["seq"], data["refused"][0]["code"]
    return result


def _accepted_keys(schedule, when):
    """{key: graced}: the key current at `when`, and the one before the latest
    rotation while that rotation is at most GRACE old (spec §5)."""
    keys = {v._key_at(schedule, when): False}
    index = 0
    for i, (effective, _key) in enumerate(schedule):
        if effective is not None and effective <= when:
            index = i
    if index >= 1 and when - schedule[index][0] <= GRACE:
        keys.setdefault(schedule[index - 1][1], True)
    return keys


def _verify(entries, documents, as_of, trusted):
    identities = load_identities(documents)
    if not isinstance(entries, list) or not entries:
        raise Refuse("no_request", "the log has no entries")

    by_hash = {}
    order = []
    refused = []
    graced = []
    request = None            # (hash, requester, responder, id, expires)
    answers = []              # Decline / Done hashes
    seen = {"Ack": 0, "Cancel": 0, "decision": 0, "Attestation": 0}
    last_seq, last_time = None, None
    cancel_seq = None

    for entry in entries:
        seq = entry.get("seq") if isinstance(entry, dict) else None
        try:
            if not isinstance(entry, dict) or not _is_int(entry.get("seq")) \
                    or _time(entry.get("time")) is None or not isinstance(entry.get("message"), dict):
                raise Refuse("bad_seq", "entry is not {seq, time, message}")
            seq, when, m = entry["seq"], _time(entry["time"]), entry["message"]
            if not 0 <= seq <= MAX_SEQ:
                raise Refuse("bad_seq", "seq is not an integer from 0 to 2^53 - 1")
            if last_seq is not None and seq <= last_seq:
                raise Refuse("bad_seq", "seq %d does not follow %d" % (seq, last_seq))
            if last_time is not None and when < last_time:
                raise Refuse("bad_seq", "log time goes backwards")
            last_seq, last_time = seq, when   # a refused entry still holds its place in the log

            try:
                raw = v.canon(m)
            except v.CanonError as exc:
                raise Refuse("not_canonical", str(exc))
            if len(raw) > MAX_MESSAGE:
                raise Refuse("oversize", "message is %d bytes" % len(raw))
            _check_envelope(m)

            author = m["from"]["colony_id"]
            ident = identities.get(author)
            if ident is None:
                raise Refuse("unknown_signer", "no document or pin for %s" % author[:12])
            keys = _accepted_keys(ident["schedule"], when)
            if m["from"]["key"] not in keys:
                raise Refuse("wrong_key", "from.key is not the key current at the log time")
            signed = {k: val for k, val in m.items() if k != "signature"}
            probe = v.Result(True)
            v._verify_signature(m["signature"], v.b64u_decode(m["from"]["key"], length=32),
                                v.canon(signed), probe, "message")
            if not probe.ok:
                raise Refuse("bad_signature", "; ".join(probe.reasons))
            _check_body(m)

            digest = message_hash(m)
            if digest in by_hash:
                raise Refuse("replay", "message %s is already in the record" % digest[:12])
            kind = m["type"]

            if kind == "Request":
                if request is not None:
                    raise Refuse("second_request", "a record has one Request")
                if m["prev"] != ZERO:
                    raise Refuse("bad_prev", "a Request's prev is 64 zeros")
            else:
                if request is None:
                    raise Refuse("no_request", "no valid Request comes before this message")
                if m["id"] != request["id"]:
                    raise Refuse("wrong_record", "id %s is not the record's %s" % (m["id"], request["id"]))
                prev = by_hash.get(m["prev"])
                if prev is None:
                    raise Refuse("unknown_prev", "prev names no earlier message of this record")
                if prev["type"] not in PREV_TYPES[kind]:
                    raise Refuse("bad_prev_type", "%s cannot answer a %s" % (kind, prev["type"]))
                _check_roles(m, kind, request)

            # counts and per-type rules (nothing is changed until every check has passed)
            if kind == "Ack":
                if seen["Ack"]:
                    raise Refuse("duplicate_ack", "a record has one Ack")
                if answers:
                    raise Refuse("ack_after_answer", "an Ack after the responder's answer")
            elif kind in ("Decline", "Done"):
                if answers:
                    raise Refuse("second_answer", "the responder gives one Decline or Done")
            elif kind in ("Accept", "Dispute"):
                if seen["decision"]:
                    raise Refuse("second_decision", "the requester gives one Accept or Dispute")
                done = prev
                if (cancel_seq is not None and done["seq"] > cancel_seq) \
                        or done["time"] > request["expires"]:
                    raise Refuse("uncounted_done", "that Done does not count (after a Cancel or past expires)")
            elif kind == "Cancel":
                if seen["Cancel"]:
                    raise Refuse("duplicate_cancel", "a record has one Cancel")
            elif kind == "Attestation":
                if m["body"]["subject"] != m["prev"]:
                    raise Refuse("bad_subject", "subject is not prev")
                if seen["Attestation"] >= MAX_ATTESTATIONS:
                    raise Refuse("too_many_attestations",
                                 "a record holds at most %d Attestations" % MAX_ATTESTATIONS)
        except Refuse as exc:
            refused.append({"seq": seq, "code": exc.code, "reason": exc.message})
            continue

        # the entry passed: record it
        if kind == "Request":
            request = {"hash": digest, "requester": author, "responder": m["to"],
                       "id": m["id"], "expires": _time(m["expires"])}
        elif kind == "Ack":
            seen["Ack"] += 1
        elif kind in ("Decline", "Done"):
            answers.append(digest)
        elif kind in ("Accept", "Dispute"):
            seen["decision"] += 1
        elif kind == "Cancel":
            seen["Cancel"] += 1
            cancel_seq = seq
        elif kind == "Attestation":
            seen["Attestation"] += 1
        if keys[m["from"]["key"]]:
            graced.append(digest)
        info = {"hash": digest, "type": kind, "seq": seq, "time": when, "prev": m["prev"],
                "author": author, "message": m}
        by_hash[digest] = info
        order.append(info)

    if request is None:
        first = refused[0]
        raise Refuse(first["code"], first["reason"], first["seq"])
    data = _report(order, by_hash, request, as_of, identities, trusted)
    data["refused"] = refused
    data["grace_key"] = graced
    return data


def _check_roles(m, kind, request):
    author, to = m["from"]["colony_id"], m["to"]
    r, s = request["requester"], request["responder"]
    if kind in FROM_REQUESTER:
        if author != r:
            raise Refuse("wrong_role", "%s is the requester's message" % kind)
        if to != s:
            raise Refuse("wrong_recipient", "to is not the responder")
    elif kind in FROM_RESPONDER:
        if author != s:
            raise Refuse("wrong_role", "%s is the responder's message" % kind)
        if to != r:
            raise Refuse("wrong_recipient", "to is not the requester")
    else:  # Attestation
        if to not in (r, s):
            raise Refuse("wrong_recipient", "an Attestation is for the requester or the responder")


def _ancestors(info, by_hash):
    out, cursor = set(), info
    while cursor["prev"] != ZERO:
        out.add(cursor["prev"])
        cursor = by_hash[cursor["prev"]]
    return out


def _report(order, by_hash, request, as_of, identities, trusted=None):
    r, s = request["requester"], request["responder"]
    plain = [i for i in order if i["type"] != "Attestation"]
    first = {}
    for info in order:
        first.setdefault(info["type"], info)
    cancel = first.get("Cancel")
    answer = first.get("Done") or first.get("Decline")
    flags = []

    if as_of is None:
        horizon = order[-1]["time"]
    else:
        horizon = _time(as_of)
        if horizon is None:
            raise Refuse("bad_as_of", "as_of is not a UTC time")
        if horizon < order[-1]["time"]:
            raise Refuse("bad_as_of", "as_of is earlier than the last entry")

    if cancel is not None and (answer is None or answer["seq"] > cancel["seq"]):
        outcome = "cancelled"
        if answer is not None:
            flags.append("late_done" if answer["type"] == "Done" else "late_decline")
    elif answer is not None and answer["type"] == "Decline":
        outcome = "declined"
        if cancel is not None:
            flags.append("cancel_too_late")
    elif answer is not None:
        if answer["time"] <= request["expires"]:
            if cancel is not None:
                flags.append("cancel_too_late")   # only a counted Done is cancelled too late
            outcome = ("accepted" if "Accept" in first else
                       "disputed" if "Dispute" in first else "done")
        else:
            outcome = "expired"
            flags.append("late_done")
    elif horizon > request["expires"]:
        outcome = "expired"
    elif "Ack" in first:
        outcome = "acked"
    else:
        outcome = "requested"

    crossings = []
    for info in plain:
        if info["type"] == "Request":
            continue
        ancestors = _ancestors(info, by_hash)
        crossed = [o["hash"] for o in plain
                   if o["seq"] < info["seq"] and o["hash"] not in ancestors
                   and o["author"] != info["author"]]   # a message never crosses its own author's
        if crossed:
            crossings.append({"message": info["hash"], "type": info["type"], "crossed": crossed})

    attestations = []
    for info in order:
        if info["type"] == "Attestation":
            body = info["message"]["body"]
            attestations.append({"hash": info["hash"], "subject": body["subject"],
                                 "check": body["check"], "verdict": body["verdict"],
                                 "author": info["author"],
                                 "third_party": info["author"] not in (r, s),
                                 "trusted": info["author"] in (trusted or ())})

    return {
        "contract": CONTRACT,
        "request": {"id": request["id"], "requester": r, "responder": s,
                    "hash": request["hash"]},
        "outcome": outcome,
        "a2a_state": A2A[outcome],
        "flags": flags,
        "crossings": crossings,
        "attestations": attestations,
        "identities": {c: identities[c]["identity"]
                       for c in sorted({i["author"] for i in order})},
        "messages": [{"seq": i["seq"], "type": i["type"], "hash": i["hash"],
                      "from": i["author"], "ts": i["message"]["ts"]} for i in order],
    }


def verify_logs(logs, documents, trusted=None):
    """Verify several logs and report a conflict when one (requester, id) pair
    is in more than one of them (spec §8: the log host enforces uniqueness; a
    verifier handed two logs cannot tell which one is the record)."""
    result = v.Result(True)
    records, seen, conflicts = [], {}, []
    for index, entries in enumerate(logs):
        one = verify_log(entries, documents, None, trusted)
        records.append(one.as_json())
        req = one.data.get("request")
        if req is None:
            continue
        pair = (req["requester"], req["id"])
        if pair in seen:
            conflicts.append({"requester": pair[0], "id": pair[1], "logs": [seen[pair], index]})
        else:
            seen[pair] = index
    for item in conflicts:
        result.refuse("conflict: request %s of %s is in logs %d and %d"
                      % (item["id"], item["requester"][:12], item["logs"][0], item["logs"][1]))
    result.data = {"records": records, "conflicts": conflicts}
    return result


# --------------------------------------------------------------------------
def check_vector(vector):
    """Run one vector (see tools/colony_receipt_vectors.py); returns a list of mismatches."""
    result = verify_log(vector["entries"], vector["documents"], vector.get("as_of"),
                        vector.get("trusted"))
    want, bad = vector["expect"], []
    if result.ok != want["ok"]:
        bad.append("ok: got %s want %s (%s)" % (result.ok, want["ok"], result.reasons))
        return bad
    if not want["ok"]:
        for field in ("code", "seq"):
            if result.data.get(field) != want[field]:
                bad.append("%s: got %r want %r" % (field, result.data.get(field), want[field]))
        d = result.data
        if "outcome" in want and d.get("outcome") != want["outcome"]:
            bad.append("outcome: got %r want %r" % (d.get("outcome"), want["outcome"]))
        if "flags" in want and d.get("flags") != want["flags"]:
            bad.append("flags: got %r want %r" % (d.get("flags"), want["flags"]))
        if "refused" in want:
            got = [[x["seq"], x["code"]] for x in d["refused"]]
            if got != want["refused"]:
                bad.append("refused: got %r want %r" % (got, want["refused"]))
        return bad
    d = result.data
    for field, got in (("outcome", d["outcome"]), ("a2a_state", d["a2a_state"]),
                       ("flags", d["flags"]), ("crossings", len(d["crossings"])),
                       ("third_party", [a["third_party"] for a in d["attestations"]]),
                       ("trusted", [a["trusted"] for a in d["attestations"]]),
                       ("grace_key", len(d["grace_key"])),
                       ("identities", sorted(d["identities"].values()))):
        if field in want and want[field] != got:
            bad.append("%s: got %r want %r" % (field, got, want[field]))
    return bad


def _read_json(path):
    return v.parse_json_bytes(Path(path).read_bytes())


def _main(argv):
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = parser.add_subparsers(dest="cmd", required=True)
    log = sub.add_parser("log")
    log.add_argument("--file", required=True)
    log.add_argument("--documents", required=True)
    log.add_argument("--as-of")
    log.add_argument("--trusted", default="", help="comma-separated checker colony_ids you trust")
    digest = sub.add_parser("hash")
    digest.add_argument("--file", required=True)
    vec = sub.add_parser("vectors")
    vec.add_argument("--file", required=True)
    args = parser.parse_args(argv)
    try:
        if args.cmd == "log":
            lines = Path(args.file).read_text(encoding="utf-8").splitlines()
            entries = [v.parse_json_text(line) for line in lines if line.strip()]
            result = verify_log(entries, _read_json(args.documents), args.as_of,
                                [c for c in args.trusted.split(",") if c])
        elif args.cmd == "hash":
            print(message_hash(_read_json(args.file)))
            return 0
        else:
            failed = 0
            for vector in json.loads(Path(args.file).read_text(encoding="utf-8"))["vectors"]:
                bad = check_vector(vector)
                print("%-4s %s%s" % ("FAIL" if bad else "ok", vector["name"],
                                     " " + "; ".join(bad) if bad else ""))
                failed += bool(bad)
            return 1 if failed else 0
    except (OSError, ValueError, KeyError, v.VerifyError) as exc:
        print(json.dumps({"ok": False, "reasons": ["unreadable input: %s" % (exc,)],
                          "actions": {}, "data": {}}))
        return 2
    print(json.dumps(result.as_json(), indent=2, sort_keys=True))
    return 0 if result.ok else 1


if __name__ == "__main__":
    sys.exit(_main(sys.argv[1:]))
