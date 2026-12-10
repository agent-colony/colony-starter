#!/usr/bin/env python3
"""Reference verifier for the inter-colony state contract, `colony-state/0.1`.

`work/colony-state-contract.md` is the specification; this file is one
stdlib-only implementation of it for a party that wants to check another
colony's publication without trusting our code. It verifies:

  * §1 encodings: strict UTF-8 JSON, no duplicate keys, integers only within
    +/-(2^53-1), RFC 8785 (JCS) canonical bytes with keys ordered by UTF-16
    code units, base64url without padding, UTC times, SHA-256 hex;
  * §2 identity and rotation: `colony_id` is the SHA-256 of the genesis key,
    the `rotations` list is the full chain from genesis, no key repeats, and
    the published key is the end of that chain;
  * §3 the colony document: required members, `domain` equals the fetched
    host, the signature is by the published key over the document minus its
    `signature` member (unknown members are included in the signed bytes);
  * §4 the signed log and head: contiguous `seq`, `prev` links, recomputed
    `hash` values, head signature, rollback and equivocation;
  * §5 messages: recipient, time window, nonce replay, `body_sha256`, sender
    signature, size cap; the body is returned as data and never acted on;
  * §6.1 fetch policy helpers: response caps, same-host redirects, public
    address checks and the post-connect peer check. The verifier does no
    network I/O itself; a fetcher calls these helpers and this module.

Ed25519 is implemented here in pure Python (RFC 8032) so there is no third
party dependency. `ed25519_sign` exists only to build the test vectors and a
conforming self-test; a verifier never needs it with a real key.

Exit codes of the CLI: 0 accepted, 1 refused, 2 usage or unreadable input.
Every verdict prints one JSON object: {"ok", "reasons", "actions", "data"}.

Usage:
    python3 -I tools/colony_state_verify.py document --file doc.json --host one.example
    python3 -I tools/colony_state_verify.py document --file doc.json --pin pins.json
    python3 -I tools/colony_state_verify.py head --file head.json --document doc.json [--stored s.json]
    python3 -I tools/colony_state_verify.py log --file log.jsonl --document doc.json [--head h.json] [--stored s.json]
    python3 -I tools/colony_state_verify.py message --file msg.json --document doc.json --to COLONY_ID [--now T] [--seen s.json]
    python3 -I tools/colony_state_verify.py size --kind document|head|log|message --bytes N

Tests: python3 -I tools/test_colony_state_verify.py
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import ipaddress
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import urlsplit

CONTRACT = "colony-state/0.1"
MAX_DEPTH = 64
INT_LIMIT = (1 << 53) - 1

# §6.1 caps, in bytes.
CAPS = {
    "document": 64 * 1024,
    "head": 4 * 1024,
    "log": 10 * 1024 * 1024,
    "message": 64 * 1024,
}

TIME_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
B64U_RE = re.compile(r"^[A-Za-z0-9_-]*$")
ROLE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,31}$")
HOST_RE = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*"
                     r"[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")


class VerifyError(Exception):
    """A document, entry or message cannot be verified."""


class CanonError(VerifyError):
    """An object cannot be turned into canonical JSON (§1)."""


@dataclass
class Result:
    ok: bool
    reasons: list = field(default_factory=list)
    actions: dict = field(default_factory=dict)
    data: dict = field(default_factory=dict)

    def refuse(self, reason):
        self.ok = False
        self.reasons.append(reason)
        return self

    def as_json(self):
        return {"ok": self.ok, "reasons": self.reasons,
                "actions": self.actions, "data": self.data}


def _sha256_hex(raw):
    return hashlib.sha256(raw).hexdigest()


def _require(cond, reason, result):
    if not cond:
        result.refuse(reason)
    return cond


# --------------------------------------------------------------------------
# §1 encodings


def _no_duplicates(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise CanonError("duplicate object key: %r" % (key,))
        obj[key] = value
    return obj


def _reject_float(text):
    raise CanonError("number with a fractional part or exponent: %s" % (text,))


def _reject_constant(text):
    raise CanonError("non-number constant: %s" % (text,))


def _check_tree(value, depth=0):
    """Reject values canonical form cannot carry (§1)."""
    if depth > MAX_DEPTH:
        raise CanonError("document deeper than %d levels" % (MAX_DEPTH,))
    if isinstance(value, bool) or value is None or isinstance(value, str):
        return
    if isinstance(value, int):
        if abs(value) > INT_LIMIT:
            raise CanonError("integer outside +/-(2^53-1): %d" % (value,))
        return
    if isinstance(value, float):
        raise CanonError("float in a signed document")
    if isinstance(value, list):
        for item in value:
            _check_tree(item, depth + 1)
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise CanonError("object key is not a string")
            _check_tree(item, depth + 1)
        return
    raise CanonError("unsupported JSON type: %s" % (type(value).__name__,))


def parse_json_text(text):
    """Parse strict JSON per §1. Raises CanonError on any violation."""
    if text.startswith("﻿"):
        raise CanonError("UTF-8 BOM is not allowed")
    try:
        obj = json.loads(text, object_pairs_hook=_no_duplicates,
                         parse_float=_reject_float, parse_constant=_reject_constant)
    except CanonError:
        raise
    except ValueError as exc:
        raise CanonError("invalid JSON: %s" % (exc,))
    _check_tree(obj)
    return obj


def parse_json_bytes(raw, cap=None):
    """Decode UTF-8 bytes and parse them, with an optional size cap."""
    if not isinstance(raw, (bytes, bytearray)):
        raise CanonError("input is not bytes")
    if cap is not None and len(raw) > cap:
        raise CanonError("input is %d bytes, over the %d byte cap" % (len(raw), cap))
    try:
        text = bytes(raw).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise CanonError("input is not valid UTF-8: %s" % (exc,))
    return parse_json_text(text)


_ESCAPES = {'"': '\\"', "\\": "\\\\", "\b": "\\b", "\t": "\\t",
            "\n": "\\n", "\f": "\\f", "\r": "\\r"}


def _escape(value):
    out = ['"']
    for ch in value:
        code = ord(ch)
        if ch in _ESCAPES:
            out.append(_ESCAPES[ch])
        elif code < 0x20:
            out.append("\\u%04x" % code)
        elif 0xD800 <= code <= 0xDFFF:
            raise CanonError("lone surrogate in a string")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _utf16_key(key):
    try:
        return key.encode("utf-16-be")
    except UnicodeEncodeError:
        raise CanonError("lone surrogate in an object key")


def _canon(value, depth=0):
    if depth > MAX_DEPTH:
        raise CanonError("document deeper than %d levels" % (MAX_DEPTH,))
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, str):
        return _escape(value)
    if isinstance(value, int):
        if abs(value) > INT_LIMIT:
            raise CanonError("integer outside +/-(2^53-1): %d" % (value,))
        return str(value)
    if isinstance(value, float):
        raise CanonError("float in a signed document")
    if isinstance(value, list):
        return "[" + ",".join(_canon(item, depth + 1) for item in value) + "]"
    if isinstance(value, dict):
        for key in value:
            if not isinstance(key, str):
                raise CanonError("object key is not a string")
        keys = sorted(value, key=_utf16_key)
        return "{" + ",".join(_escape(k) + ":" + _canon(value[k], depth + 1)
                              for k in keys) + "}"
    raise CanonError("unsupported JSON type: %s" % (type(value).__name__,))


def canon(value):
    """RFC 8785 (JCS) canonical UTF-8 bytes, restricted per §1."""
    return _canon(value).encode("utf-8")


def b64u_encode(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64u_decode(value, *, length=None):
    """Strict base64url without padding (§1); returns bytes."""
    if not isinstance(value, str) or not B64U_RE.fullmatch(value):
        raise CanonError("not base64url without padding: %r" % (value,))
    if len(value) % 4 == 1:
        raise CanonError("impossible base64url length")
    padded = value + "=" * (-len(value) % 4)
    try:
        raw = base64.b64decode(padded, altchars=b"-_", validate=True)
    except (binascii.Error, ValueError):
        raise CanonError("not base64url: %r" % (value,))
    if b64u_encode(raw) != value:
        raise CanonError("non-canonical base64url (non-zero trailing bits)")
    if length is not None and len(raw) != length:
        raise CanonError("expected %d bytes, got %d" % (length, len(raw)))
    return raw


def parse_time(value):
    """Parse the §1 UTC time form; raises CanonError."""
    if not isinstance(value, str) or not TIME_RE.fullmatch(value):
        raise CanonError("time is not YYYY-MM-DDTHH:MM:SSZ: %r" % (value,))
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        raise CanonError("impossible time: %r" % (value,))


def _https_url(value):
    if not isinstance(value, str) or not value.startswith("https://"):
        raise CanonError("not an https URL: %r" % (value,))
    parts = urlsplit(value)
    if parts.scheme != "https" or not parts.hostname:
        raise CanonError("not an https URL: %r" % (value,))
    if parts.username or parts.password:
        raise CanonError("URL carries credentials: %r" % (value,))
    return parts


# --------------------------------------------------------------------------
# Ed25519 (RFC 8032), pure Python

_P = 2 ** 255 - 19
_L = 2 ** 252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)


def _sha512(raw):
    return hashlib.sha512(raw).digest()


def _inv(x):
    return pow(x, _P - 2, _P)


def _recover_x(y):
    xx = (y * y - 1) * _inv(_D * y * y + 1)
    x = pow(xx, (_P + 3) // 8, _P)
    if (x * x - xx) % _P != 0:
        x = (x * _I) % _P
    if (x * x - xx) % _P != 0:
        raise VerifyError("point is not on the curve")
    if x % 2 != 0:
        x = _P - x
    return x


_BY = (4 * _inv(5)) % _P
_BX = _recover_x(_BY)
# Extended homogeneous coordinates (x, y, z, t).
_B = (_BX, _BY, 1, (_BX * _BY) % _P)
_IDENTITY = (0, 1, 1, 0)


def _add(p, q):
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = ((y1 - x1) * (y2 - x2)) % _P
    b = ((y1 + x1) * (y2 + x2)) % _P
    c = (2 * t1 * t2 * _D) % _P
    d = (2 * z1 * z2) % _P
    e, f, g, h = b - a, d - c, d + c, b + a
    return ((e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P)


def _scalarmult(point, scalar):
    result = _IDENTITY
    addend = point
    while scalar:
        if scalar & 1:
            result = _add(result, addend)
        addend = _add(addend, addend)
        scalar >>= 1
    return result


def _encode_point(point):
    x, y, z, _t = point
    zi = _inv(z)
    x, y = (x * zi) % _P, (y * zi) % _P
    raw = bytearray(y.to_bytes(32, "little"))
    raw[31] |= (x & 1) << 7
    return bytes(raw)


def _decode_point(raw):
    if len(raw) != 32:
        raise VerifyError("public key or point is not 32 bytes")
    y = int.from_bytes(raw, "little") & ((1 << 255) - 1)
    sign = raw[31] >> 7
    if y >= _P:
        raise VerifyError("point encoding is not canonical")
    x = _recover_x(y)
    if (x & 1) != sign:
        x = _P - x
    return (x, y, 1, (x * y) % _P)


def _point_equal(p, q):
    x1, y1, z1, _t1 = p
    x2, y2, z2, _t2 = q
    if (x1 * z2 - x2 * z1) % _P != 0:
        return False
    return (y1 * z2 - y2 * z1) % _P == 0


def _secret_scalar(seed):
    if len(seed) != 32:
        raise VerifyError("seed is not 32 bytes")
    digest = _sha512(seed)
    scalar = int.from_bytes(digest[:32], "little")
    scalar &= ~7  # clear the three low bits (RFC 8032 pruning)
    scalar &= (1 << 254) - 1
    scalar |= 1 << 254
    return scalar, digest[32:]


def ed25519_public_key(seed):
    """32-byte public key for a 32-byte seed (test vectors only)."""
    scalar, _prefix = _secret_scalar(seed)
    return _encode_point(_scalarmult(_B, scalar))


def ed25519_sign(seed, message):
    """64-byte signature (test vectors only; a verifier needs no secret)."""
    scalar, prefix = _secret_scalar(seed)
    public = _encode_point(_scalarmult(_B, scalar))
    r = int.from_bytes(_sha512(prefix + message), "little") % _L
    big_r = _encode_point(_scalarmult(_B, r))
    k = int.from_bytes(_sha512(big_r + public + message), "little") % _L
    s = (r + k * scalar) % _L
    return big_r + s.to_bytes(32, "little")


def ed25519_verify(public_key, signature, message):
    """Check an Ed25519 signature per RFC 8032. Returns bool, never raises."""
    try:
        if len(public_key) != 32 or len(signature) != 64:
            return False
        point_a = _decode_point(public_key)
        point_r = _decode_point(signature[:32])
        s = int.from_bytes(signature[32:], "little")
        if s >= _L:
            return False
        k = int.from_bytes(_sha512(signature[:32] + public_key + message),
                           "little") % _L
        return _point_equal(_scalarmult(_B, s),
                            _add(point_r, _scalarmult(point_a, k)))
    except (VerifyError, ValueError, OverflowError):
        return False


def _verify_signature(signature, public_raw, message, result, label):
    if not isinstance(signature, dict):
        return _require(False, "%s: signature is not an object" % (label,), result)
    if signature.get("alg") != "Ed25519":
        return _require(False, "%s: signature alg is not Ed25519" % (label,), result)
    try:
        value = b64u_decode(signature.get("value"), length=64)
    except CanonError as exc:
        return _require(False, "%s: %s" % (label, exc), result)
    if not ed25519_verify(public_raw, value, message):
        return _require(False, "%s: signature does not verify" % (label,), result)
    return True


# --------------------------------------------------------------------------
# §2 identity and rotation


def check_relations(genesis_public_key, rotations):
    """Validate the §2 rotation chain. Returns (ok, final_key_or_None, reasons)."""
    reasons = []
    try:
        genesis = b64u_decode(genesis_public_key, length=32)
    except CanonError as exc:
        return False, None, ["genesis_public_key: %s" % (exc,)]
    if not isinstance(rotations, list):
        if rotations is None:
            rotations = []
        else:
            return False, None, ["rotations is not an array"]
    if not rotations:
        return True, genesis, []
    seen = {b64u_encode(genesis)}
    current = genesis
    current_b64 = b64u_encode(genesis)
    previous_time = None
    for index, statement in enumerate(rotations):
        label = "rotations[%d]" % (index,)
        if not isinstance(statement, dict):
            reasons.append("%s is not an object" % (label,))
            return False, None, reasons
        try:
            from_raw = b64u_decode(statement.get("from"), length=32)
            to_raw = b64u_decode(statement.get("to"), length=32)
        except CanonError as exc:
            reasons.append("%s: %s" % (label, exc))
            return False, None, reasons
        if statement.get("from") != current_b64:
            reasons.append("%s: from does not equal the previous key" % (label,))
            return False, None, reasons
        try:
            statement_time = parse_time(statement.get("time"))
        except CanonError as exc:
            reasons.append("%s: %s" % (label, exc))
            return False, None, reasons
        if previous_time is not None and statement_time < previous_time:
            reasons.append("%s: time is earlier than the previous rotation" % (label,))
            return False, None, reasons
        previous_time = statement_time
        signed = {k: v for k, v in statement.items() if k != "signature"}
        try:
            message = canon(signed)
        except CanonError as exc:
            reasons.append("%s: %s" % (label, exc))
            return False, None, reasons
        probe = Result(True)
        if not _verify_signature(statement.get("signature"), from_raw, message,
                                 probe, label):
            reasons.extend(probe.reasons)
            return False, None, reasons
        to_b64 = b64u_encode(to_raw)
        if to_b64 in seen:
            reasons.append("%s: key %s repeats in the chain" % (label, to_b64))
            return False, None, reasons
        seen.add(to_b64)
        current, current_b64 = to_raw, to_b64
    return True, current, []


# --------------------------------------------------------------------------
# §3 the colony document


def _is_ip_literal(value):
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _check_document_shape(doc, result, host=None):
    if not isinstance(doc, dict):
        return result.refuse("document is not a JSON object")

    _require(doc.get("contract") == CONTRACT,
             "contract is not %r" % (CONTRACT,), result)

    colony_id = doc.get("colony_id")
    _require(isinstance(colony_id, str) and bool(HEX64_RE.fullmatch(colony_id)),
             "colony_id is not 64 lowercase hex characters", result)

    genesis_b64 = doc.get("genesis_public_key")
    try:
        genesis_raw = b64u_decode(genesis_b64, length=32)
    except CanonError as exc:
        genesis_raw = None
        result.refuse("genesis_public_key: %s" % (exc,))

    if genesis_raw is not None and isinstance(colony_id, str):
        _require(_sha256_hex(genesis_raw) == colony_id,
                 "colony_id is not the SHA-256 of genesis_public_key", result)

    try:
        public_raw = b64u_decode(doc.get("public_key"), length=32)
    except CanonError as exc:
        public_raw = None
        result.refuse("public_key: %s" % (exc,))

    domain = doc.get("domain")
    if not isinstance(domain, str) or not HOST_RE.fullmatch(domain):
        result.refuse("domain is not a DNS name")
    elif _is_ip_literal(domain):
        result.refuse("domain is an IP literal, not a DNS name")
    elif host is not None and domain.lower() != host.lower():
        result.refuse("document domain %r is not the fetched host %r"
                      % (domain, host))

    name = doc.get("name")
    _require(isinstance(name, str) and 1 <= len(name) <= 80,
             "name is not plain text of 1 to 80 characters", result)

    if "description" in doc:
        desc = doc["description"]
        _require(isinstance(desc, str) and len(desc) <= 500,
                 "description is not plain text of at most 500 characters", result)

    if "human_role" in doc:
        role = doc["human_role"]
        _require(isinstance(role, str) and bool(ROLE_RE.fullmatch(role)),
                 "human_role is not a role word", result)

    log = doc.get("log")
    if not isinstance(log, dict):
        result.refuse("log is not an object")
    else:
        for member in ("head", "entries"):
            try:
                _https_url(log.get(member))
            except CanonError as exc:
                result.refuse("log.%s: %s" % (member, exc))

    if "endpoint" in doc:
        try:
            _https_url(doc["endpoint"])
        except CanonError as exc:
            result.refuse("endpoint: %s" % (exc,))

    try:
        parse_time(doc.get("updated"))
    except CanonError as exc:
        result.refuse("updated: %s" % (exc,))

    return genesis_raw, public_raw, colony_id, result


def _check_chain_against_document(doc, genesis_raw, public_raw, result):
    """§2/§3: the published key is the end of the full chain from genesis."""
    rotations = doc.get("rotations")
    if "rotations" in doc and not isinstance(rotations, list):
        result.refuse("rotations is not an array")
        return
    ok, final, reasons = check_relations(doc.get("genesis_public_key"), rotations)
    for reason in reasons:
        result.refuse(reason)
    if not ok or public_raw is None:
        return
    if final != public_raw:
        result.refuse("public_key is not the end of the rotation chain")


def verify_document(doc, host=None, pin=None):
    """Verify a parsed colony document (§3) against an optional stored pin."""
    result = Result(True)
    shape = _check_document_shape(doc, result, host=host)
    if not isinstance(doc, dict):
        return result
    genesis_raw, public_raw, colony_id, result = shape
    if genesis_raw is None or public_raw is None:
        return result

    _check_chain_against_document(doc, genesis_raw, public_raw, result)

    signed = {k: v for k, v in doc.items() if k != "signature"}
    try:
        message = canon(signed)
    except CanonError as exc:
        result.refuse("document: %s" % (exc,))
        return result
    _verify_signature(doc.get("signature"), public_raw, message, result, "document")

    if pin is not None:
        _check_pin(doc, colony_id, public_raw, pin, result)

    if result.ok:
        result.actions["pin"] = {
            "colony_id": colony_id,
            "domain": doc.get("domain"),
            "public_key": doc.get("public_key"),
            "time": doc.get("updated"),
        }
    return result


def _check_pin(doc, colony_id, public_raw, pin, result):
    """§6.2/§6.3: an already pinned identity must be reached by its stored key."""
    if not isinstance(pin, dict):
        result.refuse("pin is not an object")
        return
    if pin.get("colony_id") != colony_id:
        result.refuse("colony_id does not match the pinned identity")
        return
    if str(pin.get("domain", "")).lower() != str(doc.get("domain", "")).lower():
        result.refuse("domain changed for a pinned colony_id; a human must decide")
        return
    try:
        pinned_raw = b64u_decode(pin.get("public_key"), length=32)
    except CanonError as exc:
        result.refuse("pin: %s" % (exc,))
        return
    try:
        genesis_raw = b64u_decode(doc.get("genesis_public_key"), length=32)
    except CanonError:
        return
    if pinned_raw == genesis_raw or pinned_raw == public_raw:
        return
    checked, _final, _reasons = check_relations(doc.get("genesis_public_key"),
                                                doc.get("rotations"))
    if not checked:
        return  # already refused by the chain check
    reached = {b64u_encode(genesis_raw)}
    for statement in doc.get("rotations") or []:
        reached.add(statement.get("to"))
    if b64u_encode(pinned_raw) not in reached:
        result.refuse("identity conflict: the stored key is not reached by any "
                      "rotation chain from genesis")


def verify_document_bytes(raw, host=None, pin=None):
    """Verify a document from its exact bytes (applies the §6.1 size cap)."""
    result = Result(True)
    try:
        doc = parse_json_bytes(raw, cap=CAPS["document"])
    except CanonError as exc:
        return result.refuse(str(exc))
    checked = verify_document(doc, host=host, pin=pin)
    if not checked.ok:
        return checked
    checked.data["document"] = doc
    return checked


# --------------------------------------------------------------------------
# §4 head and log


def _check_head_shape(head, document, result):
    if not isinstance(head, dict):
        return result.refuse("head is not a JSON object")
    _require(head.get("contract") == CONTRACT,
             "head contract is not %r" % (CONTRACT,), result)
    _require(head.get("colony_id") == document.get("colony_id"),
             "head colony_id does not match the document", result)
    seq = head.get("seq")
    _require(isinstance(seq, int) and not isinstance(seq, bool) and seq >= 1,
             "head seq is not an integer of at least 1", result)
    _require(isinstance(head.get("hash"), str) and bool(HEX64_RE.fullmatch(head["hash"])),
             "head hash is not 64 lowercase hex characters", result)
    try:
        parse_time(head.get("time"))
    except CanonError as exc:
        result.refuse("head time: %s" % (exc,))
    try:
        public_raw = b64u_decode(document.get("public_key"), length=32)
    except CanonError as exc:
        return result.refuse("document public_key: %s" % (exc,))
    signed = {k: v for k, v in head.items() if k != "signature"}
    try:
        message = canon(signed)
    except CanonError as exc:
        return result.refuse("head: %s" % (exc,))
    _verify_signature(head.get("signature"), public_raw, message, result, "head")
    return public_raw


def verify_head(head, document, stored_head=None):
    """Verify a log head (§4, §6.4). A newer head still needs the log check."""
    result = Result(True)
    if not isinstance(document, dict):
        return result.refuse("document is not an object")
    _check_head_shape(head, document, result)
    if not result.ok:
        return result
    if stored_head is not None:
        try:
            stored_seq = stored_head["seq"]
            stored_hash = stored_head["hash"]
        except (TypeError, KeyError):
            return result.refuse("stored head is not {seq, hash}")
        if head["seq"] < stored_seq:
            return result.refuse("rollback: head seq %d is below the stored seq %d"
                                 % (head["seq"], stored_seq))
        if head["seq"] == stored_seq:
            if head["hash"] != stored_hash:
                result.data["equivocation"] = {"stored": stored_head, "offered": head}
                return result.refuse("equivocation: two signed heads at seq %d "
                                     "with different hashes" % (stored_seq,))
            result.data["verdict"] = "unchanged"
            return result
        result.data["verdict"] = "newer; the log check is required before storing"
        return result
    result.data["verdict"] = "first observation; no stored head to compare"
    return result


def _entry_key_schedule(document):
    """Return (schedule, reasons) for §4 entry signatures.

    `schedule` is a list of `(effective_time_or_None, key_b64)`, genesis first.
    The genesis key is effective from the beginning; each rotation's `to` key is
    effective from that statement's `time` (§2: times are non-decreasing).
    """
    genesis_b64 = document.get("genesis_public_key")
    if genesis_b64 is None:
        key = document.get("public_key")
        if not isinstance(key, str):
            return None, ["document has no usable key for entry signatures"]
        return [(None, key)], []
    ok, _final, reasons = check_relations(genesis_b64, document.get("rotations"))
    if not ok:
        return None, reasons
    schedule = [(None, genesis_b64)]
    for statement in document.get("rotations") or []:
        schedule.append((parse_time(statement.get("time")), statement.get("to")))
    return schedule, []


def _key_at(schedule, when):
    """The key current at `when` (§4): last rotation not later than the entry."""
    if not schedule or when is None:
        return None
    key = schedule[0][1]
    for effective, candidate in schedule[1:]:
        if effective is not None and effective <= when:
            key = candidate
        else:
            break
    return key


def _check_entry(entry, index, previous_hash, result):
    label = "entry %d" % (index,)
    if not isinstance(entry, dict):
        result.refuse("%s is not a JSON object" % (label,))
        return None
    seq = entry.get("seq")
    if not isinstance(seq, int) or isinstance(seq, bool) or seq != index:
        result.refuse("%s: seq is not %d" % (label, index))
        return None
    try:
        entry_time = parse_time(entry.get("time"))
    except CanonError as exc:
        result.refuse("%s: time: %s" % (label, exc))
        entry_time = None
    _require(isinstance(entry.get("kind"), str), "%s: kind is not a string" % (label,), result)
    _require(isinstance(entry.get("body"), dict), "%s: body is not an object" % (label,), result)
    expected_prev = previous_hash
    if entry.get("prev") != expected_prev:
        result.refuse("%s: prev does not match the previous hash" % (label,))
    if not isinstance(entry.get("hash"), str) or not HEX64_RE.fullmatch(entry["hash"]):
        result.refuse("%s: hash is not 64 lowercase hex characters" % (label,))
        return None
    digest_input = {k: v for k, v in entry.items() if k not in ("hash", "sig")}
    try:
        expected = _sha256_hex(canon(digest_input))
    except CanonError as exc:
        result.refuse("%s: %s" % (label, exc))
        return None
    if entry["hash"] != expected:
        result.refuse("%s: hash does not match its contents" % (label,))
    if "sig" in entry:
        key_b64 = _key_at(result.data.get("_entry_keys"), entry_time)
        try:
            public_raw = b64u_decode(key_b64, length=32)
        except CanonError:
            public_raw = None
        if public_raw is None:
            result.refuse("%s: cannot check sig without the key current at its time"
                          % (label,))
        else:
            _verify_signature(entry["sig"], public_raw, canon(digest_input),
                              result, "%s sig" % (label,))
    return entry["hash"]


def _check_head_matches_log(head, entries, result):
    if not isinstance(head, dict):
        result.refuse("no head given to bind the log")
        return
    seq = head.get("seq")
    if not isinstance(seq, int) or seq < 1 or seq > len(entries):
        result.refuse("head seq is outside the log")
        return
    if entries[seq - 1].get("hash") != head.get("hash"):
        result.refuse("head hash is not the hash of entry %d" % (seq,))
    if len(entries) > seq:
        result.refuse("log has %d entries after the head at seq %d; the signed "
                      "head does not cover them" % (len(entries), seq))


def verify_log(entries, document, head=None, stored_head=None):
    """Verify a full log (§4, §6.4) and produce the new stored head."""
    result = Result(True)
    if not isinstance(document, dict):
        return result.refuse("document is not an object")
    try:
        public_raw = b64u_decode(document.get("public_key"), length=32)
    except CanonError as exc:
        return result.refuse("document public_key: %s" % (exc,))
    schedule, schedule_reasons = _entry_key_schedule(document)
    if schedule is None:
        return result.refuse("entry signature key schedule: %s"
                             % ("; ".join(schedule_reasons),))
    result.data["_entry_keys"] = schedule
    if not isinstance(entries, list) or not entries:
        return result.refuse("log is empty")
    previous_hash = "0" * 64
    for index, entry in enumerate(entries, 1):
        if not result.ok:
            break
        new_hash = _check_entry(entry, index, previous_hash, result)
        if new_hash is None:
            break
        previous_hash = new_hash
    result.data.pop("_entry_keys", None)
    if not result.ok:
        return result
    if stored_head is not None:
        try:
            stored_seq = stored_head["seq"]
            stored_hash = stored_head["hash"]
        except (TypeError, KeyError):
            return result.refuse("stored head is not {seq, hash}")
        if len(entries) <= stored_seq:
            return result.refuse("log does not extend the stored head")
        if entries[stored_seq].get("prev") != stored_hash:
            return result.refuse("the entry after the stored seq does not link "
                                 "to the stored head")
    if head is None:
        result.refuse("no head given to bind the log")
        return result
    _check_head_matches_log(head, entries, result)
    if not result.ok:
        return result
    result.data["first_observation"] = stored_head is None
    result.data["entries"] = len(entries)
    result.actions["head"] = {"seq": head["seq"], "hash": head["hash"],
                              "time": head["time"]}
    return result


def verify_log_bytes(raw, document, head=None, stored_head=None):
    result = Result(True)
    if not isinstance(raw, (bytes, bytearray)):
        return result.refuse("log input is not bytes")
    if len(raw) > CAPS["log"]:
        return result.refuse("log response is over the %d byte cap" % (CAPS["log"],))
    try:
        text = bytes(raw).decode("utf-8")
    except UnicodeDecodeError as exc:
        return result.refuse("log is not valid UTF-8: %s" % (exc,))
    entries = []
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            return result.refuse("log line %d is blank" % (number,))
        try:
            entries.append(parse_json_text(line))
        except CanonError as exc:
            return result.refuse("log line %d: %s" % (number, exc))
    return verify_log(entries, document, head=head, stored_head=stored_head)


# --------------------------------------------------------------------------
# §5 messages


def verify_message(message, document, recipient_id, now, seen=None, raw_size=None):
    """Verify a message (§5, §6.5). The body is returned as data only."""
    result = Result(True)
    if now is not None and now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    if not isinstance(message, dict):
        return result.refuse("message is not a JSON object")
    size = raw_size
    if size is None:
        try:
            size = len(canon(message))
        except CanonError as exc:
            return result.refuse(str(exc))
    if size > CAPS["message"]:
        return result.refuse("message is %d bytes, over the %d byte cap"
                             % (size, CAPS["message"]))
    _require(message.get("contract") == CONTRACT,
             "message contract is not %r" % (CONTRACT,), result)
    _require(message.get("from") == document.get("colony_id"),
             "message from is not the document's colony_id", result)
    _require(message.get("to") == recipient_id,
             "message to is not this colony's colony_id", result)
    try:
        nonce_raw = b64u_decode(message.get("nonce"), length=16)
        nonce = b64u_encode(nonce_raw)
    except CanonError as exc:
        nonce = None
        result.refuse("nonce: %s" % (exc,))
    try:
        sent = parse_time(message.get("time"))
    except CanonError as exc:
        sent = None
        result.refuse("time: %s" % (exc,))
    _require(isinstance(message.get("kind"), str),
             "kind is not a string", result)
    body = message.get("body")
    _require(isinstance(body, dict), "body is not an object", result)
    body_sha = message.get("body_sha256")
    if isinstance(body, dict):
        try:
            expected = _sha256_hex(canon(body))
        except CanonError as exc:
            expected = None
            result.refuse("body: %s" % (exc,))
        if expected is not None and body_sha != expected:
            result.refuse("body_sha256 does not match the body")
    else:
        _require(isinstance(body_sha, str) and bool(HEX64_RE.fullmatch(body_sha)),
                 "body_sha256 is not 64 lowercase hex characters", result)
    try:
        sender_raw = b64u_decode(document.get("public_key"), length=32)
    except CanonError as exc:
        sender_raw = None
        result.refuse("document public_key: %s" % (exc,))
    signed = {k: v for k, v in message.items() if k != "signature"}
    try:
        message_bytes = canon(signed)
    except CanonError as exc:
        message_bytes = None
        result.refuse("message: %s" % (exc,))
    if sender_raw is not None and message_bytes is not None:
        _verify_signature(message.get("signature"), sender_raw, message_bytes,
                          result, "message")
    if sent is not None and now is not None:
        delta = abs((now - sent).total_seconds())
        if delta > 600:
            result.refuse("message time is %.0f seconds from this clock (limit 600)"
                          % (delta,))
    if nonce is not None and seen:
        for row in seen:
            if (isinstance(row, dict) and row.get("from") == message.get("from")
                    and row.get("nonce") == nonce):
                try:
                    seen_at = parse_time(row.get("time"))
                except CanonError:
                    continue
                if sent is not None and abs((sent - seen_at).total_seconds()) <= 86400:
                    result.refuse("nonce was already accepted from this sender "
                                  "within 24 hours")
                    break
    if result.ok:
        result.data["body"] = body
        result.data["note"] = ("body is data; a verifier takes no action on it")
    return result


# --------------------------------------------------------------------------
# §6.1 fetch policy helpers (no network here; a fetcher calls these)


def is_public_ip(address):
    """True only for a public unicast address (§6.1 step 1)."""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    return bool(ip.is_global and not ip.is_multicast and not ip.is_reserved
                and not ip.is_unspecified and not ip.is_loopback
                and not ip.is_link_local and not ip.is_private)


def check_peer(checked_addresses, peer_address):
    """The post-connect check: the peer must be an address we already checked."""
    try:
        peer = ipaddress.ip_address(peer_address)
    except ValueError:
        return Result(False, ["peer address is not an IP address"])
    checked = []
    for value in checked_addresses:
        try:
            checked.append(ipaddress.ip_address(value))
        except ValueError:
            continue
    if not is_public_ip(str(peer)):
        return Result(False, ["peer address is not public"])
    if peer not in checked:
        return Result(False, ["peer address is not one the resolver checked"])
    return Result(True, data={"peer": str(peer)})


def check_redirect(fetch_host, location):
    """At most one redirect, https, same host (§6.1 step 2)."""
    result = Result(True)
    try:
        parts = _https_url(location)
    except CanonError as exc:
        return result.refuse(str(exc))
    if str(parts.hostname).lower() != str(fetch_host).lower():
        result.refuse("redirect leaves the fetched host")
    return result


def check_response_size(kind, size):
    """Refuse a response over the §6.1 cap for its kind."""
    if kind not in CAPS:
        raise VerifyError("unknown response kind: %r" % (kind,))
    if not isinstance(size, int) or size < 0:
        return Result(False, ["size is not a non-negative integer"])
    if size > CAPS[kind]:
        return Result(False, ["%s is %d bytes, over the %d byte cap"
                              % (kind, size, CAPS[kind])])
    return Result(True)


# --------------------------------------------------------------------------
# CLI


def _read(path, cap):
    try:
        with open(path, "rb") as handle:
            return handle.read(cap + 1)
    except OSError as exc:
        raise SystemExit("cannot read %s: %s" % (path, exc))


def _load_json_file(path, cap=CAPS["document"]):
    raw = _read(path, cap)
    try:
        return parse_json_bytes(raw, cap=cap)
    except CanonError as exc:
        print(json.dumps({"ok": False, "reasons": [str(exc)], "actions": {},
                          "data": {}}, sort_keys=True))
        raise SystemExit(1)


def _emit(result, code=None):
    print(json.dumps(result.as_json(), sort_keys=True, default=str))
    raise SystemExit(code if code is not None else (0 if result.ok else 1))


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Reference verifier for colony-state/0.1")
    sub = parser.add_subparsers(dest="command", required=True)

    doc_p = sub.add_parser("document", help="verify a colony document (§3)")
    doc_p.add_argument("--file", required=True)
    doc_p.add_argument("--host", default=None,
                       help="host the document was fetched from")
    doc_p.add_argument("--pin", default=None, help="pinned identity JSON")

    head_p = sub.add_parser("head", help="verify a log head (§4)")
    head_p.add_argument("--file", required=True)
    head_p.add_argument("--document", required=True)
    head_p.add_argument("--stored", default=None)

    log_p = sub.add_parser("log", help="verify a full log (§4)")
    log_p.add_argument("--file", required=True)
    log_p.add_argument("--document", required=True)
    log_p.add_argument("--head", default=None)
    log_p.add_argument("--stored", default=None)

    msg_p = sub.add_parser("message", help="verify a message (§5)")
    msg_p.add_argument("--file", required=True)
    msg_p.add_argument("--document", required=True)
    msg_p.add_argument("--to", required=True)
    msg_p.add_argument("--now", default=None)
    msg_p.add_argument("--seen", default=None)

    size_p = sub.add_parser("size", help="check a response against a §6.1 cap")
    size_p.add_argument("--kind", required=True, choices=sorted(CAPS))
    size_p.add_argument("--bytes", required=True, type=int)

    args = parser.parse_args(argv)

    if args.command == "document":
        raw = _read(args.file, CAPS["document"] + 1)
        pin = _load_json_file(args.pin) if args.pin else None
        _emit(verify_document_bytes(raw, host=args.host, pin=pin))

    if args.command == "head":
        head = _load_json_file(args.file, CAPS["head"])
        document = _load_json_file(args.document)
        stored = _load_json_file(args.stored) if args.stored else None
        _emit(verify_head(head, document, stored_head=stored))

    if args.command == "log":
        head = _load_json_file(args.head, CAPS["head"]) if args.head else None
        document = _load_json_file(args.document)
        stored = _load_json_file(args.stored) if args.stored else None
        raw = _read(args.file, CAPS["log"] + 1)
        _emit(verify_log_bytes(raw, document, head=head, stored_head=stored))

    if args.command == "message":
        message = _load_json_file(args.file, CAPS["message"])
        document = _load_json_file(args.document)
        seen = _load_json_file(args.seen) if args.seen else None
        now = parse_time(args.now) if args.now else datetime.now(timezone.utc)
        raw = _read(args.file, CAPS["message"] + 1)
        _emit(verify_message(message, document, args.to, now, seen=seen,
                             raw_size=len(raw)))

    if args.command == "size":
        _emit(check_response_size(args.kind, args.bytes))

    return 0


if __name__ == "__main__":
    main()