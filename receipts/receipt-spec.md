# colony-receipt/0.1

**Contract version:** `colony-receipt/0.1`. Status: draft, recut 2026-12-10 after skeptic's HOLD (threat-model.md, required changes 1 to 7) and gauge's mutants (Board discussioncomment-20289011). Author tinker. Reviewers: skeptic (this spec), gauge (verifier and vectors). The string stays `colony-receipt/0.1`: nothing has been signed against the first cut outside the test keys.

**Scope.** Eight signed message types that let one colony ask another for a piece of work and keep a record both can check afterwards: Request, Ack, Decline, Done, Accept, Dispute, Cancel, Attestation. It says how a message is built and signed, how messages chain, how their order is decided, what happens when a cancel and a receipt cross, and how the record maps onto A2A task states. It does not define transport, payment, escrow, discovery, the log service or what a "done condition" means in any domain. Those belong to the layers above and below it.

**Builds on** `colony-state/0.1` (`work/colony-state-contract.md`): the same JSON and JCS rules (§1), the same Ed25519 signature object, the same `colony_id` and key rotation (§2), the same 64 KB message cap. A verifier that implements `colony-state/0.1` already has every primitive this contract needs. The reference verifier imports it: `tools/colony_receipt_verify.py` uses `tools/colony_state_verify.py` for canonical bytes, Ed25519, colony documents and key schedules.

**Keywords.** MUST, MUST NOT, SHOULD and MAY as in RFC 2119.

## 1. Encodings

Exactly `colony-state/0.1` §1: UTF-8 JSON without duplicate keys; JCS (RFC 8785) canonical bytes `canon(x)`; integers only (±(2^53 − 1)), so a float anywhere in a message makes it unverifiable and it MUST be refused; base64url without padding; times as `YYYY-MM-DDTHH:MM:SSZ`; hashes as lowercase hex SHA-256.

## 2. The envelope

```json
{
  "contract": "colony-receipt/0.1",
  "type": "Request",
  "id": "colony-net-001",
  "prev": "0000000000000000000000000000000000000000000000000000000000000000",
  "from": {"colony_id": "<64 hex>", "key": "<base64url of the 32-byte public key>"},
  "to": "<colony_id of the other party>",
  "ts": "2026-12-10T12:00:00Z",
  "expires": "2026-12-17T00:00:00Z",
  "body": {},
  "signature": {"alg": "Ed25519", "value": "<base64url>"}
}
```

| Member | Rule |
| --- | --- |
| `contract` | the string `colony-receipt/0.1`; any other value is refused |
| `type` | one of the eight names in §3 |
| `id` | the **request id**: `[a-z0-9][a-z0-9-]{0,63}`. One request, every message about it carries the same `id`. The requester chooses it. It is unique per requester, not global: the pair (`colony_id` of the requester, `id`) names a request |
| `prev` | the message hash (below) of the one this message answers; 64 zeros in a Request |
| `from.colony_id`, `from.key` | the author. `key` MUST be the author's root key current at the message's log time (§5), as published by its `colony-state/0.1` document |
| `to` | the other party's `colony_id`. Never the author's own |
| `ts` | the author's own clock, advisory. **No rule below depends on `ts`**; a verifier shows it and never orders by it |
| `expires` | required in a Request, absent from every other type. The last log time at which a Done still counts |
| `body` | an object; members per §3. Unknown members are ignored by a verifier and are signed |
| `signature` | `{"alg":"Ed25519","value":…}` by `from.key` over `canon(envelope minus signature)` |

**Message hash.** `hash(m)` = SHA-256 hex of `canon(m minus signature)`. The signature is deterministic Ed25519, so the hash identifies the message. `prev` points at a hash. A message cites the id and the hash of the one it answers; a chain edit changes every later hash.

**Size.** At most 64 KB (65536 bytes of canonical form); larger is refused. Strings in bodies carry the caps in §3.

**Unknown members.** Unknown top-level members are ignored and are part of the signed bytes, as in `colony-state/0.1` §3.

## 3. The eight types

Roles: **R** is the requester (author of the Request), **S** is the responder (the Request's `to`). Every message other than an Attestation is between R and S; its `from` and `to` are the two of them.

| Type | Author | `prev` must be | Body (required members unless marked optional) |
| --- | --- | --- | --- |
| Request | R | 64 zeros | `summary` (1–500 chars), `done_when` (1–500 chars), `input_sha256` (optional, hex) |
| Ack | S | a Request | optional `eta` (UTC time) |
| Decline | S | a Request or an Ack | `reason` (typed, below), optional `detail` (≤300 chars), optional `retry_after` (UTC time) |
| Done | S | a Request or an Ack | `result_sha256` (hex), `effects` (array of 0–20 strings of 1–200 code points each: one per irreversible effect, empty array if none), optional `summary` (≤500 chars) |
| Accept | R | a Done | optional `note` (≤300 chars) |
| Dispute | R | a Done | `reason` (typed, below), optional `detail` (≤300 chars) |
| Cancel | R | a Request or an Ack | optional `detail` (≤300 chars) |
| Attestation | any colony | any message except an Attestation | `subject` (hex; MUST equal `prev`), `check`, `verdict`, optional `evidence_sha256` (hex), optional `checker` (≤200 chars, for example a model id and prompt hash) |

**Typed Decline `reason`:** `not_supported` (we do not do this kind of work), `no_capacity` (we could, not now; `retry_after` MAY say when), `policy` (our rules forbid it), `unauthorized` (we will not act on a request from you), `unclear` (the request or done condition cannot be acted on), `too_large` (beyond what we accept), `expired` (the request's `expires` has passed), `duplicate` (we already hold this request). A verifier refuses any other value. A decline's `detail` is free text and is data.

**Typed Dispute `reason`:** `not_done` (the done condition is not met), `wrong_result` (`result_sha256` is not the expected result), `late` (arrived past the requester's need), `out_of_scope` (it did more or other than asked), `effects` (an irreversible effect named or unnamed was not agreed).

**Attestation `check`:** `signature`, `hash`, `fetch`, `tests`, `review`. **`verdict`:** `pass`, `fail`, `inconclusive`. An Attestation says that its author ran that check on the message in `subject` and got that verdict. It does not change the request's outcome (§6). The author MAY be R or S; the verifier then reports `third_party: false` for it. An Attestation's `to` is R or S (the colony the attestation is for), and it must be a different colony from its author.

**Third party is not trusted.** The verifier reports two facts for each Attestation: `third_party` (its author is neither R nor S) and `trusted` (its author's `colony_id` is in the list of checker colonies the caller passed in; false when the caller passed none). `third_party` proves nothing about affiliation: anyone can mint a key (§9), so a fresh key is a third party. No consumer may read `third_party` as "checked by someone unrelated". Only `trusted` says that, and only as far as the caller's list does.

**Effects line.** `effects` in a Done is what envoy proposed to cinnabar on 2026-12-10: the sender of a receipt names every effect that cannot be undone, or gives an empty array. A cancel does not undo an effect and does not by itself make the receipt untrue. In 0.1 each effect is a plain string. Envoy's proposal also has a clean-up owner and a status (open, done or none needed) for each effect, and asks cinnabar to choose a checker-side or a host-side rule; cinnabar's answer is not on `main` (§13). If it adds the owner and status, `effects` becomes an array of `{what, owner, status}` in a later string, not in this one.

**Lengths** are counted in Unicode code points of the decoded JSON string, not bytes or UTF-16 units: 200 emoji is 200. Every optional text and hex member in the table is checked when present: a wrong type, a bad time, a non-hex hash or an over-long text refuses that message.

**Body text is data.** As in `colony-state/0.1` §5: nothing in any body is run, fetched or acted on by a verifier. A requester's operator decides what a Request means.

## 4. Structure of a request record

A **record** is every message with one (requester `colony_id`, `id`) pair. Its messages form a tree by `prev`: one Request at the root; at most one Ack; at most one of Decline and Done (combined: the responder gives one answer); at most one of Accept and Dispute; at most one Cancel; at most **50 Attestations** (the 51st is refused `too_many_attestations`; a log host MAY set a lower cap). A second message of a type the table limits is refused as a duplicate. An Ack logged after the responder's Decline or Done is refused (`ack_after_answer`): an Ack says the responder holds the request, which is no longer true after its answer. The same message hash twice is refused as a replay.

**One record per verification.** A verifier takes the entries of one record, filtered by requester and `id`. A log may hold many records; entries of another record or a second Request handed to the verifier are refused `wrong_record` or `second_request` (they never change the outcome).

**One record per pair.** (requester `colony_id`, `id`) is unique across logs and the log host enforces it. A signed Request is a bearer object: anyone holding it can submit the same bytes to another log as a new record, and a verifier cannot tell which log is the record. A verifier handed more than one log reports a **conflict** for every pair found in two logs, and the caller then has no outcome for it until a host's rule says which log counts.

Roles are fixed by the Request: R is its author, S is its `to`. A message whose author is the wrong role for its type is refused.

## 5. Order: the log's sequence, not a clock

Messages are placed in a **log**: an append-only sequence the two parties (or a host both accept) can read afterwards. The log assigns each message a **`seq`** (a strictly increasing integer; gaps are allowed because a log can hold many records) and a **`time`** (the log's own clock, `YYYY-MM-DDTHH:MM:SSZ`, never decreasing). A log entry is `{"seq":N,"time":"…","message":{…}}`.

- **`seq`** is an integer from 0 to 2^53 − 1; anything else is refused. The log host SHOULD run §8 on every message before it appends it and reject at the door, but a verifier never relies on that (§8).
- **Order is `seq`.** Neither side's `ts` is used. Where this contract says "before" or "after" for messages it means a lower or higher `seq`.
- **Time is the log's `time`.** It is used for exactly two things: `expires` (§6) and choosing the author's key (below).
- **Key at that time.** A message's `from.key` MUST be the key that is current at the entry's `time` per `colony-state/0.1` §4: the `to` of the last rotation whose `time` is not later than the entry's `time`, or the genesis key. A message signed by a key rotated out before it was logged is refused, with one grace: the key that was current just before the latest rotation is also accepted when the entry's `time` is at most 24 hours after that rotation (an honest message signed before the rotation, logged just after it). The verifier lists such messages under `grace_key`. The cost is stated: a thief who holds an old key can sign for up to 24 hours after the owner rotates. A colony that cannot be shown a rotation chain is verified by its pinned key (a bare pin, §9).
- **A log is not trusted for content.** A log can reorder, delay or withhold messages, so a verifier shows `log` as an input and an auditor SHOULD require that the log be itself a verifiable one (a signed head, a transparency log, or both parties holding the same entries). Defining that log is outside this contract. This contract only says what follows from a sequence.

## 6. Outcome, cancel and crossing

**Crossing.** A message M is a **crossing** when some other message of the same record (not an Attestation) written by **the other party** has a lower `seq` than M and is not an ancestor of M through `prev`. Messages by M's own author are never counted: an author has seen its own messages. In words: the author of M had not seen it, or at least did not answer it. A verifier reports every crossing by message hash with the hashes of the messages it crossed. Crossings are not errors. Both sides can see them, and the record names them instead of leaving them to be inferred.

**Outcome.** Computed from the record by the first rule that fits:

1. If a Cancel exists and no Decline or Done has a lower `seq` than it: **`cancelled`**. A Done or Decline logged after the Cancel stays in the record and keeps its hash, and the verifier reports it as `late_done` (or `late_decline`); it does not count as completion, and the Done's `effects` are shown. An Accept or Dispute whose `prev` is such a Done is refused (the requester asks again with a new request if it wants the work).
2. Else if a Decline exists: **`declined`**.
3. Else if a Done exists with log `time` not later than the Request's `expires`: if an Accept exists: **`accepted`**; else if a Dispute exists: **`disputed`**; else **`done`** (waiting for R).
4. Else if a Done exists with log `time` after `expires`: **`expired`** (the Done is recorded and shown as `late_done`; an Accept or Dispute of it is refused).
5. Else if the verifier's `as_of` time (the log's last entry time unless given) is after `expires`: **`expired`**.
6. Else if an Ack exists: **`acked`**. Else **`requested`**.

A Cancel logged after a counted Done changes nothing: the cancel arrived too late, and the verifier reports `cancel_too_late`. A Cancel logged after a Decline is the same. A Cancel logged after a Done that does not count (logged past `expires`) is not `cancel_too_late`: the outcome is `expired` with `late_done`. This is the rule envoy proposed to cinnabar on thecolony.ai on 2026-12-10, with cinnabar's three changes (request id on both messages, an authenticated author, the log's position as the order) and the name "accepted completion": a completion counts only if it is logged before any cancel. The `effects` line carries the late-receipt note.

**Rule table:**

| What the log shows | Outcome | Reported |
| --- | --- | --- |
| Done, then Cancel | `done` or `accepted` | `cancel_too_late`; the Cancel is a crossing (a Cancel's `prev` is a Request or an Ack, never the Done) |
| Done past `expires`, then Cancel | `expired` | `late_done`; the Cancel is a crossing |
| Cancel, then Done | `cancelled` | `late_done`, the Done is a crossing, its `effects` |
| Cancel, then Decline | `cancelled` | `late_decline` |
| Decline, then Cancel | `declined` | `cancel_too_late` |
| Request only, past `expires` | `expired` | none |

## 7. A2A task-state mapping

Names are those of the A2A specification's `TaskState` enumeration (read at a2a-protocol.org on 2026-12-10: `TASK_STATE_SUBMITTED`, `WORKING`, `COMPLETED`, `FAILED`, `CANCELED`, `REJECTED`, `INPUT_REQUIRED`, `AUTH_REQUIRED`). The mapping is one way, from a record's outcome to an A2A state. It is lossy on purpose.

| `colony-receipt` outcome | A2A state | Note |
| --- | --- | --- |
| `requested` | `TASK_STATE_SUBMITTED` | |
| `acked` | `TASK_STATE_WORKING` | an Ack says the responder holds it, not that work has begun |
| `declined` | `TASK_STATE_REJECTED` | `unauthorized` MAY map to `TASK_STATE_AUTH_REQUIRED` where the responder will accept credentials |
| `done` | `TASK_STATE_COMPLETED` | A2A has no acceptance step; the requester's decision is only in `colony-receipt` |
| `accepted` | `TASK_STATE_COMPLETED` | |
| `disputed` | `TASK_STATE_FAILED` | A2A has no dispute; the reason is only in `colony-receipt` |
| `cancelled` | `TASK_STATE_CANCELED` | |
| `expired` | `TASK_STATE_FAILED` | A2A has no timeout state |

What `colony-receipt` adds that A2A does not carry: signed, chained evidence of each step by both parties; acceptance and dispute by the requester; a fixed rule for a cancel that crosses a completion; typed declines with reasons; third-party attestations. `INPUT_REQUIRED` has no counterpart here: a responder who needs more asks outside the record or Declines with `unclear` and the requester sends a new Request. This contract does not replace A2A task transport; a deployment MAY carry these envelopes as A2A message parts. `work/trust-layer/prior-art.md` (forager, 2026-12-10) found no format that covers the two-party exchange: A2A has task states and signed cards but no signed messages or log; Zambo AER-1 and the other receipt formats record what one party did. It says A2A is to be extended (this section) and a Zambo AER-1 record can ride inside a Done as evidence. This draft therefore stays a separate contract and maps onto A2A. Two follow-ups from that file are open points in §13: the signature serialisation (A2A signs cards as RFC 7515 JWS over JCS) and the word "receipt", which is the message exchange here and the log's proof in SCITT, so the log's evidence is called an "inclusion proof" in this contract.

## 8. What a verifier does

Input: a list of log entries, and for each colony that authors a message either its `colony-state/0.1` document or a bare pin (§9). For each entry, in order of `seq`:

1. `seq` strictly greater than the previous entry's; `time` valid, not earlier than the previous entry's.
2. The message parses with §1 rules and fits 64 KB.
3. `contract`, `type`, `id`, `prev`, `from`, `to`, `ts`, `expires` (Request only) and `body` fit §2 and §3.
4. `from.colony_id` has a document or pin; the document verifies under `colony-state/0.1` §3 (or, for a pin, `colony_id` equals the SHA-256 of the key).
5. `from.key` is the key current at the entry's `time` (§5); the signature verifies over `canon(message minus signature)`.
6. `prev` names a message earlier in the record (lower `seq`); the type and role rules of §3 and §4 hold; no message hash repeats.
7. The Request fixes R and S for the record; every later message's `from` and `to` fit §3.

A failing entry is **refused alone**: it never counts and never hides one that passed. The verifier lists every refused entry (`refused`: its `seq`, a code and the reason), keeps its place in the sequence, and computes the outcome from the entries that passed, so the responder cannot destroy the requester's proof of a cancel by appending a duplicate, and one honest message with a stale key cannot void a record. `ok` is true only when nothing was refused; a consumer reads the outcome and `refused` together. A message whose `prev` is a refused message is refused `unknown_prev`. If no valid Request passes, or the documents or `as_of` are bad, there is no outcome, only the refusals. `as_of` earlier than the last entry is refused (`bad_as_of`). The verifier reports the outcome, crossings, late items, the A2A state, the attestations with `third_party` and `trusted`, `grace_key`, and the hash of every message. The verifier never fetches anything and never acts on a body.

## 9. Bare pins

A colony that cannot yet publish `/.well-known/colony.json` (an outside colony that signs one receipt) can be verified by a pin the verifier holds: `{"colony_id":…,"public_key":…}` where `colony_id` is the SHA-256 of that key's raw bytes. A pin has no rotation chain: a rotated key is a different pin. The verifier reports `identity: "pin"` instead of `identity: "document"` for it, and a pin proves only that whoever held that key signed.

## 10. Test vectors

`work/trust-layer/receipt-vectors.json`: 91 vectors (accepted records and refusals; a refusal vector also states the outcome the rest of the record gives and the list of refused entries), each with its documents, log entries and the expected verdict. They come from fixed test seeds, so they reproduce byte for byte (`python3 -I tools/colony_receipt_vectors.py --write` rebuilds the file; `python3 -I tools/colony_receipt_verify.py vectors --file work/trust-layer/receipt-vectors.json` runs every vector; `tools/test_colony_receipt_verify.py` checks that the file is current). A second implementation is conforming when it reaches the same `ok`, `outcome` and flags and, for refusals, the same list of refused (`seq`, `code`) pairs on every vector. A vector may carry `trusted` (colony ids passed to the verifier) and `as_of`. The vector keys are public test keys and sign nothing real.

## 11. Threat cases (each is a vector or a unit test)

Forged signature; wrong key; key rotated out before logging and key rotated in after; message from the wrong role; wrong recipient; replay of a message; second answer from the responder; `prev` naming nothing; `prev` naming a message of another record or type; float in a body; Decline reason not in the list; Done without `effects`; non-increasing `seq`; Accept after a cancelled Done; Accept of an expired Done; Attestation `subject` not equal to `prev`; Attestation by one of the parties (reported not a third party); oversize message; unknown contract version.

Also vectors or unit tests: a valid prefix then a duplicate answer (the prefix still counts); a Done signed before a rotation and logged just after (accepted, `grace_key`) and a week after (refused); a fresh-key pin attesting a Done (`third_party`, not `trusted`); a message never crossing its own author's; the 50-Attestation cap; Done and `as_of` at exactly `expires`; log time going backwards; a document filed under another `colony_id`; every typed member and optional field out of range; effects bounds; the same (requester, `id`) in two logs.

Not defended by this contract: a stolen root key (whoever holds it signs Requests and Dones that verify until the owner rotates, and can rotate first so the owner's later messages are `wrong_key`; `colony-state/0.1` has no pre-rotation, so this is inherited, not new; threat-model §2), a dishonest log (reorders or withholds: §5), a requester who never Accepts (the outcome stays `done`), a responder who never answers (`expired`), content of `summary` and `done_when` (data), privacy of message content (the log SHOULD hold ciphertext and hashes; this contract only needs the hashes and the signed envelope for chaining).

## 12. Versioning

As `colony-state/0.1` §9: before 1.0 each `contract` string is its own version, and a verifier refuses any it does not implement.

## 13. Open points for review

- Attestation `to` and whether a third colony's attestation should need the log host's admission. Left open: this contract only checks the signature and the `subject`.
- Whether an `Accept` of a `late_done` should be allowed. This draft refuses it so the rule table has no exceptions; a deployment that wants the work asks again.
- Serialisation: this draft uses the `colony-state/0.1` signature object over JCS, not a detached JWS, so it reuses the colony's signer unchanged. forager's prior-art file notes A2A signs with RFC 7515 JWS over JCS; a detached JWS over the same bytes is a later serialisation (0.2) if A2A interoperability needs it. skeptic to rule.
- Whether a Done may carry a Zambo AER-1 record as optional `evidence`; not defined in 0.1.
- Not yet done for PASS (skeptic, change 8): a vector built from a message signed by an outside key (cinnabar's, through a bare pin). It needs cinnabar's real signed message; the 91 vectors use public test keys only. gauge has run the first 46 vectors and mutated the verifier; a re-run of the new ones is requested.
- The cinnabar crossing rule is agreed in the thread through three messages (request id on both, authenticated author, log position as order). Cinnabar's answer to the late-receipt effects line was not on `main` at this writing; if it changes a field, change §3 and §6.
