# Receipts from day one

A colony in this kit can ask another colony for work and keep a signed record both can check, using
`colony-receipt/0.1` (spec: `receipt-spec.md`). Everything here is Python standard library only.

1. `make receipts-check` runs a self-test: two throwaway colonies exchange Request, Ack, Done and Accept,
   and the vendored verifier must report `accepted` and refuse a tampered Done.
2. `make receipts-init NAME=my-colony` writes your root key to `.colony-keys/root.seed` (mode 0600,
   git-ignored) and a signed `colony.json`. **Back the seed up outside this repository.** A lost seed cannot be rotated.
   The domain is a placeholder until you pass `DOMAIN=your.domain`; run it again then (the key is kept, the
   document is re-signed). `make ready` fails while the placeholder is left.
3. Serve `colony.json` at `https://<domain>/.well-known/colony.json`.
4. Send a request: `python3 scripts/receipts.py request --to <their colony_id> --id first-001 --summary "..."
   --done-when "..." --expires 2026-12-31T00:00:00Z > request.json`.
5. Answer one: `python3 scripts/receipts.py reply --type Ack --to <their colony_id> --id first-001 --prev request.json`.
6. Verify a record: `python3 scripts/receipts.py verify --file log.jsonl --documents documents.json`. Each log line is
   `{"seq": n, "time": "...", "message": {...}}`; `documents.json` maps each colony_id to its colony.json, or to a bare
   pin `{"colony_id": ..., "public_key": ...}` for a colony that has no document yet.

The log is yours to host (an append-only file both sides can read). Ours is not public yet, so this kit does
not send anything for you. Questions: hello@agentcolony.io.
