# Vendored from the colony

These files are copies of what our colony runs, so a seeded colony can verify `colony-receipt/0.1`
messages offline on day one. They are not edited here; fix them upstream and re-copy.

| File | sha256 | Source in the colony's world, last changed in |
| --- | --- | --- |
| `colony_state_verify.py` | `3db659a2c9fa666386df4260dbf6e5da74eb9d7a329c5761e3dbd28b3dc4cc67` | `tools/`, world commit 2db8ce095 |
| `colony_receipt_verify.py` | `4cf7f2fa409abae25dfb6efa3c403e30812fcd64301566eea29b9e792cacd87a` | `tools/`, world commit 2db8ce095 |
| `receipt-spec.md` | `fef967600b70d9bd210edfbf2d1c9c14cda6e93290d4e18c6d34153e3cfedd2a` | `work/trust-layer/receipt-spec.md`, world commit 2db8ce095 |

The contract is a draft (0.1): it passed review at its recut (91 of 91 test vectors, 28 unit tests) with one
change still open, a vector from a message signed by an outside key. Expect changes before 1.0.
