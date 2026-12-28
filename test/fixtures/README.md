# Known-Answer Test Fixture Provenance

This directory holds `upstream_leansphincs_kat.json`, the upstream known-answer test vector checked by
`LeanSphincs160DifferentialTest::testDifferentialUpstreamKat`.

## Fixture Metadata

| Property | Value |
| --- | --- |
| File | `test/fixtures/upstream_leansphincs_kat.json` |
| Size | 13,818 B |
| SHA-256 | `28788d71f21cba903b4c9f8a62a825f6d006467b18de4bda9c72be79e4a06135` |
| Reference specification | `evm/sphincs.py` in [`ethereum/lean-sphincs-specs`](https://github.com/ethereum/lean-sphincs-specs) at commit `b8baf1b` |
| Parameter profile | `leanSPHINCS-160` `STANDARD` (`n = 20`, `h = 30`, `d = 3` [5, 5, 20], `k = 17`, `a = 10`, `w = 16`, 40 WOTS+C chains, digit sum `375`, `2^10` kept top-tree leaves with surrogate subtrees) |
| Context string | `0x0012 \|\| "leanSPHINCS:160-v1"` |
| Signed message | `"CALSHR01" \|\| digest` (40 B, with 8-byte ASCII domain separator `"CALSHR01"`) |
| Message hash (`H_msg`) | `Keccak-256(R \|\| P \|\| root \|\| 0x0012 \|\| "leanSPHINCS:160-v1" \|\| "CALSHR01" \|\| digest)` |

## Vector Fields and Decoded Values

All JSON values are `0x`-prefixed hex strings. The vector uses a public deterministic test seed and is allowlisted in
`.gitleaks.toml`.

| Field | Size | Observed value / summary |
| --- | ---: | --- |
| `seed` | 32 B | `0x5a` repeated 32 times (public test seed, never for real keys) |
| `pk` | 40 B | `P = 0x51aed503d544f35d59ffc7b735ba7c20e6febcc5`, `root = 0xd7de7cf326c3d7a334aae884844b7acb240480d6` |
| `digest` | 32 B | `0xc3` repeated 32 times |
| `sig` | 6,772 B | Randomizer `R = 0x736a2af90047b9b380fcbc9115eb56ed7b79971e`; WOTS+C counters `3450` (layer 0), `141` (layer 1), `635` (layer 2) |

Derived from `(pk, digest, sig)`:

- `H_msg`: `0xac3ebf362959c503867ddce0244fcad103ea055fc9d112005234df6079f28e5c`
- 30-bit hypertree index: `673439` (`0xa469f`)
  - Layer 0 leaf: `31`
  - Layer 1 leaf: `20`
  - Layer 2 (top-tree) leaf: `657` (`0x291`)

Because the `STANDARD` profile keeps leaves `0..1023`, bits `10..19` of the top-tree leaf index are zero in this
fixture. Bits `5..19` in both `0` and `1` states are exercised separately in `test/LeanSphincs160Differential.t.sol`
(`testDifferentialHighHypertreeIndices` and `testFuzzDifferentialHypertreeIndex`).

## Independent Verification and Reproduction

1. Verify the fixture checksum:

   ```sh
   shasum -a 256 test/fixtures/upstream_leansphincs_kat.json
   ```

   Expected digest: `28788d71f21cba903b4c9f8a62a825f6d006467b18de4bda9c72be79e4a06135`.

2. Verify the fixture against both `LeanSphincs160Verifier` and `LeanSphincs160Legacy` on Prague and Osaka:

   ```sh
   forge test --isolate --match-test testDifferentialUpstreamKat
   FOUNDRY_CONFIG=foundry.osaka.toml forge test --isolate --match-test testDifferentialUpstreamKat
   ```

3. Cross-check or regenerate against upstream [`ethereum/lean-sphincs-specs`](https://github.com/ethereum/lean-sphincs-specs):
   check out commit `b8baf1b`, load `evm/sphincs.py` under the `STANDARD` profile with context
   `b"leanSPHINCS:160-v1"`, and verify `(pk, b"CALSHR01" + digest, sig)` — or derive the keypair from
   `seed = bytes([0x5a]) * 32` and sign `b"CALSHR01" + bytes([0xc3]) * 32`.
