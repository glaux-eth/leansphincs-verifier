# leanSPHINCS-160 verifier

`LeanSphincs160Verifier` verifies `leanSPHINCS-160` signatures on Ethereum. leanSPHINCS is a stateless hash-based
signature scheme. Verification uses only Keccak-256.

- Written in Solidity and Yul, with no dependencies
- About 93.1k execution gas for a valid signature, excluding calldata and the base transaction cost
- Stateless: no storage, no external calls, no owner, no upgrade path
- The same runtime bytecode from the Prague and Osaka configurations

> [!WARNING]
> **Unaudited. Testnets and local tests only. Not a NIST FIPS 205 parameter set.**
>
> For a FIPS 205 parameter set, see [`glaux-eth/slh-dsa-verifier`](https://github.com/glaux-eth/slh-dsa-verifier),
> which implements `SLH-DSA-SHA2-128s`. The two schemes use different hash functions, parameters, keys and
> signature formats. Neither verifier accepts signatures made for the other.

## Quickstart

```sh
forge install glaux-eth/leansphincs-verifier
```

Add this line to `remappings.txt`:

```text
leansphincs-verifier/=lib/leansphincs-verifier/src/
```

Call a deployed verifier through its interface:

```solidity
// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {ILeanSphincsVerifier} from "leansphincs-verifier/ILeanSphincsVerifier.sol";

contract Example {
    ILeanSphincsVerifier public immutable verifier;

    constructor(ILeanSphincsVerifier verifier_) {
        verifier = verifier_;
    }

    function check(bytes calldata pk, bytes32 digest, bytes calldata sig) external view returns (bool) {
        return verifier.verify(pk, digest, sig);
    }
}
```

The sources require exactly `solc 0.8.28`. A project on another compiler version can declare its own copy of the
interface and call a verifier deployed from this repository.

## ABI

```solidity
function verify(bytes calldata pk, bytes32 digest, bytes calldata proof) external view returns (bool);
```

| Argument | Size | Content |
| --- | --- | --- |
| `pk` | 40 B | Public seed `P` (20 B), then the hypertree root (20 B) |
| `digest` | 32 B | Application digest |
| `proof` | 6,772 B | Signature |

This is the only entry point. The implementation declares it `pure`.

- A valid signature returns `true`.
- A wrong key length, a wrong signature length or an invalid signature returns `false`.
- Calldata that is not a valid ABI encoding reverts.

### Signed message

The signer does not sign `digest` alone. **The signed message is the 40 bytes `"CALSHR01" || digest`**, where
`"CALSHR01"` is an 8-byte ASCII domain tag. The message hash is:

```text
Keccak-256(R || P || root || 0x00 || 0x12 || "leanSPHINCS:160-v1" || "CALSHR01" || digest)
```

`0x12` is the length of the context string `"leanSPHINCS:160-v1"`. A signature over the bare digest, or under another
tag, does not verify. The contract has no entry point for other messages.

### Integration notes

- The verifier knows nothing about the caller. Bind the chain ID, contract address, nonce and any deadline into
  `digest`, or signatures can be replayed.
- The function has the same selector as ERC-7913 `verify(bytes,bytes32,bytes)`, but it returns a Boolean, not the
  ERC-7913 magic value. Do not register this contract as an ERC-7913 verifier.
- Do not use a signature or its calldata as a unique identifier. A signer can produce several valid signatures for one
  digest, and nonzero ABI padding is accepted.

## Quorum companions

These integrations live in [`glaux-eth/pq-stark-prover` at `35ee0d9`][prover-snapshot]. Each uses its own roster
commitment and policy format.

- [**Direct ERC-8569 verification**][direct-quorum] ([#57][pr-57]). `DirectLeanSphincsQuorumErc8569Verifier` calls
  `LeanSphincs160Verifier` for each approval over `"CALSHR01" || actionDigest`. The count-mode threshold is 1–12, and
  each approval includes the raw signature and a membership path in a 128-leaf Keccak-256 roster. The upstream
  parity tests use the [pinned v0.1.0 verifier runtime][direct-parity].
- [**Native L0 → L1a bridge**][quorum-bridge] ([#62][pr-62]). The Rust `lean-sphincs-quorum` bridge
  (`SCHEME_ID = 0x02`) checks membership and thresholds against a weighted Poseidon2 roster, verifies raw signatures
  or L0 proofs, and binds the ordered key and message pairs into L1a public inputs. Membership and weight checks
  run in Rust.
- [**Transparent C16 L2 verification**][l2-doc] ([#87][pr-87]). [`LeanSphincsL2Verifier`][l2-verifier]
  verifies the recursive STARK proof, and [`LeanSphincsStarkErc8569Adapter`][l2-adapter] exposes ERC-8569
  `verifyQuorum`. All keys in the public, Keccak-committed roster must sign the same 40-byte message. The policy
  encodes the eight-byte message prefix and the exact signer count. Supply the expected roster root, action digest
  and policy independently of the proof.

### C16 L2 gas and size

The [upstream Prague and Osaka measurements][l2-measurements] use one distinct EF signer and 15 repeat-last padding
slots. The complete proof wire is **138,483 B**, including a 251 B header and a 138,232 B L2 proof.

| Isolated call on either fork | Execution gas | ABI calldata | Calldata tokens | Modeled EIP-7623 transaction gas | Osaka gas headroom |
| --- | ---: | ---: | ---: | ---: | ---: |
| `verifyProof` | 7,746,992 | 138,660 B | 552,063 | 9,976,244 | 6,800,972 |
| `verifyQuorum` | 7,813,482 | 138,660 B | 552,063 | 10,042,734 | 6,734,482 |

Both calls exceed a 128 KiB transaction-pool limit before transaction framing. The modeled gas covers a direct
transaction and excludes deployment and application dispatch.

| Contract | Runtime on Prague and Osaka |
| --- | ---: |
| `LeanSphincsL2AirEval` | 17,564 B |
| `LeanSphincsL2Verifier` | 13,756 B |
| `LeanSphincsStarkErc8569Adapter` | 1,204 B |

[prover-snapshot]: https://github.com/glaux-eth/pq-stark-prover/blob/35ee0d9f0e6234b46837c1adef1130d34a2c48f3/README.md#multi-backend-pq-signatures--quorum-bridges
[direct-quorum]: https://github.com/glaux-eth/pq-stark-prover/blob/35ee0d9f0e6234b46837c1adef1130d34a2c48f3/quorum/examples/DirectLeanSphincsQuorumErc8569Verifier.sol
[direct-parity]: https://github.com/glaux-eth/pq-stark-prover/blob/35ee0d9f0e6234b46837c1adef1130d34a2c48f3/quorum/examples/direct-leansphincs/DirectLeanSphincsQuorum.t.sol#L322-L363
[quorum-bridge]: https://github.com/glaux-eth/pq-stark-prover/blob/35ee0d9f0e6234b46837c1adef1130d34a2c48f3/quorum/docs/leansphincs-stark-quorum.md
[l2-doc]: https://github.com/glaux-eth/pq-stark-prover/blob/35ee0d9f0e6234b46837c1adef1130d34a2c48f3/quorum/docs/leansphincs-stark-l2.md
[l2-measurements]: https://github.com/glaux-eth/pq-stark-prover/blob/35ee0d9f0e6234b46837c1adef1130d34a2c48f3/quorum/docs/leansphincs-stark-l2.md#prague-and-osaka
[l2-verifier]: https://github.com/glaux-eth/pq-stark-prover/blob/35ee0d9f0e6234b46837c1adef1130d34a2c48f3/quorum/examples/leansphincs-stark-l2/LeanSphincsL2Verifier.sol
[l2-adapter]: https://github.com/glaux-eth/pq-stark-prover/blob/35ee0d9f0e6234b46837c1adef1130d34a2c48f3/quorum/examples/leansphincs-stark-l2/LeanSphincsStarkErc8569Adapter.sol
[pr-57]: https://github.com/glaux-eth/pq-stark-prover/pull/57
[pr-62]: https://github.com/glaux-eth/pq-stark-prover/pull/62
[pr-87]: https://github.com/glaux-eth/pq-stark-prover/pull/87

## Parameters

| Parameter | Value |
| --- | --- |
| Hash output `n` | 20 bytes |
| Total hypertree height `h` | 30 |
| Hypertree layers `d` | 3, with heights 5, 5 and 20 from bottom to top |
| FORS trees `k` | 17 |
| FORS tree height `a` | 10 |
| Winternitz parameter `w` | 16 |
| WOTS+C chains per layer | 40, with a required digit sum of 375 |
| Signature | 6,772 B |
| Public key | 40 B |

Each tweakable hash is `Keccak-256(P || ADRSc || data)` truncated to 20 bytes, with a 22-byte compressed address.
WOTS+C replaces the WOTS+ checksum chains with a 4-byte counter and a fixed digit sum.

### Signature layout

| Offset | Size | Content |
| --- | --- | --- |
| 0 | 20 B | Randomizer `R` |
| 20 | 3,740 B | 17 FORS openings: secret and 10 siblings each |
| 3,760 | 904 B | Layer 0: counter (4 B), 40 chain values, 5 siblings |
| 4,664 | 904 B | Layer 1: counter (4 B), 40 chain values, 5 siblings |
| 5,568 | 1,204 B | Layer 2: counter (4 B), 40 chain values, 20 siblings |

## Gas and size

| Measurement | Prague | Osaka |
| --- | --- | --- |
| `verify` execution gas, valid signature | 93,140 | 93,140 |
| Runtime size (EIP-170 limit: 24,576 B) | 5,692 B | 5,692 B |

Build settings: `solc 0.8.28`, `via_ir = false`, optimizer with 10,000 runs, `bytecode_hash = "none"`, no CBOR
metadata. A transaction also pays for its calldata and base cost.

`solc 0.8.28` has no Osaka target, so Foundry compiles both configurations for Prague. The Osaka configuration runs the
tests under Osaka execution rules.

## Reproduce

You need Foundry 1.7.1 and Python 3.9 or later.

```sh
forge fmt --check
python3 scripts/generate_wots.py --check
forge test --isolate
FOUNDRY_CONFIG=foundry.osaka.toml forge test --isolate
sh scripts/check-runtime.sh
```

Print the gas and size figures:

```sh
forge test --isolate --match-contract LeanSphincs160RuntimeTest -vv
FOUNDRY_CONFIG=foundry.osaka.toml forge test --isolate --match-contract LeanSphincs160RuntimeTest -vv
```

`scripts/generate_wots.py` generates the unrolled WOTS+C blocks in the verifier. `scripts/check-runtime.sh` builds both
configurations and checks that the runtimes match, fit within the EIP-170 limit and contain no storage, call, creation
or `CLZ` opcodes.

## Tests

- The upstream known-answer vector in `test/fixtures/upstream_leansphincs_kat.json`
- Differential and fuzz tests against `LeanSphincs160Legacy`, a separate, simpler implementation
- WOTS+C chains and digit sums against a plain Solidity model
- Wrong keys, digests and lengths, trailing bytes, and bit flips in every section of the signature
- Runtime size, opcodes and an upper bound on gas

`LeanSphincsTestSigner` exists only for these tests. Its keys are insecure by design.

## Specification

The verifier follows `evm/sphincs.py` in [`ethereum/lean-sphincs`](https://github.com/ethereum/lean-sphincs) at commit
`b8baf1b`, for the 40-byte message described above. See [NOTICE](NOTICE) for credits.

## Security

Report vulnerabilities privately, as described in [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)

---

Author: Samuele Martinalli (@bernalli)

AI tools assisted with implementation and review.
