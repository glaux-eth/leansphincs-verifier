# leanSPHINCS-160 verifier

Prototype wallet or quorum approvals on Ethereum using the EVM's built-in Keccak-256. The standalone Solidity verifier
used 93,140 execution gas for the measured `leanSPHINCS-160` fixture. Each signature is 6,772 bytes, and transaction and
calldata charges are additional.

`LeanSphincs160Verifier` implements the stateless hash-based `leanSPHINCS-160` scheme in Solidity and Yul with no
dependencies. The contract holds no storage, makes no external calls, has no owner or upgrade path, and produces the
same runtime bytecode from the Prague and Osaka configurations.

> [!WARNING]
> **Unaudited. Testnets and local tests only. Not a NIST FIPS 205 parameter set.**
>
> For a FIPS 205 parameter set, see [`glaux-eth/slh-dsa-verifier`](https://github.com/glaux-eth/slh-dsa-verifier),
> which implements `SLH-DSA-SHA2-128s`. The two schemes use different hash functions, parameters, keys and
> signature formats.

## Quickstart

```sh
forge install glaux-eth/leansphincs-verifier@v0.1.0
```

Add this line to `remappings.txt`:

```text
leansphincs-verifier/=lib/leansphincs-verifier/src/
```

Deploy `LeanSphincs160Verifier` on a test chain, pass its address to `Example`, and follow the
[Signed message](#signed-message) section when preparing the signature:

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

Invalid signatures and incorrect key or signature lengths return `false`. Malformed ABI encoding reverts.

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

[`glaux-eth/pq-stark-prover` (`v1.2.0`)][prover-snapshot] provides three quorum integrations, each with its own roster
commitment and policy format.

- [**Direct ERC-8569 verification**][direct-quorum]: `DirectLeanSphincsQuorumErc8569Verifier` calls
  `LeanSphincs160Verifier` for 1–12 approvals over `"CALSHR01" || actionDigest` against a 128-leaf Keccak-256 roster,
  with upstream parity tests pinned to the [`v0.1.0` verifier runtime][direct-parity].
- [**Native L0 → L1a bridge**][quorum-bridge]: The Rust `lean-sphincs-quorum` bridge (`SCHEME_ID = 0x02`) checks
  membership and thresholds against a weighted Poseidon2 roster in Rust, verifies raw signatures or L0 proofs, and
  binds ordered key-message pairs into L1a public inputs.
- [**Unanimous proof verification**][l2-doc]: [`LeanSphincsL2Verifier`][l2-verifier] and
  [`LeanSphincsStarkErc8569Adapter`][l2-adapter] verify a recursive STARK proof that every key in a Keccak-committed
  roster signed the same 40-byte message under an independently supplied roster root, action digest, and policy.

The measured 16-slot proof uses 138,483 bytes before ABI framing and exceeds Geth's default 128 KiB transaction-pool
limit. Full gas, calldata, and runtime tables originally measured at `v0.9.0` are documented in the
[`v1.2.0` Prague and Osaka measurements][l2-measurements].

[prover-snapshot]: https://github.com/glaux-eth/pq-stark-prover/blob/v1.2.0/README.md#six-scheme-comparison-v120
[direct-quorum]: https://github.com/glaux-eth/pq-stark-prover/blob/v1.2.0/quorum/examples/DirectLeanSphincsQuorumErc8569Verifier.sol
[direct-parity]: https://github.com/glaux-eth/pq-stark-prover/blob/v1.2.0/quorum/examples/direct-leansphincs/DirectLeanSphincsQuorum.t.sol#L322-L363
[quorum-bridge]: https://github.com/glaux-eth/pq-stark-prover/blob/v1.2.0/quorum/docs/leansphincs-stark-quorum.md
[l2-doc]: https://github.com/glaux-eth/pq-stark-prover/blob/v1.2.0/quorum/docs/leansphincs-stark-l2.md
[l2-measurements]: https://github.com/glaux-eth/pq-stark-prover/blob/v1.2.0/quorum/docs/leansphincs-stark-l2.md#prague-and-osaka
[l2-verifier]: https://github.com/glaux-eth/pq-stark-prover/blob/v1.2.0/quorum/examples/leansphincs-stark-l2/LeanSphincsL2Verifier.sol
[l2-adapter]: https://github.com/glaux-eth/pq-stark-prover/blob/v1.2.0/quorum/examples/leansphincs-stark-l2/LeanSphincsStarkErc8569Adapter.sol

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

`foundry.toml` sets `evm_version = "prague"`, and `foundry.osaka.toml` sets `evm_version = "osaka"`. `solc 0.8.28` has
no Osaka target, so Foundry still compiles both configurations for Prague. The tests select their execution rules
separately: Osaka when `FOUNDRY_CONFIG` names `foundry.osaka.toml`, and Prague otherwise.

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

The verifier follows
[`evm/sphincs.py` in `ethereum/lean-sphincs-specs`](https://github.com/ethereum/lean-sphincs-specs/blob/b8baf1b/evm/sphincs.py)
at commit `b8baf1b`, for the 40-byte message described above. See [NOTICE](NOTICE) for credits.

## Security

Report vulnerabilities privately, as described in [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)

---

Author: Samuele Martinalli (@bernalli)

AI tools assisted with implementation and review.
