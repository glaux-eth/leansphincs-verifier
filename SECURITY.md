# Security policy

**This code is unaudited. Use it on testnets and in local tests only. Do not use it to protect real funds.**

`leanSPHINCS-160` is not a NIST FIPS 205 parameter set.

## Report a vulnerability

Do not open a public issue. Use one of these private channels:

- [GitHub Security Advisories](https://github.com/glaux-eth/leansphincs-verifier/security/advisories/new)
- Email: `glaux-eth@protonmail.com`

Include the affected commit, the impact and the steps to reproduce the problem. A failing Foundry test is the most
useful form.

## Scope

Examples of issues to report:

- An invalid signature that `LeanSphincs160Verifier` accepts
- A valid signature that it rejects
- A difference from the upstream specification at the pinned commit
- A revert or excessive gas use on well-formed calldata

`LeanSphincsTestSigner` is insecure by design and is out of scope as a signer. Report weaknesses in the leanSPHINCS
scheme itself to its upstream project.

## Supported versions

Only the latest release receives fixes.
