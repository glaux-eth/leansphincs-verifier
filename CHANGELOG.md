# Changelog

## [0.1.0] - 2026-12-23

Initial release. Unaudited, for testnets and local tests only.

### Added

- `LeanSphincs160Verifier`, a stateless `leanSPHINCS-160` verifier in Solidity and Yul, and its interface
  `ILeanSphincsVerifier`. The signed message is `"CALSHR01" || digest`.
- Tests: upstream known-answer vector, differential fuzzing against a separate implementation, tampered inputs, runtime
  size and opcodes, and a gas bound.
- `scripts/generate_wots.py`, which generates and checks the unrolled WOTS+C code.
- `scripts/check-runtime.sh`, which compares the Prague and Osaka builds and checks the runtime bytecode.
- Continuous integration for formatting, generated code, tests on both configurations and runtime checks.
