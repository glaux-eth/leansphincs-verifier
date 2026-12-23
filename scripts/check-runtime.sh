#!/bin/sh
# Build with the Prague and Osaka configurations, then check the runtime bytecode of the verifier:
# identical in both builds, within the EIP-170 limit, and free of storage, call and creation opcodes.
set -eu
cd "$(dirname "$0")/.."

FOUNDRY_PROFILE=default FOUNDRY_CONFIG=foundry.toml forge build --force
FOUNDRY_PROFILE=default FOUNDRY_CONFIG=foundry.osaka.toml forge build --force

python3 - <<'PY'
import hashlib
import json
from pathlib import Path

NAME = 'LeanSphincs160Verifier'
EIP170_LIMIT = 24576
FORBIDDEN = {
    0x1e: 'CLZ', 0x54: 'SLOAD', 0x55: 'SSTORE', 0x5a: 'GAS', 0x5c: 'TLOAD', 0x5d: 'TSTORE',
    0xf0: 'CREATE', 0xf1: 'CALL', 0xf2: 'CALLCODE', 0xf4: 'DELEGATECALL', 0xf5: 'CREATE2',
    0xfa: 'STATICCALL', 0xff: 'SELFDESTRUCT',
}

reference = None
for fork, out in (('prague', 'out'), ('osaka', 'out-osaka')):
    data = json.loads(Path(f'{out}/{NAME}.sol/{NAME}.json').read_text())
    meta = data['metadata']
    settings = meta['settings']
    if not meta['compiler']['version'].startswith('0.8.28+'):
        raise SystemExit(f'{fork}: unexpected compiler')
    if (settings['optimizer']['runs'] != 10_000 or not settings['optimizer']['enabled']
        or settings.get('viaIR', False) or settings['metadata']['bytecodeHash'] != 'none'):
        raise SystemExit(f'{fork}: compiler settings changed')
    code = bytes.fromhex(data['deployedBytecode']['object'].removeprefix('0x'))
    if not 0 < len(code) <= EIP170_LIMIT:
        raise SystemExit(f'{fork}: bad runtime length {len(code)}')
    print(f'{fork}: {len(code)} B, sha256 {hashlib.sha256(code).hexdigest()}')
    if reference is not None and reference != code:
        raise SystemExit('Prague and Osaka runtimes differ')
    reference = code
    i = 0
    while i < len(code):
        op = code[i]
        if op in FORBIDDEN:
            raise SystemExit(f'{fork}: {FORBIDDEN[op]} at byte {i}')
        # Skip the immediate bytes of PUSH1 to PUSH32.
        i += 1 + (op - 0x5f if 0x60 <= op <= 0x7f else 0)
print(f'{NAME}: identical runtimes within {EIP170_LIMIT} B')
print('Zero occurrences of', ', '.join(FORBIDDEN.values()))
PY
