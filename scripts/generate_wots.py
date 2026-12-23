#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Reproduce the two unrolled WOTS+C blocks. Pass --check to verify without writing."""
import argparse
from pathlib import Path

SOURCE = Path(__file__).resolve().parent.parent / "src" / "LeanSphincs160Verifier.sol"


def dispatch():
    yield "        unchecked {"
    for i in range(40):
        # Shift the high nibble of digit i directly into bits 5..8 (a 32-byte table stride).
        yield f'''            assembly ("memory-safe") {{
                mstore8(chainIndex, {i})
                mstore(value, calldataload(add(proof.offset, {4 + 20*i})))
                run := mload(add(table, and(shr({252 - 4*i - 5}, digits), 480)))
            }}
            run(buf, pos, value, pk + {42 + 20*i});'''
    yield "        }"


def chains():
    for digit in range(15):
        value = "uint256 value" if digit < 14 else "uint256"
        yield f"    function chain{digit}(uint256 buf, uint256 pos, {value}, uint256 dst) private pure {{"
        yield '        assembly ("memory-safe") {'
        for step in range(digit, 15):
            target = "dst" if step == 14 else "value"
            yield f"            mstore8(pos, {step}) mstore({target}, keccak256(buf, 62))"
        yield "        }\n    }\n"
    yield '''    function chain15(uint256, uint256, uint256 value, uint256 dst) private pure {
        assembly ("memory-safe") { mstore(dst, mload(value)) }
    }'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    original = source = SOURCE.read_text()
    for block, indent in [(dispatch, 8), (chains, 4)]:
        start = source.index("\n", source.index(f"// BEGIN generated {block.__name__}")) + 1
        end = source.index(" " * indent + f"// END generated {block.__name__}", start)
        source = source[:start] + "\n".join(block()) + "\n" + source[end:]
    if source != original:
        if args.check:
            raise SystemExit("Unrolled WOTS+C code differs. Run python3 scripts/generate_wots.py")
        SOURCE.write_text(source)


if __name__ == "__main__":
    main()
