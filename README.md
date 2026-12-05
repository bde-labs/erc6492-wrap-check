# erc6492-wrap-check

Check ERC-6492 wrapped signatures and claimed verifier outcomes offline.

[![Checks](https://github.com/bde-labs/erc6492-wrap-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/erc6492-wrap-check/actions/workflows/checks.yml) ![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue) ![Zero Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen) ![MIT License](https://img.shields.io/badge/license-MIT-green)

## Quickstart

Run directly with `uvx` or install with `pipx` (Python 3.9+, zero dependencies):

```sh
# Run without installing on your own signature or scenario file
uvx --from git+https://github.com/bde-labs/erc6492-wrap-check erc6492-wrap-check sig 0x<hex>
uvx --from git+https://github.com/bde-labs/erc6492-wrap-check erc6492-wrap-check path scenarios.json

# Or install as a CLI command
pipx install git+https://github.com/bde-labs/erc6492-wrap-check
erc6492-wrap-check path scenarios.json

# Or clone the repository and run on a bundled sample
git clone https://github.com/bde-labs/erc6492-wrap-check.git && cd erc6492-wrap-check
python3 -B -m erc6492_wrap_check sig "$(cat samples/wrapped.hex)"
```

The bundled wrapped sample exits 0:

```
sig wrapped info: factory 0x1111111111111111111111111111111111111111, calldata 4 bytes, selector 0xdeadbeef, inner signature 65 bytes
```

An offline checker for ERC-6492 wrapped signatures. ERC-6492 lets a smart-contract wallet that is not deployed yet sign a message: the wallet wraps its ERC-1271 signature as `abi.encode(address factory, bytes factoryCalldata, bytes signature)` and appends a fixed 32-byte suffix, `0x6492` repeated sixteen times.

The tool does two things:

- `sig` reads one signature as hex and says what it is: wrapped (with the factory, the calldata selector and the inner signature length), malformed, a plain 65-byte `r,s,v` signature, or a value only an ERC-1271 call can judge.
- `path` reads a JSON list of made-up situations and checks each stated outcome against a model of the reference verifier printed in the ERC.

It reads files and standard input only. It never calls a node.

## Usage

```
python3 -B -m erc6492_wrap_check sig 0x<hex>
python3 -B -m erc6492_wrap_check sig - < signature.hex
python3 -B -m erc6492_wrap_check path scenarios.json
```

Each finding is one line: `<id> <rule> <severity>: <message>`. In `sig` mode the id is `sig`; in `path` mode it is the scenario id.

Exit codes: `0` no `error` finding, `1` at least one `error`, `2` bad usage, bad hex, an unreadable file or an invalid scenario file (nothing is printed on standard output).

## `sig` rules

| Rule | Severity | When |
|---|---|---|
| `shorter-than-suffix` | error | Fewer than 32 bytes. The reference verifier reads the last 32 bytes first and reverts. |
| `wrapper-too-short` | error | Ends in the suffix but is shorter than 128 bytes, so there is no room for the 96-byte ABI head. |
| `address-dirty` | error | The factory word has non-zero upper 12 bytes. `abi.decode` reverts. |
| `decode-out-of-range` | error | A field's offset or length points past the end of the body. |
| `non-canonical` | warning | The body decodes but is not the canonical `abi.encode` of its fields (other offsets, non-zero padding or extra bytes). Decoders accept this; the ERC says `abi.encode`. |
| `wrapped` | info | The decoded factory, calldata length and selector, and inner signature length. |
| `ecrecover-v` | warning | 65 bytes, not wrapped, last byte not 27 or 28. The reference verifier reverts for this `v` when the signer has no code. |
| `plain-65` | info | 65 bytes, not wrapped, `v` 27 or 28. |
| `opaque-1271` | info | Any other length, not wrapped. Only an ERC-1271 call can judge it. |

The suffix ends in `0x92`, which is not a valid `v`, so a plain 65-byte signature never looks wrapped. A canonical wrapped signature is at least 192 bytes; shorter wrapped values from 128 bytes up can still decode and get the `non-canonical` warning.

## `path` scenarios

The file is a JSON array of 1 to 1000 objects with exactly these keys:

| Key | Values |
|---|---|
| `id` | lowercase letters, digits and hyphens, 1 to 40 characters, unique |
| `code` | `true` if the signer address has code before the check |
| `wrapped` | `true` if the signature ends in the suffix |
| `decode` | `ok` or `fail`: whether `abi.decode` of the wrapper succeeds (used when wrapped) |
| `factory_call` | `ok` or `revert` |
| `erc1271` | 1 or 2 of `magic`, `other`, `revert`: the wallet's answer on the first attempt, then on the retry (one entry is reused) |
| `ecrecover_matches` | `true` if `ecrecover` would return the signer |
| `sig_length` | signature length in bytes, 0 to 1000000 |
| `v` | last byte of a 65-byte signature, 0 to 255 |
| `claim` | `true`, `false`, `revert:short`, `revert:decode`, `revert:DeployFailed`, `revert:ERC1271Revert`, `revert:length` or `revert:v` |

`revert:DeployFailed` stands for the ERC's `ERC6492DeployFailed` error, `revert:ERC1271Revert` for `ERC1271Revert`, `revert:length` and `revert:v` for the two `ecrecover` checks, `revert:decode` for a failing `abi.decode`, and `revert:short` for a signature shorter than 32 bytes.

The model, in the order the reference `isValidSigImpl` runs:

1. Shorter than 32 bytes: revert.
2. Wrapped: decode (a failure reverts). If the signer has no code, or this is the retry, call the factory; a revert gives `revert:DeployFailed`.
3. Wrapped or the signer has code: ask the wallet. `magic` (`0x1626ba7e`) gives `true`. Otherwise, on the first attempt for a signer that has code, retry once in "prepare" mode (which runs the factory call for a wrapped signature). After that, `other` gives `false` and `revert` gives `revert:ERC1271Revert`.
4. Not wrapped and no code: `ecrecover` needs 65 bytes and `v` 27 or 28, then compares the recovered address.

The code check is made once, before the factory call. A wallet the factory deploys during the first attempt still counts as "no code", so there is no retry.

## Limits

- The model follows the reference verifier as printed in the ERC. It was read, not compiled or run on an EVM. Production verifiers may differ in details.
- `erc1271` answers describe a wallet that exists at call time. A factory call that succeeds without leaving code, or a wallet that returns short or malformed data, makes a real verifier revert outside its `try` block; the model does not cover these cases.
- Replay protection and the choice of factory are the caller's job.
- The tool does not check that any signature is cryptographically valid. It has no Keccak-256, no `ecrecover` and no CREATE2 address recovery, and it prints the factory address without an EIP-55 checksum.
- This is not security advice.
- All sample data is invented.

## Tests

```
bash check
```

Runs the unit tests and the CLI on the files in `samples/`. Python 3.9 or newer, standard library only, offline. It writes no files.

## Sources

- ERC-6492, Signature Validation for Predeploy Contracts (CC0): https://eips.ethereum.org/EIPS/eip-6492
- ERC-1271, Standard Signature Validation Method for Contracts: https://eips.ethereum.org/EIPS/eip-1271

## Contributing

Bug reports and sanitized fixtures are welcome. Open an [issue](https://github.com/bde-labs/erc6492-wrap-check/issues) or start a [discussion](https://github.com/bde-labs/erc6492-wrap-check/discussions). Run `bash check` from the repository root to verify all tests offline.
