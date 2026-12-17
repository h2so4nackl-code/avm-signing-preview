# AVM Signing Preview v5.0.0

A dependency-free Python 3.10+ CLI to inspect the stock AVM SDK **0.6.8** wallet's ABI arguments **before signing**. It only opens local preview inputs. It has no signer, key-file option, RPC, or submission path.

## Run

```sh
python3 preview.py draft fixtures/send.json
python3 preview.py body --profile avm-sdk-0.6.8-stock-wallet --method-id 0x4378f9971132d918 fixtures/send.bin
python3 preview.py body --profile avm-sdk-0.6.8-stock-wallet --method-id 0x545c8dab459b5349 fixtures/receive.bin
```

- **Draft mode:** your client constructs the small, unsigned `avm-signing-draft/v1` JSON file from the exact ABI body and the proposed external call fields. It is **this tool's interchange format**, not a supported node or signer format. Use `fixtures/send.json` as the template.
- **Body mode:** provide the **binary ABI body** and explicit wallet profile and method ID. For `wallet.send`, the file starts with the SDK's four-byte little-endian length prefix. Do not feed it an RPC envelope, signed message, multisig transaction, key, credential or account state. A body alone does not contain the external wallet destination, nonce or outer reserve.

Inspect the external destination (`draft_header.wallet_destination`) separately from the forwarded AVM destination (`forward.destination`). Both preserve the full `dapp_id:account_id`. The two execution reserves are shown separately from the currency amounts. Amounts are exact decimal **strings in base units**, with no decimal conversion or fee estimate. Unmapped currencies keep their numeric ECC ID; the Shellnet NACKL label is conditional on the supplied network ID. No guess is made for ECC 0 or 3. The forwarded method ID is visible, but its name and arguments are not inferred from the wallet ABI.

## Reading the result

- `DECODED_BODY` / `DECODED_DRAFT`: this decoder recognized the supported wallet operation's arguments; the result is **not** a payment, authenticity, or safety verdict.
- `PARTIAL_BODY` / `PARTIAL_DRAFT`: there is an opaque forward payload and/or an unmapped currency. A byte count and SHA-256 identify the opaque payload without displaying its bytes.
- `INCONCLUSIVE`: no supported schema or method decoder; no destination or amounts are guessed. Key rotation, callbacks, deploy, Batch/TVM and other contracts are out of scope.
- `INVALID_INPUT`: malformed input (e.g. length, flag, duplicate keys or unsorted/duplicate currency IDs). Review-tool input cap: 64 KiB for the ABI body, not a network limit.

Only the decoded statuses return exit 0. **Every printed result is marked `NOT_AUTHENTICATED`.** There is no authenticated link to what a signer actually signs, no check of deployed contract code, chain, balances, nonce freshness, expiration against wall-clock time, signature, delivery or execution. A successful parse does not establish that the node accepts the call. File and payload SHA-256 values are comparison aids, **not signing digests**. A malicious or buggy client can show one draft and submit different bytes. This CLI is not a wallet confirmation screen or an approval gate.

## Compare a draft with independently prepared intent

```sh
python3 preview.py check fixtures/send.json --expect fixtures/send-expected.json
python3 preview.py --version
```

Use the example expectation as a schema template; fill it from your own
trusted record, not from the untrusted draft being checked. The comparison
requires the full claimed network ID, outer wallet address and reserve,
method ID, nonce and times. For `wallet.send`, it additionally checks the full
recipient address, forwarded method/reserve, callback, exact currency set
and amounts by numeric ECC ID, and the SHA-256 of the forward payload. A
`wallet.receive` expectation has `"forward": null`. Use the SHA-256 of
empty bytes when no forward payload is expected. All reserves and amounts
use decimal strings of base units. This is a fixed local interchange format,
not an SDK or signer format.

- `INTENT_FIELDS_MATCH` (0): declared fields match the draft.
- `INTENT_MISMATCH` (1): at least one field changed, was added, or was removed.
- `INTENT_FIELDS_MATCH_PARTIAL_PREVIEW` (2): fields agree, but a payload or
  unmapped ECC remains opaque. Bad input and unsupported methods also exit 2.

Even a match cannot establish who supplied either file, recipient contract
behavior, what bytes a signer sees, or approval to sign. A matching payload
digest does not decode that payload. Treat both files and JSON output as
local transaction details; no private key or signature belongs in them.

## Verify

```sh
python3 -m unittest discover -s tests -v
python3 validation/check_sdk.py --rustc /path/to/rustc --sdk /path/to/avm-sdk-linux-x86_64 --wallet-acab /path/to/stock-wallet/contract.acab
```

The optional SDK check needs a trusted, already installed SDK 0.6.8 bundle, a matching stock-wallet ACAB, and compatible Rust. It checks three fixtures against the official ABI CLI and compares 189 derived cases against the stock Rust wallet's actual `length_prefixed` and `send_intent` functions. It compiles the stock source in a temporary directory, does not execute calls on a node, and does not sign. See [the recorded result](validation/result.json). No SDK binaries or external credentials are in this archive.

Pinned SDK 0.6.8 sources: [wallet implementation](https://github.com/gosh-sh/avm-sdk/blob/072352bac1c682505625d60ed6b92ce6618db63c/examples/wallet/src/lib.rs), [wallet ABI](https://github.com/gosh-sh/avm-sdk/blob/072352bac1c682505625d60ed6b92ce6618db63c/examples/wallet/avm-contract.toml), [network and ECC](https://github.com/gosh-sh/avm-sdk/blob/072352bac1c682505625d60ed6b92ce6618db63c/docs/network.md), [FUEL and fees](https://github.com/gosh-sh/avm-sdk/blob/072352bac1c682505625d60ed6b92ce6618db63c/docs/fuel-and-fees.md).

## Review a queue of drafts (v3.0.0)

    python3 preview.py check-batch fixtures/review-queue.json

The v1 queue manifest holds 1–32 pairs. Give each pair a unique ASCII
`name`, a `draft` and an independently prepared `expect` filename. Paths
must be relative to and remain inside the manifest directory. Draft and
expectation must be distinct files. The batch prints statuses and changed
field names, not the compared values; use the existing single-pair command
for full details. Nothing is signed, sent or authenticated.

A complete match exits 0; a field mismatch exits 1; an unreadable,
unsupported or partial pair exits 2 even if another pair mismatches.
A bad pair does not hide the other results. The bundled fixture is synthetic.


### Optional verification setting (v5.0.0)

Pass `--at-unix <UTC Unix second>` to `check` or `check-batch` to compare the unsigned draft’s claimed window against an explicit reference: creation is inclusive and expiration exclusive. Expired and premature drafts fail an otherwise matching check. This does not verify time on chain, a signature, or execution.
