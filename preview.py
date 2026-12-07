#!/usr/bin/env python3
"""Read-only, offline preview of stock AVM SDK 0.6.8 wallet bodies."""
import argparse
import hashlib
import json
import re
import stat
import sys
from pathlib import Path

PROFILE = "avm-sdk-0.6.8-stock-wallet"
SCHEMA = "avm-signing-draft/v1"
LIMIT = 65536    # Review-tool cap, not a network limit.
JSON_LIMIT = 2 * LIMIT + 4096
SEND = "0x4378f9971132d918"
RECEIVE = "0x545c8dab459b5349"
ZERO = bytes(64)
PROVENANCE = "NOT_AUTHENTICATED"
NOTICE = "Offline decoding only. Not a signed message, a signing digest, or approval to sign."


class Invalid(ValueError):
    pass


class Unknown(Invalid):
    pass


def read_artifact(path, limit):
    p = Path(path)
    if not stat.S_ISREG(p.stat().st_mode):
        raise Invalid("input must be a regular file")
    with p.open("rb") as f:
        data = f.read(limit + 1)
    if len(data) > limit:
        raise Invalid("input exceeds preview size limit")
    return data


def pairs(items):
    result = {}
    for key, value in items:
        if key in result:
            raise Invalid("duplicate JSON field")
        result[key] = value
    return result


def no_constant(_):
    raise Invalid("nonfinite JSON value")


def exact_fields(obj, expected):
    if type(obj) is not dict or set(obj) != set(expected):
        raise Invalid("unexpected or missing fields in input schema")


def decode_hex(value, size=None, limit=LIMIT):
    if not isinstance(value, str) or len(value) % 2 or len(value) > limit * 2:
        raise Invalid("hex length outside preview format")
    if size is not None and len(value) != size * 2:
        raise Invalid("unexpected hex field size")
    if not re.fullmatch(r"[a-fA-F0-9]*", value, re.ASCII):
        raise Invalid("expected bare ASCII hex with no spaces or 0x prefix")
    return bytes.fromhex(value)


def get_address(raw):
    if len(raw) != 64 or raw == ZERO:
        raise Invalid("expected a nonzero 64-byte full AVM address")
    return raw[:32].hex() + ":" + raw[32:].hex()


def address_field(value):
    if not isinstance(value, str) or not re.fullmatch(
        r"[0-9A-Fa-f]{64}:[0-9A-Fa-f]{64}", value, re.ASCII
    ):
        raise Invalid("wallet_address must be dapp_id:account_id with 64 hex digits each")
    return get_address(decode_hex(value.replace(":", ""), 64))


def uint_string(value, width):
    if not isinstance(value, str) or not re.fullmatch(r"0|[1-9][0-9]{0,38}", value, re.ASCII):
        raise Invalid("integer must be a canonical decimal string")
    if int(value) >= (1 << width):
        raise Invalid("integer does not fit its AVM field")
    return value


def num(data, start, end):
    return int.from_bytes(data[start:end], "little")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def decode_body(method, body, network_id=None):
    if not isinstance(method, str) or not re.fullmatch(r"0x[0-9a-f]{16}", method, re.ASCII):
        raise Invalid("method_id must be canonical 0x plus 16 lowercase hex digits")
    base = {"method_id": method, "body": {"bytes": len(body), "sha256": digest(body)}}
    if method == RECEIVE:
        if body:
            raise Unknown("wallet.receive has no arguments in the pinned ABI")
        return {"status": "DECODED_BODY", **base, "method": "wallet.receive",
                "forward": None, "notes": ["No amount or currency exists in this body."]}
    if method != SEND:
        raise Unknown("method has no supported pre-signing body decoder")
    if len(body) < 94 or num(body, 0, 4) != len(body) - 4:
        raise Invalid("wallet.send ABI bytes length mismatch or truncated header")
    args = body[4:]
    callback, count = args[88:90]
    if callback not in (0, 1):
        raise Invalid("wallet.send callback flag must be 0 or 1")
    end = 90 + 20 * count
    if end > len(args):
        raise Invalid("truncated wallet.send currency entries")
    amounts = []
    previous = -1
    labels = {2: "SHELL"}     # SDK's FUEL & fees documentation.
    if network_id == "22" * 32:
        labels[1] = "NACKL"  # SDK Shellnet network and minter table.
    for offset in range(90, end, 20):
        ecc_id = num(args, offset, offset + 4)
        if ecc_id <= previous:
            raise Invalid("wallet.send currency IDs must be sorted and unique")
        amounts.append({"ecc_id": ecc_id, "symbol": labels.get(ecc_id),
                        "base_units": str(num(args, offset + 4, offset + 20))})
        previous = ecc_id
    target_method = num(args, 64, 72)
    payload = args[end:]
    notes = ["Forwarded method name is unknown without the recipient's ABI.",
             "Displayed amounts are requested values, not payment or execution results."]
    if payload:
        notes.append("Forwarded payload was not decoded. Do not equate this with a plain payment.")
    if any(entry["symbol"] is None for entry in amounts):
        notes.append("At least one currency has only a numeric ECC ID; its symbol is not verified.")
    if any(entry["base_units"] == "0" for entry in amounts):
        notes.append("A zero-value currency entry is present; node acceptance is not checked.")
    return {"status": "PARTIAL_BODY" if payload or any(
                entry["symbol"] is None for entry in amounts) else "DECODED_BODY",
            **base, "method": "wallet.send", "notes": notes,
            "forward": {"destination": get_address(args[:64]),
                        "method_id": f"0x{target_method:016x}", "method_name": None,
                        "execution_reserve_shell_base_units": str(num(args, 72, 88)),
                        "request_callback": bool(callback), "currencies": amounts,
                        "payload": {"bytes": len(payload), "sha256": digest(payload),
                                    "decoded": not bool(payload)}}}


def decode_draft(data):
    obj = json.loads(data.decode("utf-8"), object_pairs_hook=pairs, parse_constant=no_constant)
    exact_fields(obj, ["schema", "profile", "network_id", "wallet_address", "method_id",
                       "outer_fuel_fee_shells", "nonce", "created_at", "expire_at", "body_hex"])
    if obj["schema"] != SCHEMA or obj["profile"] != PROFILE:
        raise Unknown("unknown draft schema or wallet profile")
    network_id = decode_hex(obj["network_id"], 32).hex()
    if network_id == "00" * 32:
        raise Invalid("draft network_id must be nonzero")
    dest = address_field(obj["wallet_address"])
    fee = uint_string(obj["outer_fuel_fee_shells"], 128)
    nonce = uint_string(obj["nonce"], 64)
    created = uint_string(obj["created_at"], 32)
    expire = uint_string(obj["expire_at"], 32)
    if int(expire) <= int(created):
        raise Invalid("draft expiration must follow creation")
    body = decode_hex(obj["body_hex"])
    result = decode_body(obj["method_id"], body, network_id)
    result["status"] = result["status"].replace("_BODY", "_DRAFT")
    result["draft_header"] = {"network_id_claim": network_id,
                              "network_label_if_claim_is_correct": "Shellnet" if network_id == "22"*32 else None,
                              "wallet_destination": dest,
                              "execution_reserve_shell_base_units": fee,
                              "nonce": nonce, "created_at_unix_s": created,
                              "expire_at_unix_s": expire, "body_binding_to_signer": False,
                              "source_file_sha256_not_signing_digest": digest(data)}
    result["notes"].append("The whole draft header came from the input file; it is not bound to a signer.")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_subparsers(dest="mode", required=True)
    b = mode.add_parser("body", help="decode a raw ABI body; no outer message metadata")
    b.add_argument("--profile", required=True, choices=[PROFILE])
    b.add_argument("--method-id", required=True)
    b.add_argument("file")
    d = mode.add_parser("draft", help="decode the local, unsigned preview JSON format")
    d.add_argument("file")
    args = parser.parse_args()
    base = {"profile": PROFILE, "provenance": PROVENANCE, "notice": NOTICE,
            "outer_message_verified": False}
    try:
        if args.mode == "body":
            result = decode_body(args.method_id, read_artifact(args.file, LIMIT))
            result["draft_header"] = None
        else:
            result = decode_draft(read_artifact(args.file, JSON_LIMIT))
    except Unknown as exc:
        print(json.dumps({**base, "status": "INCONCLUSIVE", "reason": str(exc)}))
        return 2
    except Invalid as exc:
        print(json.dumps({**base, "status": "INVALID_INPUT", "reason": str(exc)}))
        return 2
    except (OSError, ValueError, RecursionError):
        print(json.dumps({**base, "status": "INVALID_INPUT",
                          "reason": "unreadable file or invalid JSON"}))
        return 2
    print(json.dumps({**base, **result}, indent=2))
    return 2 if result["status"].startswith("PARTIAL_") else 0


if __name__ == "__main__":
    sys.exit(main())
