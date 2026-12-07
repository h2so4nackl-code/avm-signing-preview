"""Cross-check this decoder against locally installed trusted AVM SDK 0.6.8."""
import argparse
import hashlib
import json
import random
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from preview import SEND, RECEIVE, decode_body, Invalid  # noqa: E402


def cmd(*args):
    return subprocess.run(list(map(str, args)), check=True, capture_output=True, text=True).stdout


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def gen_cases():
    raw = (ROOT / "fixtures/send.bin").read_bytes()
    opaque = (ROOT / "fixtures/opaque.bin").read_bytes()
    yield raw
    yield opaque
    for i in range(len(raw)):
        yield raw[:i]
    yield raw + b"\x00"
    for offset, val in [(92, 3), (93, 5), (94, 2), (114, 0)]:
        yield raw[:offset] + bytes([val]) + raw[offset+1:]
    rng = random.Random(6812026)
    for i in range(48):
        dst = bytes(rng.getrandbits(8) for _ in range(64))
        entries = sorted(rng.sample(range(1, 2000), i % 12))
        args = (dst + struct.pack("<Q", rng.getrandbits(64)) +
                rng.getrandbits(128).to_bytes(16, "little") + bytes((i % 2, len(entries))))
        args += b"".join(struct.pack("<I", c) + rng.getrandbits(128).to_bytes(16, "little")
                         for c in entries)
        args += bytes(rng.getrandbits(8) for _ in range(i % 17))
        yield struct.pack("<I", len(args)) + args


def run(rustc, sdk, acab):
    wallet = sdk / "examples/wallet/src/lib.rs"
    builder = sdk / "bin/avm-contract-build"
    manifest = json.loads((sdk / "BUILD-MANIFEST.json").read_text())
    if manifest.get("bundle_version") != "0.6.8":
        raise RuntimeError("expected AVM bundle version 0.6.8")

    def abi(method, fixture):
        return json.loads(cmd(builder, "abi", "--acab", acab, "--method", method,
                              "--body-file", ROOT / "fixtures" / fixture, "--json"))

    send_abi = abi("wallet.send", "send.bin")
    receive_abi = abi("wallet.receive", "receive.bin")
    opaque_abi = abi("wallet.send", "opaque.bin")
    methods = {m["name"]: m["method_id"] for m in send_abi["methods"]}
    assert methods["wallet.send"] == SEND
    assert methods["wallet.receive"] == RECEIVE
    assert send_abi["decoded_body"] == "0x" + (ROOT / "fixtures/send.bin").read_bytes()[4:].hex()
    assert opaque_abi["decoded_body"] == "0x" + (ROOT / "fixtures/opaque.bin").read_bytes()[4:].hex()
    assert receive_abi["decoded_body"] is None

    with tempfile.TemporaryDirectory() as external:
        t = Path(external)
        sdk_rlib = t / "libavm_contract_sdk.rlib"
        cmd(rustc, "--edition=2021", "--crate-name", "avm_contract_sdk",
            "--crate-type=rlib", sdk / "crates/avm-contract-sdk/src/lib.rs", "-o", sdk_rlib)
        probe_src, probe_exe = t / "probe.rs", t / "probe"
        probe_src.write_bytes(wallet.read_bytes() + b"\n" + (ROOT / "validation/probe_tail.rs").read_bytes())
        cmd(rustc, "--edition=2021", "--extern", f"avm_contract_sdk={sdk_rlib}", probe_src, "-o", probe_exe)
        cases = list(gen_cases())
        paths = []
        for i, raw in enumerate(cases):
            f = t / str(i)
            f.write_bytes(raw)
            paths.append(f)
        rows = cmd(probe_exe, *paths).splitlines()
        assert len(rows) == len(cases)
        for i, (raw, row) in enumerate(zip(cases, rows)):
            try:
                forward = decode_body(SEND, raw)["forward"]
            except Invalid:
                assert row == "REJECTED", f"case {i}: Python rejected while SDK accepted"
                continue
            actual = "|".join((forward["destination"], forward["method_id"],
                forward["execution_reserve_shell_base_units"], str(int(forward["request_callback"])),
                ",".join(f"{e['ecc_id']}:{e['base_units']}" for e in forward["currencies"]),
                raw[len(raw) - forward["payload"]["bytes"]:].hex()))
            assert actual == row, f"case {i}: decoded fields differ"
    return {"sdk_version": manifest["bundle_version"],
            "sdk_runtime_commit": manifest["ackinacki_commit"],
            "stock_wallet_source_sha256": sha(wallet),
            "acab_file_sha256": sha(acab),
            "acab_abi_hash": send_abi["abi_hash"],
            "sdk_builder_sha256": sha(builder),
            "rustc": cmd(rustc, "--version").strip(),
            "abi_cli_examples_passed": 3, "stock_wallet_differential_cases_passed": len(cases),
            "live_network": False, "signed_anything": False, "key_files_used": False}


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--rustc", type=Path, required=True)
    p.add_argument("--sdk", type=Path, required=True)
    p.add_argument("--wallet-acab", type=Path, required=True)
    a = p.parse_args()
    print(json.dumps(run(a.rustc.resolve(), a.sdk.resolve(), a.wallet_acab.resolve()), indent=2))
