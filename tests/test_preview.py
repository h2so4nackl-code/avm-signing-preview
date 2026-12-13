import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from preview import PROFILE, RECEIVE, SEND, Invalid, Unknown, decode_body, decode_draft

ROOT = Path(__file__).resolve().parents[1]
F = ROOT / "fixtures"
RAW = (F / "send.bin").read_bytes()
DRAFT = (F / "send.json").read_bytes()


def mutate(offset, data):
    return RAW[:offset] + data + RAW[offset + len(data):]


def draft(**fields):
    obj = json.loads(DRAFT)
    obj.update(fields)
    return json.dumps(obj).encode()


class Preview(unittest.TestCase):
    def cli(self, *args):
        p = subprocess.run([sys.executable, str(ROOT / "preview.py"), *map(str, args)],
                           check=False, cwd=ROOT, capture_output=True, text=True)
        return p.returncode, json.loads(p.stdout)

    def expectation(self):
        return json.loads((F / "send-expected.json").read_bytes())

    def check(self, expected, raw=DRAFT):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            a,b = root/"draft.json",root/"expect.json"
            a.write_bytes(raw)
            b.write_bytes(expected if isinstance(expected,bytes) else json.dumps(expected).encode())
            return self.cli("check",a,"--expect",b)

    def test_intent_match_normalizes_full_address_and_ecc_order(self):
        expected = self.expectation()
        expected["forward"]["currencies"].reverse()
        expected["forward"]["destination"] = expected["forward"]["destination"].upper()
        n,r = self.check(expected)
        self.assertEqual((n,r["status"]),(0,"INTENT_FIELDS_MATCH"))
        self.assertEqual(r["comparison"]["differences"],[])
        self.assertEqual(r["provenance"],"NOT_AUTHENTICATED")
        self.assertFalse(r["comparison"]["expected_file_provenance_verified"])

    def test_intent_mismatch_exposes_route_and_currency_differences(self):
        expected = self.expectation()
        account = expected["forward"]["destination"].split(":")[1]
        expected["forward"]["destination"] = "33"*32 + ":" + account
        expected["forward"]["currencies"] = [{"ecc_id":1,"base_units":"999"},
                                              {"ecc_id":3,"base_units":"1"}]
        expected["forward"]["request_callback"] = False
        expected["outer_reserve"] = "9001"
        n,r = self.check(expected)
        self.assertEqual((n,r["status"]),(1,"INTENT_MISMATCH"))
        self.assertEqual([x["field"] for x in r["comparison"]["differences"]],
            ["outer_reserve","forward.destination","forward.request_callback",
             "forward.currencies.1","forward.currencies.2","forward.currencies.3"])

    def test_opaque_digest_can_match_without_becoming_a_decoded_preview(self):
        expected = self.expectation()
        body = RAW[4:]+b"opaque"
        raw = draft(body_hex=(len(body).to_bytes(4,"little")+body).hex())
        expected["forward"]["payload_sha256"] = hashlib.sha256(b"opaque").hexdigest()
        n,r = self.check(expected,raw)
        self.assertEqual((n,r["status"]),(2,"INTENT_FIELDS_MATCH_PARTIAL_PREVIEW"))
        self.assertEqual(r["comparison"]["differences"],[])
        self.assertFalse(r["forward"]["payload"]["decoded"])

    def test_receive_expectation_requires_no_forward_body(self):
        expected = self.expectation()
        expected.update(method_id=RECEIVE,forward=None)
        n,r = self.check(expected,draft(method_id=RECEIVE,body_hex=""))
        self.assertEqual((n,r["status"]),(0,"INTENT_FIELDS_MATCH"))
        n,r = self.check(expected)
        self.assertEqual((n,r["status"]),(1,"INTENT_MISMATCH"))
        self.assertIn("forward.present",[x["field"] for x in r["comparison"]["differences"]])

    def test_intent_rejects_duplicate_and_invalid_values(self):
        n,r = self.check(b'{"schema":"x","schema":"y"}')
        self.assertEqual((n,r["status"]),(2,"INVALID_INPUT"))
        expected = self.expectation()
        expected["forward"]["currencies"].append(expected["forward"]["currencies"][0])
        n,r = self.check(expected)
        self.assertEqual((n,r["status"]),(2,"INVALID_INPUT"))
        self.assertIn("duplicate expected ECC ID",r["reason"])
        expected = self.expectation()
        expected["nonce"] = str(1 << 64)
        self.assertEqual(self.check(expected)[0],2)

    def test_same_file_and_unexpected_schema_not_accepted(self):
        n,r = self.cli("check",F/"send.json","--expect",F/"send.json")
        self.assertEqual((n,r["status"]),(2,"INVALID_INPUT"))
        self.assertIn("separate files",r["reason"])
        expected = self.expectation()
        expected["profile"] = "different-profile"
        n,r = self.check(expected)
        self.assertEqual((n,r["status"]),(2,"INCONCLUSIVE"))

    def test_external_and_forwarded_targets_never_conflated(self):
        r = decode_draft(DRAFT)
        self.assertEqual(r["draft_header"]["wallet_destination"], "11" * 32 + ":" + "12" * 32)
        self.assertEqual(r["forward"]["destination"], "31" * 32 + ":" + "32" * 32)

    def test_transfer_value_and_separate_reserves(self):
        r = decode_draft(DRAFT)
        self.assertEqual(r["draft_header"]["execution_reserve_shell_base_units"], "9000")
        self.assertEqual(r["forward"]["execution_reserve_shell_base_units"], "1000")
        self.assertEqual(r["forward"]["currencies"], [
            dict(ecc_id=1, symbol="NACKL", base_units="10000000"),
            dict(ecc_id=2, symbol="SHELL", base_units="1234567"),
        ])

    def test_callback_and_forwarded_method_id(self):
        r = decode_draft(DRAFT)["forward"]
        self.assertTrue(r["request_callback"])
        self.assertEqual(r["method_id"], RECEIVE)
        self.assertIsNone(r["method_name"])

    def test_opaque_abi_and_uint128_max_preserved(self):
        r = decode_draft((F / "opaque.json").read_bytes())
        self.assertEqual(r["status"], "PARTIAL_DRAFT")
        self.assertFalse(r["forward"]["payload"]["decoded"])
        self.assertEqual(r["forward"]["payload"]["bytes"], 3)
        self.assertFalse(r["forward"]["request_callback"])
        self.assertEqual(r["forward"]["currencies"][1]["base_units"], str((1 << 128) - 1))
        self.assertIsNone(r["forward"]["currencies"][0]["symbol"])

    def test_payload_alone_is_partial_without_unknown_currency(self):
        r = RAW + b"\x00"
        r = (len(r) - 4).to_bytes(4, "little") + r[4:]
        self.assertEqual(decode_body(SEND, r, "22"*32)["status"], "PARTIAL_BODY")

    def test_unknown_ecc_alone_is_partial_without_opaque_payload(self):
        r = decode_body(SEND, RAW)
        self.assertEqual(r["status"], "PARTIAL_BODY")
        self.assertIsNone(r["forward"]["currencies"][0]["symbol"])
        self.assertTrue(r["forward"]["payload"]["decoded"])

    def test_no_invented_currency_or_header_for_raw_input(self):
        n, r = self.cli("body", "--profile", PROFILE, "--method-id", SEND, F / "send.bin")
        self.assertEqual(n, 2)
        self.assertIsNone(r["draft_header"])
        self.assertIsNone(r["forward"]["currencies"][0]["symbol"])

    def test_changing_network_updates_label_but_not_payload(self):
        r = decode_draft(draft(network_id="23" * 32))
        self.assertIsNone(r["draft_header"]["network_label_if_claim_is_correct"])
        self.assertIsNone(r["forward"]["currencies"][0]["symbol"])
        self.assertEqual(r["body"], decode_draft(DRAFT)["body"])

    def test_receive_has_no_embedded_amount_or_address(self):
        n, r = self.cli("body", "--profile", PROFILE, "--method-id", RECEIVE, F / "receive.bin")
        self.assertEqual(n, 0)
        self.assertEqual(r["method"], "wallet.receive")
        self.assertIsNone(r["forward"])
        self.assertIsNone(r["draft_header"])

    def test_receive_nonempty_is_inconclusive(self):
        with self.assertRaises(Unknown):
            decode_body(RECEIVE, b"\x00")

    def test_unknown_methods_do_not_guess_destination(self):
        for method in ["0x1000000000000000", "0xaa8911785e57cf0d", "0x9bb7baa36154de27"]:
            n, r = self.cli("body", "--profile", PROFILE, "--method-id", method, F / "send.bin")
            self.assertEqual(n, 2)
            self.assertEqual(r["status"], "INCONCLUSIVE")
            self.assertNotIn("forward", r)

    def test_every_truncation_rejected(self):
        for n in range(len(RAW)):
            with self.subTest(n=n), self.assertRaises(Invalid):
                decode_body(SEND, RAW[:n])

    def test_malformed_nested_body_no_inferred_transfer(self):
        for raw in [RAW + b"\x00", mutate(92, b"\x02"), mutate(93, b"\x03"),
                    mutate(114, (1).to_bytes(4,"little")), mutate(94, (3).to_bytes(4,"little")),
                    mutate(4, bytes(64))]:
            with self.subTest(case=raw[:10].hex()), self.assertRaises(Invalid):
                decode_body(SEND, raw)

    def test_empty_currency_list_means_no_forwarded_value(self):
        body = (90).to_bytes(4, "little") + RAW[4:93] + b"\x00"
        self.assertEqual(decode_body(SEND, body)["forward"]["currencies"], [])

    def test_zero_entry_visible_but_no_admission_claim(self):
        r = decode_body(SEND, mutate(98, bytes(16)), "22"*32)
        self.assertEqual(r["forward"]["currencies"][0]["base_units"], "0")
        self.assertTrue(any("zero-value" in x for x in r["notes"]))

    def test_provenance_never_authenticated(self):
        n, r = self.cli("draft", F / "send.json")
        self.assertEqual(n, 0)
        self.assertEqual(r["status"], "DECODED_DRAFT")
        self.assertEqual(r["provenance"], "NOT_AUTHENTICATED")
        self.assertFalse(r["outer_message_verified"])
        self.assertFalse(r["draft_header"]["body_binding_to_signer"])

    def test_modified_header_not_tied_to_body(self):
        a = decode_draft(DRAFT)
        b = decode_draft(draft(wallet_address="43"*32 + ":" + "44"*32))
        self.assertEqual(a["body"], b["body"])
        self.assertNotEqual(a["draft_header"]["source_file_sha256_not_signing_digest"],
                            b["draft_header"]["source_file_sha256_not_signing_digest"])

    def test_bad_address_delimiters_and_zero_rejected(self):
        for a in ["01"*32+"::"+"02"*32, "0:"+"11"*32, "00"*32+":"+"00"*32, "x"]:
            with self.subTest(a=a), self.assertRaises(Invalid):
                decode_draft(draft(wallet_address=a))

    def test_invalid_uint_and_time_values(self):
        for fields in [dict(nonce=str(1<<64)), dict(nonce=1), dict(nonce="01"), dict(nonce="-1"),
                       dict(outer_fuel_fee_shells=str(1<<128)), dict(created_at=str(1<<32)),
                       dict(expire_at="1"), dict(created_at="1e3")]:
            with self.subTest(fields=fields), self.assertRaises(Invalid):
                decode_draft(draft(**fields))

    def test_header_and_output_bounds(self):
        for fields in [dict(network_id="0"*64), dict(network_id="0x"+"22"*32),
                       dict(body_hex="a"), dict(body_hex="ab cd"), dict(body_hex="fe"*65537),
                       dict(method_id="wallet.send"), dict(signature="not accepted")]:
            with self.subTest(field=next(iter(fields))), self.assertRaises(Invalid):
                decode_draft(draft(**fields))

    def test_duplicate_fields_rejected_without_reporting_values(self):
        with self.assertRaisesRegex(Invalid, "^duplicate JSON field$"):
            decode_draft(b'{"nonce":"1",' + DRAFT.lstrip()[1:])

    def test_unknown_profile_is_not_autodetected(self):
        for fields in [dict(profile="latest"), dict(schema="future/v2")]:
            with self.assertRaises(Unknown):
                decode_draft(draft(**fields))

    def test_unsigned_draft_cli_refuses_binary_or_unreadable_inputs(self):
        for filename in [F / "send.bin", F, F / "missing"]:
            n, r = self.cli("draft", filename)
            self.assertEqual(n, 2)
            self.assertNotIn("forward", r)

    def test_over_limit_file_fails_without_path_or_hex_output(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "secret-path-name.bin"
            f.write_bytes(b"\x00" * 65537)
            n, r = self.cli("body", "--profile", PROFILE, "--method-id", SEND, f)
        self.assertEqual(n, 2)
        self.assertEqual(r["status"], "INVALID_INPUT")
        self.assertNotIn("secret-path-name", json.dumps(r))

    def test_partial_cli_has_nonzero_status_and_no_signing_digest(self):
        n, r = self.cli("draft", F / "opaque.json")
        self.assertEqual((n, r["status"]), (2, "PARTIAL_DRAFT"))
        self.assertNotIn("signing_digest", r)
        self.assertIn("Not a signed message", r["notice"])
