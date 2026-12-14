"""End-to-end tests: near-signer-host against near-signer-sim (the iOS app's signing core).

    swift build && python3 -m unittest discover -s host/python -v

Set NEAR_SIGNER_SIM to the simulator binary if it is not at .build/debug/near-signer-sim.
Fixtures come from near-api-js (see scripts/gen-fixtures.cjs).
"""

import base64
import contextlib
import hashlib
import io
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(__file__))
import near_signer_host as host  # noqa: E402

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
SIM = os.environ.get("NEAR_SIGNER_SIM", os.path.join(ROOT, ".build", "debug", "near-signer-sim"))
with open(os.path.join(os.path.dirname(__file__), "test_fixtures.json")) as handle:
    FIXTURES = json.load(handle)

ed25519_verify = host.ed25519_verify


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@contextlib.contextmanager
def simulator(*args):
    port = free_port()
    process = subprocess.Popen([SIM, "--port", str(port), *args], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    try:
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
                break
            except OSError:
                time.sleep(0.05)
        else:
            raise RuntimeError("simulator did not start")
        yield port
    finally:
        process.terminate()
        process.wait(5)
        process.stdout.close()


def run_cli(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = host.main(list(argv))
    return code, out.getvalue(), err.getvalue()


EXPECTED_KEY = host.b58decode(FIXTURES["publicKey"].split(":")[1])
# The universal account of the test phrase's ML-DSA-65 key at m/44'/397'/0'/0'/1' (NEP-649).
SIM_QUANTUM_ACCOUNT = "0u93dqa2195458tvcqrytek0769bzh748ky9ej02ctp52zm628c8wg"
# NEP-645 1.0.1's example: an ML-DSA-65 secret key (its 32-byte seed) and the handle of its key.
NEP645_SECRET_KEY = "ml-dsa-65:GdMxikMuRimoKStcDp78N8GXVK54z2HxgNhwKP6F3nMR"
NEP645_HANDLE = "ml-dsa-65-hash:9vwLPu52AWDLcuTv6NJrTudA6yAfUYQjScU5123i2pkr"
# A real ML-DSA-65 key, its handle, its universal account and a transaction it signed, made with
# near-api-js (shared with the Rust crate's tests).
with open(os.path.join(ROOT, "host", "rust", "near-signer-qr", "tests", "ml-dsa-65-vector.json")) as handle:
    ML_DSA_VECTOR = json.load(handle)
# 1952 bytes without a zero at -33: with one, a delegate action naming it would read as naming an
# ed25519 key until the signature's type settles it (see delegate_public_key).
PQ_KEY = bytes(range(1, 256)) * 7 + bytes(range(1, 168))


def with_signer_key(transaction: bytes, tag: int, key: bytes) -> bytes:
    """The borsh transaction with its signer key field (right after the signer id) swapped for `key`."""
    (length,) = struct.unpack_from("<I", transaction, 0)
    offset = 4 + length
    old_length = host.KEY_TYPES[transaction[offset]][1]
    return transaction[:offset] + bytes([tag]) + key + transaction[offset + 1 + old_length :]


@unittest.skipUnless(os.path.exists(SIM), f"build the simulator first ({SIM})")
class EndToEnd(unittest.TestCase):
    def assert_signed_transaction(self, result, fixture, name=None):
        unsigned = base64.b64decode(fixture["borsh"])
        signature = host.b58decode(result["signature"].split(":")[1])
        self.assertTrue(ed25519_verify(EXPECTED_KEY, hashlib.sha256(unsigned).digest(), signature), name)
        self.assertEqual(base64.b64decode(result["signedTransaction"]), unsigned + b"\x00" + signature, name)
        # swift-crypto on Linux (BoringSSL) signs deterministically, like tweetnacl, so the bytes
        # match near-api-js exactly. On macOS it uses CryptoKit, which randomizes ed25519 signatures.
        if sys.platform != "darwin":
            self.assertEqual(result["signedTransaction"], fixture["signed"], name)

    def test_public_key_and_version(self):
        with simulator("--auto-approve") as port:
            code, out, _ = run_cli("--tcp", f"127.0.0.1:{port}", "pubkey")
            self.assertEqual(code, 0)
            # The key, then the account it stands for: the hex implicit account of an ed25519 key.
            self.assertEqual(out.split("\n")[:2], [FIXTURES["publicKey"], EXPECTED_KEY.hex()])
            code, out, _ = run_cli("--tcp", f"127.0.0.1:{port}", "--json", "pubkey")
            self.assertEqual(
                json.loads(out),
                {
                    "publicKey": FIXTURES["publicKey"],
                    "accountId": EXPECTED_KEY.hex(),
                    "implicitAccountId": EXPECTED_KEY.hex(),
                },
            )
            code, out, _ = run_cli("--tcp", f"127.0.0.1:{port}", "version")
            self.assertEqual(out.strip(), "2.4.3")

    def test_quantum_safe_account_over_the_ledger_protocol(self):
        """--quantum asks for the ML-DSA-65 key at the same path (P1 bit 0x40), whose account is its
        universal account; a transaction, a delegate action and a message naming it are signed over
        the Ledger protocol, and the host reports the signature as not verified here."""
        with simulator("--auto-approve") as port:
            transport = host.TcpTransport("127.0.0.1", port)
            try:
                probe = host.NearSigner(transport).public_key(quantum=True)
            finally:
                transport.close()
            if len(probe) == 32:
                self.skipTest("this simulator ignores P1 bit 0x40 (it predates the NEP-649 tree)")
            tcp = ("--tcp", f"127.0.0.1:{port}")
            code, out, err = run_cli(*tcp, "--quantum", "--json", "pubkey")
            self.assertEqual(code, 0, err)
            result = json.loads(out)
            pq_key = host.b58decode(result["publicKey"].split(":")[1])
            self.assertEqual((len(pq_key), pq_key), (1952, probe))
            account = host.universal_account_id(host.key_only_state_init(host.ml_dsa_65_handle(pq_key)))
            self.assertEqual(account, SIM_QUANTUM_ACCOUNT)
            self.assertEqual(
                result, {"publicKey": host.key_string(pq_key), "accountId": account, "universalAccountId": account}
            )
            code, out, _ = run_cli(*tcp, "--quantum", "pubkey")
            self.assertEqual(out.split("\n")[:2], [result["publicKey"], account])
            # The same path without --quantum is the ed25519 key; --path picks a path in either tree.
            code, out, _ = run_cli(*tcp, "pubkey")
            self.assertEqual(out.split("\n")[:2], [FIXTURES["publicKey"], EXPECTED_KEY.hex()])
            code, out, err = run_cli(*tcp, "--quantum", "--path", "m/44'/397'/0'/0'/2'", "pubkey")
            self.assertEqual(code, 0, err)
            account_2 = out.split("\n")[0]
            self.assertTrue(account_2.startswith("ml-dsa-65:"))
            self.assertNotEqual(account_2, result["publicKey"])

            # A transaction naming the key: the transfer fixture with its signer key swapped.
            unsigned = with_signer_key(base64.b64decode(FIXTURES["transfer"]["borsh"]), 2, pq_key)
            code, out, err = run_cli(*tcp, "--quantum", "--json", "sign-tx", base64.b64encode(unsigned).decode())
            self.assertEqual(code, 0, err)
            result = json.loads(out)
            self.assertTrue(result["signature"].startswith("ml-dsa-65:"))
            signature = host.b58decode(result["signature"].split(":")[1])
            self.assertEqual(len(signature), 3309)
            self.assertEqual(base64.b64decode(result["signedTransaction"]), unsigned + b"\x02" + signature)
            self.assertEqual(result["transactionHash"], host.b58encode(hashlib.sha256(unsigned).digest()))
            self.assertFalse(result["verified"])
            self.assertEqual(result["note"], host.ML_DSA_65_NOTE)
            # Without --quantum, the key the transaction names picks the tree.
            code, out, err = run_cli(*tcp, "sign-tx", base64.b64encode(unsigned).decode())
            self.assertEqual(code, 0, err)
            self.assertIn("Signature:        ml-dsa-65:", out)
            self.assertIn(host.ML_DSA_65_NOTE, out)

            # A delegate action naming the key, and a NEP-413 message.
            delegate = base64.b64decode(FIXTURES["delegatePrefixed"])[4:]
            pq_delegate = delegate[:-33] + b"\x02" + pq_key
            code, out, err = run_cli(
                *tcp, "--quantum", "--json", "sign-delegate", base64.b64encode(pq_delegate).decode()
            )
            self.assertEqual(code, 0, err)
            result = json.loads(out)
            signature = host.b58decode(result["signature"].split(":")[1])
            self.assertEqual(len(signature), 3309)
            self.assertEqual(base64.b64decode(result["signedDelegateAction"]), pq_delegate + b"\x02" + signature)
            self.assertFalse(result["verified"])
            self.assertEqual(result["note"], host.ML_DSA_65_NOTE)
            code, out, err = run_cli(*tcp, "--quantum", "sign-message", "--message", "hi", "--recipient", "app.near")
            self.assertEqual(code, 0, err)
            result = json.loads(out)
            self.assertEqual(result["publicKey"], host.key_string(pq_key))
            self.assertEqual(len(base64.b64decode(result["signature"])), 3309)
            self.assertFalse(result["verified"])
            self.assertEqual(result["note"], host.ML_DSA_65_NOTE)

            # A transaction naming another key than the one at the path is refused by the device.
            other = with_signer_key(base64.b64decode(FIXTURES["transfer"]["borsh"]), 2, PQ_KEY)
            code, _, err = run_cli(*tcp, "--quantum", "sign-tx", base64.b64encode(other).decode())
            self.assertEqual(code, 1)
            self.assertIn("0xb00d", err)

    def test_single_ml_dsa_key_answers_only_its_own_type(self):
        """A wallet holding one ML-DSA-65 key (NEP-645's example secret key) answers the quantum-safe
        request with that key and refuses the ed25519 one (B00B)."""
        with simulator("--auto-approve", "--secret-key", NEP645_SECRET_KEY) as port:
            tcp = ("--tcp", f"127.0.0.1:{port}")
            code, out, err = run_cli(*tcp, "--quantum", "pubkey")
            if code == 0 and out.startswith("ed25519:"):
                self.skipTest("this simulator ignores P1 bit 0x40 (it predates the NEP-649 tree)")
            self.assertEqual(code, 0, err)
            key = host.b58decode(out.split("\n")[0].split(":")[1])
            self.assertEqual("ml-dsa-65-hash:" + host.b58encode(host.ml_dsa_65_handle(key)), NEP645_HANDLE)
            code, out, err = run_cli(*tcp, "pubkey")
            self.assertEqual((code, out), (1, ""))
            self.assertIn("0xb00b", err)
            self.assertIn("no key of the requested type", err)

    def test_sign_transactions_match_near_api_js(self):
        with simulator("--auto-approve") as port:
            for name in ("transfer", "functionCall", "deployContract"):
                fixture = FIXTURES[name]
                code, out, _ = run_cli("--tcp", f"127.0.0.1:{port}", "--json", "sign-tx", fixture["borsh"])
                self.assertEqual(code, 0, name)
                result = json.loads(out)
                self.assertEqual(result["transactionHash"], fixture["hash"])
                self.assert_signed_transaction(result, fixture, name)

    def test_near_cli_rs_display_output_and_json_file(self):
        fixture = FIXTURES["transfer"]
        display = (
            "\nTransaction hash to sign:\nabc.\n\nUnsigned transaction (serialized as base64):\n"
            f"{fixture['borsh']}\n\nThis base64-encoded transaction can be signed and sent later.\n"
        )
        self.assertEqual(host.extract_base64(display), fixture["borsh"])
        saved = json.dumps(
            {"Transaction hash to sign": "abc", "Unsigned transaction (serialized as base64)": fixture["borsh"]}
        )
        self.assertEqual(host.extract_base64(saved), fixture["borsh"])
        with (
            simulator("--auto-approve") as port,
            tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as handle,
        ):
            handle.write(saved)
            handle.flush()
            code, out, _ = run_cli("--tcp", f"127.0.0.1:{port}", "sign-tx", "--file", handle.name)
            self.assertEqual(code, 0)
            self.assertIn("near transaction send-signed-transaction", out)
            os.unlink(handle.name)

    def test_sign_message_and_delegate(self):
        with simulator("--auto-approve") as port:
            nonce = base64.b64encode(bytes(range(32))).decode()
            code, out, _ = run_cli(
                "--tcp",
                f"127.0.0.1:{port}",
                "sign-message",
                "--message",
                "hi",
                "--recipient",
                "app.near",
                "--nonce",
                nonce,
            )
            self.assertEqual(code, 0)
            result = json.loads(out)
            payload = host.nep413_payload("hi", "app.near", bytes(range(32)), None)
            digest = hashlib.sha256(host.NEP413_PREFIX + payload).digest()
            self.assertTrue(ed25519_verify(EXPECTED_KEY, digest, base64.b64decode(result["signature"])))

            code, out, _ = run_cli(
                "--tcp", f"127.0.0.1:{port}", "--json", "sign-delegate", FIXTURES["delegatePrefixed"]
            )
            self.assertEqual(code, 0)
            result = json.loads(out)
            prefixed = base64.b64decode(FIXTURES["delegatePrefixed"])
            signature = host.b58decode(result["signature"].split(":")[1])
            self.assertTrue(ed25519_verify(EXPECTED_KEY, hashlib.sha256(prefixed).digest(), signature))
            signed = base64.b64decode(result["signedDelegateAction"])
            self.assertEqual(signed, prefixed[4:] + b"\x00" + signature)

    def test_rejection_and_history(self):
        with tempfile.TemporaryDirectory() as directory:
            history = os.path.join(directory, "history.json")
            with simulator("--auto-reject", "--history", history) as port:
                code, _, err = run_cli("--tcp", f"127.0.0.1:{port}", "sign-tx", FIXTURES["transfer"]["borsh"])
                self.assertEqual(code, 1)
                self.assertIn("0x6985", err)
                code, _, err = run_cli(
                    "--tcp",
                    f"127.0.0.1:{port}",
                    "sign-tx",
                    base64.b64encode(b"\x01\x02 not a transaction " * 4).decode(),
                )
                self.assertEqual(code, 1)
                self.assertIn("0xb005", err)
            with open(history) as handle:
                records = json.load(handle)
            self.assertEqual([r["outcome"] for r in records], ["failed", "rejected"])
            self.assertEqual(records[1]["title"], "Send 1.5 NEAR to bob.testnet")
            listing = subprocess.run([SIM, "history", "--history", history], capture_output=True, text=True).stdout
            self.assertIn("rejected  Send 1.5 NEAR to bob.testnet", listing)

    def test_ble_packet_transport(self):
        with simulator("--auto-approve", "--ble-packets") as port:
            fixture = FIXTURES["deployContract"]
            code, out, _ = run_cli("--ble-over-tcp", f"127.0.0.1:{port}", "--json", "sign-tx", fixture["borsh"])
            self.assertEqual(code, 0)
            self.assert_signed_transaction(json.loads(out), fixture)

    def test_fast_mode_large_deploy(self):
        """A 128 KB deployment in 32 KiB extended APDUs, over TCP and over emulated BLE packets."""
        code = b"\0asm\x01\0\0\0" + bytes(range(256)) * 500
        unsigned = (
            host.borsh_string("alice.testnet")
            + b"\0"
            + EXPECTED_KEY
            + struct.pack("<Q", 7)
            + host.borsh_string("alice.testnet")
            + bytes(32)
            + struct.pack("<I", 1)
            + b"\x01"
            + struct.pack("<I", len(code))
            + code
        )
        digest = hashlib.sha256(unsigned).digest()
        for transport in ("--tcp", "--ble-over-tcp"):
            extra = ("--ble-packets",) if transport == "--ble-over-tcp" else ()
            for fast in (True, False):
                with (
                    simulator("--auto-approve", *extra) as port,
                    tempfile.NamedTemporaryFile("w", delete=False) as handle,
                ):
                    handle.write(base64.b64encode(unsigned).decode())
                    handle.flush()
                    flags = () if fast else ("--no-fast",)
                    code_, out, err = run_cli(
                        transport, f"127.0.0.1:{port}", *flags, "--json", "sign-tx", "--file", handle.name
                    )
                    os.unlink(handle.name)
                    self.assertEqual(code_, 0, err)
                    signature = host.b58decode(json.loads(out)["signature"].split(":")[1])
                    self.assertTrue(ed25519_verify(EXPECTED_KEY, digest, signature), (transport, fast))

    def test_fast_mode_uses_extended_apdus(self):
        """Counts what actually goes over the wire."""
        code = b"\0asm\x01\0\0\0" + bytes(100_000)
        unsigned = (
            host.borsh_string("alice.testnet")
            + b"\0"
            + EXPECTED_KEY
            + struct.pack("<Q", 7)
            + host.borsh_string("alice.testnet")
            + bytes(32)
            + struct.pack("<I", 1)
            + b"\x01"
            + struct.pack("<I", len(code))
            + code
        )
        for fast in (True, False):
            with simulator("--auto-approve") as port:
                transport = host.TcpTransport("127.0.0.1", port)
                sizes = []
                exchange = transport.exchange
                transport.exchange = lambda command, sizes=sizes, exchange=exchange: (
                    sizes.append(len(command)) or exchange(command)
                )
                signature = host.NearSigner(transport, fast=fast).sign_transaction(unsigned)
                transport.close()
                self.assertTrue(ed25519_verify(EXPECTED_KEY, hashlib.sha256(unsigned).digest(), signature))
                sign_sizes = sizes[1:] if fast else sizes
                if fast:
                    self.assertGreater(max(sign_sizes), 260)
                    self.assertLessEqual(len(sign_sizes), 5)
                else:
                    self.assertLessEqual(max(sign_sizes), 255 + 5)

    def test_capabilities_reported(self):
        with simulator("--auto-approve") as port:
            code, out, err = run_cli("--tcp", f"127.0.0.1:{port}", "version")
            self.assertEqual(code, 0)
            self.assertEqual(out.strip(), "2.4.3")
            self.assertIn("fast mode: chunks of up to 32768 bytes", err)


class Units(unittest.TestCase):
    def test_ble_write_plan(self):
        self.assertEqual(host.ble_write_plan(3, 500, True), [True] * 3)  # short: every packet acknowledged
        self.assertEqual(host.ble_write_plan(10, 5000, False), [True] * 10)  # a Ledger: no write-without-response
        plan = host.ble_write_plan(10, 5000, True)
        self.assertEqual(plan, [False, False, False, True, False, False, False, True, False, True])

    def test_bad_signature_is_not_printed(self):
        class Liar:
            """Answers every APDU, but returns a signature that doesn't match."""

            def exchange(self, command):
                if command[1] == host.INS_GET_CAPABILITIES:
                    return b"\x6d\x00"
                return (bytes(64) if command[2] & host.P1_LAST else b"") + b"\x90\x00"

            def close(self):
                pass

        fixture = FIXTURES["transfer"]
        original = host.open_transport
        host.open_transport = lambda args: Liar()
        try:
            code, out, err = run_cli("sign-tx", fixture["borsh"])
            delegate_code, delegate_out, delegate_err = run_cli("sign-delegate", FIXTURES["delegatePrefixed"])
        finally:
            host.open_transport = original
        self.assertEqual(code, 1)
        self.assertIn("does not verify", err)
        self.assertNotIn("Signature", out)
        self.assertEqual(delegate_code, 1)
        self.assertIn("does not verify", delegate_err)
        self.assertNotIn("Signature", delegate_out)
        self.assertEqual(
            host.delegate_public_key(base64.b64decode(FIXTURES["delegatePrefixed"])[4:]), (0, EXPECTED_KEY)
        )

    def test_keys_by_type(self):
        """Keys are told apart by their borsh tag in a transaction and by their length on their own;
        signatures by their length."""
        self.assertEqual(host.key_string(EXPECTED_KEY), FIXTURES["publicKey"])
        self.assertEqual(len(PQ_KEY), 1952)
        self.assertTrue(host.key_string(PQ_KEY).startswith("ml-dsa-65:"))
        self.assertEqual(host.b58decode(host.key_string(PQ_KEY).split(":")[1]), PQ_KEY)
        self.assertEqual((host.public_key_tag(EXPECTED_KEY), host.public_key_tag(PQ_KEY)), (0, 2))
        for bad in (bytes(33), bytes(64)):
            with self.assertRaises(ValueError):
                host.key_string(bad)
        self.assertEqual((host.signature_tag(bytes(64)), host.signature_tag(bytes(3309))), (0, 2))
        self.assertEqual(host.signature_string(bytes(64)), "ed25519:" + "1" * 64)
        self.assertEqual(host.signature_string(bytes(3309)), "ml-dsa-65:" + "1" * 3309)
        for bad in (bytes(63), bytes(65), bytes(3308)):
            with self.assertRaises(ValueError):
                host.signature_tag(bad)
        transfer = base64.b64decode(FIXTURES["transfer"]["borsh"])
        self.assertEqual(host.transaction_public_key(transfer), (0, EXPECTED_KEY))
        self.assertEqual(host.transaction_public_key(with_signer_key(transfer, 2, PQ_KEY)), (2, PQ_KEY))
        secp_key = bytes(range(1, 65))
        self.assertEqual(host.transaction_public_key(with_signer_key(transfer, 1, secp_key)), (1, secp_key))
        (length,) = struct.unpack_from("<I", transfer, 0)
        offset = 4 + length
        self.assertIsNone(host.transaction_public_key(transfer[:offset] + b"\x05" + bytes(32)))
        self.assertIsNone(host.transaction_public_key(transfer[: offset + 10]), "a truncated key")
        self.assertIsNone(host.transaction_public_key(b"\x01\x02 not a transaction " * 4))
        # near-api-js's ML-DSA-65 transaction names its key, and the signed form is the transaction,
        # the key type and the signature.
        vector_key = host.b58decode(ML_DSA_VECTOR["publicKey"].split(":")[1])
        vector_tx = base64.b64decode(ML_DSA_VECTOR["transaction"])
        self.assertEqual(host.transaction_public_key(vector_tx), (2, vector_key))
        vector_signature = base64.b64decode(ML_DSA_VECTOR["signature"])
        self.assertEqual(len(vector_signature), 3309)
        self.assertEqual(base64.b64decode(ML_DSA_VECTOR["signedTransaction"]), vector_tx + b"\x02" + vector_signature)
        self.assertEqual(host.b58encode(hashlib.sha256(vector_tx).digest()), ML_DSA_VECTOR["digest"])
        delegate = base64.b64decode(FIXTURES["delegatePrefixed"])[4:]
        self.assertEqual(host.delegate_public_key(delegate), (0, EXPECTED_KEY))
        self.assertEqual(host.delegate_public_key(delegate[:-33] + b"\x02" + PQ_KEY), (2, PQ_KEY))
        self.assertEqual(host.delegate_public_key(delegate[:-33] + b"\x01" + secp_key), (1, secp_key))
        self.assertIsNone(host.delegate_public_key(b"\x07" * 40))
        # An ML-DSA-65 key with a zero 33 bytes from its end reads as an ed25519 key on its own; the
        # type the device signed with settles it.
        zero_key = PQ_KEY[:-33] + b"\x00" + PQ_KEY[-32:]
        self.assertEqual(host.delegate_public_key(delegate[:-33] + b"\x02" + zero_key), (0, zero_key[-32:]))
        self.assertEqual(host.delegate_public_key(delegate[:-33] + b"\x02" + zero_key, 2), (2, zero_key))
        self.assertIsNone(host.delegate_public_key(delegate, 2))
        self.assertIn("secp256k1", host.unsupported_key_error(1, "transaction"))
        self.assertIn("type 7", host.unsupported_key_error(7, "transaction"))

    def test_ml_dsa_requests_go_over_the_ledger_protocol(self):
        """A request naming an ML-DSA-65 key goes to the device like any other; its 3309-byte signature
        is reported with its key type and as not verified here."""

        class Recorder:
            """Answers like a wallet whose key is `public_key` and keeps every APDU it was sent."""

            def __init__(self, public_key=EXPECTED_KEY):
                self.sent = []
                self.public_key = public_key

            def exchange(self, command):
                self.sent.append(command)
                if command[1] == host.INS_GET_CAPABILITIES:
                    return b"\x6d\x00"
                if command[1] == host.INS_GET_PUBLIC_KEY:
                    return self.public_key + b"\x90\x00"
                signature = bytes(3309 if len(self.public_key) == 1952 else 64)
                return (signature if command[2] & host.P1_LAST else b"") + b"\x90\x00"

            def close(self):
                pass

        transfer = base64.b64decode(FIXTURES["transfer"]["borsh"])
        pq_transfer = with_signer_key(transfer, 2, PQ_KEY)
        delegate = base64.b64decode(FIXTURES["delegatePrefixed"])[4:]
        zero_key = PQ_KEY[:-33] + b"\x00" + PQ_KEY[-32:]
        pq_delegate = delegate[:-33] + b"\x02" + zero_key
        original = host.open_transport
        recorder = Recorder(PQ_KEY)
        host.open_transport = lambda args: recorder
        try:
            tx_code, tx_out, tx_err = run_cli("--json", "sign-tx", base64.b64encode(pq_transfer).decode())
            # Its key has a zero 33 bytes from the end, so it reads as an ed25519 key too: --quantum.
            delegate_code, delegate_out, delegate_err = run_cli(
                "--quantum", "--json", "sign-delegate", base64.b64encode(pq_delegate).decode()
            )
            message_code, message_out, message_err = run_cli(
                "--quantum", "sign-message", "--message", "hi", "--recipient", "app"
            )
            pubkey_code, pubkey_out, _ = run_cli("--quantum", "pubkey")
            # A wallet that answers an ed25519 signature for a transaction naming an ML-DSA-65 key.
            recorder.public_key = EXPECTED_KEY
            mismatch_code, mismatch_out, mismatch_err = run_cli("sign-tx", base64.b64encode(pq_transfer).decode())
            sent_before_secp = len(recorder.sent)
            secp_code, secp_out, secp_err = run_cli(
                "sign-tx", base64.b64encode(with_signer_key(transfer, 1, bytes(64))).decode()
            )
        finally:
            host.open_transport = original
        self.assertEqual(tx_code, 0, tx_err)
        result = json.loads(tx_out)
        self.assertEqual(result["signature"], "ml-dsa-65:" + "1" * 3309)
        self.assertEqual(base64.b64decode(result["signedTransaction"]), pq_transfer + b"\x02" + bytes(3309))
        self.assertEqual((result["verified"], result["note"]), (False, host.ML_DSA_65_NOTE))
        self.assertEqual(delegate_code, 0, delegate_err)
        result = json.loads(delegate_out)
        self.assertEqual(base64.b64decode(result["signedDelegateAction"]), pq_delegate + b"\x02" + bytes(3309))
        self.assertEqual((result["verified"], result["note"]), (False, host.ML_DSA_65_NOTE))
        self.assertEqual(message_code, 0, message_err)
        result = json.loads(message_out)
        self.assertEqual(result["publicKey"], host.key_string(PQ_KEY))
        self.assertEqual((result["verified"], result["note"]), (False, host.ML_DSA_65_NOTE))
        self.assertEqual(pubkey_code, 0)
        self.assertEqual(pubkey_out.split("\n")[:2], [host.key_string(PQ_KEY), host.account_id(PQ_KEY)])
        signing = (host.INS_SIGN_TRANSACTION, host.INS_SIGN_NEP366, host.INS_SIGN_NEP413)
        self.assertEqual(sorted({c[1] for c in recorder.sent if c[1] in signing}), sorted(signing))
        # Every request named the ML-DSA-65 tree (P1 bit 0x40): the transaction and the delegate
        # action by the key they name, the message and the public key by --quantum.
        self.assertTrue(all(c[2] & host.P1_ML_DSA_65 for c in recorder.sent[:sent_before_secp] if c[1] != 0x20))
        self.assertEqual(mismatch_code, 1)
        self.assertIn("returned an ed25519 signature, but the transaction names an ml-dsa-65 key", mismatch_err)
        self.assertEqual(mismatch_out, "")
        # A secp256k1 key, which the device never holds, is refused here.
        self.assertEqual(secp_code, 1)
        self.assertIn("secp256k1", secp_err)
        self.assertEqual(secp_out, "")
        self.assertEqual(
            [c for c in recorder.sent[sent_before_secp:] if c[1] in signing], [], "nothing to sign was sent"
        )
        # The status words keep their Ledger meanings; B00E is no status word of this device.
        self.assertEqual(str(host.DeviceError(0x6A81)), "device returned 0x6a81: function not supported")
        self.assertEqual(str(host.DeviceError(0x6986)), "device returned 0x6986: command not allowed")
        self.assertIn("unknown error", str(host.DeviceError(0xB00E)))

    def test_universal_account_ids_match_nearcore(self):
        """The key handle, the key-only state init and the universal account id against nearcore's and
        near-api-js's vectors."""
        state_init = host.key_only_state_init(bytes([0x11]) * 32)
        self.assertEqual(state_init.hex(), "0000000000000100000003" + "11" * 32)
        self.assertEqual(
            host.universal_account_id(state_init), "0ux8te7g99f9kqzdtp9h4qnwt9aczpgayymmtbdc50w199rcw3at1g"
        )
        # V1 with code = CodeHash(32 × 0x22), data {"key": "value"}, no keys.
        with_code = (
            bytes([0, 1, 0])
            + bytes([0x22]) * 32
            + struct.pack("<I", 1)
            + struct.pack("<I", 3)
            + b"key"
            + struct.pack("<I", 5)
            + b"value"
            + struct.pack("<I", 0)
        )
        self.assertEqual(host.universal_account_id(with_code), "0uzvdgbyea2rd8ywx0kw3cg4vc0ez1x5fc2gyks4fdz9ae0xxvzan0")
        # near-api-js's key: its handle (what the chain lists) and its account.
        vector_key = host.b58decode(ML_DSA_VECTOR["publicKey"].split(":")[1])
        handle = host.ml_dsa_65_handle(vector_key)
        self.assertEqual(handle, hashlib.sha3_256(b"near:ml-dsa-65-pubkey-hash:v1" + vector_key).digest())
        self.assertEqual("ml-dsa-65-hash:" + host.b58encode(handle), ML_DSA_VECTOR["handle"])
        self.assertEqual(host.account_id(vector_key), ML_DSA_VECTOR["accountId"])
        self.assertEqual(host.account_id(EXPECTED_KEY), EXPECTED_KEY.hex())
        for text in (ML_DSA_VECTOR["accountId"], "0u4bfkw2qvgfzbf7zzkxykcppqymn0p2hbayjee3ygzrbhmmtyejx0"):
            self.assertTrue(host.is_universal_account_id(text), text)
        for text in (EXPECTED_KEY.hex(), "0u" + "a" * 52, "0u" + "0" * 51, "0U" + "0" * 52, "0u" + "0" * 51 + "i"):
            self.assertFalse(host.is_universal_account_id(text), text)
        self.assertEqual(host.crockford_base32(bytes(32)), "0" * 52)
        self.assertEqual(host.crockford_base32(b"\xff" * 32), "z" * 51 + "g")
        for bad in (bytes(31), bytes(1953)):
            with self.assertRaises(ValueError):
                host.ml_dsa_65_handle(bad)
        with self.assertRaises(ValueError):
            host.key_only_state_init(bytes(31))

    def test_extended_apdu_and_ledger_fallback(self):
        self.assertEqual(host.apdu(0x02, 0x80, 0x57, b"x" * 255)[:5], bytes([0x80, 0x02, 0x80, 0x57, 255]))
        self.assertEqual(host.apdu(0x02, 0x80, 0x57, b"x" * 300)[:7], bytes([0x80, 0x02, 0x80, 0x57, 0, 0x01, 0x2C]))

        class Ledger:
            """Answers like a Ledger: 6D00 for the capability command, OK otherwise."""

            def __init__(self):
                self.sent = []

            def exchange(self, command):
                self.sent.append(command)
                if command[1] == host.INS_GET_CAPABILITIES:
                    return b"\x6d\x00"
                return (bytes(64) if command[2] & host.P1_LAST else b"") + b"\x90\x00"

        ledger = Ledger()
        host.NearSigner(ledger).sign_transaction(bytes(1000))
        sign_commands = [c for c in ledger.sent if c[1] == host.INS_SIGN_TRANSACTION]
        self.assertEqual(len(sign_commands), 5)  # 1020 bytes in 250-byte short APDUs
        self.assertTrue(all(len(c) <= 255 + 5 for c in sign_commands))

    def test_quantum_sets_p1_bit_0x40(self):
        """--quantum puts bit 0x40 in P1 of get public key (40 display, 41 silent) and of every signing
        chunk (40 more, C0 last); without it the APDUs are a Ledger's (00/01, 00/80). P2 stays 57."""

        class Recorder:
            def __init__(self, public_key):
                self.sent = []
                self.public_key = public_key

            def exchange(self, command):
                self.sent.append(command)
                if command[1] == host.INS_GET_CAPABILITIES:
                    return b"\x6d\x00"
                if command[1] == host.INS_GET_PUBLIC_KEY:
                    return self.public_key + b"\x90\x00"
                signature = bytes(3309 if len(self.public_key) == 1952 else 64)
                return (signature if command[2] & host.P1_LAST else b"") + b"\x90\x00"

            def close(self):
                pass

        def p1s(recorder, ins):
            return [c[2] for c in recorder.sent if c[1] == ins]

        pq = Recorder(PQ_KEY)
        signer = host.NearSigner(pq)
        signer.public_key(display=True, quantum=True)
        signer.public_key(quantum=True)
        self.assertEqual(p1s(pq, host.INS_GET_PUBLIC_KEY), [0x40, 0x41])
        signer.sign_transaction(bytes(1000), quantum=True)
        self.assertEqual(p1s(pq, host.INS_SIGN_TRANSACTION), [0x40, 0x40, 0x40, 0x40, 0xC0])
        signer.sign_delegate_action(bytes(10), quantum=True)
        signer.sign_message(bytes(10), quantum=True)
        self.assertEqual((p1s(pq, host.INS_SIGN_NEP366), p1s(pq, host.INS_SIGN_NEP413)), ([0xC0], [0xC0]))
        self.assertTrue(all(c[3] == host.NETWORK_ID for c in pq.sent if c[1] != host.INS_GET_CAPABILITIES))

        classic = Recorder(EXPECTED_KEY)
        signer = host.NearSigner(classic)
        signer.public_key(display=True)
        signer.public_key()
        signer.sign_transaction(bytes(1000))
        self.assertEqual(p1s(classic, host.INS_GET_PUBLIC_KEY), [0x00, 0x01])
        self.assertEqual(p1s(classic, host.INS_SIGN_TRANSACTION), [0x00, 0x00, 0x00, 0x00, 0x80])

        # Through the command line, on the default path.
        original = host.open_transport
        try:
            host.open_transport = lambda args: pq
            pq.sent.clear()
            self.assertEqual(run_cli("--quantum", "pubkey")[0], 0)
            self.assertEqual(run_cli("--quantum", "pubkey", "--display")[0], 0)
            self.assertEqual(p1s(pq, host.INS_GET_PUBLIC_KEY), [0x41, 0x40])
            self.assertEqual(pq.sent[0][5:], host.parse_path(host.DEFAULT_PATH))
            pq.sent.clear()
            self.assertEqual(run_cli("--quantum", "sign-message", "--message", "hi", "--recipient", "app")[0], 0)
            self.assertEqual(p1s(pq, host.INS_GET_PUBLIC_KEY) + p1s(pq, host.INS_SIGN_NEP413), [0x41, 0xC0])
            # An app that predates the bit answers its ed25519 key: refused, not taken for the other.
            host.open_transport = lambda args: classic
            code, out, err = run_cli("--quantum", "pubkey")
            self.assertEqual((code, out), (1, ""))
            self.assertIn("returned an ed25519 key for an ml-dsa-65 request", err)
            # A transaction naming an ed25519 key goes without the bit (the fake's zero signature then
            # fails to verify, which does not matter here).
            classic.sent.clear()
            run_cli("sign-tx", FIXTURES["transfer"]["borsh"])
            self.assertEqual(p1s(classic, host.INS_SIGN_TRANSACTION), [0x80])
        finally:
            host.open_transport = original

    def test_path_and_base58(self):
        self.assertEqual(host.parse_path("m/44'/397'/0'/0'/1'").hex(), "8000002c8000018d800000008000000080000001")
        with self.assertRaises(ValueError):
            host.parse_path("44'/397'/0'")
        for data in (b"", b"\0\0\1", os.urandom(32)):
            self.assertEqual(host.b58decode(host.b58encode(data)), data)

    def test_ble_framing(self):
        for mtu in (20, 156):
            for size in (3, 15, 16, 400):
                message = os.urandom(size)
                framing = host.LedgerBleFraming()
                frames = host.LedgerBleFraming.frames(message, mtu)
                self.assertTrue(all(len(f) <= mtu for f in frames))
                results = [framing.feed(f) for f in frames]
                self.assertEqual(results[-1], message)
                self.assertTrue(all(r is None for r in results[:-1]))


if __name__ == "__main__":
    unittest.main()
