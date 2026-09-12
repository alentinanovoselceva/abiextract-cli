import io
import json
import sqlite3
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from abiextract.abi import AbiError, canonical_type, keccak256, load_abi, select_events, select_functions
from abiextract.cli import main

SAMPLE = [
    {
        "type": "function",
        "name": "transfer",
        "inputs": [{"name": "to", "type": "address"}, {"name": "amount", "type": "uint256"}],
        "outputs": [{"name": "", "type": "bool"}],
        "stateMutability": "nonpayable",
    },
    {
        "type": "function",
        "name": "balanceOf",
        "inputs": [{"name": "owner", "type": "address"}],
        "outputs": [{"name": "", "type": "uint256"}],
        "stateMutability": "view",
    },
    {
        "type": "event",
        "name": "Transfer",
        "inputs": [
            {"name": "from", "type": "address", "indexed": True},
            {"name": "to", "type": "address", "indexed": True},
            {"name": "value", "type": "uint256", "indexed": False},
        ],
        "anonymous": False,
    },
    {"type": "constructor", "inputs": [{"name": "supply", "type": "uint256"}]},
]

TRANSFER_SELECTOR = "0xa9059cbb"
TRANSFER_TOPIC = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"


class KeccakTest(unittest.TestCase):
    def test_empty_string_vector(self):
        digest = keccak256(b"").hex()
        self.assertEqual(digest, "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")

    def test_known_selector(self):
        self.assertEqual(keccak256(b"transfer(address,uint256)").hex()[:8], "a9059cbb")


class AbiParsingTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.path = self.root / "token.abi.json"
        self.path.write_text(json.dumps(SAMPLE), encoding="utf-8")

    def test_functions_are_selected(self):
        names = [entry.name for entry in select_functions(load_abi(self.path))]
        self.assertEqual(names, ["transfer", "balanceOf"])

    def test_selector_matches_vector(self):
        entry = select_functions(load_abi(self.path))[0]
        self.assertEqual(entry.signature, "transfer(address,uint256)")
        self.assertEqual(entry.selector, TRANSFER_SELECTOR)

    def test_event_topic_matches_vector(self):
        entry = select_events(load_abi(self.path))[0]
        self.assertEqual(entry.topic, TRANSFER_TOPIC)

    def test_artifact_wrapper_is_accepted(self):
        wrapped = self.root / "artifact.json"
        wrapped.write_text(json.dumps({"abi": SAMPLE, "bytecode": "0x"}), encoding="utf-8")
        self.assertEqual(len(load_abi(wrapped)), 3)

    def test_missing_file_reports_error(self):
        with self.assertRaises(AbiError):
            load_abi(self.root / "nope.json")

    def test_bad_json_reports_error(self):
        broken = self.root / "broken.json"
        broken.write_text("{not json", encoding="utf-8")
        with self.assertRaises(AbiError):
            load_abi(broken)

    def test_tuple_types_are_canonicalised(self):
        param = {"type": "tuple[]", "components": [{"type": "address"}, {"type": "uint256"}]}
        self.assertEqual(canonical_type(param), "(address,uint256)[]")


class CliTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.path = self.root / "token.abi.json"
        self.path.write_text(json.dumps(SAMPLE), encoding="utf-8")

    def run_cli(self, argv):
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            code = main(argv)
        return code, buffer.getvalue()

    def test_json_output_is_parseable(self):
        code, output = self.run_cli([str(self.path), "--json"])
        self.assertEqual(code, 0)
        rows = json.loads(output)
        self.assertEqual(rows[0]["value"], TRANSFER_SELECTOR)

    def test_db_export_writes_rows(self):
        db_path = self.root / "selectors.sqlite3"
        code, _ = self.run_cli([str(self.path), "--selectors", "--db", str(db_path)])
        self.assertEqual(code, 0)
        with sqlite3.connect(db_path) as connection:
            stored = connection.execute("SELECT signature FROM abi_entries ORDER BY signature").fetchall()
        self.assertEqual([row[0] for row in stored], ["balanceOf(address)", "transfer(address,uint256)"])

    def test_missing_file_exits_two(self):
        code, _ = self.run_cli([str(self.root / "missing.json")])
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
