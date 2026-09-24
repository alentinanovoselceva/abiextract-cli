# abiextract-cli

Reads a contract ABI JSON file and prints the 4-byte selector of every function plus the 32-byte topic of every event. Signatures are canonicalised first, so `tuple` inputs hash the same way they do in solc.

```bash
python -m abiextract token.abi.json --selectors
0xa9059cbb  transfer(address,uint256)
0x70a08231  balanceOf(address)
```

Flags: `--topics` for events only, `--json` for machine-readable rows, `--db selectors.sqlite3` to keep results between runs.

Tests: `python -m unittest discover -s tests`.
