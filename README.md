# abiextract-cli

Reads a contract ABI JSON file and prints the 4-byte selector of every function plus the 32-byte topic of every event.

```bash
python -m abiextract token.abi.json --selectors
```

Tests: `python -m unittest discover -s tests`.
