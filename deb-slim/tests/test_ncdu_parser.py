"""Tests unitaires et pytest pour le parseur ncdu -o JSON."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from scanner.ncdu_parser import NcduParseError, parse_ncdu_export, parse_ncdu_file


SAMPLE_NCDU = [
    1,
    2,
    {"progname": "ncdu", "progver": "1.18", "timestamp": 1734860000},
    [
        {"name": "/home", "asize": 4096, "dsize": 4096},
        [
            {"name": "alice", "asize": 4096, "dsize": 4096},
            [
                {"name": ".cache", "asize": 4096, "dsize": 4096},
                {"name": "uv", "asize": 500_000_000, "dsize": 500_004_096},
                {"name": "BraveSoftware", "asize": 200_000_000, "dsize": 200_003_584},
            ],
            {"name": "notes.txt", "asize": 1024, "dsize": 4096},
        ],
    ],
]


class TestNcduParser(unittest.TestCase):
    def test_parse_valid_export_aggregates_sizes(self) -> None:
        root = parse_ncdu_export(SAMPLE_NCDU)
        self.assertTrue(root.is_dir)
        self.assertEqual(root.name, "/home")
        self.assertEqual(root.item_count, 3)
        self.assertEqual(root.children[0].name, "alice")
        cache = root.children[0].children[0]
        self.assertEqual(cache.name, ".cache")
        # Enfants triés du plus lourd au plus léger
        self.assertEqual(cache.children[0].name, "uv")
        self.assertEqual(cache.children[1].name, "BraveSoftware")

    def test_parse_from_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            export = Path(tmpdir) / "scan.json"
            export.write_text(json.dumps(SAMPLE_NCDU), encoding="utf-8")
            root = parse_ncdu_file(export)
            self.assertEqual(root.path, "/home")
            self.assertGreater(root.size_bytes, 700_000_000)

    def test_rejects_invalid_version(self) -> None:
        bad = [2, 0, {}, []]
        with self.assertRaises(NcduParseError):
            parse_ncdu_export(bad)

    def test_rejects_corrupted_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            export = Path(tmpdir) / "broken.json"
            export.write_text("{not valid json", encoding="utf-8")
            with self.assertRaises(NcduParseError):
                parse_ncdu_file(export)


if __name__ == "__main__":
    unittest.main()
