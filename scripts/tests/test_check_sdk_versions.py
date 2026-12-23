"""Tests for scripts/check-sdk-versions.py."""

import importlib.util
import json
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location(
    "check_sdk_versions", SCRIPTS / "check-sdk-versions.py"
)
check = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(check)


class McpDescriptionTest(unittest.TestCase):
    def test_limit(self):
        self.assertIsNone(check.mcp_description_error("x" * check.MCP_DESCRIPTION_MAX))
        self.assertIn(
            "101 characters",
            check.mcp_description_error("x" * (check.MCP_DESCRIPTION_MAX + 1)),
        )

    def test_missing(self):
        self.assertIsNotNone(check.mcp_description_error(None))
        self.assertIsNotNone(check.mcp_description_error("  "))

    def test_shipped_manifest(self):
        manifest = json.loads(
            (SCRIPTS.parent / "dist/mcp/server.json").read_text(encoding="utf-8")
        )
        self.assertIsNone(check.mcp_description_error(manifest.get("description")))


if __name__ == "__main__":
    unittest.main()
