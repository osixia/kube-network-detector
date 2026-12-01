import ipaddress
import json
from unittest import TestCase
from unittest.mock import mock_open, patch

import sync


class FirewallSyncTests(TestCase):
    def read_sources(self, annotations):
        items = [{"metadata": {"annotations": item}} for item in annotations]
        with (
            patch("pathlib.Path.read_text", return_value="token"),
            patch.object(sync, "urlopen", mock_open(read_data=json.dumps({"items": items}))),
        ):
            return sync.probe_sources(None)

    def test_selects_unique_annotated_ipv4_addresses(self):
        annotation = {sync.ANNOTATION: "198.51.100.10"}
        self.assertEqual(self.read_sources([{}, annotation, annotation]), [
            ipaddress.IPv4Address("198.51.100.10"),
        ])

    def test_rejects_malformed_address(self):
        with self.assertRaises(ValueError):
            self.read_sources([{sync.ANNOTATION: "198.51.100.10; flush ruleset"}])

    def test_batches_replacement_and_supports_an_empty_set(self):
        with patch.object(sync.subprocess, "run") as run:
            sync.replace_sources([ipaddress.IPv4Address("198.51.100.10")])
            self.assertEqual(
                run.call_args.kwargs["input"],
                f"flush set {sync.SET}\nadd element {sync.SET} {{ 198.51.100.10 }}\n",
            )
            sync.replace_sources([])
            self.assertEqual(run.call_args.kwargs["input"], f"flush set {sync.SET}\n")
