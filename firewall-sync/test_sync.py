import ipaddress
import json
from unittest import TestCase
from unittest.mock import mock_open, patch

import sync


class FirewallSyncTests(TestCase):
    def read_sources(self, labels):
        items = [{"metadata": {"labels": item}} for item in labels]
        with (
            patch("pathlib.Path.read_text", return_value="token"),
            patch.object(sync, "urlopen", mock_open(read_data=json.dumps({"items": items}))),
        ):
            return sync.probe_sources(None)

    def test_selects_unique_labeled_ipv4_addresses(self):
        label = {sync.SOURCE_LABEL: "198.51.100.10"}
        self.assertEqual(self.read_sources([{}, label, label]), [
            ipaddress.IPv4Address("198.51.100.10"),
        ])

    def test_rejects_malformed_address(self):
        with self.assertRaises(ValueError):
            self.read_sources([{sync.SOURCE_LABEL: "198.51.100.10; flush ruleset"}])

    def test_batches_replacement_and_supports_an_empty_set(self):
        with patch.object(sync.subprocess, "run") as run:
            sync.reconcile_firewall([ipaddress.IPv4Address("198.51.100.10")], ["eth0"])
            batch = run.call_args.kwargs["input"]
            self.assertIn(f"add table {sync.TABLE}\n", batch)
            self.assertIn(f"flush set {sync.SET}\n", batch)
            self.assertIn(f"add element {sync.SET} {{ 198.51.100.10 }}\n", batch)
            self.assertIn('iifname "eth0" tcp dport 27843 ip saddr @sources accept\n', batch)
            self.assertTrue(batch.endswith('iifname "eth0" tcp dport 27843 drop\n'))
            sync.reconcile_firewall([], ["eth0"])
            self.assertNotIn("add element", run.call_args.kwargs["input"])
            self.assertIn("27843 drop\n", run.call_args.kwargs["input"])
