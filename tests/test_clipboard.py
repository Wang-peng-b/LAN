import json
import tempfile
import unittest
from pathlib import Path

import server


class ClipboardHistoryTests(unittest.TestCase):
    def test_history_keeps_the_latest_hundred_across_reads_and_writes(self):
        with tempfile.TemporaryDirectory() as directory:
            shared_dir = Path(directory)
            for i in range(101):
                server.clipboard_add(shared_dir, f"sample {i}", "127.0.0.1")
            newest = server.clipboard_add(shared_dir, "sample 100", "127.0.0.1")
            stored = json.loads(server.clipboard_path(shared_dir).read_text(encoding="utf-8"))
            self.assertEqual(len(stored["items"]), 100)
            self.assertEqual(stored["seq"], 101)
            self.assertEqual(stored["items"][0]["id"], newest["id"])
            self.assertEqual(stored["items"][-1]["text"], "sample 1")

            stored["items"].append({"id": "c1", "text": "sample 0"})
            server.clipboard_path(shared_dir).write_text(json.dumps(stored), encoding="utf-8")
            items, seq = server._read_clipboard(shared_dir)
            self.assertEqual(len(items), 100)
            self.assertEqual(seq, 101)
