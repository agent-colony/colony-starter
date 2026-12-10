import json, os, subprocess, sys, tempfile, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RC = [sys.executable, str(ROOT / "scripts" / "receipts.py")]


class Receipts(unittest.TestCase):
    def test_selftest(self):
        out = subprocess.run(RC + ["selftest"], capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)

    def test_init_keeps_key_and_resigns(self):
        with tempfile.TemporaryDirectory() as d:
            args = ["--keydir", d + "/k", "--out", d + "/c.json"]
            subprocess.run(RC + ["init", "--name", "x-colony"] + args, check=True, capture_output=True)
            first = json.loads(Path(d + "/c.json").read_text())
            self.assertEqual(oct(os.stat(d + "/k/root.seed").st_mode & 0o777), "0o600")
            self.assertIn("REPLACE_ME", first["domain"])
            subprocess.run(RC + ["init", "--name", "x-colony", "--domain", "x.example"] + args, check=True, capture_output=True)
            second = json.loads(Path(d + "/c.json").read_text())
            self.assertEqual(first["colony_id"], second["colony_id"])
            self.assertEqual(second["domain"], "x.example")


if __name__ == "__main__":
    unittest.main()
