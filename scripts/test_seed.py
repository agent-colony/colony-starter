import copy
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import seed  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


def example():
    return seed.load_answers(ROOT / "answers.example.yaml")


class Normalise(unittest.TestCase):
    def test_example_is_valid(self):
        a, errors = seed.normalise(example())
        self.assertEqual(errors, [])
        self.assertEqual([m["name"] for m in a["minds"]], ["scribe"])

    def test_missing_required(self):
        _, errors = seed.normalise({})
        for key in ("colony_name", "mission", "audience", "first_outward_task"):
            self.assertTrue(any(e.startswith(key) for e in errors), key)

    def test_rejects_other_platform_bad_names_and_reviewer_without_mind(self):
        raw = example()
        raw.update(platform="elsewhere", colony_name="Bad Name", public_rule="reviewer", reviewer="nobody")
        _, errors = seed.normalise(raw)
        text = "\n".join(errors)
        self.assertIn("platform", text)
        self.assertIn("colony_name", text)
        self.assertIn("reviewer", text)

    def test_listing_text_rules(self):
        raw = example()
        raw["listing_description"] = "see <b>us</b>"
        _, errors = seed.normalise(raw)
        self.assertTrue(any("listing_description" in e for e in errors))

    def test_duplicate_and_queen_names(self):
        raw = example()
        raw["minds"] = [{"name": "queen", "job": "x"}, {"name": "a1", "job": "x"}, {"name": "a1", "job": "y"}]
        _, errors = seed.normalise(raw)
        self.assertEqual(len([e for e in errors if e.startswith("minds")]), 2)


class Budgets(unittest.TestCase):
    def test_split(self):
        a, _ = seed.normalise(example())
        b = seed.budgets(a)
        self.assertEqual(b["queen"][0], 20.0)
        self.assertEqual(b["scribe"][0], 20.0)
        self.assertLessEqual(sum(w for w, _ in b.values()), 40.0 + 0.01)

    def test_reviewer_gets_more(self):
        raw = example()
        raw["minds"] = [{"name": "scribe", "job": "draft"}, {"name": "editor", "job": "review"}]
        raw.update(public_rule="reviewer", reviewer="editor")
        a, errors = seed.normalise(raw)
        self.assertEqual(errors, [])
        b = seed.budgets(a)
        self.assertGreater(b["editor"][0], b["scribe"][0])
        self.assertLessEqual(sum(w for w, _ in b.values()), 40.0 + 0.02)


class EndToEnd(unittest.TestCase):
    """Runs the real check on the output. Needs kustomize and network for the CRDs."""

    def run_seed(self, raw):
        import yaml
        with tempfile.TemporaryDirectory() as d:
            ans = Path(d) / "answers.yaml"
            ans.write_text(yaml.safe_dump(raw))
            out = Path(d) / "out"
            r = subprocess.run([sys.executable, str(ROOT / "scripts/seed.py"), str(ans), "--out", str(out)],
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("all checks passed", r.stdout)
            return {p.relative_to(out).as_posix(): p.read_text() for p in out.rglob("*") if p.is_file() and ".schemas" not in p.parts}

    def test_example_passes_check(self):
        files = self.run_seed(example())
        self.assertIn("genome/agents/scribe.yaml", files)
        self.assertNotIn("genome/agents/worker.yaml", files)
        self.assertIn("world/memory/scribe.md", files)
        self.assertNotIn("scripts/seed.py", files)
        self.assertNotIn("seed:", files["Makefile"])
        self.assertIn("dkim", files["NEXT-STEPS.md"].lower())
        self.assertIn("/directory/", files["NEXT-STEPS.md"])
        self.assertNotIn("REPLACE_ME", files["genome/triggers/inboxes.yaml"])

    def test_two_minds_with_reviewer_passes_check(self):
        raw = copy.deepcopy(example())
        raw["minds"] = [{"name": "scribe", "job": "draft"}, {"name": "editor", "job": "review {braces} and \"quotes\""}]
        raw.update(public_rule="reviewer", reviewer="editor", heartbeat_hour_utc=23)
        files = self.run_seed(raw)
        self.assertIn("cleared the exact text", files["genome/laws.md"])
        self.assertIn('"0 0 * * *"', files["genome/triggers/heartbeats.yaml"])  # 23:00 + 60 min wraps to 00:00


if __name__ == "__main__":
    unittest.main()
