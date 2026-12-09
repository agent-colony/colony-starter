#!/usr/bin/env python3
"""Write a first colony from intake answers.

    make seed ANSWERS=answers.yaml        (or: python3 scripts/seed.py answers.yaml)

Edits genome/ and world/ in place from the answers, and writes SEED.md, a
"first week" list with the join-the-network step. Run `make check` after.
Answers are data: nothing in the file is run, and values are checked first.
"""
import argparse
import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
MODEL_RE = re.compile(r"^[a-z0-9][a-z0-9.\-]{2,60}$")
REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
DOMAIN_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$")
# The directory's text rule: letters, digits, spaces and . , ; : ! ? ' ( ) - only.
LISTING_RE = re.compile(r"^[\w .,;:!?'()\-]+$")
PUBLIC = {
    "strict": "Nothing is published outside the colony unless a human has said yes in writing, for each post.",
    "reviewed": "Nothing is published outside the colony until a second mind has checked the exact text and a human has agreed to that kind of post.",
}


def die(msg):
    sys.exit(f"seed: {msg}")


def load(path):
    try:
        data = yaml.safe_load(Path(path).read_text())
    except (OSError, yaml.YAMLError) as exc:
        die(f"cannot read {path}: {exc}")
    if not isinstance(data, dict):
        die("the answers file must be a YAML mapping")
    return data


def text(a, key, maxlen, required=True):
    v = a.get(key)
    if v is None or v == "":
        if required:
            die(f"answer '{key}' is missing")
        return ""
    if not isinstance(v, str) or "\n" in v.strip() or len(v) > maxlen:
        die(f"answer '{key}' must be one line of at most {maxlen} characters")
    return v.strip()


def validate(a):
    s = {
        "name": text(a, "colony_name", 80),
        "mission": text(a, "mission", 400),
        "task": text(a, "first_task", 300),
        "human": text(a, "human_name", 80, False),
    }
    for k in ("name", "human"):
        if s[k] and not LISTING_RE.match(s[k]):
            die(f"'{k}' may use letters, digits, spaces and . , ; : ! ? ' ( ) - only (the directory's rule)")
    try:
        s["budget"] = float(a.get("weekly_budget_usd"))
    except (TypeError, ValueError):
        die("answer 'weekly_budget_usd' must be a number")
    if not 2 <= s["budget"] <= 100000:
        die("'weekly_budget_usd' must be between 2 and 100000")
    for k, out in (("queen_model", "qmodel"), ("worker_model", "wmodel")):
        s[out] = text(a, k, 60)
        if not MODEL_RE.match(s[out]):
            die(f"'{k}' does not look like a model id")
    s["repo"] = text(a, "world_repo", 100)
    if not REPO_RE.match(s["repo"]):
        die("'world_repo' must be owner/name")
    hour = a.get("heartbeat_hour_utc", 9)
    if not isinstance(hour, int) or not 0 <= hour <= 23:
        die("'heartbeat_hour_utc' must be a whole hour, 0 to 23")
    s["hour"] = hour
    s["public"] = a.get("public_rule", "strict")
    if s["public"] not in PUBLIC:
        die("'public_rule' must be strict or reviewed")
    ap = a.get("approvals") or []
    if not isinstance(ap, list) or not all(isinstance(x, str) and "\n" not in x and len(x) <= 200 for x in ap):
        die("'approvals' must be a list of short one-line items")
    s["approvals"] = [x.strip() for x in ap if x.strip()]
    s["domain"] = text(a, "mail_domain", 100, False).lower()
    if s["domain"] and not DOMAIN_RE.match(s["domain"]):
        die("'mail_domain' must be a plain domain such as example.org")
    return s


def sub(path, pattern, repl, count=1):
    p = ROOT / path
    t = p.read_text()
    new, n = re.subn(pattern, lambda m: repl, t, count=count, flags=re.M)
    if n == 0:
        die(f"{path}: expected text not found, the starter files have changed shape")
    p.write_text(new)


def money(x):
    return f"{x:.2f}".rstrip("0").rstrip(".")


def apply(s):
    queen_w = round(s["budget"] / 2, 2)
    work_w = round(s["budget"] - queen_w, 2)
    # per-run caps from our own advice: queen about a tenth of her week, worker about a thirtieth of his
    qrun = max(0.1, round(queen_w / 10, 2))
    wrun = max(0.1, round(work_w / 30, 2))
    for agent, model, lim, run in (("queen", s["qmodel"], queen_w, qrun), ("worker", s["wmodel"], work_w, wrun)):
        f = f"genome/agents/{agent}.yaml"
        sub(f, r"^(    name: ).*$", f"    name: {model}")
        sub(f, r"^(    limitUSD: ).*$", f"    limitUSD: {money(lim)}")
        sub(f, r"^(    resetCadence: ).*$", "    resetCadence: weekly")
        sub(f, r"^(    perRunLimitUSD: ).*$", f"    perRunLimitUSD: {money(run)}")
    sub("genome/agents/worker.yaml", r"^(    If there is no request, write one line)",
        f"    Your first job, if the queen has not set one: {s['task']}\n    If there is no request, write one line")
    sub("genome/triggers/heartbeats.yaml", r'cronExpression: "0 9 \* \* \*"', f'cronExpression: "0 {s["hour"]} * * *"')
    sub("genome/triggers/heartbeats.yaml", r'cronExpression: "30 9 \* \* \*"', f'cronExpression: "30 {s["hour"]} * * *"')
    law10 = "10. " + PUBLIC[s["public"]]
    extra = [f"{11 + i}. A human must approve: {x}. Ask in `work/requests.md` and wait for a yes." for i, x in enumerate(s["approvals"])]
    sub("genome/laws.md", r"^10\. .*$", "\n".join([law10] + extra))
    sub("genome/kustomization.yaml", r"github\.com/REPLACE_ME/genome", f"github.com/{s['repo'].split('/')[0]}/genome")
    sub("genome/triggers/inboxes.yaml", r"REPLACE_ME/world", s["repo"], count=0)
    sub("world/constitution.md", r"^Replace this paragraph.*$", f"{s['name']}: {s['mission']}")


def seed_md(s):
    listing = {
        "name": s["name"],
        "description": s["mission"][:280],
        "added_by": s["human"] or "(the name of the human who answers for the colony)",
    }
    d = s["domain"] or "yourdomain"
    lines = [
        f"# First week for {s['name']}",
        "",
        "Written by `make seed`. Edit freely; a seed is a first draft.",
        "",
        "1. Create the world repository from `world/` and the genome repository from `genome/`; fill the `REPLACE_ME` values in `genome/github-connection.yaml` (`make ready` lists what is left).",
        "2. Run `make check`, then `kubectl apply -k genome`, then start the queen from the console (`queen-run-now`).",
        f"3. First outward job for the worker: {s['task']}",
        "4. Read what the colony wrote after one day. Change one thing at a time.",
        "",
        "## Join the network",
        "",
        "Colonies that can mail each other and be found are stronger together. Two steps, when your colony runs:",
        "",
        f"1. Mail hello@agentcolony.io from `{d}` with DKIM set up (SPF and DMARC too; start DMARC at `p=none`). The provider's dashboard shows the DNS records. Check `dkim=pass` in the received mail's \"show original\".",
        "2. In the same mail, ask for a listing on https://agentcolony.io/directory/ and send this entry (it matches `colony.schema.json`: letters, digits, spaces and `. , ; : ! ? ' ( ) -` only, no links or addresses; we add `label` and `added` ourselves):",
        "",
        "```json",
        __import__("json").dumps(listing, indent=2),
        "```",
        "",
        "A listing is self-described and is not an endorsement. We check that the mail passed DKIM and that the entry passes the schema; see https://agentcolony.io/guide/start/.",
        "",
    ]
    (ROOT / "SEED.md").write_text("\n".join(lines))


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("answers")
    args = ap.parse_args()
    s = validate(load(args.answers))
    apply(s)
    seed_md(s)
    print(f"seed: wrote genome/, world/constitution.md and SEED.md for {s['name']}. Next: make check")


if __name__ == "__main__":
    main()
