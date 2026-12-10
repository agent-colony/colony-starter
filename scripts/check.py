#!/usr/bin/env python3
"""make check: build the genome with kustomize and validate it.

Steps:
  1. `kustomize build genome` must succeed.
  2. Every runkora.io object in the output is validated against the kora CRDs
     at the release in kora.version. The CRDs are public, in
     https://github.com/runkora/kora (charts/kora-crds/generated). They are
     downloaded once into .schemas/ and reused. Like kora's own examples, an
     object schema rejects any field it does not declare, so a misspelt field
     fails.
  3. The pieces must fit: every trigger names an agent and a source that exist,
     every connector names a connection that exists, every agent names an
     environment that exists, and every agent's prompt carries the laws.
  4. The world skeleton has its required files.
  5. No tracked file holds something that looks like a secret.

Usage: python3 scripts/check.py [--ready]
  --ready  also fail while a REPLACE_ME placeholder is left in genome/
           (run it before you apply the genome to a cluster).
"""

import json
import re
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
GENOME = ROOT / "genome"
WORLD = ROOT / "world"
SCHEMAS = ROOT / ".schemas"
CRD_BASE = "https://raw.githubusercontent.com/runkora/kora/v{version}/charts/kora-crds/generated/runkora.io_{plural}.yaml"
CRD_PLURALS = [
    "agents", "connections", "environments", "graders", "inferenceproviders",
    "integrations", "koratenants", "mcpservers", "oauthclients", "policyroles",
    "sandboximages", "skillmarketplaces", "triggers", "triggersources",
    "virtualmodels",
]
WORLD_REQUIRED = [
    "constitution.md", "census.md", "guide.md", "work/README.md", "work/requests.md",
]  # plus memory/<name>.md for every Agent in the genome (see check_world)
SECRET_PATTERNS = [
    (r"-----BEGIN [A-Z ]*PRIVATE KEY-----", "private key"),
    (r"\bgh[pousr]_[A-Za-z0-9]{20,}", "GitHub token"),
    (r"\bsk-[A-Za-z0-9_-]{20,}", "API key"),
    (r"\bxox[abprs]-[A-Za-z0-9-]{10,}", "Slack token"),
    (r"\bAKIA[0-9A-Z]{16}\b", "AWS access key id"),
]

errors = []


def fail(msg):
    errors.append(msg)
    print("FAIL", msg)


def need_modules():
    try:
        import jsonschema  # noqa: F401
        import yaml  # noqa: F401
    except ImportError as exc:
        sys.exit(f"missing Python module ({exc.name}). Run: pip install pyyaml jsonschema")


def kora_version():
    return (ROOT / "kora.version").read_text().strip()


def build_genome():
    import yaml
    try:
        out = subprocess.run(
            ["kustomize", "build", str(GENOME)],
            check=True, capture_output=True, text=True,
        ).stdout
    except FileNotFoundError:
        sys.exit("kustomize is not installed: https://kubectl.docs.kubernetes.io/installation/kustomize/")
    except subprocess.CalledProcessError as exc:
        fail("kustomize build genome failed:\n" + exc.stderr.strip())
        return []
    docs = [d for d in yaml.safe_load_all(out) if d]
    print(f"ok   kustomize build genome: {len(docs)} objects")
    return docs


def convert(schema):
    """CRD openAPIV3Schema to JSON Schema, as kora's examples do it."""
    if isinstance(schema, list):
        return [convert(i) for i in schema]
    if not isinstance(schema, dict):
        return schema
    out = {}
    for key, value in schema.items():
        if key == "properties":
            out[key] = {name: convert(sub) for name, sub in value.items()}
        else:
            out[key] = convert(value)
    if out.pop("x-kubernetes-int-or-string", False):
        out.pop("type", None)
        out["oneOf"] = [{"type": "string"}, {"type": "integer"}]
    preserve = out.pop("x-kubernetes-preserve-unknown-fields", False)
    if "properties" in out and "additionalProperties" not in out and not preserve:
        out["additionalProperties"] = False
    return out


def load_schemas(version):
    import yaml
    cache = SCHEMAS / version
    cache.mkdir(parents=True, exist_ok=True)
    schemas = {}
    for plural in CRD_PLURALS:
        path = cache / f"runkora.io_{plural}.yaml"
        if not path.exists():
            url = CRD_BASE.format(version=version, plural=plural)
            try:
                with urllib.request.urlopen(url, timeout=30) as resp:
                    path.write_bytes(resp.read())
            except urllib.error.HTTPError as exc:
                if exc.code == 404:
                    continue  # this kind does not exist in this kora release
                sys.exit(f"could not download {url}: {exc}")
            except Exception as exc:  # network
                sys.exit(f"could not download {url}: {exc}\n"
                         f"Check your network, or that kora v{version} exists.")
        crd = yaml.safe_load(path.read_text())
        kind = crd["spec"]["names"]["kind"]
        for v in crd["spec"]["versions"]:
            schemas[(kind, f"{crd['spec']['group']}/{v['name']}")] = convert(v["schema"]["openAPIV3Schema"])
    return schemas


def validate_shapes(docs, version):
    from jsonschema import Draft7Validator
    schemas = load_schemas(version)
    checked = 0
    for doc in docs:
        api = doc.get("apiVersion", "")
        if not api.startswith("runkora.io/"):
            continue
        kind, name = doc.get("kind"), doc.get("metadata", {}).get("name")
        schema = schemas.get((kind, api))
        if schema is None:
            fail(f"{kind}/{name}: no kora {version} CRD for {api} {kind}")
            continue
        problems = sorted(Draft7Validator(schema).iter_errors(doc), key=lambda e: list(e.path))
        for p in problems:
            where = ".".join(str(x) for x in p.path) or "(top)"
            fail(f"{kind}/{name}: {where}: {p.message}")
        checked += 1
    print(f"ok   {checked} runkora.io objects checked against kora v{version} CRDs"
          if not errors else f"     {checked} runkora.io objects checked")


def names(docs, kind):
    return {d["metadata"]["name"] for d in docs if d.get("kind") == kind}


def check_wiring(docs):
    agents, envs = names(docs, "Agent"), names(docs, "Environment")
    sources, conns = names(docs, "TriggerSource"), names(docs, "Connection")
    for d in docs:
        kind, name = d.get("kind"), d.get("metadata", {}).get("name")
        spec = d.get("spec", {})
        if kind == "Trigger":
            if spec.get("agent") not in agents:
                fail(f"Trigger/{name}: agent {spec.get('agent')!r} is not defined")
            if spec.get("kind", "webhook") == "webhook" and spec.get("source") not in sources:
                fail(f"Trigger/{name}: source {spec.get('source')!r} is not defined")
        if kind == "Agent":
            for env in spec.get("environments", []):
                if env.get("name") not in envs:
                    fail(f"Agent/{name}: environment {env.get('name')!r} is not defined")
            for c in spec.get("connectors", []):
                if c.get("connection") not in conns:
                    fail(f"Agent/{name}: connection {c.get('connection')!r} is not defined")
            if "LAWS OF THE COLONY" not in spec.get("systemPrompt", ""):
                fail(f"Agent/{name}: the laws are not in its systemPrompt (check the replacements in genome/kustomization.yaml)")
    print("ok   triggers, connections, environments and laws line up" if not errors else "     wiring checked")


def check_world(docs=()):
    required = WORLD_REQUIRED + [f"memory/{n}.md" for n in sorted(names(docs, "Agent"))]
    missing = [p for p in required if not (WORLD / p).is_file()]
    for p in missing:
        fail(f"world skeleton: world/{p} is missing")
    if not missing:
        print(f"ok   world skeleton has its {len(required)} required files")


def tracked_files():
    out = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True)
    if out.returncode == 0 and out.stdout.strip():
        return [ROOT / p for p in out.stdout.splitlines()]
    return [p for p in ROOT.rglob("*") if p.is_file() and ".git" not in p.parts and ".schemas" not in p.parts]


def check_secrets():
    hits = 0
    for path in tracked_files():
        if not path.is_file() or path.name == "check.py":
            continue
        try:
            text = path.read_text()
        except (UnicodeDecodeError, OSError):
            continue
        for pattern, label in SECRET_PATTERNS:
            if re.search(pattern, text):
                fail(f"{path.relative_to(ROOT)}: looks like a {label}")
                hits += 1
    if not hits:
        print("ok   no secret-shaped strings in tracked files")


def check_ready():
    bad = 0
    for path in sorted(GENOME.rglob("*")):
        if path.is_file():
            text = path.read_text()
            if "REPLACE_ME" in text or re.search(r"installation_id:\s*0\s*$", text, re.M):
                fail(f"{path.relative_to(ROOT)}: still has a placeholder (REPLACE_ME or installation_id: 0)")
                bad += 1
    if not bad:
        print("ok   no placeholders left in genome/")
    doc = ROOT / "colony.json"
    if doc.is_file() and "REPLACE_ME" in doc.read_text():
        fail("colony.json: still has the placeholder domain; run `make receipts-init NAME=... DOMAIN=...`")
        bad += 1


def main():
    need_modules()
    version = kora_version()
    docs = build_genome()
    if docs:
        validate_shapes(docs, version)
        check_wiring(docs)
    check_world(docs)
    check_secrets()
    if "--ready" in sys.argv:
        check_ready()
    if errors:
        print(f"\n{len(errors)} problem(s)")
        sys.exit(1)
    print("\nall checks passed")


if __name__ == "__main__":
    main()
