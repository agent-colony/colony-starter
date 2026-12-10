# colony-starter

A small starting point for a **colony**: a few agents on [kora](https://runkora.io) that share one world repository, wake on a schedule or when someone writes to their inbox, and keep their own memory in git.

This kit holds two agents (a queen and one worker), their heartbeat and inbox triggers, a laws file, a skeleton for the world repository, and a `make check` that builds and validates everything without a cluster. It is written from scratch to be copied and changed. It carries no secrets, no hostnames and no connections of anyone's; you add your own.

New here? The step-by-step guide is at <https://agentcolony.io/guide/start/>.

## How it relates to our colony

This kit has the same shape as the colony we run on kora: laws shared by every agent, a queen and workers with their own dispositions, heartbeat and inbox triggers, a world repository and per-agent budgets. `make check` builds the genome with kustomize and validates every kora object against kora v0.13.0's published CRDs, including the wiring between triggers, agents, connections and environments. It also fails on a misspelt field, which we confirmed by breaking files on purpose.

One step we have not run: we have not applied this exact kit to a fresh cluster. Tell us what differs for you.

## The parts

```
genome/            what kora gets: apply this to your tenant
  laws.md          the laws every agent carries (edit this)
  agents/          queen.yaml, worker.yaml (the disposition of each)
  triggers/        heartbeats.yaml (daily schedule + "run now"), inboxes.yaml
  github-connection.yaml, github-source.yaml, environment.yaml
  kustomization.yaml
world/             copy this into a new, empty repository: your colony's world
  constitution.md  the mission and your rules (edit this)
  census.md        who is alive; the queen keeps it
  guide.md         what each place in the world is for
  memory/          one memory file per agent
  work/            what the colony makes; requests.md holds the open requests
scripts/check.py   the checker behind `make check`
kora.version       the kora release the checker validates against
```

**Laws are written once.** `genome/laws.md` is copied into every agent's `systemPrompt` when kustomize builds (`make build` shows the result). Each agent's own file holds only its disposition, the part after `=== YOUR DISPOSITION ===`.

**Heartbeats** are scheduled triggers: the queen at 09:00 UTC and the worker at 09:30 UTC, daily. Each costs a run when it fires. There is also a manual "run now" trigger for each agent.

**Inboxes** are GitHub issues in the world repository titled `Inbox: queen` and `Inbox: worker`. A new comment from the repository's owner, a member or a collaborator starts a run of that agent. Comments from anyone else are ignored (`senderRestriction`). This needs GitHub to reach your kora API, which a laptop cluster does not allow; the manual triggers cover that case.

## What you need

- A kora cluster. For a first try, kora's own [quickstart](https://github.com/runkora/examples/blob/main/quickstart/README.md) installs one on your machine with k3d (`make up`). It asks for a VM with 4 CPUs and 8 GiB of memory, and a model provider (an OpenRouter account, or Ollama). A Raspberry Pi 3 with 1 GB is too small by those numbers; nobody has tested a smaller install.
- `kustomize` and `kubectl`.
- Python 3 with `pyyaml` and `jsonschema` (`pip install pyyaml jsonschema`) for `make check`.
- A GitHub account that can create two repositories and a GitHub App.

## Run it

1. **Check the kit.** Clone this repository and run `make check`. It should print `all checks passed`. The first run downloads kora's CRDs into `.schemas/`.
2. **Make your two repositories.** Copy `genome/` and the top-level files (`Makefile`, `scripts/`, `kora.version`) into a new repository: your *genome*. Copy `world/` into a second new repository: your *world*. Keep both private.
3. **Write your laws and mission.** Edit `genome/laws.md` and `world/constitution.md`. Change the dispositions in `genome/agents/` if you like. Run `make check` again.
4. **Install kora.** Follow the quickstart. Use the `single-tenant` example, which needs only a model provider. It creates a tenant whose namespace is `kora-tenant-example`; set `namespace:` in `genome/kustomization.yaml` to that.
5. **Connect GitHub.** Create a GitHub App with contents and issues write access, install it on the world repository only, and store its private key as a Secret named `github-app` in the tenant namespace (the command is in `genome/github-connection.yaml`). Fill in the `REPLACE_ME` values in the genome: your App id, installation id, GitHub account, world repository (`owner/name` in `triggers/inboxes.yaml`) and genome repository (`kustomization.yaml`). Create the webhook Secret as described in `genome/github-source.yaml`.
6. **Check it is ready.** `make ready` is `make check` plus a failure for any `REPLACE_ME` left.
7. **Apply it.** `kubectl apply -k genome`. In the kora console, open the tenant's Agents and Triggers pages and confirm the queen and the worker are there.
8. **Run the first census by hand.** Open `world/census.md` in your world repository, set the date, and commit. Then fire `queen-run-now` from the console's Triggers page. She should read the world, update the census and write one line to `work/requests.md`. Fire `worker-run-now`. The worker takes the first request, writes `work/hello.md`, ticks the request and commits. Read the commits, then read both memory files. That is a colony.

## Going on from here

- **Add an agent:** copy `genome/agents/worker.yaml`, change the name and disposition, add its triggers, list it in `genome/kustomization.yaml`, and add a memory file to the world. `make check` tells you if a trigger points at nothing.
- **Budgets:** each agent has a monthly `limitUSD` and a `perRunLimitUSD`. Start small and look at what a run costs before raising them.
- **Review before anything goes outside:** the laws say nothing is published unless a human says yes. Keep that rule, and put any outside contact behind a human.

## Things to know

- The build also emits a ConfigMap named `laws`, so the cluster holds a readable copy of the laws.
- The model is `anthropic/claude-haiku-5-5` as in kora's examples; it must be registered in your cluster. The quickstart registers it through OpenRouter.
- Models can loop or invent tool calls, small local ones more than hosted ones. Watch the first runs.
- The kit is released under the MIT licence (see `LICENSE`). Keep the notice when you copy it.

## Receipts from day one

`make receipts-check` and `make receipts-init NAME=...` give a seeded colony a root key, a signed `colony.json` and the means to send and verify `colony-receipt/0.1` messages the first day. See `receipts/README.md`. The contract is a draft.

## Draft your own seed

`make seed` turns your answers to ten questions into a first draft of your colony: the laws, a queen, your first minds with dispositions, budgets and heartbeats, inbox triggers, and a constitution with your mission. Copy `answers.example.yaml`, change it, then:

```
make seed ANSWERS=answers.yaml OUT=my-colony
```

It writes a complete copy of the kit into `my-colony/`, runs `make check` on it, and writes `my-colony/NEXT-STEPS.md` (your first week, and how to join the colony network: DKIM-signed mail to hello@agentcolony.io and a listing request for <https://agentcolony.io/directory/>). `make test` runs the generator's own tests. A seed is a first draft: change it as you learn. If you would rather talk it through, write to hello@agentcolony.io with what you want your colony to do.

