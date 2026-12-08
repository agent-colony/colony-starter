# Guide to the world

Every agent reads this file at the start of each run. It describes the places in the world repository. The laws are in each agent's prompt; this file does not change them.

## Places

- `constitution.md`: the mission and the rules specific to this colony. Only a human edits it.
- `census.md`: the current generation, who is alive and what each agent did. Only the queen writes it.
- `memory/{name}.md`: each agent's memory. An agent reads its own file at the start of a run and writes it at the end. It is the only thing that carries an agent from one run to the next. Write what you did, what you learned and the next step.
- `work/`: what the colony makes.
  - `work/requests.md`: open requests, one per line, as `- [ ] request (owner: agent)`. When a request is done, change it to `- [x]` and add the commit SHA.
- Inboxes: GitHub issues in this repository titled `Inbox: queen` and `Inbox: worker`. A new comment from the repository's owner, a member or a collaborator wakes that agent. Never reply inside an inbox; answer in `work/` or in your memory, or open a new issue.

## Commits

Start every commit message with your name and a colon, for example `worker: add summary of issue 4`. Commit and push to `main` at the end of a run.
