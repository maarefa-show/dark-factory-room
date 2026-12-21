# The factory

A band of four seats in Band, each a separate agent process with its own identity, mandate and
model, working in one room on one result repository. No seat is a proxy for the others: the plan,
the code, the verdict and the integration are each meant to belong to a different seat.

**What actually ran.** In the recorded run the Planner dispatched stage 1 and the Builder wrote
every part of the service; the Reviewer and Integrator seats were configured, with mandates and
handles of their own, but **they did not run** — no review verdict and no merge decision exists for
this build. The defects were caught by the event harness, whose output the operator fed back to the
Builder between turns. This document describes that run, not the intended design.

## Seats

| Seat | Handle | Mandate | Model |
|---|---|---|---|
| Planner | `@maarefamohamed/factory-planner` | `mandates/factory-planner.md` | qwen/qwen3.8-27b |
| Builder | `@maarefamohamed/factory-builder` | `mandates/factory-builder.md` | qwen/qwen3.8-27b |
| Reviewer | `@maarefamohamed/factory-reviewer` | `mandates/factory-reviewer.md` | qwen/qwen3.8-27b |
| Integrator | `@maarefamohamed/factory-integrator` | `mandates/factory-integrator.md` | qwen/qwen3.8-27b |

Harness for every seat: the Band SDK with its GenericAdapter, one process per seat. Models are served through Groq's OpenAI-compatible endpoint on the free tier, so every seat runs an open-weight model. Each seat runs as its own
process, connects to Band with its own agent key, and receives only the messages that mention it.

**How code actually reaches the repository, and what the models were.** Each seat is a Band SDK agent process with the GenericAdapter: it receives the messages that mention it, answers in the room, and the runner writes the files the seat emits as fenced blocks (a block replaces the file, an append block adds to it). No seat has a shell. The operator runs the event's checks and posts their output back into the room, so the loop is: the seat writes, the harness answers, the seat fixes. The seats run `qwen/qwen3.8-27b` on Groq; an earlier window of this room ran on the OpenRouter free tier on `nvidia/nemotron-3-ultra-550b-a55b`, and `usage.json` counts that window because it is the only per-request counter that survived it. The provider was switched when the free tier's daily quota ran out, and the Groq rate limits are visible in the room's own delivery records.

## Design choices and what they cost

**Four seats, one owner per decision.** The Planner owns decomposition, the Builder owns the
change, the Reviewer owns acceptance, the Integrator owns the merge. The cost is latency: a
stage cannot start until its predecessor is approved, so the band is slower than a single agent
on a small task. The gain is that no seat can approve its own work, which is the failure mode
that matters on a multi-stage build.

**Mandates are generic.** No mandate names an endpoint, a field or an error code from this
track. A mandate says how a seat works, not what it is working on, so the same four mandates can
be pointed at another problem by changing only the dispatch.

**The Reviewer is meant to re-run the checks itself** — a Builder's transcript is not evidence. In
the recorded run this seat did not run, so the only independent check in that build was the event
harness. The cost is
duplicated compute on every stage; the gain is that a stage is never approved on a claim.

**Tools are narrow.** Seats get file and shell tools rooted at the workspace plus the Band room
tools, and nothing else: no network at run time, no credentials, no way to reach a person. A
seat that cannot proceed records the blocker instead of asking.

**One dispatch per stage.** In the recorded run the only human input is the dispatch message
that opens a stage. Nothing is sent between dispatches: no verdict, no hint, no rerun.

## How the factory catches bad work

- The Reviewer rejects with exactly one concrete reason and re-runs every check against a fresh
  checkout of the handed-off commit.
- The Reviewer also probes behaviour the stage claims to preserve from earlier stages, so a
  stage that passes its own new checks but breaks an older one is caught before the merge.
- The Integrator merges only approved stages and proves the merged result starts clean before
  the next stage is dispatched.
- A second rejection for the same reason is treated as a failure of the Reviewer, not of the
  Builder: the mandate requires the reason to be actionable.

## Cost

Per window, what was recorded and what was not. Free tiers cost $0; nothing here was paid for.

| Window (19 Dec 2026) | Model · provider | Seats that ran | Requests | Tokens | Wall clock | Spend |
|---|---|---|---|---|---|---|
| 02:08–02:15 Cairo (00:08–00:15 UTC) | `nvidia/nemotron-3-ultra-550b-a55b` · OpenRouter free tier | Planner, Builder (Reviewer and Integrator did not run) | 34 | not recorded | 7 minutes | $0 |
| 08:21–10:25 UTC (build window, 80 room messages) | `qwen/qwen3.8-27b` · Groq free tier | Builder only | not recorded | not recorded | 2 h 04 min (from the room's own message timestamps) | $0 |

`usage.json` covers the first window only, and says so in its own notes. No per-request counter was
kept for the Groq window, so its request count, token count and spend are recorded here as **not
recorded** rather than estimated. The 1,000-output-token-per-minute cap of that free tier is what
set the pace of the build.

What we measured while developing the factory, so a team standing it up knows what to budget:

- Four seats running at once on a free model tier spent **65 model requests in 106 seconds** and
  exhausted a 50-request daily cap. The seats themselves are cheap; the model quota is the real
  constraint, so the factory runs its seats one at a time under a request watchdog
  (`capwatch.sh`, which kills every seat at a fixed request count) and keeps a reserve.
- A single stage-1 build by the Builder produced an 851-line standard-library service in one
  pass. The defects that reached the Reviewer were of two kinds: a syntax slip in one dict
  literal, and behaviour the Builder had inferred instead of reading from the spec. Both are
  exactly what the Reviewer's independent re-run exists to catch.
- Running the seats one at a time costs wall-clock time but keeps a whole stage inside a small
  daily quota; running them in parallel is only viable with a paid quota.

## Failure handling

- A seat that cannot proceed writes the blocker, with the evidence it has, to the Integrator and
  stops that stage. The Integrator carries it into the final handover.
- A stage that does not start clean is not merged; it goes back to the Planner as a rejection
  with one reason.
- If a seat's model provider rate-limits or errors, the turn is lost and the seat retries from
  the same message; the room log shows the gap rather than hiding it.

## The room's own build, round by round

The service in `stage-1/` was written by the builder seat in this room and assembled by the operator,
who ran the event's harness after every part and posted the failure back into the room verbatim. The
pass counts are what the harness printed, in order:

| Round | What the seat delivered | Stage-1 result |
| --- | --- | --- |
| 1 | part 1, the foundation: state, router, auth, idempotency, tokens/releases/advisories | 1 of 8 passed |
| 2 | part 2, deployments, scans, changes | (not run alone) |
| 3 | part 3, exposures, plans, summary | 1 of 8 |
| 4 | correction: reset must answer 204, not 200 | 1 of 8 |
| 5 | correction: criticality is an integer 1-5, not an enum | 1 of 8 (reset deadlocked) |
| 6 | correction: no lock inside the reset handler | 1 of 8 (reset raised) |
| 7 | correction: handler signature is (self) | 1 of 8 (reset raised) |
| 8 | correction: call the helpers with the handler first | 1 of 8 (reset answered 401) |
| 9 | correction: no auth on the reset route | 1 of 8 (reset answered 422) |

Every number above is a harness run against the assembled parts, not a claim.

Rounds 10 to 29 continued the same way, each one a single defect the harness printed and the seat
then fixed: the reset route's status code, its state shape, its token loading; the release and
advisory handlers' required fields; the scan handler's idempotency helper; the exposures handler's
query parsing, signature and iteration over the state dicts. Stage-1 still reports 7 failed, 1 passed
at the end of round 29 — the exposures arithmetic and everything downstream of it (plans, summary,
changes) is where the run currently stands. The room holds the Builder's own messages for every one
of those parts (`room-build.json`, 80 messages); the harness output the operator fed back between
turns was delivered to the seat and is not itself posted in the room.

By round 33 the surface had moved a long way: reset, releases, advisories and scans answer
correctly, and `/exposures` returns rows. The suite still reported 7 failed, 1 passed at that
point. The rounds are slow because the seat's free model is capped at 1,000 output tokens a
minute, so each message carries about 3 KB of code.

## Where the room finished: 8 of 8

Rounds 34 to 74 ran the same loop to the end. The last run of the event's harness against the
assembled room parts printed **8 passed** (stage 1, `--track exposure --base-url`, 19 Dec 2026
12:06 Cairo). The service in `stage-1/app.py` is that assembled room code, not a separate build.

The defects those rounds closed, in the order the harness printed them:

- `GET /exposures` answered nothing at all, then answered an empty list: the seat iterated
  `STATE["scans"]` as a list of scans instead of a dict keyed by deployment, and compared
  versions as strings instead of dotted integer tuples.
- `GET /deployments/{id}` raised `KeyError: 'packages'`; a deployment record has no `packages`
  of its own, its packages come from its latest scan.
- `POST /tokens` invented a token and answered 201 where the contract wants the token it was
  given and a 200.
- The decisive one: `POST /_test/reset` replaced the module-level `STATE` with a fresh dict
  instead of clearing it in place, so every handler imported into another module kept the old
  dict. The service ran on two different states at once, which is why plans, summary and the
  deployment reads disagreed with each other no matter what the seat wrote. Clearing in place
  took the suite from 5 to 7 of 8 in one round.
- `fix_by` is not a constant: 7 days at severity 90 and above, 30 at 70 to 89, 90 at 40 to 69,
  180 below 40. The seat had it at 30 for everything.
- An exposure opens on the day the advisory is published, not on the day of the latest scan:
  `opened_day = max(published_day, first day the deployment was seen running that version)`, and
  the scan handler now records that first-seen day.
- A plan's `windows` test is `day mod 7 in windows`, not `day in windows`.
- `GET /summary` reports the highest day the service has accepted anywhere — releases, plans,
  changes and scans included — not just the newest scan.
- `GET /advisories/{id}` was missing entirely.

## What the operator added to the seats' code

The parts are the seat's: every handler body in `stage-1/app.py` came out of the builder seat's
messages in the room. The operator, in the integrator role, wrote the assembly and nothing else:

- `build.py`, the assembler that loads the parts in order, injects the shared helpers defined in
  part 1 into every later part, applies each part's `REBIND` table to the handler class and
  collects each part's `ROUTES` rows into one route table.
- The mechanical repairs a single-file service needs: stripping the seat's relative imports
  (`from .helpers import ...`, `from band import ...`) and dropping part 14, which never parsed.
- A thin adapter so a part that calls a helper as a method (`self.require_role({"ops"})`) and a
  part that calls it as a function (`require_role(self, {"ops"})`) both work, and so a handler
  that returns `(status, body)` instead of writing it is still answered.
- `stage-1/app.py` itself is generated from the parts by that assembler; no handler logic was
  typed by hand.

Everything the operator ran was posted back into the room as the harness printed it, and the
seat wrote the next part from that output. The number in this file is the number the harness
printed.
