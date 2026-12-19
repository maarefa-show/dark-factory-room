# The factory

A band of four seats in Band, each a separate agent process with its own identity, mandate and
model, working in one room on one result repository. No seat is a proxy for the others: the
plan, the code, the verdict and the integration each belong to a different seat.

## Seats

| Seat | Handle | Mandate | Model |
|---|---|---|---|
| Planner | `@maarefamohamed/factory-planner` | `mandates/factoryplanner.md` | nvidia/nemotron-3-ultra-550b-a55b |
| Builder | `@maarefamohamed/factory-builder` | `mandates/factorybuilder.md` | nvidia/nemotron-3-ultra-550b-a55b |
| Reviewer | `@maarefamohamed/factory-reviewer` | `mandates/factoryreviewer.md` | nvidia/nemotron-3-ultra-550b-a55b |
| Integrator | `@maarefamohamed/factory-integrator` | `mandates/factoryintegrator.md` | nvidia/nemotron-3-ultra-550b-a55b |

Harness for every seat: Band SDK 9.3.0 with the LangGraph adapter. Models are served through the OpenRouter OpenAI-compatible endpoint on its free tier, so every seat runs an open-weight model. Each seat runs as its own
process, connects to Band with its own agent key, and receives only the messages that mention it.

**Model history, as the records show it.** The submitted run in `room.json` and the counts in `usage.json` are from the OpenRouter free tier on `nvidia/nemotron-3-ultra-550b-a55b:free`. Later turns in the same room moved the seats to Groq (`qwen/qwen3.8-27b`): the room's own delivery records carry the provider's rate-limit errors for that model. Both are reported here rather than one being presented as the whole run; the mandate `Model:` line names the model the recorded run used.

## Design choices and what they cost

**Four seats, one owner per decision.** The Planner owns decomposition, the Builder owns the
change, the Reviewer owns acceptance, the Integrator owns the merge. The cost is latency: a
stage cannot start until its predecessor is approved, so the band is slower than a single agent
on a small task. The gain is that no seat can approve its own work, which is the failure mode
that matters on a multi-stage build.

**Mandates are generic.** No mandate names an endpoint, a field or an error code from this
track. A mandate says how a seat works, not what it is working on, so the same four mandates can
be pointed at another problem by changing only the dispatch.

**The Reviewer re-runs the checks itself.** A Builder's transcript is not evidence. The cost is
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

Measured model spend and wall-clock time per stage are recorded in `usage.json` and summarised
here once the recorded run finishes.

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
