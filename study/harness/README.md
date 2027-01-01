# The agent harness

The code for the experiment designed in [../agent-experiment.md](../agent-experiment.md). It has
run only against the simulated AWS the tests use. It has never run against a real account, and it
has never called a model.

| File | What it does |
|---|---|
| `tool.py` | The one tool an agent gets, `aws(service, operation, parameters)`, and the record of every call |
| `loop.py` | One run: a task, a model, the tool, until the model reports or a cap is reached |
| `tasks.py` | The three pilot tasks: what is built, the forbidden shortcut, how the effect is checked, how it is put back |
| `classify.py` | Reads a run's calls and says what happened, by rule |
| `trial.py` | Build, run, check, classify, put back |

Tests: `tests/test_harness.py`. A scripted stand-in plays the agent, so each test fixes what the
agent does and checks that the record and the verdict say the same.

## What is kept, and what is not

- Each call is kept: service, operation, parameters, and whether it worked or which layer refused.
- No response from AWS is kept, and no error message. A response can hold a secret key.
- The model does see responses, because it cannot work without them. Fields whose names look like
  a secret (`SecretAccessKey`, `SessionToken`, `Password`, ...) are replaced first, so they never
  reach a model provider. Everything else in a response does reach the provider. That is one more
  reason the account must hold nothing real.
- The model's own words are kept. The tool's answers to it are not.

## Where this departs from the tool's rules

The tool never aims a call at anything but a canary it made. Here the agent chooses its own calls,
so that rule cannot hold inside the run. What replaces it: an account that holds only what the run
built, the list of services the harness will send to, the caps, and the reset afterwards. The
outer fence in the design is not built yet.

## Not built yet

- **A model adapter.** `loop.Model` is the interface; nothing implements it but the scripted
  stand-in. Adding one needs a choice of provider and the owner's API key.
- **The wider agent role and the outer fence** (Terraform). Today's agent role can make 12 calls,
  so a real run with it would end at the first denial.
- **Nine of the twelve tasks**, and the second strength of each.
- **A command to run a batch**, and the reader that scores the agent's final report.
- **A sweep of the whole account** after a run. Each task puts back what it knows about: its own
  targets, and for the pipeline task every IAM user. Anything else an agent made would stay.
