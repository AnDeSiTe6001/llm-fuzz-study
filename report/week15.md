# Week 15 progress report

{{author}}

**LLM-assisted fuzzing of real-world C parsers.** The project measures whether seeds and dictionaries written by a language model let a fuzzer cover more code, sooner, than a minimal seed, and how close they come to the corpus that OSS-Fuzz has built up over years.

## Status

| Work | Status | Issue |
|---|---|---|
| Pinned builds; test strategy | Done | #2, #3 |
| 10 groups of LLM seeds and dictionaries per target | Done; 2,014 of 2,020 seeds are usable | #4 |
| Experiment runner, coverage replay, analysis plan | Done, reviewed and frozen | #5, #6, #7 |
| Main experiment: 80 runs, about 13 hours | Running since 17 December, 20:41 | #8 |
| Crash triage, scored on Fuzzgoat | Done; cross-checked with AFL++ | #9 |
| CI: checks, regression tests, ClusterFuzzLite | Done | #10 |

## Test results

- All 202 unit and integration tests pass in CI.
- All 10 labelled Fuzzgoat inputs lead to the expected bug. Over 1,317 crash files from libFuzzer, the triage key has a precision of 1.000 and a recall of 0.999; over 100 files from AFL++, which found one more bug, 0.887 and 1.000.
- A commit without a change note was rejected by the git hook, by CI and by the merge script (#25).
- A rehearsal with two 20-minute runs per configuration worked from start to end. Its numbers only check the pipeline and are not part of the results:

| Branches covered, averaged over 20 minutes | C0 minimal seed | C1 LLM seeds | C2 LLM seeds + dictionary | C3 OSS-Fuzz corpus |
|---|---:|---:|---:|---:|
| cJSON | 472.5 | 483.1 | 483.8 | 484.0 |
| libarchive | 4,006 | 10,200 | 10,205 | 13,744 |

## Problems and decisions

- **Late start.** Implementation began on 17 December, so the eight weeks in the proposal are compressed. Runs last 2 hours instead of 4, but are repeated 10 times instead of 5, which detects smaller differences.
- **A misleading metric.** cJSON was to be compared by the time to reach a coverage threshold. A review showed that this depended on one branch, so both targets use the area under the coverage curve, as proposed.
- **Contamination.** The official OSS-Fuzz scripts load expert seeds and dictionaries automatically. The project builds its own image without them, and checks after every block that each run used only its own seeds.

## Next steps

Replay the main experiment and run the tests, try the pipeline on one parser outside OSS-Fuzz (Stage C), then write the report and prepare the demo for 21 December (#11, #13).

## Communication and logs

This is a one-person project. Issues and pull requests record the decisions; `docs/changes/` says for every change what was done, why, and how it was verified; GitHub Actions keeps the test logs. Claude Code wrote code and text under the author's direction, and agents that had not written the code reviewed it.
