# LLM-Assisted Fuzzing of Real-World C Parsers

{{cover}}

---

## TODO hook: what C0 still has not reached after 2 hours

A fuzzer mutates files and keeps those that reach new code. From one minimal file, it has to rediscover every format byte by byte.

- Mature projects have files collected over years
- New projects have nothing, and binary seeds are slow to write by hand

**Can a language model write the starting files, and how close does that come to years of expert work?**

---

## The approach

{{pipeline}}

Eight runs execute together, two of each configuration, so heat and load affect all of them equally.

---

## The test strategy is the prompt

| Step | In this project |
|---|---|
| Risk assessment | 22 formats scored by complexity, past CVEs, and code the minimal seed could not reach |
| Equivalence partitioning | Format × valid, boundary, semantic, malformed, truncated, oversized |
| Boundary values | 0, 1, max − 1, max, max + 1 for every field width |
| Test data | 168 seeds per group for libarchive, 34 for cJSON; more for risky formats |

Each file is named after its partition, so coverage of the partitions is counted, not assumed.

---

## TODO libarchive: result in one sentence

TODO curve_libarchive

---

## TODO cJSON and the distance from the experts

TODO

---

## Demo: 1,000 crash files, how many bugs?

Fuzzgoat is a parser with 6 known bugs, so every answer can be checked.

| | Crash files | Bugs found | Precision | Recall |
|---|--:|--:|--:|--:|
| libFuzzer, 5 minutes | 1,317 | 5 of 6 | 1.000 | 0.999 |
| AFL++, 8 runs | 100 | 6 of 6 | 0.887 | 1.000 |

`make demo`: fuzz for 20 seconds, group the crashes, shrink one, run the regression test.

---

## TODO Crashes in real software, and a parser outside OSS-Fuzz

TODO

---

## AI wrote most of this. Why should you believe it?

| What the AI got wrong | What caught it |
|---|---|
| 88 "valid" archives that the parser rejects | Every seed runs through the real parser |
| A metric for cJSON that depended on one branch | Reviewers that had not written the code |
| A table that could name the wrong winner | A second implementation, written from the plan alone |
| Triage that crashed on unusual output | Unit tests with real logs |

Reviewers reported 26 problems before the experiment. A second round refuted 3; the other 23 were fixed.

---

## Lessons and conclusion

- The dangerous mistakes gave no error message: expert seeds loaded automatically, a missing program that looked like a crash
- Decide how to analyse the data before seeing it
- Limits: two targets, one model, short runs

TODO conclusion in one sentence.
