# LLM-Assisted Fuzzing of Real-World C Parsers

{{cover}}

---

## One file, two hours: 43% of what the OSS-Fuzz corpus covers

A fuzzer mutates files and keeps those that reach new code. From one minimal file, it has to rediscover every format byte by byte.

- Mature projects have files collected over years
- New projects have nothing, and binary seeds are slow to write by hand

**Can a language model write the starting files, and how close does that come to years of continuous fuzzing?**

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
| Boundary values | 0, 1, max − 1, max, max + 1 requested for length, size and count fields; for example 2,147,483,647 ± 1 and 1,000 nested levels |
| Test data | 168 seeds per group for libarchive, 34 for cJSON; more for risky formats |

Each file is named after its partition, so coverage of the partitions is counted, not assumed.

---

## libarchive: LLM seeds nearly doubled the coverage

{{curve_libarchive}}

All 20 runs with LLM seeds beat all 10 runs from the minimal seed: A12 = 1.0, p = 3.2 × 10⁻⁵. The dictionary added nothing significant (p = 0.23).

---

## How close to the OSS-Fuzz corpus?

| Branches covered, as % of the OSS-Fuzz corpus | libarchive, 2 h | cJSON, 30 min |
|---|--:|--:|
| C0 one minimal file | 43% | 100% |
| C1 LLM seeds | 82% | 100% |
| C2 LLM seeds + dictionary | 84% | 100% |

- cJSON: every configuration gets there, but LLM seeds reach 98% in 2 seconds, the minimal file in 3 minutes
- libarchive: far behind on rar (51% against 83%), 7zip (55% against 78%) and tar (62% against 85%); C2 ahead on xar and cab
- Medians of 10 runs. The seeds for both targets cost $38 at list price

---

## Demo: 1,317 crash files, how many bugs?

Fuzzgoat is a parser with 6 known bugs, so every answer can be checked.

| | Crash files | Bugs found | Precision | Recall |
|---|--:|--:|--:|--:|
| libFuzzer, 5 minutes | 1,317 | 5 of 6 | 1.000 | 0.999 |
| AFL++, 8 runs | 100 | 6 of 6 | 0.887 | 1.000 |

Precision: of the pairs put in one group, how many are really the same bug. Recall: of the pairs with the same bug, how many are in one group.

`make demo`: fuzz for 20 seconds, group the crashes, shrink one, run the regression test.

---

## Crashes, and a parser outside OSS-Fuzz

- cJSON and libarchive, 80 runs: no crash that reproduces, no undefined behaviour
- 7 libarchive inputs did not finish in 5 minutes: a tar file under 4 KB that declares a sparse file of up to 10¹⁸ bytes, padded with zeros as documented. Data amplification (CWE-409), not reported
- Stage C on libconfuse, 6 hours: no memory error, but a new slow-input class — a small config input read in near-quadratic time (CWE-407). Only the LLM seeds reached it; to be reported privately

---

## AI wrote most of this. Why should you believe it?

Claude Code with Claude Opus 5.5 wrote most of the code, tests and documents. I decided the trade-offs and approved the plan.

| What the AI got wrong | What caught it |
|---|---|
| 13 rar archives with broken Huffman tables | Every seed runs through the real parser |
| A metric for cJSON that depended on one branch | AI agents that had not written the code |
| A table that could name the wrong winner | A second version, written from the plan |
| Triage that crashed on unusual output | Unit tests with real logs |

Before the experiment, AI agents reported 26 problems (3 refuted, 23 fixed). After it, they recomputed 697 numbers and found 28 errors.

---

## Lessons and conclusion

- The dangerous mistakes gave no error message: expert seeds loaded automatically, a missing program that looked like a crash
- Decide how to analyse the data before seeing it
- Limits: two targets, one model, short runs

For $38, a language model gives a short fuzzing campaign a large head start — a cheap starting corpus, not a replacement for a mature one.
