# LLM-Assisted Fuzzing of Real-World C Parsers

{{author}}

Can a language model write the seeds and dictionary that a fuzzer needs, and how close does that come to years of expert work?

---

## A fuzzer is only as fast as its starting point

- A coverage-guided fuzzer mutates inputs and keeps those that reach new code.
- From a minimal file, it has to rediscover the format byte by byte.
- Mature projects have large corpora. New projects have nothing.

- **RQ1** Do LLM seeds and dictionaries reach more coverage, sooner?
- **RQ2** How far are they from the OSS-Fuzz corpus?
- **RQ3** Do they find anything in a parser outside OSS-Fuzz?

---

## Four configurations, differing only in what they start with

| | Seeds | Dictionary | Role |
|---|---|---|---|
| **C0** | One minimal valid file | none | Baseline |
| **C1** | Written by the LLM | none | Effect of seeds |
| **C2** | Same as C1 | Written by the LLM | Added effect of the dictionary |
| **C3** | OSS-Fuzz corpus | none | Expert reference |

10 runs each: 2 hours on libarchive, 30 minutes on cJSON. Eight runs execute together, two of each configuration, so heat and load affect all of them equally.

---

## The test strategy is the prompt

| Step | Result |
|---|---|
| Risk assessment | Complexity, 122 CVEs traced to their module, code C0 could not reach |
| Equivalence partitions | Format × valid, boundary, semantic, malformed, truncated, oversized |
| Boundary values | 0, 1, max − 1, max, max + 1 for each field width |
| Seeds per group | 168 for libarchive, 34 for cJSON; more for risky formats |

Each seed is named after its class, so partition coverage is counted, not assumed.

---

## The model writes a program, not the files

1. Prompt: harness source, partition table, number of seeds per class
2. The model writes a Python generator, which can compute lengths and checksums
3. The generator runs in a container without network
4. Every file runs once on the ASan build before it is accepted

10 independent groups per target. 2,014 of 2,020 requested seeds were usable. At list price, all calls together cost $38.

---

## Stage A: can we trust the crash counts?

Fuzzgoat has 4 planted bugs and 2 of its own. Switching one off shows which bug caused a crash, without looking at the triage key.

- 5 minutes of fuzzing: all 4 planted bugs, 1,317 crash files
- Precision 1.000, recall 0.999 on those files
- AFL++ found all 6 bugs: precision 0.887, because two share a function and an error type

Different bugs in the same function are merged, so we inspect one file per source line.

---

## TODO libarchive: result in one sentence

TODO curve_libarchive

---

## TODO cJSON: result in one sentence

TODO time_to_98_cjson

---

## TODO Distance from the expert corpus, and crashes

---

## TODO Stage C: libconfuse

---

## Testing the experiment found real mistakes

Reviewers who had not written the code looked for problems before the experiment started.

| Found | Would have caused |
|---|---|
| A cJSON metric that depended on one single branch | The wrong conclusion that LLM seeds do not help |
| One failing block stopped everything | A lost night |
| Contamination check that always failed | Real contamination going unnoticed |

---

## Limits

- Two targets, one model, one set of prompts
- Short runs: the results apply to fuzzing in CI, not to long campaigns
- The model may have learned from public corpora; we found no copied libarchive files
- Coverage is not the same as bugs

TODO conclusion

---

## Demo

`make demo`: find crashes in Fuzzgoat, group them, minimise one, and run the regression test.
