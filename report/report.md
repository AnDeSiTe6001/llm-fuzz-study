# LLM-Assisted Fuzzing of Real-World C Parsers

{{author}}

## 1. Introduction

A coverage-guided fuzzer mutates its inputs and keeps those that reach new code. How quickly it gets deep into a parser depends on where it starts: a good seed corpus and dictionary save it from having to rediscover the file format byte by byte. Mature projects have corpora built up over years of fuzzing. A project that is new to fuzzing has none, and writing seeds for a binary format by hand is slow.

This project measures whether a large language model can fill that gap. It asks three questions:

- **RQ1.** With the same time budget, do LLM-generated seeds and dictionaries reach more coverage, sooner, than a minimal seed?
- **RQ2.** How close do they get to the expert corpus that OSS-Fuzz has accumulated?
- **RQ3.** Does the same pipeline find anything in a parser that OSS-Fuzz does not cover?

The work has three stages. Stage A uses Fuzzgoat, a parser with planted bugs, to check the crash-triage pipeline against known answers. Stage B is the main experiment on cJSON, a small text parser, and libarchive, a large library that reads 13 archive formats and 9 compression layers. Stage C applies the pipeline to one parser outside OSS-Fuzz.

TODO main findings in three or four sentences.

## 2. Background and related work

**Evaluating fuzzers.** Klees et al. [1] showed that many fuzzing papers drew conclusions from too few runs, and asked for repeated trials, statistical tests and documented seeds. Schloegel et al. [2] updated this advice: at least 10 trials, an effect size, a correction for multiple comparisons, and separate reporting of the coverage of the initial seeds. They also point out that 3 trials can never give a significant result. This is why the proposed 5 runs of 4 hours became 10 runs of 2 hours. Holl et al. [3] describe how coverage measurement itself can lose data, for example because LLVM writes its profile only when a process exits normally. The replay tool therefore detects failed batches and repeats them file by file.

**Seeds written by a model.** SeedMind [4] asks the model for a program that generates seeds and, depending on the model, reaches 72% to 89% of the coverage of the default seed corpora. G2Fuzz [5] does the same for non-textual formats. SeedAIchemy [6] generates a new corpus for every trial, so that the variation of the model is part of the measurement; this project does the same. Black et al. [7] found that the choice of model changes coverage by up to 16%, while temperature and prompt style hardly matter. LLAMAFUZZ [8] uses a fine-tuned model to mutate inputs during fuzzing.

**Dictionaries.** FuzzingDriver [9] extracts tokens from the source code and reached more coverage than Google's dictionaries on all six programs it was tested on. Dictionaries written by a model are not new either: ATLANTIS [10], which won the AIxCC final, includes them, but reports that they contributed nothing to its score.

**What this project adds.** It separates the effect of the dictionary from that of the seeds by pairing runs that share the same seeds. It compares both with a minimal seed and with the corpus that OSS-Fuzz has accumulated. And the request to the model is not a list of examples but a test strategy, so the partitions that the seeds cover can be counted.

## 3. Test strategy

The strategy was written before any seeds were generated, because it is also the specification the model receives. It decides where testing effort goes; the seed plan in `seeds/plan.toml` is computed from it.

### 3.1 Risk assessment

Each format gets 1 to 3 points for each of three measured factors, and the level follows from the total. No step relies on opinion.

| Factor | Data source | libarchive: 3 points / 2 points | cJSON: 3 points / 2 points |
|---|---|---|---|
| Complexity | Number of branch decisions in the source | 500 / 100 or more | 40 / 20 or more |
| Fault history | CVEs, plus fixes from the last two years without a CVE | 10 / 3 or more | 3 / 2 or more |
| Hard to reach | Branches still uncovered after 10 minutes from a minimal seed | 800 / 200 or more | not used |

{{risk}}

Every CVE was traced to the module that contained the fault. This changed the picture in two ways. Of the 20 cJSON CVEs, 11 are in functions that the fuzz harness never calls, so counting all of them would have overstated the risk. Of the 102 libarchive CVEs, 74 are in modules the harness does reach, and 40 of those are out-of-bounds reads or writes. That is why AddressSanitizer is the main oracle.

### 3.2 Equivalence partitioning

The input space is divided into format × class. Inputs in one cell are expected to take similar paths, so each cell needs at least one seed, and riskier formats get more.

| Class | Meaning | High | Medium | Low |
|---|---|--:|--:|--:|
| valid | Well-formed; the parser reads all of it | 4 | 2 | 1 |
| boundary | A length, size, count or nested field at a limit | 2 | 1 | 1 |
| semantic | Well-formed but contradictory: wrong checksum, length that does not match the data | 1 | 1 | 1 |
| malformed | Syntax error: bad signature, illegal field value, missing block | 1 | 1 | 1 |
| truncated | Cut off inside a header or inside the data | 1 | 1 | 1 |
| oversized | Declares far more data, entries or memory than it contains | 1 | 1 | 1 |
| Seeds per format | | 10 | 7 | 6 |

This gives 168 seeds per group for libarchive and 34 for cJSON. The file name of a seed is its class, for example `tar.valid__gnu-long-name`, so coverage of the partitions can be counted rather than assumed.

### 3.3 Boundary value analysis

| Item | Boundary values |
|---|---|
| Length, size and count fields | 0, 1, max − 1, max, max + 1, for the width and byte order of the field |
| cJSON nesting | Exactly at the limit of 1,000 levels |
| cJSON numbers | Limits of a double, very long digit strings, extreme exponents |
| Archive headers | Octal and base-256 numbers, negative times, names that exactly fill their field |

Boundary values are used in two places: the seeds of class `boundary`, and the numeric tokens in the dictionaries.

### 3.4 Test cases and oracles

Every input the fuzzer generates is a test case, so verdicts must be automatic.

| Verdict | Oracle |
|---|---|
| Out-of-bounds access, use after free, double free | AddressSanitizer |
| Integer overflow and other undefined behaviour | UBSan, by replaying the final corpora |
| Infinite loop or extreme slowness | One input running longer than 10 seconds |
| Excessive allocation | One process using more than 1.5 GB |

## 4. Method

### 4.1 Generating seeds and dictionaries

The model does not write seed files directly. It writes a Python program that writes them, because binary formats need exact lengths and checksums that only a program can compute reliably.

1. The prompt contains the harness source, the partition table and the number of seeds wanted in each class. It never mentions the OSS-Fuzz corpus.
2. `claude-opus-5-5` is called through `claude -p` with effort `medium`, without tools, project settings or memory. Every call is a new conversation.
3. The program runs in a container that has no network and a read-only file system, for at most 60 seconds.
4. Every file it produces runs once on the ASan build. A file becomes a seed if its name belongs to a class, it is at most 64 KiB and it finishes within a second. If fewer than 80% qualify, the response is rejected and the call is repeated, up to three times.
5. Dictionary tokens must be valid for libFuzzer; the fuzzer then loads the file once to confirm the count.

This was repeated 10 times per target, which gives 10 independent groups of seeds and dictionaries.

### 4.2 Experiment

| Configuration | Seeds | Dictionary | Purpose |
|---|---|---|---|
| C0 | One minimal valid input | none | Baseline |
| C1 | LLM group i | none | Effect of the seeds |
| C2 | The same LLM group i | LLM group i | Added effect of the dictionary |
| C3 | Public OSS-Fuzz corpus | none | Expert reference |

Each configuration was run 10 times per target, for 2 hours on libarchive and 30 minutes on cJSON, which stops making progress much earlier. Run i of C1 and run i of C2 use the same group of seeds and differ only in the dictionary.

All configurations use the same libFuzzer build and flags, and continue after crashes, timeouts and out-of-memory errors. Each run gets one CPU, 1.8 GB of memory and no network. Eight runs, two per configuration, form a block that executes at the same time, so temperature and load affect all configurations equally. If any of the eight is interrupted, for example because the laptop sleeps, the whole block is repeated.

The image contains no expert seeds or dictionaries, because the official OSS-Fuzz scripts load them automatically and would contaminate C0 and C1. After every block, a check confirms that only C2 loaded a dictionary and that every run started from the intended seeds.

### 4.3 Measurement and statistics

The corpus of each run is replayed on a separate build with clang source-based coverage, in the order in which the fuzzer saved the files. Only code of the library itself counts. Replaying the C3 corpus reproduces the numbers in the official OSS-Fuzz coverage report to within 0.35%.

The primary metric for both targets is the area under the coverage curve (AUC): the number of branches covered, averaged over the whole run. The earlier a branch is covered, the more it counts.

The analysis plan was fixed before the experiment started and is tagged `campaign-frozen`. It has three two-sided comparisons per target. C1 and C2 are each compared with C0 by an exact Mann-Whitney U test. C2 is compared with C1 by an exact Wilcoxon signed-rank test, because the runs are paired. P-values are corrected with Holm's method within each target, and the effect size is Vargha-Delaney A12. Because A12 ignores pairs, the report also gives the number of pairs in which C2 is higher than C1. RQ2 is answered descriptively. The tests were run once, after all the data had been measured.

The exact tests are implemented in `experiment/stats.py`, because SciPy falls back to a normal approximation when there are ties. They agree with SciPy on 800 random cases without ties. A second implementation, written by a reviewer from the analysis plan alone, gives the same results on 70 data sets.

## 5. Stage A: can the triage be trusted?

Fuzzers report thousands of files for one bug. Before counting unique crashes in the main experiment, the triage needs a measured error rate.

**Method.** A crash is replayed once, and its key is the target, the error type, read or write, and the top three functions that belong to the target. Fuzzgoat has 4 planted bugs, and 2 more that come from the original json-parser. Each of the 6 can be switched off at compile time. If switching off one bug makes a crash disappear or change, that bug is its true cause. This labelling never looks at the key, so it can be used to score the key.

**Result.** Five minutes of fuzzing found all 4 planted bugs and produced 1,317 crash files. Scored over pairs of files, the key had a precision of 1.000 and a recall of 0.999. This precision is optimistic, because one of the two json-parser bugs did not appear in that run. With the 10 hand-written inputs, which cover all 6 bugs, precision drops to 0.40 and recall to 0.80: the key merges bugs that crash in the same functions. The project therefore reports the key as the number of unique crashes, but picks the files for manual inspection with a finer key that adds the source line.

**Minimisation.** Nine crashes were reduced while checking at every step that the key stayed the same. All nine kept their true cause. libFuzzer's own minimiser turned three of them into a different bug, because it compares only the function at the top of the stack; the check caught all three.

**Cross-check with AFL++.** Eight AFL++ runs of the same length produced 100 crash files and found all 6 bugs, including the one that libFuzzer had missed. The key merged the two json-parser bugs, which are both out-of-bounds reads in the same function, so its precision fell to 0.887 at a recall of 1.000. The finer key kept them apart (1.000 and 0.967). The triage therefore does not depend on the fuzzer, and the caution about its precision was justified.

## 6. Stage B: results

### 6.1 The generated seeds

{{seeds}}

Almost every requested seed was usable: all 340 for cJSON and 1,674 of 1,680 for libarchive. The parsers fully accept 71% and 38% of them. Rejection is expected for the classes that test error handling. In class `valid`, 13 cJSON seeds are rejected only because of an option bit that the pipeline adds, while 88 libarchive seeds fail for various reasons, including real mistakes by the model, most often in the Huffman tables of rar.

One libarchive seed put the library into an infinite loop. The cause is the same as in the public and still open issue libarchive #3789, so it is not a new finding; the seed was removed.

**Memorisation.** The model may have seen the public corpus during training. Each seed was compared with every file in C3. No libarchive seed is identical to one of them, and the highest similarity is 0.288. For cJSON, 7 seeds are identical, and all 7 are exactly 1,000 nested arrays. That is the boundary value of the nesting limit, and there is only one obvious way to write it.

### 6.2 Coverage over time (RQ1)

TODO

### 6.3 Distance from the expert corpus (RQ2)

TODO

### 6.4 Crashes

TODO

## 7. Stage C: a parser outside OSS-Fuzz (RQ3)

**Target.** libconfuse is a C library that reads configuration files. Its parser has about 4,500 lines and handles typed values, lists, nested sections, escape sequences and three kinds of comments. When it was chosen, on 17 December 2026, OSS-Fuzz had no such project and the libconfuse repository contained no fuzz harness.

**Setup.** The harness was written for this project. It parses each input twice, once with strict and once with lenient options, and prints the result if parsing succeeded. The `include()` function is left out, because it opens any file that the input names. Without an expert corpus there is no C3, and one night is not enough for a third configuration, so only C0 and C2 are compared: 8 runs each, 3 hours per run. The results are described, not tested.

TODO results of stage C.

## 8. Testing the project itself

A wrong experiment is worse than none, so the pipeline was tested like a product.

| Level | What it checks |
|---|---|
| Unit tests | Statistics, grouping rules, dictionary format and the document generator, all against known answers |
| Integration tests | Real processes in a Linux container: kill one of the runners, and the whole block must be repeated |
| System test | `make smoke` runs fuzzing, contamination check, coverage, statistics and report at a small scale |
| Regression | Every pull request replays the 10 labelled Fuzzgoat inputs and fuzzes both targets for 5 minutes |
| Gate | A commit that changes code without a change note is rejected by a git hook and by CI |

Before the freeze, independent reviewers that had not written the code examined the runner, the measurement, the seed pipeline and the validity of the design. Every finding was then checked by another reviewer who tried to refute it. The most useful ones were:

| Finding | What would have happened |
|---|---|
| cJSON was to be compared by the time to reach a coverage threshold. Below 99% of C3, C1 and C2 almost always tied; at 100%, the result depended on one branch | The report would probably have said that LLM seeds do not help on cJSON, although they reach 98% of C3 within seconds. The metric went back to AUC, as proposed |
| One block that failed 8 times stopped the whole experiment | A laptop that slept a few times would have lost the rest of the night |
| The contamination check always failed, because of unused files shipped with the sources | A real contamination would not have been noticed |
| Peak memory came from a counter of the whole container | Each run would have inherited the maximum of earlier runs |
| Tests were reported even with too few runs | Three blocks would have been enough to print a "significant" result |
| For the paired comparison, the better side was read from A12, which ignores the pairs | In rare cases, the table would have named the wrong side |

## 9. Threats to validity

**Internal.** The experiment ran on one laptop, where temperature and load vary; blocks spread this over all configurations. libFuzzer's fork mode saves new inputs only at the end of a job, so the time resolution equals the job length: about 18 seconds after 3 minutes and about 2 minutes at the end of a 2-hour run. Loading the 25,520 files of the libarchive C3 corpus takes more than 2 minutes, but its coverage counts from time 0, so its curve is too favourable at the start. C3 is used only as a reference.

**Construct.** Coverage is not bugs. Böhme et al. [11] found a strong correlation between the two, but no strong agreement on which fuzzer is better. On cJSON, the gap between C1 and C2 comes mostly from one branch, the check for an object at the nesting limit, so the effect of the dictionary there should not be generalised. The choice of AUC for cJSON was made after seeing trial runs, in which AUC ranked C2 above C1 above C0. Those runs are not part of the results.

**External.** There are two targets, one model and one set of prompts. Runs are far shorter than the recommended 24 hours [1, 2], so the conclusions apply to short campaigns, such as fuzzing in CI. The 10 groups capture the variation of the model's output, not of the prompt.

**Contamination by training data.** The comparison with C3 detects copied files. It cannot show that the model learned nothing from them.

## 10. Project execution

The proposal spread the work over eight weeks. In fact it was done between 17 and 21 December, and the commit dates show this. Three early decisions made it fit: shorter but more numerous runs, one fuzzing engine for the main experiment, and at most one night for Stage C.

| Date | Work |
|---|---|
| 17 December | Pinned builds, test strategy, 20 groups of seeds, experiment runner, measurement, statistics, crash triage, review and rehearsal. Design frozen and main experiment started in the evening |
| 18 December | Main experiment finished; TODO |

TODO rest of the timeline.

**Tracking.** The work was planned as 14 GitHub issues in 5 milestones. Every change went through a pull request, which a script merges only after CI has passed. A commit that changes anything outside the documentation must also add a note saying what was done, why, and how it was verified; a git hook and CI reject it otherwise. A generator turns these notes, the design and the results into one HTML page, `docs/index.html`, so the documentation is never behind the code.

**Review.** In a one-person project nobody else can approve a pull request. Independent review came from agents that had not written the code (Section 8), and each pull request lists what was checked.

**Use of AI.** Claude Code wrote most of the code and text under the author's direction, and the commit messages say so. The author decided the trade-offs in the design, such as the number and length of the runs, and approved the plan before the implementation started. The seeds came from separate calls to the same model, which had no access to this repository.

**Cost.** Generating the seeds took 63 model calls. At list price they would cost $38.47, of which $35.64 is for libarchive, where the model writes programs for 22 formats. The main experiment used 100 CPU hours on a laptop.

## 11. Conclusion

TODO

## References

1. G. Klees, A. Ruef, B. Cooper, S. Wei, M. Hicks. [Evaluating Fuzz Testing](https://arxiv.org/abs/1808.09700). CCS 2018.
2. M. Schloegel et al. [SoK: Prudent Evaluation Practices for Fuzzing](https://arxiv.org/abs/2405.10220). IEEE S&P 2024.
3. T. Holl, L. Weiß, K. Borgolte. [The Things That Count: Coverage Evaluation Under the Microscope (Registered Report)](https://www.ndss-symposium.org/wp-content/uploads/fuzzing2026-30.pdf). FUZZING workshop at NDSS 2026.
4. W. Shi, Y. Zhang, X. Xing, J. Xu. [Harnessing Large Language Models for Seed Generation in Greybox Fuzzing](https://arxiv.org/abs/2411.18143). arXiv 2411.18143, 2024.
5. K. Zhang, Z. Li, D. Wu, S. Wang, X. Xia. [Low-Cost and Comprehensive Non-textual Input Fuzzing with LLM-Synthesized Input Generators](https://arxiv.org/abs/2501.19282). USENIX Security 2025.
6. A. Wen et al. [SeedAIchemy: LLM-Driven Seed Corpus Generation for Fuzzing](https://arxiv.org/abs/2511.12448). arXiv 2511.12448, 2025.
7. G. Black, V. M. Vaidyan, G. Comert. [Evaluating Large Language Models for Enhanced Fuzzing: An Analysis Framework for LLM-Driven Seed Generation](https://doi.org/10.1109/access.2024.3484947). IEEE Access, 2024.
8. H. Zhang, Y. Rong, Y. He, H. Chen. [LLAMAFUZZ: Large Language Model Enhanced Greybox Fuzzing](https://arxiv.org/abs/2406.07714). AST 2026.
9. A. Ale Ebrahim, M. Hazhirpasand, O. Nierstrasz, M. Ghafari. [FuzzingDriver: the Missing Dictionary to Increase Code Coverage in Fuzzers](https://arxiv.org/abs/2201.04853). SANER 2022.
10. T. Kim et al. [ATLANTIS: AI-driven Threat Localization, Analysis, and Triage Intelligence System](https://arxiv.org/abs/2509.14589). arXiv 2509.14589, 2025.
11. M. Böhme, L. Szekeres, J. Metzman. [On the Reliability of Coverage-Based Fuzzer Benchmarking](https://doi.org/10.1145/3510003.3510230). ICSE 2022.
