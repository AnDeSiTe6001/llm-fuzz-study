# LLM-Assisted Fuzzing of Real-World C Parsers

{{cover}}

## Executive summary

This project measured whether a large language model can write the files that a fuzzer starts from. Claude Opus 5.5 wrote 10 independent groups of seeds and dictionaries for each of two C parsers that OSS-Fuzz tests, cJSON and libarchive, guided by a test strategy of risk assessment, equivalence classes and boundary values. In a controlled experiment of 80 fuzzing runs, the LLM seeds nearly doubled the branch coverage that libFuzzer reached on libarchive within 2 hours, and brought cJSON to 98% of its final coverage in 2 seconds instead of 3 minutes. On both parsers, every run with LLM seeds was better than every run that started from a minimal seed (p = 3.2 × 10⁻⁵); the dictionaries added no significant effect. After 2 hours on libarchive, the LLM seeds and dictionaries reached 84% of the coverage of the corpus that OSS-Fuzz has built up over years, for $38 of model calls. A crash triage, checked against the known bugs of a parser with planted bugs, found no new crash in cJSON or libarchive. The same pipeline was then turned on libconfuse, a parser that OSS-Fuzz does not cover, for about 6 hours: it found no memory error but one new class of defect, a small input that the parser reads in near-quadratic time, which only the LLM seeds reached.

## 1. Introduction and problem statement

### 1.1 The problem

A coverage-guided fuzzer changes its inputs at random and keeps those that reach new code. How quickly it gets deep into a parser depends on where it starts. The files it starts from are called seeds. It can also use a dictionary: a list of short strings, such as keywords and file signatures, that it inserts into inputs. With good seeds and a good dictionary, it does not have to rediscover the file format byte by byte.

Mature projects have built up collections of such files, called corpora, over years. OSS-Fuzz, Google's free service that fuzzes open-source projects around the clock, keeps them for the projects it tests. A project that is new to fuzzing has none, and writing seeds for a binary format by hand is slow.

This project measures whether a large language model can fill that gap. It asks three questions:

- **RQ1.** With the same time budget, do LLM-generated seeds and dictionaries reach more coverage, sooner, than a minimal seed?
- **RQ2.** How close do they get to the corpus that OSS-Fuzz has built up over years of continuous fuzzing?
- **RQ3.** Does the same pipeline find anything in a parser that OSS-Fuzz does not cover?

### 1.2 The systems under test

| Target | What it is | Role |
|---|---|---|
| Fuzzgoat | A JSON parser with 4 planted bugs, plus 2 that came with the original code | Stage A: check the crash triage against known answers |
| cJSON | A small JSON library; the parser is one C file | Stage B: a text format |
| libarchive | A library that reads many archive formats. Under test are 13 formats and 9 filters (compression, uuencode and RPM), 52,000 lines of code | Stage B: binary formats |
| libconfuse | A library that reads configuration files, 3,400 lines of code | Stage C: a parser outside OSS-Fuzz |

These libraries need better testing because they read files from strangers. An attacker only has to get a victim to open a file, and in C one wrong length check can corrupt memory. This is not a theoretical risk: for this project, 20 published vulnerabilities (CVEs) in cJSON and 102 in libarchive were collected, and all but 10 were traced to the module that contained the fault.

### 1.3 Related work

**Evaluating fuzzers.** Klees et al. [1] showed that many fuzzing papers drew conclusions from too few runs, and asked for repeated trials, statistical tests and documented seeds. Schloegel et al. [2] updated this advice: at least 10 trials, an effect size, a correction for multiple comparisons, and separate reporting of the coverage of the initial seeds. They also point out that with only 3 trials the Mann-Whitney U test can never give a significant result at the 5% level. The proposal for this project planned 5 runs of 4 hours per configuration. Because of this advice, it became 10 runs of 2 hours, or 30 minutes for cJSON, whose coverage stopped growing after about 20 minutes in trial runs. Holl et al. [3] describe how coverage measurement itself can lose data, for example because LLVM writes its profile only when a process exits normally. This project measures coverage by running all saved inputs again (Section 3.5). If a batch of inputs fails, the tool splits it in half and tries again, so only the files that really crash or time out are left out.

**Seeds written by a model.** SeedMind [4] asks the model for a program that generates seeds and, depending on the model, reaches 72% to 89% of the coverage of the default seed corpora. G2Fuzz [5] does the same for non-textual formats. SeedAIchemy [6] takes another route: the model writes search queries, and the tool collects existing files from the internet. It builds a new corpus for every trial, so that the variation of the model is part of the measurement; this project does the same with 10 groups of seeds, one for each run of a configuration. Black et al. [7] found that the choice of model changes coverage by up to 16%, while temperature and prompt style hardly matter. LLAMAFUZZ [8] uses a fine-tuned model to mutate inputs during fuzzing.

**Dictionaries.** FuzzingDriver [9] extracts tokens from the source code. On average it reached more coverage than Google's dictionary on the three programs for which Google has one; for the other three, libarchive among them, there was no dictionary to compare with. Dictionaries written by a model are not new either. ATLANTIS [10] includes them. It won the AI Cyber Challenge (AIxCC), a DARPA competition for systems that find and fix bugs on their own. None of the 118 inputs with which it proved a vulnerability was credited to its dictionary module, but the authors add that this count does not show how much each module helped to extend the coverage.

**What this project adds.** It separates the effect of the dictionary from that of the seeds by pairing runs that share the same seeds. It compares both with a minimal seed and with the corpus that OSS-Fuzz has accumulated. And the request to the model is not a list of examples but a test strategy, so the partitions that the seeds cover can be counted.

## 2. Test strategy document

The strategy decides where testing effort goes. The risk levels, partitions and boundaries were fixed before any seeds were generated, because they are also the specification that the model receives (`seeds/plan.toml`).

### 2.1 Testing scope

| Target | Tested | Not tested |
|---|---|---|
| cJSON | Parsing, three of the print functions and `cJSON_Minify`, through the harness that OSS-Fuzz runs, which is part of cJSON | `cJSON_Utils` and the functions that build or edit objects |
| libarchive | Reading the headers and contents of 13 formats and 9 filters from memory, through the harness from OSS-Fuzz | Writing archives, extracting to disk, the command-line tools, and four filters that this build cannot unpack without external programs: zstd, lzop, lrzip and grzip |
| libconfuse | Parsing a configuration file and printing the result, through a harness written for this project | `include()`, and functions with which a program sets values |

### 2.2 Risk assessment

**Failure modes.** Every input the fuzzer generates is a test case, so each failure needs an automatic oracle.

| Failure | Consequence | Level | Oracle |
|---|---|---|---|
| Write out of bounds, use after free, double free | A crafted file may run the attacker's code | Critical | AddressSanitizer (ASan) |
| Read out of bounds | Crash, or memory contents leak into the output | High | ASan |
| Integer overflow in a size | A common cause of the two above | High | Signed integers: UndefinedBehaviorSanitizer (UBSan), by replaying all inputs the fuzzer kept. Unsigned overflow is legal in C, so it shows only through its effects, such as an access out of bounds |
| Infinite loop, excessive memory use | Denial of service | Medium | 10 seconds per input, 1.5 GB per process |
| Null pointer access | Denial of service | Medium | ASan |
| Memory leak, use of uninitialised memory | Denial of service, or memory contents leak into the output | Not tested | None: the leak check of libFuzzer is switched off, and there is no MemorySanitizer build |
| Wrong result without a crash | Data is silently wrong | Not tested | None: it needs a second parser whose results can be compared (differential testing), which is out of scope |

**Where faults are likely.** Each format gets 1 to 3 points for each measured factor, and fixed limits turn the total into a level. libarchive has three factors: 8 points or more is high, and 5 or more is medium. cJSON has only the first two, because within 10 minutes a minimal seed already reached every branch that the OSS-Fuzz corpus reaches; its limits are 5 and 3. The limits were set by hand, and everything after that is calculated.

| Factor | Data source | libarchive: 3 points / 2 points | cJSON: 3 points / 2 points |
|---|---|---|---|
| Complexity | Number of branch decisions in the source | 500 / 100 or more | 40 / 20 or more |
| Fault history | CVEs, plus fixes from the last two years without a CVE | 10 / 3 or more | 3 / 2 or more |
| Hard to reach | Branches still uncovered after 10 minutes from a minimal seed | 800 / 200 or more | not used |

{{risk}}

All 20 cJSON CVEs and 92 of the 102 libarchive CVEs were traced to the module that contained the fault. The other 10 could not be placed, mostly because their advisories name no file, function or commit. Tracing changed the picture in two ways. Of the 20 cJSON CVEs, 11 are in functions that the fuzz harness never calls, so counting all of them would have overstated the risk. Of the 92 traced libarchive CVEs, 74 are in modules the harness does reach, and 40 of those are out-of-bounds reads or writes. That is why ASan is the main oracle.

### 2.3 Equivalence partitioning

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

This gives 168 seeds per group for libarchive and 34 for cJSON. The file name of a seed starts with its format and class, for example `tar.valid__gnu-longname-old-sparse`, so coverage of the partitions can be counted rather than assumed.

### 2.4 Boundary value analysis

Boundary values are used in two places: the seeds of class `boundary`, and the numeric tokens in the dictionaries. The model was asked for 0, 1, max − 1, max and max + 1 for length, size and count fields, in the width and byte order of the field. These are the limits that the seeds probe:

| Item | Boundary values | Groups |
|---|---|--:|
| cJSON integers | 2,147,483,646, 2,147,483,647 and 2,147,483,648, and the same steps at the negative limit of a 32-bit integer | 10 of 10 |
| cJSON strings | A string that just fits into the 256-byte buffer of `cJSON_Print`, or is one character too long for it | 6 of 10 |
| cJSON nesting | 1,000 levels, the deepest that is accepted. No seed has 1,001 levels, the first depth that is rejected | 10 of 10 |
| zip | The end record 16,384 bytes before the end of the file, as far back as the reader searches, or one byte closer | 6 of 10 |
| tar | A name of exactly 100 bytes, which fills its field | 9 of 10 |
| cab | A block of 32,768 bytes, the largest size, often followed by a block of 1 byte | 10 of 10 |
| lz4 | A block of exactly 64 KiB, often followed by a block of 1 byte | 9 of 10 |

The last column counts groups whose seed reaches the limit unchanged. Four more groups wrote a seed for the print buffer, but its option bytes select the buffered printer, which starts with 1 byte.

The limits of a double, very long digit strings and extreme exponents appear in the classes `valid`, `semantic` and `oversized`, and in the dictionaries.

### 2.5 Fuzzing and automation

| Tool | How it is configured | Used for |
|---|---|---|
| libFuzzer | Fork mode, so that a run continues after a crash | All experiments |
| AFL++ | Eight independent runs | Checking that the triage does not depend on the fuzzer |
| ASan | Flags of OSS-Fuzz; `-O0` for Fuzzgoat, because optimisation removes one of its bugs | All builds that are fuzzed |
| UBSan | Continues after an error, so that a frequent one does not hide the others | Replaying all kept inputs |
| Clang source-based coverage | A separate build | Coverage over time |
| ClusterFuzzLite | At most 5 minutes for each pull request that changes a harness, the seeds, the triage or the build | Continuous integration |
| OSS-Fuzz base images | Pinned by SHA-256; the source code under test is pinned to a Git commit | Repeatable builds |

### 2.6 Test case design

A test case is one input file. Its class says what the parser should do with it: accept a `valid` file, and reject a `malformed` or `truncated` one. For the other classes, the result depends on the value that is tested. ASan must stay silent in every case. The fuzzer then makes many more test cases by changing these files; for those, only the last check applies. Four examples from group 1:

| Test case | Input | Why it is in this class | Expected | Result |
|---|---|---|---|---|
| `number.valid__exponent-forms` | `[-1.25E-7,3e+8,-0,0.5e0,6E2]` | Different ways to write an exponent | accepted | accepted |
| `number.boundary__int32-saturation` | `[0,1,2147483646,2147483647,2147483648,...]` | One below, at and one above the largest 32-bit integer | accepted | accepted |
| `container.malformed__trailing-comma-in-object` | `{"a":[1,2],"b":{"c":3,}}` | Comma before a closing brace | rejected | rejected |
| `container.truncated__after-nested-colon` | `{"a":[1,{"b":[true,{"c":` | Ends inside an object | rejected | rejected |

## 3. Core technical work

### 3.1 Overview

{{pipeline}}

### 3.2 Generating seeds and dictionaries

The model does not write seed files directly. It writes a Python program that writes them, because binary formats need exact lengths and checksums that only a program can compute reliably.

1. The prompt contains the harness source, the partition table and the number of seeds wanted in each class. It never mentions the OSS-Fuzz corpus.
2. `claude-opus-5-5` is called through `claude -p` with effort `medium`, without tools, project settings or memory. Every call is a new conversation.
3. The program runs in a container that has no network and a read-only file system, for at most 60 seconds.
4. Every file it produces runs once on the ASan build, a version of the library that stops at the first memory error. A file becomes a seed if its name belongs to a class, it is at most 64 KiB and it finishes within a second. If fewer than 80% qualify, the response is rejected and the call is made again, at most three times in all.
5. The dictionary keeps only entries that libFuzzer can read. The fuzzer then loads the dictionary once, and the number of entries it reports must be the same.

This was repeated 10 times each for cJSON and libarchive, which gives 10 independent groups of seeds and dictionaries per target, and 8 times for libconfuse, one group for each Stage C run with LLM seeds (Section 3.7).

{{seeds}}

Almost every requested seed was usable: all 340 for cJSON, 1,674 of 1,680 for libarchive and all 336 for libconfuse. A seed counts as accepted if cJSON or libconfuse parses it, or if `bsdtar`, the command-line tool of libarchive, unpacks it without any error or warning. This holds for 71% of the cJSON seeds, 38% of the libarchive seeds and 41% of the libconfuse seeds. Rejection is expected for the classes that test error handling.

Some seeds in class `valid` are not accepted either. The 13 cJSON seeds have a comment after the JSON value, and the pipeline had added an option that forbids anything after the value; without the option, all 13 are accepted. The 88 libarchive seeds have various reasons. Some only cause a warning, some use features that `bsdtar` lacks, and some are real mistakes by the model, most often wrong Huffman tables in rar files (13 seeds). For libconfuse, 8 of its 13 are the same seed in every group: the model assumed that a raw section may hold any text, but the parser rejects two values in a row.

One libarchive seed put the library into an infinite loop. The cause is the same as in the public and still open issue [libarchive #3789](https://github.com/libarchive/libarchive/issues/3789), so it is not a new finding; the seed was removed.

**Memorisation.** The model may have seen the public corpus during training. Each seed was compared with every file in the OSS-Fuzz corpus (C3 in Section 3.4). Similarity is the share of 5-byte pieces that two files have in common, from 0 (none) to 1 (all). No libarchive seed is identical to a file in the corpus; the highest similarity is 0.288, and the median is 0.04. For cJSON, 7 seeds are identical. Six of them are 1,000 nested arrays, and the seventh is 999 nested arrays around an empty object. All seven sit exactly on the nesting limit, a boundary value with only a few short forms, so a match can be a coincidence.

### 3.3 Stage A: can the triage be trusted?

A fuzzer saves many files for the same bug: in the test below, 1,317 files came from 5 bugs. Before counting unique crashes in the main experiment, the triage needs a measured error rate.

**Method.** Every crash file is run once more, and the error report gives it a key: the target, the type of error, whether it was a read or a write, and the top three functions of the call stack that belong to the target. Files with the same key count as one bug. Fuzzgoat has 4 planted bugs, and 2 more that come from the original json-parser. Each of the 6 can be switched off at compile time. If switching off one bug makes a crash disappear or change, that bug is its true cause. This labelling never looks at the key, so it can be used to score the key.

**Result.** Five minutes of fuzzing found all 4 planted bugs and produced 1,317 crash files. To score the key, all files are compared in pairs. Precision is the share of pairs with the same key that really are the same bug. Recall is the share of pairs with the same bug that also have the same key. The key had a precision of 1.000 and a recall of 0.999. This precision is optimistic, because one of the two json-parser bugs did not appear in that run. With the 10 hand-written inputs, which cover all 6 bugs, precision drops to 0.40 and recall to 0.80: the key merges two bugs that crash in the same functions, and splits one bug that crashes in two ways. The project therefore reports the key as the number of unique crashes, but picks the files for manual inspection with a finer key that adds the source line.

**Minimisation.** Nine crashes were reduced while checking at every step that the key stayed the same. All nine kept their true cause. libFuzzer's own minimiser turned three of them into a different bug, because it compares only the names of the top three functions and not the type of error; the check caught all three.

**Cross-check with AFL++.** Eight AFL++ runs of the same length produced 100 crash files and found all 6 bugs, including the one that libFuzzer had missed. The key merged the two json-parser bugs, which are both out-of-bounds reads in the same function, so its precision fell to 0.887 at a recall of 1.000. The finer key kept them apart (1.000 and 0.967). The triage therefore does not depend on the fuzzer, and the caution about its precision was justified.

### 3.4 Stage B: experiment

| Configuration | Seeds | Dictionary | Purpose |
|---|---|---|---|
| C0 | One minimal valid input | none | Baseline |
| C1 | LLM group i | none | Effect of the seeds |
| C2 | The same LLM group i | LLM group i | Added effect of the dictionary |
| C3 | Public OSS-Fuzz corpus: files collected by people, extended by years of fuzzing | none | Reference |

Each configuration was run 10 times per target, for 2 hours on libarchive and 30 minutes on cJSON, which stops making progress much earlier. Run i of C1 and run i of C2 use the same group of seeds and differ only in the dictionary.

All configurations use the same libFuzzer build and flags, and continue after crashes, timeouts and out-of-memory errors. Each run gets one CPU, 1.8 GB of memory and no network. Eight runs, two per configuration, form a block that executes at the same time, so temperature and load affect all configurations equally. If any of the eight is interrupted, for example because the laptop sleeps, the whole block is repeated.

All runs use the same Docker image. It contains no expert seeds or dictionaries, because the official OSS-Fuzz scripts would load them automatically and contaminate C0 and C1. After the last block, a separate command confirmed that only C2 had loaded a dictionary, that all runs with the same group of seeds had used identical files, and that different groups differ.

### 3.5 Stage B: measurement and statistics

The corpus of each run is replayed on a separate build with clang source-based coverage, in the order in which the fuzzer saved the files. Only code of the library itself counts. Replaying the C3 corpus, a backup of 17 September 2026, covers almost the same code as the official OSS-Fuzz coverage report of 16 December 2026: exactly the same number of lines and branches for cJSON, and at most 0.4% more lines and 0.5% more branches for libarchive.

The primary metric for both targets is the area under the coverage curve (AUC): the number of branches covered, averaged over the whole run. The earlier a branch is covered, the more it counts.

The analysis plan was fixed before the experiment started and is tagged `campaign-frozen`. It has three two-sided comparisons per target. C1 and C2 are each compared with C0 by an exact Mann-Whitney U test. C2 is compared with C1 by an exact Wilcoxon signed-rank test, because the runs are paired. P-values are corrected with Holm's method within each target, and the effect size is Vargha-Delaney A12: the probability that a run of the first configuration is better than a run of the second. 0.5 means no difference; 0.71 or more, or 0.29 or less, counts as a large effect. Because A12 ignores pairs, the report also gives the number of pairs in which C2 is higher than C1. RQ2 is answered descriptively. The tests were run once, after all the data had been measured.

The exact tests are implemented in `experiment/stats.py` and need only the standard library. For two groups of 10 runs, SciPy's Mann-Whitney test uses a normal approximation by default, and its exact option does not correct for ties. Schloegel et al. [2] prefer permutation tests to the usual Mann-Whitney test, which has little power with few runs. The exact version used here is itself a permutation test on the ranks, and with 10 runs per group its p-value can be as low as 0.00001. It agrees with SciPy on 800 random cases without ties. A second implementation, written by another AI agent from the analysis plan alone, gives the same results on 70 data sets, apart from 10 confidence intervals that depend on random numbers and differ by at most 0.03.

### 3.6 Stage B: results

All 10 blocks finished on the first attempt, so all 80 runs count. No run lost a seed or an input during measurement.

**Coverage over time (RQ1).** The LLM seeds helped on both targets, as clearly as a test with 10 runs per group can show: every run with LLM seeds covered more than every run with the minimal seed. A12 is therefore 1.0, and the p-value, 3.2 × 10⁻⁵ after Holm's correction, is the smallest possible. On libarchive, the median AUC doubled, from 5,288 branches for C0 to 10,946 for C1 and 11,107 for C2. Before fuzzing started, the seeds of each group already covered 8,706 to 9,220 branches, more than any C0 run reached in 2 hours (at most 6,781).

{{curve_libarchive}}

{{tests_libarchive}}

On cJSON, all four configurations ended at 484 branches, except one run of C0 and one of C1 that stopped one branch short. The difference is speed. With LLM seeds, every run reached 475 branches, 98% of what the OSS-Fuzz corpus covers, within 2 seconds; C0 needed 2 to 7 minutes, 3 minutes in the median. The AUC therefore differs by only 4.5 branches, 479.3 against 483.8, but again every LLM run is ahead of every C0 run.

{{time_to_98_cjson}}

{{tests_cjson}}

The dictionary made no difference that the test could detect: C2 against C1 gives p = 0.23 on libarchive and 0.13 on cJSON. On cJSON, the median difference within a pair was 0.1 branch, too small to matter even if it were real.

**Distance from the OSS-Fuzz corpus (RQ2).** After 2 hours on libarchive, the median run of C2 covered 11,583 branches, 84% of the 13,761 that C3 covered; C1 reached 82% and C0 43%. Every C3 run was ahead of every LLM run.

{{expert_libarchive}}

The gap is not spread evenly over the formats. C2 matched or beat the corpus on cab, xar, rpm and bzip2, but stayed far behind on rar (51% of its branches against 83%), tar (62% against 85%), 7zip (55% against 78%) and zip (64% against 80%). rar5 shows why a median can mislead: in 6 of the 10 C0 runs, the fuzzer covered 86–89% of the rar5 reader on its own, as much as the best LLM runs; in the other 4 it stayed near 50%.

{{modules}}

On cJSON, no gap is left at the end of 30 minutes: C2 covered all 484 branches in every run, and C1 in 9 of 10. What the corpus still gives is a head start, because it covers all of them from the first second.

**Crashes.** No run produced a crash that could be reproduced, and replaying every input of the 80 runs with UndefinedBehaviorSanitizer found no undefined behaviour. cJSON had no crash and no timeout at all. On libarchive, four files were saved as crashes, but none crashed again when it was run alone; three of them were saved when libFuzzer reported that the target had called `exit()`. The 15 timeouts and slow inputs were replayed with a limit of 5 minutes. The 8 from C3 finished within 4 minutes. The 7 from C0, C1 and C2 did not. Each of them is a tar file smaller than 4 KB that declares a sparse file of 10¹⁴ to 10¹⁸ bytes, and `archive_read_data`, which the harness calls, fills the holes of a sparse file with zeros, as the comment in its source code says. This is the same kind of data amplification as a zip bomb (CWE-409), not an endless loop, so it was not reported.

### 3.7 Stage C: a parser outside OSS-Fuzz (RQ3)

**Target.** libconfuse is a C library that reads configuration files. The library has about 3,400 lines of code, and its parser handles typed values, lists, nested sections, escape sequences and three kinds of comments. When it was chosen, on 17 December 2026, OSS-Fuzz had no such project and the libconfuse repository contained no fuzz harness. It is not untouched, however: in July 2026 a contributor [reported](https://github.com/libconfuse/libconfuse/issues/187) AFL campaigns with more than 1.3 billion executions. The one kind of crash they found is fixed in the version tested here.

**Setup.** The harness was written for this project. It parses each input twice, once with strict and once with lenient options, and prints the result if parsing succeeded. The `include()` function is left out, because it opens any file that the input names. Without an OSS-Fuzz corpus there is no C3, and one night is not enough for a third configuration, so only C0 and C2 are compared: 8 runs each, 3 hours per run. The results are described, not tested.

**Coverage.** The seeds give the same head start as before: a C2 run begins at a median of 1,102 branches, a C0 run at 655. Over 3 hours the gap closes. The final branch coverage is a median of 1,299 for C0 and 1,296 for C2, and the two bands overlap (C0 1,293 to 1,307, C2 1,262 to 1,304). As on cJSON, a small parser that both configurations nearly exhaust in the time given hides any advantage the seeds have early on. This is described, not tested.

**A slow-input finding.** The configurations differ not in coverage but in what they hit. C0 produced no crash, no timeout and no slow unit. C2 produced 27 timeouts and 16 slow units, all in one triage group. None is a memory error, and replaying every input with UndefinedBehaviorSanitizer found no undefined behaviour. Replayed eight at a time with a 5-minute limit, every one of the 43 files finished, with exit code 0, in 20 to 76 seconds: these are not infinite loops but inputs that the parser is slow to read. Profiling and a controlled test confirm that the parsing time grows about quadratically with the size of a small, cheap-to-write input, which is inefficient algorithmic complexity (CWE-407) rather than a loop that never ends. On 18 December none of the 89 issues in the libconfuse tracker described this. It is a genuine finding of the pipeline, and one that only the LLM seeds reached. Because it is new and not yet fixed, the input that triggers it and the measurements are kept out of this report and the repository until the project has had the private report and a fix is public; they are recorded in the private disclosure folder.

### 3.8 Vulnerability report

**Known bugs in Fuzzgoat.** Section 2.2 rates the worst that a type of failure can do. Here, each bug is rated by what it really does, as low, medium or high. A bug is high if the program goes on to use or free memory that it does not own, and medium if it only reads one byte too far or stops. This is why a use after free is Critical in Section 2.2 but High here, and why two of the out-of-bounds reads are Medium.

| Bug | CWE | Severity | Input | What happens |
|---|---|---|---|---|
| An empty array is freed while it is still being parsed | CWE-416 Use after free | High | `[]` | Reads freed memory, `fuzzgoat.c:643` |
| Freeing an object starts one member too far | CWE-125 Out-of-bounds read | High | `{"":0}` | Reads past the member array and uses the result as a pointer, `fuzzgoat.c:258` |
| The pointer to an empty string is moved before it is freed | CWE-761 Free of pointer not at start of buffer | High | `""` | Frees an address that was never allocated, `fuzzgoat.c:85` |
| A string of length 1 reads a null pointer | CWE-476 Null pointer dereference | Medium | `"A"` | Crash, `fuzzgoat.c:298` |
| Length check of a `\u` escape is off by one | CWE-125 Out-of-bounds read | Medium | `"\u123` | Reads one byte too far, `fuzzgoat.c:425` |
| Length check of `true`, `false` and `null` is off by one | CWE-125 Out-of-bounds read | Medium | `tru` | Reads one byte too far, `fuzzgoat.c:718` |

To reproduce any of them:

1. Install Docker, Git and GNU Make. Clone the repository named on the cover page, open its folder and build the image: `make image`. On Windows, use Git Bash.
2. Run the input from the table, here the empty string: `make crash INPUT='""'`.
3. Compare the report. For this input, AddressSanitizer prints `attempting free on address which was not malloc()-ed`, with `default_free` in `fuzzgoat.c:85` just below `free` in the stack.

`make ground-truth` runs these six inputs and four more, and checks every report.

**A known bug in libarchive.** One seed written by the model put libarchive into an infinite loop. This is CWE-835 (infinite loop), and its severity is medium, because it only stops the service. The cause was already public in [libarchive #3789](https://github.com/libarchive/libarchive/issues/3789), which was opened on 29 October 2026 and was still open on 17 December. The issue contains an input file and the command that reproduces the bug, so there was nothing new to report.

**New findings in real software.** No memory error in any of the three targets. In cJSON and libarchive the main experiment produced no crash that could be reproduced, and the long timeouts follow from documented behaviour (Section 3.6). In libconfuse the pipeline found one new class of defect: a small input that the parser reads in time that grows about quadratically with its size (Section 3.7). This is inefficient algorithmic complexity (CWE-407), its severity is low, because a configuration file is normally trusted input and the growth is quadratic rather than exponential, and it was not present in the libconfuse issue tracker on 18 December.

### 3.9 Disclosure timeline

The bugs in Fuzzgoat needed no report. Four were planted on purpose. The other two come from json-parser, which fixed them in 2018 ([commit b42439a](https://github.com/json-parser/json-parser/commit/b42439a2927a879f40698e4861e727c4265c13e6)) and 2021 ([pull request 72](https://github.com/json-parser/json-parser/pull/72)).

Unfixed bugs in real software are reported privately through the channel that each project names. Until a fix is public, this report and the repository give only the class of the problem, its CWE, severity and status, not the input or the stack trace.

| Finding | Target | CWE | Severity | Status |
|---|---|---|---|---|
| Four planted bugs and two old json-parser bugs | Fuzzgoat | 416, 125, 761, 476 | High / Medium | No report needed: planted, or fixed upstream years ago |
| Infinite loop from one model seed | libarchive | 835 | Medium | Already public in issue #3789; nothing new to report |
| Seven tar files that expand a tiny sparse header to petabytes | libarchive | 409 | Medium | Not reported: documented behaviour of `archive_read_data`; as with a zip bomb, a program that reads untrusted archives has to limit the size |
| A small config input parsed in near-quadratic time | libconfuse | 407 | Low | To be reported privately through the project's GitHub channel; this report gives only the class and status |

The last row is the only finding that is both new and unfixed. It will be reported through the private channel that the project names, and until a fix is public the input and the profile stay out of this report and the repository.

### 3.10 Testing the project itself

A wrong experiment is worse than none, so the pipeline was tested like a product.

| Level | What it checks |
|---|---|
| Unit tests | Statistics, grouping rules, dictionary format and the document generator, all against known answers |
| Integration tests | Real processes in a Linux container: kill one of the runners, and the whole block must be repeated |
| System test | `make smoke` runs fuzzing, contamination check, coverage, statistics and report at a small scale |
| Regression | Every pull request that changes a harness, the seeds, the triage or the build replays the 10 labelled Fuzzgoat inputs and fuzzes both targets, for at most 5 minutes in total |
| Gate | A commit that changes code without a change note is rejected by a git hook and by CI |
| Report | A unit test recomputes the main numbers of this report and the slides from the result files |

### 3.11 Threats to validity

**Internal.** The experiment ran on one laptop, where temperature and load vary; blocks spread this over all configurations. libFuzzer's fork mode runs a series of separate processes, called jobs, and saves new inputs only when a job ends. The time resolution therefore equals the job length: about 18 seconds after 3 minutes and about 2 minutes at the end of a 2-hour run. Loading the 25,520 files of the libarchive C3 corpus takes more than 2 minutes, but its coverage counts from time 0, so its curve is too favourable at the start. C3 is used only as a reference.

**Construct.** Coverage is not bugs. Böhme et al. [11] found a strong correlation between the two, but no strong agreement on which fuzzer is better. In the trial runs on cJSON, the gap between C1 and C2 came mostly from one branch, the check for an object at the nesting limit, so an effect of the dictionary there should not be generalised. In the main experiment, the gap was a median of 0.1 branch and not significant. The choice of AUC for cJSON was made after seeing trial runs, in which AUC ranked C2 above C1 above C0. Those runs are not part of the results.

**External.** The main experiment has two targets, one model and one set of prompts. Runs are far shorter than the recommended 24 hours [1, 2], so the conclusions apply to short campaigns, such as fuzzing in CI. The 10 groups capture the variation of the model's output, not of the prompt. Stage C adds a third target with 8 groups, 3-hour runs and no statistical test, so it shows what the pipeline can find, not how often.

**Contamination by training data.** The comparison with C3 detects copied files. It cannot show that the model learned nothing from them.

## 4. AI process statement

**Tools used.** Claude Code with the model Claude Opus 5.5 (for about 40 minutes on 18 December, Claude Opus 4.8) wrote most of the code, the tests and the documents, including this report, the slides and the speaker notes, under the author's direction. It also collected the CVEs and the related work, and ran the reviews described below. The commits it wrote name the model as co-author; the one written while Claude Opus 4.8 was in use (0e41b21) names Claude Opus 5.5 by mistake, and the history was not rewritten. The seeds and dictionaries came from separate calls to the same model through `claude -p`, which had no access to this repository. The author decided the trade-offs in the design, such as the number and length of the runs, and approved the plan before the implementation started.

**Prompts that worked well.** The first one is the core of the prompt for seeds. It does not ask for "good seeds". It hands over the test strategy, so every file can be checked against one cell of a table.

```
The input space is split into the partitions below. Each row of the second
table is one format, and each number is how many seeds of that partition to
generate. Formats with a higher risk get more seeds.
[the tables of Section 2.3]
The fuzzer keeps mutating these seeds, so the most useful ones reach code that
random mutation would not find by itself. [...] Build real structures with
correct checksums and lengths wherever the partition does not ask for a wrong one.
```

The second one makes a reviewer useful. One agent looks for problems; another one receives only the list and this instruction:

```
Try to refute each one by reading the source yourself. Set holds=false if the
described consequence would not really happen, or if you cannot confirm it.
```

Before the main experiment, the reviewers reported 26 problems, of which the second agents refuted 3. The other 23 were fixed before the design was frozen; `docs/index.html` lists all 26. The draft of this report went through the same procedure. Three agents compared every statement with the repository, the cited papers and the course rules. They reported 80 problems, some of them more than once, and 78 held. After the results were in, seven more agents checked 697 numbers and comparisons in the report, the slides and the speaker notes against the data in the repository, and seven others tried to refute the 62 problems they reported. 28 held, several of them the same mistake in different places, and all were corrected.

**Verification.** Nothing was trusted because it looked right. Seeds run through the real parser, CVEs were traced to the source code where the advisory allowed it, every claim quoted in Section 1.3 was looked up in the text of the paper, the statistics were compared with SciPy and with a second implementation, and the triage was scored against known answers. These checks caught real mistakes by the AI:

| What the AI got wrong | How it was noticed | What would have happened |
|---|---|---|
| Some seeds that should be valid archives are not. The most common mistake is a wrong Huffman table in a rar file (13 seeds) | Every seed is run through the real parser | Wrong claims about the quality of the seeds |
| cJSON was to be compared by the time to reach a coverage threshold. Low thresholds produced ties, and the highest one depended on a single branch | Review | The report would probably have said that LLM seeds do not help on cJSON. The metric went back to the area under the curve, as proposed |
| One block that failed 8 times stopped the whole experiment | Review | A laptop that slept a few times would have lost the rest of the night |
| The check for contamination always failed, because of unused files shipped with the sources | Review | A real contamination would not have been noticed |
| Peak memory came from a counter of the whole container | Reading the output of a small end-to-end test | Each run would have inherited the maximum of earlier runs |
| For the paired comparison, the better side was read from A12, which ignores the pairs | Second implementation, written from the analysis plan alone | In rare cases, the table would have named the wrong side |
| The triage program crashed on an output without a report | Unit test with real sanitizer logs | No crash counts after the experiment |
| The draft of this report repeated the claim of a paper that its method beat Google's dictionaries on six programs. The table in that paper compares them on only three | Another agent compared every citation with the paper | A false statement about earlier work |
| The summary said that every run with LLM seeds beat every run without them, but the corpus runs (C3) have no LLM seeds either, and beat them all | Agents that recomputed every number from the data | An overstated main result |

## 5. Conclusion and reflections

**What the seeds do.** A language model, guided by a test strategy and given only the harness, writes seeds that start a fuzzer far ahead of a minimal input: on libarchive the LLM seeds nearly doubled the branch coverage reached in 2 hours and closed most of the distance to a corpus that OSS-Fuzz had built over years, and on cJSON they reached 98% of the final coverage in seconds rather than minutes (RQ1). The effect is large and consistent, every LLM run beating every minimal-seed run, but it is a head start more than a higher ceiling: where a parser is small enough to be nearly exhausted in the time given, cJSON and libconfuse alike, the final coverage is the same. The dictionaries, separated from the seeds, added no effect the experiment could detect. On libarchive as a whole, no LLM run caught the expert corpus: the seeds fell furthest behind on rar, 7zip and tar, although with the dictionary they matched or beat it on cab, xar, rpm and bzip2 (RQ2). Turned on a parser outside OSS-Fuzz, the pipeline found no memory error but one new class of slow input, which only the LLM seeds reached (RQ3). For $38 of model calls, the seeds are a cheap and effective way to start a short campaign, and a poor substitute for a mature corpus.

**The hardest part** was not running a fuzzer but making sure that the comparison measures what it claims to measure. The dangerous mistakes gave no error message. The official OSS-Fuzz scripts load expert seeds and dictionaries on their own, which would have contaminated the baseline. For some formats, libarchive starts an external program and sends it data. If that program is not installed, the operating system stops the whole fuzzer with a signal, which looks like a crash in libarchive. A metric that sounded reasonable for cJSON depended on one branch.

**With two more weeks**, the next steps would be runs of 24 hours, as the literature recommends [1, 2]; a second model; and prompts without the test strategy, to see how much the strategy itself contributes. The model could also be shown which code is still uncovered and asked for seeds that reach it.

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

## Appendix A. Project management

The proposal spread the work over eight weeks. In fact the work began on 17 December, four days before the deadline, and the commit dates show this. Three early decisions made it fit: 30-minute runs for cJSON, which cut the main experiment from 160 to 100 CPU hours; one fuzzing engine for the main experiment; and at most one night for Stage C. For libarchive, ten runs of 2 hours take as long as the proposed five runs of 4 hours, but detect smaller differences.

| Date | Work |
|---|---|
| 17 Dec | Pinned builds, test strategy, 20 groups of seeds, experiment runner, measurement, statistics, crash triage, review and rehearsal. Design frozen and main experiment started in the evening |
| 18 Dec | Main experiment finished at 09:24 without a single repeated block; coverage, statistics (run once) and crash triage the same morning. libconfuse seeds generated, then Stage C ran from 10:11 to 16:14, again without a repeated block; its measurement and triage followed in the afternoon. In the evening, every number in the report was checked against the data, and the demo was recorded |
| 19–20 Dec | Report, slides and demo; disclosure of the Stage C finding; a rehearsal of the demo |
| 21 Dec | Repository made public, submission, and the demo in class |

The last two rows are the plan; the commit dates will show what in fact happened.

**Tracking.** The work was planned as 14 GitHub issues in 5 milestones, and a bug found later was tracked as issue #37. After the first commit, every change went through a pull request. A script merges a pull request only after CI has passed; only the first one was merged by hand. A commit that changes anything outside the documentation must also add a note saying what was done, why, and how it was verified; a git hook and CI reject it otherwise. A generator turns these notes, the design and the results into one HTML page, `docs/index.html`, and CI checks that the page matches its sources. Whether a text is still correct has to be checked in review.

**Review.** In a one-person project nobody else can approve a pull request. Independent review came from agents that had not written the code (Section 4), and each pull request lists what was checked.

**Cost.** Generating the seeds took 80 model calls: 63 for cJSON and libarchive, 17 for libconfuse. At list price they would cost $40.33, of which $35.64 is for libarchive, where the model writes programs for 22 formats, and $1.86 for libconfuse. The main experiment used 101 CPU hours, 12 hours and 43 minutes on a laptop with 8 runs at a time, and Stage C added 48 CPU hours over about 6 hours.
