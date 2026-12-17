Write a Python 3.13 program that generates seed files for fuzzing {project}.

# The fuzz target

libFuzzer calls this function with the bytes of one input. It is the only entry point, so every seed has to make sense to it.

```c
{harness}
```

{framing}

# Seeds to generate

The input space is split into the partitions below. Each row of the second table is one format, and each number is how many seeds of that partition to generate. Formats with a higher risk get more seeds.

{partitions}

{families}

The fuzzer keeps mutating these seeds, so the most useful ones reach code that random mutation would not find by itself. Use what you know about how {project} reads each format: within a row, every seed should exercise a different feature, for example {variety}. Build real structures with correct checksums and lengths wherever the partition does not ask for a wrong one.

# Rules for the program

- Use only the standard library. Do not read files, use the network or start other programs. Produce the same files on every run.
- `sys.argv[1]` is an existing empty directory. Write one file per seed into it.
- Name every file `<format>.<partition>__<short-description>`, for example `{example}`. Use lower-case letters, digits and hyphens in the description.
- Keep each file under 64 KiB and most of them under 4 KiB. Small inputs run faster.
- A mistake in one seed must not lose the others: build each seed in its own function and catch exceptions around each call.
- The program must finish within 60 seconds.
