Write a libFuzzer dictionary for fuzzing {project}. During mutation the fuzzer inserts these tokens into inputs, or overwrites parts of inputs with them.

# The fuzz target

```c
{harness}
```

{framing}

# What to include

Between 100 and 250 tokens that help mutated inputs get past comparisons in the parser:

- signatures, keywords, delimiters and field names of these formats: {formats}
- type codes, method numbers, flags and version values that select a different code path
- boundary values for length, size and count fields: 0, 1, the maximum, and one below and above it, in the widths and byte orders these formats use

# Rules for the file

- One token per line: `name="value"`. The name uses letters, digits and underscores.
- Inside the quotes, the only escapes are `\\`, `\"` and `\xAB` with exactly two hex digits. Write every byte outside printable ASCII as `\xAB`.
- At most 64 bytes per token.
- Lines that start with `#` are comments.
