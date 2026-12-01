# Ironhook

A small C++17 secret scanner meant to run before code leaves your machine. It
reads files, finds API keys, tokens and private keys, and exits non-zero so a
git pre-commit hook can stop the commit.

**Status: v0.1, first working slice.** The scanner core and CLI are done and
tested. Staged-files mode, the hook installer and JSON output are next (see
[Roadmap](#roadmap)).

## Problem it solves

Secrets end up in git because they are pasted into config files, test
fixtures and quick scripts, and nobody looks at the diff closely enough. Once a
secret is pushed it has to be rotated. Ironhook checks for the common shapes of
secrets early, locally, with no network access and no dependencies beyond a C++
compiler.

## How it works

```
  file / directory
        |
        v
  scan_path()  -- skips .git, build, node_modules, binaries, files > 1 MiB
        |
        v   line by line
  scan_text()  -- 1. skip lines that carry the  ironhook:allow  marker
        |         2. run each rule's regex (specific token formats first,
        |            the generic  name = "value"  rule last)
        |         3. drop matches that overlap an earlier match on the line
        |         4. drop placeholders (example, changeme, ${...}, <...>)
        |         5. generic rule only: require Shannon entropy >= 3.5 bits/byte
        v
  Finding { rule, file, line, column, redacted match, severity }
```

* **Rules** live in `src/rules.cpp`: AWS access key IDs, GitHub tokens
  (classic and fine-grained), Slack tokens, Google API keys, Stripe live keys,
  PEM private key headers, JWTs, and a generic "secret-looking name assigned a
  high-entropy literal" rule. `ironhook rules` lists them.
* **Entropy** (`src/entropy.cpp`) is Shannon entropy over bytes. It is only used
  by the generic rule, so `password = "hunter2hunter2"` style noise is
  filtered while random-looking values still get reported.
* **Redaction**: findings never print the full secret, only the first four
  characters and the length, for example `AKIA**** (len=20)`. This matters
  because scanner output ends up in CI logs.

## Build and run

```bash
cmake -B build -S .
cmake --build build

./build/ironhook scan .                 # scan the current directory
./build/ironhook scan src/config.env    # scan one file
./build/ironhook scan . --no-entropy    # report generic matches regardless of entropy
./build/ironhook rules
```

Exit codes: `0` clean, `1` findings, `2` usage or I/O error. To silence one
line, add the comment marker `ironhook:allow` to it.

Example output:

```
app/config.env:1:9: [HIGH] aws-access-key-id AKIA**** (len=20)
app/config.env:2:16: [MEDIUM] generic-secret-assignment Zk3$**** (len=17)
2 finding(s) in 1 file(s) scanned (0 skipped)
```

`./scripts/demo.sh` builds the project, scans a throwaway folder with fake
leaks (assembled at runtime), then scans Ironhook's own source, which comes
back clean.

## Tests

```bash
cmake -B build -S . -DIRONHOOK_SANITIZE=ON -DCMAKE_BUILD_TYPE=Debug
cmake --build build
ctest --test-dir build --output-on-failure
```

16 test cases, 52 checks, all passing under AddressSanitizer and UBSan. They
cover every rule, placeholder and low-entropy filtering, the allow marker,
overlap handling, redaction, CRLF line endings, directory walking (including
skipped `.git`, `build` and binary files), the size limit, and a 200,000
character line. Test fixtures are assembled from pieces at runtime so the
repository itself stays clean when scanned.

I also broke the AWS rule on purpose (16 characters changed to 15) to confirm
the suite fails when detection regresses: 6 of 16 tests failed, as expected.

## Known limitations

* **Speed.** The first version uses `std::regex` for every rule on every line.
  Scanning the 51 MB / 4,243 files under `/usr/include` took about 20 seconds
  on the Linux machine I tested on (roughly 2.5 MB/s, three runs between 19.8 and
  20.4 s). That is fine for a pre-commit check on a few staged files and too
  slow for whole large trees. Cutting it down with literal prefilters is the
  next planned change, and the numbers above are the baseline to beat.
* Lines longer than 10,000 characters are truncated before matching, because
  deeply backtracking regexes on minified files can overflow the stack.
* Pattern-based detection only. Ironhook cannot tell whether a key is live and
  does not contact any service.

## Roadmap

- [x] Scanner core, eight token rules plus a generic rule, redacted output, CLI
- [ ] `--staged` mode (scan what is about to be committed) and `install-hook`
- [ ] Literal prefilters to speed up scanning, with before/after numbers
- [ ] JSON output and a baseline file for known, accepted findings
- [ ] CI workflow and a script that explains findings via an LLM without ever
      sending the raw secret

## What was interesting

* Making the test fixtures not trip the scanner. A secret scanner's own tests
  are full of fake secrets, so every fixture is built from string pieces at
  runtime.
* Overlapping matches. A JWT assigned to `token = "..."` matches both the JWT
  rule and the generic rule. Rules are ordered specific-first and the scanner
  tracks claimed character spans per line, so each secret is reported once, by
  the most specific rule.
* The AWS documentation example key is intentionally ignored by the
  placeholder filter, because it appears in countless tutorials and is not a
  real credential.

## License

MIT, see [LICENSE](LICENSE).
