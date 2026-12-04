# Ironhook

A small C++17 secret scanner meant to run before code leaves your machine. It
reads files, finds API keys, tokens and private keys, and exits non-zero so a
git pre-commit hook can stop the commit.

**Status: v0.3.** The scanner core, CLI, `--staged` mode, the pre-commit hook
installer, literal prefilters and `--format json` are done and tested. A
baseline file and CI are next (see [Roadmap](#roadmap)).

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
        |         2. literal prefilter: skip a rule unless one of its
        |            anchors (AKIA/ASIA, ghp_, xox, eyJ, ...) is on the line
        |         3. run each remaining rule's regex (specific token formats first,
        |            the generic  name = "value"  rule last)
        |         4. drop matches that overlap an earlier match on the line
        |         5. drop placeholders (example, changeme, ${...}, <...>)
        |         6. generic rule only: require Shannon entropy >= 3.5 bits/byte
        v
  Finding { rule, file, line, column, redacted match, severity }
```

* **Rules** live in `src/rules.cpp`: AWS access key IDs, GitHub tokens
  (classic and fine-grained), Slack tokens, Google API keys, Stripe live keys,
  PEM private key headers, JWTs, and a generic "secret-looking name assigned a
  high-entropy literal" rule. `ironhook rules` lists them.
* **Literal prefilters**: every rule carries a list of literal anchors that
  any match must contain, for example `AKIA`/`ASIA` for AWS keys or
  `PRIVATE KEY-----` for PEM headers. A plain substring search decides whether
  the regex runs at all. The generic rule's anchors (`key`, `secret`, `token`,
  `pass`, `pwd`, `auth`) are matched against a lowercased copy of the line,
  because that rule is case-insensitive. `--no-prefilter` turns this off; a
  test checks both modes give identical findings.
* **Entropy** (`src/entropy.cpp`) is Shannon entropy over bytes. It is only used
  by the generic rule, so `password = "hunter2hunter2"` style noise is
  filtered while random-looking values still get reported.
* **Staged mode** (`src/git.cpp`): `scan --staged` lists staged files with
  `git diff --cached --name-only -z --diff-filter=ACMR` and reads each one's
  index blob with `git cat-file blob :<path>`. It scans exactly what will be
  committed, not the working copy, so a secret that was staged and then
  deleted from the file on disk is still caught. Deleted files, submodules,
  binary blobs and blobs over 1 MiB are skipped.
* **Hook installer**: `install-hook` asks git for the hooks directory
  (`git rev-parse --git-path hooks`, which respects worktrees and
  `core.hooksPath`) and writes an executable `pre-commit` that runs
  `ironhook scan --staged`. It will not overwrite a hook it did not write
  unless given `--force`.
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
./build/ironhook scan --staged          # scan what is staged in this git repo
./build/ironhook scan . --format json   # machine-readable output on stdout
./build/ironhook install-hook           # run scan --staged before every commit
./build/ironhook rules
```

`install-hook` records the path the binary was invoked by, so run it from the
repository root using the path you want the hook to call. A blocked commit can
be pushed through once with `git commit --no-verify`.

Exit codes: `0` clean, `1` findings, `2` usage or I/O error. To silence one
line, add the comment marker `ironhook:allow` to it.

Example output:

```
app/config.env:1:10: [HIGH] aws-access-key-id AKIA**** (len=20)
app/config.env:2:16: [MEDIUM] generic-secret-assignment Zk3$**** (len=16)
2 finding(s) in 1 file(s) scanned (0 skipped, 63 bytes)
```

With `--format json`, stdout is a single JSON object (the summary line still
goes to stderr). The `match` field is the same redacted text as above:

```
{"findings":[
{"rule":"aws-access-key-id","file":"app/config.env","line":1,"column":10,"severity":"HIGH","match":"AKIA**** (len=20)"}
],"files_scanned":1,"files_skipped":0,"bytes_scanned":30,"errors":false}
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

25 test cases, 176 checks, all passing in a Release build and under
AddressSanitizer and UBSan. They
cover every rule, placeholder and low-entropy filtering, the allow marker,
overlap handling, redaction, CRLF line endings, directory walking (including
skipped `.git`, `build` and binary files), the size limit, and a 200,000
character line. The git tests create throwaway repositories with `git init`
and check that `--staged` reads the index rather than the working copy, handles
paths with spaces and quotes, skips binary and deleted files, and that
`install-hook` writes an executable hook and refuses to clobber a foreign one
without `--force`. Newer tests check that scanning with and without the
prefilter gives the same findings, JSON escaping, and that the `ironhook`
binary's `--format json` output is well-formed, escapes awkward file names
and never contains the full secret. They need `git` on the PATH. Test fixtures are assembled from pieces at runtime so the
repository itself stays clean when scanned.

I also broke the AWS rule on purpose (16 characters changed to 15) to confirm
the suite fails when detection regresses: 6 of 16 tests failed, as expected.

## Known limitations

* **Speed.** Measured on an Apple M1 (macOS), Release build, scanning the
  macOS SDK's `usr/include` (3,478 files, 31,164,893 bytes scanned, no
  findings), three runs each:

  | Version | Wall time | Throughput |
  |---|---|---|
  | v0.2, regex for every rule on every line | 90.2 to 98.6 s | about 0.33 MB/s |
  | v0.3, literal prefilters | 1.91 to 2.28 s | about 15 MB/s |

  System headers rarely contain the anchors, so this is close to a best case.
  Code full of words like `token` or `key` will be slower, because the
  generic rule's regex still runs on those lines. `std::regex` remains the
  bottleneck whenever an anchor is present.
* `--staged` starts one or two `git` processes per staged file. That is fine
  for normal commits but slow for a commit that stages thousands of files.
* `--staged` scans whole staged files, not only the added lines, so an old
  secret already in a file is reported again when any line of that file
  changes.
* `install-hook` must be run from the repository root and writes the absolute
  path of the binary into the hook; moving the binary breaks the hook.
* Lines longer than 10,000 characters are truncated before matching, because
  deeply backtracking regexes on minified files can overflow the stack.
* Pattern-based detection only. Ironhook cannot tell whether a key is live and
  does not contact any service.

## Roadmap

- [x] Scanner core, eight token rules plus a generic rule, redacted output, CLI
- [x] `--staged` mode (scan what is about to be committed) and `install-hook`
- [x] Literal prefilters to speed up scanning, with before/after numbers
- [x] JSON output (`--format json`)
- [ ] Baseline file for known, accepted findings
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
