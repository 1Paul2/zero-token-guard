# Performance

The hook runs after every edit and every shell command Claude makes, and Claude waits for it. The target is to stay
**well under a few seconds** per edit on a normal computer (issue #37).

## Results

Each case runs the hook the way Claude Code does: a new `zero-token-guard hook` process that
gets the PostToolUse JSON on stdin. The time includes starting Python. The files are clean
(no findings), which is the usual case. Every value is the median of 5 runs.

Machine: Windows 11, Python 3.15.2, AMD Ryzen desktop (AMD64 Family 23 Model 113).

| Case | Size | Time |
|---|---|---|
| Python start alone (for reference) | - | 44 ms |
| Python file, 50 lines | 2 KB | 204 ms |
| JavaScript file, 50 lines | 2 KB | 207 ms |
| Python file, 1,000 lines | 45 KB | 248 ms |
| JavaScript file, 1,000 lines | 44 KB | 249 ms |
| Python file, 10,000 lines | 448 KB | 778 ms |
| JavaScript file, 10,000 lines | 437 KB | 813 ms |
| After a command that only reads (`ls`) | 500 files in git | 107 ms |
| After a command that changes nothing (`npm test`) | 500 files in git | 135 ms |
| After a command that writes one file of 50 lines | 500 files in git | 240 ms |
| Before a command that installs nothing (`npm test`) | 500 files in git | 126 ms |
| Before installing 3 packages, answers cached | 500 files in git | 204 ms |
| When Claude finishes, no files changed | 500 files in git | 183 ms |
| When Claude finishes, 50 files of 200 lines changed | 500 files in git | 997 ms |
| requirements.txt, 30 packages, answers cached | - | 210 ms |
| requirements.txt, 30 packages, online (nothing cached) | - | 1,663 ms |
| requirements.txt, 30 packages, offline, first edit (nothing cached) | - | 2,300 ms |
| requirements.txt, 30 packages, offline, next edits | - | 259 ms |
| package.json, 20 packages, answers cached | - | 200 ms |
| package.json, 20 packages, online (nothing cached) | - | 976 ms |
| package.json, 20 packages, offline, first edit (nothing cached) | - | 2,350 ms |
| package.json, 20 packages, offline, next edits | - | 203 ms |

## What the numbers mean

- **Ordinary edits take about 0.2 seconds.** Most of it is starting Python and loading the
  tool (about 150 ms). Reading the file and running every detector adds little until the file
  is very large.
- **A shell command that changes nothing takes about 0.1 seconds.** The detectors are loaded only
  when there is a file to scan, and most commands change none. Finding the changed files is one
  `git status`, about 30 ms in a repository of 500 files; it gets at most 2 seconds.
- **Before a command, the hook only starts for package tools** (`npm`, `pip`, `uv`...). New names
  are looked up as in a dependency file: about 1 second online, and at most about 2.5 seconds.
- **The review before Claude finishes takes about 1 second for 50 changed files**, and about 0.2
  seconds when nothing changed. It stays within `time_budget`, and the most recent files go first.
- **A 10,000-line file takes under 1 second.** Files above `max_file_size` (1 MB by default)
  are skipped.
- **Dependency files are fast once their answers are cached.** The first edit after adding
  packages asks PyPI or npm about each new name (at most 25 per edit, in parallel). It also
  asks OSV about the pinned versions, in one request. With a normal connection that takes
  about 1 to 2 seconds. Answers are cached for a day or a week, so the next edits take about
  0.2 seconds again.
- **Offline, only the first edit of a dependency file waits: about 2.3 seconds.** The first
  network check waits for its timeout (2 seconds). Then the hook remembers, for 5 minutes,
  that the servers cannot be reached (`offline.json` in the cache folder, holding only that
  time), so the other check in the same edit and the next edits skip the network: about
  0.2 seconds. Answers already cached still count. After 5 minutes it tries again, and
  `zero-token-guard doctor` forgets it at once when the servers answer
  ([#94](https://github.com/1Paul2/zero-token-guard/issues/94); before, every edit offline
  took 4.3 seconds). It never blocks the edit: the hook always ends before its time budget
  (5 seconds by default) and well before Claude Code's own timeout (30 seconds).

## Measuring it yourself

```bash
python scripts/benchmark_hook.py             # files, commands, dependency files cached or offline
python scripts/benchmark_hook.py --network   # also dependency files with an empty cache
python scripts/benchmark_hook.py --runs 9    # more runs per case
```

The script writes its sample files to a temporary folder. It prints a table like the one
above.

- **Offline cases:** every request is sent to a proxy that does not exist, so nothing leaves
  the machine.
- **`--network`:** sends the names and versions of the sample packages, which are all
  public, to PyPI, npm and OSV, exactly as the detectors do.

On the online run, OSV reports known vulnerabilities in some of the sample versions. The
hook then exits with 2, which shows the vulnerabilities detector working on real data. Only
the time is used.

## Guarding against slowdowns

`tests/test_performance.py` scans a 10,000-line Python file and a 10,000-line JavaScript
file with every detector. It also runs the whole hook on a 1,000-line file. It fails if any
of them becomes several times slower than today. The limits are generous, so slow CI
machines do not fail by chance.
