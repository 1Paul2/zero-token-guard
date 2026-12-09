# Corpus

Pairs of small programs that measure what the tool finds (issue #178). The result is in
[docs/detection.md](../../docs/detection.md).

`tests/rules/` proves that each rule works on its own example. This corpus starts from the other
side: the code people and agents write, in the frameworks they use, whether a rule exists or not.

```toml
language = "Python"            # for every case of the file
path = "app.py"                # the name the code is scanned as; a case can change it

[[case]]
cwe = "CWE-89"                 # the weakness a rule must report
name = "asyncpg fetch()"       # unique for the language and the weakness
gap = 130                      # only for a known gap: the issue that will close it
vulnerable = '''
...
'''
safe = '''
...                            # the same task, done safely
'''
```

- A vulnerable program is found when a rule reports its CWE with the default settings.
- A safe program must produce no report at all.
- A case that is missed needs a `gap`. A `gap` that is found must lose the mark.

The safe program should look like the vulnerable one as much as possible: it is the one that
shows false positives.

Complete tokens are never written here. Use a placeholder such as `@@GITHUB@@` from
`tests/fakes.py`. Invisible characters are written that way too.

```bash
python scripts/measure_corpus.py   # summary, and what is missed
python scripts/generate_docs.py    # update docs/detection.md
pytest tests/test_corpus.py
```
