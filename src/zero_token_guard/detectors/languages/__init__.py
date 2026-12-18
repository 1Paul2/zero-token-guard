"""Rules for languages that Python cannot parse, with one reader for all of them (#163).

- `lexer.py` finds the comments and the strings of a file, and the values inside of the strings.
- `flow.py` follows the input of the request through the variables of each function.
- `rule.py` runs the rules: each language lists its dangerous calls and settings.
- One module for each language: `php.py`...
"""
