# Changelog

Every version of zero-token-guard, newest first. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/). Until 1.0, a minor version (0.2, 0.3...) can
change settings or behaviour; the notes say how.

## [0.1.0] - 2026-12-08

The first version people can install and use (`pip install zero-token-guard`).

### The hook

- A Claude Code hook that scans only the files Claude just changed, locally, with
  deterministic checks. A clean edit ends silently and costs no tokens; a problem is
  reported in one short line per finding, which Claude reads and fixes.
- Files changed by shell commands (`Bash` and `PowerShell`) are scanned too, not only those
  Claude edits with its file tools.
- Packages are checked **before** they are installed: `pip install`, `uv add`, `npm install`,
  `npx` and similar commands are stopped when a package does not exist, is very new, has a
  name one typo away from a popular one, or is pinned to a version with known
  vulnerabilities.
- Before Claude or a subagent finishes, every file changed in the session is checked once
  more. A problem that is still there makes Claude continue once, to fix it or to explain it
  (`review_at_end = false` turns it off).
- It never breaks the session: internal errors, broken config files and checks that run out
  of time end with exit 0, and the hook keeps within its time budget (5 seconds by default).
- A Python file with a syntax error is checked except for the code around the error, and `scan`
  says which files could not be checked completely.
- The same finding is reported at most twice per session, findings below `high` are not
  reported by default, and `ztg-ignore: <rule or CWE>` comments accept a risk on one line.
- Files that are binary or too large, and folders such as `node_modules`, `.venv` and
  `dist`, are skipped; `ignore` in the config file skips any other path. Files in UTF-16, as
  Windows PowerShell 5.1 writes them, are scanned like those in UTF-8.
- About 0.2 seconds per edit on a normal file ([docs/performance.md](docs/performance.md)).
- The same command also works as a hook for OpenAI Codex and Gemini CLI, with a manual setup
  ([docs/other-agents.md](docs/other-agents.md)).

### Checks (278 rules)

- **Secrets** (46 rules): cloud, Git hosting, payment, AI and messaging API keys, private
  keys, passwords in code and connection URLs, JSON Web Tokens, tokens of newer services
  (Supabase, OpenRouter, Groq, xAI, Perplexity, Replicate, DigitalOcean, Vercel, Cloudflare,
  Docker Hub, Databricks, Shopify, Linear, Notion, Sentry, Google OAuth client secrets,
  Discord webhooks and Stripe webhook secrets), `.env` files, secrets with a
  default value in the code, simple passwords such as `letmein`, server secrets in variables
  that the browser receives (`NEXT_PUBLIC_`, `VITE_`...) and Supabase `service_role` keys.
  Values are always masked.
- **Personal data** (7 rules): personal email addresses, credit card numbers (Luhn-checked),
  and national ID numbers of several countries.
- **Dependencies** (10 rules), in `requirements.txt`, `pyproject.toml` (also `[tool.uv]`),
  `package.json`, `Pipfile`, `setup.py`, `setup.cfg`, scripts with inline metadata
  (PEP 723), `Cargo.toml`, `go.mod`, `Gemfile`, `composer.json` and the `!pip install` lines
  of Jupyter notebooks: packages that do not
  exist (hallucinated), very new packages,
  names one typo away from a popular package, and pinned versions with known
  vulnerabilities from the public OSV database, also the indirect ones of lockfiles
  (`package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `poetry.lock`, `uv.lock` and
  `Pipfile.lock`), with the dependency that brings them. Packages downloaded over
  `http://` are reported too, and install scripts of `package.json` (`postinstall`...) that
  download code and run it. With medium severity: packages of a lockfile without an
  integrity hash, dependencies from Git without a full commit hash or from an archive
  without a hash, versions `*` and `latest`, and `--extra-index-url`, which lets a public
  package replace an internal one.
- **Python** (54 rules, using `ast`), also in the code cells of Jupyter notebooks, reported
  with their cell, and in scripts without an extension whose first line runs Python: SQL injection, code injection, OS command injection,
  TLS verification turned off, unsafe deserialization, debug mode left on (Django settings
  and Flask `app.run(debug=True)`), secrets in logs, tracebacks sent to the client, path
  traversal, server-side request forgery, open redirects, CSRF protection turned off, HTML
  with request data, template injection, passwords stored with a fast hash, session tokens
  (JWT) without a checked signature, tar archives extracted without a filter, AI models that
  can run code when they are loaded, regular expressions written by the user, security
  checks that pass when they fail, SSH clients that accept any server, unsafe temporary
  files, files that any user can change, CORS open to every site with credentials, cookies
  sent without encryption, session cookies that scripts can read, tokens made with a
  predictable generator, broken or weak encryption, fixed IVs and encryption keys written in
  the code, signatures and secrets compared with ==, XML parsers that read external
  entities, NoSQL injection, whole requests saved to the database, OAuth logins without
  state, WebSockets without login, rate limits that are never used, answers of AI models
  (OpenAI, Anthropic, Google, LangChain) used as SQL, commands or code, the arguments that a
  model gives to a tool (MCP servers, LangChain, CrewAI, Pydantic AI) used as a path, an
  address, SQL or code, payment webhooks that do not check the signature, passwords sent
  without encryption (`http://`, SMTP without `starttls()`, FTP, Telnet), LDAP and XPath
  searches built with input, slow regular expressions (`(a+)+`) used on input, input that a
  function of the file passes to another one (up to three calls deep) and, with medium
  severity, other webhooks that do not check who sends the message, other requests to
  `http://` addresses, spreadsheet formulas written by the user, development servers open to the
  network, requests without a `timeout`, text of the request that can add false lines to a log,
  session tokens without an expiry, Django sites that answer to any name, forms,
  serializers that accept every field, archives of the request read without a size limit and
  routes that change data without the login check that other routes of the file have.
- **JavaScript and TypeScript** (53 rules), also in `.mts` and `.cts` files, in scripts
  without an extension whose first line runs Node, Deno or Bun, and in the scripts of `.vue`,
  `.svelte`, `.astro` and `.html` files, where `v-html`, `{@html}` and `set:html` count as HTML
  insertions: code injection, cross-site scripting, OS command
  injection, SQL injection (template strings and `+`), TLS verification turned off, secrets
  in logs, error stacks sent to the client, path traversal, server-side request forgery,
  open redirects, passwords stored with a fast hash, session tokens (JWT) without a checked
  signature, archive entries written without checking their path, regular expressions
  written by the user, prototype pollution, security checks that pass when they fail, unsafe
  Electron windows, files that any user can change, CORS open to every site with
  credentials, session cookies that scripts can read, cookies sent without encryption,
  tokens made with a predictable generator, broken or weak encryption, fixed IVs and
  encryption keys written in the code, signatures and secrets compared with ==, XML parsers
  that read external entities, NoSQL injection, whole request bodies saved to the database,
  OAuth logins without state, WebSockets without login, messages from any site accepted,
  secrets sent with postMessage to any site, uploads saved in a public folder with the
  client's name, rate limits and protections that are never used, answers of AI models
  (OpenAI, Anthropic, Google, the Vercel AI SDK, LangChain) used as SQL, commands, code or
  HTML, the arguments that a model gives to a tool (MCP servers, the Vercel AI SDK,
  LangChain), input kept in a second variable (`const full = path.join(folder, name)`, up to
  three steps), input that a function of the file passes to another one, input of Next.js route
  handlers and pages (including server actions), Hono and Koa, AI SDKs that run in the
  browser with the key of the server (`dangerouslyAllowBrowser`), payment webhooks (Stripe,
  PayPal, Paddle, Razorpay, Lemon Squeezy) that do not check the signature, passwords and
  tokens sent to an `http://` address, LDAP searches built with input, slow
  regular expressions (`(a+)+`) used on input and, with medium severity, webhooks of other services
  that do not check who sends the message, other requests to `http://` addresses, GraphQL servers that
  describe their whole API, Next.js sites that publish their original code,
  session tokens without an expiry, links to addresses written by users, session tokens kept
  in localStorage, Socket.IO open to every site with credentials, messages sent with
  postMessage to any site, uploads saved with the client's name, uploads without limits and
  routes that change data without the login check that other routes of the file have.
- **PHP** (15 rules), with Laravel, Symfony and WordPress: SQL injection (also in `whereRaw`,
  `DB::raw` and `$wpdb`), cross-site scripting, OS command injection, unsafe `unserialize`,
  files of the program chosen by the user, path traversal, server-side request forgery, code
  injection, TLS verification turned off, passwords stored with a fast hash, open redirects,
  uploads saved with the client's name, XML parsers that read external entities, tokens made
  with a predictable generator and, with medium severity, Laravel models that accept every
  field. The input is followed through the variables of each function.
- **Go** (10 rules), with net/http, gin, echo, fiber, chi, gorilla/mux and GORM: SQL
  injection (`+` and `fmt.Sprintf`, also in `Where` and `Order` of GORM), HTML answers with
  input and `template.HTML`, shells that run a command built with a value, path traversal,
  server-side request forgery, `InsecureSkipVerify: true`, open redirects, HTML pages made
  with `text/template`, tokens made with `math/rand` and passwords stored with a fast hash.
- **Java and Kotlin** (14 rules), with Spring, servlets, JDBC and JPA: SQL injection (`+`,
  `String.format` and Kotlin templates), HTML answers with input, commands built with a value,
  path traversal, server-side request forgery, `ObjectInputStream` and default typing of
  Jackson, XML parsers that read external entities, trust managers and host name checks that
  accept every server, open redirects, CSRF protection turned off in an application with a
  login form, passwords stored with `MessageDigest`, tokens made with `Random`, expressions of
  the input run by SpEL or OGNL and, with medium severity, `anyRequest().permitAll()`.
- **C#** (11 rules), with ASP.NET Core, Entity Framework, Dapper and ADO.NET: SQL injection
  (also in `FromSqlRaw` and `$"..."` strings), HTML answers with input, commands built with a
  value, path traversal, server-side request forgery, `BinaryFormatter` and `TypeNameHandling`
  of Json.NET, `XmlUrlResolver`, certificate checks that accept every server, open redirects,
  passwords stored with a fast hash and tokens made with `System.Random`.
- **Ruby** (14 rules), with Rails and Sinatra: SQL injection (`where`, `order` and whole
  queries, also in heredocs), `html_safe` and `raw` with input, commands built with a value
  (also between back quotes), `eval` and `render inline:`, `send` and `constantize` of the
  request, `Marshal.load` and `YAML.load`, path traversal, server-side request forgery, open
  redirects, TLS verification turned off, passwords stored with a fast hash, tokens made with
  `rand` and, with medium severity, `params.permit!` and CSRF protection turned off for a whole
  controller. Only the request counts as input: Ruby says nothing of the type of a parameter.
- **HTML templates** (2 rules): values inserted without escaping in Jinja2, Django,
  Nunjucks and Twig (`|safe`, `|raw`, `{% autoescape off %}`), Handlebars and Mustache
  (`{{{ }}}`), EJS (`<%- %>`), Blade (`{!! !!}`) and ERB (`raw`, `html_safe`). HTML prepared by
  the application (`body_html`, `help_text`, Markdown output, the body of a layout) has
  medium severity.
- **GitHub Actions workflows** (7 rules, with a small YAML reader written for the project):
  titles, bodies, branch names and comments put with `${{ }}` into `run:` or
  `github-script`, `pull_request_target` and `workflow_run` that check out the code of the
  pull request, third-party actions used from a branch, and secrets printed in the log. With
  medium severity: `permissions: write-all`, actions used from a tag, and secrets put on a
  command line.
- **Containers** (9 rules): Dockerfiles that run a downloaded script or `ADD` a file
  over `http://`, privileged containers, the Docker socket mounted in a container,
  containers that share the network or processes of the host, and secrets written as plain
  `env` values of Kubernetes. With medium severity: a last stage that runs as root,
  `allowPrivilegeEscalation: true` and database ports published on every address. Secrets
  in `ENV` and `ARG` lines of a Dockerfile are reported by the secrets detector.
- **Supabase migrations** (5 rules), in the `.sql` files of a `supabase/` folder: tables of
  the `public` schema created without row level security (also checking the other
  migrations of the folder), row level security turned off, and policies that let anyone
  insert, update or delete any row. With medium severity: every right given to `anon`, and
  `security definer` functions without a fixed `search_path`.
- **Firebase security rules** (3 rules), in `firestore.rules`, `storage.rules` and
  `database.rules.json`: data that anyone can change (`allow write: if true`, `".write":
  true`) or the whole database readable by anyone, and the "test mode" of the console, which
  opens everything until a date. With medium severity: any signed-in user can change the
  whole database. Public reads of Cloud Storage files are not reported.
- **Terraform** (5 rules, with a small HCL reader written for the project), for AWS, Google
  Cloud and Azure: administration and database ports (SSH, RDP, MySQL, Redis...) open to
  `0.0.0.0/0`, also every port or the API of a GKE cluster, storage where anyone can write,
  databases with a public address, and IAM policies or Azure roles that allow every action.
  With medium severity: storage that anyone can read. Ports 80 and 443 are not reported.
  Secrets written as the default of a Terraform variable are reported by the secrets
  detector.
- **Shell scripts** (5 rules), in `.sh`, `.bash`, `.zsh`, PowerShell `.ps1` and files with a
  shell `#!` line: scripts downloaded over `http://` and run, `eval` of the arguments of the
  script or `Invoke-Expression` of a variable, files that every user can change
  (`chmod 777`), and certificate checks turned off (`curl -k`, `wget
  --no-check-certificate`, `-SkipCertificateCheck`). With medium severity: a script
  downloaded over HTTPS and run without a check, which is the documented way to install some
  tools.
- **Agent settings** (5 rules), in `.claude/settings.json`, the MCP server lists (`.mcp.json`,
  `.cursor/mcp.json`, `.vscode/mcp.json`) and `.vscode/tasks.json`: hooks, servers and tasks
  that download code and run it, an API address that is not the official one, MCP servers that
  start without asking or are reached over `http://`, and permission to run any command. The
  packages that those lists start with `npx -y` and `uvx` go through the package checks.
- **Hidden text** (3 rules), in every text file: runs of invisible characters, which can hide an
  instruction for the agent in `CLAUDE.md`, a skill or a README, direction controls that make
  code look different from what it does ("Trojan Source"), and Cyrillic or Greek letters
  inside a Latin word of the code. Emoji, flags and text in Arabic, Hebrew, Persian or the
  languages of India are not reported. The message has the code of the characters, never the
  hidden text.
- Every rule has a CWE, an OWASP Top 10:2025 category, a severity and a fix hint, and is
  documented with an example in [docs/rules.md](docs/rules.md). What the rules find and miss is
  measured with 166 pairs of programs in [docs/detection.md](docs/detection.md). Together they
  cover all 10 OWASP Top 10:2025 categories and 15 of the CWE Top 25 (2025).

### Commands

- `install` / `uninstall`, for one project or `--global`: adds the hook without touching the
  rest of the settings file (with a backup), and a 20-line set of security rules to
  `CLAUDE.md` (`--no-claude-md` to skip them).
- `install --git-hook`: a pre-commit check for code you write yourself, plus a warning when
  a commit would publish a personal email address. A `pre-commit` framework hook is included.
- `scan`: the same checks on demand or in CI (`--staged`, `--min-severity`), with exit codes
  for CI, as text, JSON or SARIF 2.1.0 for GitHub code scanning (`--format`, `--output`). `--agent-config` reads only the settings and the instructions of coding agents, to review a project
  before you open it with one.
- `doctor`: checks the installation, the config file, the network checks and the commit
  email, with a one-line fix for each warning. It runs the installed hook on a file with a known
  problem, and says when hooks are turned off or a check failed in the last days.
- `.zero-token-guard.toml`: severity threshold, message size, file size limit, time budget,
  repeat limit, review at the end, ignored paths, detectors on or off, allowed public addresses.

### Privacy

- The message for Claude never has your code. File names are shown in one line, with line
  breaks and invisible characters escaped, so a name cannot add instructions of its own.
- Your code never leaves your machine. The only network traffic is package names (and pinned
  versions) sent to the public registries (PyPI, npm, crates.io, RubyGems, Packagist) and
  OSV; both detectors that use the network can be turned off.
- Only small caches are written, in the user cache folder: hashes of findings already
  reported, the paths (inside the project) of the files changed in the session, registry and
  OSV answers, and for 5 minutes after a failed lookup, the time until
  which the network checks are skipped.

### Platforms

- Python 3.11 or newer, standard library only (no dependencies), on Windows, macOS and Linux.
  Tested in CI on all three; checked by hand on Windows with Git Bash and PowerShell
  ([docs/windows-checklist.md](docs/windows-checklist.md)).

### Documentation and measurements

- README in English and Spanish, with a demo replaying a real session.
- [FAQ and troubleshooting](docs/faq.md), [end-to-end checklist](docs/e2e-checklist.md)
  (passed on Linux, macOS and Windows; the newest steps with a real model only on Windows),
  and a [token benchmark](docs/benchmark.md) of 72 real sessions: when
  the hook finds nothing, a session costs the same as with no guard.

[0.1.0]: https://github.com/1Paul2/zero-token-guard/releases/tag/v0.1.0
