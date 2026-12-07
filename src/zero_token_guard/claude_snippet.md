## Security rules (zero-token-guard)

zero-token-guard checks every edit against these rules. Following them avoids its reports.

- Never write secrets (API keys, tokens, passwords, private keys) in code or config. Read them from environment variables or a secrets manager.
- Never put real personal data (emails, phone, ID or card numbers) in code, tests or fixtures. Use clearly fake values such as user@example.com.
- Build SQL with parameterized queries or the ORM. Never concatenate or format input into SQL.
- Never pass input to eval, exec, new Function or a shell. Run programs with an argument list (subprocess.run([...]) without shell=True, execFile).
- Escape user content before it reaches HTML. Do not put it in innerHTML, dangerouslySetInnerHTML or |safe.
- Never turn off TLS certificate checks (verify=False, rejectUnauthorized: false, NODE_TLS_REJECT_UNAUTHORIZED=0).
- Do not deserialize untrusted data with pickle, marshal or yaml.load. Use json or yaml.safe_load.
- Keep DEBUG and other development settings off in production configuration.
- Only add dependencies that exist on the official registry and are widely used. Check the exact name and pin a version.
- Do not log secrets or personal data, and do not show stack traces or internal errors to users.
- Handle errors on purpose. Never hide them with an empty except or catch block.
- Validate input from users, files and the network (type, length, format) before using it.
- Use standard crypto libraries. Never hash passwords with MD5 or SHA-1. Make tokens with the secrets module or crypto.randomBytes.
- When zero-token-guard reports a finding, fix the code as the message says. Add a `ztg-ignore: <rule>` comment only if the user asks.
