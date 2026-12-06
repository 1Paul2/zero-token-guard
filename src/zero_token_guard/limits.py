"""Time limits. All values are in seconds.

Claude Code waits for the hook before continuing, so the hook must stay fast and must never
hang. The values here are defaults; the config file (#22) can change them.
"""

#: Total time the hook may spend scanning one edit. When it runs out, the remaining checks
#: are skipped and the hook still ends normally.
DEFAULT_TIME_BUDGET = 5.0

#: Maximum wait for one network request (package registries, #17). Always below the budget.
NETWORK_TIMEOUT = 2.0

#: Timeout registered for the hook in Claude Code's settings by the installer (#23). Claude
#: Code kills the hook after this, so the time budget must stay well below it.
HOOK_TIMEOUT = 30
