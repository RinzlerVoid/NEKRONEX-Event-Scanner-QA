QA only. No production credentials. Only synthetic test data. Worker endpoint
is constrained to the exact QA project and route. Do not weaken this allowlist.
No external or fork-triggered workflows; execute manually. Do not publish JARs,
signed URLs, tokens, user data, private Launcher source or database exports.
Review workflow changes as privileged code, pin third-party Actions by commit,
and store the random worker token only in the two relevant secret stores.
