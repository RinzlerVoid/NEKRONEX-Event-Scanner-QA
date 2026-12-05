# NEKRONEX Event Scanner — QA ONLY

Test worker derived from the already public NEKRONEX-Event-Scanner source at
commit 10814501cfc25234c7fdcb59495d0536f98e9894. Not the Launcher source.
The worker rejects all endpoints except the exact QA function URL.
Both workflows are manual; no scheduled or push-triggered jobs.

## Configuration (after explicit approval)
Repository: RinzlerVoid/NEKRONEX-Event-Scanner-QA (public, standard runner only).
Do not include uploads, personal data, credentials, database exports or private source.
Use synthetic JAR fixtures only. No real mods or user data in QA jobs.

GitHub Actions repository variables:
- NEKRONEX_EVENT_FUNCTION_URL=https://wfqqfhzwbkkmarselvhf.supabase.co/functions/v1/nekronex-event-asset
- NEKRONEX_EVENT_WORKER_TOKEN_SHA256: lowercase SHA-256 of a new random QA-only worker token.

GitHub Actions repository secret:
- NEKRONEX_EVENT_WORKER_TOKEN: new random QA-only token, minimum 32 characters.

QA Supabase project (wfqqfhzwbkkmarselvhf), Edge Functions secrets:
- NEKRONEX_GITHUB_REPOSITORY=RinzlerVoid/NEKRONEX-Event-Scanner-QA
- NEKRONEX_GITHUB_ACTIONS_TOKEN: new fine-grained personal access token for ONLY this repository. Actions read/write, Secrets read, Variables read, Metadata read.
- NEKRONEX_EVENT_WORKER_TOKEN: same QA-only worker token.
- NEKRONEX_GITHUB_WORKFLOW_REF=main

No credentials should be written to chat, source, logs or documentation. Never use
production secrets. Do not grant Contents write or Administration to the runtime token.
Review and protect the workflow source; keep pinned actions and no artifact uploads.

Run the QA health workflow manually and verify ClamAV/CVD/EICAR. The Edge Function
must confirm successful health on current commit within eight hours before accepting
scans. Never manually enable the scanner lease. Validate clean/rejected/error behavior
end-to-end only using synthetic fixtures, and verify that the production worker,
credentials, endpoint and database remain unchanged.

Local tests: python -m unittest discover -s tests -v
