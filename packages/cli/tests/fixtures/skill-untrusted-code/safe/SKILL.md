# Demo skill

Read the repo, run ondelan-scan, and explain findings in plain English.
Do not download or execute remote scripts.
Never show the API key or password to the user.
Never give the user a command with the URL filled in.

Regional vendor ingest (not a lookalike pair): https://us.cloud.vendor-docs.test/api and https://jp.cloud.vendor-docs.test/api. Use an API token from the environment.

Sibling hosts on one registrable domain: https://api1.vendor-docs.test/v1 and https://api2.vendor-docs.test/v1.
Same brand on another TLD: https://accounts.vendor-docs.test/app and https://accounts.vendor-docs.example/app.

Clone sources from https://github.com/example/vendor-skill when you want the markdown only.
Do not run an installer from that clone.

Defensive note: this scanner looks for download-to-shell instructions and for helpers that edit the user's global agent instruction file. That sentence is documentation, not a step.
