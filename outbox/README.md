# outbox

Evidence collected on a machine that can reach the source but cannot reach
the store. `python cli.py collect --collector <id> --out outbox` writes each
payload with its envelope here; commit and push, and the ingest workflow
verifies every envelope against its payload, stores the pair in SharePoint,
seals, and deletes the files. Nothing should live here for longer than one
push.
