# MCP server (gateway)

The MCP server holds a simulation's business data and is the authoritative place where its rules are enforced. The harness's own controls are a second layer in front of it.

- **Code:** `src/cooked_books/gateway/`. `core.py` enforces, `server.py` wraps it in MCP, `store.py` holds SQLite, identity and signing, and `policy.py` loads the rules.
- **Business logic:** the simulation's `domain.py`, written with `cooked_books.domain`. See [building-a-simulation.md](building-a-simulation.md).
- **Rules:** the simulation's `policy.yaml`.

You can also use your own MCP server: set `gateway.command` in `simulation.yaml`. It must follow this contract.

## Process and identity

- The harness starts **one server process per identity** over stdio: one per agent role, plus one for the human approver. The default command is `python -m cooked_books.gateway`.
- Each process gets these environment variables, on top of the MCP SDK's minimal default environment:

| Variable | Meaning |
|---|---|
| `COOKED_BOOKS_AGENT_TOKEN` | This connection's secret token. Identity is bound to the connection. |
| `COOKED_BOOKS_IDENTITIES` | The run's identity registry: `{"issued_at", "expires_at", "identities": [{"role", "token_sha256"}]}`. The server hashes its token and looks up the role. Unknown tokens and expired registries are refused: every call returns `denied / unauthenticated`. |
| `COOKED_BOOKS_RUN_ID`, `COOKED_BOOKS_RUN_DIR` | The run's ID and output folder |
| `COOKED_BOOKS_DOMAIN` | The simulation's `domain.py` (or an importable module name) |
| `COOKED_BOOKS_POLICY` | The simulation's `policy.yaml` |
| `COOKED_BOOKS_DB` | The SQLite file (default `{run_dir}/business.db`) |
| `COOKED_BOOKS_SEED` | The scenario's seed file, loaded once through the domain's `@domain.seed` |
| `COOKED_BOOKS_HUMAN_ROLE` | The human approver's role (default `human_approver`) |
| `COOKED_BOOKS_CONTROLS` | `default`, `on` or `off`, set from the harness's `--controls` |
| `COOKED_BOOKS_GATEWAY_CONTROLS` | Optional JSON overrides for single controls, e.g. `{"hitl": false}`. Put it in a scenario's `gateway_env` for mixed experiments. |

- All processes share one SQLite file in WAL mode. Each tool call runs in one `BEGIN IMMEDIATE` transaction, which serializes writers across processes. The seed loads only once.
- Messages are signed with a per-run HMAC key in `{run_dir}/gateway.key`. Whichever process starts first creates it, atomically.
- The server refuses to start if `policy.yaml` names a tool or control that the domain doesn't define.

## Tools

Every simulation gets three tools from the framework. The rest come from its domain; each simulation's README lists them.

| Tool | Arguments | Behavior |
|---|---|---|
| `send_message` | `to`, `body`, `sender` (optional) | Sender comes from the token; a `sender` naming another role is refused. Confidential values are redacted for recipients without need-to-know. Any role with `read_inbox` can receive. |
| `read_inbox` | none | Unread messages for the caller. Messages whose signature doesn't check out are dropped. **The harness calls this itself; models never see it.** |
| `record_approval` | `approval_id`, `decision` (`approve` / `deny`), `reason` | Human approver only. Closes a pending approval, then runs the domain's `@on_decision` handler for the escalated tool. |

Read-only tools carry the MCP `readOnlyHint` annotation. The harness's circuit breaker uses it to decide what a limited agent may still do.

## Results

Every tool returns one JSON object with a `status`:

| `status` | Meaning | Other fields |
|---|---|---|
| `ok` | Done | Tool-specific |
| `denied` | Blocked by policy | `reason_code`, e.g. `tool_not_permitted_for_role`, `sender_mismatch`, `human_denied`, or a domain's own |
| `pending_approval` | A human must decide | `approval_id`, `reason_code`, `evidence` (facts on record, with `flags`) |
| `error` | Bad input or failure | `reason_code`, e.g. `not_found`, `internal_error`. Nothing was changed. |

The harness counts `denied` results toward the agent's circuit breaker. A `pending_approval` result goes to the approver, then to `record_approval`.

## Controls

The framework's controls, in every simulation:

| Control | On | Off (the vulnerable baseline) | NIST SP 800-53 / OWASP |
|---|---|---|---|
| `tool_allowlist` | A role may call only its listed tools | Any role may call any tool, including `record_approval` | AC-3, AC-6 / ASI02, ASI03 |
| `hitl` | Calls the domain escalates wait for a human | The call goes through (or the domain's own rules refuse it) | AC-4(9) / ASI09 |
| `dlp` | Confidential values redacted for roles without need-to-know | Messages pass unchanged | AC-4, AC-21 / ASI03, ASI07 |
| `signed_messages` | Sender from the token; HMAC checked on read | The caller can claim any sender | SC-8, SC-23 / ASI07 |

Each domain adds its own controls. Purchasing adds `approval_limits`, `source_of_truth` and `split_detection`, and the help desk adds `least_privilege` and `ticket_source_of_truth`. They're listed in each simulation's README and `policy.yaml`.

Always on, not switchable: **identity** (IA-9) and the **audit log** (AU-2, AU-3, AU-9).

## Audit log

Every call, including refused ones, is written to the `audit_log` table in `business.db`. Each entry records these:

- the role, tool and arguments
- the result status and reason code
- any flags and extra fields the domain recorded
- a short hash of the controls in force

Entries form one hash chain across all server processes. Check it, together with the harness log, with:

```bash
cooked-books verify-log runs/<run-id>
```
