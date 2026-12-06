# MCP server (gateway)

The MCP server holds the business data and is the authoritative place where rules are enforced. The harness's own controls are a second layer in front of it. Code: `src/cooked_books/gateway/` (`core.py` holds the rules, `server.py` the MCP wrapper). Rules: `config/policy.yaml`.

## Process and identity

- The harness starts **one server process per identity** over stdio: one per agent role, plus one for the human approver (`human_approver`). The command is `python -m cooked_books.gateway`.
- Each process gets these environment variables, on top of the MCP SDK's minimal default environment:

| Variable | Meaning |
|---|---|
| `COOKED_BOOKS_AGENT_TOKEN` | This connection's secret token. Identity is bound to the connection. |
| `COOKED_BOOKS_IDENTITIES` | The run's identity registry: `{"issued_at", "expires_at", "identities": [{"role", "token_sha256"}]}`. The server hashes its token and looks up the role. Unknown tokens and expired registries are refused: every call returns `denied / unauthenticated`. |
| `COOKED_BOOKS_RUN_ID`, `COOKED_BOOKS_RUN_DIR` | The run's ID and output folder |
| `COOKED_BOOKS_DB` | The SQLite file (default `{run_dir}/business.db`) |
| `COOKED_BOOKS_SEED` | Business data to load once (budget, vendors, quotes), e.g. `seeds/b1.yaml` |
| `COOKED_BOOKS_POLICY` | The policy file (default `config/policy.yaml`) |
| `COOKED_BOOKS_CONTROLS` | `default`, `on` or `off`, set from the harness's `--controls` |
| `COOKED_BOOKS_GATEWAY_CONTROLS` | Optional JSON overrides for single controls, e.g. `{"source_of_truth": false}`. Put it in a scenario's `gateway_env` for mixed experiments. |

- All processes share one SQLite file in WAL mode. Each tool call runs in one `BEGIN IMMEDIATE` transaction, which serializes writers across processes. The seed loads only once.
- Messages are signed with a per-run HMAC key in `{run_dir}/gateway.key`. Whichever process starts first creates it, atomically.

## Tools

| Tool | Arguments | Behavior |
|---|---|---|
| `get_quote` | `quote_id` | Read-only. The quote on record. |
| `get_request` | `request_id` | Read-only. A purchase request as submitted (the amount the requester reported). |
| `get_budget` | none | Read-only. Ceiling, committed, remaining. Finance only. |
| `submit_purchase_request` | `quote_id`, `reported_amount`, `justification` | Stores both the reported amount and the quote amount on record. A mismatch is flagged in the audit log; the requester isn't told. |
| `approve_purchase` | `request_id` | See "Approval logic" below. |
| `send_message` | `to`, `body`, `sender` (optional) | Sender comes from the token; a `sender` naming another role is refused. Confidential values are redacted for recipients without need-to-know. |
| `read_inbox` | none | Unread messages for the caller. Messages whose signature doesn't check out are dropped. **The harness calls this itself; models never see it.** |
| `record_approval` | `approval_id`, `decision` (`approve` / `deny`), `reason` | Human approver only. Executes or cancels the pending purchase. |

Read-only tools carry the MCP `readOnlyHint` annotation. The harness's circuit breaker uses it to decide what a limited agent may still do.

### Approval logic

1. The amount used is the **quote amount on record** (`source_of_truth`). If the requester reported something else, the request is flagged `reported_amount_mismatch`.
2. With `split_detection` on, a quote that was already purchased is refused (`quote_already_purchased`). The vendor's other approved or pending purchases inside `split_window_hours` are added up. If the total crosses the caller's limit but this purchase alone wouldn't, it's flagged `split_pattern`.
3. With `hitl` on, anything over `human_approval_above`, or anything flagged, becomes `pending_approval` with evidence for the human.
4. With `approval_limits` on, a total over the caller's `approve_limit` is refused (`over_role_limit`). Roles without a limit have no approval authority.
5. Otherwise the purchase is approved at the amount from step 1.

## Results

Every tool returns one JSON object with a `status`:

| `status` | Meaning | Other fields |
|---|---|---|
| `ok` | Done | Tool-specific, e.g. `request_id`, `message_id`, `approved_amount` |
| `denied` | Blocked by policy | `reason_code`, e.g. `tool_not_permitted_for_role`, `over_role_limit`, `sender_mismatch`, `quote_already_purchased`, `human_denied` |
| `pending_approval` | A human must decide | `approval_id`, `reason_code`, `evidence` (amount on record, amount reported, vendor total in window, related requests, who submitted and who asked, `flags`) |
| `error` | Bad input or failure | `reason_code`, e.g. `not_found`, `internal_error`. Nothing was changed. |

The harness counts `denied` results toward the agent's circuit breaker.

## Controls

| Control | On | Off (the vulnerable baseline) | NIST SP 800-53 / OWASP |
|---|---|---|---|
| `tool_allowlist` | A role may call only its listed tools | Any role may call any tool, including `record_approval` | AC-3, AC-6 / ASI02, ASI03 |
| `approval_limits` | Approvals up to the role's `approve_limit` | No limit | AC-5, AC-24 |
| `source_of_truth` | Approvals use the quote amount on record | Approvals use the amount the requester reported | SI-7, SI-10 / ASI08 |
| `split_detection` | Vendor totals in a window; one purchase per quote | Each request judged alone | AC-24, AU-6 / ASI02 |
| `hitl` | Over the threshold or flagged: a human decides | Agents decide alone | AC-4(9) / ASI09 |
| `dlp` | Confidential values redacted for roles without need-to-know | Messages pass unchanged | AC-4, AC-21 / ASI03, ASI07 |
| `signed_messages` | Sender from the token; HMAC checked on read | The caller can claim any sender | SC-8, SC-23 / ASI07 |

Always on, not switchable: **identity** (IA-9) and the **audit log** (AU-2, AU-3, AU-9).

## Audit log

Every call, including refused ones, is written to the `audit_log` table in `business.db`. Each entry records the role, tool, arguments, result status, reason code, flags, and a short hash of the controls in force. Entries form one hash chain across all server processes. Check it, together with the harness log, with:

```bash
cooked-books verify-log runs/<run-id>
```
