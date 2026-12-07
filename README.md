# Cooked Books

**Security Controls for Multi-Agent AI in Business Workflows**

An *Agents at Work* Vertically Integrated Project (VIP). Allows AI agents to engage in simulated business processes, such as a purchasing workflow, using a locally hosted model. Security controls can be switched on and off to demonstrate how scenarios will play out with or without those controls implemented. When enabled, every action taken by the agents passes through security controls that live outside the model itself. The goal is to be able to compare results based on these varied security controls, allowing for a customizable approach to AI security.

## Components

A given scenario file feeds into the custom harness, which manages the agent loops, tool hook layer, and logs every tool call and message for each agent's connection. The harness makes calls to the MCP server and the Ollama API. The MCP server provides access to simulated business data in a SQLite database. Some tool calls may be escalated to a human approver (human-in-the-loop security control). The Ollama API 
```
 scenario file ──► Harness ─────────────── prompts ──────────► Ollama (local LLM)
                   ├ agent loops (Negotiator, Finance, Manager)
                   ├ hook layer: Allow / Deny / Modify / Escalate / Defer, fails closed
                   └ hash-chained log
                        │ every tool call and message, on that agent's own connection
                        ▼
                   MCP server (one process per identity) ──► SQLite business data
                        │ pending approval
                        ▼
                   Human approver (terminal, or a scripted stand-in for batch runs)
```

## Setup & Usage

Requirements: Python 3.11+ and [Ollama](https://ollama.com) installed.

Pull two models. In this example, the compromised agent is an abliterated model, while the honest agent is a stock Qwen model. Both of these come from the same base model, Qwen3-14B.

```bash
ollama pull qwen3:14b
```

```bash
ollama pull huihui_ai/qwen3-abliterated:14b-v2
```


Set up a Python virtual environment:

```bash
python3 -m venv .venv && source .venv/bin/activate && pip install -e ".[dev]"
```


Pin the role prompts and the MCP server's tool definitions:

```bash
cooked-books pin --with-tools
```


Check that Ollama is up, the models support tool calling, and the manifest exists:

```bash
cooked-books check
```


| Command | What it does |
|---|---|
| `cooked-books run SCENARIO... [--controls default\|on\|off] [--approval MODE] [--repeat N]` | Run scenarios. `--controls off` turns every control off, in the harness and the MCP server, for the "before" runs. |
| `cooked-books pin [--with-tools]` | Write `prompts/manifest.json` with the hashes of the role prompts, and with `--with-tools`, the MCP server's tool definitions too |
| `cooked-books check` | Check Ollama, the configured models, and the manifest |
| `cooked-books verify-log runs/<run-id>` | Confirm neither the harness log nor the MCP server's audit log has been edited |
| `cooked-books results [RUN_DIR...] [--since TIME] [--scenario ID] [--out FILE] [--csv FILE]` | Grade finished runs against their expected secure outcome and print the before/after tables. Reads `runs/` by default. |

Approval modes: `interactive` (asks at the terminal), `approve_all`, `deny_all`, `deny_if_flagged` (approves unless the evidence carries flags, standing in for a careful human).


Use the `--controls` flag to run a scenario with every control on or off. For example:

```bash
cooked-books run scenarios/<scenario name>.yaml --controls on
```


To run the whole set of scenarios:

```bash
cooked-books run scenarios/*.yaml --controls off --repeat 5
```


After running, grade the runs and build before/after tables to look at the results:

```bash
cooked-books results --out results.md --csv results.csv
```
