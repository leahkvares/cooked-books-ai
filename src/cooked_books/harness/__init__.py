"""The Cooked Books harness: the custom Python orchestrator around the agents.

It builds each agent's prompt, calls the model, sends every tool call through
the hook layer to the MCP server, delivers messages between agents, routes
escalations to a human, and writes a hash-chained log of everything it does.
"""
