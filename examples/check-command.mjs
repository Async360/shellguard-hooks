#!/usr/bin/env node
/**
 * Claude Code PreToolUse hook wrapper for shellguard-hooks.
 *
 * This is the small script that examples/claude-code-hook-config.json wires
 * into Claude Code's "PreToolUse" hook for the Bash tool. Claude Code sends
 * the proposed tool call as a JSON payload on stdin, e.g.:
 *
 *   {
 *     "session_id": "...",
 *     "hook_event_name": "PreToolUse",
 *     "tool_name": "Bash",
 *     "tool_input": { "command": "rm -rf /" }
 *   }
 *
 * and reads a JSON decision back on this script's stdout. The exact shapes
 * below (top-level "hooks.PreToolUse[].hooks[].{type,command}" in settings,
 * the stdin payload's "tool_name"/"tool_input.command" fields, and the
 * "hookSpecificOutput.{hookEventName,permissionDecision,
 * permissionDecisionReason}" response fields) were verified against
 * Anthropic's published Claude Code hooks documentation
 * (https://code.claude.com/docs/en/hooks) before writing this file, not
 * guessed.
 *
 * This script has no npm dependencies of its own: it dynamically imports
 * the compiled analyzer from ../dist/src/analyze.js. Run `npm run build` in
 * the repo root before wiring this up (see the repo README for full setup
 * instructions).
 */

import { fileURLToPath } from "node:url";
import path from "node:path";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

async function readStdin() {
  const chunks = [];
  for await (const chunk of process.stdin) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  }
  return Buffer.concat(chunks).toString("utf8");
}

function denyOutput(reasons) {
  return {
    hookSpecificOutput: {
      hookEventName: "PreToolUse",
      permissionDecision: "deny",
      permissionDecisionReason:
        "shellguard-hooks blocked this command (risk: high):\n- " + reasons.join("\n- "),
    },
  };
}

function askOutput(reasons) {
  return {
    hookSpecificOutput: {
      hookEventName: "PreToolUse",
      permissionDecision: "ask",
      permissionDecisionReason:
        "shellguard-hooks flagged this command for manual confirmation (risk: medium):\n- " +
        reasons.join("\n- "),
    },
  };
}

async function main() {
  const raw = await readStdin();

  let payload;
  try {
    payload = JSON.parse(raw);
  } catch {
    // Malformed/unexpected input: fail open rather than break the agent.
    process.exit(0);
    return;
  }

  if (payload.tool_name !== "Bash") {
    process.exit(0);
    return;
  }

  const command = payload.tool_input && payload.tool_input.command;
  if (typeof command !== "string" || command.trim() === "") {
    process.exit(0);
    return;
  }

  const analyzeModulePath = path.join(__dirname, "..", "dist", "src", "analyze.js");
  let analyzeCommand;
  try {
    ({ analyzeCommand } = await import(analyzeModulePath));
  } catch (err) {
    console.error(
      `shellguard-hooks hook: could not load analyzer from ${analyzeModulePath}. ` +
        `Did you run "npm run build" in the shellguard-hooks repo? (${err.message})`
    );
    // Fail open: don't block the agent because our own hook is misconfigured.
    process.exit(0);
    return;
  }

  const result = analyzeCommand(command);

  if (result.risk === "high") {
    console.log(JSON.stringify(denyOutput(result.reasons)));
  } else if (result.risk === "medium") {
    console.log(JSON.stringify(askOutput(result.reasons)));
  }
  // risk === "low": print nothing; Claude Code proceeds with normal handling.

  process.exit(0);
}

main().catch((err) => {
  // A bug in this hook must never be the reason a legitimate command gets
  // stuck; log to stderr and fail open.
  console.error("shellguard-hooks hook error:", err);
  process.exit(0);
});
