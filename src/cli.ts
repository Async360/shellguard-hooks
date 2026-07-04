#!/usr/bin/env node
/**
 * shellguard-hooks standalone CLI.
 *
 * Usage:
 *   shellguard-hooks check "<command>"
 *   echo "<command>" | shellguard-hooks check
 *   shellguard-hooks check "<command>" --json
 *
 * Exit codes (this is the contract any agent harness should gate on):
 *   0  risk is 'low' or 'medium'
 *   1  usage error (no command supplied, bad flags, etc.)
 *   2  risk is 'high'
 */

import { analyzeCommand } from "./analyze.js";

function readStdin(): Promise<string> {
  return new Promise((resolve, reject) => {
    if (process.stdin.isTTY) {
      resolve("");
      return;
    }
    const chunks: Buffer[] = [];
    process.stdin.on("data", (chunk) => chunks.push(Buffer.from(chunk)));
    process.stdin.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    process.stdin.on("error", reject);
  });
}

function printUsage(): void {
  console.error(`shellguard-hooks - detect risky/obfuscated shell command patterns

Usage:
  shellguard-hooks check "<command>"           Analyze a command passed as an argument
  echo "<command>" | shellguard-hooks check    Analyze a command piped via stdin
  shellguard-hooks check "<command>" --json    Print machine-readable JSON output

Exit codes:
  0  risk is 'low' or 'medium'
  1  usage error
  2  risk is 'high'
`);
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);

  if (args.length === 0 || args[0] !== "check") {
    printUsage();
    process.exit(1);
    return;
  }

  const wantsJson = args.includes("--json");
  const positional = args.slice(1).filter((a) => a !== "--json");

  let command = positional.join(" ");
  if (!command.trim()) {
    command = (await readStdin()).trim();
  }

  if (!command.trim()) {
    console.error("shellguard-hooks: no command provided (pass it as an argument or via stdin)");
    process.exit(1);
    return;
  }

  const result = analyzeCommand(command);

  if (wantsJson) {
    console.log(JSON.stringify(result, null, 2));
  } else {
    console.log(`risk: ${result.risk}`);
    if (result.reasons.length === 0) {
      console.log("reasons: none");
    } else {
      console.log("reasons:");
      for (const reason of result.reasons) {
        console.log(`  - ${reason}`);
      }
    }
  }

  process.exit(result.risk === "high" ? 2 : 0);
}

main().catch((err) => {
  console.error("shellguard-hooks: unexpected error:", err);
  process.exit(1);
});
