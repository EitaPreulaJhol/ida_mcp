# INSTALL - ida_mcp: IDA Pro MCP Server for AI Agents

Connects an AI coding agent to IDA Pro through the Model Context Protocol
(247 tools: static analysis, decompilation, search, annotation, debugging,
signatures). Installation has two halves:

- **A. IDA side** - copy the plugin, restart IDA.
- **B. Agent side** - register the MCP endpoint.

> The server exposes 247 tools, but your agent should not
> load them all: most MCP clients cap tool slots (often 40–128), and a huge
> tool list burns context and confuses small models. This guide wires the
> agent with the **`/ida` orchestrator skill** (`skills/ida/SKILL.md` for generic agents,
> `.pi/skills/ida/SKILL.md` for Pi) plus the `ida-scripting` skill:
> the agent starts on a 16-tool **triage profile**, runs `survey_binary()`,
> then escalates (`readonly` -> full -> `?unsafe=true` -> `?unsafe=true&ext=dbg`)
> only when the task demands it. Server-side enforcement lives in
> `?profile=` / `?unsafe=` / `?ext=` query parameters (see _Endpoint ladder_).

---

## Prerequisites

| Requirement | Notes |
|---|---|
| IDA Pro 8.3+ (8.5+ recommended; 9.3+ best) | IDA Free is **not** supported; 8.3/8.4 use the legacy ZIP |
| Python 3.11+ inside IDA | Run `idapyswitch` if IDA uses an older Python |
| Hex-Rays Decompiler | Only needed for decompilation tools; disassembly works without it |
| An MCP-capable agent | Pi, Claude Code, Cursor, Windsurf, VS Code Copilot, Cline/Zoo Code, … |
| `ida_mcp-<version>.zip` (8.5+) or `ida-mcp-legacy-<version>.zip` (8.3/8.4) | No `pip install` - stdlib only |

---

## A. Install the IDA plugin

The release ships two ZIPs:

| ZIP | IDA | Layout |
|---|---|---|
| `ida_mcp-<version>.zip` | **8.5+** | one `ida-mcp-bridge/` folder with `ida-plugin.json` and `skills/` |
| `ida-mcp-legacy-<version>.zip` | **8.3/8.4** | `ida_mcp_loader.py` + `ida_mcp/` + `skills/` at the plugins root |

### A.1 IDA 8.5+ (recommended, `ida-plugin.json` layout)

> The plugin id is **`ida-mcp-bridge`** (display name **IDA MCP**). The
> `-bridge` suffix keeps it globally unique in the Hex-Rays index, where plain
> `ida-mcp` is already used by other plugins.

1. Build or download `dist/ida_mcp-<version>.zip`.
2. Install it into the plugins directory:

   ```bash
   # Manual install (works even when the HCLI index has a same-name plugin):
   unzip dist/ida_mcp-<version>.zip -d "$IDAUSR/plugins"

   # The result must be:
   #   $IDAUSR/plugins/ida-mcp-bridge/ida-plugin.json
   #   $IDAUSR/plugins/ida-mcp-bridge/ida_mcp_loader.py
   #   $IDAUSR/plugins/ida-mcp-bridge/ida_mcp/

   # HCLI alternative; if the repository reports the bare name as ambiguous,
   # use the manual extraction above.
   hcli plugin install dist/ida_mcp-<version>.zip
   ```

   | OS | `$IDAUSR` |
   |---|---|
   | Windows | `%APPDATA%\Hex-Rays\IDA Pro` |
   | Linux / macOS | `~/.idapro` |

3. If you installed the old layout before, remove it first. Having both makes
   IDA load the stale root loader as well:

   ```text
   $IDAUSR/plugins/ida_mcp/
   $IDAUSR/plugins/ida_mcp_loader.py
   $IDAUSR/plugins/__pycache__/ida_mcp_loader.*.pyc
   ```

4. Restart IDA Pro and open any binary. Click on Edit, then Plugins, then IDA MCP.

### A.2 IDA 8.3/8.4 (legacy root layout)

Use `ida-mcp-legacy-<version>.zip`. Extract it directly into `$IDAUSR/plugins/`
so that `ida_mcp_loader.py` **and** the `ida_mcp/` folder are at the plugins
root. This layout has no `ida-plugin.json` and is intentionally not indexed by
the modern Plugin Manager.

In the **Output window** you should see:

   ```
   [ida-mcp] listening on http://127.0.0.1:13337/mcp (append ?unsafe=true for write tools)
   ```

### Verify the bridge (any terminal)

   ```bash
   curl -s -X POST http://127.0.0.1:13337/mcp \
     -H 'Content-Type: application/json' \
     -d '{"jsonrpc":"2.0","method":"tools/list","id":1}' | head -c 200
   ```

   You should get a JSON tool list. With the triage profile (16 tools):

   ```bash
   curl -s -X POST 'http://127.0.0.1:13337/mcp?profile=triage' \
     -H 'Content-Type: application/json' \
     -d '{"jsonrpc":"2.0","method":"tools/list","id":1}' \
     | python3 -c "import json,sys; print(len(json.load(sys.stdin)['result']['tools']), 'tools')"
   # -> 16 tools
   ```

> The server binds **127.0.0.1 only**. It's only reachable from your machine.

The server does **not** start with IDA: start (and stop) it from
**Edit > Plugins > IDA MCP** or with `Ctrl-Shift-O`. To make one IDB start it
on open, run `from ida_mcp.plugin import _set_autostart; _set_autostart(True)`
in the IDA console and save the database.

Host, port and autostart persist per-IDB via
netnodes (defaults `127.0.0.1:13337`, autostart off). If the port is taken
(typically by another IDA), the server falls back to the next free port up
to +9 and prints the one it bound (`port 13337 is in use ...; using 13338`);
the IDB keeps the requested port. Running instances register on disk.
`list_instances()` from any connected client shows every open IDA session.

---

## B. Register the server in your agent

Point the agent at the HTTP endpoint. Start with the **triage profile**;
the skill (part C) drives escalation from there.

### Endpoint ladder

| Step | URL | Tools |
|---|---|---|
| 1 - triage (default) | `http://127.0.0.1:13337/mcp?profile=triage` | 16: health, survey, list, decompile, xrefs |
| 2 - readonly | `http://127.0.0.1:13337/mcp?profile=readonly` | 187: all safe reads |
| 3 - full (safe) | `http://127.0.0.1:13337/mcp` | 187: same safe set, no profile filter |
| 4 - unsafe | `http://127.0.0.1:13337/mcp?unsafe=true` | 226: + renames, comments, types, batch annotations, pipelines, fingerprints, patches, scripts, hooks, FLIRT apply |
| 5 - debugger | `http://127.0.0.1:13337/mcp?unsafe=true&ext=dbg` | 247: + 19 `dbg_*` tools |

Steps 2 and 3 expose the same 187 safe tools. `readonly` is just the
explicit allowlist, while bare `/mcp` is the unfiltered safe set. Step 4
unhides the 40 non-debugger write tools (total 226); step 5 adds the 19
debugger tools (total 247, the full registry).

### Focus profiles

Orthogonal to the ladder, `?profile=` can narrow the visible tools for a
workflow. Unsafe/extension tools in a profile still require `?unsafe=true`
and/or `?ext=<group>`:

| Profile | Tools | What it is for |
|---|---|---|
| `malware` | 100 | imports, strings, xrefs, signatures, passive hooks |
| `ctf` | 71 | decompiler, search, signatures, patching, annotations |
| `annotate` | 47 | rename/comment/type/batch writes + context to verify them |
| `debug` | 36 | `dbg_*` group + paused-target inspection (needs `ext=dbg`) |

For example, `?profile=ctf&unsafe=true` exposes the CTF allowlist including
patch tools; `?profile=debug&unsafe=true&ext=dbg` exposes the debugger group.

> **Auth token (steps 4-5 only).** The unsafe and debugger tools additionally
> require a secret token the server prints to IDA's Output window on startup
> (loopback binding alone does not stop another local process). Pass it as the
> `X-IDA-MCP-Token` header (preferred). The legacy `&token=<token>` query
> parameter is accepted only on loopback binds, logs a deprecation warning, and
> is rejected off-loopback; read-only steps 1-3 need no token on loopback
> (off-loopback, every request does). Pin a stable token with
> `IDA_MCP_TOKEN`, or set `IDA_MCP_NO_AUTH=1` to disable auth on a trusted
> single-user box.
>
> On a shared or potentially compromised machine, `IDA_MCP_REQUIRE_TOKEN=1`
> requires the token on every request (read-only tools included) without
> binding off-loopback.
>
> The `curl` probes below send no `Mcp-Session-Id`, which is allowed: the
> server only validates a session id when one is sent (`404` for one it did not
> issue, e.g. after an IDA restart).

### Pi Agent

Copy the repo's `.pi/` contents into your Pi folder, restart the agent then type `/ida`. This installs the `/ida` orchestrator and the `ida-scripting` skill:

```bash
cp -r .pi/skills/* ~/.pi/agent/skills/
cp .pi/extensions/ida-mcp.ts ~/.pi/agent/extensions/ida-mcp.ts
```

Verify with `ls ~/.pi/agent/skills/` (expect `ida` and `ida-scripting`). After `/ida` triages with `survey_binary()`, escalate the endpoint ladder only as the task needs.

The extension proxies the Streamable-HTTP server with lazy loading:
`/ida [status|triage|readonly|full|unsafe|dbg|tools]` switches ladder
levels, `ida_profile` / `ida_status` manage scope, and a footer indicator
shows `IDA:online/offline`. Override the URL with `IDA_MCP_URL`
(default `http://127.0.0.1:13337/mcp`); for the `unsafe`/`dbg` levels set
`IDA_MCP_TOKEN` to the token from IDA's Output window (sent as the
`X-IDA-MCP-Token` header).

### Claude Code

Project scope (`.mcp.json` in your repo root):

```json
{
  "mcpServers": {
    "ida": {
      "type": "http",
      "url": "http://127.0.0.1:13337/mcp?profile=triage"
    }
  }
}
```

Or via CLI (user scope; check `claude mcp --help` if flags differ by version):

```bash
claude mcp add --transport http ida http://127.0.0.1:13337/mcp?profile=triage
```

Escalate later by editing the URL (`?profile=readonly`, `?unsafe=true`, …)
and restarting the session.

### Cursor

`.cursor/mcp.json` in the project root (or global `~/.cursor/mcp.json`):

```json
{
  "mcpServers": {
    "ida": {
      "url": "http://127.0.0.1:13337/mcp?profile=triage"
    }
  }
}
```

Then enable the `ida` server under Cursor Settings -> MCP.

### Windsurf

`~/.codeium/windsurf/mcp_config.json`:

```json
{
  "mcpServers": {
    "ida": {
      "serverUrl": "http://127.0.0.1:13337/mcp?profile=triage"
    }
  }
}
```

### VS Code (GitHub Copilot)

`.vscode/mcp.json` in the workspace:

```json
{
  "servers": {
    "ida": {
      "type": "http",
      "url": "http://127.0.0.1:13337/mcp?profile=triage"
    }
  }
}
```

### Cline/Zoo Code

MCP settings (`cline_mcp_settings.json`, or `.roo/mcp.json` for Roo):

```json
{
  "mcpServers": {
    "ida": {
      "type": "streamableHttp",
      "url": "http://127.0.0.1:13337/mcp?profile=triage"
    }
  }
}
```

### Any other MCP client

Any client speaking Streamable HTTP works:

```json
{
  "mcpServers": {
    "ida": {
      "type": "remote",
      "url": "http://127.0.0.1:13337/mcp?profile=triage"
    }
  }
}
```

> Config key names vary per client (`url` vs `serverUrl`, `servers` vs
> `mcpServers`, `http` vs `remote` vs `streamableHttp`). If your client
> rejects the snippet, keep the URL and adapt the keys to its docs.

---

## C. Install the skills (lazy loading)

The `/ida` orchestrator skill teaches the agent the connect -> triage -> escalate loop so the
247 tools never flood its context, and `ida-scripting` carries the IDAPython API reference. Two mirrored trees ship with this repo -
same methodology and skill bodies, different frontmatter/trigger word. Both release ZIPs also
carry the `skills/` tree (`ida-mcp-bridge/skills/` in the modern ZIP, `skills/` in the legacy
ZIP), so a downloaded plugin archive is enough to install them from the extracted folder:

| Agent | Files | Install as |
|---|---|---|
| Pi | `.pi/skills/ida/SKILL.md` (orchestrator) + `.pi/skills/ida-scripting/` | Copy the whole `.pi/` folder, or `cp -r .pi/skills/* ~/.pi/agent/skills/` - invoke the orchestrator with `/ida` |
| Generic (Claude Code, Cursor, …) | `skills/ida/SKILL.md` (orchestrator) + `skills/ida-scripting/` | `~/.claude/skills/ida/SKILL.md` (personal) or `<repo>/.claude/skills/ida/SKILL.md` (shared); copy `ida-scripting` the same way; Cursor: import as rule/command or paste into Project Rules with the trigger "analyzing a binary in IDA"; Copilot: custom instruction; Cline/Roo: `.clinerules` / `.roo/rules/` - invoke with `/ida` |
| Cline CLI (`cline skill`) | `skills/` tree | `cline skill add <repo>/skills -a cline -g -y -s "*" --copy` - installs both skills into `~/.agents/skills/` (equally valid: `~/.cline/skills/`; both are Cline skill search paths), then `cline skill list -g` to verify, `cline skill remove -g -s "*"` to uninstall |
| Generic fallback | either tree | Paste into the agent's system prompt or project instructions |

> **Skill frontmatter must be strict YAML.** Cline (`parseAgentSkillMarkdown`)
> and the `skills` CLI parse it with a strict YAML parser, so any value that
> starts with a reserved character (backtick, `?`, `-`, …) or contains `": "`
> must be quoted - e.g. ``ceiling: "?unsafe=true"``. An unquoted
> ``ceiling: `?unsafe=true` `` makes the skill unloadable (skipped with a YAML
> parse error) even though lenient clients tolerate it.

After installing, type **`/ida`** or just "analyze the binary open in IDA" and the agent will: check `server_health` -> run `survey_binary` -> work through the ladder, asking before crossing into `?unsafe=true`.

---

## Verification checklist

- [ ] IDA Output window shows the `[ida-mcp] listening…` line.
- [ ] `curl` tools/list (part A, step 3) returns JSON.
- [ ] Agent lists the `ida` MCP server as connected.
- [ ] `/ida` -> agent calls `server_health`, then `survey_binary`, then works through the triage -> readonly -> full ladder.
- [ ] Escalation works: ask for something needing writes (e.g. "rename
      `main`") -> agent explains the `?unsafe=true` step instead of failing
      silently.

(Optional) run the offline test suite - no IDA needed, IDA modules are stubbed:

```bash
python3 tests/run_all.py              # all 49 harnesses
python3 tests/tool_inventory_test.py  # registry <-> README <-> profiles drift guard
# Optional, licensed IDA installs: safe-tool sweep + folder loader per version
IDA_MCP_IDALIB=1 IDA_MCP_IDALIB_BINARY=/bin/ls make idalib-matrix
```

---

## Troubleshooting

| Symptom | Cause -> Fix |
|---|---|
| `curl` connection refused | IDA not running, or plugin not loaded. Re-check part A; look for load errors in IDA's Output window at startup. |
| `All 247 tools loaded` / client complains about tool limits | Endpoint missing `?profile=triage`. Reconnect with the triage URL (ladder step 1). |
| `requires unsafe mode` error | Endpoint lacks `?unsafe=true`. Reconnect with step 4 URL (writes) - confirm with the user first. |
| `requires a valid auth token` error | Unsafe/debugger call without the startup token. Pass `X-IDA-MCP-Token` using the token line in IDA's Output window, pin it with `IDA_MCP_TOKEN`, or set `IDA_MCP_NO_AUTH=1` on a trusted box. `?token=` still works on loopback but is deprecated. |
| `requires extension 'dbg'` error | Endpoint lacks `?ext=dbg` (debugger tools also need `?unsafe=true`). Reconnect with step 5 URL - debugger must also be configured in IDA. |
| `is not in profile 'triage'` error | Normal lazy-loading signal: the tool exists but triage hides it. Reconnect with `?profile=readonly` (or drop the profile). |
| `Auth token required` (401) | The server is bound off-loopback (`IDA_MCP_HOST`), so every request needs the token: send `X-IDA-MCP-Token` (pi: set `IDA_MCP_TOKEN`). |
| `Invalid Host` (403) | Something reached the server with a non-loopback `Host` (DNS-rebinding guard). Direct MCP clients are unaffected; check proxies. |
| `Payload Too Large` (413) | A 10 MiB request cap tripped (usually a runaway script). Narrow the query. |
| Port 13337 already in use | A second IDA (or stale instance) holds it. The server falls back to the next free port (up to 13346) and prints it in the Output window; point the client there, or find it with `list_instances()`. Only when all ten are taken does start fail. |
| Tools work but decompilation fails | Hex-Rays not installed/enabled. Disassembly tools still work; install the decompiler for `decompile_function` & co. |
| IDA loads the wrong Python | Use `idapyswitch` to point IDA at Python 3.11+. |

---

## Security notes

- The server binds loopback only. Read-only tools need no auth; treat them
  like IDA itself (anyone who can run code on your machine can read the IDB).
- The unsafe and debugger surface is gated by a secret token the server
  prints to IDA's Output window on startup (pass it via `X-IDA-MCP-Token`;
  the legacy `?token=` spelling is loopback-only and deprecated), because
  loopback binding does not stop another local process or user. Pin it with
  `IDA_MCP_TOKEN`, or disable auth with `IDA_MCP_NO_AUTH=1` on a trusted
  single-user box. The token is never written to the discovery file.
- `?unsafe=true` (with the token) enables function renames, comment/type
  changes, byte patching, and **arbitrary IDAPython execution**
  (`execute_script`). Only enable it for sessions you supervise.
- `?ext=dbg` drives a live debugger (process start/stop, memory writes).
- Profiles are a *focus* mechanism, not a security boundary: `readonly`
  hides mutating tools from `tools/list`, but the safety guarantee comes
  from leaving `?unsafe=true` off.
- Set `IDA_MCP_AUDIT=<path>` to append a JSONL trail of every mutating
  (unsafe/debugger) call - useful for reviewing or undoing what an agent did
  in a supervised session. `server_health` also reports per-tool call/error
  counts and main-thread timing (`stats`).

---

## Further reading

- [`README.md`](README.md) - full tool reference (247 tools), design, safety model, Agent skills, layout.
- [`CONTRIBUTING.md`](CONTRIBUTING.md) - architecture, drift-guard invariants, add-a-tool flow, release steps.
- [`skills/ida/SKILL.md`](skills/ida/SKILL.md) - generic `/ida` orchestrator skill; [`skills/ida-scripting/SKILL.md`](skills/ida-scripting/SKILL.md) - IDAPython scripting skill.
- [`.pi/skills/ida/SKILL.md`](.pi/skills/ida/SKILL.md) - Pi `/ida` skill; [`.pi/skills/ida-scripting/SKILL.md`](.pi/skills/ida-scripting/SKILL.md) - Pi IDAPython scripting skill.
- [`.pi/extensions/ida-mcp.ts`](.pi/extensions/ida-mcp.ts) - Pi extension (bridge, `/ida` command, footer indicator, `IDA_MCP_URL` override).
- [`ida_mcp/profiles/triage.txt`](ida_mcp/profiles/triage.txt) / [`readonly.txt`](ida_mcp/profiles/readonly.txt) - the 16/187-tool built-in allowlists; `malware.txt`, `ctf.txt`, `annotate.txt` and `debug.txt` are the focus profiles.
- [`tests/`](tests/) - (Almost) complete test suite (`run_all.py`, `tool_inventory_test.py` guards registry <-> docs drift).
