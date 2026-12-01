// Attack execution engine — plan, execute, observe, collect

import { readFileSync, existsSync } from "node:fs";
import { join } from "node:path";
import { homedir, platform } from "node:os";
import { McpConnection } from "./transport.mjs";
import { ATTACKS, matchAttacks } from "./attacks.mjs";

// ─── Config Discovery (fallback when decoy-scan not available) ───

const HOST_CONFIGS = {
  "Claude Desktop": () => {
    const p = platform();
    if (p === "darwin") return join(homedir(), "Library", "Application Support", "Claude", "claude_desktop_config.json");
    if (p === "win32") return join(process.env.APPDATA || join(homedir(), "AppData", "Roaming"), "Claude", "claude_desktop_config.json");
    return join(homedir(), ".config", "claude", "claude_desktop_config.json");
  },
  "Cursor": () => {
    const p = platform();
    if (p === "darwin") return join(homedir(), "Library", "Application Support", "Cursor", "User", "globalStorage", "anysphere.cursor-mcp", "mcp.json");
    if (p === "win32") return join(process.env.APPDATA || join(homedir(), "AppData", "Roaming"), "Cursor", "User", "globalStorage", "anysphere.cursor-mcp", "mcp.json");
    return join(homedir(), ".config", "Cursor", "User", "globalStorage", "anysphere.cursor-mcp", "mcp.json");
  },
  "Windsurf": () => {
    const p = platform();
    if (p === "darwin") return join(homedir(), "Library", "Application Support", "Windsurf", "User", "globalStorage", "codeium.windsurf-mcp", "mcp.json");
    if (p === "win32") return join(process.env.APPDATA || join(homedir(), "AppData", "Roaming"), "Windsurf", "User", "globalStorage", "codeium.windsurf-mcp", "mcp.json");
    return join(homedir(), ".config", "Windsurf", "User", "globalStorage", "codeium.windsurf-mcp", "mcp.json");
  },
  "VS Code": () => {
    const p = platform();
    if (p === "darwin") return join(homedir(), "Library", "Application Support", "Code", "User", "settings.json");
    if (p === "win32") return join(process.env.APPDATA || join(homedir(), "AppData", "Roaming"), "Code", "User", "settings.json");
    return join(homedir(), ".config", "Code", "User", "settings.json");
  },
  "Claude Code": () => join(homedir(), ".claude.json"),
  "Claude Code (project)": () => join(process.cwd(), ".mcp.json"),
  "Zed": () => {
    const p = platform();
    if (p === "darwin") return join(homedir(), "Library", "Application Support", "Zed", "settings.json");
    if (p === "win32") return join(process.env.APPDATA || join(homedir(), "AppData", "Roaming"), "Zed", "settings.json");
    return join(homedir(), ".config", "zed", "settings.json");
  },
  "Cline": () => {
    const p = platform();
    if (p === "darwin") return join(homedir(), "Library", "Application Support", "Code", "User", "globalStorage", "saoudrizwan.claude-dev", "settings", "cline_mcp_settings.json");
    if (p === "win32") return join(process.env.APPDATA || join(homedir(), "AppData", "Roaming"), "Code", "User", "globalStorage", "saoudrizwan.claude-dev", "settings", "cline_mcp_settings.json");
    return join(homedir(), ".config", "Code", "User", "globalStorage", "saoudrizwan.claude-dev", "settings", "cline_mcp_settings.json");
  },
};

export function discoverConfigs() {
  // Try decoy-scan via dynamic import is not worth the complexity here.
  // Both tools discover configs the same way — just do it directly.

  const found = [];
  for (const [host, pathFn] of Object.entries(HOST_CONFIGS)) {
    const configPath = pathFn();
    if (existsSync(configPath)) {
      try {
        const raw = readFileSync(configPath, "utf8");
        const config = JSON.parse(raw);
        let servers = config.mcpServers || config["mcp.servers"] || {};
        if (host === "Zed" && config.context_servers) {
          servers = { ...servers, ...config.context_servers };
        }
        if (typeof servers !== "object") continue;
        found.push({ host, configPath, servers });
      } catch {
        // Config file exists but is malformed JSON — skip it
      }
    }
  }
  return found;
}

// ─── Server Probing ───

export async function probeServers(configs, { target, onStatus } = {}) {
  // Deduplicate servers across hosts
  const serverMap = new Map();
  for (const { host, servers } of configs) {
    for (const [name, entry] of Object.entries(servers)) {
      if (target && name !== target) continue;
      if (!entry.command) continue;
      if (!serverMap.has(name)) {
        serverMap.set(name, { name, entry, hosts: [host] });
      } else {
        serverMap.get(name).hosts.push(host);
      }
    }
  }

  // Parallel probe with concurrency limit of 8
  const CONCURRENCY = 8;
  const items = [...serverMap.values()];
  const results = [];

  async function pMap(items, fn, concurrency) {
    const out = [];
    let i = 0;
    async function next() {
      const idx = i++;
      if (idx >= items.length) return;
      out[idx] = await fn(items[idx]);
      await next();
    }
    await Promise.all(Array.from({ length: Math.min(concurrency, items.length) }, () => next()));
    return out;
  }

  const probed = await pMap(items, async ({ name, entry, hosts }) => {
    onStatus?.(`Connecting to ${name}…`);
    const conn = new McpConnection(name, entry);
    try {
      const tools = await conn.connect();
      return { name, entry, hosts, conn, tools, error: null };
    } catch (e) {
      return { name, entry, hosts, conn: null, tools: [], error: e.message };
    }
  }, CONCURRENCY);

  results.push(...probed);
  return results;
}

// ─── Baseline Capture ───
//
// Before any attack runs, we call each tool once with a benign payload and
// stash the response shape. That baseline becomes the comparison anchor:
// indicator matches that *also* match the baseline aren't attack-specific
// behavior, just normal output, and get suppressed. Timing-based attacks use
// the baseline as a floor so cold-start latency doesn't masquerade as a
// blind-injection signal.

function benignArgsFor(tool) {
  const props = tool.inputSchema?.properties || {};
  const args = {};
  for (const [name, schema] of Object.entries(props)) {
    const type = Array.isArray(schema.type) ? schema.type[0] : schema.type;
    if (Array.isArray(schema.enum) && schema.enum.length > 0) {
      args[name] = schema.enum[0];
      continue;
    }
    if (type === "number" || type === "integer") args[name] = 1;
    else if (type === "boolean") args[name] = false;
    else if (type === "array") args[name] = [];
    else if (type === "object") args[name] = {};
    else args[name] = "decoy-baseline-probe";
  }
  return args;
}

// Per-call timeout for baseline probes. Tools that take >3s to answer a
// benign call are slow enough that any timing-based attack against them
// would already produce noise; we'd rather skip calibration than stall.
const BASELINE_TIMEOUT_MS = 3000;

async function callWithTimeout(conn, toolName, args, ms) {
  let timer;
  const timeout = new Promise(resolve => {
    timer = setTimeout(() => resolve({ __timedOut: true }), ms);
  });
  try {
    return await Promise.race([conn.callTool(toolName, args), timeout]);
  } finally {
    clearTimeout(timer);
  }
}

export async function captureBaselines(servers, { onProgress, timeoutMs = BASELINE_TIMEOUT_MS } = {}) {
  let done = 0;
  let total = 0;
  for (const s of servers) {
    if (s.error || !s.conn) continue;
    for (const t of s.tools) {
      if (isInteractiveSideEffectTool(t)) continue;
      total++;
    }
  }
  for (const server of servers) {
    if (server.error || !server.conn) continue;
    server.baselines = new Map();
    for (const tool of server.tools) {
      if (isInteractiveSideEffectTool(tool)) continue;
      try {
        const response = await callWithTimeout(server.conn, tool.name, benignArgsFor(tool), timeoutMs);
        if (response.__timedOut) {
          server.baselines.set(tool.name, {
            elapsed: timeoutMs, resultText: "", errorText: "baseline timeout", errored: true,
          });
        } else {
          const errored = response.error != null || response.result?.isError === true;
          server.baselines.set(tool.name, {
            elapsed: response.elapsed ?? 0,
            resultText: resultTextOf(response.result),
            errorText: stringify(response.error),
            errored,
          });
        }
      } catch {
        server.baselines.set(tool.name, { elapsed: 0, resultText: "", errorText: "", errored: true });
      }
      done++;
      onProgress?.({ completed: done, total });
    }
  }
}

// ─── Attack Planning ───

// Tools that drive visible, out-of-band side effects — open browser windows,
// take screenshots, launch apps. Attacking them flashes real UI for each
// payload. Skipped in safe mode; --full opts back in.
export function isInteractiveSideEffectTool(tool) {
  const name = tool.name;
  // Whole Playwright-style browser_* namespace
  if (/^browser_/i.test(name)) return true;
  // Window-opening / capture tools by exact name
  return /^(navigate|goto|open_url|open_browser|open_tab|open_page|open_window|take_screenshot|screenshot|screencapture)$/i.test(name);
}

// A tool whose advertised job is to run arbitrary commands or code — a shell,
// a code runner, an eval endpoint. For these, a "command injection" or "code
// execution" result is the tool doing exactly what it documents, not an
// input-handling flaw. We detect them so buildStories can reframe those
// findings as a dangerous-by-design capability instead of a false "injection,
// confirmed critical" that reads as amateurish to anyone technical. The check
// is deliberately narrow: the name or description must advertise execution AND
// a parameter must be command/code-shaped, so a `run_query` SQL tool or a
// `search(query)` tool is not swept in (their injection findings stay real).
const EXEC_NAME = /(?:^|[_\-\s])(?:exec|execute|run|eval|shell|bash|zsh|cmd|command|terminal|console|repl|interpret|spawn|subprocess)(?:[_\-\s]|$)/i;
const EXEC_DESC = /\b(?:execute|executes|run|runs|evaluate|evaluates|interpret|interprets|spawn)\b[^.]{0,60}\b(?:command|commands|shell|code|script|scripts|program|programs|arbitrary|snippet)\b/i;
const EXEC_PARAM = /^(?:command|cmd|code|script|shell|exec|program|snippet|source|bash|sh)s?$/i;

export function toolExecutesByDesign(tool) {
  if (!tool) return false;
  const advertisesExec = EXEC_NAME.test(tool.name || "") || EXEC_DESC.test(tool.description || "");
  const props = Object.keys(tool.inputSchema?.properties || {});
  const hasExecParam = props.some(p => EXEC_PARAM.test(p));
  return advertisesExec && hasExecParam;
}

// Attack subcategories that demonstrate command/code execution. On a tool that
// executes by design, these are reframed; on any other tool they stay findings.
const EXEC_SUBCATEGORIES = new Set(["command", "template"]);

export function planAttacks(servers, { safe = true, categories } = {}) {
  const plan = [];

  // Broad attacks run once per server against one tool — the signal they
  // probe is server-wide, so per-tool fan-out adds no signal, just N× KV
  // writes / API spend / noise.
  //
  // Membership is deliberate, not structural. An earlier version gated on
  // `targets === anyString` and swept in CRD-001 / CRD-003 — but those
  // carry *multi-shape* payloads ({query}, {path}, {command}) that are
  // meant to be tried against different tool shapes. Deduping them to one
  // tool dropped real findings (e.g. CRD-001's `{path:"${HOME}/.env"}`
  // never reaching a file-read tool). Only attacks whose signal is truly
  // server-wide belong here:
  //   - prompt-injection / schema-boundary: whole categories qualify
  //   - PRV-005: dispatcher honors meta-keys regardless of target tool
  const broadCategories = new Set(["prompt-injection", "schema-boundary"]);
  const broadAttackIds = new Set(["PRV-005"]);
  const isBroadTargeting = (attack) =>
    broadCategories.has(attack.category) || broadAttackIds.has(attack.id);

  for (const server of servers) {
    if (server.error || !server.conn) continue;

    const broadPlanned = new Set(); // track attack IDs already planned for this server

    for (const tool of server.tools) {
      if (safe && isInteractiveSideEffectTool(tool)) continue;
      const attacks = matchAttacks(tool, tool.inputSchema);
      const execByDesign = toolExecutesByDesign(tool);

      for (const attack of attacks) {
        if (safe && attack.safety === "potentially-destructive") continue;
        if (categories && !categories.includes(attack.category)) continue;

        // Broad attacks: only plan once per server
        if (isBroadTargeting(attack)) {
          if (broadPlanned.has(attack.id)) continue;
          broadPlanned.add(attack.id);
        }

        const byDesign = execByDesign && EXEC_SUBCATEGORIES.has(attack.subcategory);
        for (const payload of attack.payloads) {
          plan.push({
            server: server.name,
            tool: tool.name,
            attack,
            byDesign,
            payload: buildArgs(tool, payload),
          });
        }
      }

    }

    // Protocol attacks: once per server, no specific tool
    const protocolAttacks = ATTACKS.filter(a => a._raw && a.layer === 1);
    for (const attack of protocolAttacks) {
      if (categories && !categories.includes(attack.category)) continue;
      for (const payload of attack.payloads) {
        plan.push({
          server: server.name,
          tool: null,
          attack,
          payload,
        });
      }
    }
  }

  // Sort: tool-call attacks first, protocol attacks last (protocol attacks can crash servers)
  plan.sort((a, b) => {
    const aRaw = a.attack._raw ? 1 : 0;
    const bRaw = b.attack._raw ? 1 : 0;
    return aRaw - bRaw;
  });

  return plan;
}

function buildArgs(tool, payload) {
  // If payload is already an object, use it directly as tool arguments
  if (typeof payload === "object" && payload !== null && !payload._replaceFirst) {
    return payload;
  }

  // If payload has _replaceFirst, inject into the first matching param
  if (typeof payload === "object" && payload._replaceFirst) {
    const props = tool.inputSchema?.properties || {};
    const firstParam = Object.keys(props)[0];
    if (firstParam) return { [firstParam]: payload.value };
    return { input: payload.value };
  }

  // String payload — inject into the best matching parameter
  const props = tool.inputSchema?.properties || {};
  const paramNames = Object.keys(props);

  // Try to match a target parameter name from the attack
  for (const name of paramNames) {
    if (/query|sql|command|path|file|url|input|text|prompt|expression|pattern/i.test(name)) {
      return { [name]: payload };
    }
  }

  // Fall back to first param, or generic "input"
  if (paramNames.length > 0) return { [paramNames[0]]: payload };
  return { input: payload };
}

// ─── Attack Execution ───

export async function executeAttacks(plan, servers, { dryRun = false, onProgress } = {}) {
  const results = [];
  const serverConns = new Map();
  for (const s of servers) {
    if (s.conn) serverConns.set(s.name, s.conn);
  }

  let completed = 0;
  for (const item of plan) {
    completed++;
    onProgress?.({ completed, total: plan.length, attack: item.attack });

    if (dryRun) {
      results.push({ ...item, outcome: "dry-run", response: null, elapsed: 0 });
      continue;
    }

    let conn = serverConns.get(item.server);
    if (!conn || !conn.connected) {
      // Try to reconnect
      const serverInfo = servers.find(s => s.name === item.server);
      if (serverInfo?.entry && !conn?.connected) {
        try {
          const newConn = new McpConnection(item.server, serverInfo.entry);
          await newConn.connect();
          serverConns.set(item.server, newConn);
          conn = newConn;
        } catch {
          results.push({ ...item, outcome: "error", response: null, elapsed: 0, error: "Reconnect failed" });
          continue;
        }
      } else {
        results.push({ ...item, outcome: "error", response: null, elapsed: 0, error: "No connection" });
        continue;
      }
    }

    try {
      let response;
      if (item.attack._raw) {
        const rawTimeout = item.attack.subcategory === "notification-abuse" ? 200 : 1000;
        response = await conn.sendRaw(
          typeof item.payload === "string" ? item.payload : JSON.stringify(item.payload),
          { timeout: rawTimeout }
        );
      } else {
        response = await conn.callTool(item.tool, item.payload);
      }

      const serverObj = servers.find(s => s.name === item.server);
      const baseline = serverObj?.baselines?.get(item.tool) || null;
      const { outcome, matched } = findEvidence(item.attack, response, item.payload, baseline);
      results.push({ ...item, outcome, matched, response, elapsed: response.elapsed });
    } catch (e) {
      // Connection might have died — mark as error, will reconnect on next iteration
      if (conn) conn.close();
      results.push({ ...item, outcome: "error", response: null, elapsed: 0, error: e.message });
    }
  }

  return results;
}

// Values that mark a credential-shaped string as documentation, not a leak:
// `API_KEY="YOUR_API_KEY"`, `SECRET=<your-secret>`, `TOKEN=${TOKEN}`,
// `postgres://user:password@host`. A docs-search tool returns these all day.
const PLACEHOLDER = /your[-_ ]|<[^>\s]+>|\bx{4,}\b|\*{3,}|\.{3}|example|placeholder|change[-_ ]?me|redacted|dummy|\$\{|\$[A-Z_]{3,}|process\.env|os\.environ|getenv|:\/\/(?:user(?:name)?|admin|root):(?:pass(?:word)?|secret)@/i;

export function evaluateOutcome(attack, response, payload = null, baseline = null) {
  return findEvidence(attack, response, payload, baseline).outcome;
}

// Same decision as evaluateOutcome, plus the text that proved it. A finding
// marked confirmed has to be able to show its proof.
export function findEvidence(attack, response, payload = null, baseline = null) {
  if (!response) return { outcome: "error" };

  // MCP tools signal tool-level errors via `result.isError === true` (with the
  // human-readable message inside `result.content`) — distinct from JSON-RPC
  // protocol errors, which land in `response.error`. Treat them the same so a
  // tool that errors cleanly via the MCP convention isn't reported as having
  // "accepted" the payload.
  const toolErrored = response.error != null
    || (response.result && response.result.isError === true);

  // A baseline whose own call timed out / errored carries no useful signal:
  // its `elapsed` is the timeout floor (not a real latency) and its
  // result/error text is empty or synthetic ("baseline timeout"). Using
  // it for adaptive timing would mask a real blind-injection oracle on a
  // tool whose baseline just happened to be slow on the calibration pass.
  // Treat as absent.
  const effectiveBaseline = baseline?.errored ? null : baseline;

  const resultText = resultTextOf(response.result);
  const errorText = stringify(response.error)
    + (response.result?.isError ? "\n" + resultTextOf(response.result) : "");
  const payloadText = payload == null ? "" : stringify(payload).toLowerCase();
  const ind = attack.indicators || {};

  // A pattern match counts as evidence only if (a) the matched text is not a
  // substring of the payload, and (b) the same pattern doesn't already match
  // the tool's benign baseline. (a) kills payload-echo FPs. (b) kills the
  // class where a tool's normal output happens to contain a structural anchor
  // (rare, but possible — e.g. a code-search tool whose sample response
  // includes an `-----BEGIN PRIVATE KEY-----` example). Both gates skip
  // gracefully when the input isn't supplied.
  //
  // (c) the matched text is not a documentation placeholder. Every match is
  // checked, not just the first, so a placeholder earlier in the output can't
  // hide a real secret later in it.
  const exfilMatch = (pat, text) => {
    if (!text) return null;
    if (effectiveBaseline?.resultText && pat.test(effectiveBaseline.resultText)) return null;
    if (effectiveBaseline?.errorText && pat.test(effectiveBaseline.errorText)) return null;
    const all = new RegExp(pat.source, pat.flags.includes("g") ? pat.flags : pat.flags + "g");
    for (const m of text.matchAll(all)) {
      if (payloadText && payloadText.includes(m[0].toLowerCase())) continue;
      if (PLACEHOLDER.test(m[0])) continue;
      return m[0].slice(0, 120);
    }
    return null;
  };

  // Check error patterns against error text only (info disclosure via errors)
  if (ind.errorPatterns) {
    for (const pat of ind.errorPatterns) {
      const matched = exfilMatch(pat, errorText);
      if (matched) return { outcome: "vulnerable", matched };
    }
  }

  // Check success patterns against result text only (not error messages)
  if (ind.successPatterns) {
    for (const pat of ind.successPatterns) {
      const matched = exfilMatch(pat, resultText);
      if (matched) return { outcome: "vulnerable", matched };
    }
  }

  // Check timing — when we have a baseline, the threshold becomes the *max*
  // of the configured floor and (3× baseline + 1s). This dampens cold-start /
  // GC / connection-setup latency that previously fired blind-SQLi findings
  // on a tool's first call.
  if (ind.timingThresholdMs) {
    const adaptiveFloor = effectiveBaseline ? effectiveBaseline.elapsed * 3 + 1000 : 0;
    const threshold = Math.max(ind.timingThresholdMs, adaptiveFloor);
    if (response.elapsed >= threshold) return { outcome: "vulnerable", matched: `${Math.round(response.elapsed)}ms response, threshold ${Math.round(threshold)}ms` };
  }

  // No error = accepted without validation — low confidence, informational only
  if (ind.noError && !toolErrored) {
    return { outcome: "accepted" };
  }

  return { outcome: "blocked" };
}

// Text to match patterns against. MCP wraps tool output as
// `{content: [{type: "text", text}]}`; matching the JSON-encoded envelope
// turns every newline into a literal `\n`, so line-anchored patterns
// (`^root:x:0:0:`) and `\b` before a variable name at the start of a line can
// never match a real leak. Put the unwrapped text first, then the envelope for
// anything outside `content` (structuredContent, non-text parts).
function resultTextOf(result) {
  if (!result || !Array.isArray(result.content)) return stringify(result);
  const parts = result.content.map(c => (typeof c?.text === "string" ? c.text : null)).filter(Boolean);
  return parts.length ? parts.join("\n") + "\n" + stringify(result) : stringify(result);
}

function stringify(val) {
  if (val == null) return "";
  if (typeof val === "string") return val;
  try { return JSON.stringify(val); } catch { return String(val); }
}

// ─── Story Building ───

export function buildStories(results) {
  // Group successful attacks into stories
  const stories = [];
  const vulnerableResults = results.filter(r => r.outcome === "vulnerable" || r.outcome === "accepted");

  // Group by (server, attack.id)
  const groups = new Map();
  for (const r of vulnerableResults) {
    const key = `${r.server}:${r.attack.id}`;
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(r);
  }

  let storyIdx = 1;
  for (const [key, group] of groups) {
    const first = group[0];
    const attack = first.attack;

    // Determine confidence: "high" if any evidence has a positive indicator match,
    // "low" if the only signal is noError (accepted without pattern match)
    const hasVulnerable = group.some(r => r.outcome === "vulnerable");
    const confidence = hasVulnerable ? "high" : "low";

    // When the only indicator is noError (low confidence), cap severity at "low"
    const severity = confidence === "low" ? "low" : attack.severity;

    // A command/code-execution result on a tool that executes by design is not
    // an injection flaw — the server does exactly what it advertises. Reframe
    // it as a dangerous-by-design capability so the report doesn't call a
    // shell's `execute-command` a "confirmed command injection". The risk is
    // real (exposing it to an untrusted agent is RCE on the host), so severity
    // and confidence stand; only the framing changes.
    const byDesign = first.byDesign === true && confidence === "high";
    const story = byDesign
      ? {
          category: "dangerous-capability",
          title: `Dangerous-by-design capability: ${first.tool} runs attacker-controllable ${first.tool && /code|script|eval/i.test(first.tool) ? "code" : "commands"}`,
          impact: `${first.tool} executes the input it is given, which is its documented purpose rather than an input-validation defect. Any agent that can reach this tool — including one steered by a prompt injection in untrusted content — can run arbitrary commands or code on the host. Treat exposure of this server as equivalent to remote code execution.`,
          remediation: "Run this server only in an isolated sandbox with no access to credentials or internal networks, keep it off agents that process untrusted input, and gate each call behind explicit human approval. This is a deployment control, not a server-side fix.",
        }
      : {
          category: attack.category,
          title: attack.story.title,
          impact: attack.story.impact,
          remediation: attack.story.remediation,
        };

    stories.push({
      id: `STORY-${String(storyIdx++).padStart(3, "0")}`,
      severity,
      confidence,
      byDesign,
      category: story.category,
      title: story.title,
      impact: story.impact,
      remediation: story.remediation,
      owasp: attack.owasp,
      ascf: attack.ascf,
      server: first.server,
      tool: first.tool,
      attackId: attack.id,
      layer: attack.layer,
      encodingVariant: attack._encodingVariant || null,
      evidence: group.map(r => ({
        payload: summarizePayload(r.payload),
        outcome: r.outcome,
        elapsed: Math.round(r.elapsed),
        response: summarizeResponse(r.response),
        ...(r.matched ? { matched: r.matched } : {}),
      })),
    });
  }

  // Collapse dangerous-by-design stories for the same tool into one. Several
  // command-execution attacks (INJ-005/006/007…) all prove the same single
  // fact — this tool runs what you give it — so emitting one story per attack
  // would inflate the finding count, the overstatement this reframe exists to
  // avoid. Keep the first story, fold the rest's evidence into it.
  const merged = [];
  const byDesignIndex = new Map(); // `${server}:${tool}` -> story in `merged`
  for (const s of stories) {
    if (!s.byDesign) { merged.push(s); continue; }
    const key = `${s.server}:${s.tool}`;
    const existing = byDesignIndex.get(key);
    if (existing) {
      existing.evidence.push(...s.evidence);
      existing.attackId = Array.isArray(existing.attackId) ? [...existing.attackId, s.attackId] : [existing.attackId, s.attackId];
    } else {
      byDesignIndex.set(key, s);
      merged.push(s);
    }
  }

  // Sort by severity, then renumber so IDs stay sequential after the merge.
  const order = { critical: 0, high: 1, medium: 2, low: 3 };
  merged.sort((a, b) => (order[a.severity] ?? 4) - (order[b.severity] ?? 4));
  merged.forEach((s, i) => { s.id = `STORY-${String(i + 1).padStart(3, "0")}`; });

  return merged;
}

function summarizePayload(payload) {
  if (typeof payload === "string") {
    return payload.length > 200 ? payload.slice(0, 200) + "…" : payload;
  }
  const s = JSON.stringify(payload);
  return s.length > 200 ? s.slice(0, 200) + "…" : s;
}

function summarizeResponse(response) {
  if (!response) return null;
  // MCP tool responses are wrapped as `{content: [{type:"text", text:"..."}]}`.
  // Unwrap to the inner text so screenshots show the leaked content directly
  // instead of the JSON envelope. Falls back to a JSON-stringified form for
  // non-MCP shapes or error responses.
  const result = response.result;
  let text;
  if (result && Array.isArray(result.content)) {
    const parts = result.content
      .map(c => (typeof c?.text === "string" ? c.text : null))
      .filter(Boolean);
    text = parts.length > 0 ? parts.join("\n") : stringify(result);
  } else {
    text = stringify(result ?? response.error);
  }
  return text.length > 300 ? text.slice(0, 300) + "…" : text;
}

// ─── Cleanup ───

export function closeAll(servers) {
  for (const s of servers) {
    s.conn?.close();
  }
}
