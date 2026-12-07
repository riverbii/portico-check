#!/usr/bin/env node
/**
 * portico-check — Local Windows .exe/.dll/.com/.zip Mac Compatibility Checker (CLI + MCP Server)
 * Zero external dependencies. 100% local binary inspection (no files ever leave your machine).
 *
 * Usage:
 *   portico-check <file-path> [--json]
 *   portico-check --mcp
 */

import fs from "node:fs";
import path from "node:path";
import { analyzeBinary } from "../src/pe-analyzer.mjs";

const VERSION = "1.0.0";
const MAX_READ_BYTES = 128 * 1024 * 1024; // 128 MB safety cap

function inspectFile(filePath) {
  const resolved = path.resolve(String(filePath || ""));
  if (!fs.existsSync(resolved)) {
    throw new Error(`File not found: ${resolved}`);
  }
  const st = fs.statSync(resolved);
  if (!st.isFile()) {
    throw new Error(`Not a regular file: ${resolved}`);
  }
  if (st.size > MAX_READ_BYTES) {
    // Read head (8 MB) + tail (256 KB) for huge executables while preserving accurate size
    const fd = fs.openSync(resolved, "r");
    try {
      const headLen = Math.min(st.size, 8 * 1024 * 1024);
      const buf = Buffer.alloc(headLen);
      fs.readSync(fd, buf, 0, headLen, 0);
      const res = analyzeBinary(new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength), path.basename(resolved));
      res.fileSize = st.size;
      res.truncatedScan = true;
      return res;
    } finally {
      fs.closeSync(fd);
    }
  }
  const buf = fs.readFileSync(resolved);
  return analyzeBinary(new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength), path.basename(resolved));
}

function formatTextReport(r) {
  const lines = [];
  lines.push(`Portico Mac Compatibility Report — ${r.fileName}`);
  lines.push("=".repeat(60));
  lines.push(`Format       : ${r.format} (${r.arch})`);
  lines.push(`Subsystem    : ${r.subsystem?.en || "Unknown"}`);
  lines.push(`Engine Guess : ${r.engineGuess?.labelEn || "Unknown"}`);
  lines.push(`Graphics API : ${(r.graphicsApis || []).join(", ") || "None detected"}`);
  if (r.runtimes && r.runtimes.length) {
    lines.push(`Runtimes     : ${r.runtimes.join(", ")}`);
  }
  if (r.imports && r.imports.length) {
    lines.push(`Imports (${r.imports.length})  : ${r.imports.slice(0, 12).join(", ")}${r.imports.length > 12 ? ", ..." : ""}`);
  }
  lines.push("");
  lines.push(`Verdict      : ${r.verdict?.titleEn || r.verdict?.tier || "Unknown"}`);
  if (r.verdict?.summaryEn) lines.push(`Summary      : ${r.verdict.summaryEn}`);
  if (r.verdict?.recommendedEngineEn) lines.push(`Wine Channel : ${r.verdict.recommendedEngineEn}`);
  if (r.verdict?.recommendedGraphicsEn) lines.push(`Graphics     : ${r.verdict.recommendedGraphicsEn}`);

  if (r.risks && r.risks.length) {
    lines.push("");
    lines.push("Detected Risks & Fixes:");
    for (const risk of r.risks) {
      lines.push(`  - [${String(risk.severity || "info").toUpperCase()}] ${risk.titleEn}: ${risk.detailEn}`);
    }
  }

  lines.push("");
  lines.push("Next Steps:");
  if (r.canRunInBrowser) {
    lines.push("  - Test locally in your browser (zero upload): https://portico.bixialab.com/try/");
  }
  lines.push("  - Run on Apple Silicon with Portico (30-day free trial): brew install --cask riverbii/tap/portico");
  lines.push("  - Web inspector & compatibility guides: https://portico.bixialab.com/games/");
  return lines.join("\n");
}

/* ==================== MCP Stdio Server (JSON-RPC 2.0) ==================== */

const TOOLS = [
  {
    name: "analyze_windows_exe",
    description:
      "Inspect a local Windows .exe, .dll, .com, or .zip file for Apple Silicon macOS / Wine compatibility. Parses PE32/PE64 headers, subsystem, .NET CLR, section table, and DLL import table locally (zero upload) to detect DirectX/OpenGL APIs, game engine, 32-bit Wine 11 WoW64 SEH risk, CJK tofu-font risk, and kernel anti-cheat.",
    inputSchema: {
      type: "object",
      properties: {
        file_path: {
          type: "string",
          description: "Absolute or relative path to the local .exe, .dll, .com, or .zip file to inspect.",
        },
      },
      required: ["file_path"],
    },
  },
];

function handleMcpRequest(msg) {
  const { id, method, params } = msg;
  if (method === "notifications/initialized" || method === "notifications/cancelled") {
    return null;
  }
  if (method === "initialize") {
    return {
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: params?.protocolVersion || "2024-11-05",
        capabilities: { tools: {} },
        serverInfo: { name: "portico-check", version: VERSION },
      },
    };
  }
  if (method === "ping") {
    return { jsonrpc: "2.0", id, result: {} };
  }
  if (method === "tools/list") {
    return { jsonrpc: "2.0", id, result: { tools: TOOLS } };
  }
  if (method === "tools/call") {
    const name = params?.name;
    const args = params?.arguments || {};
    if (name !== "analyze_windows_exe") {
      return {
        jsonrpc: "2.0",
        id,
        error: { code: -32601, message: `Unknown tool: ${name}` },
      };
    }
    try {
      const report = inspectFile(args.file_path);
      return {
        jsonrpc: "2.0",
        id,
        result: {
          content: [
            { type: "text", text: formatTextReport(report) },
            { type: "text", text: JSON.stringify(report, null, 2) },
          ],
          structuredContent: report,
        },
      };
    } catch (err) {
      return {
        jsonrpc: "2.0",
        id,
        result: {
          isError: true,
          content: [{ type: "text", text: `Error inspecting binary: ${err.message}` }],
        },
      };
    }
  }
  return {
    jsonrpc: "2.0",
    id,
    error: { code: -32601, message: `Method not found: ${method}` },
  };
}

function startMcpServer() {
  let buffer = Buffer.alloc(0);
  let framing = "ndjson";

  function send(obj) {
    const json = JSON.stringify(obj);
    if (framing === "lsp") {
      const len = Buffer.byteLength(json, "utf8");
      process.stdout.write(`Content-Length: ${len}\r\n\r\n${json}`);
    } else {
      process.stdout.write(`${json}\n`);
    }
  }

  function processIncoming() {
    while (buffer.length > 0) {
      const headPreview = buffer.subarray(0, Math.min(buffer.length, 32)).toString("utf8");
      if (/^Content-Length:/i.test(headPreview)) {
        framing = "lsp";
        const sep = buffer.indexOf("\r\n\r\n");
        if (sep < 0) return;
        const header = buffer.subarray(0, sep).toString("utf8");
        const m = header.match(/Content-Length:\s*(\d+)/i);
        if (!m) {
          buffer = buffer.subarray(sep + 4);
          continue;
        }
        const len = Number(m[1]);
        const bodyStart = sep + 4;
        if (buffer.length < bodyStart + len) return;
        const body = buffer.subarray(bodyStart, bodyStart + len).toString("utf8");
        buffer = buffer.subarray(bodyStart + len);
        dispatchRaw(body);
      } else {
        const nl = buffer.indexOf(0x0a);
        if (nl < 0) return;
        const line = buffer.subarray(0, nl).toString("utf8").trim();
        buffer = buffer.subarray(nl + 1);
        if (!line) continue;
        dispatchRaw(line);
      }
    }
  }

  function dispatchRaw(raw) {
    let msg;
    try {
      msg = JSON.parse(raw);
    } catch {
      return;
    }
    const resp = handleMcpRequest(msg);
    if (resp && msg.id !== undefined) send(resp);
  }

  process.stdin.on("data", (chunk) => {
    buffer = Buffer.concat([buffer, chunk]);
    processIncoming();
  });
}

/* ==================== CLI Entrypoint ==================== */

const argv = process.argv.slice(2);
if (argv.includes("--mcp")) {
  startMcpServer();
} else if (argv.length === 0 || argv.includes("-h") || argv.includes("--help")) {
  console.log(`portico-check v${VERSION} — Local Windows .exe Apple Silicon / Wine Compatibility Checker

Usage:
  portico-check <path/to/game.exe>          Human-readable compatibility report
  portico-check <path/to/game.exe> --json   JSON output
  portico-check --mcp                       Start stdio MCP server (Claude / Cursor / Agents)

Web version (zero upload): https://portico.bixialab.com/try/
Install Portico via Homebrew: brew install --cask riverbii/tap/portico`);
  process.exit(0);
} else {
  const jsonMode = argv.includes("--json");
  const target = argv.find((a) => !a.startsWith("-"));
  try {
    const report = inspectFile(target);
    if (jsonMode) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(formatTextReport(report));
    }
  } catch (err) {
    console.error(`Error: ${err.message}`);
    process.exit(1);
  }
}
