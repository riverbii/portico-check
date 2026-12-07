import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync, spawn } from "node:child_process";
import { analyzeBinary } from "../src/pe-analyzer.mjs";

function makeSyntheticPe({ is64 = false, imports = ["KERNEL32.dll", "d3d11.dll"], extraText = "" } = {}) {
  const buf = Buffer.alloc(4096, 0);
  // DOS MZ header
  buf.write("MZ", 0, "ascii");
  buf.writeUInt32LE(0x80, 0x3c); // e_lfanew = 0x80
  // PE signature
  buf.write("PE\0\0", 0x80, "ascii");
  const coff = 0x84;
  buf.writeUInt16LE(is64 ? 0x8664 : 0x014c, coff); // Machine
  buf.writeUInt16LE(1, coff + 2); // NumberOfSections = 1
  const optSize = is64 ? 240 : 224;
  buf.writeUInt16LE(optSize, coff + 16);
  buf.writeUInt16LE(0x0022, coff + 18); // Executable + LAA

  const opt = coff + 20;
  buf.writeUInt16LE(is64 ? 0x020b : 0x010b, opt); // Magic
  buf.writeUInt16LE(2, opt + 68); // GUI subsystem
  const dataDir = opt + (is64 ? 112 : 96);
  buf.writeUInt32LE(16, opt + (is64 ? 108 : 92)); // NumberOfRvaAndSizes
  buf.writeUInt32LE(0x2000, dataDir + 8); // Import RVA
  buf.writeUInt32LE(20 * (imports.length + 1), dataDir + 12);

  // Section header (.rdata mapped RVA 0x2000 -> Raw 0x400)
  const sec = opt + optSize;
  buf.write(".rdata\0\0", sec, "ascii");
  buf.writeUInt32LE(0x800, sec + 8);
  buf.writeUInt32LE(0x2000, sec + 12);
  buf.writeUInt32LE(0x800, sec + 16);
  buf.writeUInt32LE(0x400, sec + 20);

  // Import descriptors at raw 0x400, DLL names at raw 0x600 (RVA 0x2200)
  let nameOff = 0x600;
  imports.forEach((dll, idx) => {
    const desc = 0x400 + idx * 20;
    buf.writeUInt32LE(0x2100 + idx * 4, desc); // OriginalFirstThunk
    buf.writeUInt32LE(0x2000 + (nameOff - 0x400), desc + 12); // Name RVA
    buf.writeUInt32LE(0x2150 + idx * 4, desc + 16); // FirstThunk
    buf.write(dll + "\0", nameOff, "ascii");
    nameOff += dll.length + 1;
  });

  if (extraText) {
    buf.write(extraText, 0x900, "ascii");
  }
  return new Uint8Array(buf);
}

test("analyzes 32-bit Unity PE32 and flags Wine 11 WoW64 SEH risk", () => {
  const bytes = makeSyntheticPe({
    is64: false,
    imports: ["KERNEL32.dll", "d3d11.dll", "USER32.dll"],
    extraText: "UnityPlayer.dll mono.dll",
  });
  const res = analyzeBinary(bytes, "Gorogoa.exe");
  assert.equal(res.format, "pe32");
  assert.equal(res.bits, 32);
  assert.ok(res.imports.includes("d3d11.dll"));
  assert.equal(res.engineGuess.id, "unity32");
  assert.ok(res.risks.some((r) => /wow64|wine 11|32-bit/i.test(`${r.titleEn} ${r.detailEn}`)));
});

test("detects pure MS-DOS MZ executable as browser-runnable", () => {
  const buf = Buffer.alloc(256, 0);
  buf.write("MZ", 0, "ascii");
  const res = analyzeBinary(new Uint8Array(buf), "RETRO.EXE");
  assert.equal(res.format, "dos-mz");
  assert.equal(res.canRunInBrowser, true);
});

test("CLI runs cleanly with --json on a temporary PE64 file", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "portico-check-"));
  const exePath = path.join(tmpDir, "Sample64.exe");
  fs.writeFileSync(exePath, makeSyntheticPe({ is64: true, imports: ["KERNEL32.dll", "dxgi.dll", "d3d11.dll"] }));
  try {
    const out = execFileSync(process.execPath, ["bin/portico-check.mjs", exePath, "--json"], {
      cwd: path.resolve(import.meta.dirname, ".."),
      encoding: "utf8",
    });
    const parsed = JSON.parse(out);
    assert.equal(parsed.format, "pe64");
    assert.equal(parsed.bits, 64);
    assert.ok(parsed.imports.includes("d3d11.dll"));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("MCP stdio server completes initialize, tools/list, and tools/call", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "portico-check-mcp-"));
  const exePath = path.join(tmpDir, "Demo.exe");
  fs.writeFileSync(exePath, makeSyntheticPe({ is64: true, imports: ["KERNEL32.dll", "d3d11.dll"] }));

  const child = spawn(process.execPath, ["bin/portico-check.mjs", "--mcp"], {
    cwd: path.resolve(import.meta.dirname, ".."),
    stdio: ["pipe", "pipe", "pipe"],
  });

  const responses = [];
  let buf = "";
  child.stdout.on("data", (chunk) => {
    buf += chunk.toString("utf8");
    let idx;
    while ((idx = buf.indexOf("\n")) >= 0) {
      const line = buf.slice(0, idx).trim();
      buf = buf.slice(idx + 1);
      if (line) responses.push(JSON.parse(line));
    }
  });

  child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2024-11-05" } }) + "\n");
  child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }) + "\n");
  child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "analyze_windows_exe", arguments: { file_path: exePath } } }) + "\n");
  child.stdin.end();

  await new Promise((resolve) => child.on("close", resolve));
  fs.rmSync(tmpDir, { recursive: true, force: true });

  assert.equal(responses.length, 3);
  assert.equal(responses[0].result.serverInfo.name, "portico-check");
  assert.equal(responses[1].result.tools[0].name, "analyze_windows_exe");
  assert.equal(responses[2].result.structuredContent.format, "pe64");
});
