# portico-check

[![portico-check MCP server](https://glama.ai/mcp/servers/riverbii/portico-check/badges/score.svg)](https://glama.ai/mcp/servers/riverbii/portico-check)

Zero-dependency local Windows `.exe` / `.dll` / `.com` / `.zip` compatibility checker for **Apple Silicon Macs & Wine** — available as both a **CLI** and an **MCP Server** (for Claude Desktop, Cursor, Windsurf, and coding agents).

## Glama MCP Server Listing

View tool definitions, inspect quality scores, or test online with [MCP Inspector](https://glama.ai/mcp/inspector) on the [portico-check Glama listing](https://glama.ai/mcp/servers/riverbii/portico-check).

Everything runs 100% locally in memory. Zero bytes ever leave your machine.

> Prefer a browser UI? Try the zero-upload web version + local DOSBox WASM sandbox at **https://portico.bixialab.com/try/**.

## What It Detects

- **Executable format & architecture**: PE32 (32-bit x86), PE32+ (64-bit x86_64 / ARM64), Win16 NE, pure MS-DOS MZ / `.com`, and `.zip` archives.
- **Graphics APIs & DLL Import Table**: DirectX 9 / 10 / 11 / 12 (`d3d9`, `d3d11`, `d3d12`, `dxgi`), OpenGL, Vulkan, DirectDraw, Media Foundation (`mfplat`), Steamworks (`steam_api*`), VC++ runtimes.
- **Engine fingerprinting**: 32-bit & 64-bit Unity + Mono, Unreal Engine, GameMaker, Godot, RPG Maker, `.NET` CLR, DOSBox/WinForms.
- **Apple Silicon / Wine pitfalls**:
  - **Wine 11 32-bit WoW64 SEH regression** (common silent crash on 32-bit Unity/Mono titles — recommends Wine 10.0 + MoltenVK 1.4.2).
  - **CJK / Chinese tofu-box font rendering risk** (maps to [Winetricks PR #2544](https://github.com/Winetricks/winetricks/pull/2544) & [WineHQ Bug #60881](https://bugs.winehq.org/show_bug.cgi?id=60881)).
  - **Kernel-level anti-cheat detection** (EAC, BattlEye, Vanguard, etc.).

## Quick Start (CLI)

```bash
# Run directly with zero install via npx
npx github:riverbii/portico-check /path/to/game.exe

# Machine-readable JSON output
npx github:riverbii/portico-check /path/to/game.exe --json
```

## Use as an MCP Server (Claude Desktop / Cursor / Agents)

Add to your MCP client configuration (`claude_desktop_config.json`, `.cursor/mcp.json`, etc.):

```json
{
  "mcpServers": {
    "portico-check": {
      "command": "npx",
      "args": ["-y", "github:riverbii/portico-check", "--mcp"]
    }
  }
}
```

### Exposed MCP Tool

- **`analyze_windows_exe`**: Accepts `{ "file_path": "/abs/path/to/game.exe" }` and returns a structured Apple Silicon / Wine compatibility verdict, detected DLL imports, engine profile, and concrete fixes.

## Running Windows Steam Games on Apple Silicon

If you want a zero-tinkering, `sandbox-exec` isolated macOS launcher with CJK fonts, `steamwebhelper` black-screen fix, and automatic Wine 10/11 + DXVK-macOS selection built in:

```bash
brew install --cask riverbii/tap/portico
```

- Homepage: https://portico.bixialab.com/
- Browser `.exe` Checker & Local DOS Sandbox: https://portico.bixialab.com/try/
- Compatibility Guides: https://portico.bixialab.com/games/
- Open-Source Steam Black-Screen Fix: https://github.com/riverbii/steam-wine-webhelper-fix
- Open-Source CJK Font Probe: https://github.com/riverbii/wine-cjk-fontprobe

## License

MIT — see [LICENSE](LICENSE).
