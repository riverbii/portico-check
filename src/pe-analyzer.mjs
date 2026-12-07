// Portico Local Windows Binary Analyzer (PE32 / PE32+ / DOS MZ / COM / ZIP)
// 100% browser-local ArrayBuffer inspection — ZERO bytes ever leave the user's device.
// Shared by /try/ UI and Node.js unit tests (site/test/pe-analyzer.test.mjs).

const IMAGE_FILE_LARGE_ADDRESS_AWARE = 0x0020;
const IMAGE_FILE_DLL = 0x2000;

const MACHINE_NAMES = {
  0x014c: { label: "x86 (32-bit PE32)", bits: 32 },
  0x8664: { label: "x86_64 (64-bit PE32+)", bits: 64 },
  0xaa64: { label: "ARM64 (PE32+)", bits: 64 },
  0x01c4: { label: "ARM (32-bit)", bits: 32 },
  0x0200: { label: "IA-64", bits: 64 }
};

const SUBSYSTEM_NAMES = {
  1: { en: "Native Driver", zh: "原生驱动" },
  2: { en: "Windows GUI", zh: "Windows 图形界面（GUI）" },
  3: { en: "Windows Console", zh: "Windows 控制台（CUI）" },
  7: { en: "POSIX Console", zh: "POSIX 控制台" },
  10: { en: "EFI Application", zh: "EFI 应用" }
};

function readAsciiZ(bytes, offset, maxLen = 256) {
  if (offset < 0 || offset >= bytes.length) return "";
  let out = "";
  const end = Math.min(bytes.length, offset + maxLen);
  for (let i = offset; i < end; i++) {
    const b = bytes[i];
    if (b === 0) break;
    if (b < 0x20 || b > 0x7e) return "";
    out += String.fromCharCode(b);
  }
  return out;
}

function rvaToOffset(rva, sections) {
  for (const s of sections) {
    const span = Math.max(s.virtualSize, s.rawSize);
    if (rva >= s.virtualAddress && rva < s.virtualAddress + span) {
      const off = s.rawPointer + (rva - s.virtualAddress);
      return off;
    }
  }
  return -1;
}

function parseZipEntries(bytes) {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const entries = [];
  // Scan for End of Central Directory (PK\x05\x06) from the tail (up to 65 KB comment)
  const minPos = Math.max(0, bytes.length - 65557);
  let eocd = -1;
  for (let i = bytes.length - 22; i >= minPos; i--) {
    if (bytes[i] === 0x50 && bytes[i + 1] === 0x4b && bytes[i + 2] === 0x05 && bytes[i + 3] === 0x06) {
      eocd = i;
      break;
    }
  }
  if (eocd >= 0) {
    const total = view.getUint16(eocd + 10, true);
    const cdOffset = view.getUint32(eocd + 16, true);
    let pos = cdOffset;
    const decoder = new TextDecoder("utf-8", { fatal: false });
    for (let i = 0; i < total && pos + 46 <= bytes.length; i++) {
      if (bytes[pos] !== 0x50 || bytes[pos + 1] !== 0x4b || bytes[pos + 2] !== 0x01 || bytes[pos + 3] !== 0x02) break;
      const method = view.getUint16(pos + 10, true);
      const compSize = view.getUint32(pos + 20, true);
      const uncompSize = view.getUint32(pos + 24, true);
      const nameLen = view.getUint16(pos + 28, true);
      const extraLen = view.getUint16(pos + 30, true);
      const commentLen = view.getUint16(pos + 32, true);
      const localHeaderOff = view.getUint32(pos + 42, true);
      const name = decoder.decode(bytes.subarray(pos + 46, pos + 46 + nameLen));
      entries.push({ name, method, compSize, uncompSize, localHeaderOff });
      pos += 46 + nameLen + extraLen + commentLen;
    }
  }
  return entries;
}

function extractStoredZipEntry(bytes, entry) {
  if (!entry || entry.method !== 0) return null;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const off = entry.localHeaderOff;
  if (off + 30 > bytes.length) return null;
  if (bytes[off] !== 0x50 || bytes[off + 1] !== 0x4b || bytes[off + 2] !== 0x03 || bytes[off + 3] !== 0x04) return null;
  const nameLen = view.getUint16(off + 26, true);
  const extraLen = view.getUint16(off + 28, true);
  const dataStart = off + 30 + nameLen + extraLen;
  if (dataStart + entry.compSize > bytes.length) return null;
  return bytes.slice(dataStart, dataStart + entry.compSize);
}

function scanStringMarkers(bytes) {
  // Fast bounded ASCII scan over the first 512 KB and last 128 KB (takes < 8ms even on 100 MB exes)
  const slices = [];
  const headLen = Math.min(bytes.length, 512 * 1024);
  slices.push(bytes.subarray(0, headLen));
  if (bytes.length > headLen) {
    const tailStart = Math.max(headLen, bytes.length - 128 * 1024);
    slices.push(bytes.subarray(tailStart));
  }
  let text = "";
  for (const s of slices) {
    // Convert printable ASCII only so regex matching is O(n) and fast
    let chunk = "";
    for (let i = 0; i < s.length; i++) {
      const c = s[i];
      chunk += (c >= 0x20 && c <= 0x7e) ? String.fromCharCode(c) : " ";
    }
    text += chunk + "\n";
  }
  return {
    hasUnity: /UnityPlayer\.dll|UnityEngine|Unity\.Player|mono-2\.0-bdwgc\.dll/i.test(text),
    hasMono: /mono\.dll|mono-2\.0-bdwgc\.dll|MonoBleedingEdge/i.test(text),
    hasUnreal: /UnrealEngine|UE4Game|UE5|Engine\\Binaries\\Win64/i.test(text),
    hasGameMaker: /GameMaker|YYG_|data\.win/i.test(text),
    hasGodot: /Godot Engine|godot_engine|\.pck/i.test(text),
    hasLove2D: /love\.dll|LOVE2D/i.test(text),
    hasRpgMaker: /RGSS[0-9]|rpg_core\.js|rmmz_core\.js|nw\.dll/i.test(text),
    hasDosBox: /DOSBox|DOS\/4GW|DOS4GW/i.test(text),
    hasCjkFonts: /SimSun|Microsoft YaHei|PMingLiU|MingLiU|MS Shell Dlg|MS Gothic|Meiryo|FangSong|KaiTi/i.test(text),
    antiCheat: [
      /\bEasyAntiCheat\b|\bEAC_Launcher\b/i.test(text) ? "Easy Anti-Cheat (EAC)" : null,
      /\bBattlEye\b|\bBEService\b|\bBEClient\b/i.test(text) ? "BattlEye" : null,
      /\bvgk\.sys\b|\bRiot Vanguard\b/i.test(text) ? "Riot Vanguard" : null,
      /\bGameGuard\b|\bnProtect\b|\bNPGameMon\b/i.test(text) ? "nProtect GameGuard" : null,
      /\bXIGNCODE\b/i.test(text) ? "XIGNCODE3" : null
    ].filter(Boolean)
  };
}

function classifyImportsAndRisks({ bits, isDotNet, imports, markers, fileName, isDll }) {
  const lower = new Set(imports.map((d) => d.toLowerCase()));
  const hasAny = (...names) => names.some((n) => lower.has(n));
  const hasPrefix = (prefix) => imports.some((d) => d.toLowerCase().startsWith(prefix));

  const graphicsApis = [];
  if (hasAny("d3d12.dll")) graphicsApis.push("DirectX 12");
  if (hasAny("d3d11.dll", "d3dx11_43.dll") || hasPrefix("d3dx11_")) graphicsApis.push("DirectX 11");
  if (hasAny("d3d10.dll", "d3d10core.dll", "d3d10_1.dll")) graphicsApis.push("DirectX 10");
  if (hasAny("d3d9.dll", "d3dx9_43.dll") || hasPrefix("d3dx9_")) graphicsApis.push("DirectX 9");
  if (hasAny("ddraw.dll", "d3d8.dll")) graphicsApis.push("DirectDraw / DX8");
  if (hasAny("dxgi.dll") && !graphicsApis.some((g) => g.startsWith("DirectX 1"))) graphicsApis.push("DXGI (DX10/11/12)");
  if (hasAny("opengl32.dll")) graphicsApis.push("OpenGL");
  if (hasAny("vulkan-1.dll")) graphicsApis.push("Vulkan");
  if (hasAny("gdi32.dll", "gdiplus.dll") && graphicsApis.length === 0) graphicsApis.push("GDI / GDI+ (2D)");

  const runtimes = [];
  if (hasAny("steam_api.dll", "steam_api64.dll")) {
    runtimes.push({ id: "steam", en: "Steamworks API (steam_api)", zh: "Steamworks 接口（steam_api）" });
  }
  if (isDotNet || hasAny("mscoree.dll")) {
    runtimes.push({ id: "mono", en: ".NET Runtime (Portico Wine Mono)", zh: ".NET 运行库（Portico 内置 Wine Mono）" });
  }
  if (hasAny("vcruntime140.dll", "vcruntime140_1.dll", "msvcp140.dll") || hasPrefix("api-ms-win-crt-")) {
    runtimes.push({ id: "vcrun2022", en: "Visual C++ 2015–2022", zh: "Visual C++ 2015–2022 运行库" });
  } else if (hasAny("msvcr120.dll", "msvcp120.dll")) {
    runtimes.push({ id: "vcrun2013", en: "Visual C++ 2013", zh: "Visual C++ 2013 运行库" });
  } else if (hasAny("msvcr100.dll", "msvcp100.dll")) {
    runtimes.push({ id: "vcrun2010", en: "Visual C++ 2010", zh: "Visual C++ 2010 运行库" });
  }
  if (hasPrefix("d3dx9_") || hasPrefix("d3dx10_") || hasPrefix("d3dx11_") || hasPrefix("xaudio2_") || hasPrefix("xinput1_")) {
    runtimes.push({ id: "directx", en: "DirectX June 2010 (d3dx / XAudio / XInput)", zh: "DirectX 2010 附加组件（d3dx / XAudio / XInput）" });
  }
  if (hasAny("mfplat.dll", "mfreadwrite.dll", "mf.dll", "quartz.dll")) {
    runtimes.push({ id: "media-foundation", en: "Windows Media Foundation (Cutscene Video)", zh: "Windows Media Foundation（过场视频解码）" });
  }

  // Infer engine archetype matching Portico's 8 archetypes
  let engineGuess = { id: bits === 32 ? "pe32" : "generic", labelEn: bits === 32 ? "32-bit Classic Windows App" : "64-bit Windows Application", labelZh: bits === 32 ? "32 位经典 Windows 程序" : "64 位 Windows 程序" };
  if (hasAny("unityplayer.dll") || markers.hasUnity) {
    if (bits === 32 && (markers.hasMono || !hasAny("unityplayer.dll"))) {
      engineGuess = { id: "unity32", labelEn: "32-bit Unity + Mono", labelZh: "32 位 Unity + Mono" };
    } else if (bits === 32) {
      engineGuess = { id: "unity32", labelEn: "32-bit Unity Engine", labelZh: "32 位 Unity 引擎" };
    } else {
      engineGuess = { id: "unity", labelEn: "64-bit Unity Engine", labelZh: "64 位 Unity 引擎" };
    }
  } else if (markers.hasUnreal) {
    engineGuess = { id: "ue", labelEn: "Unreal Engine", labelZh: "Unreal 虚幻引擎" };
  } else if (isDotNet || hasAny("mscoree.dll")) {
    engineGuess = { id: "dotnet", labelEn: ".NET / XNA / MonoGame", labelZh: ".NET / XNA / MonoGame" };
  } else if (markers.hasGameMaker || markers.hasLove2D || markers.hasGodot || hasAny("love.dll")) {
    engineGuess = { id: "lite2d", labelEn: "2D Indie Engine (GameMaker / Love2D / Godot)", labelZh: "2D 轻量引擎（GameMaker / Love2D / Godot）" };
  } else if (markers.hasRpgMaker) {
    engineGuess = { id: "rpgmaker", labelEn: "RPG Maker / NW.js", labelZh: "RPG Maker / NW.js" };
  } else if (markers.hasDosBox) {
    engineGuess = { id: "dosbox", labelEn: "DOSBox Wrapper", labelZh: "DOSBox 复古封装" };
  }

  const risks = [];
  const hasCjkName = /[\u4e00-\u9fff\u3040-\u30ff\uac00-\ud7af]/.test(fileName || "");
  if (markers.antiCheat.length > 0) {
    risks.push({
      level: "blocker",
      code: "anticheat",
      titleEn: `Kernel Anti-Cheat Detected (${markers.antiCheat.join(", ")})`,
      titleZh: `检测到内核级反作弊（${markers.antiCheat.join("、")}）`,
      detailEn: "Kernel-level anti-cheat drivers cannot load inside Wine on macOS. Multiplayer titles using this anti-cheat are outside Wine's technical boundary.",
      detailZh: "内核级反作弊驱动无法在 macOS Wine 下加载，依赖该反作弊的联机网游超出 Wine 技术边界，Portico 也会在游戏库自动标红提醒。"
    });
  }
  if (bits === 32 && (engineGuess.id === "unity32" || graphicsApis.includes("DirectX 11"))) {
    risks.push({
      level: "warn",
      code: "wow64-seh",
      titleEn: "32-bit WoW64 SEH / DX11 Regression Risk on Wine 11",
      titleZh: "Wine 11 下 32 位 WoW64 异常与 DX11 回归风险",
      detailEn: "32-bit Unity/Mono & 32-bit D3D11 apps hit an upstream Wine 11 wow64cpu.dll regression on Apple Silicon. Portico includes a verified Classic 32-bit Compat (Wine 10.0 + MoltenVK 1.4.2) channel that resolves this automatically.",
      detailZh: "32 位 Unity/Mono 或 32 位 DX11 程序在标准 Wine 11 下易触发上游 wow64cpu.dll 崩溃；Portico 内置经 21 项真机门禁验证的「经典 32 位兼容版（Wine 10.0 + MoltenVK 1.4.2）」一键解决。"
    });
  }
  if (graphicsApis.includes("DirectX 12")) {
    risks.push({
      level: "warn",
      code: "dx12",
      titleEn: "Imports DirectX 12 (d3d12.dll)",
      titleZh: "检测到 DirectX 12 依赖（d3d12.dll）",
      detailEn: "Standard macOS Wine + DXVK supports up to DirectX 11. Portico automatically tries -dx11 for Unreal games; native ARM64 DX12 preview requires macOS 26.4+.",
      detailZh: "标准版 Wine + DXVK 最高支持至 DirectX 11，Portico 会对 Unreal 游戏自动尝试注入 -dx11；原生 ARM64 DX12 预览需 macOS 26.4+。"
    });
  }
  if (hasCjkName || markers.hasCjkFonts || hasAny("gdiplus.dll") || (bits === 32 && hasAny("gdi32.dll", "user32.dll"))) {
    risks.push({
      level: "info",
      code: "cjk-fonts",
      titleEn: "CJK Font / Tofu-Box Prevention Ready",
      titleZh: "中文字体乱码 / 方块字（豆腐块）风险已防护",
      detailEn: "Stock Wine on macOS often renders Simplified/Traditional Chinese WinForms & GDI+ text as blank tofu boxes. Portico's UTF-16LE font registry (FONTS_VERSION=7) maps SimSun, YaHei, PMingLiU, and MS Gothic out of the box.",
      detailZh: "原版 macOS Wine 极易把中文启动器与 GDI+ 汉字渲染成豆腐块；Portico 内置 UTF-16LE 注册表字体映射（v7），开箱解决宋体、微软雅黑、新細明體与日韩字体乱码。"
    });
  }
  if (hasAny("mfplat.dll", "mfreadwrite.dll")) {
    risks.push({
      level: "info",
      code: "media-foundation",
      titleEn: "Media Foundation Cutscene Codec Notice",
      titleZh: "过场视频解码提示（Media Foundation）",
      detailEn: "WMV/H.264 intro movies relying on mfplat.dll can sometimes stall under macOS Wine. Portico flags this automatically so you know to skip intro videos if needed.",
      detailZh: "依赖 mfplat.dll 的 WMV/H.264 过场动画在 macOS Wine 下偶发黑屏，Portico 会自动在首页诊断提示。"
    });
  }
  if (isDll) {
    risks.push({
      level: "info",
      code: "is-dll",
      titleEn: "This file is a Windows DLL library, not a standalone .exe",
      titleZh: "该文件为 Windows DLL 动态库而非独立启动程序",
      detailEn: "We still parsed its PE headers and imports cleanly — drop the main game .exe next to it for the full launch profile.",
      detailZh: "我们已完整解析其 PE 结构与依赖；如需完整游戏启动建议，请拖入主程序 .exe。"
    });
  }

  // Verdict
  let verdict;
  if (markers.antiCheat.length > 0) {
    verdict = {
      tier: "unsupported_anticheat",
      titleEn: "Blocked by Kernel Anti-Cheat on macOS Wine",
      titleZh: "受内核级反作弊限制（Wine 暂不支持）",
      summaryEn: "This binary references a kernel-level anti-cheat driver that cannot run inside macOS Wine or a browser.",
      summaryZh: "该程序包含内核级反作弊特征，无论是浏览器还是 macOS Wine 均无法加载内核反作弊驱动。我们如实告知边界，避免浪费你的时间。",
      recommendedEngineEn: "Not supported via Wine (needs native Windows)",
      recommendedEngineZh: "暂不支持（需原生 Windows 环境）",
      recommendedGraphicsEn: "N/A",
      recommendedGraphicsZh: "不适用"
    };
  } else if (engineGuess.id === "unity32" || (bits === 32 && graphicsApis.includes("DirectX 11"))) {
    verdict = {
      tier: "portico_compat10",
      titleEn: "Requires macOS Portico — Classic 32-bit Compat (Wine 10.0)",
      titleZh: "需在 Mac 用 Portico 运行 · 推荐经典 32 位兼容版（Wine 10.0）",
      summaryEn: "Modern 32-bit Windows PE binaries cannot execute inside a browser sandbox, and hit Wine 11's WoW64 regression on Mac. Portico runs this class cleanly with Wine 10.0 + DXVK + MoltenVK 1.4.2.",
      summaryZh: "浏览器沙盒无法执行 Win32 PE 图形程序，且此类 32 位程序在 Wine 11 易触发 WoW64 崩溃。使用 Portico 的「经典 32 位兼容版（Wine 10.0 + MoltenVK 1.4.2）」即可在 Apple Silicon Mac 沙盒内稳定运行。",
      recommendedEngineEn: "Portico Classic 32-bit Compat (Wine 10.0 · compat10)",
      recommendedEngineZh: "Portico 经典 32 位兼容版（Wine 10.0 · compat10）",
      recommendedGraphicsEn: "DXVK-macOS + MoltenVK 1.4.2 (Metal)",
      recommendedGraphicsZh: "DXVK-macOS + MoltenVK 1.4.2（Metal 加速）"
    };
  } else if (graphicsApis.includes("DirectX 12")) {
    verdict = {
      tier: "portico_caution",
      titleEn: "DirectX 12 Detected — Try -dx11 Mode in Portico",
      titleZh: "检测到 DirectX 12 · 建议在 Portico 中尝试 -dx11 模式",
      summaryEn: "Browsers cannot run DirectX 12 Win64 games. On Apple Silicon Mac, Portico supports DirectX 11 fallback (-dx11 + DXVK Metal) and experimental ARM64 DX12 on macOS 26.4+.",
      summaryZh: "浏览器无法运行 DirectX 12 游戏；在 Apple Silicon Mac 上，Portico 支持通过 -dx11 + DXVK Metal 回退运行（重度纯 DX12 3A 建议先用 30 天免费试用实测）。",
      recommendedEngineEn: "Portico Standard Wine (or ARM64 on macOS 26.4+)",
      recommendedEngineZh: "Portico 标准版 Wine（macOS 26.4+ 可选 ARM64 预览）",
      recommendedGraphicsEn: "DXVK-macOS (-dx11 fallback)",
      recommendedGraphicsZh: "DXVK-macOS（-dx11 回退加速）"
    };
  } else if (engineGuess.id === "unity" || engineGuess.id === "ue" || graphicsApis.includes("DirectX 11") || graphicsApis.includes("DirectX 10")) {
    verdict = {
      tier: "portico_dxvk",
      titleEn: "Great Fit for Portico on Apple Silicon (DXVK Metal)",
      titleZh: "高度契合 Portico · 开启 DXVK Metal 即可在 Mac 运行",
      summaryEn: "This is a native Windows DirectX 10/11 PE binary (browsers only run 16-bit/DOS WASM). Portico executes it inside macOS sandbox-exec with DXVK-macOS translating DirectX 11 directly to Apple Metal.",
      summaryZh: "这是原生 Windows DirectX 10/11 程序（浏览器仅能跑轻度复古 DOS 程序）。下载 Portico 即可在 macOS sandbox-exec 沙盒中自动开启 DXVK Metal 加速畅玩，免费试用 30 天。",
      recommendedEngineEn: "Portico Standard Wine (or Classic Compat Wine 10.0)",
      recommendedEngineZh: "Portico 标准版 Wine（或经典兼容版 Wine 10.0）",
      recommendedGraphicsEn: "DXVK-macOS (DirectX 11 → Metal)",
      recommendedGraphicsZh: "DXVK-macOS（DirectX 11 → Metal）"
    };
  } else {
    verdict = {
      tier: "portico_ready",
      titleEn: "Ready for Portico Out of the Box on Apple Silicon Mac",
      titleZh: "适合在 Apple Silicon Mac 用 Portico 开箱运行",
      summaryEn: `This is a ${bits}-bit Windows PE binary (${graphicsApis[0] || "Win32 / Native"}). Browsers cannot execute Win32/Win64 binaries directly, whereas Portico runs them inside a clean macOS sandbox with automatic CJK fonts and runtimes.`,
      summaryZh: `这是 ${bits} 位 Windows 原生 PE 程序（${graphicsApis[0] || "Win32 / 原生渲染"}），无法在浏览器直接运行；用 Portico 可在 macOS 沙盒内开箱运行，自动处理中文字体与缺失运行库。`,
      recommendedEngineEn: "Portico Standard Wine / Classic Compat Wine 10.0",
      recommendedEngineZh: "Portico 标准版 / 经典兼容版 Wine 10.0",
      recommendedGraphicsEn: graphicsApis.includes("DirectX 9") ? "WineD3D Native (DX9 zero-regression)" : "Wine Native Rendering",
      recommendedGraphicsZh: graphicsApis.includes("DirectX 9") ? "WineD3D 原生（DX9 零回归保护）" : "Wine 原生渲染"
    };
  }

  const relatedMap = {
    unity32: ["gorogoa", "ori-and-the-blind-forest", "surmount"],
    unity: ["surmount", "hollow-knight", "dyson-sphere-program", "amazing-cultivation-simulator"],
    ue: ["wandering-sword", "deep-rock-galactic", "manor-lords"],
    dotnet: ["stardew-valley", "terraria", "celeste"],
    lite2d: ["balatro", "undertale", "brotato"],
    rpgmaker: ["omori", "to-the-moon", "middle-aged-unemployment-simulator"],
    dosbox: ["stardom", "chinese-paladin", "richman-4"],
    pe32: ["chinese-paladin-3", "portal-2", "this-war-of-mine"],
    generic: ["gorogoa", "stardom", "balatro"]
  };

  return {
    graphicsApis: graphicsApis.length ? graphicsApis : ["Standard Win32 / Unknown"],
    runtimes,
    engineGuess,
    risks,
    verdict,
    relatedGuideSlugs: relatedMap[engineGuess.id] || relatedMap.generic
  };
}

export function analyzeBinary(arrayBuffer, fileName = "sample.exe") {
  const bytes = arrayBuffer instanceof Uint8Array ? arrayBuffer : new Uint8Array(arrayBuffer);
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const lowerName = String(fileName || "").toLowerCase();

  const base = {
    fileName: String(fileName || "sample.exe"),
    sizeBytes: bytes.length,
    privacy: "100% local browser ArrayBuffer — zero network upload",
    canRunInBrowser: false,
    imports: [],
    graphicsApis: [],
    runtimes: [],
    risks: [],
    relatedGuideSlugs: ["gorogoa", "surmount", "stardom"]
  };

  if (bytes.length < 2) {
    return {
      ...base,
      format: "unknown",
      arch: "Unknown",
      subsystem: { en: "Unrecognized file", zh: "无法识别的文件" },
      engineGuess: { id: "generic", labelEn: "Empty or truncated file", labelZh: "空文件或损坏文件" },
      verdict: {
        tier: "portico_caution",
        titleEn: "File is too small to be a Windows or DOS executable",
        titleZh: "文件过小，不是有效的 Windows 或 DOS 可执行文件",
        summaryEn: "Drop a Windows .exe, classic DOS .exe/.com, or DOS game .zip archive.",
        summaryZh: "请拖入 Windows .exe、经典 DOS .exe/.com 或复古 DOS 游戏 .zip 压缩包。",
        recommendedEngineEn: "N/A",
        recommendedEngineZh: "不适用",
        recommendedGraphicsEn: "N/A",
        recommendedGraphicsZh: "不适用"
      }
    };
  }

  // 1. ZIP archive (PK\x03\x04)
  if (bytes[0] === 0x50 && bytes[1] === 0x4b && bytes.length >= 22) {
    const entries = parseZipEntries(bytes);
    const exes = entries.filter((e) => /\.(exe|com|bat)$/i.test(e.name) && !e.name.startsWith("__MACOSX/"));
    const hasWinPeHint = entries.some((e) => /UnityPlayer\.dll|steam_api|d3d11\.dll|MonoGame|data\.win|\.pck$/i.test(e.name));
    // Try inspecting a stored .exe inside the ZIP if available
    const firstExe = exes.find((e) => /\.(exe|com)$/i.test(e.name));
    let nestedPe = null;
    if (firstExe && firstExe.method === 0 && firstExe.compSize <= 16 * 1024 * 1024) {
      const inner = extractStoredZipEntry(bytes, firstExe);
      if (inner) nestedPe = analyzeBinary(inner, firstExe.name);
    }
    const looksDosZip = !hasWinPeHint && (!nestedPe || nestedPe.canRunInBrowser) && exes.length > 0;
    return {
      ...base,
      format: "zip",
      canRunInBrowser: looksDosZip,
      arch: looksDosZip ? "DOS Archive (.zip)" : "Windows Game Archive (.zip)",
      subsystem: { en: `ZIP Archive (${entries.length} files, ${exes.length} executables)`, zh: `ZIP 压缩包（共 ${entries.length} 个文件，含 ${exes.length} 个可执行文件）` },
      zipEntries: exes.slice(0, 12).map((e) => e.name),
      imports: nestedPe ? nestedPe.imports : [],
      graphicsApis: nestedPe ? nestedPe.graphicsApis : (looksDosZip ? ["DOS VGA / Text Mode"] : ["Windows Archive"]),
      runtimes: nestedPe ? nestedPe.runtimes : [],
      risks: nestedPe ? nestedPe.risks : [],
      engineGuess: nestedPe ? nestedPe.engineGuess : (looksDosZip
        ? { id: "dosbox", labelEn: "Classic DOS Game Archive", labelZh: "经典 DOS 游戏压缩包" }
        : { id: "generic", labelEn: "Windows Game Folder (.zip)", labelZh: "Windows 游戏目录包" }),
      verdict: looksDosZip
        ? {
            tier: "browser_dos",
            titleEn: "Ready to Run Right Now in Browser (DOSBox WASM)!",
            titleZh: "可在浏览器直接开玩（纯本地 DOSBox WASM）！",
            summaryEn: `Detected ${exes.length} DOS executable(s) (${exes.slice(0, 3).map((e) => e.name).join(", ")}). Click Launch in Browser Sandbox below to run it 100% locally in memory.`,
            summaryZh: `检测到 ${exes.length} 个复古可执行文件（${exes.slice(0, 3).map((e) => e.name).join("、")}），点击下方即可在浏览器本地 DOSBox WASM 沙盒直接试跑。`,
            recommendedEngineEn: "In-Browser DOSBox WASM (or Portico for full saves & Steam)",
            recommendedEngineZh: "浏览器本地 DOSBox WASM（完整存档与中文 Steam 推荐 Portico）",
            recommendedGraphicsEn: "VGA / EGA / CGA Emulation",
            recommendedGraphicsZh: "VGA / EGA / CGA 模拟"
          }
        : (nestedPe ? nestedPe.verdict : {
            tier: "portico_ready",
            titleEn: "Windows Game Archive — Run Cleanly with Portico on Mac",
            titleZh: "检测到现代 Windows 游戏包 · 推荐用 Portico 在 Mac 运行",
            summaryEn: "This ZIP contains modern Windows DLLs/engine files beyond DOSBox WASM. Extract inside Portico on Apple Silicon for DXVK Metal & CJK font support.",
            summaryZh: "该压缩包含现代 Windows 引擎文件，超出浏览器 DOSBox 能力范围；使用 Portico 可在 Apple Silicon Mac 沙盒内流畅运行。",
            recommendedEngineEn: "Portico Standard / Classic Compat Wine",
            recommendedEngineZh: "Portico 标准版 / 经典兼容版 Wine",
            recommendedGraphicsEn: "Auto DXVK / Native",
            recommendedGraphicsZh: "自动 DXVK / 原生渲染"
          }),
      relatedGuideSlugs: looksDosZip ? ["stardom", "chinese-paladin", "richman-4"] : (nestedPe ? nestedPe.relatedGuideSlugs : ["gorogoa", "surmount", "balatro"])
    };
  }

  // 2. Classic 16-bit DOS .COM executable (flat binary loaded at CS:0100h, <= 65280 bytes)
  const isMZ = bytes[0] === 0x4d && bytes[1] === 0x5a;
  if (!isMZ && lowerName.endsWith(".com") && bytes.length <= 65280) {
    return {
      ...base,
      format: "dos-com",
      canRunInBrowser: true,
      arch: "16-bit Real-Mode x86 (MS-DOS .COM)",
      subsystem: { en: "MS-DOS 16-bit Flat Executable", zh: "MS-DOS 16 位实模式程序（.COM）" },
      graphicsApis: ["DOS VGA / BIOS INT 10h"],
      engineGuess: { id: "dosbox", labelEn: "Classic MS-DOS .COM Program", labelZh: "经典 MS-DOS .COM 程序" },
      verdict: {
        tier: "browser_dos",
        titleEn: "Runnable Directly in Your Browser (DOSBox WASM)!",
        titleZh: "支持浏览器内零上传直接试跑（DOSBox WASM）！",
        summaryEn: "This is a real 16-bit MS-DOS .COM binary. Click Launch in Browser Sandbox below to execute it locally in WebAssembly right now — or use Portico on Mac for full Steam DOSBox titles.",
        summaryZh: "这是经典的 16 位 MS-DOS .COM 二进制程序。点击下方即可在浏览器本地 WebAssembly 沙盒中直接运行；玩完整中文 Steam 复古游戏推荐使用 Portico。",
        recommendedEngineEn: "In-Browser DOSBox WASM / Portico on macOS",
        recommendedEngineZh: "浏览器本地 DOSBox WASM / macOS Portico",
        recommendedGraphicsEn: "VGA Mode 13h / Text Mode",
        recommendedGraphicsZh: "VGA Mode 13h / 文本模式"
      },
      relatedGuideSlugs: ["stardom", "chinese-paladin", "richman-4"]
    };
  }

  if (!isMZ) {
    return {
      ...base,
      format: "unknown",
      arch: "Not a Windows PE or DOS MZ binary",
      subsystem: { en: "Unrecognized header", zh: "非 Windows/DOS 可执行文件头" },
      engineGuess: { id: "generic", labelEn: "Unrecognized Binary", labelZh: "非可执行二进制文件" },
      verdict: {
        tier: "portico_caution",
        titleEn: "Not a Windows .exe or DOS binary",
        titleZh: "未检测到 Windows PE 或 DOS MZ 文件头",
        summaryEn: "The file does not start with an MZ header or ZIP signature. Please drop a Windows .exe, DOS .com, or DOS .zip file.",
        summaryZh: "该文件不是以 MZ 可执行头或 ZIP 签名开头。请拖入真正的 Windows .exe、DOS .com 或 DOS .zip 压缩包。",
        recommendedEngineEn: "N/A",
        recommendedEngineZh: "不适用",
        recommendedGraphicsEn: "N/A",
        recommendedGraphicsZh: "不适用"
      }
    };
  }

  // 3. MZ Header — check e_lfanew (0x3C) for PE\0\0 vs NE (Win16) vs pure DOS MZ
  const eLfanew = bytes.length >= 64 ? view.getUint32(0x3c, true) : 0;
  const hasPeSig =
    eLfanew >= 64 &&
    eLfanew + 24 <= bytes.length &&
    bytes[eLfanew] === 0x50 &&
    bytes[eLfanew + 1] === 0x45 &&
    bytes[eLfanew + 2] === 0x00 &&
    bytes[eLfanew + 3] === 0x00;

  if (!hasPeSig) {
    const isWin16Ne =
      eLfanew >= 64 &&
      eLfanew + 2 <= bytes.length &&
      bytes[eLfanew] === 0x4e &&
      bytes[eLfanew + 1] === 0x45;

    if (isWin16Ne) {
      return {
        ...base,
        format: "win16-ne",
        canRunInBrowser: false,
        arch: "16-bit Windows 3.x (NE Executable)",
        subsystem: { en: "Win16 New Executable (NE)", zh: "16 位 Windows 3.x 程序（NE）" },
        graphicsApis: ["Win16 GDI"],
        engineGuess: { id: "dosbox", labelEn: "Legacy Win16 Application", labelZh: "早期 16 位 Windows 程序" },
        verdict: {
          tier: "portico_caution",
          titleEn: "Legacy 16-bit Windows (Win16 NE) Binary",
          titleZh: "早期 16 位 Windows（Win16 NE）程序",
          summaryEn: "Win16 NE binaries require Windows 3.1 APIs rather than pure DOS or 64-bit Win32.",
          summaryZh: "该程序为早期 16 位 Windows 3.x（NE 格式），需要 Win16 子系统支持。",
          recommendedEngineEn: "DOSBox + Win3.1 or Portico Classic Compat",
          recommendedEngineZh: "经典兼容环境（Portico Classic Compat）",
          recommendedGraphicsEn: "Win16 GDI",
          recommendedGraphicsZh: "Win16 GDI"
        },
        relatedGuideSlugs: ["stardom", "chinese-paladin", "richman-4"]
      };
    }

    // Pure MS-DOS MZ (or DOS/4GW LE/LX) executable -> runnable in DOSBox WASM!
    const markers = scanStringMarkers(bytes);
    return {
      ...base,
      format: "dos-mz",
      canRunInBrowser: true,
      arch: markers.hasDosBox ? "32-bit DOS Extender (DOS/4GW · MZ)" : "16-bit MS-DOS Executable (MZ)",
      subsystem: { en: "MS-DOS Real / Protected Mode", zh: "MS-DOS 实模式 / 保护模式" },
      graphicsApis: ["DOS VGA / Direct Framebuffer"],
      engineGuess: { id: "dosbox", labelEn: "Classic MS-DOS Executable", labelZh: "经典 MS-DOS 可执行程序" },
      verdict: {
        tier: "browser_dos",
        titleEn: "Classic MS-DOS .EXE — Runnable Directly in Browser (DOSBox WASM)!",
        titleZh: "经典 MS-DOS .EXE — 可在浏览器纯本地直接试跑！",
        summaryEn: "Detected a pure DOS MZ executable (no Win32 PE header). Click Launch in Browser Sandbox below to run it right now in DOSBox WASM without uploading a single byte.",
        summaryZh: "检测到纯 DOS MZ 可执行文件（无现代 Win32 PE 头）。点击下方即可在浏览器本地 DOSBox WASM 沙盒中直接运行，全程零上传。",
        recommendedEngineEn: "In-Browser DOSBox WASM / Portico on macOS",
        recommendedEngineZh: "浏览器本地 DOSBox WASM / macOS Portico",
        recommendedGraphicsEn: "DOSBox VGA / Sound Blaster",
        recommendedGraphicsZh: "DOSBox VGA / Sound Blaster"
      },
      relatedGuideSlugs: ["stardom", "chinese-paladin", "richman-4"]
    };
  }

  // 4. Full Windows PE32 / PE32+ Header + Section Table + Import Directory parsing
  const coffOff = eLfanew + 4;
  const machine = view.getUint16(coffOff, true);
  const numSections = view.getUint16(coffOff + 2, true);
  const timestamp = view.getUint32(coffOff + 4, true);
  const optHeaderSize = view.getUint16(coffOff + 16, true);
  const characteristics = view.getUint16(coffOff + 18, true);

  const optOff = coffOff + 20;
  const optMagic = optOff + 2 <= bytes.length ? view.getUint16(optOff, true) : 0;
  const isPe64 = optMagic === 0x020b;
  const isPe32 = optMagic === 0x010b;
  const machineInfo = MACHINE_NAMES[machine] || { label: `Unknown (0x${machine.toString(16)})`, bits: isPe64 ? 64 : 32 };
  const bits = isPe64 ? 64 : (isPe32 ? 32 : machineInfo.bits);

  const subsystemCode = optOff + 70 <= bytes.length ? view.getUint16(optOff + 68, true) : 0;
  const subsystem = SUBSYSTEM_NAMES[subsystemCode] || { en: `Subsystem #${subsystemCode}`, zh: `子系统 #${subsystemCode}` };
  const largeAddressAware = Boolean(characteristics & IMAGE_FILE_LARGE_ADDRESS_AWARE);
  const isDll = Boolean(characteristics & IMAGE_FILE_DLL);

  // Data Directory offsets differ between PE32 (+96) and PE32+ (+112)
  const dataDirOff = optOff + (isPe64 ? 112 : 96);
  const numRvaAndSizes = optOff + (isPe64 ? 112 : 96) <= bytes.length
    ? view.getUint32(optOff + (isPe64 ? 108 : 92), true)
    : 0;

  let importRva = 0;
  let importSize = 0;
  let clrRva = 0;
  if (numRvaAndSizes >= 2 && dataDirOff + 16 <= bytes.length) {
    importRva = view.getUint32(dataDirOff + 8, true);
    importSize = view.getUint32(dataDirOff + 12, true);
  }
  if (numRvaAndSizes >= 15 && dataDirOff + 15 * 8 <= bytes.length) {
    clrRva = view.getUint32(dataDirOff + 14 * 8, true);
  }

  // Parse Section Table
  const secTableOff = optOff + optHeaderSize;
  const sections = [];
  const maxSecs = Math.min(numSections, 96);
  for (let i = 0; i < maxSecs; i++) {
    const sOff = secTableOff + i * 40;
    if (sOff + 40 > bytes.length) break;
    const name = readAsciiZ(bytes, sOff, 8);
    const virtualSize = view.getUint32(sOff + 8, true);
    const virtualAddress = view.getUint32(sOff + 12, true);
    const rawSize = view.getUint32(sOff + 16, true);
    const rawPointer = view.getUint32(sOff + 20, true);
    sections.push({ name, virtualSize, virtualAddress, rawSize, rawPointer });
  }

  // Parse Import Table (IMAGE_IMPORT_DESCRIPTOR = 20 bytes each)
  const imports = [];
  const seenImp = new Set();
  if (importRva > 0 && importSize > 0) {
    const impFileOff = rvaToOffset(importRva, sections);
    if (impFileOff >= 0) {
      for (let i = 0; i < 512; i++) {
        const descOff = impFileOff + i * 20;
        if (descOff + 20 > bytes.length) break;
        const origFirstThunk = view.getUint32(descOff, true);
        const nameRva = view.getUint32(descOff + 12, true);
        const firstThunk = view.getUint32(descOff + 16, true);
        if (origFirstThunk === 0 && nameRva === 0 && firstThunk === 0) break;
        const nameOff = rvaToOffset(nameRva, sections);
        const dllName = readAsciiZ(bytes, nameOff, 128);
        if (dllName && !seenImp.has(dllName.toLowerCase())) {
          seenImp.add(dllName.toLowerCase());
          imports.push(dllName);
        }
      }
    }
  }

  const isDotNet = clrRva > 0 || seenImp.has("mscoree.dll");
  const markers = scanStringMarkers(bytes);
  const classified = classifyImportsAndRisks({ bits, isDotNet, imports, markers, fileName, isDll });
  const buildDate = timestamp > 631152000 && timestamp < 2147483647
    ? new Date(timestamp * 1000).toISOString().slice(0, 10)
    : null;

  return {
    ...base,
    format: bits === 64 ? "pe64" : "pe32",
    canRunInBrowser: false,
    arch: machineInfo.label,
    bits,
    subsystem,
    largeAddressAware,
    isDotNet,
    isDll,
    buildDate,
    sectionCount: sections.length,
    imports,
    ...classified
  };
}
