"""Universal Recovery — análise universal de executáveis e reconstrução de projeto.

Leitura estática, sem executar o alvo. O módulo identifica formato, arquitetura,
linguagem, runtime, compilador, empacotador e frameworks; recupera metadados,
símbolos, recursos, strings e caminhos de build; e grava um pacote de
reconstrução com relatório HTML/Markdown/JSON e esqueletos de projeto.

Nenhum bytecode nativo é "descompilado" aqui: binários nativos otimizados não
preservam o fonte original. O que existir de recuperável (PDB, exports, RTTI,
metadados de runtime, recursos e strings) é extraído e organizado.
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import io
import json
import math
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import uuid
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable, Optional, Sequence

SCHEMA = "utilityhub.universal-recovery.v1"
APP_NAME = "Utility Hub | Universal Recovery"
MAX_IMAGE_BYTES = 512 * 1024 * 1024
MAX_STRING_BYTES = 96 * 1024 * 1024
MAX_STRINGS = 120_000
MAX_STRING_LENGTH = 600

SOURCE_EXTENSIONS = {
    ".py", ".pyw", ".pyi", ".pyx", ".pxd", ".js", ".mjs", ".cjs", ".jsx",
    ".ts", ".tsx", ".vue", ".svelte", ".java", ".kt", ".kts", ".scala",
    ".cs", ".vb", ".fs", ".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp",
    ".hxx", ".inl", ".go", ".rs", ".swift", ".m", ".mm", ".rb", ".php",
    ".lua", ".gd", ".cs", ".dpr", ".pas", ".sh", ".ps1", ".bat", ".cmd",
    ".sql", ".glsl", ".hlsl", ".frag", ".vert", ".shader", ".asm", ".s",
}
BUILD_FILE_NAMES = {
    "cmakelists.txt", "makefile", "meson.build", "build.gradle", "build.gradle.kts",
    "settings.gradle", "pom.xml", "package.json", "package-lock.json", "yarn.lock",
    "pnpm-lock.yaml", "cargo.toml", "cargo.lock", "go.mod", "go.sum", "pyproject.toml",
    "setup.py", "setup.cfg", "requirements.txt", "pipfile", "environment.yml",
    "tsconfig.json", "webpack.config.js", "vite.config.js", "vite.config.ts",
    "electron-builder.yml", "electron-builder.json", "*.csproj", "*.sln", "*.vbproj",
    "*.fsproj", "*.vcxproj", "*.dpr", "*.dproj", "project.godot", "export_presets.cfg",
    "*.uproject", "*.uplugin", "manifest.json", "*.mk", "configure.ac",
}

PACKER_SECTION_NAMES = {
    "upx0": "UPX", "upx1": "UPX", "upx2": "UPX", ".upx0": "UPX", ".upx1": "UPX",
    ".aspack": "ASPack", ".adata": "ASPack", ".asdata": "ASPack",
    ".mpress1": "MPRESS", ".mpress2": "MPRESS", ".mprress": "MPRESS",
    ".themida": "Themida/WinLicense", ".winlice": "Themida/WinLicense",
    ".vmp0": "VMProtect", ".vmp1": "VMProtect", ".vmp2": "VMProtect",
    ".enigma1": "Enigma Protector", ".enigma2": "Enigma Protector",
    ".perplex": "Perplex", ".petite": "Petite", ".nsp0": "NSPack", ".nsp1": "NSPack",
    ".nsp2": "NSPack", ".boom": "The Boom", ".ccg": "CCG", ".mew": "MEW",
    ".pklstb": "PKLite", ".rlpack": "RLPack", ".packed": "packed", ".pack": "packed",
    "fsg!": "FSG", "pec2": "PECompact", "pecompact2": "PECompact", ".taz": "PESpin",
    ".yp": "Y0da Protector", ".y0da": "Y0da Protector", ".obsidium": "Obsidium",
    ".armadillo": "Armadillo", ".aspack": "ASPack", ".neolite": "NeoLite",
    ".neolit": "NeoLite", ".svkp": "SVKP", ".shrink1": "Shrinker", ".shrink2": "Shrinker",
    ".shrink3": "Shrinker", ".maskpe": "MaskPE", ".seau": "SeauSFX", ".imp": "IMP",
}

PACKER_STRINGS = {
    "Themida": ("themida", "winlicense", "oreans technologies"),
    "VMProtect": ("vmprotect", ".vmp0", "vmp software"),
    "Enigma Protector": ("enigma protector", "enigma virtual box"),
    "ASProtect": ("asprotect", "aspr"),
    "Armadillo": ("armadillo", "silicon realism"),
    "Obsidium": ("obsidium",),
    "MPRESS": ("mpress",),
    "PECompact": ("pecompact", "bitsum"),
    "ASPack": ("aspack",),
    "UPX": ("upx!", "upx0", "upx1"),
    "ConfuserEx": ("confuserex", "confuser.core", "confused by"),
    ".NET Reactor": ("reactor", "eziriz", ".net reactor"),
    "SmartAssembly": ("smartassembly", "red gate"),
    "Eazfuscator": ("eazfuscator", "eazfuscator.net"),
    "Babel Obfuscator": ("babel obfuscator", "babelfor.net"),
    "Agile.NET": ("agile.net", "clisecure"),
    "Dotfuscator": ("dotfuscator", "preemptive solutions"),
    "MPRESS": ("mpress",),
    "PyArmor": ("pyarmor", "pyarmor_runtime", "_pytransform"),
    "Nuitka": ("nuitka", "__nuitka__", "nuitka_onefile"),
    "PyOxidizer": ("pyoxidizer", "oxidized_importer"),
}

RUNTIME_IMPORT_MARKERS = {
    "Python": (r"python\d{2,3}\.dll", r"python3\d?\.dll"),
    "Electron/Chromium": (r"chrome_elf\.dll", r"libcef\.dll", r"electron\.exe"),
    "Java": (r"jvm\.dll", r"java\.dll", r"jli\.dll"),
    "Lua": (r"lua5\d?\.dll", r"luajit\.dll"),
    "Mono": (r"mono-2\.0.*\.dll", r"monosgen-2\.0\.dll"),
    ".NET": (r"mscoree\.dll", r"coreclr\.dll", r"hostfxr\.dll", r"clrjit\.dll"),
    "Unity": (r"unityplayer\.dll", r"gameassembly\.dll"),
    "Qt": (r"qt[56](core|gui|widgets)\.dll",),
    "MFC": (r"mfc\d+u?\.dll",),
    "GTK": (r"libgtk-3-0\.dll", r"libgtk-4-1\.dll"),
    "SDL": (r"sdl2\.dll", r"sdl3\.dll"),
    "OpenSSL": (r"libssl-3-x64\.dll", r"libcrypto-3-x64\.dll", r"ssleay32\.dll"),
    "SQLite": (r"sqlite3\.dll",),
    "Delphi": (r"rtl\d+\.bpl", r"vcl\d+\.bpl", r"rtl280\.bpl"),
    "Go": (r"go\.buildid",),
}

FRAMEWORK_STRINGS = {
    "WinForms": ("system.windows.forms", "windows.forms"),
    "WPF": ("presentationframework", "presentationcore"),
    "ASP.NET": ("microsoft.aspnetcore", "system.web", "microsoft.aspnet"),
    "Blazor": ("microsoft.aspnetcore.components", "blazor"),
    "MAUI": ("microsoft.maui", "maui"),
    "Xamarin": ("xamarin.",),
    "Avalonia": ("avalonia",),
    "Unity IL2CPP": ("gameassembly.dll", "il2cpp", "unityplayer.dll"),
    "Unreal Engine": ("unrealengine", "ue4-", "ue5-", "unrealpak", "unrealed"),
    "Godot Engine": ("godot engine", "godotengine", "gdscript"),
    "Electron": ("electron", "chrome_elf.dll", "app.asar"),
    "Qt": ("qt5core", "qt6core", "qt5widgets", "qt6widgets"),
    "MFC": ("mfc140", "mfc120", "mfc100", "mfc90"),
    "Java": ("java/lang/object", "openjdk", "jvm.dll"),
    "Delphi/VCL": ("embarcadero", "system.classes", "tapplication", "vcl.", "delphi"),
    "AutoIt": ("autoit", "au3!"),
    "AutoHotkey": ("autohotkey", "ahk"),
    "Go runtime": ("go build id:", "runtime.morestack", "runtime.main"),
    "Rust runtime": ("rust_eh_personality", "rust_begin_unwind", "panic_unwind"),
    "C++ STL": ("libstdc++", "msvcp140", "vcruntime140"),
}

UI_FRAMEWORK_REFS = {
    "System.Windows.Forms": "WinForms",
    "PresentationFramework": "WPF",
    "Microsoft.AspNetCore": "ASP.NET Core",
    "Microsoft.Maui": "MAUI",
    "Avalonia": "Avalonia",
    "UnityEngine": "Unity",
    "Microsoft.Xna.Framework": "XNA/MonoGame",
    "Windows.UI.Xaml": "WinUI/UWP",
    "Microsoft.UI.Xaml": "WinUI 3",
    "System.Web": "ASP.NET (Framework)",
}

LANGUAGE_LABELS = {
    "dotnet": ".NET / C#",
    "python": "Python",
    "go": "Go",
    "rust": "Rust",
    "java": "Java / Kotlin",
    "cpp": "C / C++",
    "delphi": "Delphi / Object Pascal",
    "electron": "JavaScript / Electron",
    "unity_il2cpp": "Unity IL2CPP (C# compilado em C++)",
    "unreal": "Unreal Engine (C++)",
    "godot": "Godot (GDScript/C++)",
    "autoit": "AutoIt",
    "autohotkey": "AutoHotkey",
    "lua": "Lua",
    "unknown": "Não identificado",
}

ENGINE_RECOMMENDATIONS = {
    "dotnet": ["ILSpy (ilspycmd)", "dnSpy / dotPeek", "de4dot em assemblies ofuscadas"],
    "python": ["pyinstxtractor-ng", "pycdc (bytecode)", "Nuitka/PyOxidizer: Ghidra + simulador"],
    "go": ["GoReSym / redress para símbolos", "Ghidra com suporte a Go", "mapa de funções embutido do Utility Hub"],
    "rust": ["Ghidra / RetDec", "rustfilt para demangle", "strings de crates e versão do rustc"],
    "java": ["JADX", "CFR / Procyon / Fernflower", "classes e DEX preservados"],
    "cpp": ["Ghidra / IDA + Hex-Rays", "PDB via dbghelp", "RetDec / Binary Ninja"],
    "delphi": ["Ghidra", "IDR (Interactive Delphi Reconstructor)", "RTTI e forms embutidos"],
    "electron": ["extração ASAR integrada", "source maps e package.json", "Chrome DevTools no runtime"],
    "unity_il2cpp": ["Il2CppDumper / Cpp2IL", "global-metadata.dat + GameAssembly.dll", "AssetRipper para assets"],
    "unreal": ["FModel", "UE4SS", "UnrealPak / repak"],
    "godot": ["gdsdecomp (GDRE Tools)", "extração PCK integrada", "decompilação de .gdc"],
    "autoit": ["Exe2Aut / myAut2Exe", "análise de tokens AU3"],
    "autohotkey": ["Ahk2Exe / Exe2Ahk", "extração de script compilado"],
    "lua": ["unluac / luadec", "extração de bytecode Lua"],
    "unknown": ["Ghidra / IDA", "inspeção de strings e recursos"],
}

ARCHITECTURES = {
    0x014C: ("x86", 32), 0x8664: ("x64", 64), 0x01C0: ("ARM", 32),
    0x01C2: ("ARM Thumb", 32), 0xAA64: ("ARM64", 64), 0x0200: ("IA64", 64),
    0x01F0: ("PowerPC", 32), 0x01F1: ("PowerPC FP", 32), 0x0166: ("MIPS", 32),
    0x0169: ("MIPS16", 32), 0x0266: ("MIPS FPU", 32), 0x0366: ("MIPS FPU16", 32),
    0x0EBC: ("EFI Byte Code", 64), 0x5032: ("RISC-V 32", 32), 0x5064: ("RISC-V 64", 64),
    0x5128: ("RISC-V 128", 128), 0x6232: ("LoongArch 32", 32), 0x6264: ("LoongArch 64", 64),
}

SUBSYSTEMS = {
    0: "Unknown", 1: "Native", 2: "Windows GUI", 3: "Windows Console", 5: "OS/2 Console",
    7: "POSIX Console", 9: "Windows CE GUI", 10: "EFI Application", 11: "EFI Boot Service",
    12: "EFI Runtime", 13: "EFI ROM", 14: "Xbox", 16: "Windows Boot Application",
}

MACHINE_COMPILERS = {
    0x014C: "MSVC / MinGW / Clang (x86)", 0x8664: "MSVC / MinGW / Clang (x64)",
    0xAA64: "MSVC / Clang (ARM64)",
}

_ASCII_RE = re.compile(rb"[\x20-\x7e\r\n\t]{6,}")
_UTF16_RE = re.compile(rb"(?:[\x20-\x7e\r\n\t]\x00){5,}")
_PATH_RE = re.compile(
    r"(?:[A-Za-z]:[\\/](?:[^<>:\"|?*\r\n\0]{1,240}[\\/])*[^<>:\"|?*\r\n\0]{1,180}"
    r"|\\\\[^\\/\s]+\\[^<>:\"|?*\r\n\0]{1,240}"
    r"|/(?:home|Users|root|build|src|app|opt|mnt|var|tmp|workspace|project|usr)/[^<>:\"|?*\r\n\0]{1,240})"
)
_SOURCE_EXT_RE = re.compile(r"\.(?:py|pyw|pyi|pyx|pxd|js|mjs|cjs|jsx|ts|tsx|vue|svelte|java|kt|kts|scala|cs|vb|fs|c|cc|cpp|cxx|h|hh|hpp|hxx|inl|go|rs|swift|m|mm|rb|php|lua|gd|dpr|pas|sh|ps1|bat|cmd|sql|glsl|hlsl|frag|vert|asm|s)$", re.IGNORECASE)
_URL_RE = re.compile(r"https?://[^\s\"'<>\\]{4,300}", re.IGNORECASE)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}\b")
_IP_RE = re.compile(r"\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b")
_REGISTRY_RE = re.compile(r"(?:HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKLM|HKCU|SOFTWARE\\|SYSTEM\\)[^\r\n\0]{4,240}", re.IGNORECASE)
_GUID_RE = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
_VERSION_RE = re.compile(r"\b\d+\.\d+(?:\.\d+){1,3}(?:[-+][\w.]+)?\b")


def _u16(data: bytes, offset: int) -> int:
    return struct.unpack_from("<H", data, offset)[0]


def _u32(data: bytes, offset: int) -> int:
    return struct.unpack_from("<I", data, offset)[0]


def _u64(data: bytes, offset: int) -> int:
    return struct.unpack_from("<Q", data, offset)[0]


def _safe_cstr(data: bytes, offset: int, limit: int = 4096, encoding: str = "utf-8") -> str:
    if offset < 0 or offset >= len(data):
        return ""
    end = data.find(b"\0", offset, min(len(data), offset + limit))
    if end < 0:
        end = min(len(data), offset + limit)
    return data[offset:end].decode(encoding, errors="replace")


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    total = len(data)
    result = 0.0
    for count in counts:
        if count:
            probability = count / total
            result -= probability * math.log2(probability)
    return result


def _align(value: int, boundary: int = 4) -> int:
    return (value + boundary - 1) & ~(boundary - 1)


def _hex(value: Optional[int]) -> str:
    return f"0x{value:X}" if isinstance(value, int) else ""


def _hash_file(path: Path, algorithms: Sequence[str] = ("sha256", "sha1", "md5")) -> dict[str, str]:
    digests = {name: hashlib.new(name) for name in algorithms}
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            for digest in digests.values():
                digest.update(chunk)
    return {name: digest.hexdigest() for name, digest in digests.items()}


def _timestamp_text(value: int) -> str:
    try:
        return _dt.datetime.fromtimestamp(value, _dt.timezone.utc).isoformat()
    except (OverflowError, OSError, ValueError):
        return ""


def _json_safe(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(key): _json_safe(item) for key, item in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_json_safe(item) for item in value]
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, bytes):
        return value.hex()
    if isinstance(value, float) and not math.isfinite(value):
        return None
    return value


@dataclass
class Evidence:
    text: str
    location: str = ""
    confidence: int = 70

    def to_dict(self) -> dict[str, Any]:
        return {"text": self.text, "location": self.location, "confidence": self.confidence}


@dataclass
class Detection:
    key: str
    label: str
    category: str
    confidence: int
    evidence: list[Evidence] = field(default_factory=list)
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "key": self.key, "label": self.label, "category": self.category,
            "confidence": self.confidence,
            "evidence": [item.to_dict() for item in self.evidence],
            "details": _json_safe(self.details),
        }


@dataclass
class PEImport:
    library: str
    functions: list[dict[str, Any]] = field(default_factory=list)
    delay: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {"library": self.library, "delay": self.delay, "functions": self.functions}


@dataclass
class PESection:
    name: str
    virtual_address: int
    virtual_size: int
    raw_offset: int
    raw_size: int
    characteristics: int
    entropy: Optional[float] = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name, "rva": self.virtual_address, "virtual_size": self.virtual_size,
            "raw_offset": self.raw_offset, "raw_size": self.raw_size,
            "characteristics": f"0x{self.characteristics:08X}", "entropy": self.entropy,
        }


class PEImage:
    """Parser PE com leitura sob demanda, recursos, imports/exports, debug e CLR."""

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.file_size = self.path.stat().st_size
        self._handle = self.path.open("rb")
        self.errors: list[str] = []
        self.sections: list[PESection] = []
        self.imports: list[PEImport] = []
        self.exports: list[dict[str, Any]] = []
        self.resources: list[dict[str, Any]] = []
        self.debug_entries: list[dict[str, Any]] = []
        self.certificates: list[dict[str, Any]] = []
        self.version_info: dict[str, Any] = {}
        self.manifest: dict[str, Any] = {}
        self.rich_header: dict[str, Any] = {}
        self.clr: dict[str, Any] = {}
        self._parse_headers()

    def close(self) -> None:
        try:
            self._handle.close()
        except OSError:
            pass

    def __enter__(self) -> "PEImage":
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.close()

    def read(self, offset: int, size: int) -> bytes:
        if offset < 0 or size < 0 or offset >= self.file_size:
            return b""
        self._handle.seek(offset)
        return self._handle.read(min(size, self.file_size - offset))

    def _parse_headers(self) -> None:
        head = self.read(0, 1024 * 1024)
        if len(head) < 64 or head[:2] != b"MZ":
            raise ValueError("Assinatura MZ ausente; o arquivo não é um PE válido.")
        pe_offset = _u32(head, 0x3C)
        if pe_offset <= 0 or pe_offset + 24 > len(head):
            raise ValueError("Cabeçalho PE fora dos limites do arquivo.")
        if head[pe_offset:pe_offset + 4] != b"PE\0\0":
            raise ValueError("Assinatura PE ausente.")
        self.pe_offset = pe_offset
        self.machine = _u16(head, pe_offset + 4)
        section_count = _u16(head, pe_offset + 6)
        self.timestamp = _u32(head, pe_offset + 8)
        symbol_pointer = _u32(head, pe_offset + 12)
        symbol_count = _u32(head, pe_offset + 16)
        optional_size = _u16(head, pe_offset + 20)
        self.characteristics = _u16(head, pe_offset + 22)
        optional_offset = pe_offset + 24
        optional = head[optional_offset:optional_offset + optional_size]
        if len(optional) < 64:
            raise ValueError("Cabeçalho opcional PE truncado.")
        self.optional_magic = _u16(optional, 0)
        if self.optional_magic not in (0x10B, 0x20B):
            raise ValueError(f"Formato opcional PE desconhecido: 0x{self.optional_magic:X}.")
        self.is_64 = self.optional_magic == 0x20B
        self.architecture, self.bitness = ARCHITECTURES.get(self.machine, ("desconhecida", 64 if self.is_64 else 32))
        self.linker_major = optional[2]
        self.linker_minor = optional[3]
        self.entry_point = _u32(optional, 16)
        self.image_base = _u64(optional, 24) if self.is_64 else _u32(optional, 28)
        self.section_alignment = _u32(optional, 32)
        self.file_alignment = _u32(optional, 36)
        self.image_size = _u32(optional, 56)
        self.headers_size = _u32(optional, 60)
        self.checksum = _u32(optional, 64)
        self.subsystem = _u16(optional, 68)
        self.dll_characteristics = _u16(optional, 70)
        if self.is_64:
            number_offset, directory_offset = 108, 112
        else:
            number_offset, directory_offset = 92, 96
        if len(optional) < directory_offset:
            raise ValueError("Data directories do PE truncados.")
        count = _u32(optional, number_offset)
        count = min(count, 16)
        self.directories: list[tuple[int, int]] = []
        for index in range(count):
            start = directory_offset + index * 8
            if start + 8 > len(optional):
                break
            self.directories.append((_u32(optional, start), _u32(optional, start + 4)))
        while len(self.directories) < 16:
            self.directories.append((0, 0))
        section_table = optional_offset + optional_size
        for index in range(min(section_count, 256)):
            offset = section_table + index * 40
            row = head[offset:offset + 40]
            if len(row) < 40:
                self.errors.append("Tabela de seções truncada.")
                break
            name = row[:8].split(b"\0", 1)[0].decode("ascii", errors="replace")
            section = PESection(
                name=name,
                virtual_size=_u32(row, 8),
                virtual_address=_u32(row, 12),
                raw_size=_u32(row, 16),
                raw_offset=_u32(row, 20),
                characteristics=_u32(row, 36),
            )
            if section.raw_offset < self.file_size and section.raw_size:
                data = self.read(section.raw_offset, min(section.raw_size, 8 * 1024 * 1024))
                section.entropy = round(_entropy(data), 3) if data else 0.0
            self.sections.append(section)
        self.overlay_offset = self._overlay_offset()
        self._parse_rich_header(head)
        self._parse_imports()
        self._parse_exports()
        self._parse_resources()
        self._parse_debug()
        self._parse_clr_header()
        self._parse_certificates()
        self._find_version_and_manifest()

    def _overlay_offset(self) -> int:
        end = self.headers_size
        for section in self.sections:
            if section.raw_size:
                end = max(end, section.raw_offset + section.raw_size)
        return min(end, self.file_size) if end < self.file_size else 0

    def rva_to_offset(self, rva: int) -> Optional[int]:
        if rva < 0:
            return None
        for section in self.sections:
            span = max(section.virtual_size, section.raw_size)
            if section.virtual_address <= rva < section.virtual_address + span:
                delta = rva - section.virtual_address
                if delta >= section.raw_size:
                    return None
                return section.raw_offset + delta
        return None

    def read_rva(self, rva: int, size: int) -> bytes:
        offset = self.rva_to_offset(rva)
        return self.read(offset, size) if offset is not None else b""

    def _parse_rich_header(self, head: bytes) -> None:
        rich_offset = head.find(b"Rich", self.pe_offset)
        if rich_offset < 0 or rich_offset + 8 > len(head) or rich_offset > self.pe_offset:
            return
        key = _u32(head, rich_offset + 4)
        entries: list[dict[str, Any]] = []
        cursor = rich_offset - 8
        guard = 0
        while cursor >= 0x80 and guard < 256:
            guard += 1
            comp_id = _u32(head, cursor) ^ key
            count = _u32(head, cursor + 4) ^ key
            if comp_id == 0x536E6144:  # DanS
                break
            if count > 10_000_000 or comp_id > 0xFFFF_FFFF:
                break
            entries.append({"product_id": f"0x{comp_id & 0xFFFF:04X}",
                            "build": (comp_id >> 16) & 0xFFFF, "count": count})
            cursor -= 8
        if entries:
            entries.reverse()
            self.rich_header = {
                "key": f"0x{key:08X}",
                "entries": entries,
                "compiler_builds": sorted({entry["build"] for entry in entries if entry["build"]}),
            }

    def _parse_imports(self) -> None:
        self.imports.extend(self._imports_for_directory(self.directories[1][0], delay=False))
        self.imports.extend(self._imports_for_directory(self.directories[13][0], delay=True))

    def _imports_for_directory(self, rva: int, delay: bool) -> list[PEImport]:
        result: list[PEImport] = []
        if not rva:
            return result
        offset = self.rva_to_offset(rva)
        if offset is None:
            return result
        descriptor_size = 32 if delay else 20
        for index in range(512):
            descriptor = self.read(offset + index * descriptor_size, descriptor_size)
            if len(descriptor) < descriptor_size:
                break
            if delay:
                attributes, name_rva, module_handle, iat, int_rva, bound, unload, timestamp = struct.unpack("<8I", descriptor)
                lookup_rva = int_rva or iat
                if not name_rva:
                    break
                if not attributes & 1:
                    name_rva -= self.image_base
                    lookup_rva -= self.image_base if lookup_rva >= self.image_base else 0
            else:
                original, timestamp, forwarder, name_rva, first_thunk = struct.unpack("<5I", descriptor)
                lookup_rva = original or first_thunk
            name_offset = self.rva_to_offset(name_rva)
            library = _safe_cstr(self.read(name_offset, 512), 0) if name_offset is not None else ""
            if not library:
                break
            functions: list[dict[str, Any]] = []
            lookup_offset = self.rva_to_offset(lookup_rva) if lookup_rva else None
            width = 8 if self.is_64 else 4
            if lookup_offset is not None:
                for slot in range(10_000):
                    raw = self.read(lookup_offset + slot * width, width)
                    if len(raw) < width:
                        break
                    value = int.from_bytes(raw, "little")
                    if value == 0:
                        break
                    high = 1 << (width * 8 - 1)
                    if value & high:
                        functions.append({"ordinal": value & 0xFFFF})
                        continue
                    hint_offset = self.rva_to_offset(value)
                    if hint_offset is None:
                        break
                    hint = _u16(self.read(hint_offset, 2), 0)
                    function_name = _safe_cstr(self.read(hint_offset + 2, 512), 0)
                    functions.append({"name": function_name, "hint": hint})
            result.append(PEImport(library=library, functions=functions, delay=delay))
        return result

    def _parse_exports(self) -> None:
        rva, size = self.directories[0]
        if not rva:
            return
        offset = self.rva_to_offset(rva)
        if offset is None:
            return
        data = self.read(offset, 40)
        if len(data) < 40:
            return
        (characteristics, timestamp, major, minor, name_rva, base, function_count,
         name_count, functions_rva, names_rva, ordinals_rva) = struct.unpack("<IIHHIIIIIII", data)
        module_name = ""
        name_offset = self.rva_to_offset(name_rva)
        if name_offset is not None:
            module_name = _safe_cstr(self.read(name_offset, 512), 0)
        functions_offset = self.rva_to_offset(functions_rva)
        names_offset = self.rva_to_offset(names_rva)
        ordinals_offset = self.rva_to_offset(ordinals_rva)
        by_index: dict[int, str] = {}
        if names_offset is not None and ordinals_offset is not None:
            for index in range(min(name_count, 20_000)):
                name_pointer = self.read(names_offset + index * 4, 4)
                ordinal_data = self.read(ordinals_offset + index * 2, 2)
                if len(name_pointer) < 4 or len(ordinal_data) < 2:
                    break
                function_index = _u16(ordinal_data, 0)
                name_address = _u32(name_pointer, 0)
                name_file_offset = self.rva_to_offset(name_address)
                if name_file_offset is not None:
                    by_index[function_index] = _safe_cstr(self.read(name_file_offset, 512), 0)
        if functions_offset is not None:
            for index in range(min(function_count, 20_000)):
                raw = self.read(functions_offset + index * 4, 4)
                if len(raw) < 4:
                    break
                function_rva = _u32(raw, 0)
                if not function_rva:
                    continue
                self.exports.append({
                    "ordinal": base + index,
                    "name": by_index.get(index, ""),
                    "rva": function_rva,
                })
        self.export_module_name = module_name

    def _parse_resources(self) -> None:
        rva, size = self.directories[2]
        if not rva:
            return
        root = self.rva_to_offset(rva)
        if root is None:
            return

        def read_name(entry_value: int) -> tuple[str, int]:
            if entry_value & 0x80000000:
                name_offset = root + (entry_value & 0x7FFFFFFF)
                raw = self.read(name_offset, 2)
                if len(raw) < 2:
                    return "", name_offset
                length = _u16(raw, 0)
                text = self.read(name_offset + 2, min(length, 1024) * 2).decode("utf-16le", errors="replace")
                return text, name_offset + 2 + length * 2
            return str(entry_value & 0xFFFF), root

        def walk(directory_offset: int, path: list[str], depth: int = 0) -> None:
            if depth > 4:
                return
            header = self.read(directory_offset, 16)
            if len(header) < 16:
                return
            named, ids = struct.unpack_from("<HH", header, 12)
            total = min(named + ids, 512)
            for index in range(total):
                entry = self.read(directory_offset + 16 + index * 8, 8)
                if len(entry) < 8:
                    break
                name_value, target = struct.unpack("<II", entry)
                name, _ = read_name(name_value)
                if target & 0x80000000:
                    walk(root + (target & 0x7FFFFFFF), path + [name], depth + 1)
                    continue
                data_entry = self.read(root + target, 16)
                if len(data_entry) < 16:
                    continue
                data_rva, data_size, codepage, reserved = struct.unpack("<IIII", data_entry)
                offset = self.rva_to_offset(data_rva)
                if offset is None:
                    continue
                type_name = path[0] if path else ""
                self.resources.append({
                    "type": type_name, "name": name, "language": path[2] if len(path) > 2 else "",
                    "rva": data_rva, "offset": offset, "size": data_size,
                    "codepage": codepage, "path": "/".join(path),
                })

        walk(root, [])

    def _parse_debug(self) -> None:
        rva, size = self.directories[6]
        if not rva:
            return
        offset = self.rva_to_offset(rva)
        if offset is None:
            return
        for index in range(min(size // 28, 128)):
            raw = self.read(offset + index * 28, 28)
            if len(raw) < 28:
                break
            characteristics, timestamp, major, minor, kind, data_size, address, pointer = struct.unpack("<IIHHIIII", raw)
            entry: dict[str, Any] = {
                "type": kind, "size": data_size, "address": f"0x{address:X}",
                "timestamp": _timestamp_text(timestamp),
            }
            if kind == 2 and data_size and pointer:
                cv = self.read(pointer, min(data_size, 4096))
                if cv[:4] == b"RSDS" and len(cv) >= 24:
                    entry["format"] = "CodeView RSDS"
                    entry["guid"] = str(uuid.UUID(bytes_le=cv[4:20]))
                    entry["age"] = _u32(cv, 20)
                    entry["pdb_path"] = _safe_cstr(cv, 24)
                elif cv[:4] == b"NB10":
                    entry["format"] = "CodeView NB10"
                    entry["pdb_path"] = _safe_cstr(cv, 16)
                else:
                    entry["format"] = "CodeView"
            elif kind == 16:
                entry["format"] = "Reproducible Build"
            elif kind == 17:
                entry["format"] = "Embedded PDB"
            elif kind == 19:
                entry["format"] = "PDB Checksum"
            else:
                entry["format"] = f"tipo {kind}"
            self.debug_entries.append(entry)

    def _parse_clr_header(self) -> None:
        rva, size = self.directories[14]
        if not rva:
            return
        offset = self.rva_to_offset(rva)
        if offset is None:
            return
        raw = self.read(offset, 72)
        if len(raw) < 72:
            return
        values = struct.unpack("<IHH16I", raw[:72])
        cb, major, minor = values[0], values[1], values[2]
        metadata_rva, metadata_size = values[3], values[4]
        flags, entry_point = values[5], values[6]
        resources_rva, resources_size = values[7], values[8]
        strong_name_rva, strong_name_size = values[9], values[10]
        code_manager_rva, code_manager_size = values[11], values[12]
        vtable_fixups_rva, vtable_fixups_size = values[13], values[14]
        export_jumps_rva, export_jumps_size = values[15], values[16]
        native_header_rva, native_header_size = values[17], values[18]
        self.clr = {
            "header_size": cb, "runtime_version": f"{major}.{minor}",
            "metadata_rva": metadata_rva, "metadata_size": metadata_size,
            "flags": f"0x{flags:08X}", "entry_point_token": f"0x{entry_point:08X}",
            "resources_rva": resources_rva, "resources_size": resources_size,
            "strong_name_rva": strong_name_rva, "strong_name_size": strong_name_size,
            "code_manager": [code_manager_rva, code_manager_size],
            "vtable_fixups": [vtable_fixups_rva, vtable_fixups_size],
            "export_jumps": [export_jumps_rva, export_jumps_size],
            "native_header": [native_header_rva, native_header_size],
        }

    def _parse_certificates(self) -> None:
        offset, size = self.directories[4]
        if not offset or not size:
            return
        cursor = offset
        end = min(self.file_size, offset + size)
        while cursor + 8 <= end:
            header = self.read(cursor, 8)
            if len(header) < 8:
                break
            length, revision, cert_type = struct.unpack("<IHH", header)
            if length < 8 or cursor + length > end:
                break
            body = self.read(cursor + 8, min(length - 8, 64 * 1024))
            self.certificates.append({
                "revision": revision, "type": cert_type, "size": length - 8,
                "sha256": hashlib.sha256(body).hexdigest(),
            })
            cursor += _align(length, 8)

    def _find_version_and_manifest(self) -> None:
        for resource in self.resources:
            data = self.read(resource["offset"], min(resource["size"], 8 * 1024 * 1024))
            if resource["type"] in {"16", "VERSION"} and not self.version_info:
                parsed = parse_version_info(data)
                if parsed:
                    self.version_info = parsed
            elif resource["type"] in {"24", "MANIFEST"} and not self.manifest:
                text = data.decode("utf-8", errors="replace").rstrip("\0")
                self.manifest = parse_manifest(text)

    def section_entropy_summary(self) -> dict[str, Any]:
        high = [section for section in self.sections if (section.entropy or 0) >= 7.2]
        return {
            "count": len(self.sections),
            "high_entropy": [section.name for section in high],
            "max_entropy": max((section.entropy or 0) for section in self.sections) if self.sections else 0,
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": str(self.path), "size": self.file_size, "machine": f"0x{self.machine:04X}",
            "architecture": self.architecture, "bitness": self.bitness,
            "is_dll": bool(self.characteristics & 0x2000),
            "timestamp": _timestamp_text(self.timestamp), "linker": f"{self.linker_major}.{self.linker_minor}",
            "image_base": f"0x{self.image_base:X}", "entry_point": f"0x{self.entry_point:X}",
            "subsystem": SUBSYSTEMS.get(self.subsystem, f"0x{self.subsystem:X}"),
            "dll_characteristics": f"0x{self.dll_characteristics:04X}",
            "sections": [section.to_dict() for section in self.sections],
            "imports": [item.to_dict() for item in self.imports],
            "exports": self.exports[:20_000],
            "resources": self.resources[:20_000],
            "debug": self.debug_entries,
            "certificates": self.certificates,
            "version_info": self.version_info,
            "manifest": self.manifest,
            "rich_header": self.rich_header,
            "clr": self.clr,
            "overlay_offset": self.overlay_offset,
            "entropy": self.section_entropy_summary(),
        }


def parse_version_info(data: bytes) -> dict[str, Any]:
    if len(data) < 6:
        return {}
    result: dict[str, Any] = {"strings": {}, "fixed": {}}

    def read_utf16(offset: int, limit: int = 32768) -> tuple[str, int]:
        end = offset
        max_end = min(len(data), offset + limit * 2)
        while end + 1 < max_end and data[end:end + 2] != b"\0\0":
            end += 2
        return data[offset:end].decode("utf-16le", errors="replace"), end + 2

    def parse_node(offset: int, end: int, depth: int = 0) -> None:
        if depth > 6 or offset + 6 > end:
            return
        length, value_length, value_type = struct.unpack_from("<HHH", data, offset)
        node_end = min(end, offset + max(length, 6))
        key, cursor = read_utf16(offset + 6)
        cursor = _align(cursor, 4)
        value: Any = None
        if key == "VS_VERSION_INFO":
            fixed_end = min(node_end, cursor + value_length)
            fixed = data[cursor:fixed_end]
            if len(fixed) >= 52 and _u32(fixed, 0) == 0xFEEF04BD:
                result["fixed"] = {
                    "file_version": f"{_u16(fixed, 10)}.{_u16(fixed, 8)}.{_u16(fixed, 14)}.{_u16(fixed, 12)}",
                    "product_version": f"{_u16(fixed, 18)}.{_u16(fixed, 16)}.{_u16(fixed, 22)}.{_u16(fixed, 20)}",
                    "file_flags_mask": f"0x{_u32(fixed, 24):08X}",
                    "file_flags": f"0x{_u32(fixed, 28):08X}",
                    "file_os": f"0x{_u32(fixed, 32):08X}",
                    "file_type": f"0x{_u32(fixed, 36):08X}",
                }
        elif value_type == 1:
            value, _ = read_utf16(cursor)
            if key and key not in {"StringFileInfo", "VarFileInfo"}:
                result["strings"][key] = value
        cursor = _align(cursor + (value_length * 2 if value_type == 1 else value_length), 4)
        guard = 0
        while cursor + 6 <= node_end and guard < 1024:
            guard += 1
            child_length = _u16(data, cursor)
            if child_length < 6:
                break
            parse_node(cursor, node_end, depth + 1)
            cursor = _align(cursor + child_length, 4)

    parse_node(0, len(data))
    return result


def parse_manifest(text: str) -> dict[str, Any]:
    if not text:
        return {}
    result: dict[str, Any] = {}
    match = re.search(r"<assemblyIdentity\b([^>]*)>", text, re.IGNORECASE)
    if match:
        attrs = dict(re.findall(r'(\w+)\s*=\s*"([^"]*)"', match.group(1)))
        result["assembly_identity"] = attrs
    match = re.search(r"<requestedExecutionLevel\b([^>]*)/?>", text, re.IGNORECASE)
    if match:
        result["requested_execution_level"] = dict(re.findall(r'(\w+)\s*=\s*"([^"]*)"', match.group(1)))
    match = re.search(r"<dpiAware\b[^>]*>([^<]*)</dpiAware>", text, re.IGNORECASE)
    if match:
        result["dpi_aware"] = match.group(1).strip()
    match = re.search(r"<dpiAwareness\b[^>]*>([^<]*)</dpiAwareness>", text, re.IGNORECASE)
    if match:
        result["dpi_awareness"] = match.group(1).strip()
    ids = []
    for guid in re.findall(r"<supportedOS\s+Id=\"\{([0-9A-Fa-f-]+)\}\"", text):
        ids.append(guid)
    if ids:
        result["supported_os"] = ids
    result["long_path_aware"] = bool(re.search(r"<longPathAware\b[^>]*>true</longPathAware>", text, re.IGNORECASE))
    result["has_ui_access"] = 'uiAccess="true"' in text
    result["xml_size"] = len(text)
    return result


def extract_strings_from_file(path: Path, *, max_bytes: int = MAX_STRING_BYTES,
                              limit: int = MAX_STRINGS) -> list[dict[str, Any]]:
    """Extrai strings ASCII e UTF-16LE com offsets relativos ao arquivo."""
    results: list[dict[str, Any]] = []
    seen: set[str] = set()
    total = path.stat().st_size
    with path.open("rb") as handle:
        base = 0
        carry = b""
        while base < total and len(results) < limit:
            read_size = min(8 * 1024 * 1024, total - base)
            chunk = handle.read(read_size)
            if not chunk:
                break
            data = carry + chunk
            for encoding, pattern in (("ascii", _ASCII_RE), ("utf-16le", _UTF16_RE)):
                for match in pattern.finditer(data):
                    raw = match.group(0)
                    try:
                        text = raw.decode("utf-16le" if encoding == "utf-16le" else "ascii", errors="ignore")
                    except (UnicodeDecodeError, ValueError):
                        continue
                    text = text.strip("\r\n\t ")
                    if len(text) < 5 or len(text) > MAX_STRING_LENGTH:
                        continue
                    if text in seen:
                        continue
                    seen.add(text)
                    results.append({
                        "text": text, "offset": base + match.start() - len(carry),
                        "encoding": encoding,
                    })
                    if len(results) >= limit:
                        break
                if len(results) >= limit:
                    break
            carry = data[-512:]
            base += len(chunk)
    return results


def categorize_strings(strings: Iterable[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    categories: dict[str, list[dict[str, Any]]] = {
        "caminhos_fonte": [], "arquivos_build": [], "urls": [], "emails": [],
        "ips": [], "registro": [], "guids": [], "versoes": [], "dlls": [],
        "comandos": [], "sql": [], "outros": [],
    }
    for item in strings:
        text = item["text"]
        entry = {"text": text, "offset": item["offset"], "encoding": item["encoding"]}
        lower = text.lower()
        if _SOURCE_EXT_RE.search(text) and re.search(r"[\\/]", text):
            categories["caminhos_fonte"].append(entry)
        elif lower.rsplit("/", 1)[-1].rsplit("\\", 1)[-1] in BUILD_FILE_NAMES or any(
                lower.endswith(name[1:]) for name in BUILD_FILE_NAMES if name.startswith("*.")):
            categories["arquivos_build"].append(entry)
        elif _URL_RE.search(text):
            categories["urls"].append(entry)
        elif _EMAIL_RE.search(text):
            categories["emails"].append(entry)
        elif _IP_RE.search(text):
            categories["ips"].append(entry)
        elif _REGISTRY_RE.search(text):
            categories["registro"].append(entry)
        elif _GUID_RE.search(text):
            categories["guids"].append(entry)
        elif re.search(r"\.(?:dll|exe|sys|ocx|drv|so|dylib)\b", text, re.IGNORECASE):
            categories["dlls"].append(entry)
        elif lower.startswith(("cmd ", "powershell", "bash ", "sh ", "python ", "java ", "dotnet ", "reg add")):
            categories["comandos"].append(entry)
        elif re.search(r"\b(?:select|insert|update|delete|create table|alter table)\b", lower):
            categories["sql"].append(entry)
        elif re.search(r"\b\d+\.\d+(?:\.\d+){1,3}\b", text):
            categories["versoes"].append(entry)
        else:
            categories["outros"].append(entry)
    return categories

class CLRMetadata:
    """Leitor ECMA-335 com tipos, métodos, assinaturas, P/Invoke e recursos."""

    TABLE_SCHEMAS = {
        0: ("u2", "str", "guid", "guid", "guid"),
        1: ("coded:ResolutionScope", "str", "str"),
        2: ("u4", "str", "str", "coded:TypeDefOrRef", "table:4", "table:6"),
        3: ("table:4",),
        4: ("u2", "str", "blob"),
        5: ("table:6",),
        6: ("u4", "u2", "u2", "str", "blob", "table:8"),
        7: ("table:8",),
        8: ("u2", "u2", "str"),
        9: ("table:2", "coded:TypeDefOrRef"),
        10: ("coded:MemberRefParent", "str", "blob"),
        11: ("u2", "coded:HasConstant", "blob"),
        12: ("coded:HasCustomAttribute", "coded:CustomAttributeType", "blob"),
        13: ("coded:HasFieldMarshal", "blob"),
        14: ("u2", "coded:HasDeclSecurity", "blob"),
        15: ("u2", "u4", "table:2"),
        16: ("u4", "table:4"),
        17: ("blob",),
        18: ("table:2", "table:20"),
        19: ("table:20",),
        20: ("u2", "str", "coded:TypeDefOrRef"),
        21: ("table:2", "table:23"),
        22: ("table:23",),
        23: ("u2", "str", "blob"),
        24: ("u2", "table:6", "coded:HasSemantics"),
        25: ("table:2", "coded:MethodDefOrRef", "coded:MethodDefOrRef"),
        26: ("str",),
        27: ("blob",),
        28: ("u2", "coded:MemberForwarded", "str", "table:26"),
        29: ("u4", "table:4"),
        30: ("u4", "u4"),
        31: ("u4",),
        32: ("u4", "u2", "u2", "u2", "u2", "u4", "blob", "str", "str"),
        33: ("u4",),
        34: ("u4", "u4", "u4"),
        35: ("u2", "u2", "u2", "u2", "u4", "blob", "str", "str", "blob"),
        36: ("u4", "table:35"),
        37: ("u4", "u4", "u4", "table:35"),
        38: ("u4", "str", "blob"),
        39: ("u4", "u4", "str", "str", "coded:Implementation"),
        40: ("u4", "u4", "str", "coded:Implementation"),
        41: ("table:2", "table:2"),
        42: ("u2", "u2", "coded:TypeOrMethodDef", "str"),
        43: ("coded:MethodDefOrRef", "blob"),
        44: ("table:42", "coded:TypeDefOrRef"),
    }
    CODED_INDEXES = {
        "TypeDefOrRef": (2, (2, 1, 27)),
        "HasConstant": (2, (4, 8, 23)),
        "HasCustomAttribute": (5, (6, 4, 1, 2, 8, 9, 10, 0, 14, 23, 20, 17, 26, 27, 32, 35, 38, 39, 40, 42, 44, 43)),
        "HasFieldMarshal": (1, (4, 8)),
        "HasDeclSecurity": (2, (2, 6, 32)),
        "MemberRefParent": (3, (2, 1, 26, 6, 27)),
        "HasSemantics": (1, (20, 23)),
        "MethodDefOrRef": (1, (6, 10)),
        "MemberForwarded": (1, (4, 6)),
        "Implementation": (2, (38, 35, 39)),
        "CustomAttributeType": (3, (0, 0, 6, 10)),
        "ResolutionScope": (2, (0, 26, 35, 1)),
        "TypeOrMethodDef": (1, (2, 6)),
    }
    PRIMITIVES = {
        0x01: "void", 0x02: "bool", 0x03: "char", 0x04: "sbyte", 0x05: "byte",
        0x06: "short", 0x07: "ushort", 0x08: "int", 0x09: "uint", 0x0A: "long",
        0x0B: "ulong", 0x0C: "float", 0x0D: "double", 0x0E: "string",
        0x16: "TypedReference", 0x18: "IntPtr", 0x19: "UIntPtr", 0x1C: "object",
    }

    def __init__(self, pe: PEImage):
        self.pe = pe
        self.parsed = False
        self.error = ""
        self.streams: dict[str, bytes] = {}
        self.table_counts: list[int] = [0] * 64
        self.table_offsets: dict[int, tuple[int, int]] = {}
        self.strings = b""
        self.blobs = b""
        self.guids = b""
        self.user_strings = b""
        self.rows: dict[int, list[tuple[int, ...]]] = {}
        self.assembly: dict[str, Any] = {}
        self.assembly_references: list[dict[str, Any]] = []
        self.module: dict[str, Any] = {}
        self.types: list[dict[str, Any]] = []
        self.type_by_row: dict[int, dict[str, Any]] = {}
        self.type_ref_cache: dict[int, str] = {}
        self.assembly_attributes: dict[str, Any] = {}
        self.target_framework = ""
        self.pinvoke_map: dict[int, dict[str, str]] = {}
        self.resources: list[dict[str, Any]] = []
        self.entry_point = ""
        self._parse()

    def _parse(self) -> None:
        clr = self.pe.clr
        if not clr.get("metadata_rva"):
            self.error = "Cabeçalho CLR ausente."
            return
        try:
            data = self.pe.read_rva(clr["metadata_rva"], min(clr.get("metadata_size", 0), 64 * 1024 * 1024))
            self._parse_root(data)
            self._read_tables()
            self._parse_assembly()
            self._parse_types_and_methods()
            self._parse_custom_attributes()
            self._parse_pinvoke()
            self._parse_resources()
            self._parse_entry_point()
            self.parsed = True
        except (ValueError, IndexError, struct.error, UnicodeDecodeError, KeyError, OverflowError) as exc:
            self.error = f"{type(exc).__name__}: {exc}"

    def _parse_root(self, data: bytes) -> None:
        if len(data) < 20 or data[:4] != b"BSJB":
            raise ValueError("Assinatura BSJB não encontrada na raiz de metadata.")
        version_size = _u32(data, 12)
        if version_size > 4096 or 16 + version_size > len(data):
            raise ValueError("Versão da metadata inválida.")
        self.metadata_version = data[16:16 + version_size].split(b"\0", 1)[0].decode("ascii", errors="replace")
        cursor = _align(16 + version_size)
        if cursor + 4 > len(data):
            raise ValueError("Cabeçalho de streams truncado.")
        _flags, count = struct.unpack_from("<HH", data, cursor)
        cursor += 4
        if count > 64:
            raise ValueError("Quantidade de streams acima do limite.")
        for _ in range(count):
            if cursor + 8 > len(data):
                raise ValueError("Descritor de stream truncado.")
            offset, size = struct.unpack_from("<II", data, cursor)
            cursor += 8
            end = data.find(b"\0", cursor, min(len(data), cursor + 32))
            if end < 0:
                raise ValueError("Nome de stream sem terminador.")
            name = data[cursor:end].decode("ascii", errors="replace")
            cursor = _align(end + 1)
            if offset > len(data) or size > len(data) - offset:
                raise ValueError(f"Stream {name} fora da raiz.")
            self.streams[name] = data[offset:offset + size]
        self.strings = self.streams.get("#Strings", b"")
        self.blobs = self.streams.get("#Blob", b"")
        self.guids = self.streams.get("#GUID", b"")
        self.user_strings = self.streams.get("#US", b"")

    def _read_tables(self) -> None:
        table_data = self.streams.get("#~") or self.streams.get("#-") or b""
        if len(table_data) < 24:
            raise ValueError("Stream #~ ausente.")
        heap_sizes = table_data[6]
        valid = int.from_bytes(table_data[8:16], "little")
        cursor = 24
        for table_id in range(64):
            if valid & (1 << table_id):
                if cursor + 4 > len(table_data):
                    raise ValueError("Contagem de linhas truncada.")
                count = _u32(table_data, cursor)
                cursor += 4
                if count > 4_000_000:
                    raise ValueError("Tabela excede quatro milhões de linhas.")
                self.table_counts[table_id] = count
        heap_width = {
            "str": 4 if heap_sizes & 1 else 2,
            "guid": 4 if heap_sizes & 2 else 2,
            "blob": 4 if heap_sizes & 4 else 2,
        }

        def column_width(column: str) -> int:
            if column == "u2":
                return 2
            if column == "u4":
                return 4
            if column in heap_width:
                return heap_width[column]
            if column.startswith("table:"):
                return 2 if self.table_counts[int(column.split(":", 1)[1])] < 65_536 else 4
            if column.startswith("coded:"):
                tag_bits, targets = self.CODED_INDEXES[column.split(":", 1)[1]]
                largest = max(self.table_counts[target] for target in targets)
                return 2 if largest < (1 << (16 - tag_bits)) else 4
            raise ValueError(f"Coluna desconhecida: {column}")

        for table_id in range(45):
            count = self.table_counts[table_id]
            if not count:
                continue
            schema = self.TABLE_SCHEMAS.get(table_id)
            if not schema:
                raise ValueError(f"Tabela {table_id} sem schema.")
            row_size = sum(column_width(column) for column in schema)
            byte_size = row_size * count
            if cursor + byte_size > len(table_data):
                raise ValueError(f"Tabela {table_id} excede o stream.")
            self.table_offsets[table_id] = (cursor, row_size)
            widths = [column_width(column) for column in schema]
            rows: list[tuple[int, ...]] = []
            for index in range(count):
                offset = cursor + index * row_size
                values = []
                for width in widths:
                    values.append(int.from_bytes(table_data[offset:offset + width], "little"))
                    offset += width
                rows.append(tuple(values))
            self.rows[table_id] = rows
            cursor += byte_size

    def read_string(self, index: int) -> str:
        if index <= 0 or index >= len(self.strings):
            return ""
        end = self.strings.find(b"\0", index, min(len(self.strings), index + 16_384))
        if end < 0:
            end = min(len(self.strings), index + 16_384)
        return self.strings[index:end].decode("utf-8", errors="replace")

    def read_blob(self, index: int) -> bytes:
        if index <= 0 or index >= len(self.blobs):
            return b""
        length, used = self._compressed_uint(self.blobs, index)
        if used == 0 or index + used + length > len(self.blobs):
            return b""
        return self.blobs[index + used:index + used + length]

    @staticmethod
    def _compressed_uint(data: bytes, offset: int) -> tuple[int, int]:
        if offset < 0 or offset >= len(data):
            return 0, 0
        first = data[offset]
        if first & 0x80 == 0:
            return first, 1
        if first & 0xC0 == 0x80 and offset + 2 <= len(data):
            return ((first & 0x3F) << 8) | data[offset + 1], 2
        if first & 0xE0 == 0xC0 and offset + 4 <= len(data):
            return (((first & 0x1F) << 24) | (data[offset + 1] << 16)
                    | (data[offset + 2] << 8) | data[offset + 3]), 4
        return 0, 0

    def _read_compressed(self, data: bytes, offset: int) -> tuple[int, int]:
        return self._compressed_uint(data, offset)

    def decode_coded(self, name: str, value: int) -> tuple[int, int]:
        tag_bits, targets = self.CODED_INDEXES[name]
        tag = value & ((1 << tag_bits) - 1)
        row = value >> tag_bits
        if tag >= len(targets):
            return 0, 0
        return targets[tag], row

    def type_ref_name(self, row: int) -> str:
        if row in self.type_ref_cache:
            return self.type_ref_cache[row]
        name = ""
        rows = self.rows.get(1, [])
        if 1 <= row <= len(rows):
            scope, name_index, namespace_index = rows[row - 1]
            name = self.read_string(name_index)
            namespace = self.read_string(namespace_index)
            name = f"{namespace}.{name}" if namespace else name
        self.type_ref_cache[row] = name
        return name

    def type_def_name(self, row: int) -> str:
        rows = self.rows.get(2, [])
        if 1 <= row <= len(rows):
            _flags, name_index, namespace_index, _extends, _fields, _methods = rows[row - 1]
            name = self.read_string(name_index)
            namespace = self.read_string(namespace_index)
            return f"{namespace}.{name}" if namespace else name
        return ""

    def type_name_from_coded(self, value: int) -> str:
        table, row = self.decode_coded("TypeDefOrRef", value)
        if table == 1:
            return self.type_ref_name(row)
        if table == 2:
            return self.type_def_name(row)
        if table == 27:
            return self._parse_type_spec(row)
        return ""

    def _parse_type_spec(self, row: int) -> str:
        rows = self.rows.get(27, [])
        if not (1 <= row <= len(rows)):
            return ""
        try:
            return self.parse_type(self.read_blob(rows[row - 1][0]))[0]
        except (IndexError, ValueError):
            return ""

    def parse_type(self, data: bytes, offset: int = 0, depth: int = 0) -> tuple[str, int]:
        if depth > 12 or offset >= len(data):
            return "?", offset
        element = data[offset]
        offset += 1
        if element in self.PRIMITIVES:
            return self.PRIMITIVES[element], offset
        if element in (0x11, 0x12):
            coded, used = self._read_compressed(data, offset)
            offset += used
            suffix = "" if element == 0x11 else ""
            return self.type_name_from_coded(coded) + suffix, offset
        if element == 0x0F:
            inner, offset = self.parse_type(data, offset, depth + 1)
            return inner + "*", offset
        if element == 0x10:
            inner, offset = self.parse_type(data, offset, depth + 1)
            return inner + "&", offset
        if element in (0x13, 0x1E):
            number, used = self._read_compressed(data, offset)
            offset += used
            return f"{'!' if element == 0x13 else '!!'}{number}", offset
        if element == 0x14:
            inner, offset = self.parse_type(data, offset, depth + 1)
            rank, used = self._read_compressed(data, offset)
            offset += used
            sizes, used = self._read_compressed(data, offset)
            offset += used
            for _ in range(sizes):
                _size, used = self._read_compressed(data, offset)
                offset += used
            bounds, used = self._read_compressed(data, offset)
            offset += used
            for _ in range(bounds):
                _bound, used = self._read_compressed(data, offset)
                offset += used
            return f"{inner}[{',' * max(0, rank - 1)}]", offset
        if element == 0x15:
            kind = data[offset] if offset < len(data) else 0x12
            offset += 1
            coded, used = self._read_compressed(data, offset)
            offset += used
            base = self.type_name_from_coded(coded)
            count, used = self._read_compressed(data, offset)
            offset += used
            args = []
            for _ in range(count):
                arg, offset = self.parse_type(data, offset, depth + 1)
                args.append(arg)
            return f"{base}<{', '.join(args)}>", offset
        if element == 0x1D:
            inner, offset = self.parse_type(data, offset, depth + 1)
            return inner + "[]", offset
        if element in (0x1F, 0x20):
            _coded, used = self._read_compressed(data, offset)
            offset += used
            return self.parse_type(data, offset, depth + 1)
        if element == 0x45:
            return self.parse_type(data, offset, depth + 1)
        if element == 0x1B:
            return "fnptr", offset
        return f"tipo_0x{element:02X}", offset

    def parse_method_signature(self, blob: bytes) -> dict[str, Any]:
        if not blob:
            return {"return": "?", "parameters": [], "calling_convention": ""}
        offset = 0
        convention = blob[offset]
        offset += 1
        generic_count = 0
        if convention & 0x10:
            generic_count, used = self._read_compressed(blob, offset)
            offset += used
        parameter_count, used = self._read_compressed(blob, offset)
        offset += used
        return_type, offset = self.parse_type(blob, offset)
        parameters = []
        while offset < len(blob) and len(parameters) < max(parameter_count, 256):
            if blob[offset] == 0x41:
                offset += 1
                continue
            parameter, offset = self.parse_type(blob, offset)
            parameters.append(parameter)
        return {
            "calling_convention": ("instance" if convention & 0x20 else "static"),
            "has_this": bool(convention & 0x20),
            "generic_count": generic_count,
            "return": return_type,
            "parameters": parameters,
        }

    def parse_field_signature(self, blob: bytes) -> str:
        if not blob:
            return "?"
        offset = 1 if blob[0] == 0x06 else 0
        return self.parse_type(blob, offset)[0]

    def _parse_assembly(self) -> None:
        module_rows = self.rows.get(0, [])
        if module_rows:
            generation, name, mvid = module_rows[0][:3]
            self.module = {"name": self.read_string(name), "generation": generation,
                           "mvid": str(uuid.UUID(bytes_le=self.guids[(mvid - 1) * 16:(mvid - 1) * 16 + 16]))
                           if mvid and (mvid - 1) * 16 + 16 <= len(self.guids) else ""}
        assembly_rows = self.rows.get(32, [])
        if assembly_rows:
            (hash_algorithm, major, minor, build, revision, flags, public_key,
             name, culture) = assembly_rows[0]
            self.assembly = {
                "name": self.read_string(name), "version": f"{major}.{minor}.{build}.{revision}",
                "culture": self.read_string(culture) or "neutral", "flags": f"0x{flags:08X}",
                "hash_algorithm": f"0x{hash_algorithm:08X}",
                "public_key_size": len(self.read_blob(public_key)),
            }
        for row in self.rows.get(35, [])[:5000]:
            major, minor, build, revision, flags, key, name, culture, hash_value = row
            self.assembly_references.append({
                "name": self.read_string(name), "version": f"{major}.{minor}.{build}.{revision}",
                "culture": self.read_string(culture) or "neutral", "flags": f"0x{flags:08X}",
            })

    def _parse_types_and_methods(self) -> None:
        type_rows = self.rows.get(2, [])
        method_rows = self.rows.get(6, [])
        field_rows = self.rows.get(4, [])
        param_rows = self.rows.get(8, [])
        nested = {row[0]: row[1] for row in self.rows.get(41, [])}
        for index, row in enumerate(type_rows):
            flags, name_index, namespace_index, extends, first_field, first_method = row
            name = self.read_string(name_index)
            namespace = self.read_string(namespace_index)
            next_field = type_rows[index + 1][4] if index + 1 < len(type_rows) else len(field_rows) + 1
            next_method = type_rows[index + 1][5] if index + 1 < len(type_rows) else len(method_rows) + 1
            methods = []
            for method_index in range(first_method, min(next_method, len(method_rows) + 1)):
                method = method_rows[method_index - 1]
                rva, impl_flags, method_flags, method_name_index, signature_index, first_param = method
                signature = self.parse_method_signature(self.read_blob(signature_index))
                next_param = (method_rows[method_index][5] if method_index < len(method_rows)
                              else len(param_rows) + 1)
                params = []
                for param_index in range(first_param, min(next_param, len(param_rows) + 1)):
                    param_flags, sequence, param_name_index = param_rows[param_index - 1]
                    param_name = self.read_string(param_name_index)
                    if sequence == 0:
                        continue
                    signature_parameters = signature.get("parameters", [])
                    param_type = (signature_parameters[sequence - 1]
                                  if 0 < sequence <= len(signature_parameters) else "?")
                    params.append({"name": param_name or f"arg{sequence}", "type": param_type,
                                   "sequence": sequence, "flags": f"0x{param_flags:04X}"})
                methods.append({
                    "name": self.read_string(method_name_index),
                    "return": signature.get("return", "?"),
                    "parameters": params,
                    "signature_parameters": signature.get("parameters", []),
                    "static": not signature.get("has_this", False),
                    "flags": f"0x{method_flags:04X}", "impl_flags": f"0x{impl_flags:04X}",
                    "rva": rva, "row": method_index,
                })
            fields = []
            for field_index in range(first_field, min(next_field, len(field_rows) + 1)):
                field_flags, field_name_index, field_signature = field_rows[field_index - 1]
                fields.append({
                    "name": self.read_string(field_name_index),
                    "type": self.parse_field_signature(self.read_blob(field_signature)),
                    "flags": f"0x{field_flags:04X}",
                })
            type_info = {
                "name": name, "namespace": namespace,
                "full_name": f"{namespace}.{name}" if namespace else name,
                "extends": self.type_name_from_coded(extends) if extends else "",
                "flags": f"0x{flags:08X}",
                "visibility": self._type_visibility(flags),
                "methods": methods, "fields": fields,
                "row": index + 1,
                "nested_in": nested.get(index + 1, 0),
            }
            self.types.append(type_info)
            self.type_by_row[index + 1] = type_info

    @staticmethod
    def _type_visibility(flags: int) -> str:
        masked = flags & 0x7
        return {
            0: "notpublic", 1: "public", 2: "nestedpublic", 3: "nestedprivate",
            4: "nestedfamily", 5: "nestedassembly", 6: "nestedfamandassem",
            7: "nestedfamorassem",
        }.get(masked, "unknown")

    def _custom_attribute_name(self, type_value: int) -> str:
        table, row = self.decode_coded("CustomAttributeType", type_value)
        if table == 6:
            method_rows = self.rows.get(6, [])
            if 1 <= row <= len(method_rows):
                return f"method:{self.read_string(method_rows[row - 1][3])}"
        if table == 10:
            member_rows = self.rows.get(10, [])
            if 1 <= row <= len(member_rows):
                parent, name_index, _sig = member_rows[row - 1]
                parent_table, parent_row = self.decode_coded("MemberRefParent", parent)
                owner = (self.type_ref_name(parent_row) if parent_table == 1 else
                         self.type_def_name(parent_row) if parent_table == 2 else "")
                member_name = self.read_string(name_index)
                if member_name == ".ctor":
                    return owner
                return f"{owner}.{member_name}"
        return ""

    def _read_ser_string(self, blob: bytes, offset: int = 0) -> tuple[str, int]:
        if offset >= len(blob):
            return "", offset
        length, used = self._read_compressed(blob, offset)
        offset += used
        if length == 0xFF:
            return "", offset
        return blob[offset:offset + length].decode("utf-8", errors="replace"), offset + length

    def _parse_custom_attributes(self) -> None:
        for parent, type_value, value_index in self.rows.get(12, []):
            name = self._custom_attribute_name(type_value)
            short = name.rsplit(".", 1)[-1]
            parent_table, _parent_row = self.decode_coded("HasCustomAttribute", parent)
            blob = self.read_blob(value_index)
            if short in {"TargetFrameworkAttribute", "AssemblyTitleAttribute", "AssemblyDescriptionAttribute",
                         "AssemblyCompanyAttribute", "AssemblyProductAttribute", "AssemblyCopyrightAttribute",
                         "AssemblyTrademarkAttribute", "AssemblyCultureAttribute", "AssemblyFileVersionAttribute",
                         "AssemblyInformationalVersionAttribute", "GuidAttribute", "ComVisibleAttribute",
                         "AssemblyConfigurationAttribute"}:
                text = ""
                if len(blob) >= 2:
                    text, _ = self._read_ser_string(blob, 2)
                self.assembly_attributes[short] = text
                if short == "TargetFrameworkAttribute":
                    self.target_framework = text
            elif short == "AssemblyMetadataAttribute":
                if len(blob) >= 2:
                    key, offset = self._read_ser_string(blob, 2)
                    value, _ = self._read_ser_string(blob, offset)
                    self.assembly_attributes[f"metadata:{key}"] = value
        if not self.assembly_attributes.get("AssemblyTitleAttribute"):
            self.assembly_attributes["AssemblyTitleAttribute"] = self.assembly.get("name", "")

    def _parse_pinvoke(self) -> None:
        module_refs = self.rows.get(26, [])
        for mapping_flags, member_forwarded, import_name, import_scope in self.rows.get(28, []):
            table, row = self.decode_coded("MemberForwarded", member_forwarded)
            if table != 6:
                continue
            dll = ""
            if 1 <= import_scope <= len(module_refs):
                dll = self.read_string(module_refs[import_scope - 1][0])
            self.pinvoke_map[row] = {"dll": dll, "import": self.read_string(import_name),
                                     "flags": f"0x{mapping_flags:04X}"}

    def _parse_resources(self) -> None:
        clr = self.pe.clr
        if not clr.get("resources_rva"):
            return
        base = clr["resources_rva"]
        for offset, flags, name_index, implementation in self.rows.get(40, []):
            if implementation:
                continue
            name = self.read_string(name_index)
            header = self.pe.read_rva(base + offset, 4)
            if len(header) < 4:
                continue
            size = _u32(header, 0)
            if size > 64 * 1024 * 1024:
                continue
            data = self.pe.read_rva(base + offset + 4, size)
            if len(data) != size:
                continue
            self.resources.append({
                "name": name, "size": size, "flags": f"0x{flags:08X}",
                "sha256": hashlib.sha256(data).hexdigest(),
                "offset": offset, "data": data,
            })

    def _parse_entry_point(self) -> None:
        try:
            token = int(str(self.pe.clr.get("entry_point_token", "0")), 16)
        except ValueError:
            return
        table = token >> 24
        row = token & 0xFFFFFF
        if table == 6:
            method_rows = self.rows.get(6, [])
            if 1 <= row <= len(method_rows):
                self.entry_point = self.read_string(method_rows[row - 1][3])

    def ui_frameworks(self) -> list[str]:
        references = {item["name"].split(",")[0] for item in self.assembly_references}
        found = []
        for prefix, label in UI_FRAMEWORK_REFS.items():
            if any(name == prefix or name.startswith(prefix + ".") for name in references):
                found.append(label)
        return found

    def to_dict(self, *, include_resources: bool = False) -> dict[str, Any]:
        types = []
        for type_info in self.types[:50_000]:
            methods = []
            for method in type_info["methods"][:5000]:
                pinvoke = self.pinvoke_map.get(method["row"])
                methods.append({
                    "name": method["name"], "return": method["return"],
                    "parameters": method["parameters"], "static": method["static"],
                    "flags": method["flags"], "rva": method["rva"],
                    "pinvoke": pinvoke,
                })
            types.append({
                "full_name": type_info["full_name"], "extends": type_info["extends"],
                "visibility": type_info["visibility"], "flags": type_info["flags"],
                "methods": methods,
                "fields": type_info["fields"][:5000],
                "nested_in": type_info["nested_in"],
            })
        resources = [{key: value for key, value in item.items() if key != "data"}
                     for item in self.resources] if include_resources else len(self.resources)
        return {
            "parsed": self.parsed, "error": self.error,
            "metadata_version": getattr(self, "metadata_version", ""),
            "assembly": self.assembly, "module": self.module,
            "assembly_references": self.assembly_references,
            "assembly_attributes": self.assembly_attributes,
            "target_framework": self.target_framework,
            "ui_frameworks": self.ui_frameworks(),
            "entry_point": self.entry_point,
            "type_count": len(self.types),
            "method_count": sum(len(item["methods"]) for item in self.types),
            "types": types,
            "resources": resources,
            "pinvoke_count": len(self.pinvoke_map),
        }

def _read_limited(path: Path, limit: int = 256 * 1024 * 1024) -> bytes:
    size = path.stat().st_size
    with path.open("rb") as handle:
        if size <= limit:
            return handle.read()
        head = handle.read(limit // 2)
        handle.seek(max(0, size - limit // 2))
        return head + handle.read(limit // 2)


def _find_all(data: bytes, needle: bytes, limit: int = 64) -> list[int]:
    positions = []
    cursor = 0
    while len(positions) < limit:
        found = data.find(needle, cursor)
        if found < 0:
            break
        positions.append(found)
        cursor = found + 1
    return positions


def _read_go_string(pe: PEImage, data: bytes, va: int) -> str:
    if not va:
        return ""
    rva = va - pe.image_base if va >= pe.image_base else va
    offset = pe.rva_to_offset(rva) if pe else None
    if offset is None:
        if 0 <= rva < len(data):
            offset = rva
        else:
            return ""
    width = 8 if pe and pe.is_64 else 4
    header = data[offset:offset + width] if offset + width <= len(data) else b""
    if len(header) < width:
        return ""
    length = int.from_bytes(header, "little")
    if length <= 0 or length > 4 * 1024 * 1024:
        return ""
    payload = data[offset + width:offset + width + length]
    if len(payload) != length:
        return ""
    return payload.decode("utf-8", errors="replace")


def parse_go_buildinfo(pe: PEImage, path: Path, data: bytes) -> dict[str, Any]:
    magic = b"\xff Go buildinf:"
    positions = _find_all(data, magic, 8)
    result: dict[str, Any] = {"found": bool(positions), "build_info": {}, "module": {},
                              "dependencies": [], "build_settings": {}, "format": ""}
    if not positions:
        return result
    position = positions[-1]
    if position + 18 > len(data):
        return result
    pointer_size = data[position + 14]
    flags = data[position + 15]
    if pointer_size not in (4, 8):
        pointer_size = 8 if pe.is_64 else 4
    module_text = ""
    dependencies_text = ""
    if flags & 2:
        result["format"] = "Go 1.18+"
        first = int.from_bytes(data[position + 16:position + 16 + pointer_size], "little")
        second = int.from_bytes(data[position + 16 + pointer_size:position + 16 + 2 * pointer_size], "little")
        module_text = _read_go_string(pe, data, first)
        dependencies_text = _read_go_string(pe, data, second)
    else:
        result["format"] = "Go 1.12–1.17"
        cursor = position + 32
        length, used = _decode_uvarint(data, cursor)
        if used and length < 4 * 1024 * 1024:
            module_text = data[cursor + used:cursor + used + length].decode("utf-8", errors="replace")
            cursor += used + length
            length, used = _decode_uvarint(data, cursor)
            if used and length < 8 * 1024 * 1024:
                dependencies_text = data[cursor + used:cursor + used + length].decode("utf-8", errors="replace")
    def consume(text: str) -> None:
        for line in text.splitlines():
            fields = line.split("\t")
            if not fields:
                continue
            if fields[0] == "path" and len(fields) >= 2:
                result["module"] = {"path": fields[1]}
                result["build_info"]["path"] = fields[1]
            elif fields[0] == "mod" and len(fields) >= 3:
                result["module"] = {"path": fields[1], "version": fields[2],
                                    "sum": fields[3] if len(fields) > 3 else ""}
            elif fields[0] == "dep" and len(fields) >= 3:
                result["dependencies"].append({
                    "path": fields[1], "version": fields[2],
                    "sum": fields[3] if len(fields) > 3 else "",
                })
            elif fields[0] == "build" and len(fields) >= 2:
                key, _, value = fields[1].partition("=")
                result["build_settings"][key] = value or "true"
    consume(module_text)
    consume(dependencies_text)
    result["module_text_size"] = len(module_text)
    return result


def _decode_uvarint(data: bytes, offset: int) -> tuple[int, int]:
    value = 0
    shift = 0
    cursor = offset
    while cursor < len(data) and cursor - offset < 10:
        byte = data[cursor]
        cursor += 1
        value |= (byte & 0x7F) << shift
        if byte & 0x80 == 0:
            return value, cursor - offset
        shift += 7
    return 0, 0


def parse_go_pclntab(pe: PEImage, data: bytes, path: Path) -> dict[str, Any]:
    result: dict[str, Any] = {"functions": [], "packages": {}, "function_count": 0,
                              "version": "", "source_files": [], "method": ""}
    candidates: list[bytes] = []
    for section in pe.sections:
        if section.name in {".gopclntab", ".data", ".rdata"} and section.raw_size:
            blob = pe.read(section.raw_offset, min(section.raw_size, 128 * 1024 * 1024))
            if len(blob) >= 16:
                candidates.append(blob)
    if not candidates:
        positions = _find_all(data, b"\xf1\xff\xff\xff", 4) + _find_all(data, b"\xf0\xff\xff\xff", 4)
        for position in positions[:8]:
            candidates.append(data[position:position + 32 * 1024 * 1024])
    for blob in candidates:
        if len(blob) < 32:
            continue
        magic = _u32(blob, 0)
        if magic not in {0xFFFFFFF1, 0xFFFFFFF0, 0xFFFFFFFA, 0xFFFFFFFB}:
            continue
        pointer_size = blob[7]
        if pointer_size not in (4, 8):
            continue
        def read_ptr(offset: int) -> int:
            return int.from_bytes(blob[offset:offset + pointer_size], "little")
        try:
            if magic in {0xFFFFFFF1, 0xFFFFFFF0}:
                nfunc = read_ptr(8)
                nfiles = read_ptr(8 + pointer_size)
                text_start = read_ptr(8 + 2 * pointer_size)
                funcname_offset = read_ptr(8 + 3 * pointer_size)
                pcln_offset = read_ptr(8 + 7 * pointer_size)
                entry_size = 8
                result["method"] = "pclntab Go 1.18+"
            elif magic == 0xFFFFFFFA:
                nfunc = read_ptr(8)
                nfiles = read_ptr(8 + pointer_size)
                text_start = 0
                funcname_offset = read_ptr(8 + 2 * pointer_size)
                pcln_offset = read_ptr(8 + 6 * pointer_size)
                entry_size = pointer_size * 2
                result["method"] = "pclntab Go 1.16"
            else:
                continue
            if nfunc <= 0 or nfunc > 1_000_000 or pcln_offset <= 0 or pcln_offset + nfunc * entry_size > len(blob):
                continue
            if funcname_offset <= 0 or funcname_offset > len(blob):
                continue
            functions = []
            packages: dict[str, int] = {}
            for index in range(min(nfunc, 300_000)):
                entry = pcln_offset + index * entry_size
                if index == nfunc - 1:
                    continue
                if entry_size == 8:
                    func_offset = _u32(blob, entry + 4)
                    name_offset_position = pcln_offset + func_offset + 4
                else:
                    func_offset = read_ptr(entry + pointer_size)
                    name_offset_position = pcln_offset + func_offset + pointer_size
                if name_offset_position + 4 > len(blob):
                    continue
                name_offset = int.from_bytes(blob[name_offset_position:name_offset_position + 4],
                                             "little", signed=True)
                name_position = funcname_offset + name_offset
                if name_position < 0 or name_position >= len(blob):
                    continue
                name = _safe_cstr(blob, name_position, 2048)
                if not name or len(name) > 512 or any(ord(char) < 32 for char in name):
                    continue
                functions.append(name)
                package = name.split("/")[-1].split(".")[0] if "." in name else name
                packages[package] = packages.get(package, 0) + 1
            if functions:
                functions = list(dict.fromkeys(functions))
                result["functions"] = functions
                result["function_count"] = len(functions)
                result["packages"] = dict(sorted(packages.items(), key=lambda item: -item[1])[:500])
                result["text_start"] = f"0x{text_start:X}" if text_start else ""
                result["file_count"] = nfiles
                result["go_version"] = ""
                mobj = None
                for candidate in functions:
                    match = re.match(r"^(?:main\.)?(?:init|main)$", candidate)
                    if match:
                        mobj = candidate
                        break
                break
        except (IndexError, ValueError, struct.error):
            continue
    if not result["functions"]:
        pattern = re.compile(
            r"\b(?:main|runtime|syscall|os|fmt|net/http|internal/[a-z0-9_/]+|"
            r"github\.com/[A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-]+|golang\.org/x/[A-Za-z0-9_.\-]+)"
            r"\.[A-Za-z_][A-Za-z0-9_]*(?:\.\(?[A-Za-z0-9_*]+\)?\.[A-Za-z_][A-Za-z0-9_]*)?"
        )
        names = sorted({match.group(0) for match in pattern.finditer(data.decode("latin-1", errors="ignore"))})
        result["functions"] = names[:20_000]
        result["function_count"] = len(names)
        result["method"] = "padrões de string"
    if result.get("functions"):
        result["go_version"] = _find_go_version(data)
    return result


def _find_go_version(data: bytes) -> str:
    text = data.decode("latin-1", errors="ignore")
    matches = re.findall(r"\bgo1\.\d+(?:\.\d+)?\b", text)
    if not matches:
        return ""
    from collections import Counter
    return Counter(matches).most_common(1)[0][0]


def analyze_rust(data: bytes, strings: list[dict[str, Any]]) -> dict[str, Any]:
    text = data.decode("latin-1", errors="ignore")
    result: dict[str, Any] = {"detected": False, "rustc_version": "", "crates": [],
                              "source_paths": [], "evidence": []}
    markers = [marker for marker in ("rust_eh_personality", "rust_begin_unwind", "panic_unwind",
                                     "core::fmt", "alloc::", "std::panicking", "rustc_demangle")
               if marker in text]
    if markers:
        result["detected"] = True
        result["evidence"] = markers[:8]
    version = re.search(r"rustc(?:\s+version)?\s+(\d+\.\d+\.\d+)", text, re.IGNORECASE)
    if version:
        result["rustc_version"] = version.group(1)
        result["detected"] = True
    commit = re.search(r"/rustc/([0-9a-f]{16,40})/", text)
    if commit:
        result["rustc_commit"] = commit.group(1)
        result["detected"] = True
    crates: dict[str, str] = {}
    for match in re.finditer(r"(?:cargo/registry/src/[^/\s\"']+|/rustc/[0-9a-f]+/library)/"
                             r"([A-Za-z0-9_.\-]+?)-(\d+\.\d+\.\d+[^/\s\"'\\]*)", text):
        crates.setdefault(match.group(1), match.group(2))
    result["crates"] = [{"name": name, "version": version}
                        for name, version in sorted(crates.items())[:400]]
    source_paths = []
    for item in strings:
        if _SOURCE_EXT_RE.search(item["text"]) and ".rs" in item["text"].lower():
            source_paths.append(item["text"])
    result["source_paths"] = list(dict.fromkeys(source_paths))[:200]
    return result


def analyze_python(data: bytes, pe: Optional[PEImage], strings: list[dict[str, Any]]) -> dict[str, Any]:
    text = data.decode("latin-1", errors="ignore")
    result: dict[str, Any] = {"detected": False, "flavor": "", "python_version": "",
                              "evidence": [], "pyc_count": 0, "pyc_versions": []}
    imports = []
    if pe:
        for library in pe.imports:
            if re.search(r"python\d{2,3}\.dll", library.library, re.IGNORECASE):
                imports.append(library.library)
                result["python_version"] = re.search(r"python(\d)(\d+)", library.library).group(0)[6:] \
                    if re.search(r"python(\d)(\d+)", library.library) else ""
    markers = {
        "PyInstaller": ("pyinstaller", "pyi-", "pyimod", "pyiboot", "pyi_rth_", "mei\x0c\x0b\n\x0b\x0e".encode("latin-1").decode("latin-1")),
        "py2exe": ("py2exe", "pythonscript", "_memimporter", "zipextimporter"),
        "cx_Freeze": ("cx_freeze", "cx-freeze", "library.zip", "base_library.zip"),
        "Nuitka": ("nuitka", "__nuitka__", "nuitka_onefile"),
        "PyOxidizer": ("pyoxidizer", "oxidized_importer", "python-resource"),
        "PyArmor": ("pyarmor", "pyarmor_runtime", "_pytransform"),
    }
    folded = text.lower()
    for flavor, signatures in markers.items():
        hits = [signature for signature in signatures if signature and signature.lower() in folded]
        if hits:
            result["detected"] = True
            result["flavor"] = flavor
            result["evidence"] = hits[:8]
            break
    if imports:
        result["detected"] = True
        result["evidence"] = list(dict.fromkeys(result["evidence"] + imports))
        if not result["flavor"]:
            result["flavor"] = "Python embutido"
    version = re.search(r"\b3\.(?:6|7|8|9|1[0-9])(?:\.\d+)?\b", text)
    if version and not result["python_version"]:
        result["python_version"] = version.group(0)
    magic_map = {
        b"\x42\x0d\r\n": "3.7", b"\x48\x0d\r\n": "3.8", b"\x5c\x0d\r\n": "3.9",
        b"\x66\x0d\r\n": "3.10", b"\xa7\x0d\r\n": "3.11", b"\xcb\x0d\r\n": "3.12",
        b"\xf3\x0d\r\n": "3.13", b"\x00\x0e\r\n": "3.14",
    }
    versions = []
    count = 0
    for magic, label in magic_map.items():
        hits = _find_all(data, magic, 1000)
        if hits:
            count += len(hits)
            versions.append(label)
    result["pyc_count"] = count
    result["pyc_versions"] = versions
    return result


def analyze_delphi(data: bytes, pe: Optional[PEImage], strings: list[dict[str, Any]]) -> dict[str, Any]:
    text = data.decode("latin-1", errors="ignore")
    folded = text.lower()
    result: dict[str, Any] = {"detected": False, "version": "", "forms": [], "evidence": []}
    specific = [marker for marker in ("embarcadero", "delphi", "object pascal", "system.sysutils",
                                      "system.classes", "tapplication", "vcl.")
                if marker in folded]
    weak = [marker for marker in ("tform",) if marker in folded]
    bpl = re.findall(r"\brtl(\d{2,3})\.bpl\b", folded)
    markers = specific + weak
    if bpl or specific or (weak and "borland" in folded):
        result["detected"] = True
        result["evidence"] = markers[:8] + ([f"rtl{build}.bpl" for build in bpl[:4]])
    version = re.search(r"(?:embarcadero\s+)?delphi\s+(\d+(?:\.\d+)?)", text, re.IGNORECASE)
    if version:
        result["version"] = version.group(1)
    if pe:
        for resource in pe.resources:
            name = str(resource.get("name", ""))
            if name.upper().startswith("TFORM") or name.upper().startswith("TFRA"):
                result["forms"].append(name)
    return result


def analyze_dotnet(pe: PEImage) -> tuple[dict[str, Any], Optional[CLRMetadata]]:
    if not pe.clr:
        return {"detected": False}, None
    metadata = CLRMetadata(pe)
    result = metadata.to_dict()
    result["detected"] = True
    result["metadata_parsed"] = metadata.parsed
    result["metadata_error"] = metadata.error
    result["obfuscation_signals"] = dotnet_obfuscation_signals(metadata)
    return result, metadata


def dotnet_obfuscation_signals(metadata: CLRMetadata) -> list[str]:
    signals = []
    suspicious = 0
    for type_info in metadata.types[:5000]:
        name = type_info["name"]
        if not name or any(ord(char) < 32 for char in name) or len(name) <= 2:
            suspicious += 1
        if name.startswith("<") and ">" in name and not name.startswith("<Module>") and not name.startswith("<PrivateImplementationDetails>"):
            suspicious += 1
    if suspicious > max(8, len(metadata.types) // 10):
        signals.append(f"{suspicious} tipos com nomes curtos/gerados")
    if metadata.assembly_attributes.get("AssemblyProductAttribute") in {"", "MyApplication"}:
        signals.append("atributos de assembly genéricos")
    known_obfuscators = ("ConfuserEx", "Eazfuscator", ".NET Reactor", "Babel",
                         "Agile.NET", "SmartAssembly", "Dotfuscator")
    detected_names = sorted({
        marker
        for type_info in metadata.types
        for marker in known_obfuscators
        if marker.casefold() in str(type_info.get("name", "")).casefold()
    })
    if detected_names:
        signals.extend(f"marcador de ofuscador no nome de tipo: {name}" for name in detected_names)
    return signals


def analyze_electron(path: Path, data: bytes) -> dict[str, Any]:
    text = data.decode("latin-1", errors="ignore")
    result: dict[str, Any] = {"detected": False, "asar_paths": [], "manifest": {},
                              "source_maps": 0, "javascript_files": 0}
    if "chrome_elf.dll" in text.lower() or "app.asar" in text.lower() or "electron" in text.lower():
        result["detected"] = True
    for candidate in (path.parent / "resources" / "app.asar", path.parent / "app.asar",
                      path.parent / "resources" / "app", path.with_suffix(".asar")):
        if candidate.exists():
            result["asar_paths"].append(str(candidate))
    for candidate in result["asar_paths"]:
        try:
            if Path(candidate).suffix.lower() == ".asar" and Path(candidate).is_file():
                listing = list_asar(Path(candidate))
                result["manifest"] = listing.get("manifest", {})
                result["javascript_files"] = listing.get("javascript_files", 0)
                result["source_maps"] = listing.get("source_maps", 0)
                break
        except (OSError, ValueError):
            continue
    return result


def list_asar(path: Path) -> dict[str, Any]:
    with path.open("rb") as handle:
        prefix = handle.read(16)
        if len(prefix) < 16:
            raise ValueError("Cabeçalho ASAR truncado.")
        pickle_size = _u32(prefix, 4)
        json_size = _u32(prefix, 12)
        if pickle_size < 8 or pickle_size > 64 * 1024 * 1024 or json_size <= 0 or json_size > pickle_size - 8:
            raise ValueError("Cabeçalho ASAR inválido.")
        header = json.loads(handle.read(json_size).decode("utf-8"))
    files: list[str] = []
    def walk(node: dict, prefix: str = "") -> None:
        for name, entry in node.items():
            if not isinstance(entry, dict):
                continue
            relative = f"{prefix}/{name}" if prefix else name
            if isinstance(entry.get("files"), dict):
                walk(entry["files"], relative)
            else:
                files.append(relative)
    walk(header.get("files", {}))
    manifest = {}
    for name in ("package.json", "app/package.json"):
        if name in files:
            manifest = {"entry": next((item for item in files if item.endswith("main.js") or item.endswith("index.js")), ""),
                        "file_count": len(files)}
            break
    return {"files": files, "manifest": manifest, "javascript_files": sum(1 for item in files if item.endswith((".js", ".mjs", ".cjs", ".ts"))),
            "source_maps": sum(1 for item in files if item.endswith(".map"))}


def analyze_java(path: Path, data: bytes) -> dict[str, Any]:
    result: dict[str, Any] = {"detected": False, "container": "", "classes": 0, "dex": 0,
                              "main_class": "", "class_version": "", "manifest": {}}
    if data[:4] == b"PK\x03\x04":
        try:
            with zipfile.ZipFile(path) as archive:
                names = archive.namelist()
                class_names = [name for name in names if name.endswith(".class")]
                dex_names = [name for name in names if name.endswith(".dex")]
                result["classes"] = len(class_names)
                result["dex"] = len(dex_names)
                if class_names or dex_names:
                    result["detected"] = True
                    result["container"] = "JAR/APK/AAB" if class_names or dex_names else ""
                if "META-INF/MANIFEST.MF" in names:
                    manifest_text = archive.read("META-INF/MANIFEST.MF").decode("utf-8", errors="replace")
                    manifest = {}
                    for line in manifest_text.splitlines():
                        if ":" in line and not line.startswith(" "):
                            key, _, value = line.partition(":")
                            manifest[key.strip()] = value.strip()
                    result["manifest"] = manifest
                    result["main_class"] = manifest.get("Main-Class", "")
                if class_names:
                    try:
                        sample = archive.read(class_names[0])[:8]
                        if len(sample) >= 8 and sample[:4] == b"\xca\xfe\xba\xbe":
                            result["class_version"] = str(int.from_bytes(sample[6:8], "big") - 44 + 1)
                    except (KeyError, OSError, zipfile.BadZipFile):
                        pass
        except (zipfile.BadZipFile, OSError, ValueError):
            pass
    if data[:4] == b"dex\n" or b"dex\n035" in data[:4096]:
        result["detected"] = True
        result["container"] = result["container"] or "DEX"
        result["dex"] += len(_find_all(data, b"dex\n", 16))
    return result


def analyze_godot(path: Path, data: bytes) -> dict[str, Any]:
    result: dict[str, Any] = {"detected": False, "pck_ranges": [], "files": 0,
                              "source_files": [], "godot_version": ""}
    magic = b"GDPC"
    positions = _find_all(data, magic, 16)
    for position in positions:
        parsed = parse_pck(path, position)
        if parsed:
            result["detected"] = True
            result["pck_ranges"].append(parsed)
            result["files"] += parsed.get("file_count", 0)
            result["source_files"].extend(parsed.get("source_files", [])[:2000])
    version = re.search(r"Godot Engine v?(\d+\.\d+(?:\.\d+)?[^\s]*)", data.decode("latin-1", errors="ignore"))
    if version:
        result["godot_version"] = version.group(1)
        result["detected"] = True
    return result


def parse_pck(path: Path, position: int) -> Optional[dict[str, Any]]:
    try:
        size = path.stat().st_size
        with path.open("rb") as handle:
            handle.seek(position)
            header = handle.read(32)
            if len(header) < 20 or header[:4] != b"GDPC":
                return None
            pack_version = _u32(header, 4)
            major, minor, patch, flags = struct.unpack_from("<IIII", header, 8)
            file_base = _u64(header, 24)
            count = _u32(header, 32) if len(header) >= 36 else 0
            handle.seek(position + 32)
            raw = handle.read(4)
            if len(raw) < 4:
                return None
            count = _u32(raw, 0)
            if count > 200_000:
                return None
            entries = []
            for _ in range(count):
                length_raw = handle.read(4)
                if len(length_raw) < 4:
                    break
                length = min(_u32(length_raw, 0), 4096)
                name = handle.read(length).decode("utf-8", errors="replace").rstrip("\0")
                fixed = handle.read(8 + 8 + 16 + 4)
                if len(fixed) < 36:
                    break
                offset = _u64(fixed, 0)
                entry_size = _u64(fixed, 8)
                entries.append({"path": name, "offset": offset, "size": entry_size})
            return {
                "kind": "PCK", "position": position, "pack_version": pack_version,
                "engine_version": f"{major}.{minor}.{patch}", "flags": flags,
                "file_base": file_base, "file_count": len(entries),
                "entries": entries[:50_000],
                "source_files": [entry["path"] for entry in entries
                                 if _SOURCE_EXT_RE.search(entry["path"]) or
                                 entry["path"].lower().endswith((".tscn", ".tres", ".gd", ".gdc", ".cs", ".json", ".cfg"))][:5000],
            }
    except (OSError, ValueError, struct.error):
        return None


def analyze_autoit(data: bytes) -> dict[str, Any]:
    text = data.decode("latin-1", errors="ignore")
    result: dict[str, Any] = {"detected": False, "version": "", "token": ""}
    for marker in (b"AU3!EA06", b"AU3!EA05", b"AU3!EA03"):
        position = data.find(marker)
        if position >= 0:
            result["detected"] = True
            result["token"] = marker.decode("ascii", errors="replace")
            result["version"] = {"AU3!EA06": "AutoIt 3.26+", "AU3!EA05": "AutoIt 3.x",
                                 "AU3!EA03": "AutoIt 3.x"}.get(result["token"], "")
            break
    if not result["detected"] and ("autohotkey" in text.lower() or "ahk" in text.lower()):
        result["detected"] = "AutoHotkey (heurístico)"
    return result


def analyze_unity(path: Path, data: bytes) -> dict[str, Any]:
    text = data.decode("latin-1", errors="ignore")
    result: dict[str, Any] = {"detected": False, "unity_version": "", "il2cpp": False,
                              "sidecars": [], "metadata": {}}
    sidecars = []
    for name in ("UnityPlayer.dll", "GameAssembly.dll", "global-metadata.dat",
                 "UnityCrashHandler64.exe", "UnityCrashHandler32.exe"):
        candidate = path.parent / name
        if candidate.exists():
            sidecars.append(str(candidate))
    markers = [marker for marker in ("unityplayer", "gameassembly.dll", "il2cpp",
                                     "global-metadata.dat", "unity engine", "mono-2.0")
               if marker in text.lower()]
    if markers or sidecars:
        result["detected"] = True
        result["il2cpp"] = any("gameassembly.dll" in marker.lower() or "il2cpp" in marker.lower()
                               for marker in markers) or any("GameAssembly.dll" in item for item in sidecars)
    version = re.search(r"(20\d\d\.\d+\.\d+[abfp]\d+)", text)
    if version:
        result["unity_version"] = version.group(1)
    metadata_path = path.parent / "global-metadata.dat"
    if metadata_path.is_file():
        try:
            with metadata_path.open("rb") as handle:
                header = handle.read(32)
            if len(header) >= 8:
                result["metadata"] = {
                    "path": str(metadata_path), "size": metadata_path.stat().st_size,
                    "magic": f"0x{_u32(header, 0):08X}", "version": _u32(header, 4),
                }
        except OSError:
            pass
    result["sidecars"] = sidecars
    return result


def analyze_unreal(path: Path, data: bytes) -> dict[str, Any]:
    text = data.decode("latin-1", errors="ignore")
    result: dict[str, Any] = {"detected": False, "engine_version": "", "project_hints": [],
                              "pak": [], "markers": []}
    markers = [marker for marker in ("++ue4+release", "++ue5+release", "unrealengine",
                                     "unrealpak", "/game/", "engine/content") if marker in text.lower()]
    version = re.search(r"\+\+UE([45])\+Release-([\d.]+)", text)
    if version:
        result["engine_version"] = f"UE{version.group(1)} {version.group(2)}"
    projects = re.findall(r"/Game/([A-Za-z0-9_]+)/", text)
    if projects:
        result["project_hints"] = list(dict.fromkeys(projects))[:40]
    if markers:
        result["detected"] = True
        result["markers"] = markers[:8]
    for candidate in (path.parent / "Content" / "Paks", path.parent / "Paks"):
        if candidate.is_dir():
            for pak in sorted(candidate.glob("*.pak"))[:20]:
                result["pak"].append(str(pak))
    overlay = data.find(b"\xE1\x12\x6F\x5A")
    if overlay >= 0:
        result["detected"] = True
        result["pak"].append(f"assinatura PAK embutida em 0x{overlay:X}")
    return result


def analyze_native(pe: PEImage, data: bytes, strings: list[dict[str, Any]]) -> dict[str, Any]:
    imports = [library.library for library in pe.imports]
    folded = " ".join(imports).lower()
    result: dict[str, Any] = {"compiler": "", "crt": "", "gui": [], "evidence": []}
    if re.search(r"msvcp\d+|vcruntime\d+|msvcr\d+|ucrtbase|msvcrt", folded):
        crt = re.search(r"(msvcp|vcruntime|msvcr|ucrtbase|msvcrt)\w*", folded)
        result["crt"] = crt.group(0) if crt else ""
        result["compiler"] = "MSVC"
    if re.search(r"libstdc\+\+|libgcc_s|libwinpthread|mingw", folded):
        result["compiler"] = "MinGW-w64 / GCC"
        result["crt"] = "libstdc++"
    if re.search(r"clang|libc\+\+", folded):
        result["compiler"] = "Clang"
    if pe.linker_major:
        result["linker"] = f"{pe.linker_major}.{pe.linker_minor}"
        if result["compiler"] == "MSVC":
            minor = pe.linker_minor
            if pe.linker_major == 14 and minor >= 30:
                result["visual_studio"] = "Visual Studio 2022"
            elif pe.linker_major == 14 and 20 <= minor < 30:
                result["visual_studio"] = "Visual Studio 2019"
            elif pe.linker_major == 14 and 10 <= minor < 20:
                result["visual_studio"] = "Visual Studio 2017"
            elif pe.linker_major == 14:
                result["visual_studio"] = "Visual Studio 2015"
            elif pe.linker_major == 12:
                result["visual_studio"] = "Visual Studio 2013"
            elif pe.linker_major == 11:
                result["visual_studio"] = "Visual Studio 2012"
            elif pe.linker_major == 10:
                result["visual_studio"] = "Visual Studio 2010"
            elif pe.linker_major == 9:
                result["visual_studio"] = "Visual Studio 2008"
    gui = []
    for library in imports:
        lower = library.lower()
        if lower.startswith(("qt5", "qt6")):
            gui.append("Qt")
        elif lower.startswith("mfc"):
            gui.append("MFC")
        elif "sdl" in lower:
            gui.append("SDL")
        elif "glfw" in lower:
            gui.append("GLFW")
        elif "cef" in lower or "chrome_elf" in lower:
            gui.append("Chromium/CEF")
    result["gui"] = sorted(set(gui))
    if "libgcc_s_seh-1.dll" in folded or "libstdc++-6.dll" in folded:
        result["evidence"].append("DLLs runtime MinGW")
    return result

PDB_PROBE_SCRIPT = r'''
import ctypes
import json
import sys
from ctypes import wintypes

class SYMBOL_INFOW(ctypes.Structure):
    _fields_ = [
        ("SizeOfStruct", wintypes.ULONG), ("TypeIndex", wintypes.ULONG),
        ("Reserved", ctypes.c_ulonglong * 2), ("Index", wintypes.ULONG),
        ("Size", wintypes.ULONG), ("ModBase", ctypes.c_ulonglong),
        ("Flags", wintypes.ULONG), ("Value", ctypes.c_ulonglong),
        ("Address", ctypes.c_ulonglong), ("Register", wintypes.ULONG),
        ("Scope", wintypes.ULONG), ("Tag", wintypes.ULONG),
        ("NameLen", wintypes.ULONG), ("MaxNameLen", wintypes.ULONG),
        ("Name", wintypes.WCHAR * 1),
    ]

class SOURCEFILEW(ctypes.Structure):
    _fields_ = [("SizeOfStruct", wintypes.ULONG), ("SourceFile", wintypes.WCHAR * 1)]

def main(path):
    result = {"ok": False, "error": "", "symbols": [], "source_files": [],
              "module": {}, "symbol_count": 0, "source_count": 0}
    try:
        dbghelp = ctypes.WinDLL("dbghelp", use_last_error=True)
        process = ctypes.windll.kernel32.GetCurrentProcess()
        dbghelp.SymSetOptions(0x00000002 | 0x00000004 | 0x00000010 | 0x00080000)
        search_path = str(__import__("pathlib").Path(path).resolve().parent)
        dbghelp.SymSetSearchPathW(process, ctypes.c_wchar_p(search_path))
        if not dbghelp.SymInitializeW(process, ctypes.c_wchar_p(search_path), False):
            result["error"] = "SymInitializeW falhou: %d" % ctypes.get_last_error()
            print(json.dumps(result))
            return
        try:
            base = dbghelp.SymLoadModuleExW(
                process, None, ctypes.c_wchar_p(path), None, 0, 0, None, 0)
            if not base:
                result["error"] = "SymLoadModuleExW falhou: %d" % ctypes.get_last_error()
                print(json.dumps(result))
                return
            result["base"] = "0x%X" % base
            symbols = result["symbols"]
            def symbol_callback(sym, size, context):
                try:
                    name = ctypes.wstring_at(sym.contents.Name)
                    if name:
                        symbols.append({
                            "name": name,
                            "address": "0x%X" % sym.contents.Address,
                            "size": int(sym.contents.Size),
                            "tag": int(sym.contents.Tag),
                            "type": int(sym.contents.TypeIndex),
                        })
                except (ValueError, OSError):
                    pass
                return True if len(symbols) < 60000 else False
            callback_type = ctypes.WINFUNCTYPE(wintypes.BOOL, ctypes.POINTER(SYMBOL_INFOW), wintypes.ULONG, ctypes.c_void_p)
            callback = callback_type(symbol_callback)
            dbghelp.SymEnumSymbolsW(process, base, None, callback, None)
            result["symbol_count"] = len(symbols)
            source_files = result["source_files"]
            try:
                source_type = ctypes.WINFUNCTYPE(wintypes.BOOL, ctypes.POINTER(SOURCEFILEW), ctypes.c_void_p)
                def source_callback(source, context):
                    try:
                        name = ctypes.wstring_at(source.contents.SourceFile)
                        if name and name not in source_files:
                            source_files.append(name)
                    except (ValueError, OSError):
                        pass
                    return True if len(source_files) < 20000 else False
                source_cb = source_type(source_callback)
                dbghelp.SymEnumSourceFilesW(process, base, None, source_cb, None)
            except (AttributeError, OSError, ValueError):
                pass
            result["source_count"] = len(source_files)
            result["ok"] = True
        finally:
            dbghelp.SymCleanup(process)
    except Exception as error:
        result["error"] = "%s: %s" % (type(error).__name__, error)
    print(json.dumps(result, ensure_ascii=False))

if __name__ == "__main__":
    main(sys.argv[1])
'''


def probe_pdb(path: Path) -> dict[str, Any]:
    """Consulta símbolos via dbghelp em subprocesso; executa inline quando o app está congelado."""
    if os.name != "nt":
        return {"ok": False, "error": "dbghelp disponível apenas no Windows.", "symbols": [], "source_files": []}
    text = ""
    stderr = ""
    if getattr(sys, "frozen", False):
        import contextlib
        buffer = io.StringIO()
        previous_argv = sys.argv
        try:
            sys.argv = [str(path), str(path)]
            with contextlib.redirect_stdout(buffer):
                exec(compile(PDB_PROBE_SCRIPT, "<pdb_probe>", "exec"), {"__name__": "__main__"})
            text = buffer.getvalue().strip()
        except (OSError, ValueError, RuntimeError) as exc:
            return {"ok": False, "error": str(exc), "symbols": [], "source_files": []}
        finally:
            sys.argv = previous_argv
    else:
        try:
            completed = subprocess.run(
                [sys.executable, "-c", PDB_PROBE_SCRIPT, str(path)],
                capture_output=True, text=True, encoding="utf-8", errors="replace",
                timeout=120, check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            return {"ok": False, "error": str(exc), "symbols": [], "source_files": []}
        text = (completed.stdout or "").strip()
        stderr = completed.stderr or ""
    if not text:
        return {"ok": False, "error": (stderr or "dbghelp não retornou dados.")[-2000:],
                "symbols": [], "source_files": []}
    try:
        payload = json.loads(text.splitlines()[-1])
    except json.JSONDecodeError:
        return {"ok": False, "error": text[-2000:], "symbols": [], "source_files": []}
    payload.setdefault("symbols", [])
    payload.setdefault("source_files", [])
    return payload


RT_RESOURCE_NAMES = {
    "1": "cursor", "2": "bitmap", "3": "icon", "4": "menu", "5": "dialog",
    "6": "string", "7": "fontdir", "8": "font", "9": "accelerator", "10": "rcddata",
    "11": "messagetable", "12": "group_cursor", "14": "group_icon", "16": "version",
    "17": "dlginclude", "19": "plugplay", "20": "vxd", "21": "anicursor",
    "22": "aniicon", "23": "html", "24": "manifest", "240": "dlginit",
    "241": "toolbar", "242": "toolbar2",
}


def _safe_component(name: str, fallback: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", name).strip("._-")
    reserved = {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)),
                *(f"LPT{i}" for i in range(1, 10))}
    if not cleaned or cleaned.upper() in reserved:
        cleaned = fallback
    return cleaned[:120]


def _resource_extension(type_name: str, data: bytes) -> str:
    lower = type_name.lower()
    if lower in {"manifest", "html"}:
        return ".manifest" if lower == "manifest" else ".html"
    if lower in {"version"}:
        return ".version.bin"
    if lower in {"bitmap"}:
        return ".bmp"
    if lower in {"icon", "group_icon", "cursor", "group_cursor"}:
        return ".png" if data.startswith(b"\x89PNG\r\n\x1a\n") else ".bin"
    if lower in {"string"}:
        return ".txt"
    if data.startswith(b"PK\x03\x04"):
        return ".zip"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return ".png"
    if data.startswith(b"MZ"):
        return ".exe"
    if data.startswith(b"\xff\xd8\xff"):
        return ".jpg"
    if data.startswith(b"<?xml") or data.startswith(b"<assembly"):
        return ".xml"
    return ".bin"


def extract_pe_resources(pe: PEImage, destination: Path,
                         progress: Optional[Callable[[str], None]] = None) -> dict[str, Any]:
    destination.mkdir(parents=True, exist_ok=True)
    written: list[dict[str, Any]] = []
    total = 0
    for index, resource in enumerate(pe.resources):
        if total > 256 * 1024 * 1024:
            break
        size = resource.get("size", 0)
        if size <= 0 or size > 64 * 1024 * 1024:
            continue
        data = pe.read(resource["offset"], size)
        if not data:
            continue
        type_name = RT_RESOURCE_NAMES.get(str(resource.get("type", "")), str(resource.get("type", "recurso")))
        if progress and index % 20 == 0:
            progress(f"Extraindo recurso {type_name}/{resource.get('name', '')}")
        ext = _resource_extension(type_name, data)
        directory = destination / _safe_component(type_name, f"tipo_{resource.get('type', '')}")
        directory.mkdir(parents=True, exist_ok=True)
        filename = _safe_component(str(resource.get("name", "") or f"item_{index}"), f"item_{index}") + ext
        path = directory / filename
        if path.exists():
            path = directory / f"{path.stem}_{index}{path.suffix}"
        try:
            if type_name == "bitmap" and len(data) >= 40:
                header = b"BM" + struct.pack("<IHHI", 14 + len(data), 0, 0, 54)
                path.write_bytes(header + data)
            else:
                path.write_bytes(data)
            written.append({
                "file": path.relative_to(destination).as_posix(), "type": type_name,
                "name": str(resource.get("name", "")), "size": len(data),
                "sha256": hashlib.sha256(data).hexdigest()[:32],
            })
            total += len(data)
            if type_name == "version":
                parsed = parse_version_info(data)
                (directory / (path.stem + ".json")).write_text(
                    json.dumps(parsed, ensure_ascii=False, indent=2), encoding="utf-8")
            elif type_name == "string":
                strings = []
                cursor = 0
                block = int(str(resource.get("name", "0")) or 0)
                while cursor + 2 <= len(data):
                    length = _u16(data, cursor)
                    cursor += 2
                    text = data[cursor:cursor + length * 2].decode("utf-16le", errors="replace")
                    cursor += length * 2
                    if text:
                        strings.append(text)
                (directory / (path.stem + ".txt")).write_text("\n".join(strings), encoding="utf-8")
            elif type_name == "manifest":
                parsed = parse_manifest(data.decode("utf-8", errors="replace"))
                (directory / (path.stem + ".json")).write_text(
                    json.dumps(parsed, ensure_ascii=False, indent=2), encoding="utf-8")
        except OSError:
            continue
    index_data = {"count": len(written), "files": written}
    (destination / "indice.json").write_text(json.dumps(index_data, ensure_ascii=False, indent=2),
                                             encoding="utf-8")
    return index_data


def extract_embedded_zip(path: Path, destination: Path,
                         progress: Optional[Callable[[str], None]] = None) -> list[dict[str, Any]]:
    written: list[dict[str, Any]] = []
    try:
        if not zipfile.is_zipfile(path):
            return written
        with zipfile.ZipFile(path) as archive:
            infos = archive.infolist()
            if len(infos) > 100_000:
                infos = infos[:100_000]
            total = 0
            for info in infos:
                if info.is_dir() or info.file_size > 16 * 1024 * 1024:
                    continue
                name = info.filename.replace("\\", "/")
                parts = [part for part in name.split("/") if part not in {"", ".", ".."}]
                if not parts or any(":" in part for part in parts):
                    continue
                suffix = Path(name).suffix.lower()
                base_name = parts[-1].lower()
                interesting = (suffix in SOURCE_EXTENSIONS or base_name in BUILD_FILE_NAMES
                               or any(base_name.endswith(item[1:]) for item in BUILD_FILE_NAMES if item.startswith("*.")))
                if not interesting:
                    continue
                if total + info.file_size > 128 * 1024 * 1024:
                    break
                try:
                    data = archive.read(info)
                except (OSError, zipfile.BadZipFile):
                    continue
                target = destination.joinpath(*parts)
                target.parent.mkdir(parents=True, exist_ok=True)
                if target.exists():
                    target = target.with_name(f"{target.stem}_{len(written)}{target.suffix}")
                try:
                    target.write_bytes(data)
                except OSError:
                    continue
                total += len(data)
                written.append({
                    "file": target.relative_to(destination).as_posix(),
                    "size": len(data), "origin": f"ZIP embutido: {name}",
                })
                if progress and len(written) % 20 == 0:
                    progress(f"Extraindo do ZIP embutido: {name}")
    except (OSError, zipfile.BadZipFile, ValueError):
        pass
    return written


def extract_pck(path: Path, pck: dict[str, Any], destination: Path,
                progress: Optional[Callable[[str], None]] = None) -> list[dict[str, Any]]:
    written: list[dict[str, Any]] = []
    position = pck.get("position", 0)
    file_base = pck.get("file_base", 0) or 0
    file_size = path.stat().st_size
    total = 0
    with path.open("rb") as handle:
        for entry in pck.get("entries", []):
            name = str(entry.get("path", "")).replace("\\", "/")
            size = int(entry.get("size", 0))
            if not name or size <= 0 or size > 64 * 1024 * 1024:
                continue
            suffix = Path(name).suffix.lower()
            if suffix not in SOURCE_EXTENSIONS and suffix not in {".tscn", ".tres", ".gd", ".gdc", ".json", ".cfg", ".import"}:
                continue
            if total + size > 128 * 1024 * 1024:
                break
            offset = int(entry.get("offset", 0))
            candidates = [offset, position + offset, file_base + offset]
            data = b""
            for candidate in candidates:
                if 0 <= candidate < file_size and candidate + size <= file_size:
                    handle.seek(candidate)
                    probe = handle.read(min(size, 256))
                    if not probe:
                        continue
                    if suffix in {".gd", ".tscn", ".tres", ".cfg", ".json", ".import"}:
                        if any(byte == 0 for byte in probe[:64]):
                            continue
                    data = probe + handle.read(max(0, size - len(probe)))
                    break
            if not data:
                continue
            parts = [part for part in name.split("/") if part not in {"", ".", ".."}]
            if not parts:
                continue
            target = destination.joinpath(*parts)
            target.parent.mkdir(parents=True, exist_ok=True)
            if target.exists():
                target = target.with_name(f"{target.stem}_{len(written)}{target.suffix}")
            try:
                target.write_bytes(data)
            except OSError:
                continue
            total += len(data)
            written.append({"file": target.relative_to(destination).as_posix(),
                            "size": len(data), "origin": f"Godot PCK: {name}"})
            if progress and len(written) % 20 == 0:
                progress(f"Extraindo do PCK: {name}")
    return written

def detect_container(path: Path, head: bytes, data: bytes) -> tuple[str, str]:
    if head[:2] == b"MZ":
        return "PE", "Portable Executable (Windows)"
    if head[:4] == b"\x7fELF":
        return "ELF", "ELF (Linux/Unix)"
    if head[:4] in {b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf",
                    b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe"}:
        return "Mach-O", "Mach-O (macOS)"
    if head[:4] == b"MSCF":
        return "CAB", "Microsoft Cabinet"
    if head[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        return "OLE/MSI", "OLE Compound File / instalador MSI"
    if head[:4] == b"Rar!":
        return "RAR", "Arquivo RAR / SFX"
    if head[:6] == b"7z\xbc\xaf'\x1c":
        return "7Z", "Arquivo 7-Zip / SFX"
    if head[:4] == b"PK\x03\x04":
        try:
            with zipfile.ZipFile(path) as archive:
                names = archive.namelist()
            lowered = {name.lower() for name in names}
            if any(name.endswith((".class", ".dex")) for name in lowered):
                if any(name == "androidmanifest.xml" for name in lowered):
                    return "APK/AAB", "Pacote Android"
                return "JAR", "Arquivo Java"
            if "app.asar" in lowered or any(name.startswith("resources/app") for name in lowered):
                return "Electron", "Aplicativo Electron"
            return "ZIP", "Arquivo ZIP"
        except (zipfile.BadZipFile, OSError, ValueError):
            return "ZIP", "Arquivo ZIP (cabeçalho inválido)"
    if path.suffix.lower() == ".asar":
        return "ASAR", "Electron ASAR"
    if path.suffix.lower() == ".pyc":
        return "PYC", "Bytecode Python"
    return "Desconhecido", "Formato não identificado"


def _elf_arch(head: bytes) -> tuple[str, int]:
    if len(head) < 20:
        return "desconhecida", 0
    bits = 64 if head[4] == 2 else 32
    machine = _u16(head, 18)
    names = {3: "x86", 62: "x64", 183: "ARM64", 40: "ARM", 243: "RISC-V",
             21: "PowerPC64", 20: "PowerPC", 8: "MIPS"}
    return names.get(machine, f"EM_{machine}"), bits


def _macho_arch(head: bytes) -> tuple[str, int]:
    if len(head) < 8:
        return "desconhecida", 0
    magic = head[:4]
    if magic in {b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe"}:
        bits = 32
    else:
        bits = 64
    cputype = _u32(head, 4)
    names = {7: "x86", 0x01000007: "x64", 12: "ARM", 0x0100000C: "ARM64",
             18: "PowerPC", 0x01000012: "PowerPC64"}
    return names.get(cputype, f"CPU_0x{cputype:X}"), bits


def _add_detection(detections: list[Detection], key: str, label: str, category: str,
                   confidence: int, evidence: Iterable[Any], details: Optional[dict[str, Any]] = None) -> None:
    entries = []
    for item in evidence:
        if isinstance(item, Evidence):
            entries.append(item)
        elif item:
            entries.append(Evidence(str(item), confidence=confidence))
    detections.append(Detection(key, label, category, max(1, min(100, confidence)),
                                entries[:12], details or {}))


def _detect_packers(pe: PEImage, strings_categories: dict[str, list[dict[str, Any]]],
                    sample_text: str) -> list[Detection]:
    found: list[Detection] = []
    folded = sample_text.lower()
    section_hits: dict[str, list[str]] = {}
    for section in pe.sections:
        packer = PACKER_SECTION_NAMES.get(section.name.lower())
        if packer:
            section_hits.setdefault(packer, []).append(section.name)
    for packer, names in section_hits.items():
        _add_detection(found, packer.lower().replace(" ", "_"), packer, "packer", 92,
                       [f"seções: {', '.join(names)}"], {"sections": names})
    for packer, markers in PACKER_STRINGS.items():
        hits = [marker for marker in markers if marker in folded]
        if hits and not any(item.label == packer for item in found):
            _add_detection(found, packer.lower().replace(" ", "_").replace(".", "").replace("/", "_"),
                           packer, "packer", 80, [f"strings: {', '.join(hits[:6])}"],
                           {"markers": hits[:8]})
    high_entropy = [section.name for section in pe.sections if (section.entropy or 0) >= 7.2]
    if high_entropy and not found:
        _add_detection(found, "alta_entropia", "Compactação/criptografia genérica", "packer", 55,
                       [f"seções de alta entropia: {', '.join(high_entropy[:8])}"],
                       {"sections": high_entropy})
    if found and "upx" in folded:
        pass
    return found


def _detect_installers(sample_text: str, format_name: str) -> list[Detection]:
    found: list[Detection] = []
    folded = sample_text.lower()
    rules = {
        "inno_setup": ("Inno Setup", ("inno setup setup data", "inno setup message", "inno setup")),
        "nsis": ("NSIS", ("nullsoftinst", "nsis error", "$pluginsdir", "nullsoft install system")),
        "installshield": ("InstallShield", ("installshield", "isprobec.dll")),
        "wiix": ("WiX/MSI", ("wixtoolset", "windows installer xml")),
        "squirrel": ("Squirrel", ("squirrel", "update.exe", "packages\\")),
        "installaware": ("InstallAware", ("installaware",)),
        "wix": ("WiX", ("wix",)),
    }
    for key, (label, markers) in rules.items():
        hits = [marker for marker in markers if marker in folded]
        if key == "wix" and "wixtoolset" not in folded:
            continue
        if hits:
            _add_detection(found, key, label, "installer", 90 if key in {"inno_setup", "nsis"} else 70,
                           [f"marcadores: {', '.join(hits[:6])}"])
    if format_name in {"OLE/MSI", "CAB"}:
        _add_detection(found, "windows_installer", "Instalador do Windows", "installer", 95,
                       [f"formato {format_name}"])
    return found


def _framework_detections(pe: Optional[PEImage], clr: dict[str, Any],
                          python_info: dict[str, Any], unity: dict[str, Any],
                          unreal: dict[str, Any], electron: dict[str, Any],
                          godot: dict[str, Any], sample_text: str,
                          electron_paths: list[str]) -> list[Detection]:
    found: list[Detection] = []
    folded = sample_text.lower()
    imports = " ".join(library.library.lower() for library in pe.imports) if pe else ""
    if clr.get("detected"):
        for name in clr.get("ui_frameworks", []):
            _add_detection(found, f"framework_{name}", name, "framework", 92,
                           [f"referência de assembly {name}"])
        target = clr.get("target_framework", "")
        if target:
            _add_detection(found, "target_framework", target, "framework", 98,
                           [f"TargetFrameworkAttribute: {target}"])
    for label, markers in FRAMEWORK_STRINGS.items():
        hits = [marker for marker in markers if marker in folded]
        if hits and not any(item.label == label for item in found):
            confidence = 88 if label in {"Unity IL2CPP", "Unreal Engine", "Godot Engine", "Electron"} else 78
            _add_detection(found, label.lower().replace(" ", "_").replace("/", "_"), label,
                           "framework", confidence, [f"strings: {', '.join(hits[:6])}"])
    for runtime, patterns in RUNTIME_IMPORT_MARKERS.items():
        if pe:
            hits = []
            for library in pe.imports:
                if any(re.search(pattern, library.library, re.IGNORECASE) for pattern in patterns):
                    hits.append(library.library)
            if hits and not any(item.label == runtime for item in found):
                _add_detection(found, runtime.lower().replace("/", "_").replace(" ", "_"),
                               runtime, "runtime", 88, [f"importa {', '.join(hits[:6])}"])
    if python_info.get("detected"):
        _add_detection(found, "python_runtime", python_info.get("flavor") or "Python",
                       "runtime", 95, python_info.get("evidence", [])[:6],
                       {"python_version": python_info.get("python_version", "")})
    if unity.get("detected"):
        details = {"unity_version": unity.get("unity_version", ""), "il2cpp": unity.get("il2cpp", False),
                   "sidecars": unity.get("sidecars", [])}
        _add_detection(found, "unity", "Unity Engine" + (" / IL2CPP" if unity.get("il2cpp") else ""),
                       "framework", 96,
                       [f"Unity {unity.get('unity_version') or 'versão não identificada'}",
                        *[f"sidecar: {item}" for item in unity.get("sidecars", [])[:4]]], details)
    if unreal.get("detected"):
        _add_detection(found, "unreal", "Unreal Engine", "framework", 92,
                       [unreal.get("engine_version") or "marcadores Unreal",
                        *unreal.get("markers", [])[:4]], unreal)
    electron_strong = bool(electron.get("asar_paths")) or bool(electron.get("manifest")) or (
        pe is not None and any("chrome_elf" in library.library.lower() for library in pe.imports))
    if electron.get("detected") and electron_strong:
        _add_detection(found, "electron", "Electron", "framework", 95,
                       [*electron_paths[:4], "chrome/electron markers"], electron)
    if godot.get("detected"):
        _add_detection(found, "godot", "Godot Engine", "framework", 96,
                       [f"PCK: {len(godot.get('pck_ranges', []))}",
                        f"arquivos: {godot.get('files', 0)}",
                        godot.get("godot_version", "")], godot)
    if "java" in folded or (pe and any(re.search(r"(?:jvm|java|jli)\.dll", lib.library, re.I) for lib in pe.imports)):
        _add_detection(found, "java_runtime", "Java Runtime", "runtime", 82,
                       ["imports/strings de JVM"])
    return found


def _dotnet_obfuscation(metadata: Optional[CLRMetadata], packers: list[Detection]) -> list[str]:
    signals = []
    if metadata and metadata.parsed:
        suspicious = 0
        for type_info in metadata.types[:5000]:
            name = type_info["name"]
            if not name or len(name) <= 2 or any(ord(char) < 32 for char in name):
                suspicious += 1
        if suspicious > max(12, len(metadata.types) // 8):
            signals.append(f"{suspicious} tipos com nomes curtos ou não imprimíveis")
        if len(metadata.assembly_references) == 0 and metadata.types:
            signals.append("assembly sem referências externas declaradas")
    for packer in packers:
        if packer.label in {"ConfuserEx", ".NET Reactor", "SmartAssembly", "Eazfuscator",
                            "Babel Obfuscator", "Agile.NET", "Dotfuscator"}:
            signals.append(f"proteção .NET: {packer.label}")
    return signals


def _build_project_info(path: Path, format_name: str, primary_language: str,
                        identity: dict[str, Any], clr: dict[str, Any], go: dict[str, Any],
                        rust: dict[str, Any], python_info: dict[str, Any],
                        unity: dict[str, Any], unreal: dict[str, Any],
                        electron: dict[str, Any], godot: dict[str, Any],
                        java_info: dict[str, Any], delphi: dict[str, Any],
                        pdb: dict[str, Any], categories: dict[str, list[dict[str, Any]]],
                        pe: Optional[PEImage]) -> dict[str, Any]:
    name = (identity.get("product_name") or identity.get("description")
            or identity.get("assembly_name") or path.stem)
    name = re.sub(r"[^A-Za-z0-9._ -]+", "", str(name)).strip() or path.stem
    source_paths: list[str] = []
    for key in ("caminhos_fonte", "arquivos_build"):
        source_paths.extend(item["text"] for item in categories.get(key, []))
    source_paths.extend(pdb.get("source_files", [])[:5000])
    source_paths.extend(item for item in go.get("source_files", []) if item)
    source_paths.extend(rust.get("source_paths", []))
    source_paths = list(dict.fromkeys(item for item in source_paths if item.strip()))
    build_files_found = []
    for item in categories.get("arquivos_build", []):
        text = item["text"]
        base = text.replace("\\", "/").rsplit("/", 1)[-1]
        if base:
            build_files_found.append(base)
    language = primary_language
    build_system = ""
    target_framework = clr.get("target_framework", "") if clr.get("detected") else ""
    project_type = ""
    entry_point = clr.get("entry_point", "") if clr.get("detected") else ""
    if language == "dotnet":
        build_system = ".NET SDK / MSBuild"
        project_type = "Biblioteca .NET" if (pe and pe.characteristics & 0x2000) else "Aplicativo .NET"
        if clr.get("ui_frameworks"):
            project_type += " · " + ", ".join(clr["ui_frameworks"])
    elif language == "python":
        build_system = "PyInstaller / empacotador Python"
        project_type = f"Aplicativo Python ({python_info.get('flavor') or 'runtime embutido'})"
    elif language == "go":
        build_system = "go build"
        project_type = "Aplicativo Go"
        entry_point = "main.main"
    elif language == "rust":
        build_system = "cargo"
        project_type = "Aplicativo Rust"
    elif language == "java":
        build_system = "Maven / Gradle"
        project_type = java_info.get("container") or "Aplicativo Java"
        entry_point = java_info.get("main_class", "")
    elif language == "electron":
        build_system = "npm / Electron Builder"
        project_type = "Aplicativo Electron"
    elif language == "unity_il2cpp":
        build_system = "Unity / IL2CPP"
        project_type = "Jogo ou aplicativo Unity IL2CPP"
    elif language == "unreal":
        build_system = "Unreal Build Tool"
        project_type = "Aplicativo Unreal Engine"
    elif language == "godot":
        build_system = "Godot export"
        project_type = "Jogo ou aplicativo Godot"
    elif language == "delphi":
        build_system = "Delphi / MSBuild"
        project_type = "Aplicativo Delphi/VCL"
    elif language in {"autoit", "autohotkey"}:
        build_system = "Script compilado"
        project_type = "Automação compilada"
    else:
        build_system = "CMake / MSBuild / Make"
        project_type = "Executável nativo"
    if clr.get("detected") and clr.get("assembly", {}).get("name"):
        entry_point = entry_point or clr["assembly"]["name"]
    return {
        "name": name,
        "language": language,
        "language_label": LANGUAGE_LABELS.get(language, language),
        "project_type": project_type,
        "build_system": build_system,
        "target_framework": target_framework,
        "entry_point": entry_point,
        "source_paths": source_paths[:10_000],
        "build_files_found": sorted(set(build_files_found))[:500],
        "suggested_name": _safe_component(name, path.stem),
        "go_module": go.get("module", {}),
        "go_packages": list(go.get("packages", {}))[:300],
        "rust_crates": rust.get("crates", [])[:300],
        "dotnet_assembly": clr.get("assembly", {}) if clr.get("detected") else {},
        "unity": unity if unity.get("detected") else {},
        "unreal": unreal if unreal.get("detected") else {},
        "electron": electron if electron.get("detected") else {},
        "godot": godot if godot.get("detected") else {},
        "java": java_info if java_info.get("detected") else {},
        "delphi": delphi if delphi.get("detected") else {},
        "pdb": {
            "ok": pdb.get("ok", False), "error": pdb.get("error", ""),
            "symbol_count": pdb.get("symbol_count", 0),
            "source_count": pdb.get("source_count", 0),
            "symbols": pdb.get("symbols", [])[:2000],
            "source_files": pdb.get("source_files", [])[:10_000],
        },
    }

def _write_text(path: Path, content: str) -> Optional[dict[str, Any]]:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8", errors="replace")
        return {"file": path.name, "size": len(content.encode("utf-8", errors="replace"))}
    except OSError:
        return None


def _write_bytes(path: Path, content: bytes) -> Optional[int]:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
        return len(content)
    except OSError:
        return None


def _md_escape(text: Any) -> str:
    value = str(text or "")
    return value.replace("|", "\\|").replace("\n", " ").strip()


def _shorten(text: Any, limit: int = 160) -> str:
    value = str(text or "").replace("\r", " ").replace("\n", " ").strip()
    return value if len(value) <= limit else value[: limit - 1] + "…"


def build_tree(paths: Iterable[str], limit: int = 4000, max_depth: int = 12) -> str:
    entries: dict[str, Any] = {}
    used = 0
    for raw in paths:
        if used >= limit:
            break
        cleaned = str(raw or "").strip().replace("\\\\", "\\")
        if not cleaned:
            continue
        cleaned = re.sub(r"[\x00-\x1f]", "", cleaned)
        parts = [part for part in re.split(r"[\\/]+", cleaned) if part not in {"", "."}]
        if not parts:
            continue
        node = entries
        for part in parts[:max_depth]:
            node = node.setdefault(part, {})
        used += 1

    lines: list[str] = []

    def walk(node: dict[str, Any], prefix: str, depth: int) -> None:
        if depth > max_depth:
            return
        names = sorted(node, key=lambda item: (not bool(node[item]), item.lower()))
        for index, name in enumerate(names):
            last = index == len(names) - 1
            connector = "└── " if last else "├── "
            children = node[name]
            suffix = "/" if children else ""
            lines.append(f"{prefix}{connector}{name}{suffix}")
            if children and len(lines) < limit:
                walk(children, prefix + ("    " if last else "│   "), depth + 1)

    walk(entries, "", 0)
    if len(lines) >= limit:
        lines.append("… árvore truncada …")
    return "\n".join(lines)


def dotnet_target_moniker(target_framework: str) -> str:
    text = (target_framework or "").lower()
    match = re.search(r"version=v([\d.]+)", text)
    version = match.group(1) if match else ""
    if "netcoreapp" in text or text.startswith(".net,version") or text.startswith(".net/"):
        return "net" + (version or "8.0")
    if "netstandard" in text:
        return "netstandard" + (version or "2.0")
    if "netframework" in text:
        return "net" + (version or "4.8").replace(".", "")
    if "net" in text and version:
        return "net" + version
    return "net8.0"


def _clean_identifier(value: str, fallback: str = "Alvo") -> str:
    text = re.sub(r"[^A-Za-z0-9_.-]+", "", str(value or "")).strip("._-")
    if not text:
        text = fallback
    if text[0].isdigit():
        text = "_" + text
    return text[:80]


def _go_module_path(name: str) -> str:
    text = re.sub(r"[^A-Za-z0-9._/-]+", "-", str(name or "recovered").lower()).strip("-/.")
    if not text:
        text = "recovered"
    if "/" not in text:
        text = "example.com/" + text
    return text[:120]


def _rust_crate_name(name: str) -> str:
    text = re.sub(r"[^A-Za-z0-9_-]+", "_", str(name or "recovered").lower()).strip("_-")
    if not text:
        text = "recovered"
    if text[0].isdigit():
        text = "app_" + text
    return text[:64]


def extract_asar(path: Path, destination: Path,
                 progress: Optional[Callable[[str], None]] = None) -> list[dict[str, Any]]:
    written: list[dict[str, Any]] = []
    try:
        with path.open("rb") as handle:
            prefix = handle.read(16)
            if len(prefix) < 16:
                return written
            json_size = _u32(prefix, 12)
            if json_size <= 0 or json_size > 64 * 1024 * 1024:
                return written
            header = json.loads(handle.read(json_size).decode("utf-8"))
            data_start = 8 + _u32(prefix, 4)
            total = 0
            def walk(node: dict[str, Any], prefix_text: str = "") -> None:
                nonlocal total
                for name, entry in node.items():
                    if not isinstance(entry, dict):
                        continue
                    relative = f"{prefix_text}/{name}" if prefix_text else name
                    if isinstance(entry.get("files"), dict):
                        walk(entry["files"], relative)
                        continue
                    size = int(entry.get("size", 0) or 0)
                    offset = int(entry.get("offset", 0) or 0)
                    if size <= 0 or size > 32 * 1024 * 1024 or total + size > 256 * 1024 * 1024:
                        continue
                    suffix = Path(relative).suffix.lower()
                    base_name = relative.rsplit("/", 1)[-1].lower()
                    interesting = (suffix in SOURCE_EXTENSIONS or suffix in {".json", ".map", ".asar", ".html", ".css",
                                  ".md", ".yml", ".yaml", ".toml", ".ini", ".cfg", ".node", ".wasm"}
                                  or base_name in BUILD_FILE_NAMES or relative.startswith("src/") or relative.startswith("app/"))
                    if not interesting:
                        continue
                    parts = [part for part in relative.split("/") if part not in {"", ".", ".."}]
                    if not parts:
                        continue
                    handle.seek(data_start + offset)
                    data = handle.read(size)
                    if len(data) != size:
                        continue
                    target = destination.joinpath(*parts)
                    if _write_bytes(target, data) is None:
                        continue
                    total += size
                    written.append({"file": target.relative_to(destination).as_posix(),
                                    "size": size, "origin": f"ASAR: {relative}"})
                    if progress and len(written) % 25 == 0:
                        progress(f"Extraindo do ASAR: {relative}")
            walk(header.get("files", {}))
    except (OSError, ValueError, json.JSONDecodeError):
        pass
    return written


def _signature_text(method: dict[str, Any]) -> str:
    parameters = ", ".join(f"{item.get('type', '?')} {item.get('name', 'arg')}" for item in method.get("parameters", []))
    static = "static " if method.get("static") else ""
    return f"{static}{method.get('return', '?')} {method.get('name', '?')}({parameters})"


def _dotnet_api_markdown(clr: dict[str, Any], metadata: Optional[CLRMetadata]) -> str:
    lines = ["# API recuperada — .NET", ""]
    assembly = clr.get("assembly", {})
    lines.append(f"- Assembly: `{assembly.get('name', '')}` versão `{assembly.get('version', '')}`")
    lines.append(f"- Target framework: `{clr.get('target_framework', '') or 'não declarado'}`")
    lines.append(f"- Entry point: `{clr.get('entry_point', '') or 'não declarado'}`")
    lines.append(f"- Tipos: {clr.get('type_count', 0)} · métodos: {clr.get('method_count', 0)}")
    lines.append("")
    if metadata is not None and metadata.parsed:
        types = metadata.types[:3000]
        for type_info in types:
            visibility = type_info.get("visibility", "")
            extends = f" : {type_info['extends']}" if type_info.get("extends") else ""
            lines.append(f"## {type_info['full_name']}{extends}")
            lines.append("")
            lines.append(f"`{visibility}` · flags `{type_info.get('flags', '')}` · linha de metadata {type_info.get('row', 0)}")
            lines.append("")
            if type_info.get("fields"):
                lines.append("Campos:")
                for field_info in type_info["fields"][:200]:
                    lines.append(f"- `{field_info.get('type', '?')} {field_info.get('name', '?')}`")
                lines.append("")
            if type_info.get("methods"):
                lines.append("Métodos:")
                for method in type_info["methods"][:300]:
                    pinvoke = metadata.pinvoke_map.get(method.get("row", 0)) if metadata else None
                    suffix = f"  · P/Invoke `{pinvoke['dll']}!{pinvoke['import']}`" if pinvoke else ""
                    lines.append(f"- `{_signature_text(method)}`{suffix}")
                lines.append("")
        if len(metadata.types) > len(types):
            lines.append(f"> Exibindo {len(types)} de {len(metadata.types)} tipos. Use ILSpy para a árvore completa.")
    else:
        lines.append("A metadata não pôde ser interpretada linha a linha; use ILSpy para a leitura completa.")
    return "\n".join(lines) + "\n"


def _dotnet_references_markdown(clr: dict[str, Any]) -> str:
    lines = ["# Referências e atributos do assembly", ""]
    attributes = clr.get("assembly_attributes", {})
    if attributes:
        lines.append("## Atributos")
        lines.append("")
        for key, value in sorted(attributes.items()):
            lines.append(f"- `{key}`: {value}")
        lines.append("")
    references = clr.get("assembly_references", [])
    if references:
        lines.append("## Referências")
        lines.append("")
        lines.append("| Assembly | Versão | Cultura |")
        lines.append("| --- | --- | --- |")
        for reference in references[:500]:
            lines.append(f"| {_md_escape(reference.get('name'))} | {_md_escape(reference.get('version'))} | {_md_escape(reference.get('culture'))} |")
        lines.append("")
    module = clr.get("module", {})
    if module:
        lines.append(f"- Módulo: `{module.get('name', '')}` · MVID `{module.get('mvid', '')}`")
    return "\n".join(lines) + "\n"


def _dotnet_scaffold(destination: Path, report: dict[str, Any], metadata: Optional[CLRMetadata]) -> list[dict[str, Any]]:
    written: list[dict[str, Any]] = []
    project = report.get("project", {})
    clr = report.get("dotnet", {})
    name = _clean_identifier(project.get("suggested_name") or project.get("name") or "RecoveredApp")
    moniker = dotnet_target_moniker(clr.get("target_framework", ""))
    frameworks = [str(item) for item in clr.get("ui_frameworks", [])]
    is_dll = bool(report.get("source", {}).get("pe", {}).get("is_dll"))
    is_winforms = any(item.lower() == "winforms" for item in frameworks)
    is_wpf = any(item.lower() == "wpf" for item in frameworks)
    output_type = "Library" if is_dll else "WinExe" if (is_winforms or is_wpf) else "Exe"
    properties = [
        "    <OutputType>" + output_type + "</OutputType>",
        "    <TargetFramework>" + moniker + "</TargetFramework>",
        "    <Nullable>enable</Nullable>",
        "    <ImplicitUsings>enable</ImplicitUsings>",
        "    <AssemblyName>" + name + "</AssemblyName>",
        "    <RootNamespace>" + _clean_identifier(name, "Recovered") + "</RootNamespace>",
        "    <LangVersion>latest</LangVersion>",
        "    <GenerateAssemblyInfo>true</GenerateAssemblyInfo>",
    ]
    if is_winforms:
        properties.append("    <UseWindowsForms>true</UseWindowsForms>")
    if is_wpf:
        properties.append("    <UseWPF>true</UseWPF>")
    properties.append("    <!-- Defina REFERENCIA para compilar as assinaturas recuperadas depois de restaurar as dependências. -->")
    properties.append("    <!-- <DefineConstants>$(DefineConstants);REFERENCIA</DefineConstants> -->")
    csproj = "\n".join([
        "<Project Sdk=\"Microsoft.NET.Sdk\">",
        "  <PropertyGroup>",
        *properties,
        "  </PropertyGroup>",
        "</Project>",
        "",
    ])
    entry = _write_text(destination / f"{name}.csproj", csproj)
    if entry:
        written.append({"file": entry["file"], "size": entry["size"], "kind": "build"})
    program = "\n".join([
        "// Reconstrução de esqueleto gerada pelo Utility Hub — Universal Recovery.",
        "// A lógica original não é reconstruível a partir de IL sem decompilação assistida.",
        "// O caminho recomendado é rodar ILSpy sobre o assembly original e comparar com esta árvore.",
        "",
        "namespace " + _clean_identifier(name, "Recovered") + ";",
        "",
        "internal static class Program",
        "{",
        "    // Ponto de entrada declarado na metadata: " + (clr.get("entry_point") or "desconhecido"),
        "    private static void Main(string[] args)",
        "    {",
        "        // FILL: corpo original — decompile o assembly com ILSpy e traga a implementação.",
        "    }",
        "}",
        "",
    ])
    entry = _write_text(destination / "Program.cs", program)
    if entry:
        written.append({"file": entry["file"], "size": entry["size"], "kind": "source"})
    api = _dotnet_api_markdown(clr, metadata)
    entry = _write_text(destination / "API_RECUPERADA.md", api)
    if entry:
        written.append({"file": entry["file"], "size": entry["size"], "kind": "document"})
    references = _dotnet_references_markdown(clr)
    entry = _write_text(destination / "REFERENCIAS.md", references)
    if entry:
        written.append({"file": entry["file"], "size": entry["size"], "kind": "document"})
    signatures = ["// Assinaturas recuperadas da metadata. Não compilam sozinhas:",
                  "// faltam os tipos das dependências e os corpos dos métodos.",
                  "// Mantidas como comentário para não quebrar o build do esqueleto.",
                  ""]
    if metadata is not None and metadata.parsed:
        for type_info in metadata.types[:1500]:
            extends = f" // : {type_info['extends']}" if type_info.get("extends") else ""
            signatures.append(f"// type {type_info['full_name']}{extends}")
            for field_info in type_info.get("fields", [])[:80]:
                signatures.append(f"//   field {field_info.get('type', '?')} {field_info.get('name', '?')}")
            for method in type_info.get("methods", [])[:120]:
                signatures.append(f"//   {_signature_text(method)}")
            signatures.append("")
    entry = _write_text(destination / "ASSINATURAS.cs", "\n".join(signatures) + "\n")
    if entry:
        written.append({"file": entry["file"], "size": entry["size"], "kind": "reference"})
    tool = _find_ilspy_command()
    instructions = "\n".join([
        "# Decompilação .NET",
        "",
        "O esqueleto acima é a casca do projeto. O código C# real vem do ILSpy.",
        "",
        "## Comando",
        "",
        "```bat",
        f"{tool} -p -o \"{name}_decompilado\" \"<caminho-do-assembly-original>\"",
        "```",
        "",
        "## O que esperar",
        "",
        "- `-p` recria a árvore de pastas e gera um `.csproj` por assembly.",
        f"- Se o alvo é `{clr.get('target_framework', 'desconhecido')}`, ILSpy já emite o `.csproj` com o TFM correto.",
        "- Assemblies ofuscadas exigem `de4dot` antes; sinais detectados aparecem no relatório principal.",
        "",
        "## Referências observadas",
        "",
        *[f"- {item.get('name')} {item.get('version')}" for item in clr.get("assembly_references", [])[:80]],
        "",
    ])
    entry = _write_text(destination / "DECOMPILAR.md", instructions)
    if entry:
        written.append({"file": entry["file"], "size": entry["size"], "kind": "document"})
    return written


def _find_ilspy_command() -> str:
    candidates = []
    appdata = os.environ.get("APPDATA", "")
    if appdata:
        candidates.append(Path(appdata) / "Utility Hub" / "Py Source Finder" / "tools" / "ilspy" / "ilspycmd.exe")
    candidates.append(Path(__file__).resolve().parent / "tools" / "ilspy" / "ilspycmd.exe")
    for candidate in candidates:
        if candidate.is_file():
            return f"\"{candidate}\""
    return "ilspycmd"


def _go_scaffold(destination: Path, report: dict[str, Any]) -> list[dict[str, Any]]:
    written: list[dict[str, Any]] = []
    project = report.get("project", {})
    go = report.get("go", {})
    name = _clean_identifier(project.get("suggested_name") or "recovered").lower().replace(".", "-")
    module_path = _go_module_path(go.get("module", {}).get("path") or name)
    go_mod = f"module {module_path}\n\ngo 1.22\n"
    entry = _write_text(destination / "go.mod", go_mod)
    if entry:
        written.append({"file": "go.mod", "size": entry["size"], "kind": "build"})
    main_go = "\n".join([
        "// Esqueleto de projeto Go gerado pelo Utility Hub — Universal Recovery.",
        "// O binário preserva nomes de função no pclntab; a lógica não é recuperável como fonte.",
        "package main",
        "",
        "// Ponto de entrada detectado no binário: " + (go.get("build_info", {}).get("path") or "main.main"),
        "func main() {",
        "\t// FILL: reconstrua o fluxo a partir de FUNCOES.md e do binário no Ghidra.",
        "}",
        "",
    ])
    entry = _write_text(destination / "main.go", main_go)
    if entry:
        written.append({"file": "main.go", "size": entry["size"], "kind": "source"})
    functions = go.get("functions", [])
    entry = _write_text(destination / "FUNCOES.md", "\n".join([
        "# Funções recuperadas do binário Go", "",
        f"- Método de recuperação: {go.get('method', 'desconhecido')}",
        f"- Funções: {go.get('function_count', 0)}",
        f"- Versão Go: {go.get('go_version', 'não identificada')}",
        "",
        "```text",
        *functions[:20_000],
        "```",
        "",
    ]))
    if entry:
        written.append({"file": "FUNCOES.md", "size": entry["size"], "kind": "reference"})
    packages = go.get("packages", {})
    dependencies = go.get("dependencies", [])
    lines = ["# Módulos e pacotes", "", f"- Módulo: `{go.get('module', {}).get('path', 'não declarado')}`"]
    if dependencies:
        lines += ["", "## Dependências", "", "| Módulo | Versão |", "| --- | --- |"]
        for dependency in dependencies[:500]:
            lines.append(f"| {_md_escape(dependency.get('path'))} | {_md_escape(dependency.get('version'))} |")
    if packages:
        lines += ["", "## Pacotes internos por volume de funções", "", "| Pacote | Funções |", "| --- | --- |"]
        for package, count in list(packages.items())[:300]:
            lines.append(f"| {_md_escape(package)} | {count} |")
    entry = _write_text(destination / "MODULOS.md", "\n".join(lines) + "\n")
    if entry:
        written.append({"file": "MODULOS.md", "size": entry["size"], "kind": "document"})
    instructions = "\n".join([
        "# Reconstrução Go", "",
        "1. `go mod tidy` para baixar as dependências listadas em `MODULOS.md`.",
        "2. `go run .` para validar o esqueleto.",
        "3. Para nomes e endereços completos, rode GoReSym:",
        "",
        "```bat",
        "GoReSym.exe -t -d <caminho-do-exe> > simbolos.json",
        "```",
        "",
        "4. Importe o binário no Ghidra com o plugin de Golang e compare com `FUNCOES.md`.",
        "",
    ])
    entry = _write_text(destination / "RECUPERAR.md", instructions)
    if entry:
        written.append({"file": entry["file"], "size": entry["size"], "kind": "document"})
    entry = _write_text(destination / "simbolos_go.txt", "\n".join(functions[:100_000]) + "\n")
    if entry:
        written.append({"file": entry["file"], "size": entry["size"], "kind": "reference"})
    return written


def _rust_scaffold(destination: Path, report: dict[str, Any]) -> list[dict[str, Any]]:
    written: list[dict[str, Any]] = []
    project = report.get("project", {})
    rust = report.get("rust", {})
    crate = _rust_crate_name(project.get("suggested_name") or "recovered")
    dependencies = []
    for crate_info in rust.get("crates", [])[:200]:
        dep_name = re.sub(r"[^A-Za-z0-9_-]+", "_", str(crate_info.get("name", ""))).strip("_-")
        version = str(crate_info.get("version", "")).strip()
        if not dep_name or not re.match(r"^\d+\.\d+", version):
            continue
        version = version.split("+", 1)[0].split("-", 1)[0] if re.match(r"^\d+\.\d+\.\d+$", version.split("+")[0]) else version
        dependencies.append(f'{dep_name} = "{version}"')
    cargo = "\n".join([
        "[package]",
        f'name = "{crate}"',
        'version = "0.1.0"',
        'edition = "2021"',
        "",
        "[dependencies]",
        *dependencies,
        "",
    ])
    entry = _write_text(destination / "Cargo.toml", cargo)
    if entry:
        written.append({"file": "Cargo.toml", "size": entry["size"], "kind": "build"})
    main_rs = "\n".join([
        "// Esqueleto Rust gerado pelo Utility Hub — Universal Recovery.",
        "// Símbolos Rust carregam crate e versão; o código-fonte não sobrevive à compilação release.",
        "",
        "fn main() {",
        "    // FILL: reconstrua o fluxo com Ghidra/RetDec e confira com os caminhos listados em CRATES.md.",
        "}",
        "",
    ])
    entry = _write_text(destination / "src" / "main.rs", main_rs)
    if entry:
        written.append({"file": "src/main.rs", "size": entry["size"], "kind": "source"})
    lines = ["# Crates e compilador", "", f"- rustc: `{rust.get('rustc_version', 'não identificado')}`",
             f"- commit: `{rust.get('rustc_commit', 'não identificado')}`", ""]
    if rust.get("crates"):
        lines += ["| Crate | Versão |", "| --- | --- |"]
        for crate_info in rust["crates"][:400]:
            lines.append(f"| {_md_escape(crate_info.get('name'))} | {_md_escape(crate_info.get('version'))} |")
        lines.append("")
    if rust.get("source_paths"):
        lines += ["## Caminhos de fonte vistos no binário", "", "```text", *rust["source_paths"][:1000], "```", ""]
    entry = _write_text(destination / "CRATES.md", "\n".join(lines))
    if entry:
        written.append({"file": entry["file"], "size": entry["size"], "kind": "document"})
    entry = _write_text(destination / "RECUPERAR.md", "\n".join([
        "# Reconstrução Rust", "",
        "```bat",
        "cargo build",
        "```",
        "",
        "- Use `rustfilt` para demangle dos símbolos ao analisar no Ghidra:",
        "",
        "```bat",
        "rustfilt -i simbolos.txt",
        "```",
        "",
        "- Crates e versões vêm das strings `cargo/registry/src` e `rustc/<hash>/library`.",
        "",
    ]))
    if entry:
        written.append({"file": entry["file"], "size": entry["size"], "kind": "document"})
    return written


def _python_scaffold(destination: Path, report: dict[str, Any]) -> list[dict[str, Any]]:
    written: list[dict[str, Any]] = []
    project = report.get("project", {})
    python_info = report.get("python", {})
    name = _clean_identifier(project.get("suggested_name") or "recovered").lower().replace(".", "_")
    pyproject = "\n".join([
        "[project]",
        f'name = "{name}"',
        'version = "0.1.0"',
        'description = "Esqueleto de projeto Python recuperado de um binário."',
        'requires-python = ">=3.10"',
        "",
        "[build-system]",
        'requires = ["setuptools>=68"]',
        'build-backend = "setuptools.build_meta"',
        "",
    ])
    entry = _write_text(destination / "pyproject.toml", pyproject)
    if entry:
        written.append({"file": "pyproject.toml", "size": entry["size"], "kind": "build"})
    entry = _write_text(destination / "requirements.txt", "# Preencha com os imports recuperados do bytecode.\n")
    if entry:
        written.append({"file": "requirements.txt", "size": entry["size"], "kind": "build"})
    main_py = "\n".join([
        '"""Esqueleto gerado pelo Utility Hub — Universal Recovery."""',
        "",
        "def main() -> None:",
        "    # FILL: reconstrua o fluxo a partir dos .pyc extraídos e do relatório.",
        "    raise SystemExit(0)",
        "",
        'if __name__ == "__main__":',
        "    main()",
        "",
    ])
    entry = _write_text(destination / "main.py", main_py)
    if entry:
        written.append({"file": "main.py", "size": entry["size"], "kind": "source"})
    versions = python_info.get("pyc_versions", [])
    instructions = "\n".join([
        "# Reconstrução Python", "",
        f"- Empacotador: `{python_info.get('flavor', 'não identificado')}`",
        f"- Versão Python: `{python_info.get('python_version', 'não identificada')}`",
        f"- Magic numbers de .pyc encontrados: {', '.join(versions) if versions else 'nenhum'}",
        "",
        "## Extração do executável",
        "",
        "```bat",
        "pip install pyinstxtractor-ng",
        "pyinstxtractor-ng <caminho-do-exe>",
        "```",
        "",
        "## Decompilação dos .pyc",
        "",
        "```bat",
        "pip install pycdc",
        "pycdc.exe <arquivo.pyc>",
        "```",
        "",
        "- Separe os `.pyc` por versão de magic number; o app já lista as versões detectadas.",
        "- PyArmor exige tratar `pyarmor_runtime` primeiro; Nuitka/PyOxidizer compilam para C e caem no fluxo nativo.",
        "",
    ])
    entry = _write_text(destination / "RECUPERAR.md", instructions)
    if entry:
        written.append({"file": entry["file"], "size": entry["size"], "kind": "document"})
    return written


def _native_scaffold(destination: Path, report: dict[str, Any], pe: Optional[PEImage]) -> list[dict[str, Any]]:
    written: list[dict[str, Any]] = []
    project = report.get("project", {})
    native = report.get("native", {})
    name = _clean_identifier(project.get("suggested_name") or "recovered")
    is_dll = bool(report.get("source", {}).get("pe", {}).get("is_dll"))
    kind = "SHARED" if is_dll else "EXECUTABLE"
    cmake = "\n".join([
        "cmake_minimum_required(VERSION 3.20)",
        f"project({name} LANGUAGES CXX)",
        "",
        "set(CMAKE_CXX_STANDARD 20)",
        "set(CMAKE_CXX_STANDARD_REQUIRED ON)",
        "",
        (f"add_library({name} SHARED src/main.cpp)" if is_dll else f"add_executable({name} src/main.cpp)"),
        "",
    ])
    entry = _write_text(destination / "CMakeLists.txt", cmake)
    if entry:
        written.append({"file": "CMakeLists.txt", "size": entry["size"], "kind": "build"})
    main_cpp = "\n".join([
        "// Esqueleto C++ gerado pelo Utility Hub — Universal Recovery.",
        "// " + (f"Compilador detectado: {native.get('compiler', 'desconhecido')}" if native.get("compiler") else "Compilador não identificado."),
        "",
        "int main(int argc, char** argv) {",
        "    (void)argc;",
        "    (void)argv;",
        "    // FILL: reconstrua o fluxo a partir de imports, exports e do disassembly.",
        "    return 0;",
        "}",
        "",
    ])
    entry = _write_text(destination / "src" / "main.cpp", main_cpp)
    if entry:
        written.append({"file": "src/main.cpp", "size": entry["size"], "kind": "source"})
    lines = ["# Superfície nativa", ""]
    if pe is not None:
        lines += ["## Imports", "", "| DLL | Funções | Atraso |", "| --- | --- | --- |"]
        for library in pe.imports[:500]:
            names = ", ".join((item.get("name") or f"ordinal {item.get('ordinal')}") for item in library.functions[:60])
            lines.append(f"| {_md_escape(library.library)} | {_md_escape(names)} | {'sim' if library.delay else 'não'} |")
        lines.append("")
        if pe.exports:
            lines += ["## Exports", "", "| Ordinal | Nome | RVA |", "| --- | --- | --- |"]
            for export in pe.exports[:2000]:
                lines.append(f"| {export.get('ordinal')} | {_md_escape(export.get('name') or '—')} | {export.get('rva', 0):#x} |")
            lines.append("")
    entry = _write_text(destination / "SUPERFICIE.md", "\n".join(lines))
    if entry:
        written.append({"file": entry["file"], "size": entry["size"], "kind": "document"})
    if pe is not None and pe.exports:
        def_file = ["EXPORTS"]
        for export in pe.exports[:5000]:
            if export.get("name"):
                def_file.append(f"    {export['name']}")
        entry = _write_text(destination / "exports.def", "\n".join(def_file) + "\n")
        if entry:
            written.append({"file": "exports.def", "size": entry["size"], "kind": "build"})
    instructions = "\n".join([
        "# Reconstrução nativa", "",
        f"- Compilador: `{native.get('compiler', 'não identificado')}`",
        f"- Visual Studio provável: `{native.get('visual_studio', 'não identificado')}`",
        f"- CRT: `{native.get('crt', 'não identificado')}`",
        "",
        "## Caminho recomendado",
        "",
        "```bat",
        "cmake -S . -B build -A x64",
        "cmake --build build --config Release",
        "```",
        "",
        "1. Importe o binário no Ghidra/IDA e gere o pseudo-C.",
        "2. Se existir PDB, os nomes e caminhos já estão em `analise_universal/metadados/pdb.json`.",
        "3. Compare imports/exports com `SUPERFICIE.md` para reconstruir a arquitetura.",
        "",
    ])
    entry = _write_text(destination / "RECUPERAR.md", instructions)
    if entry:
        written.append({"file": entry["file"], "size": entry["size"], "kind": "document"})
    return written


def _electron_scaffold(destination: Path, report: dict[str, Any]) -> list[dict[str, Any]]:
    written: list[dict[str, Any]] = []
    project = report.get("project", {})
    electron = report.get("electron", {})
    name = _clean_identifier(project.get("suggested_name") or "recovered").lower().replace(".", "-")
    package = {
        "name": name,
        "version": "0.1.0",
        "description": "Reconstrução Electron gerada pelo Utility Hub.",
        "main": electron.get("manifest", {}).get("entry") or "main.js",
        "scripts": {"start": "electron ."},
        "devDependencies": {"electron": "latest"},
    }
    entry = _write_text(destination / "package.json", json.dumps(package, ensure_ascii=False, indent=2))
    if entry:
        written.append({"file": "package.json", "size": entry["size"], "kind": "build"})
    entry = _write_text(destination / "main.js", "\n".join([
        "// Esqueleto Electron gerado pelo Utility Hub — Universal Recovery.",
        "const { app, BrowserWindow } = require('electron');",
        "",
        "function createWindow() {",
        "  const window = new BrowserWindow({ width: 1280, height: 800 });",
        "  // FILL: carregue o HTML/renderer recuperado do ASAR.",
        "  window.loadFile('index.html');",
        "}",
        "",
        "app.whenReady().then(createWindow);",
        "app.on('window-all-closed', () => { if (process.platform !== 'darwin') app.quit(); });",
        "",
    ]))
    if entry:
        written.append({"file": "main.js", "size": entry["size"], "kind": "source"})
    lines = ["# Reconstrução Electron", "",
             f"- ASARs encontrados: {len(electron.get('asar_paths', []))}",
             f"- Arquivos JavaScript no ASAR: {electron.get('javascript_files', 0)}",
             f"- Source maps: {electron.get('source_maps', 0)}",
             "", "```bat", "npm install", "npm start", "```", ""]
    for path in electron.get("asar_paths", []):
        lines.append(f"- `{path}`")
    entry = _write_text(destination / "RECUPERAR.md", "\n".join(lines) + "\n")
    if entry:
        written.append({"file": entry["file"], "size": entry["size"], "kind": "document"})
    return written


def _java_scaffold(destination: Path, report: dict[str, Any]) -> list[dict[str, Any]]:
    written: list[dict[str, Any]] = []
    project = report.get("project", {})
    java = report.get("java", {})
    name = _clean_identifier(project.get("suggested_name") or "recovered").lower().replace(".", "-")
    group = "recovered"
    pom = "\n".join([
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<project xmlns="http://maven.apache.org/POM/4.0.0"',
        '         xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"',
        '         xsi:schemaLocation="http://maven.apache.org/POM/4.0.0 http://maven.apache.org/xsd/maven-4.0.0.xsd">',
        "  <modelVersion>4.0.0</modelVersion>",
        f"  <groupId>{group}</groupId>",
        f"  <artifactId>{name}</artifactId>",
        "  <version>0.1.0</version>",
        "  <properties>",
        "    <maven.compiler.source>17</maven.compiler.source>",
        "    <maven.compiler.target>17</maven.compiler.target>",
        "  </properties>",
        "</project>",
        "",
    ])
    entry = _write_text(destination / "pom.xml", pom)
    if entry:
        written.append({"file": "pom.xml", "size": entry["size"], "kind": "build"})
    entry = _write_text(destination / "RECUPERAR.md", "\n".join([
        "# Reconstrução Java", "",
        f"- Contêiner: `{java.get('container', 'desconhecido')}`",
        f"- Classes: {java.get('classes', 0)} · DEX: {java.get('dex', 0)}",
        f"- Main-Class: `{java.get('main_class', 'não declarada')}`",
        f"- Versão de classe: `{java.get('class_version', 'não identificada')}`",
        "",
        "```bat",
        "jadx -d saida <caminho-do-jar-apk-dex>",
        "```",
        "",
        "Sem JADX instalado, use CFR/Procyon/Fernflower sobre os `.class` preservados.",
        "",
    ]))
    if entry:
        written.append({"file": entry["file"], "size": entry["size"], "kind": "document"})
    return written


def _unity_scaffold(destination: Path, report: dict[str, Any]) -> list[dict[str, Any]]:
    written: list[dict[str, Any]] = []
    unity = report.get("unity", {})
    lines = ["# Reconstrução Unity", "",
             f"- Versão Unity: `{unity.get('unity_version', 'não identificada')}`",
             f"- IL2CPP: {'sim' if unity.get('il2cpp') else 'não detectado'}",
             "- Sidecars:", ""]
    for sidecar in unity.get("sidecars", []):
        lines.append(f"  - `{sidecar}`")
    metadata = unity.get("metadata", {})
    if metadata:
        lines += ["", f"- global-metadata.dat: `{metadata.get('path')}` · versão `{metadata.get('version')}` · magic `{metadata.get('magic')}`"]
    lines += ["", "## Il2CppDumper", "", "```bat",
              "Il2CppDumper.exe GameAssembly.dll global-metadata.dat dump",
              "```", "",
              "1. Gere `dump.cs`, `il2cpp.h` e `script.json`.",
              "2. Importe o `script.json` no IDA/Ghidra para renomear funções.",
              "3. Assets: AssetRipper sobre a pasta `*_Data`.", ""]
    entry = _write_text(destination / "RECUPERAR.md", "\n".join(lines))
    if entry:
        written.append({"file": entry["file"], "size": entry["size"], "kind": "document"})
    return written


def _unreal_scaffold(destination: Path, report: dict[str, Any]) -> list[dict[str, Any]]:
    written: list[dict[str, Any]] = []
    unreal = report.get("unreal", {})
    lines = ["# Reconstrução Unreal Engine", "",
             f"- Versão: `{unreal.get('engine_version', 'não identificada')}`",
             "- Projetos vistos:", ""]
    for hint in unreal.get("project_hints", [])[:40]:
        lines.append(f"  - `/Game/{hint}/`")
    if unreal.get("pak"):
        lines += ["", "## PAKs", ""] + [f"- `{pak}`" for pak in unreal["pak"][:40]]
    lines += ["", "## Ferramentas", "", "- FModel para assets e tabelas.",
              "- UE4SS para dump de SDK em tempo de execução.",
              "- UnrealPak/repak para extrair `.pak`.", ""]
    entry = _write_text(destination / "RECUPERAR.md", "\n".join(lines))
    if entry:
        written.append({"file": entry["file"], "size": entry["size"], "kind": "document"})
    return written


def _godot_scaffold(destination: Path, report: dict[str, Any]) -> list[dict[str, Any]]:
    written: list[dict[str, Any]] = []
    project = report.get("project", {})
    godot = report.get("godot", {})
    name = _clean_identifier(project.get("suggested_name") or "Recovered")
    project_godot = "\n".join([
        "; Esqueleto Godot gerado pelo Utility Hub — Universal Recovery.",
        "config_version=5",
        "",
        "[application]",
        "",
        f'config/name="{name}"',
        "config/features=PackedStringArray(\"4.2\")",
        "",
    ])
    entry = _write_text(destination / "project.godot", project_godot)
    if entry:
        written.append({"file": "project.godot", "size": entry["size"], "kind": "build"})
    entry = _write_text(destination / "RECUPERAR.md", "\n".join([
        "# Reconstrução Godot", "",
        f"- Versão: `{godot.get('godot_version', 'não identificada')}`",
        f"- Arquivos no PCK: {godot.get('files', 0)}",
        "",
        "1. Abra o projeto no Godot 4.x.",
        "2. Para scripts `.gdc`, use gdsdecomp (GDRE Tools) para virar `.gd`.",
        "3. Cenas `.tscn` e recursos `.tres` já são texto e foram extraídos quando presentes.",
        "",
    ]))
    if entry:
        written.append({"file": entry["file"], "size": entry["size"], "kind": "document"})
    return written


def _delphi_scaffold(destination: Path, report: dict[str, Any]) -> list[dict[str, Any]]:
    written: list[dict[str, Any]] = []
    delphi = report.get("delphi", {})
    entry = _write_text(destination / "RECUPERAR.md", "\n".join([
        "# Reconstrução Delphi / Object Pascal", "",
        f"- Versão: `{delphi.get('version', 'não identificada')}`",
        f"- Forms de recurso: {', '.join(delphi.get('forms', [])[:20]) or 'nenhum'}",
        "",
        "1. Abra o binário no IDR (Interactive Delphi Reconstructor) para RTTI, forms e classes.",
        "2. Exporte o projeto `.dpr` e as units.",
        "3. Complete os corpos no Delphi/RAD Studio.",
        "",
    ]))
    if entry:
        written.append({"file": entry["file"], "size": entry["size"], "kind": "document"})
    return written


def _script_scaffold(destination: Path, report: dict[str, Any]) -> list[dict[str, Any]]:
    written: list[dict[str, Any]] = []
    autoit = report.get("autoit", {})
    language = report.get("classification", {}).get("language", "")
    lines = ["# Reconstrução de script compilado", ""]
    if language == "autoit":
        lines += [f"- Token: `{autoit.get('token', '')}` · versão `{autoit.get('version', '')}`", "",
                  "1. Rode Exe2Aut ou myAut2Exe sobre o executável.",
                  "2. Se o script estiver ofuscado, procure strings `AU3!EA` e o interpretador embutido.",
                  "3. Salve o `.au3` recuperado neste diretório."]
    else:
        lines += ["1. Rode Exe2Ahk sobre o executável.",
                  "2. Verifique a versão do AutoHotkey pelo interpretador embutido.",
                  "3. Salve o `.ahk` recuperado neste diretório."]
    entry = _write_text(destination / "RECUPERAR.md", "\n".join(lines) + "\n")
    if entry:
        written.append({"file": entry["file"], "size": entry["size"], "kind": "document"})
    return written


def write_reconstruction(destination: Path, report: dict[str, Any],
                         *, metadata: Optional[CLRMetadata] = None,
                         pe: Optional[PEImage] = None,
                         progress: Optional[Callable[[str], None]] = None) -> list[dict[str, Any]]:
    destination.mkdir(parents=True, exist_ok=True)
    language = report.get("classification", {}).get("language", "unknown")
    if progress:
        progress(f"Gerando esqueleto de projeto para {language}")
    dispatch = {
        "dotnet": lambda: _dotnet_scaffold(destination, report, metadata),
        "go": lambda: _go_scaffold(destination, report),
        "rust": lambda: _rust_scaffold(destination, report),
        "python": lambda: _python_scaffold(destination, report),
        "electron": lambda: _electron_scaffold(destination, report),
        "java": lambda: _java_scaffold(destination, report),
        "unity_il2cpp": lambda: _unity_scaffold(destination, report),
        "unreal": lambda: _unreal_scaffold(destination, report),
        "godot": lambda: _godot_scaffold(destination, report),
        "delphi": lambda: _delphi_scaffold(destination, report),
        "autoit": lambda: _script_scaffold(destination, report),
        "autohotkey": lambda: _script_scaffold(destination, report),
    }
    handler = dispatch.get(language)
    written: list[dict[str, Any]] = []
    if handler is not None:
        try:
            written.extend(handler())
        except (OSError, ValueError, KeyError, TypeError):
            pass
    if language not in dispatch or language in {"cpp", "unknown"}:
        written.extend(_native_scaffold(destination, report, pe))
    paths = report.get("project", {}).get("source_paths", [])
    tree = build_tree(paths)
    if tree:
        entry = _write_text(destination / "ARVORE_PROJETO.md",
                            "# Árvore de fontes e build recuperada dos caminhos embutidos\n\n```text\n"
                            + tree + "\n```\n")
        if entry:
            written.append({"file": entry["file"], "size": entry["size"], "kind": "document"})
    return written

from html import escape as _html_escape


CATEGORY_LABELS = {
    "format": "Formato", "language": "Linguagem", "runtime": "Runtime",
    "framework": "Framework", "packer": "Empacotador / proteção",
    "installer": "Instalador", "obfuscation": "Ofuscação",
}


HTML_CSS = """
:root {
  --bg:#090D18; --panel:#101727; --panel-soft:#141E31; --card:#172238;
  --border:#25334D; --accent:#786BFF; --accent-soft:rgba(120,107,255,.16);
  --cyan:#57D7E8; --green:#52D49A; --yellow:#F5C76B; --red:#FF7285;
  --blue:#7CB8FF; --text:#ECF1FB; --dim:#9AA9C2; --muted:#65748D;
  --mono:"Cascadia Code","JetBrains Mono",Consolas,monospace;
}
* { box-sizing:border-box; }
body { margin:0; background:
  radial-gradient(1200px 600px at 15% -10%, rgba(120,107,255,.18), transparent 60%),
  radial-gradient(900px 500px at 100% 0%, rgba(87,215,232,.10), transparent 55%),
  var(--bg); color:var(--text);
  font-family:"Segoe UI Variable Text","Segoe UI",system-ui,sans-serif; line-height:1.55; }
.wrap { max-width:1180px; margin:0 auto; padding:34px 22px 80px; }
.hero { display:flex; justify-content:space-between; gap:24px; align-items:flex-end;
  border:1px solid var(--border); background:linear-gradient(135deg, rgba(120,107,255,.13), rgba(23,34,56,.75));
  border-radius:22px; padding:26px 28px; box-shadow:0 24px 60px rgba(0,0,0,.35); }
.eyebrow { font-size:11px; letter-spacing:.22em; color:var(--cyan); font-weight:700; text-transform:uppercase; }
h1 { margin:6px 0 4px; font-size:30px; line-height:1.15; font-weight:700; word-break:break-word; }
.hero p { margin:0; color:var(--dim); font-size:13px; word-break:break-all; }
.score { min-width:150px; text-align:center; border:1px solid var(--border); border-radius:18px;
  padding:14px 18px; background:rgba(9,13,24,.45); }
.score .value { font-size:34px; font-weight:800; color:var(--green); line-height:1; }
.score .label { font-size:10px; letter-spacing:.16em; color:var(--muted); text-transform:uppercase; }
.badges { display:flex; flex-wrap:wrap; gap:8px; margin:18px 0 6px; }
.badge { font-size:12px; font-weight:600; padding:6px 12px; border-radius:999px;
  border:1px solid var(--border); background:var(--panel-soft); color:var(--text); }
.badge.accent { border-color:rgba(120,107,255,.5); background:var(--accent-soft); color:#C9C2FF; }
.badge.green { border-color:rgba(82,212,154,.45); background:rgba(82,212,154,.12); color:var(--green); }
.badge.yellow { border-color:rgba(245,199,107,.45); background:rgba(245,199,107,.10); color:var(--yellow); }
.badge.red { border-color:rgba(255,114,133,.45); background:rgba(255,114,133,.10); color:var(--red); }
.grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(230px,1fr)); gap:12px; margin-top:18px; }
.stat { background:var(--card); border:1px solid var(--border); border-radius:16px; padding:14px 16px; }
.stat .k { font-size:10px; letter-spacing:.14em; text-transform:uppercase; color:var(--muted); }
.stat .v { font-size:17px; font-weight:650; margin-top:3px; word-break:break-word; }
.stat .s { font-size:12px; color:var(--dim); margin-top:2px; word-break:break-all; }
section { margin-top:30px; }
h2 { font-size:18px; margin:0 0 12px; display:flex; align-items:center; gap:10px; }
h2::before { content:""; width:4px; height:18px; border-radius:4px; background:linear-gradient(180deg,var(--accent),var(--cyan)); }
h3 { font-size:14px; margin:18px 0 8px; color:var(--text); }
.panel { background:var(--panel); border:1px solid var(--border); border-radius:18px; padding:18px 20px; }
.panel + .panel { margin-top:12px; }
table { width:100%; border-collapse:collapse; font-size:13px; }
th { text-align:left; font-size:10px; letter-spacing:.12em; text-transform:uppercase; color:var(--muted); font-weight:700;
  padding:8px 10px; border-bottom:1px solid var(--border); }
td { padding:7px 10px; border-bottom:1px solid rgba(37,51,77,.55); vertical-align:top; word-break:break-word; }
tr:last-child td { border-bottom:none; }
code, .mono { font-family:var(--mono); font-size:12px; }
code { background:rgba(9,13,24,.65); border:1px solid rgba(37,51,77,.8); padding:1px 5px; border-radius:6px; }
.detections { display:grid; grid-template-columns:repeat(auto-fit,minmax(280px,1fr)); gap:12px; }
.det { background:var(--card); border:1px solid var(--border); border-left:3px solid var(--accent); border-radius:14px; padding:13px 15px; }
.det .head { display:flex; justify-content:space-between; gap:10px; align-items:center; }
.det .name { font-weight:650; font-size:14px; }
.det .cat { font-size:10px; text-transform:uppercase; letter-spacing:.1em; color:var(--muted); }
.det ul { margin:8px 0 0; padding-left:16px; color:var(--dim); font-size:12px; }
.conf { font-family:var(--mono); font-size:11px; color:var(--green); }
.paths { max-height:340px; overflow:auto; font-family:var(--mono); font-size:12px;
  background:rgba(9,13,24,.55); border:1px solid var(--border); border-radius:12px; padding:12px 14px; white-space:pre; color:#C6D2E6; }
details { border:1px solid var(--border); border-radius:12px; background:var(--panel-soft); margin-top:8px; overflow:hidden; }
summary { cursor:pointer; padding:10px 14px; font-weight:600; font-size:13px; user-select:none; }
summary::marker { color:var(--accent); }
details .body { padding:0 14px 12px; }
.bar { height:8px; background:rgba(9,13,24,.7); border-radius:999px; overflow:hidden; min-width:90px; }
.bar span { display:block; height:100%; border-radius:999px; background:linear-gradient(90deg,var(--accent),var(--cyan)); }
.bar.hot span { background:linear-gradient(90deg,var(--yellow),var(--red)); }
.muted { color:var(--muted); }
.dim { color:var(--dim); }
.tag { display:inline-block; padding:2px 8px; border-radius:999px; font-size:11px; background:var(--panel-soft); border:1px solid var(--border); }
.empty { color:var(--muted); font-size:13px; font-style:italic; }
.reco li { margin:5px 0; }
.footer { margin-top:44px; color:var(--muted); font-size:11px; text-align:center; }
@media (max-width:720px){ .hero{flex-direction:column;align-items:flex-start} h1{font-size:23px} }
@media print { body{background:#fff;color:#111} .panel,.stat,.det{background:#fff;border-color:#ccc} code{background:#f3f3f3} }
"""


def _badge(label: str, tone: str = "") -> str:
    css = f"badge {tone}".strip()
    return f'<span class="{css}">{_html_escape(str(label))}</span>'


def _format_size(size: int) -> str:
    value = float(size or 0)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024 or unit == "TB":
            return f"{value:.1f} {unit}" if unit != "B" else f"{int(value)} B"
        value /= 1024
    return f"{value:.1f} TB"


def _stat_card(key: str, value: Any, sub: str = "") -> str:
    sub_html = f'<div class="s">{_html_escape(str(sub))}</div>' if sub else ""
    return (f'<div class="stat"><div class="k">{_html_escape(key)}</div>'
            f'<div class="v">{_html_escape(str(value))}</div>{sub_html}</div>')


def _table(headers: Sequence[str], rows: Iterable[Sequence[Any]], empty: str = "Sem dados.") -> str:
    rows = list(rows)
    if not rows:
        return f'<p class="empty">{_html_escape(empty)}</p>'
    head = "".join(f"<th>{_html_escape(str(item))}</th>" for item in headers)
    body = []
    for row in rows:
        body.append("<tr>" + "".join(f"<td>{_html_escape(str(cell))}</td>" for cell in row) + "</tr>")
    return f"<table><thead><tr>{head}</tr></thead><tbody>{''.join(body)}</tbody></table>"


def _detections_html(detections: list[dict[str, Any]]) -> str:
    if not detections:
        return '<p class="empty">Nenhuma detecção.</p>'
    cards = []
    for detection in detections:
        evidence = "".join(f"<li>{_html_escape(item.get('text', ''))}</li>" for item in detection.get("evidence", [])[:8])
        category = CATEGORY_LABELS.get(detection.get("category", ""), detection.get("category", ""))
        cards.append(
            f'<div class="det" style="border-left-color:{_confidence_color(int(detection.get("confidence", 0)))}">'
            f'<div class="head"><div><div class="name">{_html_escape(detection.get("label", ""))}</div>'
            f'<div class="cat">{_html_escape(category)}</div></div>'
            f'<div class="conf">{int(detection.get("confidence", 0))}%</div></div>'
            f'<ul>{evidence}</ul></div>')
    return f'<div class="detections">{"".join(cards)}</div>'


def _confidence_color(confidence: int) -> str:
    if confidence >= 90:
        return "#52D49A"
    if confidence >= 75:
        return "#7CB8FF"
    if confidence >= 55:
        return "#F5C76B"
    return "#FF7285"


def render_html(report: dict[str, Any], artifacts: Optional[dict[str, Any]] = None) -> str:
    source = report.get("source", {})
    classification = report.get("classification", {})
    project = report.get("project", {})
    pe_info = source.get("pe") or {}
    dotnet = report.get("dotnet") or {}
    go = report.get("go") or {}
    rust = report.get("rust") or {}
    python_info = report.get("python") or {}
    unity = report.get("unity") or {}
    unreal = report.get("unreal") or {}
    electron = report.get("electron") or {}
    godot = report.get("godot") or {}
    java = report.get("java") or {}
    delphi = report.get("delphi") or {}
    native = report.get("native") or {}
    pdb = report.get("pdb") or {}
    strings = report.get("strings", {})
    stats = report.get("stats", {})
    hashes = source.get("hashes", {})
    name = source.get("name", "alvo")
    language = classification.get("language", "unknown")

    badges = [
        _badge(source.get("container_label", source.get("container", "?")), "accent"),
        _badge(f'{source.get("architecture", "?")} · {source.get("bitness", "?")} bits'),
        _badge(classification.get("language_label", language), "green"),
    ]
    if source.get("pe", {}).get("is_dll"):
        badges.append(_badge("DLL", "yellow"))
    if any(item.get("category") == "packer" for item in report.get("detections", [])):
        badges.append(_badge("Empacotado / protegido", "red"))
    if dotnet.get("metadata_parsed"):
        badges.append(_badge("Metadata CLR lida", "green"))

    stats_html = "".join([
        _stat_card("Linguagem", classification.get("language_label", language),
                   f'confiança {classification.get("confidence", 0)}%'),
        _stat_card("Formato", source.get("container_label", source.get("container", "?")),
                   f'{source.get("architecture", "?")} · {source.get("bitness", "?")} bits'),
        _stat_card("Tamanho", _format_size(int(source.get("size", 0))),
                   source.get("timestamp", "")),
        _stat_card("Tipo de projeto", project.get("project_type", "—"),
                   project.get("build_system", "")),
        _stat_card("Entrada", project.get("entry_point", "—"),
                   project.get("target_framework", "")),
        _stat_card("SHA-256", (hashes.get("sha256", "")[:24] + "…") if hashes.get("sha256") else "—",
                   (hashes.get("sha1", "")[:20] + "…") if hashes.get("sha1") else ""),
    ])

    identity_rows = []
    if pe_info:
        identity_rows.extend([
            ("Arquitetura", f'{pe_info.get("architecture")} ({pe_info.get("bitness")} bits)'),
            ("Subsistema", pe_info.get("subsystem", "")),
            ("Image base", pe_info.get("image_base", "")),
            ("Entry point RVA", pe_info.get("entry_point", "")),
            ("Linker", pe_info.get("linker", "")),
            ("Timestamp", pe_info.get("timestamp", "")),
        ])
        version = pe_info.get("version_info", {})
        if version.get("fixed"):
            fixed = version["fixed"]
            identity_rows.extend([
                ("Versão do arquivo", fixed.get("file_version", "")),
                ("Versão do produto", fixed.get("product_version", "")),
            ])
        for key, value in (version.get("strings") or {}).items():
            if value:
                identity_rows.append((key, value))
        native_bits = native
        if native_bits.get("compiler"):
            identity_rows.append(("Compilador", native_bits.get("compiler")))
        if native_bits.get("visual_studio"):
            identity_rows.append(("Visual Studio", native_bits.get("visual_studio")))
        if native_bits.get("crt"):
            identity_rows.append(("CRT", native_bits.get("crt")))
        if native_bits.get("gui"):
            identity_rows.append(("UI toolkit", ", ".join(native_bits["gui"])))
    if dotnet.get("detected"):
        assembly = dotnet.get("assembly", {})
        identity_rows.extend([
            ("Assembly .NET", f'{assembly.get("name", "")} {assembly.get("version", "")}'),
            ("Target framework", dotnet.get("target_framework", "") or "não declarado"),
            ("UI .NET", ", ".join(dotnet.get("ui_frameworks", [])) or "nenhuma referência"),
            ("Tipos / métodos", f'{dotnet.get("type_count", 0)} / {dotnet.get("method_count", 0)}'),
            ("P/Invoke", str(dotnet.get("pinvoke_count", 0))),
        ])
    if go.get("build_info") or go.get("functions"):
        identity_rows.extend([
            ("Módulo Go", go.get("module", {}).get("path", "")),
            ("Versão Go", go.get("go_version", "")),
            ("Funções Go", str(go.get("function_count", 0))),
        ])
    if rust.get("detected"):
        identity_rows.extend([
            ("rustc", rust.get("rustc_version", "")),
            ("Crates", str(len(rust.get("crates", [])))),
        ])
    if python_info.get("detected"):
        identity_rows.extend([
            ("Empacotador Python", python_info.get("flavor", "")),
            ("Versão Python", python_info.get("python_version", "")),
            ("Magic .pyc", ", ".join(python_info.get("pyc_versions", [])) or "—"),
        ])
    for label, data in (("Unity", unity), ("Unreal", unreal), ("Godot", godot), ("Java", java), ("Delphi", delphi)):
        if data.get("detected"):
            identity_rows.append((label, data.get("unity_version") or data.get("engine_version") or data.get("godot_version") or data.get("container") or data.get("version") or "detectado"))
    if pdb.get("ok"):
        identity_rows.append(("PDB", f'{pdb.get("symbol_count", 0)} símbolos · {pdb.get("source_count", 0)} fontes'))

    source_paths = project.get("source_paths", [])
    path_block = ""
    if source_paths:
        path_block = ('<section><h2>Caminhos de fonte e build</h2><div class="panel">'
                      f'<p class="dim">{len(source_paths)} caminhos recuperados de strings, PDB e metadados.</p>'
                      f'<details open><summary>Árvore reconstruída ({min(len(source_paths), 4000)} caminhos)</summary>'
                      f'<div class="body"><div class="paths">{_html_escape(build_tree(source_paths))}</div></div></details>'
                      '</div></section>')

    imports_rows = []
    for library in pe_info.get("imports", [])[:200]:
        functions = ", ".join((item.get("name") or f'#{item.get("ordinal")}') for item in library.get("functions", [])[:40])
        imports_rows.append((library.get("library", ""), functions or "—", "sim" if library.get("delay") else "não"))
    imports_html = ""
    if imports_rows:
        imports_html = ('<section><h2>Imports</h2><div class="panel"><details open><summary>'
                        f'{len(pe_info.get("imports", []))} bibliotecas importadas</summary><div class="body">'
                        + _table(["DLL", "Funções", "Delay"], imports_rows) + '</div></details></div></section>')

    exports_html = ""
    if pe_info.get("exports"):
        exports_html = ('<section><h2>Exports</h2><div class="panel"><details><summary>'
                        f'{len(pe_info.get("exports", []))} exports</summary><div class="body">'
                        + _table(["Ordinal", "Nome", "RVA"],
                                 [(item.get("ordinal"), item.get("name") or "—", hex(int(item.get("rva", 0))))
                                  for item in pe_info.get("exports", [])[:2000]])
                        + '</div></details></div></section>')

    sections_html = ""
    if pe_info.get("sections"):
        rows = []
        for section in pe_info["sections"]:
            entropy = float(section.get("entropy") or 0)
            width = max(2, int(entropy / 8 * 100))
            tone = "bar hot" if entropy >= 7.2 else "bar"
            rows.append((section.get("name"), section.get("virtual_size"), section.get("raw_size"),
                         f'{entropy:.2f}'))
        sections_html = ('<section><h2>Seções PE</h2><div class="panel">'
                         + _table(["Seção", "Virtual", "Bruto", "Entropia"], rows) + '</div></section>')

    resources_html = ""
    if pe_info.get("resources"):
        resources_html = ('<section><h2>Recursos PE</h2><div class="panel"><details><summary>'
                          f'{len(pe_info.get("resources", []))} recursos</summary><div class="body">'
                          + _table(["Tipo", "Nome", "Idioma", "Tamanho (bytes)"],
                                   [(item.get("type"), item.get("name"), item.get("language"), item.get("size"))
                                    for item in pe_info.get("resources", [])[:2000]])
                          + '</div></details></div></section>')

    categories = strings.get("categories", {})
    samples = strings.get("samples", {})
    string_details = []
    for key, count in sorted(categories.items(), key=lambda item: -item[1]):
        if not count:
            continue
        sample_items = samples.get(key, [])[:20]
        preview = "".join(f'<div class="mono">{_html_escape(_shorten(text, 220))}</div>' for text in sample_items)
        string_details.append(f'<details><summary>{_html_escape(key)} — {count}</summary>'
                              f'<div class="body">{preview or "<span class=\'muted\'>sem amostra</span>"}</div></details>')
    strings_html = ('<section><h2>Strings</h2><div class="panel">'
                    f'<p class="dim">{strings.get("count", 0)} strings extraídas · {strings.get("unique", 0)} únicas</p>'
                    + ("".join(string_details) or '<p class="empty">Sem strings.</p>') + '</div></section>')

    project_rows = []
    if project.get("build_files_found"):
        project_rows.extend([("Arquivos de build embutidos", item) for item in project["build_files_found"][:80]])
    if go.get("dependencies"):
        project_rows.extend([("Dependência Go", f'{item.get("path")} {item.get("version")}') for item in go["dependencies"][:80]])
    if rust.get("crates"):
        project_rows.extend([("Crate Rust", f'{item.get("name")} {item.get("version")}') for item in rust["crates"][:80]])
    if dotnet.get("assembly_references"):
        project_rows.extend([("Referência .NET", f'{item.get("name")} {item.get("version")}') for item in dotnet["assembly_references"][:80]])

    recommendations = "".join(f"<li>{_html_escape(item)}</li>" for item in report.get("recommendations", []))
    warnings_html = ""
    if report.get("warnings"):
        warnings_html = ('<section><h2>Avisos de análise</h2><div class="panel"><ul class="reco">'
                         + "".join(f"<li>{_html_escape(item)}</li>" for item in report["warnings"]) + '</ul></div></section>')

    artifacts_html = ""
    if artifacts and artifacts.get("files"):
        rows = [(item.get("file"), _format_size(int(item.get("size", 0))), item.get("kind", "")) for item in artifacts["files"][:500]]
        artifacts_html = ('<section><h2>Artefatos gerados</h2><div class="panel"><details><summary>'
                          f'{artifacts.get("count", len(artifacts["files"]))} arquivos em {_html_escape(artifacts.get("root", ""))}'
                          '</summary><div class="body">'
                          + _table(["Arquivo", "Tamanho", "Categoria"], rows) + '</div></details></div></section>')

    pdb_html = ""
    if pdb.get("ok") and (pdb.get("source_files") or pdb.get("symbols")):
        source_rows = [(item,) for item in pdb.get("source_files", [])[:1000]]
        pdb_html = ('<section><h2>PDB / símbolos</h2><div class="panel"><details><summary>'
                    f'{pdb.get("symbol_count", 0)} símbolos · {pdb.get("source_count", 0)} arquivos-fonte</summary><div class="body">'
                    + _table(["Arquivo-fonte"], source_rows) + '</div></details></div></section>')

    html_parts = [
        "<!doctype html><html lang=\"pt-BR\"><head><meta charset=\"utf-8\">",
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">",
        f"<title>{_html_escape(name)} — Universal Recovery</title><style>{HTML_CSS}</style></head><body><div class=\"wrap\">",
        '<header class="hero"><div>',
        '<div class="eyebrow">Utility Hub · Universal Recovery</div>',
        f"<h1>{_html_escape(name)}</h1>",
        f'<p>{_html_escape(source.get("path", ""))}</p>',
        "</div>",
        f'<div class="score"><div class="value">{int(classification.get("confidence", 0))}%</div><div class="label">confiança</div></div>',
        "</header>",
        f'<div class="badges">{"".join(badges)}</div>',
        f'<div class="grid">{stats_html}</div>',
        "<section><h2>Detecções</h2>" + _detections_html(report.get("detections", [])) + "</section>",
        "<section><h2>Identidade do binário</h2><div class=\"panel\">" + _table(["Campo", "Valor"], identity_rows, "Sem metadados de identidade.") + "</div></section>",
        "<section><h2>Reconstrução do projeto</h2><div class=\"panel\">"
        + _table(["Campo", "Valor"], [
            ("Nome sugerido", project.get("name", "")),
            ("Linguagem", project.get("language_label", "")),
            ("Tipo", project.get("project_type", "")),
            ("Build", project.get("build_system", "")),
            ("Target framework", project.get("target_framework", "") or "—"),
            ("Entrada", project.get("entry_point", "") or "—"),
            ("Caminhos de fonte", str(len(project.get("source_paths", [])))),
        ]) + "</div></section>",
        path_block,
        ("<section><h2>Build, dependências e referências</h2><div class=\"panel\">"
         + _table(["Categoria", "Item"], project_rows, "Nenhum arquivo de build ou dependência declarado.")
         + "</div></section>") if project_rows else "",
        imports_html,
        exports_html,
        sections_html,
        resources_html,
        pdb_html,
        strings_html,
        ("<section><h2>Próximos passos</h2><div class=\"panel\"><ul class=\"reco\">" + recommendations + "</ul></div></section>") if recommendations else "",
        warnings_html,
        artifacts_html,
        f'<div class="footer">Gerado por {_html_escape(APP_NAME)} · {_html_escape(report.get("generated_at", ""))} · schema {_html_escape(SCHEMA)}</div>',
        "</div></body></html>",
    ]
    return "\n".join(part for part in html_parts if part)


def render_markdown(report: dict[str, Any], artifacts: Optional[dict[str, Any]] = None) -> str:
    source = report.get("source", {})
    classification = report.get("classification", {})
    project = report.get("project", {})
    pe_info = source.get("pe") or {}
    dotnet = report.get("dotnet") or {}
    go = report.get("go") or {}
    rust = report.get("rust") or {}
    python_info = report.get("python") or {}
    unity = report.get("unity") or {}
    unreal = report.get("unreal") or {}
    godot = report.get("godot") or {}
    java = report.get("java") or {}
    delphi = report.get("delphi") or {}
    pdb = report.get("pdb") or {}
    strings = report.get("strings", {})
    hashes = source.get("hashes", {})
    lines = [
        f"# {source.get('name', 'Alvo')} — Universal Recovery", "",
        f"- **Formato:** {source.get('container_label', '')} ({source.get('architecture', '')}, {source.get('bitness', '')} bits)",
        f"- **Linguagem:** {classification.get('language_label', '')} (confiança {classification.get('confidence', 0)}%)",
        f"- **Projeto:** {project.get('project_type', '')} · {project.get('build_system', '')}",
        f"- **Entrada:** {project.get('entry_point', '—')}",
        f"- **Tamanho:** {source.get('size', 0)} bytes",
        f"- **SHA-256:** `{hashes.get('sha256', '')}`",
        "",
        "## Detecções", "",
    ]
    for detection in report.get("detections", []):
        category = CATEGORY_LABELS.get(detection.get("category", ""), detection.get("category", ""))
        lines.append(f"- **{detection.get('label')}** ({category}, {detection.get('confidence')}%)")
        for evidence in detection.get("evidence", [])[:4]:
            lines.append(f"  - {evidence.get('text', '')}")
    lines += ["", "## Identidade", ""]
    if pe_info:
        version = pe_info.get("version_info", {})
        lines += [
            f"- Arquitetura: {pe_info.get('architecture')} ({pe_info.get('bitness')} bits)",
            f"- Subsistema: {pe_info.get('subsystem')}",
            f"- Linker: {pe_info.get('linker')}",
            f"- Timestamp: {pe_info.get('timestamp')}",
        ]
        for key, value in (version.get("strings") or {}).items():
            if value:
                lines.append(f"- {key}: {value}")
    if dotnet.get("detected"):
        assembly = dotnet.get("assembly", {})
        lines += [
            f"- Assembly .NET: {assembly.get('name')} {assembly.get('version')}",
            f"- Target framework: {dotnet.get('target_framework') or 'não declarado'}",
            f"- Tipos: {dotnet.get('type_count', 0)} · Métodos: {dotnet.get('method_count', 0)}",
        ]
    for label, data in (("Unity", unity), ("Unreal", unreal), ("Godot", godot), ("Java", java), ("Delphi", delphi)):
        if data.get("detected"):
            lines.append(f"- {label}: detectado")
    if pdb.get("ok"):
        lines.append(f"- PDB: {pdb.get('symbol_count', 0)} símbolos · {pdb.get('source_count', 0)} fontes")
    lines += ["", "## Caminhos de fonte e build", ""]
    source_paths = project.get("source_paths", [])
    if source_paths:
        lines += ["```text", build_tree(source_paths), "```", ""]
    else:
        lines += ["Nenhum caminho de fonte embutido.", ""]
    if pe_info.get("imports"):
        lines += ["## Imports", "", "| DLL | Funções |", "| --- | --- |"]
        for library in pe_info["imports"][:120]:
            names = ", ".join((item.get("name") or f'#{item.get("ordinal")}') for item in library.get("functions", [])[:24])
            lines.append(f"| {_md_escape(library.get('library'))} | {_md_escape(names)} |")
        lines.append("")
    if pe_info.get("resources"):
        lines += ["## Recursos", "", "| Tipo | Nome | Tamanho |", "| --- | --- | --- |"]
        for item in pe_info["resources"][:500]:
            lines.append(f"| {_md_escape(item.get('type'))} | {_md_escape(item.get('name'))} | {item.get('size')} |")
        lines.append("")
    lines += ["## Strings", ""]
    for key, count in sorted(strings.get("categories", {}).items(), key=lambda item: -item[1]):
        lines.append(f"- {key}: {count}")
    lines += ["", "## Próximos passos", ""]
    for item in report.get("recommendations", []):
        lines.append(f"- {item}")
    if artifacts and artifacts.get("files"):
        lines += ["", "## Artefatos gerados", ""]
        for item in artifacts["files"][:300]:
            lines.append(f"- `{item.get('file')}` ({item.get('size', 0)} bytes)")
    if report.get("warnings"):
        lines += ["", "## Avisos", ""] + [f"- {item}" for item in report["warnings"]]
    lines += ["", f"Gerado por {APP_NAME} em {report.get('generated_at', '')}."]
    return "\n".join(lines) + "\n"


def render_readme(report: dict[str, Any], artifacts: Optional[dict[str, Any]] = None) -> str:
    source = report.get("source", {})
    classification = report.get("classification", {})
    project = report.get("project", {})
    lines = [
        "UTILITY HUB — UNIVERSAL RECOVERY",
        "=" * 42,
        "",
        f"Alvo........: {source.get('path', '')}",
        f"Formato.....: {source.get('container_label', '')} ({source.get('architecture', '')}, {source.get('bitness', '')} bits)",
        f"Linguagem...: {classification.get('language_label', '')} (confiança {classification.get('confidence', 0)}%)",
        f"Projeto.....: {project.get('project_type', '')}",
        f"Build.......: {project.get('build_system', '')}",
        f"Entrada.....: {project.get('entry_point', '—')}",
        f"SHA-256.....: {source.get('hashes', {}).get('sha256', '')}",
        "",
        "O QUE ESTE PACOTE CONTÉM",
        "- relatorio.html ........ relatório visual completo",
        "- relatorio.md .......... versão em Markdown",
        "- relatorio.json ........ dados estruturados",
        "- metadados/ ............ PE, .NET, Go, Rust, Python, PDB e frameworks",
        "- strings/ .............. strings e categorias (URLs, caminhos, DLLs, SQL)",
        "- recursos/ ............. recursos PE extraídos (ícones, versão, manifesto)",
        "- reconstrucao/ ......... esqueleto do projeto + instruções de decompilação",
        "- LEIA-ME.txt ........... este arquivo",
        "",
        "PRÓXIMOS PASSOS",
    ]
    for index, item in enumerate(report.get("recommendations", []), start=1):
        lines.append(f"{index}. {item}")
    lines += [
        "",
        "LEMBRETE",
        "Binários nativos compilados em release não preservam o fonte original.",
        "O pacote recupera tudo o que sobrevive ao build (metadados, símbolos, recursos,",
        "caminhos e dependências) e monta o esqueleto do projeto. O código-fonte real",
        "vem de decompilação assistida (ILSpy para .NET, JADX para Java, Ghidra/IDA",
        "para nativo) usando os artefatos deste diretório.",
        "",
    ]
    if artifacts and artifacts.get("files"):
        lines.append(f"Artefatos: {artifacts.get('count', len(artifacts['files']))} arquivos.")
    return "\n".join(lines) + "\n"


def _trim_dotnet(dotnet: dict[str, Any], max_types: int = 800) -> dict[str, Any]:
    if not dotnet:
        return {}
    trimmed = dict(dotnet)
    types = []
    for type_info in dotnet.get("types", [])[:max_types]:
        types.append({
            "full_name": type_info.get("full_name", ""),
            "extends": type_info.get("extends", ""),
            "visibility": type_info.get("visibility", ""),
            "flags": type_info.get("flags", ""),
            "nested_in": type_info.get("nested_in", 0),
            "methods": type_info.get("methods", [])[:200],
            "fields": type_info.get("fields", [])[:200],
        })
    trimmed["types"] = types
    trimmed["types_truncated"] = max(0, len(dotnet.get("types", [])) - len(types))
    return trimmed


def _artifact_inventory(root: Path, reconstruction_dir: Optional[Path],
                        progress: Optional[Callable[[str], None]] = None,
                        *, hash_files: bool = True) -> dict[str, Any]:
    files: list[dict[str, Any]] = []
    total = 0
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        try:
            size = path.stat().st_size
        except OSError:
            continue
        relative = path.relative_to(root).as_posix()
        kind = "report"
        if relative.startswith("reconstrucao/"):
            kind = "reconstruction"
        elif relative.startswith("metadados/"):
            kind = "metadata"
        elif relative.startswith("strings/"):
            kind = "strings"
        elif relative.startswith("recursos/"):
            kind = "resources"
        elif relative.startswith("zip_embutido/"):
            kind = "embedded"
        elif relative.startswith("pck/"):
            kind = "godot"
        elif relative.startswith("asar/"):
            kind = "electron"
        entry = {"file": relative, "size": size, "kind": kind}
        if hash_files and size <= 64 * 1024 * 1024:
            try:
                entry["sha256"] = _hash_file(path, ("sha256",))["sha256"]
            except (OSError, ValueError):
                pass
        files.append(entry)
        total += size
        if len(files) >= 20_000:
            break
    counts: dict[str, int] = {}
    for entry in files:
        counts[entry["kind"]] = counts.get(entry["kind"], 0) + 1
    return {
        "root": str(root),
        "reconstruction_dir": str(reconstruction_dir) if reconstruction_dir else "",
        "files": files,
        "count": len(files),
        "total_bytes": total,
        "counts": counts,
    }

def _detect_primary_language(*, container: str, clr: dict[str, Any], go: dict[str, Any],
                             rust: dict[str, Any], python_info: dict[str, Any],
                             unity: dict[str, Any], unreal: dict[str, Any],
                             electron: dict[str, Any], godot: dict[str, Any],
                             java_info: dict[str, Any], delphi: dict[str, Any],
                             autoit: dict[str, Any], pe: Optional[PEImage],
                             apphost: dict[str, Any]) -> tuple[str, int, list[str]]:
    evidence: list[str] = []
    if unity.get("detected") and unity.get("il2cpp"):
        return "unity_il2cpp", 96, [f"Unity IL2CPP: {', '.join(unity.get('sidecars', [])[:4]) or 'marcadores IL2CPP'}"]
    if clr.get("detected"):
        assembly = clr.get("assembly", {})
        confidence = 99 if clr.get("metadata_parsed") else 90
        evidence = [f"metadata CLR {clr.get('metadata_version', '')}".strip(),
                    f"assembly {assembly.get('name', '')} {assembly.get('version', '')}".strip()]
        if apphost.get("detected"):
            evidence.append("apphost nativo com assembly gerenciada")
        return "dotnet", confidence, evidence
    if apphost.get("detected"):
        return "dotnet", 92, ["apphost .NET: " + ", ".join(apphost.get("markers", [])[:3])]
    electron_strong = bool(electron.get("asar_paths")) or container == "Electron"
    if not electron_strong and pe is not None:
        electron_strong = any("chrome_elf" in library.library.lower() for library in pe.imports)
    if electron_strong and electron.get("detected"):
        return "electron", 93, [f"ASAR: {', '.join(electron.get('asar_paths', [])[:3])}" or "chrome_elf/Electron"]
    if python_info.get("detected"):
        return "python", 95, python_info.get("evidence", [])[:4] or [python_info.get("flavor", "Python")]
    if godot.get("detected"):
        return "godot", 94, [f"PCK: {len(godot.get('pck_ranges', []))}", godot.get("godot_version", "") or "marcadores Godot"]
    if go.get("found") or go.get("function_count"):
        confidence = 95 if go.get("found") else 82
        return "go", confidence, [f"buildinfo {go.get('format', '')}".strip(),
                                  f"{go.get('function_count', 0)} funções pclntab"]
    if rust.get("detected"):
        return "rust", 84, rust.get("evidence", [])[:4] or ["marcadores Rust"]
    if java_info.get("detected"):
        return "java", 92, [java_info.get("container", ""), f"{java_info.get('classes', 0)} classes"]
    java_imports = []
    if pe is not None:
        java_imports = [library.library for library in pe.imports
                        if re.search(r"^(?:jvm|java|jli)\.dll$", library.library, re.IGNORECASE)]
    if java_imports:
        return "java", 78, [f"importa {', '.join(java_imports[:3])}"]
    if unreal.get("detected"):
        return "unreal", 88, [unreal.get("engine_version", "") or "marcadores Unreal"]
    if delphi.get("detected"):
        return "delphi", 86, delphi.get("evidence", [])[:4] or ["marcadores Delphi/VCL"]
    if autoit.get("detected"):
        if autoit.get("detected") == "AutoHotkey (heurístico)":
            return "autohotkey", 55, ["marcadores AutoHotkey"]
        return "autoit", 92, [autoit.get("token", ""), autoit.get("version", "")]
    if unity.get("detected"):
        return "cpp", 70, ["runtime Unity sem CLR/IL2CPP identificado"]
    if container in {"PE", "ELF", "Mach-O"}:
        return "cpp", 72 if container == "PE" else 62, [f"binário nativo {container}"]
    return "unknown", 20, ["sem assinatura de runtime reconhecida"]


def _overlay_info(pe: Optional[PEImage]) -> dict[str, Any]:
    if pe is None or not pe.overlay_offset:
        return {}
    size = pe.file_size - pe.overlay_offset
    if size <= 0:
        return {}
    head = pe.read(pe.overlay_offset, 16)
    kind = "dados"
    if head.startswith(b"PK\x03\x04"):
        kind = "ZIP"
    elif head.startswith(b"MZ"):
        kind = "PE embutido"
    elif head.startswith(b"\x1f\x8b"):
        kind = "gzip"
    elif head.startswith(b"7z\xbc\xaf'\x1c"):
        kind = "7-Zip"
    return {"offset": pe.overlay_offset, "size": size, "type": kind}


def _collect_recommendations(language: str, detections: list[Detection], pdb: dict[str, Any],
                             dotnet: dict[str, Any], go: dict[str, Any]) -> list[str]:
    recommendations = list(ENGINE_RECOMMENDATIONS.get(language, ENGINE_RECOMMENDATIONS["unknown"]))
    protections = [item.label for item in detections if item.category in {"packer", "obfuscation"}]
    if protections:
        recommendations.insert(0, f"Remova/contorne a proteção antes da análise: {', '.join(dict.fromkeys(protections))}.")
    if dotnet.get("metadata_parsed") and dotnet.get("obfuscation_signals"):
        recommendations.insert(0, "Sinais de ofuscação .NET: rode de4dot antes do ILSpy.")
    if pdb.get("ok") and (pdb.get("symbol_count", 0) > 0 or pdb.get("source_count", 0) > 0):
        recommendations.insert(0, f"PDB carregado: {pdb.get('symbol_count', 0)} símbolos e {pdb.get('source_count', 0)} caminhos de fonte disponíveis.")
    if go.get("function_count"):
        recommendations.append("Funções Go já estão listadas em reconstrucao/FUNCOES.md.")
    return recommendations[:14]


def write_artifacts(report: dict[str, Any], destination: Path, *,
                    metadata: Optional[CLRMetadata] = None,
                    pe: Optional[PEImage] = None,
                    progress: Optional[Callable[[str], None]] = None) -> dict[str, Any]:
    root = Path(destination)
    root.mkdir(parents=True, exist_ok=True)
    source = report.get("source", {})
    warnings = report.setdefault("warnings", [])
    target_path = Path(source.get("path", ""))
    metadata_dir = root / "metadados"
    strings_dir = root / "strings"
    metadata_dir.mkdir(parents=True, exist_ok=True)
    strings_dir.mkdir(parents=True, exist_ok=True)

    def dump(name: str, payload: Any) -> None:
        try:
            (metadata_dir / name).write_text(
                json.dumps(_json_safe(payload), ensure_ascii=False, indent=2, default=str),
                encoding="utf-8", errors="replace")
        except (OSError, TypeError, ValueError) as exc:
            warnings.append(f"Falha ao gravar metadados/{name}: {exc}")

    if progress:
        progress("Gravando metadados da análise")
    if pe is not None:
        dump("pe.json", report.get("source", {}).get("pe", {}))
    if report.get("dotnet"):
        if metadata is not None and metadata.parsed:
            full = metadata.to_dict()
            if len(full.get("types", [])) > 5000:
                full["types_truncated"] = len(full["types"]) - 5000
                full["types"] = full["types"][:5000]
            dump("dotnet.json", full)
        else:
            dump("dotnet.json", report["dotnet"])
    for key in ("go", "rust", "python", "unity", "unreal", "electron", "godot",
                "java", "delphi", "autoit", "native", "pdb"):
        payload = report.get(key)
        if payload:
            dump(f"{key}.json", payload)
    version = report.get("source", {}).get("pe", {}).get("version_info", {})
    if version:
        dump("versao.json", version)
    manifest = report.get("source", {}).get("pe", {}).get("manifest", {})
    if manifest:
        dump("manifesto_embedado.json", manifest)

    if progress:
        progress("Gravando strings e categorias")
    strings = report.get("strings", {})
    strings_full = report.get("_strings_full")
    if strings_full:
        try:
            with (strings_dir / "strings.txt").open("w", encoding="utf-8", errors="replace") as handle:
                for item in strings_full[:400_000]:
                    handle.write(f"{int(item.get('offset', 0)):08X}\t{item.get('encoding', 'ascii')}\t{item.get('text', '')}\n")
        except OSError as exc:
            warnings.append(f"Falha ao gravar strings.txt: {exc}")
    try:
        (strings_dir / "categorias.json").write_text(
            json.dumps(_json_safe(strings.get("samples", {})), ensure_ascii=False, indent=2),
            encoding="utf-8", errors="replace")
    except OSError as exc:
        warnings.append(f"Falha ao gravar categorias.json: {exc}")

    if pe is not None:
        if progress:
            progress("Extraindo recursos PE")
        try:
            extract_pe_resources(pe, root / "recursos", progress)
        except (OSError, ValueError) as exc:
            warnings.append(f"Recursos PE não extraídos: {exc}")

    if progress:
        progress("Verificando contêineres embutidos")
    try:
        if target_path.is_file() and zipfile.is_zipfile(target_path):
            extract_embedded_zip(target_path, root / "zip_embutido", progress)
    except (OSError, ValueError) as exc:
        warnings.append(f"ZIP embutido não extraído: {exc}")

    godot = report.get("godot") or {}
    for index, pck in enumerate(godot.get("pck_ranges", [])[:3]):
        if progress:
            progress("Extraindo PCK do Godot")
        try:
            extract_pck(target_path, pck, root / "pck" / (f"pck_{index}" if index else "pck"), progress)
        except (OSError, ValueError) as exc:
            warnings.append(f"PCK {index} não extraído: {exc}")

    electron = report.get("electron") or {}
    for index, candidate in enumerate(electron.get("asar_paths", [])[:5]):
        asar_path = Path(candidate)
        if asar_path.is_file():
            if progress:
                progress(f"Extraindo ASAR: {asar_path.name}")
            try:
                extract_asar(asar_path, root / "asar" / _safe_component(asar_path.stem, f"asar_{index}"), progress)
            except (OSError, ValueError) as exc:
                warnings.append(f"ASAR {asar_path.name} não extraído: {exc}")

    if progress:
        progress("Montando esqueleto de reconstrução")
    try:
        write_reconstruction(root / "reconstrucao", report, metadata=metadata, pe=pe, progress=progress)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        warnings.append(f"Reconstrução incompleta: {exc}")

    if progress:
        progress("Gerando relatórios")
    initial_inventory = _artifact_inventory(root, root / "reconstrucao", progress, hash_files=False)
    readme = render_readme(report, initial_inventory)
    try:
        (root / "LEIA-ME.txt").write_text(readme, encoding="utf-8", errors="replace")
    except OSError as exc:
        warnings.append(f"Falha ao gravar LEIA-ME.txt: {exc}")
    inventory = _artifact_inventory(root, root / "reconstrucao", progress, hash_files=False)
    for name, content in (
        ("relatorio.html", render_html(report, inventory)),
        ("relatorio.md", render_markdown(report, inventory)),
    ):
        try:
            (root / name).write_text(content, encoding="utf-8", errors="replace")
        except OSError as exc:
            warnings.append(f"Falha ao gravar {name}: {exc}")
    report["artifacts"] = inventory
    try:
        payload = dict(report)
        payload.pop("_strings_full", None)
        payload.pop("artifacts", None)
        go_payload = dict(payload.get("go") or {})
        if len(go_payload.get("functions", [])) > 10_000:
            go_payload["functions_truncated"] = len(go_payload["functions"]) - 10_000
            go_payload["functions"] = go_payload["functions"][:10_000]
        payload["go"] = go_payload
        pdb_payload = dict(payload.get("pdb") or {})
        if len(pdb_payload.get("symbols", [])) > 2000:
            pdb_payload["symbols"] = pdb_payload["symbols"][:2000]
        payload["pdb"] = pdb_payload
        for pck_range in (payload.get("godot") or {}).get("pck_ranges", []):
            pck_range.pop("entries", None)
        (root / "relatorio.json").write_text(
            json.dumps(_json_safe(payload), ensure_ascii=False, indent=2, default=str),
            encoding="utf-8", errors="replace")
    except (OSError, TypeError, ValueError) as exc:
        warnings.append(f"Falha ao gravar relatorio.json: {exc}")
    final_inventory = _artifact_inventory(root, root / "reconstrucao", progress, hash_files=False)
    manifest_payload = {
        "schema": SCHEMA,
        "app": APP_NAME,
        "generated_at": report.get("generated_at", ""),
        "source": report.get("source", {}),
        "classification": report.get("classification", {}),
        "project": report.get("project", {}),
        "detections": report.get("detections", []),
        "stats": report.get("stats", {}),
        "recommendations": report.get("recommendations", []),
        "warnings": report.get("warnings", []),
        "artifacts": {
            "root": final_inventory["root"],
            "count": final_inventory["count"],
            "total_bytes": final_inventory["total_bytes"],
            "counts": final_inventory["counts"],
            "files": final_inventory["files"][:5000],
        },
    }
    try:
        (root / "manifesto.json").write_text(
            json.dumps(_json_safe(manifest_payload), ensure_ascii=False, indent=2, default=str),
            encoding="utf-8", errors="replace")
    except OSError as exc:
        warnings.append(f"Falha ao gravar manifesto.json: {exc}")
    final_inventory = _artifact_inventory(root, root / "reconstrucao", progress, hash_files=True)
    return final_inventory


@dataclass
class UniversalReport:
    data: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return self.data

    def __getitem__(self, key: str) -> Any:
        return self.data[key]

    def get(self, key: str, default: Any = None) -> Any:
        return self.data.get(key, default)

    @property
    def language(self) -> str:
        return self.data.get("classification", {}).get("language", "unknown")

    @property
    def language_label(self) -> str:
        return self.data.get("classification", {}).get("language_label", "")

    def summary_lines(self) -> list[str]:
        return [item for item in self.data.get("summary", [])]

    def write_artifacts(self, destination: Path, *,
                        progress: Optional[Callable[[str], None]] = None) -> dict[str, Any]:
        return write_artifacts(self.data, destination, progress=progress)


def analyze(target: str | Path, destination: Optional[str | Path] = None, *,
            progress: Optional[Callable[[str], None]] = None,
            probe_symbols: bool = True,
            extract_artifacts: bool = True) -> UniversalReport:
    """Analisa um executável/pacote e opcionalmente grava o pacote de reconstrução."""
    started = time.time()
    path = Path(target)
    if not path.exists():
        raise FileNotFoundError(f"Alvo não encontrado: {path}")
    if not path.is_file():
        raise ValueError(f"O alvo não é um arquivo: {path}")
    size = path.stat().st_size
    if size <= 0:
        raise ValueError("O arquivo está vazio.")
    warnings: list[str] = []
    progress = progress or (lambda _message: None)
    progress("Lendo cabeçalho e detectando o contêiner")
    with path.open("rb") as handle:
        head = handle.read(4096)
    container, container_label = detect_container(path, head, b"")
    data = _read_limited(path, 128 * 1024 * 1024)
    if container == "ZIP" and data:
        container, container_label = detect_container(path, head, data)

    architecture = "desconhecida"
    bitness = 0
    if container == "ELF":
        architecture, bitness = _elf_arch(data[:64])
    elif container == "Mach-O":
        architecture, bitness = _macho_arch(data[:64])

    pe: Optional[PEImage] = None
    pe_info: dict[str, Any] = {}
    if head[:2] == b"MZ":
        progress("Interpretando cabeçalhos PE")
        try:
            pe = PEImage(path)
            pe_info = pe.to_dict()
            architecture = pe.architecture
            bitness = pe.bitness
        except (ValueError, OSError) as exc:
            warnings.append(f"PE não interpretado: {exc}")
    if not pe_info and container == "PE":
        container = "Dados PE inválidos"
        container_label = "Cabeçalho MZ sem PE interpretável"

    progress("Extraindo strings")
    strings = extract_strings_from_file(path)
    categories = categorize_strings(strings)

    progress("Executando detectores de runtime e linguagem")
    clr_result: dict[str, Any] = {}
    clr_metadata: Optional[CLRMetadata] = None
    if pe is not None and pe.clr:
        try:
            clr_result, clr_metadata = analyze_dotnet(pe)
        except (ValueError, IndexError, struct.error, KeyError) as exc:
            warnings.append(f"Metadata CLR não interpretada: {exc}")
    apphost: dict[str, Any] = {"detected": False, "markers": [], "managed_assembly": "",
                               "assembly": {}}
    if pe is not None and not clr_result.get("detected"):
        imported = {library.library.lower() for library in pe.imports}
        import_markers = sorted(imported & {"hostfxr.dll", "hostpolicy.dll", "coreclr.dll",
                                            "nethost.dll", "singlefilehost.exe"})
        sample_lower = data[:8 * 1024 * 1024].decode("latin-1", errors="ignore").lower()
        text_markers = [marker for marker in ("hostfxr", "hostpolicy", "coreclr", "apphost",
                                              "singlefilehost")
                        if marker in sample_lower]
        apphost_signal = bool(import_markers) or bool(text_markers)
        sibling = path.with_suffix(".dll")
        sibling_clr: dict[str, Any] = {"detected": False}
        sibling_metadata: Optional[CLRMetadata] = None
        if apphost_signal and sibling.is_file() and sibling.resolve() != path.resolve():
            try:
                sibling_pe = PEImage(sibling)
                try:
                    sibling_clr, sibling_metadata = analyze_dotnet(sibling_pe)
                finally:
                    sibling_pe.close()
            except (OSError, ValueError, struct.error, IndexError) as exc:
                warnings.append(f"Apphost .NET: não consegui analisar {sibling.name}: {exc}")
        if apphost_signal:
            apphost = {
                "detected": True,
                "markers": import_markers or text_markers or ["apphost"],
                "managed_assembly": str(sibling) if sibling_clr.get("detected") else "",
                "assembly": sibling_clr.get("assembly", {}) if sibling_clr.get("detected") else {},
            }
            if sibling_clr.get("detected"):
                clr_result, clr_metadata = sibling_clr, sibling_metadata
                clr_result["apphost"] = str(path)
    go_build: dict[str, Any] = {}
    go_pcln: dict[str, Any] = {"functions": [], "packages": {}, "function_count": 0}
    if pe is not None:
        try:
            go_build = parse_go_buildinfo(pe, path, data)
            if go_build.get("found") or b"go build ID" in data[:64 * 1024 * 1024]:
                go_pcln = parse_go_pclntab(pe, data, path)
        except (ValueError, IndexError, struct.error) as exc:
            warnings.append(f"Metadados Go não interpretados: {exc}")
    go: dict[str, Any] = {
        **go_build,
        "functions": go_pcln.get("functions", []),
        "packages": go_pcln.get("packages", {}),
        "function_count": go_pcln.get("function_count", 0),
        "method": go_pcln.get("method", ""),
        "go_pcln_version": go_pcln.get("version", ""),
        "source_files": project_source_files(categories),
    }
    if go.get("found"):
        go["go_version"] = go.get("go_version") or _find_go_version(data)

    def safely(name: str, function: Callable[[], Any], fallback: Any) -> Any:
        try:
            return function()
        except (ValueError, IndexError, struct.error, KeyError, OSError, TypeError) as exc:
            warnings.append(f"{name}: {exc}")
            return fallback

    rust = safely("Analisador Rust", lambda: analyze_rust(data, strings), {"detected": False, "crates": [], "source_paths": []})
    python_info = safely("Analisador Python", lambda: analyze_python(data, pe, strings),
                         {"detected": False, "flavor": "", "evidence": [], "pyc_versions": []})
    unity = safely("Analisador Unity", lambda: analyze_unity(path, data),
                   {"detected": False, "sidecars": [], "metadata": {}})
    unreal = safely("Analisador Unreal", lambda: analyze_unreal(path, data),
                    {"detected": False, "markers": [], "pak": []})
    electron = safely("Analisador Electron", lambda: analyze_electron(path, data),
                      {"detected": False, "asar_paths": [], "manifest": {}})
    godot = safely("Analisador Godot", lambda: analyze_godot(path, data),
                   {"detected": False, "pck_ranges": [], "files": 0, "source_files": []})
    java_info = safely("Analisador Java", lambda: analyze_java(path, data),
                       {"detected": False, "container": "", "classes": 0, "dex": 0, "manifest": {}})
    delphi = safely("Analisador Delphi", lambda: analyze_delphi(data, pe, strings),
                    {"detected": False, "evidence": [], "forms": []})
    autoit = safely("Analisador AutoIt", lambda: analyze_autoit(data),
                    {"detected": False, "token": ""})
    native = safely("Analisador nativo", lambda: analyze_native(pe, data, strings) if pe else {},
                    {})

    pdb: dict[str, Any] = {"ok": False, "skipped": True, "symbols": [], "source_files": [],
                           "symbol_count": 0, "source_count": 0, "reason": "sem PDB referenciado"}
    pdb_candidates = [entry.get("pdb_path", "") for entry in (pe.debug_entries if pe else [])]
    adjacent_pdb = path.with_suffix(".pdb")
    if (probe_symbols and pe is not None and not clr_result.get("detected")
            and (any(pdb_candidates) or adjacent_pdb.is_file())):
        progress("Consultando símbolos PDB via dbghelp")
        pdb = probe_pdb(path)

    language, confidence, language_evidence = _detect_primary_language(
        container=container, clr=clr_result, go=go, rust=rust, python_info=python_info,
        unity=unity, unreal=unreal, electron=electron, godot=godot, java_info=java_info,
        delphi=delphi, autoit=autoit, pe=pe, apphost=apphost)
    language_label = LANGUAGE_LABELS.get(language, language)
    sample_text = data[:32 * 1024 * 1024].decode("latin-1", errors="ignore")
    if pe is not None and language == "cpp":
        folded_sample = sample_text.lower()
        bundle_hits = [marker for marker in ("hostfxr.dll", "hostpolicy.dll", "coreclr.dll",
                                             "singlefilehost", "dotnet_bundle_extract_base_dir")
                       if marker in folded_sample]
        if len(bundle_hits) >= 2:
            language = "dotnet"
            language_label = LANGUAGE_LABELS["dotnet"]
            confidence = 82
            language_evidence = [f"marcadores .NET single-file: {', '.join(bundle_hits[:4])}"]

    detection_list: list[Detection] = []
    _add_detection(detection_list, "formato", container_label, "format", 99,
                   [f"assinatura {container}"], {"container": container})
    _add_detection(detection_list, "linguagem", language_label, "language", confidence,
                   language_evidence, {"language": language})
    if apphost.get("detected"):
        apphost_evidence = list(apphost.get("markers", [])[:3])
        managed_name = Path(apphost.get("managed_assembly") or "").name
        if managed_name:
            apphost_evidence.append(managed_name)
        _add_detection(detection_list, "apphost_dotnet", ".NET apphost", "runtime", 92,
                       apphost_evidence, apphost)
    if architecture != "desconhecida":
        _add_detection(detection_list, "arquitetura", f"{architecture} · {bitness} bits", "format", 98,
                       [f"cabeçalho {container}"])
    if native.get("compiler"):
        _add_detection(detection_list, "compilador", native["compiler"], "runtime", 80,
                       [f"linker {native.get('linker', '?')}", str(native.get("visual_studio", ""))],
                       native)
    if pe is not None:
        try:
            detection_list.extend(_detect_packers(pe, categories, sample_text))
        except (ValueError, IndexError, struct.error) as exc:
            warnings.append(f"Detector de packers: {exc}")
    try:
        detection_list.extend(_detect_installers(sample_text, container_label))
    except (ValueError, IndexError) as exc:
        warnings.append(f"Detector de instaladores: {exc}")
    try:
        detection_list.extend(_framework_detections(
            pe, clr_result, python_info, unity, unreal, electron, godot, sample_text,
            electron.get("asar_paths", [])))
    except (ValueError, IndexError, KeyError) as exc:
        warnings.append(f"Detector de frameworks: {exc}")
    obfuscation_signals = dotnet_obfuscation_signals(clr_metadata) if clr_metadata else []
    obfuscation_signals += _dotnet_obfuscation(clr_metadata, detection_list)
    if python_info.get("flavor") == "PyArmor":
        obfuscation_signals.append("PyArmor protege o bytecode Python")
    if rust.get("detected") and not rust.get("rustc_version"):
        warnings.append("Rust detectado sem versão de rustc legível.")
    if obfuscation_signals:
        _add_detection(detection_list, "ofuscacao", "Sinais de ofuscação", "obfuscation", 78,
                       list(dict.fromkeys(obfuscation_signals))[:8])

    clr_report = dict(clr_result)
    if clr_report:
        clr_report["obfuscation_signals"] = list(dict.fromkeys(obfuscation_signals))
        clr_report = _trim_dotnet(clr_report, 400)

    version_strings = (pe_info.get("version_info") or {}).get("strings", {})
    identity = dict(pe_info)
    identity["product_name"] = version_strings.get("ProductName") or version_strings.get("FileDescription") or ""
    identity["description"] = version_strings.get("FileDescription") or version_strings.get("ProductName") or ""
    project = _build_project_info(path, container, language, identity, clr_report, go, rust,
                                  python_info, unity, unreal, electron, godot, java_info,
                                  delphi, pdb, categories, pe)
    if language == "dotnet" and not clr_report.get("detected"):
        project["project_type"] = "Aplicativo .NET single-file (bundle)"
        project["build_system"] = ".NET single-file bundle"
    if apphost.get("detected"):
        managed = apphost.get("managed_assembly") or ""
        project["project_type"] = "Aplicativo .NET (apphost nativo)"
        project["build_system"] = ".NET SDK / MSBuild"
        project["entry_point"] = "apphost nativo → assembly gerenciada"
        if managed:
            project["name"] = Path(managed).stem
            project["recovered_from"] = managed
    if language == "cpp" and pe is not None:
        project["entry_point"] = f"RVA 0x{pe.entry_point:X}"
        if pe.exports:
            named = [item["name"] for item in pe.exports if item.get("name")][:5]
            if named:
                project["entry_point"] = named[0]
    if pdb.get("ok"):
        project["source_paths"] = list(dict.fromkeys(
            list(project.get("source_paths", [])) + pdb.get("source_files", [])[:5000]))
    project["source_paths"] = project.get("source_paths", [])[:20_000]

    recommendations = _collect_recommendations(language, detection_list, pdb, clr_report, go)
    if language == "dotnet" and not clr_report.get("detected"):
        recommendations.insert(0, "Bundle .NET single-file: extraia os assemblies com o fluxo .NET do app antes de rodar o ILSpy.")
    if apphost.get("detected"):
        managed = Path(apphost.get("managed_assembly") or "").name
        if managed:
            recommendations.insert(0, f"Apphost .NET: rode o ILSpy em {managed}; o .exe apenas inicia o runtime.")
        else:
            recommendations.insert(0, "Apphost .NET: localize a assembly gerenciada que acompanha o .exe e descompile-a com o ILSpy.")

    hashes = _hash_file(path)
    timestamp = pe_info.get("timestamp") or _dt.datetime.fromtimestamp(path.stat().st_mtime).strftime("%Y-%m-%d %H:%M:%S")
    summary = [
        f"Linguagem: {language_label} (confiança {confidence}%)",
        f"Formato: {container_label} · {architecture} {bitness} bits",
        f"Projeto: {project.get('project_type', '—')} · {project.get('build_system', '—')}",
        f"SHA-256: {hashes.get('sha256', '')}",
        f"Detecções: {len(detection_list)} · Strings: {len(strings)}",
    ]
    stats = {
        "elapsed_seconds": round(time.time() - started, 3),
        "strings": len(strings),
        "unique_strings": len({item["text"] for item in strings}),
        "detections": len(detection_list),
        "source_paths": len(project.get("source_paths", [])),
        "imports": sum(len(library.functions) for library in pe.imports) if pe else 0,
        "exports": len(pe.exports) if pe else 0,
        "resources": len(pe.resources) if pe else 0,
        "pe_sections": len(pe.sections) if pe else 0,
        "file_size": size,
        "pdb_symbols": pdb.get("symbol_count", 0) if pdb.get("ok") else 0,
    }
    category_counts = {key: len(value) for key, value in categories.items()}
    samples = {key: [item["text"] for item in value[:25]] for key, value in categories.items()}
    report: dict[str, Any] = {
        "schema": SCHEMA,
        "app": APP_NAME,
        "generated_at": _dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "source": {
            "name": path.name, "stem": path.stem, "path": str(path.resolve()),
            "size": size, "hashes": hashes, "timestamp": timestamp,
            "container": container, "container_label": container_label,
            "architecture": architecture, "bitness": bitness,
            "pe": pe_info, "overlay": _overlay_info(pe),
        },
        "classification": {
            "language": language, "language_label": language_label,
            "confidence": confidence, "evidence": language_evidence,
            "project_type": project.get("project_type", ""),
            "build_system": project.get("build_system", ""),
            "target_framework": project.get("target_framework", ""),
            "entry_point": project.get("entry_point", ""),
        },
        "detections": [item.to_dict() for item in detection_list],
        "project": project,
        "dotnet": clr_report,
        "apphost": apphost,
        "go": go if (go.get("found") or go.get("functions")) else {},
        "rust": rust,
        "python": python_info,
        "unity": unity,
        "unreal": unreal,
        "electron": electron,
        "godot": godot,
        "java": java_info,
        "delphi": delphi,
        "autoit": autoit,
        "native": native,
        "pdb": pdb,
        "strings": {
            "count": len(strings), "unique": stats["unique_strings"],
            "categories": category_counts, "samples": samples,
        },
        "stats": stats,
        "recommendations": recommendations,
        "warnings": warnings,
        "summary": summary,
        "_strings_full": strings,
    }
    if destination and extract_artifacts:
        try:
            inventory = write_artifacts(report, Path(destination), metadata=clr_metadata, pe=pe, progress=progress)
            report["artifacts"] = inventory
            report.pop("_strings_full", None)
            stats["artifacts"] = inventory.get("count", 0)
            stats["elapsed_seconds"] = round(time.time() - started, 3)
            summary.append(f"Artefatos: {inventory.get('count', 0)} arquivos em {inventory.get('root', '')}")
        except (OSError, ValueError, TypeError, KeyError) as exc:
            warnings.append(f"Pacote de artefatos incompleto: {exc}")
    else:
        report.pop("_strings_full", None)
    if len(report.get("go", {}).get("functions", [])) > 20_000:
        report["go"]["functions"] = report["go"]["functions"][:20_000]
    if len(report.get("pdb", {}).get("symbols", [])) > 3000:
        report["pdb"]["symbols"] = report["pdb"]["symbols"][:3000]
    for pck_range in report.get("godot", {}).get("pck_ranges", []):
        pck_range.pop("entries", None)
    if pe is not None:
        try:
            pe.close()
        except OSError:
            pass
    return UniversalReport(report)


def project_source_files(categories: dict[str, list[dict[str, Any]]]) -> list[str]:
    paths = []
    for item in categories.get("caminhos_fonte", []):
        text = str(item.get("text", "")).strip()
        if text and _SOURCE_EXT_RE.search(text):
            paths.append(text)
    return list(dict.fromkeys(paths))[:10_000]


def analyze_file(target: str | Path, destination: Optional[str | Path] = None, **kwargs: Any) -> dict[str, Any]:
    return analyze(target, destination, **kwargs).to_dict()


def main(argv: Optional[Sequence[str]] = None) -> int:
    import argparse
    parser = argparse.ArgumentParser(
        prog="universal_recovery",
        description="Analisa qualquer executável e reconstrói o que sobrevive ao build.",
    )
    parser.add_argument("alvo", help="Arquivo .exe/.dll/.elf/.bin/.jar/.apk/.pyc/.asar/.zip")
    parser.add_argument("-o", "--out", default="", help="Diretório do pacote de reconstrução")
    parser.add_argument("--no-extract", action="store_true", help="Não grava artefatos; só analisa")
    parser.add_argument("--no-pdb", action="store_true", help="Não consulta símbolos PDB")
    parser.add_argument("--json", action="store_true", help="Imprime o relatório JSON completo")
    parser.add_argument("--quiet", action="store_true", help="Silencia o progresso")
    arguments = parser.parse_args(argv)
    def print_progress(message: str) -> None:
        if not arguments.quiet:
            print(f"[*] {message}", flush=True)
    destination = Path(arguments.out) if arguments.out else Path(str(arguments.alvo) + ".analise")
    try:
        report = analyze(arguments.alvo, destination,
                         progress=print_progress,
                         probe_symbols=not arguments.no_pdb,
                         extract_artifacts=not arguments.no_extract)
    except (FileNotFoundError, ValueError) as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return 1
    if arguments.json:
        payload = report.to_dict()
        payload.pop("_strings_full", None)
        print(json.dumps(_json_safe(payload), ensure_ascii=False, indent=2, default=str))
        return 0
    for line in report.summary_lines():
        print(f"    {line}")
    if report.get("warnings"):
        print("\nAvisos:")
        for warning in report["warnings"]:
            print(f"  - {warning}")
    if not arguments.no_extract:
        artifacts = report.get("artifacts", {})
        print(f"\nPacote: {artifacts.get('root', destination)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())