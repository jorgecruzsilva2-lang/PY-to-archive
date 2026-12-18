"""Leitura estática e portátil de metadados de executáveis.

O módulo não executa o arquivo analisado. Lê cabeçalhos e tabelas com limites
explícitos, registra endereços apenas quando consegue derivá-los dos dados do
arquivo e preserva erros de parsing como notas do relatório.

API principal:

    report = inspect_artifact(path)
    data = report.to_dict()

Não há dependências de terceiros. O parser PE concentra-se em metadados úteis
para triagem: cabeçalho COFF, optional header, diretórios, seções, imports,
exports, certificados, depuração e overlay. A saída nunca é apresentada como
descompilação nem como substituta do fonte original.
"""

from __future__ import annotations

import dataclasses
import datetime as _dt
import hashlib
import json
import math
import os
import re
import struct
import zipfile
from collections import Counter
from pathlib import Path
from typing import Any, BinaryIO, Iterable, Iterator, Optional, Sequence


MAX_SAMPLE_BYTES = 128 * 1024 * 1024
MAX_STRING_COUNT = 20_000
MAX_STRING_LENGTH = 4_096
DEFAULT_MIN_STRING_LENGTH = 5
CHUNK_SIZE = 1024 * 1024


MACHINE_NAMES = {
    0x014C: "x86",
    0x8664: "x86-64",
    0x01C0: "ARM",
    0x01C2: "Thumb",
    0x01C4: "ARMv7",
    0xAA64: "ARM64",
    0x0200: "IA64",
    0x5032: "RISC-V 32",
    0x5064: "RISC-V 64",
    0x5128: "RISC-V 128",
    0x6232: "LoongArch 32",
    0x6264: "LoongArch 64",
}

SUBSYSTEM_NAMES = {
    0: "Desconhecido",
    1: "Dispositivo",
    2: "Windows GUI",
    3: "Windows console",
    5: "OS/2 console",
    7: "POSIX console",
    9: "Windows CE GUI",
    10: "EFI application",
    11: "EFI boot service driver",
    12: "EFI runtime driver",
    13: "EFI ROM",
    14: "Xbox",
    16: "Windows boot application",
}

DLL_CHARACTERISTICS = {
    0x0020: "HIGH_ENTROPY_VA",
    0x0040: "DYNAMIC_BASE",
    0x0080: "FORCE_INTEGRITY",
    0x0100: "NX_COMPAT",
    0x0200: "NO_ISOLATION",
    0x0400: "NO_SEH",
    0x0800: "NO_BIND",
    0x1000: "APPCONTAINER",
    0x2000: "WDM_DRIVER",
    0x4000: "GUARD_CF",
    0x8000: "TERMINAL_SERVER_AWARE",
}

FILE_CHARACTERISTICS = {
    0x0001: "RELOCS_STRIPPED",
    0x0002: "EXECUTABLE_IMAGE",
    0x0004: "LINE_NUMS_STRIPPED",
    0x0008: "LOCAL_SYMS_STRIPPED",
    0x0020: "LARGE_ADDRESS_AWARE",
    0x0100: "32BIT_MACHINE",
    0x0200: "DEBUG_STRIPPED",
    0x1000: "SYSTEM",
    0x2000: "DLL",
    0x4000: "UP_SYSTEM_ONLY",
}

SECTION_CHARACTERISTICS = {
    0x00000020: "CODE",
    0x00000040: "INITIALIZED_DATA",
    0x00000080: "UNINITIALIZED_DATA",
    0x00000200: "INFO",
    0x00000800: "REMOVE",
    0x00001000: "COMDAT",
    0x00008000: "GPREL",
    0x00020000: "MEM_PURGEABLE",
    0x00040000: "MEM_LOCKED",
    0x00080000: "MEM_PRELOAD",
    0x00100000: "ALIGN_1BYTES",
    0x00200000: "ALIGN_2BYTES",
    0x00300000: "ALIGN_4BYTES",
    0x00400000: "ALIGN_8BYTES",
    0x00500000: "ALIGN_16BYTES",
    0x00600000: "ALIGN_32BYTES",
    0x00700000: "ALIGN_64BYTES",
    0x00800000: "ALIGN_128BYTES",
    0x00900000: "ALIGN_256BYTES",
    0x00A00000: "ALIGN_512BYTES",
    0x00B00000: "ALIGN_1024BYTES",
    0x00C00000: "ALIGN_2048BYTES",
    0x00D00000: "ALIGN_4096BYTES",
    0x00E00000: "ALIGN_8192BYTES",
    0x01000000: "LNK_NRELOC_OVFL",
    0x02000000: "MEM_DISCARDABLE",
    0x04000000: "MEM_NOT_CACHED",
    0x08000000: "MEM_NOT_PAGED",
    0x10000000: "MEM_SHARED",
    0x20000000: "MEM_EXECUTE",
    0x40000000: "MEM_READ",
    0x80000000: "MEM_WRITE",
}

DIRECTORY_NAMES = (
    "Export",
    "Import",
    "Resource",
    "Exception",
    "Certificate",
    "Base relocation",
    "Debug",
    "Architecture",
    "Global pointer",
    "TLS",
    "Load configuration",
    "Bound import",
    "IAT",
    "Delay import",
    ".NET/CLR",
    "Reserved",
)

IMPORT_RISK_HINTS = {
    "VirtualAlloc": "alocação de memória virtual",
    "VirtualProtect": "mudança de permissões de memória",
    "VirtualProtectEx": "mudança de permissões em outro processo",
    "WriteProcessMemory": "escrita de memória em outro processo",
    "ReadProcessMemory": "leitura de memória em outro processo",
    "CreateRemoteThread": "criação de thread em outro processo",
    "NtCreateThreadEx": "criação de thread via NT API",
    "OpenProcess": "abertura de processo",
    "CreateProcess": "criação de processo",
    "ShellExecute": "execução de comando ou arquivo",
    "WinExec": "execução de comando",
    "URLDownloadToFile": "download via URLMon",
    "InternetOpen": "acesso à API WinINet",
    "WinHttpOpen": "acesso à API WinHTTP",
    "CryptEncrypt": "criptografia via CryptoAPI",
    "CryptDecrypt": "descriptografia via CryptoAPI",
    "BCryptEncrypt": "criptografia via CNG",
    "RegSetValue": "alteração de registro do Windows",
    "RegCreateKey": "criação de chave de registro",
    "SetWindowsHookEx": "instalação de hook global ou de thread",
    "GetAsyncKeyState": "consulta de estado de teclado",
    "CreateService": "criação de serviço do Windows",
    "StartService": "inicialização de serviço do Windows",
    "IsDebuggerPresent": "consulta de depurador",
    "CheckRemoteDebuggerPresent": "consulta de depurador remoto",
}

STRING_PATTERNS = {
    "url": re.compile(r"\b(?:https?|ftp)://[^\s\x00\"'<>]{4,2048}", re.IGNORECASE),
    "email": re.compile(r"\b[A-Z0-9._%+-]{1,128}@[A-Z0-9.-]{1,190}\.[A-Z]{2,24}\b", re.IGNORECASE),
    "ipv4": re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"),
    "windows_path": re.compile(r"\b[A-Z]:\\[^\r\n\x00\"<>|]{3,512}", re.IGNORECASE),
    "unc_path": re.compile(r"\\\\[^\s\x00\"<>|]{3,512}"),
    "registry_path": re.compile(r"\b(?:HKLM|HKCU|HKCR|HKU|HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER)\\[^\r\n\x00]{3,512}", re.IGNORECASE),
    "domain": re.compile(r"(?<![@\w.-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|dev|app|co|uk|de|fr|ru|cn|jp|br|info|biz|xyz|site|online|local|test)\b", re.IGNORECASE),
}


class InspectionError(ValueError):
    """Raised when the requested artifact cannot be read at all."""


@dataclasses.dataclass
class SectionRecord:
    name: str
    virtual_address: int
    virtual_size: int
    raw_offset: int
    raw_size: int
    characteristics: int
    entropy: Optional[float] = None
    mapped_end_rva: Optional[int] = None
    file_end: Optional[int] = None
    file_range_valid: bool = False
    flags: list[str] = dataclasses.field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass
class DataDirectory:
    index: int
    name: str
    rva: int
    size: int
    file_offset: Optional[int] = None
    mapped: bool = False

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass
class ImportFunction:
    name: Optional[str]
    ordinal: Optional[int]
    hint: Optional[int] = None
    thunk_value: Optional[int] = None

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass
class ImportLibrary:
    name: str
    functions: list[ImportFunction] = dataclasses.field(default_factory=list)
    original_thunk_rva: int = 0
    first_thunk_rva: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "original_thunk_rva": self.original_thunk_rva,
            "first_thunk_rva": self.first_thunk_rva,
            "functions": [item.to_dict() for item in self.functions],
        }


@dataclasses.dataclass
class ExportFunction:
    ordinal: int
    name: Optional[str]
    rva: int
    forwarder: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass
class ArtifactReport:
    path: str
    file_name: str
    file_size: int
    created_at: str
    format: str
    hashes: dict[str, str] = dataclasses.field(default_factory=dict)
    entropy: Optional[float] = None
    architecture: Optional[str] = None
    details: dict[str, Any] = dataclasses.field(default_factory=dict)
    sections: list[SectionRecord] = dataclasses.field(default_factory=list)
    directories: list[DataDirectory] = dataclasses.field(default_factory=list)
    imports: list[ImportLibrary] = dataclasses.field(default_factory=list)
    exports: list[ExportFunction] = dataclasses.field(default_factory=list)
    strings: list[str] = dataclasses.field(default_factory=list)
    indicators: dict[str, list[str]] = dataclasses.field(default_factory=dict)
    import_hints: list[dict[str, str]] = dataclasses.field(default_factory=list)
    findings: list[dict[str, str]] = dataclasses.field(default_factory=list)
    notes: list[str] = dataclasses.field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Return JSON-compatible analysis data with deterministic key order."""
        return {
            "schema": "utilityhub.artifact-analysis.v1",
            "created_at": self.created_at,
            "file": {
                "path": self.path,
                "name": self.file_name,
                "size": self.file_size,
                "format": self.format,
                "hashes": dict(self.hashes),
                "entropy": self.entropy,
            },
            "architecture": self.architecture,
            "details": self.details,
            "sections": [item.to_dict() for item in self.sections],
            "directories": [item.to_dict() for item in self.directories],
            "imports": [item.to_dict() for item in self.imports],
            "exports": [item.to_dict() for item in self.exports],
            "strings": list(self.strings),
            "indicators": {key: list(values) for key, values in self.indicators.items()},
            "import_hints": [dict(item) for item in self.import_hints],
            "findings": [dict(item) for item in self.findings],
            "notes": list(self.notes),
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, indent=2)


class BoundedReader:
    """Bounds-checked little-endian reader over a seekable binary file."""

    def __init__(self, handle: BinaryIO, size: int):
        self.handle = handle
        self.size = size

    def read_at(self, offset: int, length: int) -> bytes:
        if offset < 0 or length < 0 or offset > self.size or length > self.size - offset:
            return b""
        self.handle.seek(offset)
        return self.handle.read(length)

    def u8(self, offset: int) -> Optional[int]:
        raw = self.read_at(offset, 1)
        return raw[0] if len(raw) == 1 else None

    def u16(self, offset: int) -> Optional[int]:
        raw = self.read_at(offset, 2)
        return struct.unpack("<H", raw)[0] if len(raw) == 2 else None

    def u32(self, offset: int) -> Optional[int]:
        raw = self.read_at(offset, 4)
        return struct.unpack("<I", raw)[0] if len(raw) == 4 else None

    def u64(self, offset: int) -> Optional[int]:
        raw = self.read_at(offset, 8)
        return struct.unpack("<Q", raw)[0] if len(raw) == 8 else None

    def c_string(self, offset: int, limit: int = 1024) -> str:
        if offset < 0 or offset >= self.size:
            return ""
        raw = self.read_at(offset, min(limit, self.size - offset))
        raw = raw.split(b"\0", 1)[0]
        return raw.decode("ascii", errors="replace").strip()


def _entropy(data: bytes) -> Optional[float]:
    if not data:
        return None
    counts = Counter(data)
    length = len(data)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def _entropy_stream(handle: BinaryIO, size: int, limit: int = MAX_SAMPLE_BYTES) -> Optional[float]:
    """Calculate entropy from a bounded sample without loading a whole file."""
    sample_size = min(size, limit)
    if sample_size <= 0:
        return None
    counts = [0] * 256
    remaining = sample_size
    handle.seek(0)
    while remaining:
        chunk = handle.read(min(CHUNK_SIZE, remaining))
        if not chunk:
            break
        remaining -= len(chunk)
        for value, count in Counter(chunk).items():
            counts[value] += count
    actual = sample_size - remaining
    if actual == 0:
        return None
    return -sum((count / actual) * math.log2(count / actual) for count in counts if count)


def _hashes_stream(handle: BinaryIO, algorithms: Sequence[str] = ("md5", "sha1", "sha256")) -> dict[str, str]:
    digesters = {name: hashlib.new(name) for name in algorithms}
    handle.seek(0)
    while True:
        chunk = handle.read(CHUNK_SIZE)
        if not chunk:
            break
        for digester in digesters.values():
            digester.update(chunk)
    return {name: digester.hexdigest() for name, digester in digesters.items()}


def _safe_fraction(value: Optional[float]) -> Optional[float]:
    if value is None or not math.isfinite(value):
        return None
    return round(value, 5)


def _read_capped_strings(handle: BinaryIO, file_size: int, minimum: int = DEFAULT_MIN_STRING_LENGTH,
                         maximum_count: int = MAX_STRING_COUNT,
                         maximum_bytes: int = MAX_SAMPLE_BYTES) -> tuple[list[str], bool]:
    """Extract printable ASCII and UTF-16LE runs from a bounded file prefix."""
    sample_size = min(file_size, maximum_bytes)
    handle.seek(0)
    remaining = sample_size
    strings: list[str] = []
    ascii_run = bytearray()
    wide_run = bytearray()
    truncated = file_size > sample_size

    def emit(buffer: bytearray, encoding: str) -> None:
        if len(strings) >= maximum_count:
            return
        if len(buffer) >= minimum:
            try:
                text = bytes(buffer[:MAX_STRING_LENGTH * (2 if encoding == "utf-16le" else 1)]).decode(
                    encoding, errors="ignore").strip()
            except (LookupError, UnicodeError):
                text = ""
            if len(text) >= minimum and text not in strings:
                strings.append(text)

    while remaining and len(strings) < maximum_count:
        chunk = handle.read(min(CHUNK_SIZE, remaining))
        if not chunk:
            break
        remaining -= len(chunk)
        for offset, byte in enumerate(chunk):
            if 0x20 <= byte <= 0x7E or byte in (0x09,):
                ascii_run.append(byte)
            else:
                emit(ascii_run, "ascii")
                ascii_run.clear()
            # UTF-16LE ASCII-like strings have printable low bytes and null highs.
            if offset % 2 == 0 and 0x20 <= byte <= 0x7E:
                wide_run.append(byte)
            elif offset % 2 == 1 and byte == 0:
                continue
            else:
                if len(wide_run) >= minimum:
                    try:
                        decoded = bytes(wide_run).decode("ascii", errors="ignore").strip()
                        if len(decoded) >= minimum and decoded not in strings:
                            strings.append(decoded)
                    except UnicodeError:
                        pass
                wide_run.clear()
        if len(strings) >= maximum_count:
            break
    emit(ascii_run, "ascii")
    if len(wide_run) >= minimum:
        decoded = bytes(wide_run).decode("ascii", errors="ignore").strip()
        if len(decoded) >= minimum and decoded not in strings:
            strings.append(decoded)
    return strings[:maximum_count], truncated


def _detect_format(prefix: bytes, suffix: str) -> str:
    if prefix.startswith(b"MZ"):
        return "Windows PE (MZ; cabeçalho PE a validar)"
    if prefix.startswith(b"\x7fELF"):
        return "ELF"
    if prefix[:4] in {
        b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe",
        b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe",
        b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca",
    }:
        return "Mach-O / universal binary"
    if prefix.startswith(b"PK\x03\x04"):
        return "ZIP"
    if prefix.startswith(b"%PDF-"):
        return "PDF"
    if prefix.startswith(b"SQLite format 3\0"):
        return "SQLite"
    if prefix.startswith(b"\0asm"):
        return "WebAssembly"
    if prefix.startswith(b"#!"):
        return "Script com shebang"
    suffix_map = {
        ".exe": "Executável Windows (assinatura não identificada)",
        ".dll": "Biblioteca Windows (assinatura não identificada)",
        ".sys": "Driver Windows (assinatura não identificada)",
        ".so": "Biblioteca ELF (assinatura não identificada)",
        ".dylib": "Biblioteca Mach-O (assinatura não identificada)",
        ".pyc": "Bytecode Python",
        ".py": "Fonte Python",
        ".cs": "Fonte C#",
        ".jar": "Java archive",
    }
    if suffix.lower() in suffix_map:
        return suffix_map[suffix.lower()]
    return "Arquivo binário ou formato desconhecido"


def _find_indicators(strings: Iterable[str]) -> dict[str, list[str]]:
    found: dict[str, list[str]] = {key: [] for key in STRING_PATTERNS}
    seen: dict[str, set[str]] = {key: set() for key in STRING_PATTERNS}
    for value in strings:
        for kind, pattern in STRING_PATTERNS.items():
            for match in pattern.finditer(value):
                item = match.group(0).rstrip(".,;:)")
                if item not in seen[kind]:
                    found[kind].append(item)
                    seen[kind].add(item)
                    if len(found[kind]) >= 500:
                        break
    return {kind: values for kind, values in found.items() if values}


def _decode_pe_name(raw: bytes) -> str:
    return raw.split(b"\0", 1)[0].decode("ascii", errors="replace").strip()


class PEParser:
    """Bounds-checked parser for selected PE/COFF metadata."""

    def __init__(self, reader: BoundedReader, file_size: int):
        self.reader = reader
        self.file_size = file_size
        self.sections: list[SectionRecord] = []
        self.directories: list[DataDirectory] = []
        self.is_pe32_plus = False
        self.pointer_size = 4
        self.image_base = 0
        self.size_of_headers = 0
        self.entry_point_rva = 0
        self.optional_offset = 0
        self.optional_size = 0
        self.section_table_offset = 0

    def parse(self) -> dict[str, Any]:
        dos = self.reader.read_at(0, 64)
        if len(dos) < 64 or dos[:2] != b"MZ":
            raise InspectionError("Cabeçalho DOS MZ inválido ou incompleto.")
        pe_offset = struct.unpack_from("<I", dos, 0x3C)[0]
        if pe_offset > self.file_size - 24:
            raise InspectionError("O endereço do cabeçalho PE está fora do arquivo.")
        signature = self.reader.read_at(pe_offset, 4)
        if signature != b"PE\0\0":
            raise InspectionError("A assinatura PE\0\0 não foi encontrada no endereço indicado pelo DOS header.")
        coff = self.reader.read_at(pe_offset + 4, 20)
        if len(coff) != 20:
            raise InspectionError("O cabeçalho COFF está truncado.")
        machine, section_count, timestamp, symbol_table, symbol_count, optional_size, characteristics = struct.unpack(
            "<HHIIIHH", coff)
        self.optional_offset = pe_offset + 24
        self.optional_size = optional_size
        self.section_table_offset = self.optional_offset + optional_size
        optional = self.reader.read_at(self.optional_offset, optional_size)
        if len(optional) != optional_size or optional_size < 2:
            raise InspectionError("O optional header está truncado.")
        magic = struct.unpack_from("<H", optional, 0)[0]
        if magic not in (0x10B, 0x20B):
            raise InspectionError(f"Optional header com magic não reconhecido: 0x{magic:04X}.")
        self.is_pe32_plus = magic == 0x20B
        self.pointer_size = 8 if self.is_pe32_plus else 4
        minimum = 112 if self.is_pe32_plus else 96
        if len(optional) < minimum:
            raise InspectionError("O optional header é menor que o tamanho mínimo para seu formato.")
        self.entry_point_rva = struct.unpack_from("<I", optional, 16)[0]
        if self.is_pe32_plus:
            self.image_base = struct.unpack_from("<Q", optional, 24)[0]
            directory_count_offset = 108
            directory_offset = 112
        else:
            self.image_base = struct.unpack_from("<I", optional, 28)[0]
            directory_count_offset = 92
            directory_offset = 96
        section_alignment, file_alignment = struct.unpack_from("<II", optional, 32)
        size_of_image, self.size_of_headers = struct.unpack_from("<II", optional, 56)
        subsystem, dll_characteristics = struct.unpack_from("<HH", optional, 68)
        checksum = struct.unpack_from("<I", optional, 64)[0]
        directory_count = struct.unpack_from("<I", optional, directory_count_offset)[0]
        directory_count = min(directory_count, 64, max(0, (len(optional) - directory_offset) // 8))
        self.directories = self._parse_directories(optional, directory_count, directory_offset)
        if section_count > 4096:
            raise InspectionError(f"Número de seções fora do limite esperado: {section_count}.")
        self.sections = self._parse_sections(section_count)
        version = self._parse_version(optional)
        details: dict[str, Any] = {
            "pe_offset": pe_offset,
            "machine": machine,
            "machine_name": MACHINE_NAMES.get(machine, f"Desconhecido (0x{machine:04X})"),
            "section_count": section_count,
            "timestamp_utc": self._timestamp(timestamp),
            "timestamp_unix": timestamp,
            "symbol_table_offset": symbol_table,
            "symbol_count": symbol_count,
            "optional_header_magic": magic,
            "optional_header_format": "PE32+" if self.is_pe32_plus else "PE32",
            "image_base": self.image_base,
            "entry_point_rva": self.entry_point_rva,
            "entry_point_file_offset": self.rva_to_offset(self.entry_point_rva),
            "section_alignment": section_alignment,
            "file_alignment": file_alignment,
            "size_of_image": size_of_image,
            "size_of_headers": self.size_of_headers,
            "checksum": checksum,
            "subsystem": subsystem,
            "subsystem_name": SUBSYSTEM_NAMES.get(subsystem, f"Desconhecido ({subsystem})"),
            "characteristics": characteristics,
            "characteristic_flags": _flags(characteristics, FILE_CHARACTERISTICS),
            "dll_characteristics": dll_characteristics,
            "dll_characteristic_flags": _flags(dll_characteristics, DLL_CHARACTERISTICS),
            "is_dll": bool(characteristics & 0x2000),
            "is_64_bit": self.is_pe32_plus,
            "version": version,
        }
        imports = self._parse_imports()
        exports = self._parse_exports()
        details["overlay"] = self._overlay_details()
        details["certificate_table"] = self._certificate_details()
        details["debug_records"] = self._debug_records()
        details["clr"] = self._clr_details()
        details["imports_summary"] = {
            "library_count": len(imports),
            "function_count": sum(len(item.functions) for item in imports),
        }
        details["exports_summary"] = {"function_count": len(exports)}
        return {
            "architecture": details["machine_name"],
            "details": details,
            "sections": self.sections,
            "directories": self.directories,
            "imports": imports,
            "exports": exports,
            "findings": self._findings(details),
        }

    @staticmethod
    def _timestamp(timestamp: int) -> Optional[str]:
        if not timestamp:
            return None
        try:
            return _dt.datetime.fromtimestamp(timestamp, tz=_dt.timezone.utc).isoformat()
        except (OverflowError, OSError, ValueError):
            return None

    def _parse_version(self, optional: bytes) -> dict[str, Any]:
        if len(optional) < 40:
            return {}
        linker_major, linker_minor = optional[2], optional[3]
        os_major, os_minor = struct.unpack_from("<HH", optional, 40)
        image_major, image_minor = struct.unpack_from("<HH", optional, 44)
        subsystem_major, subsystem_minor = struct.unpack_from("<HH", optional, 48)
        return {
            "linker": f"{linker_major}.{linker_minor}",
            "operating_system": f"{os_major}.{os_minor}",
            "image": f"{image_major}.{image_minor}",
            "subsystem": f"{subsystem_major}.{subsystem_minor}",
        }

    def _parse_directories(self, optional: bytes, count: int, offset: int) -> list[DataDirectory]:
        result = []
        for index in range(count):
            rva, size = struct.unpack_from("<II", optional, offset + index * 8)
            file_offset = None
            mapped = False
            if index == 4:  # Certificate Table uses a file offset, not an RVA.
                file_offset = rva if rva < self.file_size else None
                mapped = file_offset is not None
            elif rva:
                file_offset = self.rva_to_offset(rva)
                mapped = file_offset is not None
            result.append(DataDirectory(index, DIRECTORY_NAMES[index] if index < len(DIRECTORY_NAMES) else f"Directory {index}",
                                        rva, size, file_offset, mapped))
        return result

    def _parse_sections(self, count: int) -> list[SectionRecord]:
        result = []
        for index in range(count):
            offset = self.section_table_offset + index * 40
            raw = self.reader.read_at(offset, 40)
            if len(raw) != 40:
                break
            name = _decode_pe_name(raw[:8]) or f"section_{index}"
            virtual_size, virtual_address, raw_size, raw_offset = struct.unpack_from("<IIII", raw, 8)
            characteristics = struct.unpack_from("<I", raw, 36)[0]
            file_end = raw_offset + raw_size
            valid_range = raw_offset <= self.file_size and raw_size <= self.file_size - raw_offset
            entropy = None
            if valid_range and raw_size:
                entropy = _entropy(self.reader.read_at(raw_offset, min(raw_size, 16 * 1024 * 1024)))
            section = SectionRecord(
                name=name,
                virtual_address=virtual_address,
                virtual_size=virtual_size,
                raw_offset=raw_offset,
                raw_size=raw_size,
                characteristics=characteristics,
                entropy=_safe_fraction(entropy),
                mapped_end_rva=virtual_address + max(virtual_size, raw_size),
                file_end=file_end,
                file_range_valid=valid_range,
                flags=_flags(characteristics, SECTION_CHARACTERISTICS),
            )
            result.append(section)
        return result

    def rva_to_offset(self, rva: int) -> Optional[int]:
        """Map an RVA using this file's section table; headers map directly."""
        if rva < 0:
            return None
        if self.size_of_headers and rva < self.size_of_headers:
            return rva if rva < self.file_size else None
        for section in self.sections:
            span = max(section.virtual_size, section.raw_size)
            if section.virtual_address <= rva < section.virtual_address + span:
                delta = rva - section.virtual_address
                if delta >= section.raw_size:
                    return None  # Virtual-only tail has no file bytes.
                offset = section.raw_offset + delta
                return offset if 0 <= offset < self.file_size else None
        return None

    def _directory(self, index: int) -> Optional[DataDirectory]:
        return next((item for item in self.directories if item.index == index and item.rva and item.size), None)

    def _parse_imports(self) -> list[ImportLibrary]:
        directory = self._directory(1)
        if not directory or not directory.file_offset:
            return []
        result: list[ImportLibrary] = []
        descriptor_size = 20
        for index in range(min(directory.size // descriptor_size + 1, 8192)):
            offset = directory.file_offset + index * descriptor_size
            raw = self.reader.read_at(offset, descriptor_size)
            if len(raw) != descriptor_size:
                break
            original_thunk, timestamp, forwarder_chain, name_rva, first_thunk = struct.unpack("<IIIII", raw)
            if not any((original_thunk, timestamp, forwarder_chain, name_rva, first_thunk)):
                break
            name_offset = self.rva_to_offset(name_rva)
            library_name = self.reader.c_string(name_offset) if name_offset is not None else "<nome não mapeado>"
            library = ImportLibrary(library_name, original_thunk_rva=original_thunk,
                                    first_thunk_rva=first_thunk)
            thunk_rva = original_thunk or first_thunk
            library.functions = self._parse_thunks(thunk_rva)
            result.append(library)
        return result

    def _parse_thunks(self, thunk_rva: int) -> list[ImportFunction]:
        thunk_offset = self.rva_to_offset(thunk_rva)
        if thunk_offset is None:
            return []
        result = []
        width = self.pointer_size
        ordinal_mask = 1 << (width * 8 - 1)
        for index in range(16_384):
            raw = self.reader.read_at(thunk_offset + index * width, width)
            if len(raw) != width:
                break
            value = int.from_bytes(raw, "little")
            if value == 0:
                break
            if value & ordinal_mask:
                result.append(ImportFunction(None, value & 0xFFFF, None, value))
            else:
                name_offset = self.rva_to_offset(value)
                if name_offset is None:
                    result.append(ImportFunction("<nome não mapeado>", None, None, value))
                    continue
                hint = self.reader.u16(name_offset)
                name = self.reader.c_string(name_offset + 2) if hint is not None else ""
                result.append(ImportFunction(name or "<nome vazio>", None, hint, value))
        return result

    def _parse_exports(self) -> list[ExportFunction]:
        directory = self._directory(0)
        if not directory or not directory.file_offset:
            return []
        raw = self.reader.read_at(directory.file_offset, 40)
        if len(raw) != 40:
            return []
        fields = struct.unpack("<IIHHIIIIIII", raw)
        _, timestamp, major, minor, name_rva, ordinal_base, function_count, name_count, functions_rva, names_rva, ordinals_rva = fields
        function_count = min(function_count, 100_000)
        name_count = min(name_count, function_count, 100_000)
        functions_offset = self.rva_to_offset(functions_rva)
        names_offset = self.rva_to_offset(names_rva)
        ordinals_offset = self.rva_to_offset(ordinals_rva)
        if functions_offset is None:
            return []
        names_by_index: dict[int, str] = {}
        if names_offset is not None and ordinals_offset is not None:
            for index in range(name_count):
                name_rva_value = self.reader.u32(names_offset + index * 4)
                ordinal_index = self.reader.u16(ordinals_offset + index * 2)
                if name_rva_value is None or ordinal_index is None or ordinal_index >= function_count:
                    continue
                name_offset = self.rva_to_offset(name_rva_value)
                if name_offset is not None:
                    names_by_index[ordinal_index] = self.reader.c_string(name_offset)
        export_start, export_end = directory.rva, directory.rva + directory.size
        result = []
        for index in range(function_count):
            function_rva = self.reader.u32(functions_offset + index * 4)
            if function_rva is None or function_rva == 0:
                continue
            forwarder = None
            if export_start <= function_rva < export_end:
                forwarder_offset = self.rva_to_offset(function_rva)
                if forwarder_offset is not None:
                    forwarder = self.reader.c_string(forwarder_offset, 1024)
            result.append(ExportFunction(ordinal_base + index, names_by_index.get(index), function_rva, forwarder))
        return result

    def _overlay_details(self) -> dict[str, Any]:
        last_end = max([self.size_of_headers] + [section.raw_offset + section.raw_size
                                                 for section in self.sections if section.file_range_valid])
        if last_end > self.file_size:
            return {"present": False, "note": "O fim de seção calculado excede o tamanho do arquivo."}
        length = self.file_size - last_end
        return {"present": length > 0, "offset": last_end if length else None,
                "size": length, "sha256": self._range_hash(last_end, length) if length else None}

    def _range_hash(self, offset: int, size: int) -> str:
        digest = hashlib.sha256()
        remaining = size
        cursor = offset
        while remaining:
            chunk = self.reader.read_at(cursor, min(CHUNK_SIZE, remaining))
            if not chunk:
                break
            digest.update(chunk)
            remaining -= len(chunk)
            cursor += len(chunk)
        return digest.hexdigest()

    def _certificate_details(self) -> dict[str, Any]:
        directory = next((item for item in self.directories if item.index == 4), None)
        if not directory or not directory.rva or not directory.size:
            return {"present": False}
        offset, size = directory.rva, directory.size
        valid = offset <= self.file_size and size <= self.file_size - offset
        return {"present": True, "file_offset": offset, "size": size,
                "range_valid": valid,
                "sha256": self._range_hash(offset, size) if valid else None,
                "note": "A presença do diretório não verifica a confiança ou validade da assinatura."}

    def _debug_records(self) -> list[dict[str, Any]]:
        directory = self._directory(6)
        if not directory or not directory.file_offset:
            return []
        records = []
        for index in range(min(directory.size // 28, 4096)):
            raw = self.reader.read_at(directory.file_offset + index * 28, 28)
            if len(raw) != 28:
                break
            characteristics, timestamp, major, minor, kind, data_size, data_rva, data_offset = struct.unpack(
                "<IIHHIIII", raw)
            record = {"characteristics": characteristics, "timestamp": self._timestamp(timestamp),
                      "major_version": major, "minor_version": minor, "type": kind,
                      "data_size": data_size, "data_rva": data_rva, "data_file_offset": data_offset}
            if kind == 2 and data_offset and data_size >= 24:
                codeview = self.reader.read_at(data_offset, min(data_size, 4096))
                if codeview.startswith(b"RSDS") and len(codeview) >= 24:
                    guid = codeview[4:20]
                    age = struct.unpack_from("<I", codeview, 20)[0]
                    pdb = codeview[24:].split(b"\0", 1)[0].decode("utf-8", errors="replace")
                    record["pdb"] = {"guid": guid.hex(), "age": age, "path": pdb}
                elif codeview.startswith(b"NB10") and len(codeview) >= 16:
                    record["pdb"] = {"signature": "NB10", "path": codeview[16:].split(b"\0", 1)[0].decode("utf-8", errors="replace")}
            records.append(record)
        return records

    def _clr_details(self) -> dict[str, Any]:
        directory = self._directory(14)
        if not directory or not directory.file_offset:
            return {"present": False}
        offset = directory.file_offset
        raw = self.reader.read_at(offset, 72)
        if len(raw) < 20:
            return {"present": True, "header_mapped": False}
        cb, major, minor, metadata_rva, metadata_size, flags, entry = struct.unpack_from("<IHHIIII", raw, 0)
        metadata_offset = self.rva_to_offset(metadata_rva)
        strong_name_rva, strong_name_size = struct.unpack_from("<II", raw, 32) if len(raw) >= 40 else (0, 0)
        return {
            "present": True,
            "header_size": cb,
            "runtime_version": f"{major}.{minor}",
            "metadata_rva": metadata_rva,
            "metadata_size": metadata_size,
            "metadata_file_offset": metadata_offset,
            "flags": flags,
            "entry_point_token_or_rva": entry,
            "strong_name_rva": strong_name_rva,
            "strong_name_size": strong_name_size,
            "header_mapped": metadata_offset is not None,
        }

    def _findings(self, details: dict[str, Any]) -> list[dict[str, str]]:
        findings: list[dict[str, str]] = []
        overlay = details.get("overlay", {})
        if overlay.get("present"):
            findings.append({"level": "info", "title": "Dados após as seções", "detail":
                             f"O arquivo contém {overlay.get('size', 0):,} bytes após a última seção mapeada."})
        for section in self.sections:
            if not section.file_range_valid:
                findings.append({"level": "warning", "title": "Seção fora do arquivo", "detail":
                                 f"A seção {section.name} declara um intervalo bruto que excede o tamanho do arquivo."})
            if section.entropy is not None and section.entropy >= 7.2 and section.raw_size >= 4096:
                findings.append({"level": "review", "title": "Entropia elevada em seção", "detail":
                                 f"A seção {section.name} tem entropia {section.entropy:.3f}; isso pode ocorrer em dados compactados ou criptografados."})
            if "MEM_WRITE" in section.flags and "MEM_EXECUTE" in section.flags:
                findings.append({"level": "review", "title": "Seção gravável e executável", "detail":
                                 f"A seção {section.name} tem permissões de escrita e execução."})
        if details.get("entry_point_file_offset") is None:
            findings.append({"level": "warning", "title": "Entry point não mapeado", "detail":
                             "O RVA do entry point não pertence a bytes presentes nas seções do arquivo."})
        if not details.get("dll_characteristics", 0) & 0x0040:
            findings.append({"level": "info", "title": "DYNAMIC_BASE ausente", "detail":
                             "O bit DYNAMIC_BASE não está definido no optional header."})
        if not details.get("dll_characteristics", 0) & 0x0100:
            findings.append({"level": "info", "title": "NX_COMPAT ausente", "detail":
                             "O bit NX_COMPAT não está definido no optional header."})
        if details.get("is_dll"):
            findings.append({"level": "info", "title": "Biblioteca PE", "detail": "O cabeçalho COFF marca o arquivo como DLL."})
        return findings


def _flags(value: int, mapping: dict[int, str]) -> list[str]:
    return [name for flag, name in mapping.items() if value & flag]


def _format_extra(reader: BoundedReader, prefix: bytes, suffix: str, size: int) -> tuple[str, dict[str, Any], list[dict[str, str]]]:
    """Return conservative format-specific facts for common non-PE files."""
    if prefix.startswith(b"\x7fELF") and len(prefix) >= 20:
        elf_class = prefix[4]
        byte_order = prefix[5]
        endianness = "little" if byte_order == 1 else "big" if byte_order == 2 else "unknown"
        if endianness != "unknown":
            code = "<" if endianness == "little" else ">"
            machine = struct.unpack_from(code + "H", prefix, 18)[0]
            machine_name = {3: "x86", 8: "MIPS", 20: "PowerPC", 21: "PowerPC64", 40: "ARM", 62: "x86-64", 183: "ARM64", 243: "RISC-V"}.get(machine, f"ELF machine {machine}")
            return "ELF", {"class": {1: "32-bit", 2: "64-bit"}.get(elf_class, f"unknown ({elf_class})"),
                            "endianness": endianness, "machine": machine, "machine_name": machine_name,
                            "abi_version": prefix[8]}, []
        return "ELF", {"class_byte": elf_class, "endianness_byte": byte_order}, []
    magic = prefix[:4]
    macho_magic = {
        b"\xfe\xed\xfa\xce": ("big", 32), b"\xce\xfa\xed\xfe": ("little", 32),
        b"\xfe\xed\xfa\xcf": ("big", 64), b"\xcf\xfa\xed\xfe": ("little", 64),
    }
    if magic in macho_magic and len(prefix) >= 12:
        endian, bits = macho_magic[magic]
        machine = int.from_bytes(prefix[4:8], endian)
        cpu = {7: "x86", 0x01000007: "x86-64", 12: "ARM", 0x0100000C: "ARM64", 18: "PowerPC", 0x01000012: "PowerPC64"}.get(machine, f"CPU type {machine}")
        file_type = int.from_bytes(prefix[12:16], endian) if len(prefix) >= 16 else None
        return "Mach-O", {"class": f"{bits}-bit", "endianness": endian,
                           "cpu_type": machine, "cpu_name": cpu, "file_type": file_type}, []
    if magic in (b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca") and len(prefix) >= 8:
        endian = "big" if magic == b"\xca\xfe\xba\xbe" else "little"
        count = int.from_bytes(prefix[4:8], endian)
        return "Mach-O universal", {"architecture_count": count}, []
    if prefix.startswith(b"PK\x03\x04"):
        details = {"valid_zip": False, "member_count": None}
        try:
            # zipfile checks central-directory bounds and does not extract members.
            path_handle = reader.handle
            file_name = getattr(path_handle, "name", None)
            if file_name and isinstance(file_name, (str, bytes, os.PathLike)):
                with zipfile.ZipFile(file_name) as archive:
                    details["valid_zip"] = True
                    details["member_count"] = len(archive.infolist())
                    details["comment_bytes"] = len(archive.comment)
        except (OSError, zipfile.BadZipFile, RuntimeError):
            pass
        return "ZIP", details, []
    if prefix.startswith(b"%PDF-"):
        version = prefix[5:12].splitlines()[0].decode("ascii", errors="replace").strip()
        return "PDF", {"version": version}, []
    if prefix.startswith(b"SQLite format 3\0"):
        page_size = int.from_bytes(prefix[16:18], "big") if len(prefix) >= 18 else None
        return "SQLite", {"page_size": 65536 if page_size == 1 else page_size,
                          "write_version": prefix[18] if len(prefix) > 18 else None,
                          "read_version": prefix[19] if len(prefix) > 19 else None}, []
    if prefix.startswith(b"\0asm") and len(prefix) >= 8:
        version = int.from_bytes(prefix[4:8], "little")
        return "WebAssembly", {"version": version}, []
    if prefix.startswith(b"MZ"):
        return "Windows PE (MZ; cabeçalho PE inválido)", {}, [{"level": "warning", "title": "PE incompleto", "detail": "Há assinatura MZ, mas o cabeçalho PE não pôde ser analisado."}]
    return _detect_format(prefix, suffix), {}, []


def inspect_artifact(path: str | os.PathLike[str], *, extract_strings: bool = True,
                     min_string_length: int = DEFAULT_MIN_STRING_LENGTH,
                     max_strings: int = MAX_STRING_COUNT) -> ArtifactReport:
    """Inspect a file without executing it and return normalized metadata.

    Hashing reads the entire file in chunks. Entropy and strings use the first
    ``MAX_SAMPLE_BYTES`` bytes to keep response time and memory predictable.
    A SHA-256 is calculated for the whole target, not only for that sample.
    """
    target = Path(path).expanduser().resolve()
    try:
        stat = target.stat()
    except OSError as exc:
        raise InspectionError(f"Não foi possível acessar o arquivo: {exc}") from exc
    if not target.is_file():
        raise InspectionError("O caminho informado não é um arquivo regular.")
    file_size = stat.st_size
    try:
        handle = target.open("rb")
    except OSError as exc:
        raise InspectionError(f"Não foi possível abrir o arquivo: {exc}") from exc
    with handle:
        reader = BoundedReader(handle, file_size)
        prefix = reader.read_at(0, min(4096, file_size))
        hashes = _hashes_stream(handle)
        entropy = _safe_fraction(_entropy_stream(handle, file_size))
        strings: list[str] = []
        truncated_strings = False
        if extract_strings:
            strings, truncated_strings = _read_capped_strings(
                handle, file_size, max(3, min_string_length), max(0, min(max_strings, MAX_STRING_COUNT)))
        format_name = _detect_format(prefix, target.suffix)
        architecture = None
        details: dict[str, Any] = {}
        sections: list[SectionRecord] = []
        directories: list[DataDirectory] = []
        imports: list[ImportLibrary] = []
        exports: list[ExportFunction] = []
        findings: list[dict[str, str]] = []
        if prefix.startswith(b"MZ"):
            try:
                pe_result = PEParser(reader, file_size).parse()
                format_name = "Windows PE"
                architecture = pe_result["architecture"]
                details = pe_result["details"]
                sections = pe_result["sections"]
                directories = pe_result["directories"]
                imports = pe_result["imports"]
                exports = pe_result["exports"]
                findings.extend(pe_result["findings"])
            except (InspectionError, struct.error, OverflowError, ValueError) as exc:
                findings.append({"level": "warning", "title": "Cabeçalhos PE incompletos", "detail": str(exc)})
        else:
            format_name, details, extra_findings = _format_extra(reader, prefix, target.suffix, file_size)
            findings.extend(extra_findings)
            architecture = details.get("machine_name") or details.get("cpu_name")
        indicators = _find_indicators(strings)
        import_hints = []
        for library in imports:
            for function in library.functions:
                name = function.name or ""
                for token, explanation in IMPORT_RISK_HINTS.items():
                    if token.lower() in name.lower():
                        import_hints.append({"library": library.name, "function": name, "detail": explanation})
        if truncated_strings:
            findings.append({"level": "info", "title": "Strings limitadas", "detail":
                             f"A extração leu até {MAX_SAMPLE_BYTES:,} bytes e/ou atingiu o limite de {max_strings:,} strings."})
        for indicator, values in indicators.items():
            if values:
                findings.append({"level": "review", "title": f"Indicadores: {indicator}", "detail":
                                 f"Foram encontrados {len(values)} valores deste tipo em strings imprimíveis."})
        if import_hints:
            findings.append({"level": "review", "title": "Imports para revisão", "detail":
                             f"{len(import_hints)} nome(s) de função correspondem a padrões descritivos de revisão."})
        notes = [
            "Inspeção estática: o arquivo não foi executado.",
            "Strings, imports e permissões são indícios contextuais; não determinam sozinhos o comportamento do programa.",
            "A análise não valida assinatura digital, reputação, comportamento em execução nem o fonte original.",
        ]
        if file_size > MAX_SAMPLE_BYTES:
            notes.append(f"Entropia e strings usam uma amostra de no máximo {MAX_SAMPLE_BYTES:,} bytes; hashes cobrem o arquivo inteiro.")
        created = _dt.datetime.now().astimezone().isoformat(timespec="seconds")
        return ArtifactReport(
            path=str(target), file_name=target.name, file_size=file_size,
            created_at=created, format=format_name, hashes=hashes, entropy=entropy,
            architecture=architecture, details=details, sections=sections,
            directories=directories, imports=imports, exports=exports,
            strings=strings, indicators=indicators, import_hints=import_hints,
            findings=findings, notes=notes,
        )


def inspect_many(paths: Iterable[str | os.PathLike[str]], *, stop_on_error: bool = False,
                 extract_strings: bool = True) -> list[dict[str, Any]]:
    """Inspect multiple files, retaining per-file errors as records."""
    results: list[dict[str, Any]] = []
    for raw_path in paths:
        path = str(raw_path)
        try:
            results.append({"path": path, "ok": True,
                            "analysis": inspect_artifact(raw_path, extract_strings=extract_strings).to_dict()})
        except (OSError, InspectionError, ValueError) as exc:
            if stop_on_error:
                raise
            results.append({"path": path, "ok": False, "error": str(exc)})
    return results


def summarize_report(report: ArtifactReport | dict[str, Any]) -> list[str]:
    """Return short human-readable lines suitable for a GUI summary panel."""
    data = report.to_dict() if isinstance(report, ArtifactReport) else report
    file_data = data.get("file", {})
    details = data.get("details", {})
    lines = [
        f"Arquivo: {file_data.get('name', '—')}",
        f"Formato: {file_data.get('format', '—')}",
        f"Tamanho: {file_data.get('size', 0):,} bytes",
        f"SHA-256: {file_data.get('hashes', {}).get('sha256', '—')}",
    ]
    if data.get("architecture"):
        lines.append(f"Arquitetura: {data['architecture']}")
    if details.get("entry_point_rva") is not None:
        lines.append(f"Entry point RVA: 0x{details['entry_point_rva']:X}")
        offset = details.get("entry_point_file_offset")
        lines.append(f"Entry point no arquivo: {f'0x{offset:X}' if offset is not None else 'não mapeado'}")
    if details.get("section_count") is not None:
        lines.append(f"Seções: {details['section_count']}")
    if details.get("imports_summary"):
        summary = details["imports_summary"]
        lines.append(f"Imports: {summary.get('library_count', 0)} bibliotecas, {summary.get('function_count', 0)} funções")
    if details.get("exports_summary"):
        lines.append(f"Exports: {details['exports_summary'].get('function_count', 0)}")
    indicators = data.get("indicators", {})
    if indicators:
        lines.append("Indicadores em strings: " + ", ".join(f"{key} {len(value)}" for key, value in indicators.items()))
    lines.append(f"Achados para revisão: {len(data.get('findings', []))}")
    return lines


def main(argv: Optional[Sequence[str]] = None) -> int:
    """Small standalone entry point for command-line artifact inspection."""
    import argparse
    import sys

    parser = argparse.ArgumentParser(description="Inspeciona metadados sem executar o arquivo.")
    parser.add_argument("files", nargs="+", help="Arquivos para inspecionar")
    parser.add_argument("--no-strings", action="store_true", help="Pula a extração de strings")
    parser.add_argument("--json", action="store_true", help="Emite JSON completo no stdout")
    parser.add_argument("--output", help="Salva JSON em um arquivo")
    arguments = parser.parse_args(argv)
    records = inspect_many(arguments.files, extract_strings=not arguments.no_strings)
    if arguments.json:
        output = json.dumps(records, ensure_ascii=False, indent=2)
        print(output)
    else:
        for record in records:
            print(f"\n{'=' * 72}\n{record['path']}")
            if not record["ok"]:
                print("Erro:", record["error"])
                continue
            report = record["analysis"]
            for line in summarize_report(report):
                print(line)
            for finding in report.get("findings", []):
                print(f"[{finding['level']}] {finding['title']}: {finding['detail']}")
    if arguments.output:
        output_path = Path(arguments.output).expanduser().resolve()
        output_path.parent.mkdir(parents=True, exist_ok=True)
        temporary = output_path.with_name(output_path.name + ".tmp")
        temporary.write_text(json.dumps(records, ensure_ascii=False, indent=2), encoding="utf-8")
        temporary.replace(output_path)
    return 0 if all(record["ok"] for record in records) else 1


if __name__ == "__main__":
    raise SystemExit(main())
