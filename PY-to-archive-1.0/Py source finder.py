"""Py Source Finder — encontre, reúna e visualize código Python.

Recursos
========
* Localiza o script principal de processos Python em execução.
* Reúne arquivos Python de pastas, pacotes e executáveis PyInstaller.
* Exporta assemblies .NET/C# pelo ILSpy e pseudocódigo nativo pelo IDA/Hex-Rays ou Ghidra.
* Executa a análise universal em cada binário: formato, linguagem, metadados,
  recursos, strings, projeto provável e um pacote de reconstrução completo.
* Tenta recuperar arquivos .pyc com pycdc, decompyle3 ou uncompyle6, se instalados.
* Preserva a estrutura de pastas e gera um manifesto e um relatório da extração.

Dependências da interface e da lista de processos:
    python -m pip install -r requirements.txt

Para recuperar bytecode, instale também um descompilador compatível com a versão
do Python que gerou o arquivo. A descompilação depende do bytecode disponível e
da compatibilidade da ferramenta; o relatório identifica cada arquivo obtido
e cada tentativa que não pôde ser recuperada.
"""

from __future__ import annotations

import datetime as _dt
import dataclasses
from bisect import bisect_right
from array import array
import difflib
import hashlib
import importlib.util
import io
import json
import math
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import sysconfig
import struct
import tarfile
import tempfile
import threading
import time
import tokenize
import traceback
import tkinter as tk
import tkinter.font as tkfont
import urllib.error
import urllib.parse
import urllib.request
import zipfile
import uuid
import zlib
from pathlib import Path, PurePosixPath
from tkinter import filedialog, messagebox
from typing import Callable, Optional


try:
    import customtkinter as ctk
except ImportError as exc:
    raise SystemExit(
        "Falta a interface CustomTkinter. Instale as dependências com: python -m pip install -r requirements.txt"
    ) from exc

try:
    import psutil
except ImportError:
    psutil = None

try:
    import universal_recovery as universal_engine
except Exception:
    # Load the sibling module by path so the app also works when its folder
    # is not on sys.path (embedded loaders, frozen builds and CLI helpers).
    try:
        _universal_spec = importlib.util.spec_from_file_location(
            "universal_recovery", Path(__file__).with_name("universal_recovery.py"))
        if _universal_spec is not None and _universal_spec.loader is not None:
            universal_engine = importlib.util.module_from_spec(_universal_spec)
            sys.modules["universal_recovery"] = universal_engine
            _universal_spec.loader.exec_module(universal_engine)
        else:
            universal_engine = None
    except Exception:
        universal_engine = None


APP_NAME = "Utility Hub | Py Source Finder"
PYINSTALLER_RELEASE_API = "https://api.github.com/repos/pyinstxtractor/pyinstxtractor-ng/releases/latest"
PYINSTALLER_REPOSITORY = "https://github.com/pyinstxtractor/pyinstxtractor-ng"
PYCDC_RELEASE_API = "https://api.github.com/repos/ejfkdev/pycdc/releases/latest"
PYCDC_REPOSITORY = "https://github.com/ejfkdev/pycdc"
ILSPY_TOOL_VERSION = "9.1.0.7988"
JADX_RELEASE_API = "https://api.github.com/repos/skylot/jadx/releases/latest"
JADX_REPOSITORY = "https://github.com/skylot/jadx"
ARCHIVE_EXTENSIONS = {".zip", ".pyz", ".whl", ".egg", ".pex", ".jar", ".apk", ".aab", ".appx", ".msix",
                     ".tar", ".tgz", ".gz", ".bz2", ".xz"}
SOURCE_EXTENSIONS = {
    ".py", ".pyw", ".pyi", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx",
    ".java", ".kt", ".kts", ".cs", ".c", ".cc", ".cpp", ".cxx", ".h",
    ".hh", ".hpp", ".hxx", ".go", ".rs", ".swift", ".m", ".mm", ".rb",
    ".php", ".lua", ".sh", ".ps1", ".bat", ".cmd", ".json", ".xml",
    ".html", ".htm", ".css", ".sql", ".yaml", ".yml", ".toml", ".ini",
    ".md", ".txt", ".gradle", ".properties", ".smali",
}
BINARY_ARTIFACT_EXTENSIONS = {
    ".pyc", ".pyo", ".pyd", ".dex", ".class", ".dll", ".so", ".dylib",
    ".wasm", ".bin", ".dat", ".pak", ".node",
}
MAX_ARCHIVE_MEMBERS = 50_000
MAX_MEMBER_BYTES = 32 * 1024 * 1024
MAX_TOTAL_ARCHIVE_BYTES = 512 * 1024 * 1024
MAX_ARCHIVE_DEPTH = 3

PALETTE = {
    "bg": "#090D18",
    "panel": "#101727",
    "panel_soft": "#141E31",
    "card": "#172238",
    "card_hover": "#1D2B45",
    "border": "#25334D",
    "accent": "#786BFF",
    "accent_hover": "#958BFF",
    "cyan": "#57D7E8",
    "green": "#52D49A",
    "yellow": "#F5C76B",
    "red": "#FF7285",
    "blue": "#7CB8FF",
    "text": "#ECF1FB",
    "text_dim": "#9AA9C2",
    "text_muted": "#65748D",
}

STUDIO_THEMES = {
    "Midnight": {
        "bg": "#090D18", "panel": "#101727", "panel_soft": "#141E31", "card": "#172238",
        "card_hover": "#1D2B45", "border": "#25334D", "accent": "#786BFF",
        "accent_hover": "#958BFF", "cyan": "#57D7E8", "green": "#52D49A",
        "yellow": "#F5C76B", "red": "#FF7285", "blue": "#7CB8FF",
        "text": "#ECF1FB", "text_dim": "#9AA9C2", "text_muted": "#65748D",
    },
    "Aurora": {
        "bg": "#081413", "panel": "#0D211F", "panel_soft": "#10312D", "card": "#153B36",
        "card_hover": "#1A4942", "border": "#23574F", "accent": "#23B99A",
        "accent_hover": "#42D5B3", "cyan": "#62D6C8", "green": "#8ADD80",
        "yellow": "#F4CC73", "red": "#FF8290", "blue": "#8DBDFF",
        "text": "#E8F7F3", "text_dim": "#A5C8BE", "text_muted": "#688B82",
    },
    "Violet": {
        "bg": "#100A18", "panel": "#1B1128", "panel_soft": "#261637", "card": "#302044",
        "card_hover": "#3C2954", "border": "#503568", "accent": "#B166FF",
        "accent_hover": "#C68EFF", "cyan": "#72D9FF", "green": "#6EE0B0",
        "yellow": "#FFD078", "red": "#FF829D", "blue": "#A7B9FF",
        "text": "#F5EEFF", "text_dim": "#C4B4D9", "text_muted": "#85739B",
    },
    "Ember": {
        "bg": "#17100D", "panel": "#241812", "panel_soft": "#342117", "card": "#42291B",
        "card_hover": "#523523", "border": "#68432C", "accent": "#ED8547",
        "accent_hover": "#FFA76E", "cyan": "#7DD8D1", "green": "#9AD477",
        "yellow": "#FFD077", "red": "#FF7D72", "blue": "#8FBEF4",
        "text": "#FFF4E9", "text_dim": "#D8BDA9", "text_muted": "#997C69",
    },
    "Paper": {
        "bg": "#EDF1F8", "panel": "#FFFFFF", "panel_soft": "#E2EAF5", "card": "#F7F9FC",
        "card_hover": "#EAF0F9", "border": "#CBD6E5", "accent": "#5144D8",
        "accent_hover": "#4035B9", "cyan": "#087F91", "green": "#168653",
        "yellow": "#A86A00", "red": "#C73550", "blue": "#245DA8",
        "text": "#182338", "text_dim": "#465873", "text_muted": "#65758C",
    },
}

CODE_THEME_COLORS = {
    "Midnight": {"keyword": "#C6A0F6", "builtin": "#8BD5CA", "decorator": "#F5A97F", "string3d": "#A6DA95", "string3s": "#A6DA95", "string": "#A6DA95", "comment": "#6E829E", "number": "#F5A97F", "classname": "#EED49F", "funcname": "#8AADF4", "selfkw": "#F0A6CA"},
    "Aurora": {"keyword": "#D79CFF", "builtin": "#68DCC2", "decorator": "#FFC078", "string3d": "#A3DE83", "string3s": "#A3DE83", "string": "#A3DE83", "comment": "#719B8E", "number": "#FFB16E", "classname": "#F1D47C", "funcname": "#80C9FF", "selfkw": "#FF9BC2"},
    "Violet": {"keyword": "#E0A8FF", "builtin": "#7EE4D3", "decorator": "#FFC18B", "string3d": "#B0E88C", "string3s": "#B0E88C", "string": "#B0E88C", "comment": "#8A789F", "number": "#FFB079", "classname": "#F4D78B", "funcname": "#91BFFF", "selfkw": "#FFA4D3"},
    "Ember": {"keyword": "#E6A3D8", "builtin": "#83D4C7", "decorator": "#FFB17C", "string3d": "#B6D77D", "string3s": "#B6D77D", "string": "#B6D77D", "comment": "#987E6C", "number": "#FFAA67", "classname": "#F2D07C", "funcname": "#8FC1F6", "selfkw": "#FF9CAA"},
    "Paper": {"keyword": "#7138B5", "builtin": "#087B78", "decorator": "#A04D10", "string3d": "#477F16", "string3s": "#477F16", "string": "#477F16", "comment": "#738198", "number": "#A04D10", "classname": "#815900", "funcname": "#205AA5", "selfkw": "#A73577"},
}

MOTION_ENABLED = True


class StudioPreferences:
    """Persist appearance and performance choices outside the application folder."""

    DEFAULTS = {"theme": "Midnight", "scale": 1.0, "motion": True, "compact_sources": False}

    @staticmethod
    def path() -> Path:
        if os.environ.get("APPDATA"):
            base = Path(os.environ["APPDATA"])
        elif os.environ.get("XDG_CONFIG_HOME"):
            base = Path(os.environ["XDG_CONFIG_HOME"])
        else:
            base = Path.home() / ".config"
        return base / "Utility Hub" / "Py Source Finder" / "appearance.json"

    @classmethod
    def load(cls) -> dict[str, Any]:
        values = dict(cls.DEFAULTS)
        try:
            stored = json.loads(cls.path().read_text(encoding="utf-8"))
            if isinstance(stored, dict):
                values.update({key: stored[key] for key in cls.DEFAULTS if key in stored})
        except (OSError, ValueError, TypeError):
            pass
        if not isinstance(values["theme"], str) or values["theme"] not in STUDIO_THEMES:
            values["theme"] = cls.DEFAULTS["theme"]
        try:
            scale = float(values["scale"])
            values["scale"] = max(0.8, min(1.35, scale)) if math.isfinite(scale) else cls.DEFAULTS["scale"]
        except (TypeError, ValueError):
            values["scale"] = cls.DEFAULTS["scale"]
        values["motion"] = values["motion"] if isinstance(values["motion"], bool) else cls.DEFAULTS["motion"]
        values["compact_sources"] = (values["compact_sources"] if isinstance(values["compact_sources"], bool)
                                      else cls.DEFAULTS["compact_sources"])
        return values

    @classmethod
    def save(cls, values: dict[str, Any]) -> Path:
        path = cls.path()
        path.parent.mkdir(parents=True, exist_ok=True)
        normalized = dict(cls.DEFAULTS)
        normalized.update({key: values[key] for key in cls.DEFAULTS if key in values})
        theme_name = normalized["theme"]
        normalized["theme"] = theme_name if isinstance(theme_name, str) and theme_name in STUDIO_THEMES else "Midnight"
        scale = float(normalized["scale"])
        normalized["scale"] = max(0.8, min(1.35, scale)) if math.isfinite(scale) else 1.0
        normalized["motion"] = bool(normalized["motion"])
        normalized["compact_sources"] = bool(normalized["compact_sources"])
        temporary = path.with_name(path.name + ".tmp")
        temporary.write_text(json.dumps(normalized, ensure_ascii=False, indent=2), encoding="utf-8")
        temporary.replace(path)
        return path

SYNTAX_RULES = [
    ("keyword", r"\b(False|None|True|and|as|assert|async|await|break|class|continue|def|del|elif|else|except|finally|for|from|global|if|import|in|is|lambda|nonlocal|not|or|pass|raise|return|try|while|with|yield)\b"),
    ("builtin", r"\b(abs|all|any|bin|bool|bytes|callable|chr|dict|dir|divmod|enumerate|eval|exec|filter|float|format|frozenset|getattr|globals|hasattr|hash|hex|id|input|int|isinstance|issubclass|iter|len|list|locals|map|max|memoryview|min|next|object|oct|open|ord|pow|print|property|range|repr|reversed|round|set|setattr|slice|sorted|staticmethod|str|sum|super|tuple|type|vars|zip|__import__)\b"),
    ("decorator", r"@\w+"),
    ("string3d", r'"""[\s\S]*?"""'),
    ("string3s", r"'''[\s\S]*?'''"),
    ("string", r'"(?:[^"\\]|\\.)*?"|\'(?:[^\'\\]|\\.)*?\''),
    ("comment", r"#[^\n]*"),
    ("number", r"\b\d+\.?\d*\b"),
    ("classname", r"\bclass\s+\w+"),
    ("funcname", r"\bdef\s+\w+"),
    ("selfkw", r"\bself\b"),
]

TAG_COLORS = {
    "keyword": "#C6A0F6", "builtin": "#8BD5CA", "decorator": "#F5A97F",
    "string3d": "#A6DA95", "string3s": "#A6DA95", "string": "#A6DA95",
    "comment": "#6E829E", "number": "#F5A97F", "classname": "#EED49F",
    "funcname": "#8AADF4", "selfkw": "#F0A6CA",
}

C_FAMILY_RULES = [
    ("keyword", r"\b(abstract|alignas|alignof|as|asm|async|await|auto|base|bool|break|byte|case|catch|char|checked|class|const|constexpr|continue|decimal|default|delegate|delete|do|double|dynamic|else|enum|event|explicit|extern|false|final|finally|fixed|float|for|foreach|friend|from|global|goto|if|implicit|in|inline|int|interface|internal|is|lock|long|namespace|new|nil|noexcept|null|object|operator|out|override|params|partial|private|protected|public|readonly|ref|return|sbyte|sealed|short|signed|sizeof|stackalloc|static|string|struct|switch|template|this|throw|true|try|typedef|typename|uint|ulong|unchecked|union|unsafe|unsigned|using|var|virtual|void|volatile|wchar_t|where|while|yield)\b"),
    ("decorator", r"\[[A-Za-z_]\w*(?:\([^\]\n]*\))?\]"),
    ("string3d", r"\$?\"\"\"[\s\S]*?\"\"\""),
    ("string3s", r"\$?'''[\s\S]*?'''"),
    ("string", r'\$?"(?:[^"\\]|\\.)*"|\'(?:[^\'\\]|\\.)*\''),
    ("comment", r"//[^\n]*|/\*[\s\S]*?\*/"),
    ("number", r"\b(?:0[xX][\da-fA-F]+|\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)\b"),
    ("classname", r"\b(?:class|struct|enum|interface|namespace|record|union)\s+\w+"),
    ("funcname", r"\b\w+\s*(?=\([^;{}]*\)\s*(?:\{|=>|;))"),
    ("selfkw", r"\b(this|base|nullptr|nullptr_t)\b"),
]

JS_FAMILY_RULES = [
    ("keyword", r"\b(?:abstract|as|async|await|break|case|catch|class|const|continue|debugger|default|delete|do|else|export|extends|false|finally|for|from|function|get|if|implements|import|in|instanceof|interface|let|new|null|of|package|private|protected|public|return|set|static|super|switch|this|throw|true|try|typeof|undefined|var|void|while|with|yield)\b"),
    ("builtin", r"\b(?:Array|Boolean|Date|Error|JSON|Map|Math|Number|Object|Promise|RegExp|Set|String|Symbol|WeakMap|WeakSet|console|document|globalThis|navigator|process|window)\b"),
    ("decorator", r"@[A-Za-z_$][\w$]*"),
    ("string", r"(?:\"(?:[^\"\\]|\\.)*\"|'(?:[^'\\]|\\.)*'|`(?:[^`\\]|\\.)*`)"),
    ("comment", r"//[^\n]*|/\*[\s\S]*?\*/"),
    ("number", r"\b(?:0[xX][\da-fA-F]+|0[bB][01]+|\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)\b"),
    ("classname", r"\b(?:class|interface|type|enum|namespace)\s+[A-Za-z_$][\w$]*"),
    ("funcname", r"\b(?:function\s+)?[A-Za-z_$][\w$]*(?=\s*\([^;{}]*\)\s*(?:\{|=>|:))"),
    ("selfkw", r"\b(?:this|super|null|undefined|true|false|NaN|Infinity)\b"),
]

SQL_SYNTAX_RULES = [
    ("keyword", r"\b(?:add|all|alter|and|any|as|asc|begin|between|by|case|cast|check|column|commit|constraint|create|cross|current_date|current_timestamp|database|default|delete|desc|distinct|drop|else|end|except|exists|false|fetch|foreign|from|full|function|grant|group|having|in|index|inner|insert|intersect|into|is|join|key|left|like|limit|natural|not|null|offset|on|or|order|outer|primary|procedure|references|return|right|rollback|row|select|set|table|then|to|true|union|unique|update|using|values|view|when|where|with)\b"),
    ("string", r"'(?:[^']|'')*'|\"(?:[^\"]|\"\")*\""),
    ("comment", r"--[^\n]*|/\*[\s\S]*?\*/"),
    ("number", r"\b\d+(?:\.\d+)?\b"),
    ("funcname", r"\b[A-Za-z_]\w*(?=\s*\()"),
]

JSON_SYNTAX_RULES = [
    ("funcname", r'"(?:[^"\\]|\\.)*"(?=\s*:)'),
    ("string", r'"(?:[^"\\]|\\.)*"'),
    ("selfkw", r"\b(?:true|false|null)\b"),
    ("number", r"\b-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?\b"),
]

MARKUP_SYNTAX_RULES = [
    ("comment", r"<!--[\s\S]*?-->|<\?[\s\S]*?\?>"),
    ("classname", r"</?[A-Za-z][\w:.-]*|/?\s*>"),
    ("funcname", r"\b[A-Za-z_:][\w:.-]*(?=\s*=)"),
    ("string", r"\"[^\"]*\"|'[^']*'"),
]

SHELL_SYNTAX_RULES = [
    ("keyword", r"\b(?:alias|case|do|done|elif|else|esac|export|fi|for|function|if|in|local|readonly|return|select|set|shift|then|time|trap|typeset|until|while)\b"),
    ("builtin", r"\b(?:awk|cat|cd|chmod|cp|curl|echo|env|find|grep|head|ls|mkdir|mv|printf|pwd|rm|sed|sleep|sort|tail|tee|touch|xargs)\b"),
    ("string", r"\"(?:[^\"\\]|\\.)*\"|'[^']*'"),
    ("comment", r"#[^\n]*"),
    ("number", r"\b\d+\b"),
    ("selfkw", r"\$\{?[A-Za-z_][\w]*\}?"),
]

CSS_SYNTAX_RULES = [
    ("classname", r"(?:^|[,{]\s*)(?:\.[A-Za-z_-][\w-]*|#[A-Za-z_-][\w-]*|[A-Za-z][\w-]*)"),
    ("funcname", r"--?[A-Za-z_-][\w-]*(?=\s*:)"),
    ("string", r"\"[^\"]*\"|'[^']*'"),
    ("comment", r"/\*[\s\S]*?\*/"),
    ("number", r"\b\d+(?:\.\d+)?(?:px|em|rem|vh|vw|%)?\b"),
    ("keyword", r"!important|@(?:media|import|supports|keyframes|font-face)\b"),
]

SYNTAX_RULES_BY_EXTENSION = {
    ".js": JS_FAMILY_RULES, ".mjs": JS_FAMILY_RULES, ".cjs": JS_FAMILY_RULES,
    ".jsx": JS_FAMILY_RULES, ".ts": JS_FAMILY_RULES, ".tsx": JS_FAMILY_RULES,
    ".json": JSON_SYNTAX_RULES, ".jsonc": JSON_SYNTAX_RULES,
    ".sql": SQL_SYNTAX_RULES,
    ".html": MARKUP_SYNTAX_RULES, ".htm": MARKUP_SYNTAX_RULES, ".xml": MARKUP_SYNTAX_RULES,
    ".xaml": MARKUP_SYNTAX_RULES, ".svg": MARKUP_SYNTAX_RULES,
    ".css": CSS_SYNTAX_RULES, ".scss": CSS_SYNTAX_RULES, ".less": CSS_SYNTAX_RULES,
    ".sh": SHELL_SYNTAX_RULES, ".bash": SHELL_SYNTAX_RULES, ".zsh": SHELL_SYNTAX_RULES,
    ".ps1": C_FAMILY_RULES, ".java": C_FAMILY_RULES, ".kt": C_FAMILY_RULES,
    ".kts": C_FAMILY_RULES, ".cs": C_FAMILY_RULES, ".c": C_FAMILY_RULES,
    ".cc": C_FAMILY_RULES, ".cpp": C_FAMILY_RULES, ".cxx": C_FAMILY_RULES,
    ".h": C_FAMILY_RULES, ".hh": C_FAMILY_RULES, ".hpp": C_FAMILY_RULES, ".hxx": C_FAMILY_RULES,
    ".go": C_FAMILY_RULES, ".rs": C_FAMILY_RULES, ".swift": C_FAMILY_RULES,
}
MAX_SYNTAX_HIGHLIGHT_CHARS = 900_000
MAX_SYNTAX_HIGHLIGHT_MATCHES = 75_000


class AnimatedButton(ctk.CTkButton):
    """CTk button with a short accent pulse before running its action."""

    def __init__(self, master, command=None, **kwargs):
        self._action = command
        self._pulse_pending = False
        self._base_border_width = kwargs.get("border_width", 0)
        self._base_border_color = kwargs.get("border_color", PALETTE["border"])
        super().__init__(master, command=self._animate_command, **kwargs)

    def _animate_command(self):
        if self._pulse_pending:
            return
        if not MOTION_ENABLED:
            if self._action:
                self._action()
            return
        self._pulse_pending = True
        self.configure(border_width=1, border_color=PALETTE["cyan"])
        self.after(105, self._finish_pulse)
        if self._action:
            self.after(42, self._action)

    def _finish_pulse(self):
        self._pulse_pending = False
        if self.winfo_exists():
            self.configure(border_width=self._base_border_width, border_color=self._base_border_color)


class SourceFinder:
    """Localiza arquivos Python e reúne fontes de pastas e arquivos compactados."""

    @staticmethod
    def _decode_source(data: bytes) -> str:
        try:
            encoding, _ = tokenize.detect_encoding(io.BytesIO(data).readline)
            return data.decode(encoding)
        except (SyntaxError, UnicodeDecodeError, LookupError):
            for encoding in ("utf-8-sig", "cp1252", "latin-1"):
                try:
                    return data.decode(encoding)
                except UnicodeDecodeError:
                    continue
        return data.decode("utf-8", errors="replace")

    @staticmethod
    def _read_safe(path: str | Path) -> Optional[str]:
        try:
            return SourceFinder._decode_source(Path(path).read_bytes())
        except (OSError, ValueError):
            return None

    @staticmethod
    def _safe_member_name(name: str) -> Optional[str]:
        normalized = name.replace("\\", "/")
        path = PurePosixPath(normalized)
        if path.is_absolute() or any(part in {"..", ""} for part in path.parts):
            return None
        parts = [part.replace(":", "_") for part in path.parts if part not in {".", ""}]
        if not parts:
            return None
        return "/".join(parts)

    @staticmethod
    def _pyc_source_name(relative: str) -> str:
        parts = relative.replace("\\", "/").split("/")
        if parts and parts[-1] == "__pycache__":
            parts.pop()
        if "__pycache__" in parts:
            index = parts.index("__pycache__")
            parts = parts[:index] + parts[index + 1:]
        leaf = parts[-1] if parts else "module.pyc"
        stem = leaf[:-4] if leaf.lower().endswith(".pyc") else leaf
        stem = re.sub(r"\.(?:cpython|pypy|python)[\w.-]*$", "", stem)
        parts[-1:] = [stem + ".py"]
        return "/".join(parts)

    @staticmethod
    def _decompile_pyc(pyc_path: str | Path, tool_paths: Optional[dict] = None) -> tuple[Optional[str], str]:
        """Use an installed decompiler without assuming its bytecode coverage."""
        pyc_path = str(pyc_path)
        attempts: list[tuple[list[str], str]] = []

        def add_attempt(command: list[str], label: str) -> None:
            executable = Path(command[0]).name.casefold() if command else ""
            if (label.casefold().startswith("pycdc") and command
                    and executable not in {"cmd", "cmd.exe"}):
                attempts.append((command[:-1] + ["--cure", command[-1]], f"{label} --cure"))
            attempts.append((command, label))

        configured = (tool_paths or {}).get("pyc_decompiler")
        if configured and Path(configured).is_file():
            add_attempt(SourceFinder._tool_command(str(Path(configured).resolve()), [pyc_path]),
                        Path(configured).stem or "configured decompiler")
        resolved = SourceFinder._resolve_tool("pyc_decompiler", tool_paths)
        configured_is_file = bool(configured and Path(configured).is_file())
        if resolved and (not configured_is_file or Path(resolved).resolve() != Path(configured).resolve()):
            add_attempt(SourceFinder._tool_command(resolved, [pyc_path]), Path(resolved).stem)
        pycdc = shutil.which("pycdc")
        if pycdc and not any(label.lower().startswith("pycdc") for _, label in attempts):
            add_attempt([pycdc, pyc_path], "pycdc")
        for module in ("decompyle3", "uncompyle6"):
            executable = shutil.which(module)
            already_attempted = any(label.lower().startswith(module) for _, label in attempts)
            if executable and not already_attempted:
                add_attempt([executable, pyc_path], module)
            elif not already_attempted and importlib.util.find_spec(module) is not None:
                add_attempt([sys.executable, "-m", module, pyc_path], module)

        notes = []
        partial_candidates: list[tuple[tuple[int, int, int], str, str]] = []
        for command, label in attempts:
            try:
                completed = subprocess.run(
                    command, capture_output=True, text=True, encoding="utf-8",
                    errors="replace", timeout=90, check=False,
                )
            except (OSError, subprocess.TimeoutExpired) as exc:
                notes.append(f"{label}: {exc}")
                continue
            output = (completed.stdout or "").strip()
            diagnostic = "\n".join(part for part in (output, completed.stderr or "") if part).strip()
            if not output:
                detail = (completed.stderr or "sem saída").strip()
                notes.append(f"{label}: {detail[:260]}")
                continue
            if "unsupported python version" in diagnostic.lower():
                notes.append(f"{label}: versão de bytecode não suportada")
                continue
            if ("--cure" in command and completed.returncode != 0
                    and re.search(r"(?i)(unknown|unrecognized|unexpected).{0,24}(option|argument)|usage:", diagnostic)):
                notes.append(f"{label}: opção de refinamento indisponível nesta versão")
                continue
            is_partial, reason = SourceFinder._decompilation_status(output, completed.stderr or "")
            if completed.returncode != 0:
                reason = f"processo terminou com código {completed.returncode}" + (f"; {reason}" if reason else "")
                is_partial = True
            if is_partial:
                marker_count = len(re.findall(
                    r"(?im)^\s*#?\s*WARNING\s*:\s*Decompyle\s+incomplete\b", diagnostic,
                ))
                syntax_ok = 1
                try:
                    ast.parse(output)
                except SyntaxError:
                    syntax_ok = 0
                score = (syntax_ok, -marker_count, len(output))
                partial_candidates.append((score, output, f"{label}: {reason}"))
                notes.append(f"{label}: saída parcial ({reason})")
                continue
            return output + "\n", label
        if partial_candidates:
            _score, source, partial_method = max(partial_candidates, key=lambda item: item[0])
            return source.rstrip() + "\n", f"INCOMPLETO: {partial_method}"
        if not attempts:
            return None, "Nenhum descompilador instalado (pycdc, decompyle3, uncompyle6)."
        return None, " | ".join(notes) or "Bytecode sem saída recuperável."

    @staticmethod
    def _decompilation_status(source: str, diagnostics: str = "") -> tuple[bool, str]:
        """Detect explicit tool warnings and source text that cannot be parsed."""
        diagnostic_text = f"{source}\n{diagnostics}"
        marker_count = len(re.findall(
            r"(?im)^\s*#?\s*WARNING\s*:\s*Decompyle\s+incomplete\b", diagnostic_text,
        ))
        if marker_count:
            return True, f"{marker_count} aviso(s) de descompilação incompleta"
        unsupported = re.search(r"(?i)unsupported\s+(?:opcode|python\s+version)", diagnostic_text)
        if unsupported:
            return True, unsupported.group(0)
        try:
            ast.parse(source.lstrip("\ufeff"))
        except SyntaxError as exc:
            location = f"linha {exc.lineno}" if exc.lineno else "sintaxe inválida"
            return True, f"saída não analisável ({location})"
        return False, ""

    @staticmethod
    def _is_partial_decompilation(method: str) -> bool:
        return str(method).casefold().startswith("incompleto:")

    @staticmethod
    def _partial_pyc_source_name(relative: str) -> str:
        source_name = PurePosixPath(SourceFinder._pyc_source_name(relative))
        return source_name.with_name(f"{source_name.stem}.partial{source_name.suffix}").as_posix()

    @staticmethod
    def _partial_source_text(source: str, bytecode_path: str) -> str:
        header = ("# AVISO: saída de descompilação parcial; não representa todo o código original.\n"
                  f"# Bytecode preservado em: {bytecode_path}\n\n")
        return header + source.lstrip("\ufeff\n")

    @staticmethod
    def _decompile_pyc_bytes(data: bytes, tool_paths: Optional[dict] = None) -> tuple[Optional[str], str]:
        with tempfile.NamedTemporaryFile(suffix=".pyc", delete=False) as temp:
            temp.write(data)
            temp_path = temp.name
        try:
            return SourceFinder._decompile_pyc(temp_path, tool_paths)
        finally:
            try:
                os.unlink(temp_path)
            except OSError:
                pass

    @staticmethod
    def _script_argument(cmdline: list[str], cwd: str) -> tuple[Optional[str], str]:
        """Interpret common Python launcher flags and return a likely entry point."""
        args = list(cmdline[1:])
        index = 0
        while index < len(args):
            arg = args[index]
            if arg in {"-c", "-"}:
                return None, "Execução inline; não há caminho de script no comando."
            if arg == "-m" and index + 1 < len(args):
                module = args[index + 1]
                rel = Path(*module.split("."))
                roots = [Path(cwd)]
                roots.extend(Path(item) for item in os.environ.get("PYTHONPATH", "").split(os.pathsep) if item)
                for root in roots:
                    for candidate in (root / rel.with_suffix(".py"), root / rel / "__main__.py"):
                        if candidate.is_file():
                            return str(candidate.resolve()), f"módulo {module}"
                return None, f"Módulo executado: {module}"
            if arg in {"-W", "-X"}:
                index += 2
                continue
            if arg.startswith("-"):
                index += 1
                continue
            candidate = Path(arg)
            if not candidate.is_absolute():
                candidate = Path(cwd) / candidate
            if candidate.is_file() and candidate.suffix.lower() in SOURCE_EXTENSIONS | {".pyc"}:
                return str(candidate.resolve()), "argumento do processo"
            # Python accepts zip/pyz launchers as the script argument.
            if candidate.is_file() and candidate.suffix.lower() in ARCHIVE_EXTENSIONS:
                return str(candidate.resolve()), "arquivo compactado executável"
            break
        return None, "O comando não informa um arquivo .py ou um módulo localizável."

    @staticmethod
    def find_by_pid(pid: int, tool_paths: Optional[dict] = None) -> dict:
        result = {
            "pid": pid, "name": "?", "source": None, "file_path": None,
            "strategy": None, "metadata": {}, "error": None,
        }
        if psutil is None:
            result["error"] = "Instale psutil para consultar processos: pip install psutil"
            return result
        try:
            proc = psutil.Process(pid)
            result["name"] = proc.name()
            for key, getter in (("exe", proc.exe), ("cwd", proc.cwd), ("user", proc.username)):
                try:
                    result["metadata"][key] = getter()
                except (psutil.AccessDenied, psutil.NoSuchProcess, OSError):
                    result["metadata"][key] = ""
            result["metadata"]["status"] = proc.status()
            try:
                result["metadata"]["create_time"] = _dt.datetime.fromtimestamp(
                    proc.create_time()).strftime("%d/%m/%Y %H:%M:%S")
            except (psutil.AccessDenied, psutil.NoSuchProcess, OSError, ValueError):
                pass
            cmdline = proc.cmdline()
            result["metadata"]["cmdline"] = cmdline
        except psutil.NoSuchProcess:
            result["error"] = f"O processo {pid} não existe mais."
            return result
        except psutil.AccessDenied:
            result["error"] = f"Sem acesso ao processo {pid}."
            return result
        except Exception as exc:
            result["error"] = f"Não foi possível consultar o processo: {exc}"
            return result

        cwd = result["metadata"].get("cwd") or os.getcwd()
        candidate, source_hint = SourceFinder._script_argument(cmdline, cwd)
        if candidate:
            if Path(candidate).suffix.lower() in SOURCE_EXTENSIONS:
                source = SourceFinder._read_safe(candidate)
                if source is not None:
                    result.update(source=source, file_path=candidate, strategy=source_hint)
                    return result
            elif Path(candidate).suffix.lower() == ".pyc":
                source, method = SourceFinder._decompile_pyc(candidate, tool_paths)
                if source is not None:
                    result.update(source=source, file_path=candidate, strategy=f"bytecode via {method}")
                    return result
            elif Path(candidate).suffix.lower() in ARCHIVE_EXTENSIONS:
                try:
                    with zipfile.ZipFile(candidate) as archive:
                        names = [name for name in archive.namelist()
                                 if Path(name).suffix.lower() in SOURCE_EXTENSIONS | {".pyc"}]
                        if names:
                            names.sort(key=lambda item: (
                                "__main__" not in Path(item).name,
                                Path(item).suffix.lower() == ".pyc",
                                item,
                            ))
                            for name in names:
                                data = archive.read(name)
                                if Path(name).suffix.lower() == ".pyc":
                                    source, method = SourceFinder._decompile_pyc_bytes(data, tool_paths)
                                    strategy = f"{source_hint} / bytecode via {method}"
                                else:
                                    source, strategy = SourceFinder._decode_source(data), source_hint
                                if source is not None:
                                    result.update(source=source, file_path=f"{candidate}::{name}", strategy=strategy)
                                    return result
                except (OSError, zipfile.BadZipFile, KeyError):
                    pass

        # Open-file inspection is a useful fallback on Unix-like systems and
        # on Windows configurations where psutil can enumerate file handles.
        try:
            for opened in proc.open_files():
                path = Path(opened.path)
                if path.suffix.lower() in SOURCE_EXTENSIONS and path.is_file():
                    source = SourceFinder._read_safe(path)
                    if source is not None:
                        result.update(source=source, file_path=str(path), strategy="arquivo aberto pelo processo")
                        return result
        except (psutil.AccessDenied, psutil.NoSuchProcess, OSError):
            pass

        result["error"] = (
            f"Não encontrei a fonte principal. {source_hint} "
            "O processo pode estar empacotado, usando -c, ou sem o arquivo original no disco."
        )
        return result

    @staticmethod
    def list_python_processes() -> list[dict]:
        if psutil is None:
            return []
        processes = []
        try:
            iterator = psutil.process_iter(["pid", "name", "cmdline", "username", "status", "cwd"])
            for proc in iterator:
                try:
                    info = proc.info
                    name = info.get("name") or "?"
                    cmdline = info.get("cmdline") or []
                    executable = (cmdline[0] if cmdline else name).lower()
                    if "python" not in name.lower() and "python" not in executable:
                        continue
                    if info.get("pid") == os.getpid():
                        continue
                    cwd = info.get("cwd") or ""
                    script, hint = SourceFinder._script_argument(cmdline, cwd)
                    processes.append({
                        "pid": info.get("pid"), "name": name,
                        "script": script or hint, "user": info.get("username") or "?",
                        "status": info.get("status") or "?",
                    })
                except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
                    continue
        except Exception:
            return []
        return sorted(processes, key=lambda row: row["pid"] or 0)

    @staticmethod
    def extract_target(
        target: str | Path,
        output_root: str | Path,
        progress: Optional[Callable[[str], None]] = None,
        tool_paths: Optional[dict] = None,
    ) -> dict:
        """Save source files from a Python file, project folder, or supported archive."""
        target = Path(target).expanduser().resolve()
        output_root = Path(output_root).expanduser().resolve()
        if not target.exists():
            raise FileNotFoundError(f"O caminho não existe: {target}")
        output_root.mkdir(parents=True, exist_ok=True)
        stamp = _dt.datetime.now().strftime("%Y%m%d_%H%M%S")
        folder_name = f"extracao_python_{stamp}"
        destination = output_root / folder_name
        suffix = 2
        while destination.exists():
            destination = output_root / f"{folder_name}_{suffix}"
            suffix += 1
        destination.mkdir()

        manifest: list[dict] = []
        artifacts: list[dict] = []
        failures: list[dict] = []
        totals = {"source_bytes": 0, "members_seen": 0}

        def report(message: str) -> None:
            if progress:
                progress(message)

        def record_source(relative: str, data: bytes, origin: str) -> None:
            safe_name = SourceFinder._safe_member_name(relative)
            if not safe_name:
                failures.append({"file": relative, "reason": "Caminho de saída inválido."})
                return
            suffix = Path(safe_name).suffix.lower()
            if suffix in SOURCE_EXTENSIONS:
                text = SourceFinder._decode_source(data)
                output_name = safe_name
                method = "código-fonte"
            elif suffix == ".pyc":
                if len(data) > MAX_MEMBER_BYTES:
                    failures.append({"file": safe_name, "reason": "Bytecode acima do limite de 32 MB."})
                    return
                text, method = SourceFinder._decompile_pyc_bytes(data, tool_paths)
                if text is None:
                    artifact_path = destination / "bytecode" / Path(safe_name)
                    artifact_path.parent.mkdir(parents=True, exist_ok=True)
                    if artifact_path.exists():
                        base = artifact_path.with_name(f"{artifact_path.stem}.duplicate{artifact_path.suffix}")
                        artifact_path = base
                        duplicate_index = 2
                        while artifact_path.exists():
                            artifact_path = base.with_name(
                                f"{base.stem}_{duplicate_index}{base.suffix}")
                            duplicate_index += 1
                    artifact_path.write_bytes(data)
                    artifact_relative = artifact_path.relative_to(destination).as_posix()
                    artifacts.append({
                        "file": artifact_relative, "origin": origin,
                        "method": "bytecode .pyc preservado; descompilador indisponível ou incompatível",
                        "bytes": len(data), "lines": 0,
                    })
                    failures.append({"file": safe_name, "reason": f"{method} Bytecode salvo em {artifact_relative}."})
                    return
                output_name = (SourceFinder._partial_pyc_source_name(safe_name)
                               if SourceFinder._is_partial_decompilation(method)
                               else SourceFinder._pyc_source_name(safe_name))
            elif suffix in BINARY_ARTIFACT_EXTENSIONS:
                if len(data) > MAX_MEMBER_BYTES:
                    failures.append({"file": safe_name, "reason": "Artefato binário acima do limite de 32 MB."})
                    return
                artifact_path = destination / "artefatos" / Path(safe_name)
                artifact_path.parent.mkdir(parents=True, exist_ok=True)
                if artifact_path.exists():
                    duplicate_index = 2
                    original_path = artifact_path
                    while artifact_path.exists():
                        artifact_path = original_path.with_name(
                            f"{original_path.stem}_{duplicate_index}{original_path.suffix}")
                        duplicate_index += 1
                artifact_path.write_bytes(data)
                artifacts.append({
                    "file": artifact_path.relative_to(destination).as_posix(),
                    "origin": origin,
                    "method": f"artefato {suffix} preservado; use um motor dedicado para decompilar",
                    "bytes": len(data), "lines": 0,
                })
                return
            else:
                return
            partial_decompilation = suffix == ".pyc" and SourceFinder._is_partial_decompilation(method)
            bytecode_relative = None
            if partial_decompilation:
                bytecode_path = destination / "bytecode" / Path(safe_name)
                bytecode_path.parent.mkdir(parents=True, exist_ok=True)
                if bytecode_path.exists():
                    base = bytecode_path.with_name(f"{bytecode_path.stem}.duplicate{bytecode_path.suffix}")
                    bytecode_path = base
                    duplicate_index = 2
                    while bytecode_path.exists():
                        bytecode_path = base.with_name(f"{base.stem}_{duplicate_index}{base.suffix}")
                        duplicate_index += 1
                bytecode_path.write_bytes(data)
                bytecode_relative = bytecode_path.relative_to(destination).as_posix()
                artifacts.append({
                    "file": bytecode_relative, "origin": origin,
                    "method": "bytecode original preservado; descompilação incompleta",
                    "bytes": len(data), "lines": 0,
                })
                text = SourceFinder._partial_source_text(text, bytecode_relative)
            output_path = destination.joinpath(*output_name.split("/"))
            output_path.parent.mkdir(parents=True, exist_ok=True)
            existing = next((item for item in manifest if item["file"] == output_name), None)
            if existing and existing["method"] == "código-fonte" and method != "código-fonte":
                return  # Keep the original source when a matching .pyc is also present.
            if existing and method == "código-fonte":
                manifest[:] = [item for item in manifest if item["file"] != output_name]
            elif existing:
                stem = output_path.stem + ".decompiled"
                output_name = str(Path(output_name).with_name(stem + ".py")).replace("\\", "/")
                output_path = destination.joinpath(*output_name.split("/"))
                disambiguator = 2
                while output_path.exists():
                    output_name = str(Path(output_name).with_name(f"{stem}_{disambiguator}.py")).replace("\\", "/")
                    output_path = destination.joinpath(*output_name.split("/"))
                    disambiguator += 1
            try:
                output_path.write_text(text, encoding="utf-8", newline="")
            except TypeError:  # Python builds whose Path.write_text lacks newline=
                with output_path.open("w", encoding="utf-8", newline="") as handle:
                    handle.write(text)
            manifest.append({
                "file": output_name, "origin": origin,
                "method": f"descompilação parcial ({method})" if partial_decompilation else method,
                "bytes": len(data), "lines": text.count("\n") + (1 if text else 0),
            })
            if partial_decompilation:
                failures.append({
                    "file": safe_name,
                    "reason": (f"Descompilação incompleta; fonte parcial em {output_name}; "
                               f"bytecode original preservado em {bytecode_relative}."),
                })
            totals["source_bytes"] += len(data)

        def scan_archive(data: bytes | Path, display_name: str, prefix: str = "", depth: int = 0) -> None:
            if depth > MAX_ARCHIVE_DEPTH:
                failures.append({"file": display_name, "reason": "Limite de arquivos compactados aninhados atingido."})
                return
            try:
                archive = zipfile.ZipFile(data if isinstance(data, Path) else io.BytesIO(data))
            except (OSError, zipfile.BadZipFile) as exc:
                tar_source = None if isinstance(data, Path) else io.BytesIO(data)
                try:
                    archive_tar = tarfile.open(name=str(data) if isinstance(data, Path) else None,
                                               fileobj=tar_source, mode="r:*")
                except (OSError, tarfile.TarError, EOFError) as tar_exc:
                    failures.append({"file": display_name,
                                     "reason": f"Formato compactado não reconhecido como ZIP/TAR: {exc}; {tar_exc}"})
                    return
                with archive_tar:
                    members = archive_tar.getmembers()
                    if len(members) > MAX_ARCHIVE_MEMBERS:
                        failures.append({"file": display_name, "reason": "Arquivo TAR excede 50.000 itens."})
                        return
                    archive_total = 0
                    for info in members:
                        if not info.isfile():
                            continue
                        totals["members_seen"] += 1
                        if totals["members_seen"] > MAX_ARCHIVE_MEMBERS:
                            failures.append({"file": display_name, "reason": "Limite de itens analisados atingido."})
                            return
                        member = SourceFinder._safe_member_name(info.name)
                        if not member:
                            failures.append({"file": info.name, "reason": "Caminho inseguro no arquivo TAR."})
                            continue
                        member_suffix = Path(member).suffix.lower()
                        nested = member_suffix in ARCHIVE_EXTENSIONS and depth < MAX_ARCHIVE_DEPTH
                        if member_suffix in ARCHIVE_EXTENSIONS and not nested:
                            failures.append({"file": member, "reason": "Limite de arquivos compactados aninhados atingido."})
                            continue
                        if member_suffix not in SOURCE_EXTENSIONS | BINARY_ARTIFACT_EXTENSIONS and not nested:
                            continue
                        if info.size < 0 or info.size > MAX_MEMBER_BYTES:
                            failures.append({"file": member, "reason": "Item acima do limite de 32 MB."})
                            continue
                        archive_total += info.size
                        if archive_total > MAX_TOTAL_ARCHIVE_BYTES:
                            failures.append({"file": display_name, "reason": "Limite de 512 MB de conteúdo compactado atingido."})
                            return
                        try:
                            extracted = archive_tar.extractfile(info)
                            if extracted is None:
                                failures.append({"file": member, "reason": "O item TAR não possui um fluxo de dados regular."})
                                continue
                            member_data = extracted.read(MAX_MEMBER_BYTES + 1)
                            if len(member_data) > MAX_MEMBER_BYTES:
                                failures.append({"file": member, "reason": "Item excedeu o limite durante a leitura."})
                                continue
                        except (OSError, tarfile.TarError) as tar_read_error:
                            failures.append({"file": member, "reason": f"Não foi possível ler o item TAR: {tar_read_error}"})
                            continue
                        relative = "/".join(part for part in (prefix, member) if part)
                        if nested:
                            scan_archive(member_data, f"{display_name}::{member}", relative, depth + 1)
                        else:
                            report(f"Lendo {relative}")
                            record_source(relative, member_data, f"{display_name}::{member}")
                return
            with archive:
                infos = archive.infolist()
                if len(infos) > MAX_ARCHIVE_MEMBERS:
                    failures.append({"file": display_name, "reason": "Arquivo compactado excede 50.000 itens."})
                    return
                archive_total = 0
                for info in infos:
                    if info.is_dir():
                        continue
                    totals["members_seen"] += 1
                    if totals["members_seen"] > MAX_ARCHIVE_MEMBERS:
                        failures.append({"file": display_name, "reason": "Limite de itens analisados atingido."})
                        return
                    member = SourceFinder._safe_member_name(info.filename)
                    if not member:
                        failures.append({"file": info.filename, "reason": "Caminho inseguro no arquivo compactado."})
                        continue
                    member_suffix = Path(member).suffix.lower()
                    is_archive = member_suffix in ARCHIVE_EXTENSIONS
                    nested = is_archive and depth < MAX_ARCHIVE_DEPTH
                    if is_archive and not nested:
                        failures.append({"file": member, "reason": "Limite de arquivos compactados aninhados atingido."})
                        continue
                    if member_suffix not in SOURCE_EXTENSIONS | BINARY_ARTIFACT_EXTENSIONS and not nested:
                        continue
                    if info.file_size > MAX_MEMBER_BYTES:
                        failures.append({"file": member, "reason": "Item acima do limite de 32 MB."})
                        continue
                    archive_total += info.file_size
                    if archive_total > MAX_TOTAL_ARCHIVE_BYTES:
                        failures.append({"file": display_name, "reason": "Limite de 512 MB de conteúdo compactado atingido."})
                        return
                    try:
                        member_data = archive.read(info)
                    except (OSError, RuntimeError, zipfile.BadZipFile) as exc:
                        failures.append({"file": member, "reason": f"Não foi possível ler: {exc}"})
                        continue
                    relative = "/".join(part for part in (prefix, member) if part)
                    if nested:
                        scan_archive(member_data, f"{display_name}::{member}", relative, depth + 1)
                    else:
                        report(f"Lendo {relative}")
                        record_source(relative, member_data, f"{display_name}::{member}")

        if target.is_dir():
            ignored_dirs = {".git", ".hg", ".svn", ".venv", "venv", "env", "node_modules",
                            ".mypy_cache", ".pytest_cache"}
            excluded_tree = (output_root if output_root != target else destination).resolve()
            for root, dirs, files in os.walk(target):
                root_path = Path(root)
                dirs[:] = [name for name in dirs if name not in ignored_dirs and not name.startswith(".")]
                dirs[:] = [name for name in dirs if not (root_path / name).resolve().is_relative_to(excluded_tree)]
                for filename in sorted(files):
                    path = root_path / filename
                    relative = path.relative_to(target).as_posix()
                    extension = path.suffix.lower()
                    if extension not in SOURCE_EXTENSIONS | BINARY_ARTIFACT_EXTENSIONS | ARCHIVE_EXTENSIONS:
                        continue
                    try:
                        if extension in ARCHIVE_EXTENSIONS:
                            report(f"Analisando pacote {relative}")
                            scan_archive(path, relative, f"arquivos/{relative}")
                        else:
                            report(f"Lendo {relative}")
                            record_source(relative, path.read_bytes(), str(path))
                    except OSError as exc:
                        failures.append({"file": relative, "reason": str(exc)})
        elif target.suffix.lower() in SOURCE_EXTENSIONS | BINARY_ARTIFACT_EXTENSIONS:
            record_source(target.name, target.read_bytes(), str(target))
        elif target.suffix.lower() in ARCHIVE_EXTENSIONS or zipfile.is_zipfile(target):
            report(f"Analisando pacote {target.name}")
            scan_archive(target, target.name)
        elif target.suffix.lower() == ".asar":
            return SourceFinder._extract_asar(target, output_root, progress, tool_paths)
        else:
            raise ValueError("Escolha uma pasta, um arquivo-fonte, bytecode ou um pacote ZIP/ASAR/APK/AAB/JAR suportado.")

        report("Salvando manifesto e relatório")
        manifest_data = {
            "app": APP_NAME,
            "created_at": _dt.datetime.now().astimezone().isoformat(timespec="seconds"),
            "target": str(target),
            "output": str(destination),
            "source_count": len(manifest),
            "complete_source_count": sum(
                not SourceFinder._is_partial_decompilation(item.get("method", ""))
                and "descompilação parcial" not in item.get("method", "").casefold()
                for item in manifest
            ),
            "partial_source_count": sum(
                "descompilação parcial" in item.get("method", "").casefold() for item in manifest
            ),
            "artifact_count": len(artifacts),
            "failed_count": len(failures),
            "files": manifest,
            "artifacts": artifacts,
            "failures": failures,
        }
        (destination / "manifest.json").write_text(
            json.dumps(manifest_data, ensure_ascii=False, indent=2), encoding="utf-8")
        report_lines = [
            f"{APP_NAME} — relatório de extração",
            f"Alvo: {target}",
            f"Destino: {destination}",
            f"Fontes recuperadas: {len(manifest)}",
            f"Itens não recuperados: {len(failures)}",
            "",
            "ARQUIVOS RECUPERADOS",
        ]
        report_lines.extend(
            f"{'[PARCIAL]' if 'descompilação parcial' in item.get('method', '').casefold() else '[OK]'} "
            f"{item['file']} — {item['lines']} linhas ({item['method']})"
            for item in manifest
        )
        if artifacts:
            report_lines.extend(["", "BYTECODE PRESERVADO"])
            report_lines.extend(f"[BINÁRIO] {item['file']} — {item['bytes']:,} bytes" for item in artifacts)
        if failures:
            report_lines.extend(["", "ITENS NÃO RECUPERADOS"])
            report_lines.extend(f"[!] {item['file']} — {item['reason']}" for item in failures)
        (destination / "relatorio.txt").write_text("\n".join(report_lines) + "\n", encoding="utf-8")
        return {"destination": str(destination), "manifest": manifest_data}

    @staticmethod
    def _new_output_directory(output_root: str | Path, prefix="binary_extraction") -> Path:
        output_root = Path(output_root).expanduser().resolve()
        output_root.mkdir(parents=True, exist_ok=True)
        stamp = _dt.datetime.now().strftime("%Y%m%d_%H%M%S")
        base = f"{prefix}_{stamp}"
        candidate = output_root / base
        suffix = 2
        while candidate.exists():
            candidate = output_root / f"{base}_{suffix}"
            suffix += 1
        candidate.mkdir()
        return candidate

    @staticmethod
    def _bundled_tools_directory() -> Path:
        """Return the product-local tools folder for source and frozen builds."""
        if getattr(sys, "frozen", False):
            application_root = Path(sys.executable).resolve().parent
        else:
            application_root = Path(__file__).resolve().parent
        return application_root / "tools"

    @staticmethod
    def _managed_tools_directory() -> Path:
        """Return the per-user engine cache without touching the system Python install."""
        if os.environ.get("APPDATA"):
            base = Path(os.environ["APPDATA"])
        elif os.environ.get("XDG_DATA_HOME"):
            base = Path(os.environ["XDG_DATA_HOME"])
        else:
            base = Path.home() / ".local" / "share"
        return base / "Utility Hub" / "Py Source Finder" / "tools"

    @staticmethod
    def _resolve_tool(key: str, configured: Optional[dict] = None) -> Optional[str]:
        configured = configured or {}
        preferred = configured.get(key)
        if preferred and Path(preferred).expanduser().is_file():
            return str(Path(preferred).expanduser().resolve())

        names = {
            "pyinstaller": ("pyinstxtractor-ng", "pyinstxtractor-ng.exe"),
            "pyc_decompiler": ("pycdc.exe", "pycdc", "decompyle3.exe", "decompyle3",
                               "uncompyle6.exe", "uncompyle6"),
            "ilspy": ("ilspycmd", "ilspycmd.exe"),
            "jadx": ("jadx.bat", "jadx.exe", "jadx"),
            "asar": ("asar.cmd", "asar.exe", "asar"),
            "innoextract": ("innoextract.exe", "innoextract"),
            "sevenzip": ("7z.exe", "7zz.exe", "7za.exe", "7z", "7zz"),
            "upx": ("upx.exe", "upx"),
            "java": ("java.exe", "java"),
            "ghidra": ("analyzeHeadless", "analyzeHeadless.bat", "analyzeHeadless.sh"),
            "ida": ("idat64.exe", "idat.exe", "ida64.exe", "ida.exe"),
        }.get(key, ())
        tool_roots = (SourceFinder._bundled_tools_directory(), SourceFinder._managed_tools_directory())
        for tool_root in tool_roots:
            local_directories = {
                "pyinstaller": (tool_root, tool_root / "pyinstaller"),
                "pyc_decompiler": (tool_root / "pyc_decompiler", tool_root / "pycdc"),
            "ilspy": (tool_root / "ilspy",),
                "jadx": (tool_root / "jadx" / "bin", tool_root / "jadx"),
                "asar": (tool_root / "asar" / "bin", tool_root / "asar"),
                "innoextract": (tool_root / "innoextract",),
                "sevenzip": (tool_root / "7zip", tool_root / "sevenzip"),
                "upx": (tool_root / "upx",),
                "java": (tool_root / "java" / "bin",),
                "ghidra": (tool_root / "ghidra" / "support",),
            }.get(key, ())
            if key == "ghidra":
                ghidra_roots = (tool_root, tool_root / "ghidra")
                local_directories += tuple(
                    folder / "support"
                    for parent in ghidra_roots
                    for folder in sorted(parent.glob("ghidra_*"))
                )
            for directory in local_directories:
                for name in names:
                    candidate = directory / name
                    if candidate.is_file():
                        return str(candidate.resolve())

        for name in names:
            located = shutil.which(name)
            if located:
                return located
        scripts = Path(sysconfig.get_path("scripts"))
        for name in names:
            candidate = scripts / name
            if candidate.is_file():
                return str(candidate)
        if key == "ilspy":
            for name in names:
                candidate = Path.home() / ".dotnet" / "tools" / name
                if candidate.is_file():
                    return str(candidate)
        if key == "ghidra":
            ghidra_home = os.environ.get("GHIDRA_HOME")
            if ghidra_home:
                for name in names:
                    candidate = Path(ghidra_home) / "support" / name
                    if candidate.is_file():
                        return str(candidate)
        if key == "ida":
            for env_name in ("IDA_HOME", "IDA_DIR"):
                ida_home = os.environ.get(env_name)
                if ida_home:
                    for name in names:
                        candidate = Path(ida_home) / name
                        if candidate.is_file():
                            return str(candidate.resolve())
            for program_files in (os.environ.get("ProgramFiles"), os.environ.get("ProgramFiles(x86)")):
                if not program_files:
                    continue
                root = Path(program_files)
                for folder in sorted(root.glob("IDA*"), reverse=True):
                    for name in names:
                        candidate = folder / name
                        if candidate.is_file():
                            return str(candidate.resolve())
        if key == "pyinstaller" and importlib.util.find_spec("pyinstxtractor_ng") is not None:
            return "module:pyinstxtractor_ng"
        if key == "pyc_decompiler":
            for module in ("decompyle3", "uncompyle6"):
                if importlib.util.find_spec(module) is not None:
                    return f"module:{module}"
        return None

    @staticmethod
    def _tool_command(tool: str, arguments: list[str]) -> list[str]:
        if tool.startswith("module:"):
            return [sys.executable, "-m", tool.split(":", 1)[1], *map(str, arguments)]
        path = Path(tool)
        if path.suffix.lower() == ".py":
            return [sys.executable, str(path), *map(str, arguments)]
        command = [str(path), *map(str, arguments)]
        if os.name == "nt" and path.suffix.lower() in {".bat", ".cmd"}:
            command_text = subprocess.list2cmdline(command)
            return [os.environ.get("COMSPEC", "cmd.exe"), "/d", "/c", command_text]
        return command

    @staticmethod
    def _managed_apphost_assembly(path: str | Path) -> Optional[Path]:
        """Return the managed assembly launched by a native .NET apphost, when detectable."""
        candidate = Path(path)
        if candidate.suffix.lower() != ".exe":
            return None
        sibling = candidate.with_suffix(".dll")
        if not sibling.is_file():
            return None
        try:
            with candidate.open("rb") as handle:
                if handle.read(2) != b"MZ":
                    return None
                sample = handle.read(8 * 1024 * 1024).lower()
        except OSError:
            return None
        if b"hostfxr" not in sample and b"apphost" not in sample:
            return None
        try:
            return sibling if SourceFinder._is_managed_pe(sibling) else None
        except OSError:
            return None

    @staticmethod
    def _is_managed_pe(path: str | Path) -> bool:
        """Check the PE CLR data-directory entry without loading optional packages."""
        try:
            with Path(path).open("rb") as binary:
                if binary.read(2) != b"MZ":
                    return False
                binary.seek(0x3C)
                pe_offset_bytes = binary.read(4)
                if len(pe_offset_bytes) != 4:
                    return False
                pe_offset = int.from_bytes(pe_offset_bytes, "little")
                if pe_offset > 64 * 1024 * 1024:
                    return False
                binary.seek(pe_offset)
                if binary.read(4) != b"PE\0\0":
                    return False
                binary.seek(pe_offset + 20)
                optional_size_data = binary.read(2)
                if len(optional_size_data) != 2:
                    return False
                optional_size = int.from_bytes(optional_size_data, "little")
                if optional_size < 128 or optional_size > 4096:
                    return False
                binary.seek(pe_offset + 24)
                optional_header = binary.read(optional_size)
            magic = int.from_bytes(optional_header[:2], "little")
            if magic == 0x10B:
                number_offset, directory_offset = 92, 96
            elif magic == 0x20B:
                number_offset, directory_offset = 108, 112
            else:
                return False
            if len(optional_header) < directory_offset + (15 * 8):
                return False
            count = int.from_bytes(optional_header[number_offset:number_offset + 4], "little")
            clr_directory = optional_header[directory_offset + (14 * 8):directory_offset + (15 * 8)]
            return count > 14 and len(clr_directory) == 8 and int.from_bytes(clr_directory[:4], "little") != 0
        except (OSError, ValueError):
            return False

    @staticmethod
    def _is_binary_target(path: str | Path) -> bool:
        candidate = Path(path)
        if candidate.suffix.lower() in {
            ".exe", ".dll", ".pyd", ".sys", ".ocx", ".com", ".so", ".dylib",
            ".apk", ".aab", ".jar", ".dex", ".asar", ".msi", ".cab", ".appx", ".msix",
            ".7z", ".rar", ".iso", ".wim",
        }:
            return True
        try:
            with candidate.open("rb") as handle:
                magic = handle.read(4)
            return magic == b"MZ" or magic == b"\x7fELF" or magic in {
                b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe",
                b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe",
                b"\xca\xfe\xba\xbe",
            }
        except OSError:
            return False

    @staticmethod
    def _has_pyinstaller_cookie(path: str | Path) -> bool:
        known_cookies = (b"MEI\x0c\x0b\n\x0b\x0e", b"CYB\x0c\x0b\n\x0b\x0e")
        try:
            size = Path(path).stat().st_size
            with Path(path).open("rb") as handle:
                handle.seek(max(0, size - 8 * 1024 * 1024))
                tail = handle.read(8 * 1024 * 1024)
            return any(cookie in tail for cookie in known_cookies)
        except OSError:
            return False

    @staticmethod
    def _source_manifest(destination: Path, target: Path, binary_type: str,
                         method: str, extensions: set[str]) -> dict:
        files = []
        for path in sorted(destination.rglob("*")):
            if not path.is_file() or path.suffix.lower() not in extensions:
                continue
            try:
                line_count = 0
                total_bytes = 0
                final_byte = b""
                with path.open("rb") as handle:
                    while True:
                        chunk = handle.read(1024 * 1024)
                        if not chunk:
                            break
                        total_bytes += len(chunk)
                        line_count += chunk.count(b"\n")
                        final_byte = chunk[-1:]
                if total_bytes and final_byte != b"\n":
                    line_count += 1
                relative = path.relative_to(destination).as_posix()
                files.append({"file": relative, "method": method,
                              "bytes": total_bytes, "lines": line_count})
            except OSError:
                continue
        return {
            "app": APP_NAME,
            "created_at": _dt.datetime.now().astimezone().isoformat(timespec="seconds"),
            "target": str(target), "output": str(destination),
            "binary_type": binary_type, "method": method,
            "source_count": len(files), "artifact_count": 0,
            "failed_count": 0, "files": files, "artifacts": [], "failures": [],
        }

    @staticmethod
    def _write_binary_report(destination: Path, manifest: dict, notes: str = "") -> None:
        (destination / "manifest.json").write_text(
            json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
        partial_files = [
            item for item in manifest.get("files", [])
            if "descompilação parcial" in str(item.get("method", "")).casefold()
        ]
        complete_count = max(0, int(manifest.get("source_count", 0)) - len(partial_files))
        report = [
            f"{APP_NAME} — relatório de análise binária",
            f"Alvo: {manifest['target']}",
            f"Tipo detectado: {manifest['binary_type']}",
            f"Ferramenta: {manifest['method']}",
            f"Destino: {destination}",
            f"Arquivos de código: {manifest['source_count']} ({complete_count} completos, "
            f"{len(partial_files)} parciais)",
            "",
            "ARQUIVOS GERADOS",
        ]
        report.extend(
            f"{'[PARCIAL]' if item in partial_files else '[OK]'} "
            f"{item['file']} — {item['lines']:,} linhas ({item.get('method', 'extraído')})"
            for item in manifest["files"]
        )
        if manifest.get("artifacts"):
            report.extend(["", "ARQUIVOS BINÁRIOS PRESERVADOS"])
            report.extend(f"[BINÁRIO] {item['file']} — {item.get('bytes', 0):,} bytes" for item in manifest["artifacts"])
        if manifest.get("failures"):
            report.extend(["", "ITENS NÃO RECUPERADOS"])
            report.extend(f"[!] {item['file']} — {item['reason']}" for item in manifest["failures"])
        compatibility = manifest.get("compatibility")
        if isinstance(compatibility, dict):
            report.extend(["", "COMPATIBILIDADE DETECTADA",
                           f"Empacotador provável: {compatibility.get('primary', 'unknown')}",
                           f"Sinais: {', '.join(compatibility.get('detected', [])) or 'nenhum'}",
                           f"Motores recomendados: {', '.join(compatibility.get('recommended_engines', [])) or '—'}"])
            for error in compatibility.get("adapter_errors", []):
                report.append(f"[ADAPTER] {error}")
        if notes:
            report.extend(["", "SAÍDA DA FERRAMENTA", notes[-24_000:]])
        (destination / "relatorio.txt").write_text("\n".join(report) + "\n", encoding="utf-8")

    @staticmethod
    def _install_github_release_binary(
        api_url: str,
        repository: str,
        asset_names: tuple[str, ...],
        install_directory_name: str,
        destination_name: str,
        license_url: str,
        license_name: str,
        license_markers: tuple[str, ...],
        progress: Optional[Callable[[str], None]] = None,
    ) -> str:
        """Fetch one official release asset, verify its digest, and save its license."""
        if os.name != "nt":
            raise RuntimeError("A instalação automática destes motores está configurada para Windows.")

        def report(message: str) -> None:
            if progress:
                progress(message)

        headers = {"User-Agent": "UtilityHub-PySourceFinder", "Accept": "application/vnd.github+json"}
        try:
            report(f"Consultando a versão oficial de {repository.rsplit('/', 1)[-1]}…")
            with urllib.request.urlopen(urllib.request.Request(api_url, headers=headers), timeout=25) as response:
                release_payload = response.read(2 * 1024 * 1024 + 1)
            if len(release_payload) > 2 * 1024 * 1024:
                raise RuntimeError("A resposta da API do GitHub excedeu o limite de tamanho.")
            release_data = json.loads(release_payload.decode("utf-8"))
        except (OSError, urllib.error.URLError, TimeoutError, ValueError, UnicodeDecodeError) as exc:
            raise RuntimeError(f"Não consegui consultar o GitHub: {exc}") from exc

        assets = release_data.get("assets", []) if isinstance(release_data, dict) else []
        asset = next((item for item in assets if item.get("name") in asset_names), None)
        if not asset:
            raise RuntimeError(
                f"A versão {release_data.get('tag_name', '?')} não publicou nenhum destes arquivos: "
                f"{', '.join(asset_names)}."
            )
        asset_name = str(asset.get("name", ""))
        download_url = str(asset.get("browser_download_url", ""))
        parsed_url = urllib.parse.urlparse(download_url)
        if parsed_url.scheme != "https" or parsed_url.netloc.lower() != "github.com":
            raise RuntimeError("O GitHub retornou um endereço de download inesperado.")

        digest = str(asset.get("digest", ""))
        if not digest.startswith("sha256:") or len(digest.split(":", 1)[1]) != 64:
            raise RuntimeError("A publicação oficial não fornece um SHA-256 verificável para este arquivo.")
        expected_hash = digest.split(":", 1)[1].lower()
        try:
            expected_size = int(asset.get("size", 0))
        except (TypeError, ValueError):
            expected_size = 0
        if expected_size <= 0 or expected_size > 64 * 1024 * 1024:
            raise RuntimeError("O tamanho publicado para o motor está fora do limite esperado.")

        install_directory = SourceFinder._managed_tools_directory() / install_directory_name
        install_directory.mkdir(parents=True, exist_ok=True)
        destination = install_directory / destination_name
        temporary = install_directory / f"{destination_name}.part"
        hasher = hashlib.sha256()
        received = 0
        try:
            report(f"Baixando {asset_name}… 0%")
            request = urllib.request.Request(download_url, headers={"User-Agent": "UtilityHub-PySourceFinder"})
            with urllib.request.urlopen(request, timeout=60) as response, temporary.open("wb") as output:
                while True:
                    chunk = response.read(1024 * 1024)
                    if not chunk:
                        break
                    received += len(chunk)
                    if received > expected_size or received > 64 * 1024 * 1024:
                        raise RuntimeError("O download ultrapassou o tamanho anunciado pelo GitHub.")
                    hasher.update(chunk)
                    output.write(chunk)
                    report(f"Baixando {asset_name}… {min(99, received * 100 // expected_size)}%")
            if received != expected_size:
                raise RuntimeError(f"Download incompleto: {received} de {expected_size} bytes.")
            actual_hash = hasher.hexdigest()
            if actual_hash != expected_hash:
                raise RuntimeError("O SHA-256 do arquivo baixado não corresponde ao publicado pelo GitHub.")
            with temporary.open("rb") as downloaded:
                if downloaded.read(2) != b"MZ":
                    raise RuntimeError("O motor baixado não é um executável Windows válido.")
            license_parts = urllib.parse.urlparse(license_url)
            if license_parts.scheme != "https" or license_parts.netloc.lower() != "raw.githubusercontent.com":
                raise RuntimeError("O GitHub retornou um endereço de licença inesperado.")
            license_request = urllib.request.Request(license_url, headers={"User-Agent": "UtilityHub-PySourceFinder"})
            with urllib.request.urlopen(license_request, timeout=25) as response:
                license_text = response.read(100_001).decode("utf-8")
            if len(license_text) > 100_000 or not all(marker in license_text for marker in license_markers):
                raise RuntimeError(f"O texto de licença {license_name} não passou pela validação.")
            os.replace(temporary, destination)
        except (OSError, urllib.error.URLError, TimeoutError) as exc:
            raise RuntimeError(f"Não consegui baixar o motor oficial: {exc}") from exc
        finally:
            try:
                temporary.unlink(missing_ok=True)
            except OSError:
                pass

        (install_directory / "THIRD_PARTY_NOTICE.txt").write_text(
            f"Motor: {repository.rsplit('/', 1)[-1]}\n"
            f"Versão: {release_data.get('tag_name', '?')}\n"
            f"Licença: {license_name}\n"
            f"Origem: {repository}\n"
            f"Artefato: {asset_name}\n"
            f"SHA-256 verificado: {expected_hash}\n",
            encoding="utf-8",
        )
        (install_directory / "LICENSE.txt").write_text(license_text, encoding="utf-8")
        report(f"{repository.rsplit('/', 1)[-1]} instalado e verificado.")
        return str(destination.resolve())

    @staticmethod
    def _install_pyinstaller_engine(progress: Optional[Callable[[str], None]] = None) -> str:
        """Install the upstream PyInstaller archive extractor in the user tool cache."""
        existing = SourceFinder._resolve_tool("pyinstaller")
        if existing:
            return existing
        return SourceFinder._install_github_release_binary(
            PYINSTALLER_RELEASE_API, PYINSTALLER_REPOSITORY,
            ("pyinstxtractor-ng.exe",), "pyinstaller", "pyinstxtractor-ng.exe",
            "https://raw.githubusercontent.com/pyinstxtractor/pyinstxtractor-ng/main/LICENSE",
            "GPL-3.0-only", ("GNU GENERAL PUBLIC LICENSE", "Version 3"), progress,
        )

    @staticmethod
    def _install_pycdc_engine(progress: Optional[Callable[[str], None]] = None) -> str:
        """Install pycdc-rs for reconstructing Python source from .pyc bytecode."""
        existing = SourceFinder._resolve_tool("pyc_decompiler")
        if existing:
            return existing
        architecture = os.environ.get("PROCESSOR_ARCHITECTURE", "").lower()
        if not architecture:
            import platform
            architecture = platform.machine().lower()
        asset_name = "pycdc-aarch64-windows.exe" if architecture in {"arm64", "aarch64"} else "pycdc-x86_64-windows.exe"
        return SourceFinder._install_github_release_binary(
            PYCDC_RELEASE_API, PYCDC_REPOSITORY,
            (asset_name,), "pyc_decompiler", "pycdc.exe",
            "https://raw.githubusercontent.com/ejfkdev/pycdc/main/LICENSE",
            "MIT", ("MIT License",), progress,
        )

    @staticmethod
    def _install_ilspy_engine(progress: Optional[Callable[[str], None]] = None) -> str:
        """Install ILSpy's command line with the .NET tool runner in the user engine cache."""
        existing = SourceFinder._resolve_tool("ilspy")
        if existing:
            return existing
        dotnet = shutil.which("dotnet")
        if not dotnet:
            raise RuntimeError(
                "O ILSpy precisa do SDK do .NET. Instale em https://dotnet.microsoft.com/download "
                "e repita a extração."
            )
        tool_directory = SourceFinder._managed_tools_directory() / "ilspy"
        tool_directory.mkdir(parents=True, exist_ok=True)

        def report(message: str) -> None:
            if progress:
                progress(message)

        report("Instalando o ILSpy na pasta de ferramentas do usuário…")
        attempts = (
            [dotnet, "tool", "install", "ilspycmd", "--version", ILSPY_TOOL_VERSION,
             "--tool-path", str(tool_directory)],
            [dotnet, "tool", "install", "ilspycmd", "--tool-path", str(tool_directory)],
        )
        history: list[str] = []
        for command in attempts:
            try:
                completed = subprocess.run(
                    command, capture_output=True, text=True, encoding="utf-8",
                    errors="replace", timeout=600, check=False,
                )
            except (OSError, subprocess.TimeoutExpired) as exc:
                raise RuntimeError(f"O instalador do ILSpy não concluiu: {exc}") from exc
            history.append((completed.stdout or "") + (completed.stderr or ""))
            if completed.returncode == 0 and (tool_directory / "ilspycmd.exe").is_file():
                break
        executable = tool_directory / "ilspycmd.exe"
        if not executable.is_file():
            raise RuntimeError("O ILSpy não foi instalado. Saída do dotnet: " + "\n".join(history)[-3_000:])
        (tool_directory / "THIRD_PARTY_NOTICE.txt").write_text(
            "Motor: ILSpy (ilspycmd)\nLicença: MIT\nOrigem: https://github.com/icsharpcode/ILSpy\n"
            f"Versão preferida: {ILSPY_TOOL_VERSION}\n",
            encoding="utf-8",
        )
        report("ILSpy instalado e verificado.")
        return str(executable.resolve())

    @staticmethod
    def _install_jadx_engine(progress: Optional[Callable[[str], None]] = None) -> str:
        """Install the official JADX release archive in the user engine cache."""
        existing = SourceFinder._resolve_tool("jadx")
        if existing:
            return existing
        if not SourceFinder._resolve_tool("java"):
            raise RuntimeError("O JADX precisa de um Java Runtime. Instale o Java 11 ou superior e repita a extração.")

        def report(message: str) -> None:
            if progress:
                progress(message)

        headers = {"User-Agent": "UtilityHub-PySourceFinder", "Accept": "application/vnd.github+json"}
        report("Consultando a versão oficial do JADX…")
        try:
            with urllib.request.urlopen(
                urllib.request.Request(JADX_RELEASE_API, headers=headers), timeout=25
            ) as response:
                payload = response.read(2 * 1024 * 1024 + 1)
        except (OSError, urllib.error.URLError, TimeoutError) as exc:
            raise RuntimeError(f"Não consegui consultar o GitHub: {exc}") from exc
        if len(payload) > 2 * 1024 * 1024:
            raise RuntimeError("A resposta da API do GitHub excedeu o limite de tamanho.")
        try:
            release = json.loads(payload.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise RuntimeError(f"A API do GitHub não retornou JSON válido: {exc}") from exc
        assets = release.get("assets", []) if isinstance(release, dict) else []
        asset = next((item for item in assets
                      if str(item.get("name", "")).startswith("jadx-")
                      and str(item.get("name", "")).endswith(".zip")), None)
        if not asset:
            raise RuntimeError(f"A versão {release.get('tag_name', '?')} do JADX não publicou um arquivo .zip.")
        download_url = str(asset.get("browser_download_url", ""))
        parsed = urllib.parse.urlparse(download_url)
        if parsed.scheme != "https" or parsed.netloc.lower() != "github.com":
            raise RuntimeError("O GitHub retornou um endereço de download inesperado para o JADX.")
        digest = str(asset.get("digest", ""))
        if not digest.startswith("sha256:") or len(digest.split(":", 1)[1]) != 64:
            raise RuntimeError("A publicação oficial do JADX não fornece um SHA-256 verificável.")
        expected_hash = digest.split(":", 1)[1].lower()
        try:
            expected_size = int(asset.get("size", 0))
        except (TypeError, ValueError):
            expected_size = 0
        if not 0 < expected_size <= 256 * 1024 * 1024:
            raise RuntimeError("O tamanho publicado para o JADX está fora do limite esperado.")
        tool_directory = SourceFinder._managed_tools_directory() / "jadx"
        staging = tool_directory.with_name("jadx.staging")
        temporary = tool_directory.with_name("jadx-download.zip")
        shutil.rmtree(staging, ignore_errors=True)
        staging.mkdir(parents=True, exist_ok=True)
        hasher = hashlib.sha256()
        received = 0
        report(f"Baixando {asset.get('name')}…")
        try:
            request = urllib.request.Request(download_url, headers={"User-Agent": "UtilityHub-PySourceFinder"})
            with urllib.request.urlopen(request, timeout=120) as response, temporary.open("wb") as output:
                while True:
                    chunk = response.read(1024 * 1024)
                    if not chunk:
                        break
                    received += len(chunk)
                    if received > expected_size or received > 256 * 1024 * 1024:
                        raise RuntimeError("O download do JADX ultrapassou o tamanho anunciado.")
                    hasher.update(chunk)
                    output.write(chunk)
                    report(f"Baixando JADX… {min(99, received * 100 // expected_size)}%")
            if received != expected_size or hasher.hexdigest() != expected_hash:
                raise RuntimeError("O SHA-256 do JADX baixado não corresponde ao publicado pelo GitHub.")
            with zipfile.ZipFile(temporary) as archive:
                for member in archive.infolist():
                    member_name = member.filename.replace("\\", "/")
                    if member_name.startswith("/") or ".." in member_name.split("/"):
                        raise RuntimeError("O arquivo do JADX contém um caminho inseguro.")
                archive.extractall(staging)
            launchers = sorted(staging.rglob("bin/jadx.bat"))
            if not launchers:
                raise RuntimeError("O arquivo do JADX não contém o launcher bin/jadx.bat.")
            extracted_root = launchers[0].parent.parent
            shutil.rmtree(tool_directory, ignore_errors=True)
            shutil.move(str(extracted_root), str(tool_directory))
        finally:
            try:
                temporary.unlink(missing_ok=True)
            except OSError:
                pass
            shutil.rmtree(staging, ignore_errors=True)
        launcher = tool_directory / "bin" / "jadx.bat"
        if not launcher.is_file():
            raise RuntimeError("O JADX foi baixado, mas o launcher não está no local esperado.")
        (tool_directory / "THIRD_PARTY_NOTICE.txt").write_text(
            f"Motor: JADX\nVersão: {release.get('tag_name', '?')}\nLicença: Apache-2.0\n"
            f"Origem: {JADX_REPOSITORY}\nArtefato: {asset.get('name')}\n"
            f"SHA-256 verificado: {expected_hash}\n",
            encoding="utf-8",
        )
        report("JADX instalado e verificado.")
        return str(launcher.resolve())

    @staticmethod
    def _extract_with_ida(target: Path, output_root: Path,
                          tool_paths: Optional[dict] = None,
                          progress: Optional[Callable[[str], None]] = None) -> dict:
        """Run IDA in batch mode and export Hex-Rays pseudocode for recognized functions."""
        tool = SourceFinder._resolve_tool("ida", tool_paths)
        if not tool:
            raise RuntimeError("IDA não está instalado ou não foi encontrado.")
        if progress:
            progress("Analisando o executável com IDA e Hex-Rays…")

        destination = SourceFinder._new_output_directory(output_root, "utility_hub_ida")
        pseudocode_path = destination / "funcoes_descompiladas.c"
        status_path = destination / "ida_status.txt"
        with tempfile.TemporaryDirectory(prefix="utilityhub_ida_") as work:
            work_dir = Path(work)
            database_path = work_dir / "utilityhub_analysis.i64"
            log_path = destination / "ida_log.txt"
            script_path = work_dir / "utilityhub_export.py"
            script_path.write_text(
                "# Utility Hub: exporta pseudocódigo C via Hex-Rays.\n"
                "import ida_auto\n"
                "import ida_funcs\n"
                "import ida_hexrays\n"
                "import ida_pro\n"
                "import idautils\n"
                "import json\n"
                "\n"
                f"output_path = {json.dumps(str(pseudocode_path))}\n"
                f"status_path = {json.dumps(str(status_path))}\n"
                f"target_path = {json.dumps(str(target))}\n"
                "exit_code = 0\n"
                "try:\n"
                "    ida_auto.auto_wait()\n"
                "    if not ida_hexrays.init_hexrays_plugin():\n"
                "        raise RuntimeError('O descompilador Hex-Rays não está disponível nesta instalação/licença do IDA.')\n"
                "    exported = 0\n"
                "    failed = 0\n"
                "    with open(output_path, 'w', encoding='utf-8', newline='\\n') as out:\n"
                "        out.write('/* Utility Hub — pseudocódigo reconstruído pelo IDA/Hex-Rays.\\n')\n"
                "        out.write(' * Não corresponde ao código-fonte original.\\n')\n"
                "        out.write(' * Alvo: ' + target_path.replace('*/', '* /') + '\\n */\\n')\n"
                "        for ea in idautils.Functions():\n"
                "            function = ida_funcs.get_func(ea)\n"
                "            if function is None or function.flags & (ida_funcs.FUNC_LIB | ida_funcs.FUNC_THUNK):\n"
                "                continue\n"
                "            name = ida_funcs.get_func_name(ea).replace('*/', '* /')\n"
                "            out.write('\\n/* ' + name + ' @ 0x%X */\\n' % ea)\n"
                "            try:\n"
                "                result = ida_hexrays.decompile(ea)\n"
                "                if result is None:\n"
                "                    raise RuntimeError('Hex-Rays não retornou pseudocódigo')\n"
                "                out.write(str(result) + '\\n')\n"
                "                exported += 1\n"
                "            except Exception as error:\n"
                "                failed += 1\n"
                "                out.write('/* Falha nesta função: ' + str(error).replace('*/', '* /') + ' */\\n')\n"
                "            if (exported + failed) % 40 == 0:\n"
                "                out.flush()\n"
                "        out.flush()\n"
                "    if exported == 0:\n"
                "        raise RuntimeError('Nenhuma função pôde ser descompilada pelo Hex-Rays.')\n"
                "    with open(status_path, 'w', encoding='utf-8') as status:\n"
                "        status.write('Funções exportadas: %d\\nFalhas individuais: %d\\n' % (exported, failed))\n"
                "except Exception as error:\n"
                "    exit_code = 1\n"
                "    with open(status_path, 'w', encoding='utf-8') as status:\n"
                "        status.write(type(error).__name__ + ': ' + str(error))\n"
                "finally:\n"
                "    ida_pro.qexit(exit_code)\n",
                encoding="utf-8",
            )
            command = SourceFinder._tool_command(tool, [
                "-A", "-c", f"-o{database_path}", f"-L{log_path}", f"-S{script_path}", str(target),
            ])
            try:
                completed = subprocess.run(command, capture_output=True, text=True,
                                           encoding="utf-8", errors="replace", timeout=1800, check=False)
            except (OSError, subprocess.TimeoutExpired) as exc:
                (destination / "ida_log.txt").write_text(str(exc), encoding="utf-8")
                raise RuntimeError(f"IDA não concluiu a análise em lote: {exc}") from exc

        tool_output = "\n".join(part for part in (completed.stdout, completed.stderr) if part)
        status = status_path.read_text(encoding="utf-8", errors="replace") if status_path.exists() else ""
        if not log_path.exists():
            log_path.write_text(tool_output[-24_000:], encoding="utf-8")
        if completed.returncode != 0 or not pseudocode_path.is_file() or "Funções exportadas:" not in status:
            detail = status or f"IDA encerrou com código {completed.returncode}."
            raise RuntimeError(f"IDA/Hex-Rays falhou. {detail} Log: {log_path}")

        method = "IDA/Hex-Rays — pseudocódigo C reconstruído"
        manifest = SourceFinder._source_manifest(
            destination, target, "Executável nativo C/C++", method, {".c"})
        if not manifest["files"]:
            raise RuntimeError("IDA terminou sem gerar pseudocódigo C.")
        notes = "\n".join(part for part in (status, tool_output) if part)
        SourceFinder._write_binary_report(destination, manifest, notes)
        return {"destination": str(destination), "manifest": manifest}

    @staticmethod
    def _packager_profile(target: str | Path) -> dict:
        """Identify common executable packagers from bounded file evidence."""
        path = Path(target)
        size = path.stat().st_size
        sample_size = min(size, 16 * 1024 * 1024)
        with path.open("rb") as handle:
            head = handle.read(min(8 * 1024 * 1024, sample_size))
            tail = b""
            if size > len(head):
                handle.seek(max(0, size - 8 * 1024 * 1024))
                tail = handle.read(8 * 1024 * 1024)
        sample = head + b"\n" + tail
        folded = sample.lower()
        markers = {
            "pyinstaller": (b"pyinstaller", b"pyi-", b"pyimod", b"pyiboot", b"pyi_rth_"),
            "py2exe": (b"py2exe", b"pythonscript", b"_memimporter", b"zipextimporter"),
            "cx_freeze": (b"cx_freeze", b"cx-freeze", b"library.zip", b"base_library.zip"),
            "nuitka": (b"nuitka", b"__nuitka__", b"nuitka_onefile"),
            "pyoxidizer": (b"pyoxidizer", b"oxidized_importer", b"python-resource"),
            "pyarmor": (b"pyarmor", b"pyarmor_runtime", b"_pytransform"),
            "electron": (b"electron", b"resources\\app.asar", b"resources/app.asar", b"chrome_elf.dll"),
            "launch4j": (b"launch4j", b"org.apache.tools.launch4j"),
            "go": (b"go build id:", b"runtime.main", b"runtime.morestack"),
            "rust": (b"rust_eh_personality", b"rust_begin_unwind", b"panic_unwind"),
            "upx": (b"upx0", b"upx1", b"upx!"),
            "inno_setup": (b"inno setup setup data", b"inno setup message"),
            "nsis": (b"nullsoftinst", b"nsis error", b"$pluginsdir"),
            "installshield": (b"installshield", b"isprobec.dll"),
            "dotnet": (b".net framework", b"mscoree.dll", b"system.private.corelib", b"hostfxr"),
            "java": (b"meta-inf/manifest.mf", b"org/jre", b"jvm.dll", b"launch4j"),
        }
        detected = []
        evidence: dict[str, list[str]] = {}
        if DotNetBundleReader.SIGNATURE in sample:
            try:
                bundle_manifest = DotNetBundleReader.find_manifest(path)
            except (OSError, RuntimeError, ValueError):
                bundle_manifest = None
            if bundle_manifest:
                detected.append("dotnet_single_file_bundle")
                evidence["dotnet_single_file_bundle"] = [".NET single-file bundle manifest"]
        for name, signatures in markers.items():
            hits = [signature.decode("ascii", errors="replace") for signature in signatures if signature in folded]
            if hits:
                detected.append(name)
                evidence[name] = hits[:12]
        archive_signatures = {
            "sevenzip_sfx": (b"7z\xbc\xaf'\x1c",),
            "rar_sfx": (b"Rar!\x1a\x07",),
            "cab_sfx": (b"MSCF",),
            "zip_sfx": (b"PK\x03\x04", b"PK\x05\x06"),
        }
        for name, signatures in archive_signatures.items():
            hits = [signature.hex(" ") for signature in signatures if signature in sample]
            if hits:
                detected.append(name)
                evidence[name] = hits
        if SourceFinder._has_pyinstaller_cookie(path) and "pyinstaller" not in detected:
            detected.insert(0, "pyinstaller")
            evidence["pyinstaller"] = ["PyInstaller archive cookie"]
        if path.suffix.lower() in {".msi", ".cab", ".appx", ".msix"}:
            detected.append("windows_installer")
        if not detected:
            detected = ["native_or_unknown"]
        primary = detected[0]
        recommendations = {
            "pyinstaller": ["pyinstxtractor-ng", "pycdc"],
            "py2exe": ["embedded ZIP extraction", "pycdc for .pyc"],
            "cx_freeze": ["adjacent library.zip extraction", "embedded ZIP extraction"],
            "nuitka": ["Ghidra or IDA for native pseudocode", "inspect adjacent onefile data"],
            "pyoxidizer": ["Ghidra or IDA for native pseudocode", "inspect embedded resources"],
            "pyarmor": ["extract package first", "decompile bytecode if readable"],
            "electron": ["extract resources/app.asar", "inspect JavaScript and source maps"],
            "launch4j": ["scan appended JAR/ZIP", "JADX or Java decompiler for classes"],
            "go": ["Ghidra or IDA for native pseudocode"],
            "rust": ["Ghidra or IDA for native pseudocode"],
            "upx": ["UPX decompression", "then retry the native analyzer"],
            "inno_setup": ["innoextract for installer contents"],
            "nsis": ["7-Zip for installer contents"],
            "installshield": ["7-Zip or dedicated installer extractor"],
            "dotnet": ["ILSpy for C# reconstruction"],
            "dotnet_single_file_bundle": ["extract the embedded assemblies, then decompile with ILSpy"],
            "java": ["JADX for Java bytecode and archives"],
            "native_or_unknown": ["IDA/Hex-Rays or Ghidra for pseudocode"],
            "windows_installer": ["7-Zip or the corresponding installer extractor"],
            "sevenzip_sfx": ["7-Zip to extract the self-extracting archive"],
            "rar_sfx": ["7-Zip or WinRAR to inspect the appended archive"],
            "cab_sfx": ["7-Zip to inspect the cabinet payload"],
            "zip_sfx": ["built-in ZIP reader for an appended archive"],
        }
        return {
            "primary": primary,
            "detected": detected,
            "evidence": evidence,
            "recommended_engines": recommendations.get(primary, []),
            "recognition": "heuristic signatures; confirm with the file structure and extraction report",
        }

    @staticmethod
    def _manifest_from_directory(destination: Path, target: Path, binary_type: str,
                                 method: str, notes: str = "") -> dict:
        files = SourceFinder._source_manifest(destination, target, binary_type, method, SOURCE_EXTENSIONS)["files"]
        artifacts = []
        for path in sorted(destination.rglob("*")):
            if not path.is_file() or path.suffix.lower() not in BINARY_ARTIFACT_EXTENSIONS:
                continue
            try:
                relative = path.relative_to(destination).as_posix()
                artifacts.append({"file": relative, "origin": str(target), "method": "artefato preservado",
                                  "bytes": path.stat().st_size, "lines": 0})
            except OSError:
                continue
        return {
            "app": APP_NAME,
            "created_at": _dt.datetime.now().astimezone().isoformat(timespec="seconds"),
            "target": str(target), "output": str(destination), "binary_type": binary_type,
            "method": method, "source_count": len(files), "artifact_count": len(artifacts),
            "failed_count": 0, "files": files, "artifacts": artifacts, "failures": [],
            "tool_output": notes[-24_000:] if notes else "",
        }

    @staticmethod
    def _extract_asar(target: str | Path, output_root: str | Path,
                      progress: Optional[Callable[[str], None]] = None,
                      tool_paths: Optional[dict] = None) -> dict:
        """Read an Electron ASAR header and safely copy source/resource entries."""
        target = Path(target).expanduser().resolve()
        output_root = Path(output_root).expanduser().resolve()
        file_size = target.stat().st_size
        with target.open("rb") as handle:
            prefix = handle.read(16)
            if len(prefix) < 16:
                raise RuntimeError("O arquivo ASAR é menor que o cabeçalho mínimo.")
            outer_payload = int.from_bytes(prefix[0:4], "little")
            pickle_size = int.from_bytes(prefix[4:8], "little")
            pickle_payload = int.from_bytes(prefix[8:12], "little")
            json_size = int.from_bytes(prefix[12:16], "little")
            if outer_payload not in {4, 8} or pickle_size < 8 or pickle_size > 64 * 1024 * 1024:
                raise RuntimeError("Cabeçalho Pickle do ASAR inválido ou acima do limite de 64 MB.")
            if json_size <= 0 or json_size > pickle_size - 8 or json_size > 64 * 1024 * 1024:
                raise RuntimeError("Tamanho do JSON no cabeçalho ASAR inválido.")
            header_bytes = handle.read(json_size)
            if len(header_bytes) != json_size:
                raise RuntimeError("Cabeçalho JSON ASAR truncado.")
            try:
                header = json.loads(header_bytes.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise RuntimeError(f"JSON do cabeçalho ASAR inválido: {exc}") from exc
            if not isinstance(header, dict) or not isinstance(header.get("files"), dict):
                raise RuntimeError("O índice ASAR não contém uma árvore 'files'.")
            data_offset = 8 + pickle_size
            if data_offset > file_size:
                raise RuntimeError("O cabeçalho ASAR aponta para além do fim do arquivo.")

            output_root.mkdir(parents=True, exist_ok=True)
            destination = SourceFinder._new_output_directory(output_root, "utility_hub_electron")
            files: list[dict] = []
            artifacts: list[dict] = []
            failures: list[dict] = []
            members = 0
            total_bytes = 0
            unpacked_root = target.with_name(target.name + ".unpacked")

            def walk(nodes: dict, parent: str = "") -> None:
                nonlocal members, total_bytes
                for name, entry in nodes.items():
                    if not isinstance(name, str) or not isinstance(entry, dict):
                        failures.append({"file": str(name), "reason": "Entrada ASAR inválida."})
                        continue
                    relative = f"{parent}/{name}" if parent else name
                    safe_name = SourceFinder._safe_member_name(relative)
                    if not safe_name:
                        failures.append({"file": relative, "reason": "Caminho inseguro no índice ASAR."})
                        continue
                    children = entry.get("files")
                    if isinstance(children, dict):
                        walk(children, safe_name)
                        continue
                    if entry.get("link") is not None:
                        continue
                    suffix = Path(safe_name).suffix.lower()
                    if suffix not in SOURCE_EXTENSIONS | BINARY_ARTIFACT_EXTENSIONS:
                        continue
                    members += 1
                    if members > MAX_ARCHIVE_MEMBERS:
                        failures.append({"file": safe_name, "reason": "Limite de 50.000 itens ASAR atingido."})
                        return
                    try:
                        member_size = int(entry.get("size", 0))
                        if member_size < 0 or member_size > MAX_MEMBER_BYTES:
                            raise ValueError("item maior que o limite de 32 MB")
                        total_bytes += member_size
                        if total_bytes > MAX_TOTAL_ARCHIVE_BYTES:
                            raise ValueError("limite total de 512 MB atingido")
                        if entry.get("unpacked"):
                            external_path = (unpacked_root / Path(*safe_name.split("/"))).resolve()
                            if not external_path.is_relative_to(unpacked_root.resolve()):
                                raise ValueError("caminho de recurso externo inválido")
                            data = external_path.read_bytes()
                            if len(data) != member_size:
                                raise ValueError("tamanho do recurso externo não corresponde ao índice")
                        else:
                            relative_offset = int(entry.get("offset", "-1"))
                            absolute_offset = data_offset + relative_offset
                            if relative_offset < 0 or absolute_offset > file_size or member_size > file_size - absolute_offset:
                                raise ValueError("intervalo de dados fora do arquivo")
                            handle.seek(absolute_offset)
                            data = handle.read(member_size)
                            if len(data) != member_size:
                                raise ValueError("dados truncados")
                        output_name = safe_name
                        output_path = destination.joinpath(*output_name.split("/"))
                        output_path.parent.mkdir(parents=True, exist_ok=True)
                        if output_path.exists():
                            output_path = output_path.with_name(f"{output_path.stem}_{members}{output_path.suffix}")
                        if suffix == ".pyc":
                            text, method = SourceFinder._decompile_pyc_bytes(data, tool_paths)
                            if text is not None:
                                partial = SourceFinder._is_partial_decompilation(method)
                                if partial:
                                    bytecode_relative = output_path.relative_to(destination).as_posix()
                                    output_path.write_bytes(data)
                                    artifacts.append({
                                        "file": bytecode_relative,
                                        "origin": f"{target.name}::{safe_name}",
                                        "method": "bytecode original preservado; descompilação incompleta",
                                        "bytes": len(data), "lines": 0,
                                    })
                                    partial_name = SourceFinder._partial_pyc_source_name(bytecode_relative)
                                    partial_path = destination.joinpath(*partial_name.split("/"))
                                    partial_path.parent.mkdir(parents=True, exist_ok=True)
                                    base_path = partial_path
                                    duplicate_index = 2
                                    while partial_path.exists():
                                        partial_path = base_path.with_name(
                                            f"{base_path.stem}_{duplicate_index}{base_path.suffix}")
                                        partial_name = partial_path.relative_to(destination).as_posix()
                                        duplicate_index += 1
                                    text = SourceFinder._partial_source_text(text, bytecode_relative)
                                    partial_path.write_text(text, encoding="utf-8", newline="")
                                    files.append({"file": partial_name,
                                                  "origin": f"{target.name}::{safe_name}",
                                                  "method": f"descompilação parcial ({method})",
                                                  "bytes": len(data), "lines": text.count("\n") + 1})
                                    failures.append({
                                        "file": safe_name,
                                        "reason": (f"Descompilação incompleta; fonte parcial em {partial_name}; "
                                                   f"bytecode original preservado em {bytecode_relative}."),
                                    })
                                else:
                                    output_path = output_path.with_name(
                                        SourceFinder._pyc_source_name(output_path.name))
                                    output_path.write_text(text, encoding="utf-8", newline="")
                                    files.append({"file": output_path.relative_to(destination).as_posix(),
                                                  "origin": f"{target.name}::{safe_name}", "method": method,
                                                  "bytes": len(data), "lines": text.count("\n") + 1})
                            else:
                                output_path.write_bytes(data)
                                artifacts.append({"file": output_path.relative_to(destination).as_posix(),
                                                  "origin": f"{target.name}::{safe_name}", "method": method,
                                                  "bytes": len(data), "lines": 0})
                                failures.append({"file": safe_name, "reason": f"{method}; bytecode preservado."})
                        elif suffix in SOURCE_EXTENSIONS:
                            text = SourceFinder._decode_source(data)
                            output_path.write_text(text, encoding="utf-8", newline="")
                            files.append({"file": output_path.relative_to(destination).as_posix(),
                                          "origin": f"{target.name}::{safe_name}", "method": "ASAR · texto extraído",
                                          "bytes": len(data), "lines": text.count("\n") + (1 if text else 0)})
                        else:
                            output_path.write_bytes(data)
                            artifacts.append({"file": output_path.relative_to(destination).as_posix(),
                                              "origin": f"{target.name}::{safe_name}",
                                              "method": f"ASAR · artefato {suffix} preservado",
                                              "bytes": len(data), "lines": 0})
                    except (OSError, TypeError, ValueError, OverflowError) as exc:
                        failures.append({"file": safe_name, "reason": f"Não foi possível extrair: {exc}"})

            walk(header["files"])
        manifest = {
            "app": APP_NAME,
            "created_at": _dt.datetime.now().astimezone().isoformat(timespec="seconds"),
            "target": str(target), "output": str(destination), "binary_type": "Electron ASAR",
            "method": "parser ASAR embutido", "source_count": len(files),
            "complete_source_count": sum(
                "descompilação parcial" not in item.get("method", "").casefold() for item in files
            ),
            "partial_source_count": sum(
                "descompilação parcial" in item.get("method", "").casefold() for item in files
            ),
            "artifact_count": len(artifacts), "failed_count": len(failures),
            "files": files, "artifacts": artifacts, "failures": failures,
        }
        SourceFinder._write_binary_report(destination, manifest)
        return {"destination": str(destination), "manifest": manifest}

    @staticmethod
    def _extract_dotnet_single_file(target: Path, output_root: Path,
                                    tool_paths: Optional[dict] = None,
                                    progress: Optional[Callable[[str], None]] = None) -> dict:
        """Extract a bundled .NET application host and decompile its managed assemblies."""
        bundle = DotNetBundleReader.find_manifest(target)
        if not bundle:
            raise RuntimeError("O marcador de bundle .NET não foi encontrado no executável.")
        destination = SourceFinder._new_output_directory(output_root, "utility_hub_dotnet_bundle")
        payload_root = destination / "arquivos_do_bundle"
        payload_root.mkdir(parents=True, exist_ok=True)
        failures: list[dict] = []
        artifacts: list[dict] = []
        managed_assemblies: list[tuple[Path, dict]] = []
        type_names = {
            0: "desconhecido", 1: "assembly IL / ReadyToRun", 2: "biblioteca nativa",
            3: "deps.json", 4: "runtimeconfig.json", 5: "símbolos PDB",
        }
        seen_paths: set[str] = set()
        total_written = 0
        for index, entry in enumerate(bundle["entries"], start=1):
            raw_name = entry["path"]
            safe_name = SourceFinder._safe_member_name(raw_name)
            if not safe_name:
                failures.append({"file": raw_name, "reason": "O manifesto contém um caminho de saída inválido."})
                continue
            folded_name = safe_name.casefold()
            if folded_name in seen_paths:
                stem = Path(safe_name).stem
                suffix = Path(safe_name).suffix
                parent = Path(safe_name).parent
                safe_name = (parent / f"{stem}.duplicate_{index}{suffix}").as_posix()
            seen_paths.add(safe_name.casefold())
            output_path = payload_root.joinpath(*safe_name.split("/"))
            try:
                byte_count = DotNetBundleReader.extract_entry(target, output_path, entry)
                total_written += byte_count
                entry_type_name = type_names.get(entry["type"], f"tipo {entry['type']}")
                item = {
                    "file": output_path.relative_to(destination).as_posix(),
                    "origin": f"{target.name}::{raw_name}",
                    "method": f".NET bundle · {entry_type_name}",
                    "bytes": byte_count, "lines": 0,
                    "bundle_type": entry["type"], "bundle_compressed": bool(entry["compressed_size"]),
                }
                artifacts.append(item)
                if entry["type"] == 1 and output_path.suffix.lower() in {".dll", ".exe"}:
                    managed_assemblies.append((output_path, item))
            except (OSError, RuntimeError, ValueError, zlib.error) as exc:
                failures.append({"file": raw_name, "reason": str(exc)})
            if progress and (index == len(bundle["entries"]) or index % 25 == 0):
                progress(f"Extraindo bundle .NET… {index:,}/{len(bundle['entries']):,} itens")

        header_path = destination / "bundle_header.json"
        header_path.write_text(json.dumps(bundle["header"], ensure_ascii=False, indent=2), encoding="utf-8")
        manifest_path = destination / "bundle_entries.json"
        manifest_path.write_text(json.dumps(bundle, ensure_ascii=False, indent=2), encoding="utf-8")
        tool = SourceFinder._resolve_tool("ilspy", tool_paths)
        tool_notes = []
        decompiled = 0
        if tool:
            for assembly_index, (assembly_path, entry_info) in enumerate(managed_assemblies[:128], start=1):
                try:
                    if not SourceFinder._is_managed_pe(assembly_path):
                        continue
                    source_output = destination / "codigo_csharp" / f"assembly_{assembly_index:03d}_{_safe_slug(assembly_path.stem)}"
                    source_output.mkdir(parents=True, exist_ok=True)
                    command = SourceFinder._tool_command(
                        tool, ["-p", "-o", str(source_output), str(assembly_path)],
                    )
                    completed = subprocess.run(
                        command, capture_output=True, text=True, encoding="utf-8",
                        errors="replace", timeout=600, check=False,
                    )
                    output = "\n".join(part for part in (completed.stdout, completed.stderr) if part)
                    if output:
                        tool_notes.append(f"[{assembly_path.name}]\n{output[-4000:]}")
                    if completed.returncode != 0:
                        failures.append({"file": entry_info["file"],
                                         "reason": f"ILSpy encerrou com código {completed.returncode}."})
                    else:
                        decompiled += 1
                except (OSError, subprocess.TimeoutExpired, RuntimeError) as exc:
                    failures.append({"file": entry_info["file"], "reason": f"Falha no ILSpy: {exc}"})
                if progress:
                    progress(f"Descompilando assemblies .NET… {assembly_index:,}/{min(len(managed_assemblies), 128):,}")
            if len(managed_assemblies) > 128:
                failures.append({
                    "file": "assemblies gerenciadas",
                    "reason": f"Limite automático de 128 assemblies por bundle; {len(managed_assemblies) - 128:,} foram apenas extraídos.",
                })
        elif managed_assemblies:
            failures.append({
                "file": "assemblies .NET",
                "reason": "Assemblies foram extraídas; configure ilspycmd para gerar os arquivos C#.",
            })

        source_manifest = SourceFinder._source_manifest(
            destination, target, ".NET single-file bundle", "ILSpy — C# reconstruído de assemblies extraídas", {".cs"},
        )
        manifest = {
            **source_manifest,
            "binary_type": ".NET single-file bundle",
            "method": "manifest .NET local + extração dos recursos + ILSpy quando configurado",
            "source_count": len(source_manifest["files"]),
            "artifact_count": len(artifacts), "failed_count": len(failures),
            "files": source_manifest["files"], "artifacts": artifacts, "failures": failures,
            "compatibility": {
                "primary": "dotnet_single_file_bundle",
                "detected": ["dotnet_single_file_bundle"],
                "evidence": {"bundle_version": f"{bundle['header']['major_version']}.{bundle['header']['minor_version']}",
                             "bundle_id": bundle["header"]["bundle_id"],
                             "entries": len(bundle["entries"]), "expanded_bytes": total_written},
                "recommended_engines": ["ILSpy para as assemblies gerenciadas extraídas"],
            },
            "bundle": bundle["header"],
        }
        SourceFinder._write_binary_report(destination, manifest, "\n\n".join(tool_notes))
        return {"destination": str(destination), "manifest": manifest}

    @staticmethod
    def _extract_jadx(target: Path, output_root: Path,
                      tool_paths: Optional[dict] = None,
                      progress: Optional[Callable[[str], None]] = None) -> dict:
        tool = SourceFinder._resolve_tool("jadx", tool_paths)
        if not tool:
            raise RuntimeError("JADX não está configurado. Defina o caminho do executável jadx em Ferramentas.")
        if progress:
            progress("Descompilando classes Java/Dalvik com JADX…")
        destination = SourceFinder._new_output_directory(output_root, "utility_hub_java")
        command = SourceFinder._tool_command(tool, ["-d", str(destination), "--show-bad-code", str(target)])
        try:
            completed = subprocess.run(command, capture_output=True, text=True, encoding="utf-8",
                                       errors="replace", timeout=1800, check=False)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise RuntimeError(f"JADX não concluiu a descompilação: {exc}") from exc
        output = "\n".join(part for part in (completed.stdout, completed.stderr) if part)
        manifest = SourceFinder._manifest_from_directory(
            destination, target, "Java / Android bytecode", "JADX — código Java reconstruído", output)
        if completed.returncode != 0:
            manifest["failures"].append({"file": target.name, "reason": f"JADX encerrou com código {completed.returncode}."})
        manifest["failed_count"] = len(manifest["failures"])
        if not manifest["files"] and not manifest["artifacts"]:
            (destination / "jadx_log.txt").write_text(output[-24_000:], encoding="utf-8")
            raise RuntimeError(f"JADX não gerou fontes nem artefatos. Consulte {destination}.")
        SourceFinder._write_binary_report(destination, manifest, output)
        return {"destination": str(destination), "manifest": manifest}

    @staticmethod
    def _extract_with_sevenzip(target: Path, output_root: Path,
                               tool_paths: Optional[dict] = None,
                               progress: Optional[Callable[[str], None]] = None) -> dict:
        tool = SourceFinder._resolve_tool("sevenzip", tool_paths)
        if not tool:
            raise RuntimeError("7-Zip não está configurado; indique 7z.exe em Ferramentas.")
        if progress:
            progress("Extraindo o contêiner do instalador com 7-Zip…")
        destination = SourceFinder._new_output_directory(output_root, "utility_hub_installer")
        command = SourceFinder._tool_command(tool, ["x", "-y", f"-o{destination}", str(target)])
        try:
            completed = subprocess.run(command, capture_output=True, text=True, encoding="utf-8",
                                       errors="replace", timeout=1800, check=False)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise RuntimeError(f"7-Zip não concluiu a extração: {exc}") from exc
        output = "\n".join(part for part in (completed.stdout, completed.stderr) if part)
        manifest = SourceFinder._manifest_from_directory(
            destination, target, "Instalador/contêiner", "7-Zip — conteúdo extraído", output)
        if completed.returncode != 0:
            manifest["failures"].append({"file": target.name, "reason": f"7-Zip encerrou com código {completed.returncode}."})
        if not manifest["files"] and not manifest["artifacts"]:
            raise RuntimeError(f"7-Zip não extraiu arquivos compatíveis. Consulte o log em {destination}.")
        manifest["failed_count"] = len(manifest["failures"])
        SourceFinder._write_binary_report(destination, manifest, output)
        return {"destination": str(destination), "manifest": manifest}

    @staticmethod
    def _extract_with_innoextract(target: Path, output_root: Path,
                                  tool_paths: Optional[dict] = None,
                                  progress: Optional[Callable[[str], None]] = None) -> dict:
        tool = SourceFinder._resolve_tool("innoextract", tool_paths)
        if not tool:
            raise RuntimeError("innoextract não está configurado; indique seu executável em Ferramentas.")
        if progress:
            progress("Extraindo arquivos do instalador Inno Setup…")
        destination = SourceFinder._new_output_directory(output_root, "utility_hub_inno")
        command = SourceFinder._tool_command(tool, ["--extract", "--output-dir", str(destination), str(target)])
        try:
            completed = subprocess.run(command, capture_output=True, text=True, encoding="utf-8",
                                       errors="replace", timeout=1800, check=False)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise RuntimeError(f"innoextract não concluiu a extração: {exc}") from exc
        output = "\n".join(part for part in (completed.stdout, completed.stderr) if part)
        manifest = SourceFinder._manifest_from_directory(
            destination, target, "Inno Setup", "innoextract — conteúdo do instalador", output)
        if completed.returncode != 0:
            manifest["failures"].append({"file": target.name, "reason": f"innoextract encerrou com código {completed.returncode}."})
        if not manifest["files"] and not manifest["artifacts"]:
            raise RuntimeError(f"innoextract não extraiu arquivos compatíveis. Consulte {destination}.")
        manifest["failed_count"] = len(manifest["failures"])
        SourceFinder._write_binary_report(destination, manifest, output)
        return {"destination": str(destination), "manifest": manifest}

    @staticmethod
    def _extract_attached_zip(target: Path, output_root: Path,
                              tool_paths: Optional[dict] = None,
                              progress: Optional[Callable[[str], None]] = None) -> Optional[dict]:
        """Recover appended py2exe ZIP payloads and ZIP-based launchers."""
        try:
            if not zipfile.is_zipfile(target):
                return None
            with zipfile.ZipFile(target) as archive:
                members = archive.infolist()
                has_python_content = any(
                    Path(item.filename).suffix.lower() in SOURCE_EXTENSIONS | BINARY_ARTIFACT_EXTENSIONS
                    for item in members if not item.is_dir()
                )
            if not has_python_content:
                return None
        except (OSError, zipfile.BadZipFile, RuntimeError):
            return None
        if progress:
            progress("Localizei um ZIP anexado ao executável; lendo os módulos empacotados…")
        result = SourceFinder.extract_target(target, output_root, progress, tool_paths)
        manifest = result["manifest"]
        manifest["target"] = str(target)
        manifest["binary_type"] = "Executável com ZIP anexado (py2exe/launcher compatível)"
        manifest["method"] = "zipfile embutido + recuperação de fontes/bytecode"
        (Path(result["destination"]) / "manifest.json").write_text(
            json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
        SourceFinder._write_binary_report(Path(result["destination"]), manifest)
        return result

    @staticmethod
    def _extract_adjacent_python_archives(target: Path, output_root: Path,
                                          tool_paths: Optional[dict] = None,
                                          progress: Optional[Callable[[str], None]] = None) -> Optional[dict]:
        """Inspect common cx_Freeze/standalone Python sidecar archives."""
        candidates = []
        parent = target.parent
        for direct_name in ("library.zip", "base_library.zip", "python.zip", "lib.zip"):
            candidates.append(parent / direct_name)
        for folder_name in ("lib", "library", "python", "python3", "python311", "python312", "python313", "python314"):
            folder = parent / folder_name
            if folder.is_dir():
                try:
                    candidates.extend(sorted(folder.glob("*.zip"), key=lambda item: item.name.casefold())[:20])
                except OSError:
                    continue
        seen = set()
        for archive_path in candidates:
            normalized = os.path.normcase(str(archive_path.resolve(strict=False)))
            if normalized in seen or not archive_path.is_file():
                continue
            seen.add(normalized)
            try:
                if not zipfile.is_zipfile(archive_path):
                    continue
                with zipfile.ZipFile(archive_path) as archive:
                    has_source = any(Path(item.filename).suffix.lower() in SOURCE_EXTENSIONS | BINARY_ARTIFACT_EXTENSIONS
                                     for item in archive.infolist() if not item.is_dir())
                if not has_source:
                    continue
            except (OSError, zipfile.BadZipFile, RuntimeError):
                continue
            if progress:
                progress(f"Lendo arquivo Python adjacente: {archive_path.name}…")
            result = SourceFinder.extract_target(archive_path, output_root, progress, tool_paths)
            result["manifest"]["target"] = str(target)
            result["manifest"]["binary_type"] = "Aplicativo Python com biblioteca ZIP adjacente"
            result["manifest"]["method"] = f"arquivo adjacente {archive_path.name}"
            (Path(result["destination"]) / "manifest.json").write_text(
                json.dumps(result["manifest"], ensure_ascii=False, indent=2), encoding="utf-8")
            SourceFinder._write_binary_report(Path(result["destination"]), result["manifest"])
            return result
        return None

    @staticmethod
    def _extract_electron_sidecar(target: Path, output_root: Path,
                                  tool_paths: Optional[dict] = None,
                                  progress: Optional[Callable[[str], None]] = None) -> Optional[dict]:
        names = (target.parent / "resources" / "app.asar",
                 target.parent / "Resources" / "app.asar",
                 target.parent / "resources" / "default_app.asar")
        archive = next((item for item in names if item.is_file()), None)
        if archive is None:
            return None
        result = SourceFinder._extract_asar(archive, output_root, progress, tool_paths)
        result["manifest"]["target"] = str(target)
        result["manifest"]["binary_type"] = "Aplicativo Electron com ASAR adjacente"
        result["manifest"]["method"] = f"ASAR embutido · {archive.name}"
        (Path(result["destination"]) / "manifest.json").write_text(
            json.dumps(result["manifest"], ensure_ascii=False, indent=2), encoding="utf-8")
        SourceFinder._write_binary_report(Path(result["destination"]), result["manifest"])
        return result

    @staticmethod
    def _static_analysis_result(target: Path, output_root: Path, profile: dict,
                                reason: str = "") -> dict:
        """Return hashes and format metadata when no source decompiler is usable."""
        report = inspect_artifact_cached(target).to_dict()
        report["packager_profile"] = profile
        destination = SourceFinder._new_output_directory(output_root, "utility_hub_static_analysis")
        written = write_analysis_bundle(report, destination)
        json_report = next(path for path in written if path.suffix == ".json")
        markdown_report = next(path for path in written if path.suffix == ".md")
        files = []
        for path in (json_report, markdown_report):
            try:
                content = path.read_text(encoding="utf-8")
                files.append({"file": path.relative_to(destination).as_posix(),
                              "origin": str(target), "method": "relatório de inspeção estática",
                              "bytes": path.stat().st_size, "lines": content.count("\n") + 1})
            except OSError:
                continue
        failures = [{"file": str(target), "reason": reason or "Nenhum descompilador configurado para este formato; foram gerados relatórios estáticos."}]
        manifest = {
            "app": APP_NAME,
            "created_at": _dt.datetime.now().astimezone().isoformat(timespec="seconds"),
            "target": str(target), "output": str(destination),
            "binary_type": report.get("file", {}).get("format", "Executável sem motor de decompilação"),
            "method": "inspeção estática · sem descompilação",
            "source_count": 0, "artifact_count": 0, "failed_count": len(failures),
            "files": files, "artifacts": [], "failures": failures,
            "compatibility": profile, "analysis": report,
        }
        SourceFinder._write_binary_report(destination, manifest)
        (destination / "analysis.json").write_text(
            json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
        return {"destination": str(destination), "manifest": manifest}

    @staticmethod
    def _attach_universal_analysis(target: Path, result: dict,
                                    progress: Optional[Callable[[str], None]] = None) -> dict:
        """Run the universal recovery engine and register its artifacts in the manifest."""
        manifest = result.get("manifest")
        if not isinstance(manifest, dict):
            return result
        universal = manifest.get("universal")
        if isinstance(universal, dict) and universal.get("ok"):
            return result
        if universal_engine is None:
            manifest["universal"] = {
                "ok": False,
                "error": "O módulo universal_recovery.py não está disponível nesta instalação.",
            }
            return result
        destination = Path(result.get("destination") or "")
        if not result.get("destination") or not destination.is_dir():
            return result
        analysis_target = Path(manifest.get("target") or target)
        if not analysis_target.is_file():
            analysis_target = target
        universal_directory = destination / "analise_universal"
        if progress:
            progress("Análise universal: formato, linguagem, metadados, strings e reconstrução…")
        try:
            report = universal_engine.analyze(
                analysis_target, universal_directory,
                progress=progress, probe_symbols=True, extract_artifacts=True,
            )
            data = report.to_dict()
        except Exception as exc:
            manifest["universal"] = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
            SourceFinder._record_universal_analysis(destination, manifest)
            return result
        classification = dict(data.get("classification") or {})
        stats = dict(data.get("stats") or {})
        manifest["universal"] = {
            "ok": True,
            "target": str(analysis_target),
            "directory": str(universal_directory),
            "report_html": str(universal_directory / "relatorio.html"),
            "report_markdown": str(universal_directory / "relatorio.md"),
            "report_json": str(universal_directory / "relatorio.json"),
            "language": classification.get("language", ""),
            "language_label": classification.get("language_label", ""),
            "confidence": classification.get("confidence", 0),
            "project_type": classification.get("project_type", ""),
            "build_system": classification.get("build_system", ""),
            "target_framework": classification.get("target_framework", ""),
            "classification": classification,
            "detections": data.get("detections", []),
            "stats": stats,
            "recommendations": data.get("recommendations", []),
            "warnings": data.get("warnings", []),
        }
        SourceFinder._record_universal_analysis(destination, manifest)
        return result

    @staticmethod
    def _record_universal_analysis(destination: Path, manifest: dict) -> None:
        """Persist the enriched manifest and append the universal summary to relatorio.txt."""
        try:
            (destination / "manifest.json").write_text(
                json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
        except OSError:
            pass
        universal = manifest.get("universal")
        if not isinstance(universal, dict):
            return
        lines = ["", "ANÁLISE UNIVERSAL"]
        if not universal.get("ok"):
            lines.append(f"[!] indisponível — {universal.get('error', 'erro desconhecido')}")
        else:
            stats = universal.get("stats") or {}
            lines.extend([
                f"Linguagem: {universal.get('language_label') or '—'} "
                f"({universal.get('confidence', 0)}% de confiança)",
                f"Projeto provável: {universal.get('project_type') or '—'}",
                f"Sistema de build: {universal.get('build_system') or '—'}",
                f"Artefatos: {stats.get('artifacts', 0):,} em {universal.get('directory')}",
                f"Relatório HTML: {universal.get('report_html')}",
            ])
            for item in (universal.get("recommendations") or [])[:6]:
                lines.append(f"- {item}")
            for item in (universal.get("warnings") or [])[:6]:
                lines.append(f"[AVISO] {item}")
        try:
            with (destination / "relatorio.txt").open("a", encoding="utf-8") as handle:
                handle.write("\n".join(lines) + "\n")
        except OSError:
            pass

    @staticmethod
    def extract_binary(target: str | Path, output_root: str | Path,
                       tool_paths: Optional[dict] = None,
                       progress: Optional[Callable[[str], None]] = None,
                       install_missing_tools: bool = False,
                       _compatibility_depth: int = 0) -> dict:
        """Extract sources and always attach the universal reconstruction report."""
        result = SourceFinder._extract_binary_core(
            target, output_root, tool_paths, progress,
            install_missing_tools=install_missing_tools,
            _compatibility_depth=_compatibility_depth,
        )
        try:
            return SourceFinder._attach_universal_analysis(Path(target), result, progress)
        except Exception as exc:
            manifest = result.get("manifest")
            if isinstance(manifest, dict):
                manifest.setdefault("universal", {
                    "ok": False, "error": f"{type(exc).__name__}: {exc}"})
            return result

    @staticmethod
    def _extract_binary_core(target: str | Path, output_root: str | Path,
                             tool_paths: Optional[dict] = None,
                             progress: Optional[Callable[[str], None]] = None,
                             install_missing_tools: bool = False,
                             _compatibility_depth: int = 0) -> dict:
        """Extract Python/.NET sources or export native-code pseudocode from a binary."""
        target = Path(target).expanduser().resolve()
        output_root = Path(output_root).expanduser().resolve()
        if not target.is_file():
            raise FileNotFoundError(f"O executável não existe: {target}")

        def report(message: str) -> None:
            if progress:
                progress(message)

        suffix = target.suffix.lower()
        try:
            profile = SourceFinder._packager_profile(target) if suffix in {
                ".exe", ".dll", ".msi", ".cab", ".appx", ".msix", ".pyd", ".sys",
            } else {"primary": suffix.lstrip(".") or "unknown", "detected": [],
                    "evidence": {}, "recommended_engines": []}
        except OSError:
            profile = {"primary": "unknown", "detected": [], "evidence": {}, "recommended_engines": []}

        if suffix == ".asar":
            return SourceFinder._extract_asar(target, output_root, progress, tool_paths)

        if "dotnet_single_file_bundle" in profile.get("detected", []):
            return SourceFinder._extract_dotnet_single_file(target, output_root, tool_paths, progress)

        if suffix in {".apk", ".aab", ".dex", ".jar"}:
            jadx = SourceFinder._resolve_tool("jadx", tool_paths)
            if not jadx and install_missing_tools:
                report("Preparando o JADX…")
                try:
                    jadx = SourceFinder._install_jadx_engine(progress)
                except (OSError, RuntimeError) as exc:
                    profile.setdefault("adapter_errors", []).append(f"JADX: {exc}")
            if jadx:
                try:
                    return SourceFinder._extract_jadx(target, output_root, tool_paths, progress)
                except RuntimeError as exc:
                    # Keep useful class/dex resources even when JADX rejects a container.
                    if suffix not in ARCHIVE_EXTENSIONS and not zipfile.is_zipfile(target):
                        return SourceFinder._static_analysis_result(
                            target, output_root, profile, f"JADX falhou: {exc}")
            if suffix in ARCHIVE_EXTENSIONS or zipfile.is_zipfile(target):
                return SourceFinder.extract_target(target, output_root, progress, tool_paths)
            return SourceFinder._static_analysis_result(
                target, output_root, profile, "JADX não está configurado para este bytecode Java/Android.")

        if suffix in {".msi", ".cab", ".appx", ".msix", ".7z", ".rar", ".iso", ".wim"}:
            if "inno_setup" in profile.get("detected", []):
                try:
                    return SourceFinder._extract_with_innoextract(target, output_root, tool_paths, progress)
                except RuntimeError as exc:
                    profile.setdefault("adapter_errors", []).append(str(exc))
            if suffix in ARCHIVE_EXTENSIONS and zipfile.is_zipfile(target):
                return SourceFinder.extract_target(target, output_root, progress, tool_paths)
            if SourceFinder._resolve_tool("sevenzip", tool_paths):
                try:
                    return SourceFinder._extract_with_sevenzip(target, output_root, tool_paths, progress)
                except RuntimeError as exc:
                    profile.setdefault("adapter_errors", []).append(str(exc))
            return SourceFinder._static_analysis_result(
                target, output_root, profile, "Instalador detectado; configure 7-Zip ou innoextract para extrair seus arquivos.")

        apphost_assembly = SourceFinder._managed_apphost_assembly(target)
        if apphost_assembly is not None:
            report(f"Apphost .NET detectado; descompilando {apphost_assembly.name} com ILSpy…")
            try:
                result = SourceFinder._extract_binary_core(
                    apphost_assembly, output_root, tool_paths, progress,
                    install_missing_tools=install_missing_tools,
                    _compatibility_depth=_compatibility_depth + 1,
                )
                manifest = result["manifest"]
                manifest["target"] = str(target)
                manifest["binary_type"] = ".NET apphost → assembly gerenciada"
                manifest["method"] = (f"{manifest.get('method', 'ILSpy')} · "
                                      f"apphost {target.name} → {apphost_assembly.name}")
                manifest["compatibility"] = profile
                SourceFinder._write_binary_report(Path(result["destination"]), manifest)
                return result
            except (OSError, RuntimeError) as exc:
                profile.setdefault("adapter_errors", []).append(f"Apphost .NET: {exc}")

        if SourceFinder._is_managed_pe(target):
            tool = SourceFinder._resolve_tool("ilspy", tool_paths)
            if not tool and install_missing_tools:
                report("Preparando o ILSpy…")
                try:
                    tool = SourceFinder._install_ilspy_engine(progress)
                except (OSError, RuntimeError) as exc:
                    profile.setdefault("adapter_errors", []).append(f"ILSpy: {exc}")
            if not tool:
                return SourceFinder._static_analysis_result(
                    target, output_root, profile,
                    "Assembly .NET detectada; configure ILSpy (`dotnet tool install --global ilspycmd`) para gerar C#.")
            report("Descompilando assembly .NET com ILSpy…")
            destination = SourceFinder._new_output_directory(output_root, "utility_hub_csharp")
            command_variants = [
                SourceFinder._tool_command(tool, [
                    "-p", "--nested-directories", "--use-varnames-from-pdb",
                    "-o", str(destination), str(target),
                ]),
                SourceFinder._tool_command(tool, ["-p", "-o", str(destination), str(target)]),
            ]
            output_notes: list[str] = []
            completed = None
            for attempt, command in enumerate(command_variants):
                try:
                    completed = subprocess.run(command, capture_output=True, text=True,
                                               encoding="utf-8", errors="replace", timeout=900, check=False)
                except (OSError, subprocess.TimeoutExpired) as exc:
                    raise RuntimeError(f"ILSpy não concluiu a descompilação: {exc}") from exc
                attempt_output = "\n".join(part for part in (completed.stdout, completed.stderr) if part)
                if attempt_output:
                    output_notes.append(attempt_output)
                if completed.returncode == 0:
                    break
                unsupported_option = re.search(
                    r"(?i)(unknown|unrecognized|unexpected).{0,24}(option|argument)|usage:", attempt_output,
                )
                if attempt < len(command_variants) - 1 and unsupported_option:
                    output_notes.append("A instalação do ILSpy não reconheceu as opções avançadas; repetindo com opções compatíveis.")
                    for child in destination.iterdir():
                        try:
                            shutil.rmtree(child) if child.is_dir() and not child.is_symlink() else child.unlink()
                        except OSError:
                            pass
                    continue
                break
            if completed is None:
                raise RuntimeError("ILSpy não produziu um resultado.")
            tool_output = "\n".join(output_notes)
            if completed.returncode != 0:
                (destination / "ilspy_log.txt").write_text(tool_output[-24_000:], encoding="utf-8")
                raise RuntimeError(f"ILSpy encerrou com código {completed.returncode}. Consulte ilspy_log.txt em {destination}.")
            manifest = SourceFinder._source_manifest(
                destination, target, ".NET / C#", "ILSpy — código C# reconstruído", {".cs"})
            if not manifest["files"]:
                (destination / "ilspy_log.txt").write_text(tool_output[-24_000:], encoding="utf-8")
                raise RuntimeError(f"ILSpy não gerou arquivos C# para este executável. Consulte {destination}.")
            manifest["compatibility"] = profile
            SourceFinder._write_binary_report(destination, manifest, tool_output)
            return {"destination": str(destination), "manifest": manifest}

        pyinstaller_cookie = SourceFinder._has_pyinstaller_cookie(target)
        pyinstaller = SourceFinder._resolve_tool("pyinstaller", tool_paths)
        pyinstaller_note = ""
        if pyinstaller_cookie and not pyinstaller:
            if install_missing_tools:
                report("Preparando o extrator PyInstaller…")
                try:
                    pyinstaller = SourceFinder._install_pyinstaller_engine(progress)
                except (OSError, RuntimeError) as exc:
                    raise RuntimeError(
                        "Não consegui instalar o extrator PyInstaller automaticamente. "
                        "Em Ferramentas, indique `pyinstxtractor-ng.exe`. "
                        f"Detalhes: {exc}"
                    ) from exc
            else:
                return SourceFinder._static_analysis_result(
                    target, output_root, profile,
                    "Pacote PyInstaller detectado; instale/configure pyinstxtractor-ng para recuperar os módulos e .pyc.")
        pyc_decompiler_note = ""
        if (pyinstaller_cookie and install_missing_tools
                and not SourceFinder._resolve_tool("pyc_decompiler", tool_paths)):
            report("Preparando o descompilador de bytecode Python…")
            try:
                SourceFinder._install_pycdc_engine(progress)
            except (OSError, RuntimeError) as exc:
                pyc_decompiler_note = str(exc)
        if pyinstaller:
            report("Verificando se o EXE contém um pacote PyInstaller…")
            info_command = SourceFinder._tool_command(pyinstaller, ["--info", str(target)])
            try:
                info = subprocess.run(info_command, capture_output=True, text=True,
                                      encoding="utf-8", errors="replace", timeout=90, check=False)
            except (OSError, subprocess.TimeoutExpired) as exc:
                info = None
                pyinstaller_note = str(exc)
            if info is not None:
                pyinstaller_note = "\n".join(part for part in (info.stdout, info.stderr) if part)
            if info is not None and info.returncode == 0:
                report("Extraindo os arquivos Python embutidos…")
                with tempfile.TemporaryDirectory(prefix="utilityhub_pyinstaller_") as work:
                    staged_exe = Path(work) / target.name
                    shutil.copy2(target, staged_exe)
                    command = SourceFinder._tool_command(pyinstaller, [str(staged_exe)])
                    try:
                        completed = subprocess.run(command, cwd=work, capture_output=True, text=True,
                                                   encoding="utf-8", errors="replace", timeout=900, check=False)
                    except (OSError, subprocess.TimeoutExpired) as exc:
                        raise RuntimeError(f"pyinstxtractor-ng não concluiu a extração: {exc}") from exc
                    extracted = Path(f"{staged_exe}_extracted")
                    extraction_log = "\n".join(part for part in (completed.stdout, completed.stderr) if part)
                    if completed.returncode != 0 or not extracted.is_dir():
                        raise RuntimeError(
                            f"Não consegui abrir o pacote PyInstaller (código {completed.returncode}). "
                            f"Saída: {extraction_log[-4_000:]}"
                        )
                    result = SourceFinder.extract_target(extracted, output_root, progress, tool_paths)
                manifest = result["manifest"]
                manifest["target"] = str(target)
                manifest["binary_type"] = "Executável Python PyInstaller"
                manifest["compatibility"] = profile
                pyc_decompiler = SourceFinder._resolve_tool("pyc_decompiler", tool_paths)
                decoder_name = (pyc_decompiler.split(":", 1)[1] if pyc_decompiler and pyc_decompiler.startswith("module:")
                                else Path(pyc_decompiler).stem if pyc_decompiler else "sem descompilador .pyc")
                manifest["method"] = f"pyinstxtractor-ng + {decoder_name}"
                tool_notes = "\n".join(note for note in (extraction_log[-8_000:], pyc_decompiler_note) if note)
                manifest["tool_output"] = tool_notes
                (Path(result["destination"]) / "manifest.json").write_text(
                    json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
                with (Path(result["destination"]) / "relatorio.txt").open("a", encoding="utf-8") as handle:
                    handle.write("\n\nANÁLISE DO EXECUTÁVEL\nTipo: PyInstaller\nFerramenta: pyinstxtractor-ng\n")
                    handle.write(f"Descompilador .pyc: {decoder_name}\n")
                    if pyc_decompiler_note:
                        handle.write(f"Instalação do descompilador: {pyc_decompiler_note}\n")
                    handle.write(extraction_log[-8_000:])
                return result
            if pyinstaller_cookie:
                profile.setdefault("adapter_errors", []).append(
                    f"pyinstxtractor-ng não reconheceu o pacote: {pyinstaller_note[-2_000:]}")

        # py2exe can append a ZIP archive directly to its executable. cx_Freeze
        # commonly keeps library.zip next to the launcher.
        attached = SourceFinder._extract_attached_zip(target, output_root, tool_paths, progress)
        if attached and (attached["manifest"].get("source_count", 0)
                         or attached["manifest"].get("artifact_count", 0)):
            attached["manifest"]["compatibility"] = profile
            return attached
        adjacent = SourceFinder._extract_adjacent_python_archives(target, output_root, tool_paths, progress)
        if adjacent:
            adjacent["manifest"]["compatibility"] = profile
            return adjacent

        if "electron" in profile.get("detected", []):
            electron = SourceFinder._extract_electron_sidecar(target, output_root, tool_paths, progress)
            if electron:
                electron["manifest"]["compatibility"] = profile
                return electron

        if "inno_setup" in profile.get("detected", []) and SourceFinder._resolve_tool("innoextract", tool_paths):
            try:
                return SourceFinder._extract_with_innoextract(target, output_root, tool_paths, progress)
            except RuntimeError as exc:
                profile.setdefault("adapter_errors", []).append(str(exc))
        if ("nsis" in profile.get("detected", []) or "installshield" in profile.get("detected", [])) \
                and SourceFinder._resolve_tool("sevenzip", tool_paths):
            try:
                return SourceFinder._extract_with_sevenzip(target, output_root, tool_paths, progress)
            except RuntimeError as exc:
                profile.setdefault("adapter_errors", []).append(str(exc))

        if "upx" in profile.get("detected", []) and _compatibility_depth < 1:
            upx = SourceFinder._resolve_tool("upx", tool_paths)
            if upx:
                if progress:
                    progress("UPX detectado; descompactando uma cópia de trabalho…")
                with tempfile.TemporaryDirectory(prefix="utilityhub_upx_") as work:
                    staged = Path(work) / target.name
                    shutil.copy2(target, staged)
                    try:
                        completed = subprocess.run(
                            SourceFinder._tool_command(upx, ["-d", str(staged)]),
                            capture_output=True, text=True, encoding="utf-8", errors="replace",
                            timeout=300, check=False,
                        )
                    except (OSError, subprocess.TimeoutExpired) as exc:
                        profile.setdefault("adapter_errors", []).append(f"UPX: {exc}")
                    else:
                        if completed.returncode == 0 and staged.is_file():
                            result = SourceFinder._extract_binary_core(
                                staged, output_root, tool_paths, progress,
                                install_missing_tools=install_missing_tools,
                                _compatibility_depth=_compatibility_depth + 1,
                            )
                            output_directory = Path(result["destination"])
                            preserved = output_directory / "artefatos" / f"{target.stem}.unpacked{target.suffix}"
                            preserved.parent.mkdir(parents=True, exist_ok=True)
                            shutil.copy2(staged, preserved)
                            manifest = result["manifest"]
                            manifest["target"] = str(target)
                            manifest.setdefault("artifacts", []).append({
                                "file": preserved.relative_to(output_directory).as_posix(),
                                "origin": str(target), "method": "UPX -d aplicado em cópia de trabalho",
                                "bytes": preserved.stat().st_size, "lines": 0,
                            })
                            manifest["artifact_count"] = len(manifest["artifacts"])
                            manifest["compatibility"] = profile
                            SourceFinder._write_binary_report(output_directory, manifest, completed.stdout + completed.stderr)
                            return result
                        profile.setdefault("adapter_errors", []).append(
                            f"UPX encerrou com código {completed.returncode}: {(completed.stdout + completed.stderr)[-2_000:]}")

        ida_note = ""
        ida = SourceFinder._resolve_tool("ida", tool_paths)
        if ida:
            try:
                result = SourceFinder._extract_with_ida(target, output_root, tool_paths, progress)
                result["manifest"]["compatibility"] = profile
                SourceFinder._write_binary_report(Path(result["destination"]), result["manifest"])
                return result
            except RuntimeError as exc:
                ida_note = str(exc)

        ghidra = SourceFinder._resolve_tool("ghidra", tool_paths)
        if ghidra:
            report("Analisando funções nativas com Ghidra…")
            destination = SourceFinder._new_output_directory(output_root, "utility_hub_native")
            pseudocode_path = destination / "funcoes_descompiladas.c"
            script_content = r'''// Utility Hub — exporta o pseudocódigo das funções reconhecidas pelo Ghidra.
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import java.io.BufferedWriter;
import java.io.FileOutputStream;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;

public class UtilityHubDecompile extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 1) throw new IllegalArgumentException("Caminho de saída não informado.");
        DecompInterface decompiler = new DecompInterface();
        decompiler.openProgram(currentProgram);
        try (PrintWriter out = new PrintWriter(new BufferedWriter(
                new OutputStreamWriter(new FileOutputStream(args[0]), StandardCharsets.UTF_8)))) {
            out.println("/* Gerado pelo Ghidra via Utility Hub.");
            out.println(" * Pseudocódigo reconstruído; não representa o fonte C/C++ original.");
            out.println(" * Programa: " + currentProgram.getName());
            out.println(" * Linguagem: " + currentProgram.getLanguageID());
            out.println(" */");
            FunctionIterator functions = currentProgram.getFunctionManager().getFunctions(true);
            int count = 0;
            while (functions.hasNext() && !monitor.isCancelled()) {
                Function function = functions.next();
                String safeName = function.getName().replace("*/", "* /");
                out.println("\n/* Função " + safeName + " em " + function.getEntryPoint() + " */");
                DecompileResults result = decompiler.decompileFunction(function, 45, monitor);
                if (result != null && result.decompileCompleted() && result.getDecompiledFunction() != null) {
                    out.println(result.getDecompiledFunction().getC());
                } else {
                    String detail = result == null ? "sem resultado" : result.getErrorMessage();
                    out.println("/* Não descompilada: " + detail.replace("*/", "* /") + " */");
                }
                count++;
                if ((count % 50) == 0) out.flush();
            }
            out.flush();
        } finally {
            decompiler.dispose();
        }
    }
}
'''
            with tempfile.TemporaryDirectory(prefix="utilityhub_ghidra_") as work:
                script_dir = Path(work)
                script_path = script_dir / "UtilityHubDecompile.java"
                script_path.write_text(script_content, encoding="utf-8")
                project_name = f"UtilityHub_{uuid.uuid4().hex[:10]}"
                arguments = [
                    str(script_dir), project_name, "-import", str(target),
                    "-analysisTimeoutPerFile", "900", "-scriptPath", str(script_dir),
                    "-postScript", script_path.name, str(pseudocode_path),
                ]
                command = SourceFinder._tool_command(ghidra, arguments)
                try:
                    completed = subprocess.run(command, capture_output=True, text=True,
                                               encoding="utf-8", errors="replace", timeout=1800, check=False)
                except (OSError, subprocess.TimeoutExpired) as exc:
                    raise RuntimeError(f"Ghidra não concluiu a análise: {exc}") from exc
            ghidra_output = "\n".join(part for part in (completed.stdout, completed.stderr) if part)
            if completed.returncode != 0 or not pseudocode_path.is_file():
                (destination / "ghidra_log.txt").write_text(ghidra_output[-24_000:], encoding="utf-8")
                raise RuntimeError(f"Ghidra encerrou com código {completed.returncode}. Consulte {destination}.")
            manifest = SourceFinder._source_manifest(
                destination, target, "Executável nativo C/C++", "Ghidra — pseudocódigo C reconstruído", {".c"})
            manifest["failures"] = [] if manifest["source_count"] else [
                {"file": pseudocode_path.name, "reason": "Nenhum pseudocódigo foi exportado."}]
            manifest["failed_count"] = len(manifest["failures"])
            manifest["compatibility"] = profile
            SourceFinder._write_binary_report(destination, manifest, ghidra_output)
            return {"destination": str(destination), "manifest": manifest}

        if SourceFinder._is_managed_pe(target):
            raise RuntimeError("Assembly .NET detectada, mas ILSpy não está disponível.")
        if not pyinstaller:
            pyinstaller_note = "pyinstxtractor-ng não encontrado"
        if not ghidra:
            native_tools_note = f"Diagnóstico do IDA: {ida_note}" if ida_note else "IDA/Hex-Rays não encontrado"
            return SourceFinder._static_analysis_result(
                target, output_root, profile,
                "Nenhum motor de descompilação foi encontrado. "
                f"{native_tools_note}. Verificação PyInstaller: {pyinstaller_note}.")
        return SourceFinder._static_analysis_result(
            target, output_root, profile,
            "O arquivo foi analisado, mas nenhum motor configurado gerou fonte ou pseudocódigo.")



class DotNetBundleReader:
    """Reader and extractor for the official .NET single-file bundle manifest."""

    SIGNATURE = bytes.fromhex(
        "8b 12 02 b9 6a 61 20 38 72 7b 93 02 14 d7 a0 32 "
        "13 f5 b9 e6 ef ae 33 18 ee 3b 2d ce 24 b3 6a ae"
    )
    MAX_MANIFEST_BYTES = 64 * 1024 * 1024
    MAX_ENTRY_COUNT = 100_000
    MAX_ENTRY_BYTES = 4 * 1024 * 1024 * 1024
    MAX_TOTAL_BYTES = 12 * 1024 * 1024 * 1024
    SCAN_PREFIX_BYTES = 128 * 1024 * 1024

    @classmethod
    def _read_exact(cls, handle, length: int) -> bytes:
        if length < 0 or length > cls.MAX_MANIFEST_BYTES:
            raise RuntimeError("Campo de manifesto .NET fora do limite de tamanho.")
        data = handle.read(length)
        if len(data) != length:
            raise RuntimeError("Manifesto .NET truncado.")
        return data

    @classmethod
    def _read_string(cls, handle) -> str:
        length = 0
        shift = 0
        for _ in range(5):
            value = cls._read_exact(handle, 1)[0]
            length |= (value & 0x7F) << shift
            if not value & 0x80:
                if length > 16_383:
                    raise RuntimeError("Nome .NET acima do limite de 16.383 bytes.")
                return cls._read_exact(handle, length).decode("utf-8", errors="strict")
            shift += 7
        raise RuntimeError("Prefixo de string 7-bit inválido no manifesto .NET.")

    @classmethod
    def _parse_manifest_at(cls, handle, file_size: int, offset: int) -> dict:
        if offset <= 0 or offset >= file_size or file_size - offset > cls.MAX_MANIFEST_BYTES:
            raise RuntimeError("Offset ou tamanho do manifesto .NET inválido.")
        handle.seek(offset)
        major, minor, file_count = struct.unpack("<IIi", cls._read_exact(handle, 12))
        if major < 1 or major > 6 or minor > 1000:
            raise RuntimeError(f"Versão de bundle .NET não reconhecida: {major}.{minor}.")
        if file_count < 0 or file_count > cls.MAX_ENTRY_COUNT:
            raise RuntimeError("Quantidade de arquivos do bundle .NET fora do limite.")
        bundle_id = cls._read_string(handle)
        bundle_header = {"major_version": major, "minor_version": minor,
                         "file_count": file_count, "bundle_id": bundle_id}
        if major >= 2:
            deps_offset, deps_size, config_offset, config_size, flags = struct.unpack(
                "<qqqqQ", cls._read_exact(handle, 40))
            bundle_header.update({
                "deps_json": {"offset": deps_offset, "size": deps_size},
                "runtime_config": {"offset": config_offset, "size": config_size},
                "flags": flags,
            })
        entries = []
        total_declared = 0
        manifest_data_start = handle.tell()
        minimum_entry_size = 18 if major >= 6 else 10
        if file_count and file_count > (file_size - manifest_data_start) // minimum_entry_size:
            raise RuntimeError("Contagem de arquivos não cabe no manifesto .NET.")
        for index in range(file_count):
            entry_offset, entry_size = struct.unpack("<qq", cls._read_exact(handle, 16))
            compressed_size = struct.unpack("<q", cls._read_exact(handle, 8))[0] if major >= 6 else 0
            file_type = cls._read_exact(handle, 1)[0]
            relative_path = cls._read_string(handle)
            stored_size = compressed_size if compressed_size else entry_size
            if entry_offset < 0 or entry_size < 0 or compressed_size < 0:
                raise RuntimeError(f"Entrada {index} tem offset ou tamanho negativo.")
            if entry_size > cls.MAX_ENTRY_BYTES or stored_size > cls.MAX_ENTRY_BYTES:
                raise RuntimeError(f"Entrada {relative_path} excede o limite de 4 GiB.")
            if entry_offset > offset or stored_size > offset - entry_offset:
                raise RuntimeError(f"Intervalo do recurso {relative_path} ultrapassa os dados do bundle.")
            total_declared += entry_size
            if total_declared > cls.MAX_TOTAL_BYTES:
                raise RuntimeError("Conteúdo expandido do bundle excede o limite de 12 GiB.")
            entries.append({"offset": entry_offset, "size": entry_size,
                            "compressed_size": compressed_size, "type": file_type,
                            "path": relative_path})
        bundle_header["manifest_bytes"] = handle.tell() - offset
        return {"header": bundle_header, "entries": entries, "manifest_offset": offset}

    @classmethod
    def find_manifest(cls, path: str | Path) -> Optional[dict]:
        path = Path(path)
        file_size = path.stat().st_size
        scan_size = min(file_size, cls.SCAN_PREFIX_BYTES)
        if scan_size <= len(cls.SIGNATURE) + 8:
            return None
        failures = []
        with path.open("rb") as handle:
            handle.seek(0)
            offset = 0
            carry = b""
            searched = 0
            attempts = 0
            while searched < scan_size:
                chunk = handle.read(min(1024 * 1024, scan_size - searched))
                if not chunk:
                    break
                data = carry + chunk
                base_offset = searched - len(carry)
                cursor = 0
                while True:
                    found = data.find(cls.SIGNATURE, cursor)
                    if found < 0:
                        break
                    cursor = found + 1
                    signature_offset = base_offset + found
                    if signature_offset < 8:
                        continue
                    handle.seek(signature_offset - 8)
                    bundle_offset = struct.unpack("<q", cls._read_exact(handle, 8))[0]
                    if not 0 < bundle_offset < file_size:
                        continue
                    attempts += 1
                    try:
                        return cls._parse_manifest_at(handle, file_size, bundle_offset)
                    except (OSError, RuntimeError, struct.error, UnicodeDecodeError) as exc:
                        failures.append(str(exc))
                        if attempts >= 32:
                            break
                if attempts >= 32:
                    break
                searched += len(chunk)
                carry = data[-(len(cls.SIGNATURE) - 1):]
                handle.seek(searched)
            if failures:
                raise RuntimeError("Assinatura .NET encontrada, mas o manifesto não pôde ser lido: " + failures[-1])
        return None

    @classmethod
    def extract_entry(cls, source: str | Path, destination: str | Path, entry: dict) -> int:
        source = Path(source)
        destination = Path(destination)
        raw_size = int(entry["size"])
        compressed_size = int(entry["compressed_size"])
        stored_size = compressed_size or raw_size
        if raw_size > cls.MAX_ENTRY_BYTES or stored_size > cls.MAX_ENTRY_BYTES:
            raise RuntimeError("Recurso acima do limite de extração .NET.")
        destination.parent.mkdir(parents=True, exist_ok=True)
        temporary = destination.with_name(destination.name + ".partial")
        total_written = 0
        try:
            with source.open("rb") as input_file, temporary.open("wb") as output_file:
                input_file.seek(int(entry["offset"]))
                if not compressed_size:
                    remaining = raw_size
                    while remaining:
                        chunk = input_file.read(min(1024 * 1024, remaining))
                        if not chunk:
                            raise RuntimeError("Dados do recurso .NET truncados.")
                        output_file.write(chunk)
                        total_written += len(chunk)
                        remaining -= len(chunk)
                else:
                    decompressor = zlib.decompressobj(wbits=-15)
                    remaining = compressed_size
                    while remaining:
                        chunk = input_file.read(min(256 * 1024, remaining))
                        if not chunk:
                            raise RuntimeError("Dados comprimidos do recurso .NET truncados.")
                        remaining -= len(chunk)
                        pending = chunk
                        while pending:
                            allowance = min(1024 * 1024, raw_size - total_written + 1)
                            if allowance <= 0:
                                raise RuntimeError("O recurso .NET expandiu além do tamanho declarado.")
                            decoded = decompressor.decompress(pending, allowance)
                            pending = decompressor.unconsumed_tail
                            if decoded:
                                output_file.write(decoded)
                                total_written += len(decoded)
                                if total_written > raw_size:
                                    raise RuntimeError("O recurso .NET expandiu além do tamanho declarado.")
                            if pending and not decoded:
                                raise RuntimeError("A descompressão .NET não avançou no fluxo.")
                    while not decompressor.eof and not decompressor.needs_input:
                        decoded = decompressor.decompress(b"", min(1024 * 1024, raw_size - total_written + 1))
                        if not decoded:
                            break
                        output_file.write(decoded)
                        total_written += len(decoded)
                        if total_written > raw_size:
                            raise RuntimeError("O recurso .NET expandiu além do tamanho declarado.")
                    tail = decompressor.flush()
                    if tail:
                        output_file.write(tail)
                        total_written += len(tail)
                    if not decompressor.eof:
                        raise RuntimeError("Fluxo Deflate .NET sem marcador de fim.")
                output_file.flush()
                os.fsync(output_file.fileno())
            if total_written != raw_size:
                raise RuntimeError(f"Tamanho extraído ({total_written:,}) difere do manifesto ({raw_size:,}).")
            temporary.replace(destination)
            return total_written
        except Exception:
            try:
                temporary.unlink(missing_ok=True)
            except OSError:
                pass
            raise


# ===== ÍNDICE ESTÁTICO INTEGRADO: navegação de projetos extraídos =====
"""Static project index for extracted and reconstructed source trees."""

import ast
import csv
import dataclasses
import json
import os
import re
import threading
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Callable, Iterable, Optional


INDEX_SCHEMA = "utilityhub.source-index.v1"
PROJECT_INDEX_CACHE_SCHEMA = "utilityhub.project-index-cache.v1"
PROJECT_INDEX_CACHE_MAX_BYTES = 256 * 1024 * 1024
PROJECT_INDEX_CACHE_MAX_ENTRIES = 15_000
PROJECT_INDEX_CACHE_MAX_RECORD_BYTES = 6 * 1024 * 1024


def _project_index_cache_path() -> Path:
    """Keep project maps beside artifact reports while isolating their database."""
    if os.environ.get("LOCALAPPDATA"):
        root = Path(os.environ["LOCALAPPDATA"])
    elif os.environ.get("APPDATA"):
        root = Path(os.environ["APPDATA"])
    elif os.environ.get("XDG_CACHE_HOME"):
        root = Path(os.environ["XDG_CACHE_HOME"])
    else:
        root = Path.home() / ".cache"
    return root / "Utility Hub" / "Py Source Finder" / "cache" / "project-index.sqlite3"


def _file_stat_fingerprint(metadata: os.stat_result) -> tuple[int, int, int]:
    return (
        int(metadata.st_size),
        int(getattr(metadata, "st_mtime_ns", metadata.st_mtime * 1_000_000_000)),
        int(getattr(metadata, "st_ctime_ns", metadata.st_ctime * 1_000_000_000)),
    )


def _indexed_file_from_dict(data: dict[str, Any]) -> "IndexedFile":
    return IndexedFile(
        path=str(data["path"]), language=str(data["language"]),
        bytes=int(data["bytes"]), lines=int(data["lines"]), sha256=str(data["sha256"]),
        symbols=[IndexedSymbol(**item) for item in data.get("symbols", [])],
        references=[IndexedReference(**item) for item in data.get("references", [])],
        parse_error=data.get("parse_error"),
    )


class ProjectIndexCache:
    """Bounded persistent cache for per-file maps, keyed by a stable file fingerprint."""

    def __init__(self, path: str | os.PathLike[str] | None = None, *,
                 max_bytes: int = PROJECT_INDEX_CACHE_MAX_BYTES,
                 max_entries: int = PROJECT_INDEX_CACHE_MAX_ENTRIES):
        self.path = Path(path).expanduser().resolve() if path else _project_index_cache_path()
        self.max_bytes = max(4 * 1024 * 1024, int(max_bytes))
        self.max_entries = max(1, int(max_entries))
        self._lock = threading.RLock()
        self._connection: Optional[sqlite3.Connection] = None
        self._writes_since_commit = 0
        self._writes_since_trim = 0
        self._disabled = False
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        if self._disabled:
            raise sqlite3.OperationalError("cache de projeto indisponível")
        if self._connection is None:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            connection = sqlite3.connect(self.path, timeout=8.0, check_same_thread=False)
            connection.execute("PRAGMA busy_timeout=8000")
            connection.execute("PRAGMA journal_mode=WAL")
            connection.execute("PRAGMA synchronous=NORMAL")
            self._connection = connection
        return self._connection

    def _initialize(self) -> None:
        with self._lock:
            connection = None
            try:
                connection = self._connect()
                connection.execute(
                    "CREATE TABLE IF NOT EXISTS project_file_cache ("
                    "cache_key TEXT PRIMARY KEY, schema_name TEXT NOT NULL, root_path TEXT NOT NULL, "
                    "relative_path TEXT NOT NULL, source_size INTEGER NOT NULL, source_mtime INTEGER NOT NULL, "
                    "source_ctime INTEGER NOT NULL, payload_json TEXT NOT NULL, payload_size INTEGER NOT NULL, "
                    "accessed_at REAL NOT NULL)"
                )
                connection.execute(
                    "CREATE INDEX IF NOT EXISTS idx_project_file_cache_access "
                    "ON project_file_cache(accessed_at)"
                )
                connection.commit()
            except (OSError, sqlite3.Error):
                if connection is not None:
                    try:
                        connection.close()
                    except sqlite3.Error:
                        pass
                self._connection = None
                self._disabled = True

    @staticmethod
    def _identity(root: Path, path: Path, metadata: os.stat_result) -> tuple[str, str, int, int, int]:
        # The scanner resolves the root once; avoid a filesystem walk for each cache hit.
        root_text = os.path.normcase(os.path.normpath(os.fspath(root)))
        relative = path.relative_to(root).as_posix()
        size, modified, changed = _file_stat_fingerprint(metadata)
        return root_text, relative, size, modified, changed

    @classmethod
    def _key(cls, identity: tuple[str, str, int, int, int]) -> str:
        material = "\0".join((PROJECT_INDEX_CACHE_SCHEMA, *map(str, identity)))
        return hashlib.sha256(material.encode("utf-8", errors="surrogatepass")).hexdigest()

    def get(self, root: Path, path: Path, metadata: os.stat_result) -> Optional["IndexedFile"]:
        try:
            identity = self._identity(root, path, metadata)
            cache_key = self._key(identity)
        except (OSError, ValueError, RuntimeError):
            return None
        with self._lock:
            connection = None
            try:
                connection = self._connect()
                row = connection.execute(
                    "SELECT schema_name,root_path,relative_path,source_size,source_mtime,source_ctime,payload_json "
                    "FROM project_file_cache WHERE cache_key=?", (cache_key,),
                ).fetchone()
                if row is None:
                    return None
                expected = (PROJECT_INDEX_CACHE_SCHEMA, *identity)
                if tuple(row[:6]) != expected:
                    connection.execute("DELETE FROM project_file_cache WHERE cache_key=?", (cache_key,))
                    connection.commit()
                    return None
                record = _indexed_file_from_dict(json.loads(row[6]))
                if record.path != identity[1] or record.bytes != identity[2]:
                    raise ValueError("o registro armazenado não corresponde ao arquivo")
                return record
            except (OSError, sqlite3.Error, json.JSONDecodeError, TypeError, ValueError,
                    KeyError, AttributeError, OverflowError, IndexError) as exc:
                if isinstance(exc, (OSError, sqlite3.Error)):
                    self._disabled = True
                if connection is not None:
                    try:
                        connection.execute("DELETE FROM project_file_cache WHERE cache_key=?", (cache_key,))
                        connection.commit()
                    except sqlite3.Error:
                        pass
                return None

    def put(self, root: Path, path: Path, metadata: os.stat_result, record: "IndexedFile") -> bool:
        try:
            identity = self._identity(root, path, metadata)
            cache_key = self._key(identity)
            payload = json.dumps(record.to_dict(), ensure_ascii=False, separators=(",", ":"))
        except (OSError, TypeError, ValueError, AttributeError):
            return False
        payload_size = len(payload.encode("utf-8", errors="replace"))
        if payload_size > min(self.max_bytes // 8, PROJECT_INDEX_CACHE_MAX_RECORD_BYTES):
            return False
        with self._lock:
            connection = None
            try:
                connection = self._connect()
                connection.execute(
                    "INSERT INTO project_file_cache(cache_key,schema_name,root_path,relative_path,source_size,"
                    "source_mtime,source_ctime,payload_json,payload_size,accessed_at) VALUES(?,?,?,?,?,?,?,?,?,?) "
                    "ON CONFLICT(cache_key) DO UPDATE SET payload_json=excluded.payload_json, "
                    "payload_size=excluded.payload_size,accessed_at=excluded.accessed_at",
                    (cache_key, PROJECT_INDEX_CACHE_SCHEMA, *identity, payload, payload_size, time.time()),
                )
                self._writes_since_commit += 1
                self._writes_since_trim += 1
                if self._writes_since_commit >= 16:
                    connection.commit()
                    self._writes_since_commit = 0
                if self._writes_since_trim >= 32:
                    self._trim(connection)
                    self._writes_since_trim = 0
                return True
            except (OSError, sqlite3.Error, TypeError, ValueError) as exc:
                if isinstance(exc, (OSError, sqlite3.Error)):
                    self._disabled = True
                if connection is not None:
                    try:
                        connection.rollback()
                    except sqlite3.Error:
                        pass
                return False

    def _trim(self, connection: sqlite3.Connection) -> None:
        count, total_bytes = connection.execute(
            "SELECT COUNT(*),COALESCE(SUM(payload_size),0) FROM project_file_cache"
        ).fetchone()
        while count > self.max_entries or total_bytes > self.max_bytes:
            oldest = connection.execute(
                "SELECT cache_key,payload_size FROM project_file_cache ORDER BY accessed_at LIMIT 1"
            ).fetchone()
            if oldest is None:
                break
            connection.execute("DELETE FROM project_file_cache WHERE cache_key=?", (oldest[0],))
            count -= 1
            total_bytes -= int(oldest[1])
        connection.commit()

    def stats(self) -> dict[str, Any]:
        with self._lock:
            try:
                count, total_bytes = self._connect().execute(
                    "SELECT COUNT(*),COALESCE(SUM(payload_size),0) FROM project_file_cache"
                ).fetchone()
                return {"entries": int(count), "payload_bytes": int(total_bytes),
                        "limit_entries": self.max_entries, "limit_bytes": self.max_bytes,
                        "database": str(self.path)}
            except (OSError, sqlite3.Error):
                return {"entries": 0, "payload_bytes": 0,
                        "limit_entries": self.max_entries, "limit_bytes": self.max_bytes,
                        "database": str(self.path), "error": "indisponível"}

    def clear(self) -> int:
        with self._lock:
            try:
                connection = self._connect()
                connection.execute("DELETE FROM project_file_cache")
                removed = int(connection.execute("SELECT changes()").fetchone()[0])
                connection.commit()
                self._writes_since_commit = 0
                self._writes_since_trim = 0
                return removed
            except (OSError, sqlite3.Error):
                return 0

    def close(self) -> None:
        with self._lock:
            if self._connection is not None:
                try:
                    self._connection.commit()
                    self._connection.close()
                finally:
                    self._connection = None
                    self._writes_since_commit = 0


_PROJECT_INDEX_CACHE: Optional[ProjectIndexCache] = None
_PROJECT_INDEX_CACHE_LOCK = threading.Lock()


def project_index_cache() -> ProjectIndexCache:
    global _PROJECT_INDEX_CACHE
    if _PROJECT_INDEX_CACHE is None:
        with _PROJECT_INDEX_CACHE_LOCK:
            if _PROJECT_INDEX_CACHE is None:
                _PROJECT_INDEX_CACHE = ProjectIndexCache()
    return _PROJECT_INDEX_CACHE
DEFAULT_MAX_FILES = 100_000
DEFAULT_MAX_FILE_BYTES = 8 * 1024 * 1024
DEFAULT_TOTAL_BYTES = 1024 * 1024 * 1024
INDEX_IGNORED_DIRECTORIES = {
    ".git", ".hg", ".svn", ".idea", ".vscode", ".venv", "venv", "env",
    "node_modules", "__pycache__", "bin", "obj", "dist", "build", "target",
}

LANGUAGE_BY_EXTENSION = {
    ".py": "Python", ".pyw": "Python", ".pyi": "Python",
    ".cs": "C#", ".csx": "C#", ".vb": "Visual Basic", ".fs": "F#",
    ".c": "C", ".h": "C/C++ header", ".cc": "C++", ".cpp": "C++",
    ".cxx": "C++", ".hh": "C++ header", ".hpp": "C++ header", ".hxx": "C++ header",
    ".js": "JavaScript", ".mjs": "JavaScript", ".cjs": "JavaScript", ".jsx": "JavaScript/React",
    ".ts": "TypeScript", ".tsx": "TypeScript/React", ".java": "Java", ".kt": "Kotlin",
    ".kts": "Kotlin", ".go": "Go", ".rs": "Rust", ".swift": "Swift", ".m": "Objective-C",
    ".mm": "Objective-C++", ".php": "PHP", ".rb": "Ruby", ".lua": "Lua", ".sh": "Shell",
    ".ps1": "PowerShell", ".bat": "Batch", ".cmd": "Batch", ".sql": "SQL",
    ".scala": "Scala", ".sc": "Scala", ".dart": "Dart", ".r": "R", ".pl": "Perl",
    ".pm": "Perl", ".ex": "Elixir", ".exs": "Elixir", ".hs": "Haskell",
    ".lhs": "Haskell", ".ml": "OCaml", ".mli": "OCaml", ".clj": "Clojure",
    ".cljs": "ClojureScript", ".cljc": "Clojure", ".json": "JSON", ".xml": "XML",
    ".html": "HTML", ".htm": "HTML", ".css": "CSS", ".yaml": "YAML", ".yml": "YAML",
    ".toml": "TOML", ".md": "Markdown", ".properties": "Properties", ".gradle": "Gradle",
}

COMMON_REFERENCE_PATTERNS = {
    "C/C++": re.compile(r"^\s*#\s*include\s*[<\"]([^>\"]+)[>\"]", re.MULTILINE),
    "C#": re.compile(r"^\s*using\s+(?:static\s+)?([A-Za-z_][\w.]*)\s*;", re.MULTILINE),
    "Java": re.compile(r"^\s*import\s+(?:static\s+)?([A-Za-z_][\w.*]*)\s*;", re.MULTILINE),
    "JavaScript": re.compile(r"(?:\bfrom\s*|\brequire\s*\()\s*['\"]([^'\"]+)['\"]"),
    "TypeScript": re.compile(r"(?:\bfrom\s*|\brequire\s*\()\s*['\"]([^'\"]+)['\"]"),
    "Go": re.compile(r"^\s*import\s+(?:\w+\s+)?\"([^\"]+)\"", re.MULTILINE),
    "Rust": re.compile(r"^\s*(?:use|mod)\s+([A-Za-z_][\w:]*)", re.MULTILINE),
}

DEFINITION_PATTERNS = {
    "C/C++": [
        ("class", re.compile(r"\b(?:class|struct|union|enum)\s+([A-Za-z_]\w*)")),
        ("function", re.compile(r"^\s*(?:[A-Za-z_][\w:*&<>\s]+\s+)?([A-Za-z_]\w*)\s*\([^;{}]*\)\s*(?:const\s*)?(?:noexcept\s*)?\{", re.MULTILINE)),
        ("macro", re.compile(r"^\s*#\s*define\s+([A-Za-z_]\w*)", re.MULTILINE)),
    ],
    "C#": [
        ("namespace", re.compile(r"\bnamespace\s+([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)")),
        ("type", re.compile(r"\b(?:class|struct|interface|record|enum|delegate)\s+([A-Za-z_]\w*)")),
        ("method", re.compile(r"\b(?:public|private|protected|internal|static|virtual|override|async|sealed|abstract|partial|new|extern|unsafe|readonly|\s)+\s*[A-Za-z_][\w<>,?.\[\]]*\s+([A-Za-z_]\w*)\s*\([^;{}]*\)\s*(?:=>|\{)", re.MULTILINE)),
    ],
    "Java": [
        ("package", re.compile(r"^\s*package\s+([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\s*;", re.MULTILINE)),
        ("type", re.compile(r"\b(?:class|interface|enum|record|@interface)\s+([A-Za-z_]\w*)")),
        ("method", re.compile(r"\b(?:public|private|protected|static|final|abstract|synchronized|native|default|\s)+\s*[A-Za-z_][\w<>,?.\[\]]*\s+([A-Za-z_]\w*)\s*\([^;{}]*\)\s*(?:throws\s+[\w.,\s]+)?\{", re.MULTILINE)),
    ],
    "JavaScript": [
        ("function", re.compile(r"\bfunction\s*\*?\s*([A-Za-z_$][\w$]*)\s*\(")),
        ("class", re.compile(r"\bclass\s+([A-Za-z_$][\w$]*)")),
        ("variable", re.compile(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?(?:function|\([^)]*\)\s*=>|[A-Za-z_$][\w$]*\s*=>)")),
        ("export", re.compile(r"\bexport\s+(?:default\s+)?(?:async\s+)?(?:function|class|const|let|var)\s+([A-Za-z_$][\w$]*)")),
    ],
    "TypeScript": [
        ("type", re.compile(r"\b(?:class|interface|enum|type)\s+([A-Za-z_$][\w$]*)")),
        ("function", re.compile(r"\bfunction\s*\*?\s*([A-Za-z_$][\w$]*)\s*\(")),
        ("variable", re.compile(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=]+)?=\s*(?:async\s*)?(?:function|\([^)]*\)\s*=>|[A-Za-z_$][\w$]*\s*=>)")),
    ],
    "Go": [
        ("package", re.compile(r"^\s*package\s+([A-Za-z_]\w*)", re.MULTILINE)),
        ("function", re.compile(r"^\s*func\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)\s*\(", re.MULTILINE)),
        ("type", re.compile(r"^\s*type\s+([A-Za-z_]\w*)\s+(?:struct|interface|\w+)", re.MULTILINE)),
    ],
    "Rust": [
        ("module", re.compile(r"^\s*pub(?:\([^)]*\))?\s+mod\s+([A-Za-z_]\w*)", re.MULTILINE)),
        ("function", re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+([A-Za-z_]\w*)", re.MULTILINE)),
        ("type", re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:struct|enum|trait|type)\s+([A-Za-z_]\w*)", re.MULTILINE)),
    ],
    "Kotlin": [
        ("type", re.compile(r"\b(?:class|interface|object|enum\s+class|data\s+class|sealed\s+class)\s+([A-Za-z_]\w*)")),
        ("function", re.compile(r"\bfun\s+(?:<[^>]+>\s*)?(?:[A-Za-z_][\w.]*\.)?([A-Za-z_]\w*)\s*\(")),
        ("property", re.compile(r"\b(?:val|var)\s+([A-Za-z_]\w*)\s*[:=]")),
    ],
    "Swift": [
        ("type", re.compile(r"\b(?:class|struct|enum|protocol|actor|extension)\s+([A-Za-z_]\w*)")),
        ("function", re.compile(r"\bfunc\s+([A-Za-z_]\w*)\s*\(")),
        ("property", re.compile(r"\b(?:let|var)\s+([A-Za-z_]\w*)\s*[:=]")),
    ],
    "Ruby": [
        ("type", re.compile(r"^\s*(?:class|module)\s+([A-Z]\w*(?:::[A-Z]\w*)*)", re.MULTILINE)),
        ("method", re.compile(r"^\s*def\s+(?:self\.)?([A-Za-z_]\w*[!?=]?)", re.MULTILINE)),
    ],
    "PHP": [
        ("type", re.compile(r"\b(?:class|interface|trait|enum)\s+([A-Za-z_]\w*)")),
        ("function", re.compile(r"\bfunction\s*&?\s*([A-Za-z_]\w*)\s*\(")),
    ],
    "Scala": [
        ("type", re.compile(r"\b(?:class|trait|object|enum)\s+([A-Za-z_]\w*)")),
        ("function", re.compile(r"\bdef\s+([A-Za-z_]\w*)\s*(?:\[[^]]*\])?\s*\(")),
    ],
    "Dart": [
        ("type", re.compile(r"\b(?:class|mixin|enum|extension|typedef)\s+([A-Za-z_]\w*)")),
        ("function", re.compile(r"^\s*(?:Future<[^>]+>|[A-Za-z_][\w<>?]*)\s+([A-Za-z_]\w*)\s*\([^;]*\)\s*(?:async\s*)?\{", re.MULTILINE)),
    ],
}


@dataclasses.dataclass(frozen=True)
class IndexedSymbol:
    name: str
    kind: str
    language: str
    path: str
    line: int
    qualified_name: str = ""
    public: Optional[bool] = None

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass(frozen=True)
class IndexedReference:
    name: str
    language: str
    path: str
    line: int
    resolved_path: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass
class IndexedFile:
    path: str
    language: str
    bytes: int
    lines: int
    sha256: str
    symbols: list[IndexedSymbol] = dataclasses.field(default_factory=list)
    references: list[IndexedReference] = dataclasses.field(default_factory=list)
    parse_error: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path, "language": self.language, "bytes": self.bytes,
            "lines": self.lines, "sha256": self.sha256,
            "symbols": [item.to_dict() for item in self.symbols],
            "references": [item.to_dict() for item in self.references],
            "parse_error": self.parse_error,
        }


@dataclasses.dataclass
class ProjectIndex:
    root: str
    created_at: str
    files: list[IndexedFile]
    warnings: list[str] = dataclasses.field(default_factory=list)

    def symbol_map(self) -> dict[str, list[IndexedSymbol]]:
        result: dict[str, list[IndexedSymbol]] = defaultdict(list)
        for file_record in self.files:
            for symbol in file_record.symbols:
                result[symbol.name.casefold()].append(symbol)
        return dict(result)

    def duplicate_symbols(self) -> dict[str, list[IndexedSymbol]]:
        return {name: values for name, values in self.symbol_map().items() if len(values) > 1}

    def duplicate_files(self) -> dict[str, list[IndexedFile]]:
        grouped: dict[str, list[IndexedFile]] = defaultdict(list)
        for item in self.files:
            grouped[item.sha256].append(item)
        return {digest: values for digest, values in grouped.items() if len(values) > 1}

    def language_counts(self) -> dict[str, int]:
        return dict(Counter(item.language for item in self.files))

    def to_dict(self, include_source_references: bool = True) -> dict[str, Any]:
        files = [item.to_dict() for item in self.files]
        if not include_source_references:
            for item in files:
                item["references"] = []
        return {
            "schema": INDEX_SCHEMA, "root": self.root, "created_at": self.created_at,
            "summary": {
                "file_count": len(self.files),
                "language_counts": self.language_counts(),
                "symbol_count": sum(len(item.symbols) for item in self.files),
                "reference_count": sum(len(item.references) for item in self.files),
                "duplicate_name_count": len(self.duplicate_symbols()),
                "duplicate_file_group_count": len(self.duplicate_files()),
                "parse_error_count": sum(bool(item.parse_error) for item in self.files),
            },
            "files": files, "warnings": list(self.warnings),
        }

    def search(self, query: str, *, regex: bool = False, case_sensitive: bool = False,
               max_results: int = 2000, cancel_event: Optional[threading.Event] = None,
               progress: Optional[Callable[[dict[str, Any]], None]] = None) -> list[dict[str, Any]]:
        query = str(query)
        if not query:
            return []
        max_results = max(1, min(int(max_results), 100_000))
        needle = query if case_sensitive else query.casefold()
        pattern = re.compile(query if case_sensitive else query, 0 if case_sensitive else re.IGNORECASE) if regex else None
        results = []
        project_root = Path(self.root).expanduser().resolve()
        for file_number, file_record in enumerate(self.files, start=1):
            if cancel_event and cancel_event.is_set():
                break
            try:
                relative = PurePosixPath(file_record.path)
                if relative.is_absolute() or any(part in {"", ".", ".."} for part in relative.parts):
                    continue
                full_path = project_root.joinpath(*relative.parts)
                resolved = full_path.resolve(strict=True)
                if not resolved.is_relative_to(project_root) or not resolved.is_file():
                    continue
                if full_path.stat().st_size != file_record.bytes:
                    # The index can outlive the files it describes; stale records are skipped.
                    continue
                with full_path.open("rb") as raw:
                    prefix = raw.read(64 * 1024)
                if prefix.startswith((b"\xff\xfe", b"\xfe\xff")):
                    encoding = "utf-16"
                else:
                    try:
                        prefix.decode("utf-8-sig", errors="strict")
                        encoding = "utf-8-sig"
                    except UnicodeDecodeError as decode_error:
                        # A sample can end in the middle of a multibyte character.
                        incomplete_tail = decode_error.reason == "unexpected end of data" and decode_error.end == len(prefix)
                        if incomplete_tail:
                            try:
                                prefix[:decode_error.start].decode("utf-8-sig", errors="strict")
                                encoding = "utf-8-sig"
                            except UnicodeDecodeError:
                                encoding = "cp1252"
                        else:
                            encoding = "cp1252"
                source = resolved.open("r", encoding=encoding, errors="replace", newline=None)
            except (OSError, RuntimeError, ValueError):
                continue
            try:
                with source:
                    for line_number, line in enumerate(source, start=1):
                        if cancel_event and cancel_event.is_set():
                            break
                        searchable = line if case_sensitive else line.casefold()
                        matched = bool(pattern.search(line)) if pattern else needle in searchable
                        if matched:
                            results.append({"path": file_record.path, "line": line_number,
                                            "text": line.strip()[:1000], "language": file_record.language})
                            if len(results) >= max_results:
                                break
            except (OSError, UnicodeError):
                pass
            if progress and (file_number == len(self.files) or file_number % 25 == 0):
                progress({"completed": file_number, "total": len(self.files),
                          "matches": len(results), "cancelled": bool(cancel_event and cancel_event.is_set())})
            if len(results) >= max_results or (cancel_event and cancel_event.is_set()):
                break
        return results

    def find_symbol(self, name: str) -> list[dict[str, Any]]:
        return [item.to_dict() for item in self.symbol_map().get(name.casefold(), [])]

    def dependencies_for(self, path: str) -> list[dict[str, Any]]:
        normalized = path.replace("\\", "/").casefold()
        return [reference.to_dict() for item in self.files if item.path.casefold() == normalized
                for reference in item.references]

    def dependents_of(self, path: str) -> list[dict[str, Any]]:
        target = Path(path).stem.casefold()
        matches = []
        for item in self.files:
            for reference in item.references:
                ref_stem = Path(reference.name.replace(".", "/")).stem.casefold()
                if reference.resolved_path and reference.resolved_path.casefold() == path.casefold():
                    matches.append(reference.to_dict())
                elif target and ref_stem == target:
                    matches.append(reference.to_dict())
        return matches

    def to_json(self, include_source_references: bool = True) -> str:
        return json.dumps(self.to_dict(include_source_references), ensure_ascii=False, indent=2)

    def to_markdown(self) -> str:
        summary = self.to_dict()["summary"]
        lines = [f"# Mapa de projeto", "", f"- Pasta: `{self.root}`",
                 f"- Arquivos: {summary['file_count']}", f"- Símbolos: {summary['symbol_count']}",
                 f"- Referências: {summary['reference_count']}", "", "## Linguagens", ""]
        lines.extend(f"- **{name}:** {count}" for name, count in sorted(self.language_counts().items()))
        lines.extend(["", "## Arquivos", "", "| Caminho | Linguagem | Linhas | Símbolos | Erro |", "|---|---|---:|---:|---|"])
        for item in self.files:
            lines.append(f"| `{item.path}` | {item.language} | {item.lines} | {len(item.symbols)} | {item.parse_error or ''} |")
        lines.extend(["", "## Nomes duplicados", ""])
        duplicates = self.duplicate_symbols()
        if duplicates:
            for name, symbols in sorted(duplicates.items()):
                locations = ", ".join(f"`{item.path}:{item.line}`" for item in symbols)
                lines.append(f"- `{name}`: {locations}")
        else:
            lines.append("Nenhum nome duplicado foi encontrado.")
        return "\n".join(lines) + "\n"


class RuntimeTuning:
    """Choose bounded worker counts from pending work, CPUs, and available memory."""

    MAX_WORKERS = 16
    DEFAULT_WORKERS = 4
    ESTIMATED_WORKER_MEMORY = 40 * 1024 * 1024

    @staticmethod
    def available_memory_bytes() -> Optional[int]:
        if psutil is not None:
            try:
                return int(psutil.virtual_memory().available)
            except (OSError, RuntimeError, AttributeError):
                pass
        try:
            import ctypes
            from ctypes import wintypes
            class MEMORYSTATUSEX(ctypes.Structure):
                _fields_ = [("dwLength", wintypes.DWORD), ("dwMemoryLoad", wintypes.DWORD),
                            ("ullTotalPhys", ctypes.c_ulonglong), ("ullAvailPhys", ctypes.c_ulonglong),
                            ("ullTotalPageFile", ctypes.c_ulonglong), ("ullAvailPageFile", ctypes.c_ulonglong),
                            ("ullTotalVirtual", ctypes.c_ulonglong), ("ullAvailVirtual", ctypes.c_ulonglong),
                            ("ullAvailExtendedVirtual", ctypes.c_ulonglong)]
            status = MEMORYSTATUSEX()
            status.dwLength = ctypes.sizeof(status)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
                return int(status.ullAvailPhys)
        except (AttributeError, OSError, TypeError, ValueError):
            pass
        return None

    @classmethod
    def worker_count(cls, pending: int, requested: Optional[int] = None, *,
                     memory_per_worker: Optional[int] = None, maximum: Optional[int] = None) -> int:
        jobs = max(1, int(pending))
        cpu_count = max(1, os.cpu_count() or cls.DEFAULT_WORKERS)
        hard_limit = min(cls.MAX_WORKERS, max(1, int(maximum or cls.MAX_WORKERS)))
        desired = int(requested) if requested is not None else min(cls.DEFAULT_WORKERS, cpu_count * 2)
        budget = max(1, min(hard_limit, desired, jobs))
        memory = cls.available_memory_bytes()
        task_cost = max(8 * 1024 * 1024, int(memory_per_worker or cls.ESTIMATED_WORKER_MEMORY))
        if memory is not None:
            memory_cap = max(1, int(memory * 0.45) // task_cost)
            budget = min(budget, memory_cap)
        return max(1, budget)

    @classmethod
    def plan(cls, pending: int, requested: Optional[int] = None, *,
             memory_per_worker: Optional[int] = None) -> dict[str, Any]:
        workers = cls.worker_count(pending, requested, memory_per_worker=memory_per_worker)
        available = cls.available_memory_bytes()
        return {
            "pending": max(0, int(pending)),
            "workers": workers,
            "max_inflight": max(workers, workers * 2),
            "cpu_count": max(1, os.cpu_count() or 1),
            "available_memory_bytes": available,
            "estimated_working_set_bytes": workers * int(memory_per_worker or cls.ESTIMATED_WORKER_MEMORY),
        }


class SourceProjectIndexer:
    """Build a navigable static map without importing or running project code."""

    def __init__(self, *, max_files: int = DEFAULT_MAX_FILES,
                 max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
                 max_total_bytes: int = DEFAULT_TOTAL_BYTES,
                 ignored_directories: Optional[set[str]] = None,
                 max_workers: Optional[int] = None):
        self.max_files = max(1, min(int(max_files), 500_000))
        self.max_file_bytes = max(1024, min(int(max_file_bytes), 128 * 1024 * 1024))
        self.max_total_bytes = max(self.max_file_bytes, min(int(max_total_bytes), 8 * 1024 * 1024 * 1024))
        self.ignored_directories = {item.casefold() for item in (ignored_directories or INDEX_IGNORED_DIRECTORIES)}
        self.max_workers = max_workers
        self.cancelled = threading.Event()

    def cancel(self) -> None:
        self.cancelled.set()

    def scan(self, root: str | os.PathLike[str], *,
             progress: Optional[Callable[[dict[str, Any]], None]] = None,
             include_hidden: bool = False) -> ProjectIndex:
        root_path = Path(root).expanduser().resolve()
        if not root_path.is_dir():
            raise NotADirectoryError(f"A pasta do projeto não existe: {root_path}")
        paths = self._collect_paths(root_path, include_hidden)
        files: list[IndexedFile] = []
        warnings: list[str] = []
        accepted: list[tuple[Path, os.stat_result]] = []
        selected_bytes = 0
        for path in paths:
            if self.cancelled.is_set():
                warnings.append("Indexação cancelada pelo usuário.")
                break
            try:
                metadata = path.stat()
                size = metadata.st_size
            except OSError as exc:
                warnings.append(f"{path}: stat falhou: {exc}")
                continue
            if size > self.max_file_bytes:
                warnings.append(f"{path.relative_to(root_path).as_posix()}: arquivo acima do limite de {self.max_file_bytes:,} bytes.")
                continue
            if selected_bytes + size > self.max_total_bytes:
                warnings.append(f"Limite total de {self.max_total_bytes:,} bytes atingido; os arquivos seguintes não foram lidos.")
                break
            selected_bytes += size
            accepted.append((path, metadata))

        worker_memory = max(40 * 1024 * 1024, min(self.max_file_bytes * 2, 128 * 1024 * 1024))
        plan = RuntimeTuning.plan(len(accepted), self.max_workers, memory_per_worker=worker_memory)
        max_inflight = plan["max_inflight"]
        completed = 0
        completed_bytes = 0
        cache_hits = 0
        cache_misses = 0
        pending = {}
        candidates = iter(accepted)
        with concurrent.futures.ThreadPoolExecutor(
            max_workers=plan["workers"], thread_name_prefix="utilityhub-index",
        ) as executor:
            def refill():
                while len(pending) < max_inflight and not self.cancelled.is_set():
                    try:
                        candidate, candidate_stat = next(candidates)
                    except StopIteration:
                        return
                    pending[executor.submit(self._index_file, root_path, candidate, candidate_stat)] = (
                        candidate, candidate_stat,
                    )

            refill()
            while pending:
                done, _waiting = concurrent.futures.wait(
                    pending, return_when=concurrent.futures.FIRST_COMPLETED,
                )
                for future in done:
                    path, metadata = pending.pop(future)
                    size = int(metadata.st_size)
                    completed += 1
                    completed_bytes += size
                    try:
                        record, cache_hit = future.result()
                        if cache_hit:
                            cache_hits += 1
                        else:
                            cache_misses += 1
                    except (OSError, ValueError, MemoryError, RecursionError) as exc:
                        record = None
                        cache_hit = False
                        warnings.append(f"{path.relative_to(root_path).as_posix()}: {type(exc).__name__}: {exc}")
                    except Exception as exc:
                        record = None
                        cache_hit = False
                        warnings.append(f"{path.relative_to(root_path).as_posix()}: falha de indexação: {exc}")
                    if record:
                        files.append(record)
                    if progress:
                        progress({"completed": completed, "total": len(accepted), "path": str(path),
                                  "indexed": len(files), "bytes": completed_bytes,
                                  "workers": plan["workers"], "max_inflight": max_inflight,
                                  "cache_hits": cache_hits, "cache_misses": cache_misses})
                if self.cancelled.is_set():
                    for future in pending:
                        future.cancel()
                else:
                    refill()
        if self.cancelled.is_set() and not any("cancelada" in warning.casefold() for warning in warnings):
            warnings.append("Indexação cancelada pelo usuário.")
        files.sort(key=lambda item: (item.path.casefold(), item.path))
        references = self._resolve_local_references(root_path, files)
        index_obj = ProjectIndex(str(root_path), _dt.datetime.now().astimezone().isoformat(timespec="seconds"), files, warnings)
        return index_obj

    def _collect_paths(self, root: Path, include_hidden: bool) -> list[Path]:
        found = []
        for current, directories, filenames in os.walk(root, topdown=True, followlinks=False):
            current_path = Path(current)
            directories[:] = sorted(
                (name for name in directories
                 if name.casefold() not in self.ignored_directories
                 and (include_hidden or not name.startswith("."))
                 and not (current_path / name).is_symlink()),
                key=str.casefold,
            )
            for filename in sorted(filenames, key=str.casefold):
                path = current_path / filename
                if not include_hidden and filename.startswith("."):
                    continue
                if path.suffix.lower() not in LANGUAGE_BY_EXTENSION:
                    continue
                try:
                    if path.is_file() and not path.is_symlink():
                        found.append(path)
                except OSError:
                    continue
                if len(found) >= self.max_files:
                    return found
        return found

    def _index_file(self, root: Path, path: Path,
                    metadata: Optional[os.stat_result] = None) -> tuple[Optional[IndexedFile], bool]:
        try:
            before = metadata or path.stat()
            if before.st_size > self.max_file_bytes:
                return None, False
            if self.cancelled.is_set():
                return None, False
            cached = project_index_cache().get(root, path, before)
            if cached is not None:
                try:
                    after_lookup = path.stat()
                except OSError:
                    return None, False
                if _file_stat_fingerprint(after_lookup) == _file_stat_fingerprint(before):
                    return cached, True
            data = path.read_bytes()
        except OSError:
            return None, False
        language = LANGUAGE_BY_EXTENSION.get(path.suffix.lower(), "Texto")
        text = self._decode_text(data)
        lines = text.count("\n") + (1 if text else 0)
        relative = path.relative_to(root).as_posix()
        record = IndexedFile(relative, language, len(data), lines,
                             hashlib.sha256(data).hexdigest())
        if path.suffix.lower() in {".py", ".pyw", ".pyi"}:
            self._index_python(record, text)
        else:
            self._index_regex_language(record, text)
        try:
            after_read = path.stat()
            if _file_stat_fingerprint(after_read) == _file_stat_fingerprint(before) and len(data) == before.st_size:
                project_index_cache().put(root, path, after_read, record)
        except OSError:
            pass
        return record, False

    @staticmethod
    def _decode_text(data: bytes) -> str:
        if data.startswith((b"\xff\xfe", b"\xfe\xff")):
            return data.decode("utf-16", errors="replace")
        for encoding in ("utf-8-sig", "cp1252", "latin-1"):
            try:
                return data.decode(encoding)
            except UnicodeDecodeError:
                continue
        return data.decode("utf-8", errors="replace")

    def _index_python(self, record: IndexedFile, text: str) -> None:
        try:
            tree = ast.parse(text, filename=record.path, type_comments=True)
        except (SyntaxError, ValueError, MemoryError) as exc:
            record.parse_error = f"{type(exc).__name__}: {exc}"
            tree = None
        if tree:
            for parent in ast.walk(tree):
                for child in ast.iter_child_nodes(parent):
                    child.parent = parent
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    record.symbols.append(IndexedSymbol(node.name, "async function" if isinstance(node, ast.AsyncFunctionDef) else "function",
                                                        record.language, record.path, node.lineno,
                                                        self._qualname(node), not node.name.startswith("_")))
                elif isinstance(node, ast.ClassDef):
                    record.symbols.append(IndexedSymbol(node.name, "class", record.language, record.path,
                                                        node.lineno, self._qualname(node), not node.name.startswith("_")))
                elif isinstance(node, (ast.Import, ast.ImportFrom)):
                    module = node.module if isinstance(node, ast.ImportFrom) else None
                    names = [item.name for item in node.names]
                    imported = module or ",".join(names)
                    if isinstance(node, ast.ImportFrom) and node.level:
                        imported = "." * node.level + (module or (names[0] if names else ""))
                    record.references.append(IndexedReference(imported, record.language, record.path,
                                                              getattr(node, "lineno", 1)))
            for node in getattr(tree, "body", []):
                if isinstance(node, (ast.Assign, ast.AnnAssign)):
                    targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                    for target in targets:
                        for child in ast.walk(target):
                            if isinstance(child, ast.Name):
                                record.symbols.append(IndexedSymbol(child.id, "module variable", record.language,
                                                                    record.path, getattr(node, "lineno", 1), child.id,
                                                                    not child.id.startswith("_")))

    @staticmethod
    def _qualname(node: ast.AST) -> str:
        names = [getattr(node, "name", "")]
        parent = getattr(node, "parent", None)
        while parent is not None:
            name = getattr(parent, "name", None)
            if name:
                names.append(name)
            parent = getattr(parent, "parent", None)
        return ".".join(reversed([item for item in names if item]))

    def _index_regex_language(self, record: IndexedFile, text: str) -> None:
        patterns = DEFINITION_PATTERNS.get(record.language)
        if not patterns and record.language == "C/C++ header":
            patterns = DEFINITION_PATTERNS["C/C++"]
        reference_pattern = COMMON_REFERENCE_PATTERNS.get(record.language)
        line_starts = array("I", [0])
        if patterns or reference_pattern:
            line_starts.extend(match.end() for match in re.finditer("\n", text))
        if patterns:
            for kind, pattern in patterns:
                for match in pattern.finditer(text):
                    name = match.group(1)
                    line = bisect_right(line_starts, match.start())
                    record.symbols.append(IndexedSymbol(name, kind, record.language, record.path, line,
                                                        name, not name.startswith("_")))
        if reference_pattern:
            for match in reference_pattern.finditer(text):
                line = bisect_right(line_starts, match.start())
                record.references.append(IndexedReference(match.group(1), record.language, record.path, line))

    @staticmethod
    def _resolve_local_references(root: Path, files: list[IndexedFile]) -> list[IndexedReference]:
        by_stem: dict[str, list[str]] = defaultdict(list)
        by_module: dict[str, str] = {}
        for item in files:
            path = Path(item.path)
            by_stem[path.stem.casefold()].append(item.path)
            module = str(path.with_suffix("")).replace("/", ".").casefold()
            by_module[module] = item.path
        unresolved = []
        for item in files:
            resolved = []
            for reference in item.references:
                candidate = reference.name.replace("\\", "/").removesuffix(".py")
                if reference.language == "Python" and candidate.startswith("."):
                    level = len(candidate) - len(candidate.lstrip("."))
                    suffix = candidate[level:]
                    parent = Path(reference.path).parent
                    for _ in range(max(0, level - 1)):
                        parent = parent.parent
                    candidate = (parent / Path(*suffix.split("."))).as_posix()
                module_name = candidate.replace("/", ".").casefold()
                path = by_module.get(module_name)
                if path is None:
                    last_part = Path(candidate.replace(".", "/")).stem.casefold()
                    candidates = by_stem.get(last_part, [])
                    path = candidates[0] if len(candidates) == 1 else None
                resolved.append(dataclasses.replace(reference, resolved_path=path))
                if path is None and reference.name and not reference.name.startswith((".", "http://", "https://")):
                    unresolved.append(reference)
            item.references = resolved
        return unresolved


def export_project_index(index: ProjectIndex, destination: str | os.PathLike[str],
                         formats: Iterable[str] = ("json", "md", "csv")) -> list[Path]:
    output = Path(destination).expanduser().resolve()
    output.mkdir(parents=True, exist_ok=True)
    written = []
    for format_name in formats:
        suffix = str(format_name).lower().lstrip(".")
        path = output / f"source-index.{suffix}"
        temporary = path.with_name(path.name + ".tmp")
        if suffix == "json":
            text = index.to_json()
        elif suffix in {"md", "markdown"}:
            text = index.to_markdown()
            path = path.with_suffix(".md")
            temporary = path.with_name(path.name + ".tmp")
        elif suffix == "csv":
            import io
            buffer = io.StringIO(newline="")
            writer = csv.writer(buffer)
            writer.writerow(("path", "language", "line", "kind", "name", "qualified_name", "public"))
            for file_record in index.files:
                for symbol in file_record.symbols:
                    writer.writerow((symbol.path, symbol.language, symbol.line, symbol.kind,
                                     symbol.name, symbol.qualified_name, symbol.public))
            text = buffer.getvalue()
        else:
            raise ValueError(f"Formato de índice não suportado: {format_name}")
        temporary.write_text(text, encoding="utf-8", newline="")
        temporary.replace(path)
        written.append(path)
    return written


# ===== REVISÃO ESTÁTICA INTEGRADA: qualidade do código recuperado =====
"""Static quality audit for recovered source trees.

The auditor reads bounded source files as data. It does not import modules,
invoke compilers, run project scripts, or require a language server.
"""

import ast
import csv
import dataclasses
import datetime as _dt
import hashlib
import html
import io
import json
import os
import re
import tokenize
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Callable, Iterable, Optional


QUALITY_SCHEMA = "utilityhub.project-quality.v1"
MAX_AUDIT_FILE_BYTES = 8 * 1024 * 1024
MAX_FINDINGS = 100_000
LONG_LINE_LIMIT = 120
LONG_FUNCTION_LIMIT = 100
HIGH_COMPLEXITY_LIMIT = 20

TODO_PATTERN = re.compile(r"\b(TODO|FIXME|XXX|HACK|BUG)\b", re.IGNORECASE)
GENERATED_NAME_PATTERN = re.compile(
    r"(?:\.g\.cs|\.designer\.cs|\.generated\.cs|\.min\.(?:js|css)|\.assemblyinfo\.cs)$",
    re.IGNORECASE,
)
LANGUAGE_COMMENT_PREFIXES = {
    "Python": ("#",), "Shell": ("#",), "PowerShell": ("#",), "Batch": ("rem ", "::"),
    "C": ("//", "/*", "*"), "C/C++ header": ("//", "/*", "*"),
    "C++": ("//", "/*", "*"), "C#": ("//", "/*", "*"),
    "Java": ("//", "/*", "*"), "Kotlin": ("//", "/*", "*"),
    "JavaScript": ("//", "/*", "*"), "JavaScript/React": ("//", "/*", "*"),
    "TypeScript": ("//", "/*", "*"), "TypeScript/React": ("//", "/*", "*"),
    "Go": ("//", "/*", "*"), "Rust": ("//", "/*", "*"), "Swift": ("//", "/*", "*"),
    "Objective-C": ("//", "/*", "*"), "Objective-C++": ("//", "/*", "*"),
    "PHP": ("//", "#", "/*", "*"), "Ruby": ("#",), "R": ("#",),
    "Perl": ("#",), "Lua": ("--",), "SQL": ("--", "/*", "*"),
}


@dataclasses.dataclass(frozen=True)
class QualityFinding:
    code: str
    severity: str
    message: str
    path: str = ""
    line: int = 0
    evidence: str = ""

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass
class FileQuality:
    path: str
    language: str
    sha256: str
    bytes: int
    total_lines: int
    code_lines: int
    comment_lines: int
    blank_lines: int
    max_line_length: int
    long_line_count: int
    trailing_whitespace_count: int
    function_count: int = 0
    class_count: int = 0
    average_complexity: float = 0.0
    maximum_complexity: int = 0
    parse_error: Optional[str] = None
    generated_name: bool = False

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass
class QualityReport:
    root: str
    created_at: str
    files: list[FileQuality]
    findings: list[QualityFinding]
    warnings: list[str] = dataclasses.field(default_factory=list)

    def summary(self) -> dict[str, Any]:
        severity_counts = Counter(item.severity for item in self.findings)
        languages = Counter(item.language for item in self.files)
        return {
            "file_count": len(self.files),
            "line_count": sum(item.total_lines for item in self.files),
            "code_line_count": sum(item.code_lines for item in self.files),
            "comment_line_count": sum(item.comment_lines for item in self.files),
            "function_count": sum(item.function_count for item in self.files),
            "class_count": sum(item.class_count for item in self.files),
            "parse_error_count": sum(bool(item.parse_error) for item in self.files),
            "finding_count": len(self.findings),
            "severity_counts": dict(severity_counts),
            "language_counts": dict(languages),
            "generated_file_count": sum(item.generated_name for item in self.files),
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": QUALITY_SCHEMA,
            "root": self.root,
            "created_at": self.created_at,
            "summary": self.summary(),
            "files": [item.to_dict() for item in self.files],
            "findings": [item.to_dict() for item in self.findings],
            "warnings": list(self.warnings),
        }

    def to_markdown(self) -> str:
        summary = self.summary()
        lines = [
            "# Revisão estática do projeto", "", f"- Pasta: `{self.root}`",
            f"- Arquivos: {summary['file_count']:,}",
            f"- Linhas de código: {summary['code_line_count']:,}",
            f"- Funções: {summary['function_count']:,} · classes: {summary['class_count']:,}",
            f"- Achados: {summary['finding_count']:,}", "", "## Achados", "",
            "| Nível | Código | Arquivo | Linha | Descrição |",
            "|---|---|---|---:|---|",
        ]
        if not self.findings:
            lines.append("| info | — | — | — | Nenhum achado estático. |")
        else:
            for item in self.findings:
                message = item.message.replace("|", "\\|").replace("\n", " ")
                path = item.path.replace("|", "\\|")
                lines.append(f"| {item.severity} | `{item.code}` | `{path}` | {item.line or '—'} | {message} |")
        lines.extend(["", "## Arquivos", "", "| Caminho | Linguagem | Bytes | Linhas | Código | Complexidade máxima |", "|---|---|---:|---:|---:|---:|"])
        for item in sorted(self.files, key=lambda value: value.path.casefold()):
            path = item.path.replace("|", "\\|")
            lines.append(f"| `{path}` | {item.language} | {item.bytes:,} | {item.total_lines:,} | {item.code_lines:,} | {item.maximum_complexity} |")
        if self.warnings:
            lines.extend(["", "## Limites da leitura", ""])
            lines.extend(f"- {warning}" for warning in self.warnings)
        return "\n".join(lines) + "\n"


class _PythonMetrics(ast.NodeVisitor):
    def __init__(self):
        self.functions: list[dict[str, Any]] = []
        self.classes = 0

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self.classes += 1
        self.generic_visit(node)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self.functions.append(self._measure_function(node))
        self.generic_visit(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self.functions.append(self._measure_function(node))
        self.generic_visit(node)

    @staticmethod
    def _measure_function(node: ast.AST) -> dict[str, Any]:
        complexity = 1
        pending = list(ast.iter_child_nodes(node))
        while pending:
            child = pending.pop()
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            if isinstance(child, (ast.If, ast.IfExp, ast.For, ast.AsyncFor, ast.While, ast.ExceptHandler,
                                  ast.With, ast.AsyncWith, ast.comprehension)):
                complexity += 1
            elif isinstance(child, ast.BoolOp):
                complexity += max(0, len(child.values) - 1)
            elif isinstance(child, ast.Match):
                complexity += max(0, len(child.cases) - 1)
            pending.extend(ast.iter_child_nodes(child))
        start = int(getattr(node, "lineno", 1))
        end = int(getattr(node, "end_lineno", start))
        return {"name": getattr(node, "name", "?"), "line": start,
                "lines": max(1, end - start + 1), "complexity": complexity,
                "documented": bool(ast.get_docstring(node, clean=False))}


class SourceProjectAuditor:
    """Compute static source metrics and actionable findings from a project index."""

    def __init__(self, *, max_file_bytes: int = MAX_AUDIT_FILE_BYTES,
                 max_findings: int = MAX_FINDINGS):
        self.max_file_bytes = max(1024, min(int(max_file_bytes), MAX_AUDIT_FILE_BYTES))
        self.max_findings = max(100, min(int(max_findings), MAX_FINDINGS))

    def audit(self, index, *, progress: Optional[Callable[[dict[str, Any]], None]] = None) -> QualityReport:
        root = Path(index.root).expanduser().resolve()
        findings: list[QualityFinding] = []
        files: list[FileQuality] = []
        warnings: list[str] = []
        total = len(index.files)
        for ordinal, record in enumerate(index.files, start=1):
            if record.bytes > self.max_file_bytes:
                warnings.append(f"{record.path}: ignorado por exceder {self.max_file_bytes:,} bytes.")
                continue
            path = root / Path(*record.path.split("/"))
            try:
                data = path.read_bytes()
            except OSError as exc:
                warnings.append(f"{record.path}: leitura falhou: {exc}")
                continue
            if len(data) > self.max_file_bytes:
                warnings.append(f"{record.path}: arquivo cresceu após a indexação e foi ignorado.")
                continue
            decoded, encoding = self._decode(data)
            metrics, file_findings = self._audit_file(record, data, decoded, encoding)
            files.append(metrics)
            for finding in file_findings:
                if len(findings) >= self.max_findings:
                    warnings.append(f"Limite de {self.max_findings:,} achados alcançado.")
                    break
                findings.append(finding)
            if progress:
                progress({"completed": ordinal, "total": total, "path": record.path,
                          "findings": len(findings)})
        self._add_duplicate_findings(index, findings)
        return QualityReport(
            root=str(root),
            created_at=_dt.datetime.now().astimezone().isoformat(timespec="seconds"),
            files=files,
            findings=findings[:self.max_findings],
            warnings=warnings,
        )

    @staticmethod
    def _decode(data: bytes) -> tuple[str, str]:
        if data.startswith((b"\xff\xfe", b"\xfe\xff")):
            return data.decode("utf-16", errors="replace"), "utf-16"
        for encoding in ("utf-8-sig", "utf-8", "cp1252", "latin-1"):
            try:
                return data.decode(encoding), encoding
            except UnicodeDecodeError:
                continue
        return data.decode("utf-8", errors="replace"), "utf-8-replace"

    def _audit_file(self, record, data: bytes, text: str, encoding: str) -> tuple[FileQuality, list[QualityFinding]]:
        path = record.path
        lines = text.splitlines()
        blank_lines = sum(not line.strip() for line in lines)
        comment_lines = self._comment_lines(text, record.language)
        code_lines = max(0, len(lines) - blank_lines - comment_lines)
        lengths = [len(line.expandtabs(4)) for line in lines]
        long_lines = [(number, length) for number, length in enumerate(lengths, 1) if length > LONG_LINE_LIMIT]
        trailing = [(number, line) for number, line in enumerate(lines, 1)
                    if line.rstrip(" \t") != line]
        file_hash = hashlib.sha256(data).hexdigest()
        metrics = FileQuality(
            path=path, language=record.language, sha256=file_hash, bytes=len(data),
            total_lines=len(lines), code_lines=code_lines, comment_lines=comment_lines,
            blank_lines=blank_lines, max_line_length=max(lengths, default=0),
            long_line_count=len(long_lines), trailing_whitespace_count=len(trailing),
            generated_name=bool(GENERATED_NAME_PATTERN.search(Path(path).name)),
        )
        findings: list[QualityFinding] = []
        add = lambda code, severity, message, line=0, evidence="": findings.append(
            QualityFinding(code, severity, message, path, int(line or 0), evidence[:500]))
        if not text:
            add("SRC001", "warning", "Arquivo vazio.")
        if b"\0" in data:
            add("SRC002", "warning", "O arquivo contém bytes NUL e pode ser binário ou estar corrompido.")
        if encoding not in {"utf-8", "utf-8-sig"}:
            add("SRC003", "info", f"Codificação detectada: {encoding}.")
        if metrics.generated_name:
            add("SRC004", "info", "Nome de arquivo compatível com código gerado.")
        if len(data) > 1024 * 1024:
            add("SRC005", "info", f"Arquivo grande: {len(data):,} bytes.")
        for number, line in trailing[:20]:
            add("STYLE001", "info", "Espaços em branco no fim da linha.", number, line)
        if len(trailing) > 20:
            add("STYLE001", "info", f"Mais {len(trailing) - 20:,} linhas têm espaços finais.")
        for number, length in long_lines[:20]:
            add("STYLE002", "info", f"Linha com {length:,} caracteres; limite de leitura {LONG_LINE_LIMIT}.", number,
                lines[number - 1][:240])
        if len(long_lines) > 20:
            add("STYLE002", "info", f"Mais {len(long_lines) - 20:,} linhas excedem {LONG_LINE_LIMIT} caracteres.")
        for number, line in enumerate(lines, start=1):
            for marker in TODO_PATTERN.finditer(line):
                add("TODO001", "info", f"Marcador {marker.group(1).upper()} encontrado.", number, line.strip())
                if len(findings) >= 2000:
                    break
        if metrics.max_line_length >= 1000:
            add("STYLE003", "warning", "Linha muito longa pode indicar código minificado ou empacotado.")
        self._audit_language(record, text, metrics, add)
        return metrics, findings

    @staticmethod
    def _comment_lines(text: str, language: str) -> int:
        if language == "Python":
            try:
                return sum(token.type == tokenize.COMMENT
                           for token in tokenize.generate_tokens(io.StringIO(text).readline))
            except (tokenize.TokenError, IndentationError, SyntaxError):
                return sum(line.lstrip().startswith("#") for line in text.splitlines())
        prefixes = LANGUAGE_COMMENT_PREFIXES.get(language, ())
        return sum(line.lstrip().startswith(prefixes) for line in text.splitlines()) if prefixes else 0

    @staticmethod
    def _audit_language(record, text: str, metrics: FileQuality, add) -> None:
        suffix = Path(record.path).suffix.lower()
        if suffix in {".py", ".pyw", ".pyi"}:
            try:
                tree = ast.parse(text, filename=record.path, type_comments=True)
            except (SyntaxError, ValueError, MemoryError, RecursionError) as exc:
                metrics.parse_error = f"{type(exc).__name__}: {exc}"
                line = getattr(exc, "lineno", 0) or 0
                add("PY001", "error", f"Sintaxe Python inválida: {exc}", line)
                return
            visitor = _PythonMetrics()
            visitor.visit(tree)
            metrics.function_count = len(visitor.functions)
            metrics.class_count = visitor.classes
            complexities = [item["complexity"] for item in visitor.functions]
            metrics.average_complexity = round(sum(complexities) / len(complexities), 2) if complexities else 0.0
            metrics.maximum_complexity = max(complexities, default=0)
            for item in visitor.functions:
                if item["lines"] > LONG_FUNCTION_LIMIT:
                    add("PY002", "warning", f"Função {item['name']} ocupa {item['lines']} linhas.", item["line"])
                if item["complexity"] >= HIGH_COMPLEXITY_LIMIT:
                    add("PY003", "warning", f"Função {item['name']} tem complexidade {item['complexity']}.", item["line"])
                if item["complexity"] >= 10:
                    add("PY004", "info", f"Função {item['name']} tem complexidade moderada ({item['complexity']}).", item["line"])
                if not item["documented"] and item["lines"] > 40:
                    add("PY005", "info", f"Função {item['name']} com mais de 40 linhas não tem docstring.", item["line"])
            if not visitor.functions and not visitor.classes and metrics.code_lines > 0:
                add("PY006", "info", "Arquivo Python não declara funções ou classes.")
            return
        if suffix == ".json":
            try:
                json.loads(text)
            except json.JSONDecodeError as exc:
                metrics.parse_error = f"JSON: {exc.msg}"
                add("DATA001", "error", f"JSON inválido: {exc.msg}.", exc.lineno)
        elif suffix == ".xml":
            try:
                ET.fromstring(text)
            except ET.ParseError as exc:
                metrics.parse_error = f"XML: {exc}"
                line = exc.position[0] if getattr(exc, "position", None) else 0
                add("DATA002", "error", f"XML inválido: {exc}.", line)
        elif suffix == ".toml":
            try:
                import tomllib
                tomllib.loads(text)
            except ImportError:
                pass
            except (ValueError, TypeError) as exc:
                metrics.parse_error = f"TOML: {exc}"
                add("DATA003", "error", f"TOML inválido: {exc}.")

    @staticmethod
    def _add_duplicate_findings(index, findings: list[QualityFinding]) -> None:
        duplicate_files = getattr(index, "duplicate_files", lambda: {})()
        for digest, records in duplicate_files.items():
            paths = [item.path for item in records]
            findings.append(QualityFinding(
                "DUP001", "info", f"{len(paths)} arquivos têm conteúdo idêntico.",
                evidence=f"SHA-256 {digest}: " + ", ".join(paths[:20]),
            ))
        for name, symbols in index.duplicate_symbols().items():
            if len(symbols) > 1:
                locations = ", ".join(f"{item.path}:{item.line}" for item in symbols[:20])
                findings.append(QualityFinding(
                    "DUP002", "info", f"O símbolo {name!r} aparece em {len(symbols)} locais.",
                    evidence=locations,
                ))


def export_quality_report(report: QualityReport, destination: str | os.PathLike[str],
                          formats: Iterable[str] = ("json", "html", "md", "csv", "sarif")) -> list[Path]:
    output = Path(destination).expanduser().resolve()
    output.mkdir(parents=True, exist_ok=True)
    written = []
    for format_name in formats:
        suffix = str(format_name).lower().lstrip(".")
        path = output / f"project-quality.{suffix}"
        if suffix == "json":
            content = json.dumps(report.to_dict(), ensure_ascii=False, indent=2)
        elif suffix in {"md", "markdown"}:
            path = output / "project-quality.md"
            content = report.to_markdown()
        elif suffix == "csv":
            buffer = io.StringIO(newline="")
            writer = csv.writer(buffer)
            writer.writerow(("severity", "code", "path", "line", "message", "evidence"))
            writer.writerows((item.severity, item.code, item.path, item.line, item.message, item.evidence)
                             for item in report.findings)
            content = buffer.getvalue()
        elif suffix == "html":
            content = _render_html(report)
        elif suffix == "sarif":
            content = json.dumps(_to_sarif(report), ensure_ascii=False, indent=2)
        else:
            raise ValueError(f"Formato de revisão não suportado: {format_name}")
        temporary = path.with_name(path.name + ".tmp")
        temporary.write_text(content, encoding="utf-8", newline="")
        temporary.replace(path)
        written.append(path)
    return written


def _to_sarif(report: QualityReport) -> dict[str, Any]:
    rules = {}
    results = []
    levels = {"error": "error", "warning": "warning", "info": "note"}
    for finding in report.findings:
        rules.setdefault(finding.code, {"id": finding.code, "shortDescription": {"text": finding.message[:160]}})
        location = {"physicalLocation": {"artifactLocation": {"uri": finding.path or "."}}}
        if finding.line:
            location["physicalLocation"]["region"] = {"startLine": finding.line}
        results.append({"ruleId": finding.code, "level": levels.get(finding.severity, "note"),
                        "message": {"text": finding.message + (f"\n{finding.evidence}" if finding.evidence else "")},
                        "locations": [location]})
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "Utility Hub Project Auditor", "rules": list(rules.values())}},
                  "results": results}],
    }


def _render_html(report: QualityReport) -> str:
    summary = report.summary()
    esc = lambda value: html.escape(str(value if value is not None else ""), quote=True)
    cards = "".join(
        f'<article><strong>{esc(value)}</strong><span>{esc(label)}</span></article>'
        for label, value in (("Arquivos", f"{summary['file_count']:,}"),
                             ("Linhas de código", f"{summary['code_line_count']:,}"),
                             ("Funções", f"{summary['function_count']:,}"),
                             ("Achados", f"{summary['finding_count']:,}"))
    )
    rows = []
    for item in report.findings:
        rows.append("<tr>" + "".join((
            f'<td class="{esc(item.severity)}">{esc(item.severity)}</td>',
            f"<td><code>{esc(item.code)}</code></td>",
            f"<td><code>{esc(item.path)}</code>{f':{item.line}' if item.line else ''}</td>",
            f"<td>{esc(item.message)}<small>{esc(item.evidence)}</small></td>",
        )) + "</tr>")
    if not rows:
        rows.append('<tr><td colspan="4">Nenhum achado estático.</td></tr>')
    file_rows = []
    for item in report.files:
        file_rows.append(
            "<tr>" + "".join(f"<td>{esc(value)}</td>" for value in (
                item.path, item.language, item.bytes, item.total_lines, item.code_lines,
                item.function_count, item.maximum_complexity,
            )) + "</tr>"
        )
    return f"""<!doctype html>
<html lang="pt-BR"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Revisão estática · Utility Hub</title><style>
:root{{--bg:#0a0f1b;--panel:#121c2d;--line:#283752;--text:#edf2fb;--muted:#9aabc4;--cyan:#57d7e8;--violet:#8c7bff;--red:#ff7285;--yellow:#f5c76b}}
*{{box-sizing:border-box}}body{{margin:0;background:radial-gradient(ellipse at 70% -20%,#263654,transparent 45%),var(--bg);color:var(--text);font:14px/1.55 Segoe UI,Arial,sans-serif}}
header,main{{width:min(1400px,calc(100% - 40px));margin:auto}}header{{padding:32px 0 22px;border-bottom:1px solid var(--line)}}.brand{{color:var(--cyan);font-size:11px;font-weight:700;letter-spacing:.15em}}
h1{{font-size:32px;margin:8px 0}}.path{{color:var(--muted);overflow-wrap:anywhere}}main{{padding:22px 0 60px}}.metrics{{display:grid;grid-template-columns:repeat(auto-fit,minmax(155px,1fr));gap:10px;margin-bottom:20px}}
article,section{{background:linear-gradient(145deg,#141f32,#111a2a);border:1px solid var(--line);border-radius:12px}}article{{padding:14px}}article strong{{display:block;color:var(--cyan);font:700 22px Consolas,monospace}}article span{{color:var(--muted);font-size:12px}}
section{{padding:16px;margin:14px 0}}h2{{font-size:16px;margin:0 0 12px}}.scroll{{overflow:auto;max-height:65vh}}table{{border-collapse:collapse;width:100%;min-width:760px}}th,td{{padding:8px 10px;text-align:left;vertical-align:top;border-bottom:1px solid var(--line)}}th{{position:sticky;top:0;background:#19263b;color:var(--cyan)}}td{{color:#d4deed}}code{{font-family:Consolas,monospace;overflow-wrap:anywhere}}small{{display:block;color:var(--muted);white-space:pre-wrap}}.error{{color:var(--red)}}.warning{{color:var(--yellow)}}.info{{color:var(--cyan)}}footer{{color:var(--muted);padding-top:20px}}
</style></head><body><header><div class="brand">UTILITY HUB · PROJECT AUDIT</div><h1>Revisão estática do projeto</h1><div class="path">{esc(report.root)}</div></header>
<main><div class="metrics">{cards}</div><section><h2>Achados · {summary['finding_count']:,}</h2><div class="scroll"><table><thead><tr><th>Nível</th><th>Código</th><th>Local</th><th>Descrição</th></tr></thead><tbody>{''.join(rows)}</tbody></table></div></section>
<section><h2>Arquivos e métricas</h2><div class="scroll"><table><thead><tr><th>Caminho</th><th>Linguagem</th><th>Bytes</th><th>Linhas</th><th>Código</th><th>Funções</th><th>Complexidade máx.</th></tr></thead><tbody>{''.join(file_rows)}</tbody></table></div></section>
<footer>Leitura estática do Utility Hub · nenhum código do projeto foi executado · {esc(report.created_at)}</footer></main></body></html>"""

# ===== GRAFO INTEGRADO: dependências e impacto de alterações =====
"""Local dependency graph and change-impact analysis for indexed source trees."""

import dataclasses
import hashlib
import json
import os
from collections import defaultdict, deque
from pathlib import Path
from typing import Any, Iterable


GRAPH_SCHEMA = "utilityhub.dependency-graph.v1"
DEFAULT_GRAPH_LIMIT = 100_000


@dataclasses.dataclass(frozen=True)
class GraphNode:
    path: str
    language: str
    lines: int
    symbols: int
    sha256: str

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass(frozen=True)
class GraphEdge:
    source: str
    target: str
    reference: str
    line: int

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass
class DependencyGraph:
    root: str
    created_at: str
    nodes: dict[str, GraphNode]
    edges: list[GraphEdge]
    unresolved_count: int = 0
    warnings: list[str] = dataclasses.field(default_factory=list)

    def adjacency(self) -> dict[str, set[str]]:
        result = {path: set() for path in self.nodes}
        for edge in self.edges:
            result.setdefault(edge.source, set()).add(edge.target)
        return result

    def reverse_adjacency(self) -> dict[str, set[str]]:
        result = {path: set() for path in self.nodes}
        for edge in self.edges:
            result.setdefault(edge.target, set()).add(edge.source)
        return result

    def summary(self) -> dict[str, Any]:
        outgoing = defaultdict(int)
        incoming = defaultdict(int)
        for edge in self.edges:
            outgoing[edge.source] += 1
            incoming[edge.target] += 1
        components = self.strongly_connected_components()
        cycles = [items for items in components if len(items) > 1]
        self_loops = sum(1 for edge in self.edges if edge.source == edge.target)
        return {
            "node_count": len(self.nodes), "edge_count": len(self.edges),
            "unresolved_reference_count": self.unresolved_count,
            "source_only_count": sum(not incoming[path] for path in self.nodes),
            "leaf_count": sum(not outgoing[path] for path in self.nodes),
            "maximum_fan_in": max(incoming.values(), default=0),
            "maximum_fan_out": max(outgoing.values(), default=0),
            "cycle_group_count": len(cycles), "self_loop_count": self_loops,
            "largest_cycle_size": max((len(items) for items in cycles), default=0),
        }

    def impact(self, path: str, *, direction: str = "dependents", max_depth: int = 0) -> list[dict[str, Any]]:
        normalized = path.replace("\\", "/")
        if normalized not in self.nodes:
            raise KeyError(f"Arquivo ausente no grafo: {normalized}")
        if direction not in {"dependencies", "dependents"}:
            raise ValueError("direction deve ser 'dependencies' ou 'dependents'.")
        adjacency = self.adjacency() if direction == "dependencies" else self.reverse_adjacency()
        queue = deque([(normalized, 0)])
        visited = {normalized}
        records = []
        while queue:
            current, depth = queue.popleft()
            if current != normalized:
                node = self.nodes[current]
                records.append({**node.to_dict(), "depth": depth, "relation": direction})
            if max_depth and depth >= max_depth:
                continue
            for candidate in sorted(adjacency.get(current, ())):
                if candidate not in visited:
                    visited.add(candidate)
                    queue.append((candidate, depth + 1))
        return records

    def shortest_path(self, start: str, end: str) -> list[str]:
        start = start.replace("\\", "/")
        end = end.replace("\\", "/")
        if start not in self.nodes or end not in self.nodes:
            return []
        queue = deque([start])
        parent: dict[str, str | None] = {start: None}
        adjacency = self.adjacency()
        while queue:
            current = queue.popleft()
            if current == end:
                path = []
                while current is not None:
                    path.append(current)
                    current = parent[current]
                return list(reversed(path))
            for candidate in sorted(adjacency.get(current, ())):
                if candidate not in parent:
                    parent[candidate] = current
                    queue.append(candidate)
        return []

    def strongly_connected_components(self) -> list[list[str]]:
        adjacency = self.adjacency()
        reverse = self.reverse_adjacency()
        visited: set[str] = set()
        order: list[str] = []
        for root in sorted(self.nodes):
            if root in visited:
                continue
            visited.add(root)
            stack = [(root, iter(sorted(adjacency.get(root, ()))))]
            while stack:
                node, children = stack[-1]
                try:
                    child = next(children)
                except StopIteration:
                    order.append(node)
                    stack.pop()
                    continue
                if child not in visited:
                    visited.add(child)
                    stack.append((child, iter(sorted(adjacency.get(child, ())))))
        visited.clear()
        components = []
        for root in reversed(order):
            if root in visited:
                continue
            component = []
            stack = [root]
            visited.add(root)
            while stack:
                node = stack.pop()
                component.append(node)
                for child in sorted(reverse.get(node, ()), reverse=True):
                    if child not in visited:
                        visited.add(child)
                        stack.append(child)
            components.append(sorted(component))
        return components

    def to_dict(self, *, max_nodes: int = DEFAULT_GRAPH_LIMIT) -> dict[str, Any]:
        ordered_nodes = sorted(self.nodes.values(), key=lambda item: item.path.casefold())
        truncated = len(ordered_nodes) > max_nodes
        included = {item.path for item in ordered_nodes[:max_nodes]}
        edges = [edge.to_dict() for edge in self.edges if edge.source in included and edge.target in included]
        return {
            "schema": GRAPH_SCHEMA, "root": self.root, "created_at": self.created_at,
            "summary": self.summary(),
            "nodes": [item.to_dict() for item in ordered_nodes[:max_nodes]],
            "edges": edges, "warnings": list(self.warnings), "truncated": truncated,
        }

    def to_mermaid(self, *, max_nodes: int = 500) -> str:
        nodes = sorted(self.nodes.values(), key=lambda item: item.path.casefold())
        included = {item.path for item in nodes[:max_nodes]}
        ids = {path: "n_" + hashlib.sha1(path.encode("utf-8", errors="replace")).hexdigest()[:12]
               for path in included}
        lines = ["flowchart LR"]
        for path in sorted(included, key=str.casefold):
            label = path.replace("\"", "'").replace("<", "&lt;").replace(">", "&gt;")
            lines.append(f'  {ids[path]}["{label}"]')
        for edge in self.edges:
            if edge.source in included and edge.target in included:
                lines.append(f"  {ids[edge.source]} --> {ids[edge.target]}")
        if len(nodes) > max_nodes:
            lines.append(f"  %% Exibição limitada a {max_nodes} de {len(nodes)} arquivos")
        return "\n".join(lines) + "\n"

    def to_dot(self, *, max_nodes: int = 5000) -> str:
        nodes = sorted(self.nodes.values(), key=lambda item: item.path.casefold())
        included = {item.path for item in nodes[:max_nodes]}
        ids = {path: "n_" + hashlib.sha1(path.encode("utf-8", errors="replace")).hexdigest()[:16]
               for path in included}
        lines = ["digraph UtilityHubProject {", "  rankdir=LR;", "  node [shape=box, style=rounded];"]
        for path in sorted(included, key=str.casefold):
            label = path.replace("\\", "/").replace('"', '\\"')
            language = self.nodes[path].language.replace('"', '\\"')
            lines.append(f'  {ids[path]} [label="{label}\\n{language}"];')
        lines.extend(f"  {ids[edge.source]} -> {ids[edge.target]};"
                     for edge in self.edges if edge.source in included and edge.target in included)
        if len(nodes) > max_nodes:
            lines.append(f"  // output limit: first {max_nodes} of {len(nodes)} nodes")
        lines.append("}")
        return "\n".join(lines) + "\n"

    def to_markdown(self) -> str:
        summary = self.summary()
        lines = ["# Mapa de dependências", "", f"- Pasta: `{self.root}`",
                 f"- Arquivos: {summary['node_count']:,}", f"- Relações locais: {summary['edge_count']:,}",
                 f"- Referências não resolvidas: {summary['unresolved_reference_count']:,}",
                 f"- Grupos com dependência circular: {summary['cycle_group_count']:,}", "", "## Arquivos", "",
                 "| Arquivo | Linguagem | Linhas | Símbolos | Usa | Usado por |",
                 "|---|---|---:|---:|---:|---:|"]
        adjacency = self.adjacency()
        reverse = self.reverse_adjacency()
        for path in sorted(self.nodes, key=str.casefold):
            node = self.nodes[path]
            lines.append(f"| `{path}` | {node.language} | {node.lines:,} | {node.symbols:,} | "
                         f"{len(adjacency.get(path, ())):,} | {len(reverse.get(path, ())):,} |")
        lines.extend(["", "## Ciclos", ""])
        cycles = [item for item in self.strongly_connected_components() if len(item) > 1]
        if cycles:
            for component in cycles:
                lines.append("- " + " → ".join(f"`{path}`" for path in component))
        else:
            lines.append("Nenhum ciclo com mais de um arquivo foi encontrado.")
        return "\n".join(lines) + "\n"


def build_dependency_graph(index, *, max_edges: int = DEFAULT_GRAPH_LIMIT) -> DependencyGraph:
    nodes = {
        item.path: GraphNode(item.path, item.language, item.lines, len(item.symbols), item.sha256)
        for item in index.files
    }
    edges = []
    seen = set()
    unresolved = 0
    warnings = []
    for file_record in index.files:
        for reference in file_record.references:
            if reference.resolved_path in nodes:
                edge = (file_record.path, reference.resolved_path, reference.name, reference.line)
                identity = edge[:3]
                if identity not in seen:
                    seen.add(identity)
                    edges.append(GraphEdge(*edge))
                    if len(edges) >= max_edges:
                        warnings.append(f"Limite de {max_edges:,} relações locais atingido.")
                        break
            elif reference.name:
                unresolved += 1
        if len(edges) >= max_edges:
            break
    return DependencyGraph(
        root=index.root, created_at=getattr(index, "created_at", ""),
        nodes=nodes, edges=edges, unresolved_count=unresolved, warnings=warnings,
    )


def export_dependency_graph(graph: DependencyGraph, destination: str | os.PathLike[str],
                            formats: Iterable[str] = ("json", "md", "dot", "mmd")) -> list[Path]:
    output = Path(destination).expanduser().resolve()
    output.mkdir(parents=True, exist_ok=True)
    written = []
    renderers = {
        "json": ("dependency-graph.json", lambda: json.dumps(graph.to_dict(), ensure_ascii=False, indent=2)),
        "md": ("dependency-graph.md", graph.to_markdown),
        "markdown": ("dependency-graph.md", graph.to_markdown),
        "dot": ("dependency-graph.dot", graph.to_dot),
        "mmd": ("dependency-graph.mmd", graph.to_mermaid),
        "mermaid": ("dependency-graph.mmd", graph.to_mermaid),
    }
    seen = set()
    for value in formats:
        suffix = str(value).lower().lstrip(".")
        if suffix not in renderers:
            raise ValueError(f"Formato de grafo não suportado: {value}")
        name, render = renderers[suffix]
        path = output / name
        if path in seen:
            continue
        seen.add(path)
        temporary = path.with_name(path.name + ".tmp")
        temporary.write_text(render(), encoding="utf-8", newline="")
        temporary.replace(path)
        written.append(path)
    return written


# ===== VERIFICADOR INTEGRADO: integridade da extração =====
"""Integrity and readability checks for files listed in an extraction manifest."""

import ast
import dataclasses
import datetime as _dt
import hashlib
import json
import os
from pathlib import Path
from typing import Any, Callable, Optional


VERIFICATION_SCHEMA = "utilityhub.extraction-verification.v1"
MAX_SYNTAX_CHECK_BYTES = 8 * 1024 * 1024
VERIFY_CHUNK_BYTES = 1024 * 1024


@dataclasses.dataclass(frozen=True)
class VerificationFinding:
    severity: str
    code: str
    message: str
    path: str = ""
    expected: str = ""
    observed: str = ""

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass
class VerificationReport:
    output_directory: str
    created_at: str
    source_count: int
    artifact_count: int
    failure_count: int
    verified_count: int
    missing_count: int
    size_mismatch_count: int
    syntax_error_count: int
    findings: list[VerificationFinding]
    warnings: list[str]

    def summary(self) -> dict[str, int]:
        return {
            "source_count": self.source_count,
            "artifact_count": self.artifact_count,
            "failure_count": self.failure_count,
            "verified_count": self.verified_count,
            "missing_count": self.missing_count,
            "size_mismatch_count": self.size_mismatch_count,
            "syntax_error_count": self.syntax_error_count,
            "finding_count": len(self.findings),
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": VERIFICATION_SCHEMA,
            "output_directory": self.output_directory,
            "created_at": self.created_at,
            "summary": self.summary(),
            "findings": [item.to_dict() for item in self.findings],
            "warnings": list(self.warnings),
        }

    def to_markdown(self) -> str:
        summary = self.summary()
        lines = [
            "# Verificação da extração", "", f"- Pasta: `{self.output_directory}`",
            f"- Fontes listadas: {self.source_count:,}", f"- Artefatos: {self.artifact_count:,}",
            f"- Arquivos conferidos: {self.verified_count:,}", f"- Arquivos ausentes: {self.missing_count:,}",
            f"- Tamanhos divergentes: {self.size_mismatch_count:,}",
            f"- Erros de sintaxe Python: {self.syntax_error_count:,}",
            f"- Limitações/falhas do manifesto: {self.failure_count:,}", "", "## Achados", "",
            "| Nível | Código | Arquivo | Descrição |", "|---|---|---|---|",
        ]
        if not self.findings:
            lines.append("| info | — | — | Todos os itens listados passaram pelas verificações executadas. |")
        else:
            for item in self.findings:
                message = item.message.replace("|", "\\|").replace("\n", " ")
                lines.append(f"| {item.severity} | `{item.code}` | `{item.path or '—'}` | {message} |")
        if self.warnings:
            lines.extend(["", "## Observações", ""])
            lines.extend(f"- {item}" for item in self.warnings)
        return "\n".join(lines) + "\n"


class ExtractionVerifier:
    """Check manifest paths, file presence, sizes, and source syntax without running outputs."""

    def verify(self, result: dict[str, Any], *, hash_files: bool = False,
               progress: Optional[Callable[[dict[str, Any]], None]] = None) -> VerificationReport:
        root = Path(result.get("destination", "")).expanduser().resolve()
        manifest = result.get("manifest") or {}
        if not root.is_dir():
            raise NotADirectoryError(f"Pasta de saída não encontrada: {root}")
        source_rows = list(manifest.get("files", []))
        artifact_rows = list(manifest.get("artifacts", []))
        failures = list(manifest.get("failures", []))
        findings: list[VerificationFinding] = []
        warnings: list[str] = []
        verified = missing = mismatched = syntax_errors = 0
        entries = [(item, False) for item in source_rows] + [(item, True) for item in artifact_rows]
        seen: set[str] = set()
        for ordinal, (entry, binary_artifact) in enumerate(entries, start=1):
            relative = str(entry.get("file", ""))
            path = Path(relative)
            normalized = relative.replace("\\", "/")
            if not relative or path.is_absolute() or any(part == ".." for part in normalized.split("/")):
                findings.append(VerificationFinding("error", "PATH001", "Caminho inseguro no manifesto.", relative))
                missing += 1
                continue
            identity = normalized.casefold()
            if identity in seen:
                findings.append(VerificationFinding("warning", "PATH002", "O manifesto lista o mesmo caminho mais de uma vez.", relative))
            seen.add(identity)
            candidate = root.joinpath(*normalized.split("/"))
            try:
                resolved = candidate.resolve(strict=False)
                if not resolved.is_relative_to(root):
                    raise ValueError("O caminho resolvido sai da pasta de extração.")
            except (OSError, ValueError, RuntimeError) as exc:
                findings.append(VerificationFinding("error", "PATH003", str(exc), relative))
                missing += 1
                continue
            if not candidate.is_file():
                findings.append(VerificationFinding("error", "FILE001", "Arquivo listado não existe.", relative))
                missing += 1
                continue
            try:
                actual_size = candidate.stat().st_size
            except OSError as exc:
                findings.append(VerificationFinding("error", "FILE002", f"Não foi possível ler o tamanho: {exc}", relative))
                missing += 1
                continue
            verified += 1
            expected_value = entry.get("bytes")
            if expected_value is not None:
                try:
                    expected_size = int(expected_value)
                except (TypeError, ValueError, OverflowError):
                    expected_size = -1
                if expected_size >= 0 and actual_size != expected_size:
                    mismatched += 1
                    findings.append(VerificationFinding(
                        "error", "SIZE001", "Tamanho gravado difere do valor do manifesto.", relative,
                        str(expected_size), str(actual_size),
                    ))
            if hash_files:
                digest = hashlib.sha256()
                try:
                    with candidate.open("rb") as handle:
                        while True:
                            chunk = handle.read(VERIFY_CHUNK_BYTES)
                            if not chunk:
                                break
                            digest.update(chunk)
                    findings.append(VerificationFinding(
                        "info", "HASH001", f"SHA-256: {digest.hexdigest()}", relative,
                    ))
                except OSError as exc:
                    findings.append(VerificationFinding("warning", "HASH002", f"Hash indisponível: {exc}", relative))
            suffix = candidate.suffix.lower()
            if not binary_artifact and suffix in {".py", ".pyw", ".pyi"} and actual_size <= MAX_SYNTAX_CHECK_BYTES:
                try:
                    source = candidate.read_text(encoding="utf-8-sig")
                    ast.parse(source, filename=relative, type_comments=True)
                except (OSError, UnicodeDecodeError, SyntaxError, ValueError, MemoryError, RecursionError) as exc:
                    syntax_errors += 1
                    line = getattr(exc, "lineno", 0) or 0
                    detail = f" (linha {line})" if line else ""
                    findings.append(VerificationFinding(
                        "warning", "PY001", f"O Python não conseguiu validar a sintaxe: {exc}{detail}", relative,
                    ))
            if progress:
                progress({"completed": ordinal, "total": len(entries), "path": relative,
                          "verified": verified, "missing": missing, "size_mismatches": mismatched})

        declared_sources = int(manifest.get("source_count", len(source_rows)) or 0)
        declared_artifacts = int(manifest.get("artifact_count", len(artifact_rows)) or 0)
        declared_failures = int(manifest.get("failed_count", len(failures)) or 0)
        if declared_sources != len(source_rows):
            findings.append(VerificationFinding(
                "warning", "MAN001", "Contagem de fontes do manifesto diverge da lista de arquivos.",
                expected=str(declared_sources), observed=str(len(source_rows)),
            ))
        if declared_artifacts != len(artifact_rows):
            findings.append(VerificationFinding(
                "warning", "MAN002", "Contagem de artefatos do manifesto diverge da lista de arquivos.",
                expected=str(declared_artifacts), observed=str(len(artifact_rows)),
            ))
        if declared_failures != len(failures):
            findings.append(VerificationFinding(
                "warning", "MAN003", "Contagem de limitações do manifesto diverge da lista de falhas.",
                expected=str(declared_failures), observed=str(len(failures)),
            ))
        for failure in failures[:10_000]:
            findings.append(VerificationFinding(
                "info", "EXT001", str(failure.get("reason", "Item não recuperado.")),
                str(failure.get("file", "")),
            ))
        if len(failures) > 10_000:
            warnings.append(f"{len(failures) - 10_000:,} limitações adicionais omitidas do relatório visual.")
        return VerificationReport(
            output_directory=str(root),
            created_at=_dt.datetime.now().astimezone().isoformat(timespec="seconds"),
            source_count=len(source_rows), artifact_count=len(artifact_rows),
            failure_count=len(failures), verified_count=verified, missing_count=missing,
            size_mismatch_count=mismatched, syntax_error_count=syntax_errors,
            findings=findings, warnings=warnings,
        )


def export_verification_report(report: VerificationReport, destination: str | os.PathLike[str]) -> list[Path]:
    output = Path(destination).expanduser().resolve()
    output.mkdir(parents=True, exist_ok=True)
    payloads = {
        "extraction-verification.json": json.dumps(report.to_dict(), ensure_ascii=False, indent=2),
        "extraction-verification.md": report.to_markdown(),
    }
    written = []
    for name, text in payloads.items():
        path = output / name
        temporary = path.with_name(path.name + ".tmp")
        temporary.write_text(text, encoding="utf-8", newline="")
        temporary.replace(path)
        written.append(path)
    return written

@dataclasses.dataclass(frozen=True)
class EngineCheck:
    key: str
    name: str
    status: str
    path: str = ""
    version: str = ""
    capabilities: str = ""
    setup: str = ""
    output: str = ""

    def to_dict(self) -> dict[str, str]:
        return dataclasses.asdict(self)


class EngineDiagnostics:
    """Inventory local analysis engines and optionally run short version probes."""

    CATALOG = {
        "pyinstaller": {
            "name": "PyInstaller extractor",
            "capabilities": "PyInstaller archives, embedded Python modules and bytecode",
            "setup": "pip install pyinstxtractor-ng",
        },
        "pyc_decompiler": {
            "name": "Python bytecode decompiler",
            "capabilities": "Reconstructed Python text from supported .pyc versions",
            "setup": "Configure pycdc, decompyle3 or uncompyle6",
        },
        "ilspy": {
            "name": "ILSpy command line",
            "capabilities": ".NET / C# reconstruction from managed assemblies",
            "setup": "dotnet tool install --global ilspycmd",
        },
        "jadx": {
            "name": "JADX",
            "capabilities": "Java / Android bytecode in APK, AAB, DEX and JAR files",
            "setup": "Install JADX and a compatible Java runtime",
        },
        "java": {
            "name": "Java runtime",
            "capabilities": "Runtime dependency used by JADX distributions that need Java",
            "setup": "Install a Java runtime and configure java.exe when needed",
        },
        "innoextract": {
            "name": "innoextract",
            "capabilities": "Files from Inno Setup installers",
            "setup": "Install innoextract and select its executable",
        },
        "sevenzip": {
            "name": "7-Zip",
            "capabilities": "Common archives, installer containers, SFX and package payloads",
            "setup": "Install 7-Zip and select 7z.exe or 7zz.exe",
        },
        "upx": {
            "name": "UPX",
            "capabilities": "UPX packed executables before the next analysis engine runs",
            "setup": "Install UPX and select upx.exe",
        },
        "ida": {
            "name": "IDA Pro / Hex-Rays",
            "capabilities": "Native function pseudocode where the installed license enables Hex-Rays",
            "setup": "Configure idat.exe or idat64.exe and the licensed Hex-Rays plugin",
        },
        "ghidra": {
            "name": "Ghidra headless",
            "capabilities": "Native function analysis and reconstructed C pseudocode",
            "setup": "Configure Ghidra support/analyzeHeadless.bat",
        },
    }
    PROBE_ARGUMENTS = {
        "ilspy": ("--version",), "jadx": ("--version",),
        "innoextract": ("--version",), "sevenzip": ("-h",),
        "upx": ("--version",), "ida": ("-h",), "ghidra": ("-version",),
    }

    @classmethod
    def _inspect_one(cls, key: str, configured: dict[str, str], probe_versions: bool) -> EngineCheck:
        details = cls.CATALOG[key]
        path = configured.get(key) or SourceFinder._resolve_tool(key, configured)
        if not path:
            return EngineCheck(key, details["name"], "ausente", capabilities=details["capabilities"],
                               setup=details["setup"])
        if path.startswith("module:"):
            module_name = path.split(":", 1)[1]
            try:
                spec = importlib.util.find_spec(module_name)
            except (ImportError, ValueError, AttributeError):
                spec = None
            if spec is None:
                return EngineCheck(key, details["name"], "módulo não localizado", path=path,
                                   capabilities=details["capabilities"], setup=details["setup"])
            return EngineCheck(key, details["name"], "módulo disponível", path=path,
                               version="Python module", capabilities=details["capabilities"],
                               setup=details["setup"])
        candidate = Path(path).expanduser()
        if not candidate.is_file():
            return EngineCheck(key, details["name"], "caminho inválido", path=path,
                               capabilities=details["capabilities"], setup=details["setup"])
        version = "arquivo localizado; versão não consultada"
        output = ""
        status = "localizado"
        arguments = cls.PROBE_ARGUMENTS.get(key)
        if probe_versions and arguments:
            try:
                command = SourceFinder._tool_command(str(candidate.resolve()), list(arguments))
                completed = subprocess.run(
                    command, capture_output=True, text=True, encoding="utf-8", errors="replace",
                    timeout=12, check=False,
                )
                output = "\n".join(part.strip() for part in (completed.stdout, completed.stderr) if part.strip())
                output = output[:5000]
                first_line = next((line.strip() for line in output.splitlines() if line.strip()), "")
                if first_line:
                    version = first_line[:240]
                else:
                    version = f"sem resposta (código {completed.returncode})"
                status = "respondeu" if completed.returncode == 0 else f"código {completed.returncode}"
            except subprocess.TimeoutExpired:
                status = "tempo limite"
                version = "não respondeu em 12 segundos"
            except (OSError, ValueError) as exc:
                status = "falha ao iniciar"
                version = str(exc)[:240]
        return EngineCheck(key, details["name"], status, str(candidate.resolve()), version,
                           details["capabilities"], details["setup"], output)

    @classmethod
    def collect(cls, configured: Optional[dict[str, str]] = None, *, probe_versions: bool = False,
                progress: Optional[Callable[[EngineCheck], None]] = None) -> list[EngineCheck]:
        configured = configured or {}
        keys = tuple(cls.CATALOG)
        if not probe_versions:
            return [cls._inspect_one(key, configured, False) for key in keys]
        results: dict[str, EngineCheck] = {}
        with concurrent.futures.ThreadPoolExecutor(max_workers=4, thread_name_prefix="engine-check") as executor:
            futures = {executor.submit(cls._inspect_one, key, configured, True): key for key in keys}
            for future in concurrent.futures.as_completed(futures):
                key = futures[future]
                try:
                    result = future.result()
                except Exception as exc:
                    info = cls.CATALOG[key]
                    result = EngineCheck(key, info["name"], "falha no diagnóstico", version=str(exc)[:240],
                                         capabilities=info["capabilities"], setup=info["setup"])
                results[key] = result
                if progress:
                    progress(result)
        return [results[key] for key in keys]

    @classmethod
    def feature_matrix(cls, records: list[EngineCheck]) -> list[dict[str, str]]:
        usable_states = {"localizado", "respondeu", "módulo disponível"}
        available = {item.key for item in records if item.status in usable_states}
        definitions = (
            ("Arquivos e pastas Python", "sempre disponível", "fontes locais e pacotes suportados"),
            ("EXE PyInstaller", "pyinstaller + pyc_decompiler", "extrai contêineres e tenta reconstruir .pyc"),
            (".NET / C#", "ilspy", "reconstrói C# a partir de assemblies gerenciadas"),
            ("Java / Android", "jadx", "reconstrói Java de DEX, APK, AAB e JAR"),
            ("Instaladores Inno Setup", "innoextract", "extrai o payload do instalador"),
            ("Arquivos e SFX", "sevenzip", "abre os formatos reconhecidos pela instalação do 7-Zip"),
            ("EXE compactado UPX", "upx", "descompacta cópia temporária e reanalisa"),
            ("Nativo C / C++", "ida ou ghidra", "exporta pseudocódigo reconstruído"),
        )
        matrix = []
        for feature, required, description in definitions:
            keys = required.split(" + ") if required not in {"sempre disponível", "ida ou ghidra"} else []
            ready = required == "sempre disponível" or (all(key in available for key in keys))
            if required == "ida ou ghidra":
                ready = bool({"ida", "ghidra"} & available)
            matrix.append({"feature": feature, "ready": "sim" if ready else "não",
                           "engines": required, "description": description})
        return matrix

    @classmethod
    def export_report(cls, records: list[EngineCheck], destination: str | os.PathLike[str]) -> list[Path]:
        output = Path(destination).expanduser().resolve()
        output.mkdir(parents=True, exist_ok=True)
        timestamp = _dt.datetime.now().astimezone().isoformat(timespec="seconds")
        payload = {
            "schema": "utilityhub.engine-diagnostics.v1",
            "created_at": timestamp,
            "engines": [item.to_dict() for item in records],
            "capabilities": cls.feature_matrix(records),
        }
        markdown = ["# Diagnóstico dos motores do Utility Hub", "", f"- Gerado: {timestamp}", "",
                    "## Motores", "", "| Motor | Estado | Versão/saída | Caminho |", "|---|---|---|---|"]
        for item in records:
            location = item.path or item.setup
            version = (item.version or "").replace("|", "\\|").replace("\n", " ")
            markdown.append(f"| {item.name} | {item.status} | {version} | `{location}` |")
        markdown.extend(["", "## Recursos", "", "| Recurso | Disponível | Motores | Descrição |", "|---|---|---|---|"])
        for item in cls.feature_matrix(records):
            markdown.append(f"| {item['feature']} | {item['ready']} | {item['engines']} | {item['description']} |")
        payloads = {
            "engine-diagnostics.json": json.dumps(payload, ensure_ascii=False, indent=2),
            "engine-diagnostics.md": "\n".join(markdown) + "\n",
        }
        written = []
        for name, content in payloads.items():
            path = output / name
            temporary = path.with_name(path.name + ".tmp")
            temporary.write_text(content, encoding="utf-8", newline="")
            temporary.replace(path)
            written.append(path)
        return written


class App(ctk.CTk):
    def __init__(self):
        super().__init__()
        global MOTION_ENABLED
        self._studio_preferences = StudioPreferences.load()
        self._theme_name = self._studio_preferences["theme"]
        PALETTE.update(STUDIO_THEMES[self._theme_name])
        TAG_COLORS.update(CODE_THEME_COLORS[self._theme_name])
        MOTION_ENABLED = self._studio_preferences["motion"]
        self._compact_sources = self._studio_preferences["compact_sources"]
        ctk.set_widget_scaling(self._studio_preferences["scale"])
        ctk.set_appearance_mode("light" if self._theme_name == "Paper" else "dark")
        ctk.set_default_color_theme("dark-blue")
        self.title("Utility Hub | Source Studio")
        self.geometry("1480x920")
        self.minsize(1180, 760)
        self.configure(fg_color=PALETTE["bg"])
        self.protocol("WM_DELETE_WINDOW", self._shutdown)

        self._proc_list: list[dict] = []
        self._source_entries: list[dict] = []
        self._current_source: Optional[str] = None
        self._current_path: Optional[str] = None
        self._search_matches: list[int] = []
        self._search_index = 0
        self._open_tabs: dict[str, dict[str, Any]] = {}
        self._active_tab: Optional[str] = None
        self._tab_offset = 0
        self._busy = False
        self._source_page = 0
        self._sources_per_page = 140 if self._compact_sources else 180
        self._tool_paths = self._load_tool_paths()
        try:
            self._history = HistoryStore()
            self._history_error = None
        except (OSError, RuntimeError, sqlite3.Error) as exc:
            self._history = None
            self._history_error = str(exc)
        self._analysis_window = None
        self._history_window = None
        self._project_index_window = None
        self._project_index = None
        self._project_indexer = None
        self._project_indexing = False
        self._last_output_directory = None
        self._last_extraction = None
        self._verification_running = False
        self._quality_auditing = False
        self._quality_report = None
        self._dependency_graph = None
        self._build_ui()
        self._register_shortcuts()
        self._show_welcome()
        self.after_idle(self._refresh_proc_list)

    def report_callback_exception(self, exc, val, tb):
        details = "".join(traceback.format_exception(exc, val, tb))
        try:
            sys.stderr.write(details + "\n")
        except OSError:
            pass
        try:
            messagebox.showerror(
                "Erro inesperado",
                f"Ocorreu um erro na interface:\n{val}\n\nVocê pode continuar usando o programa ou reiniciar se necessário.",
                parent=self,
            )
        except tk.TclError:
            pass

    def _shutdown(self):
        if self._project_indexer is not None:
            self._project_indexer.cancel()
        for cache in (_PROJECT_INDEX_CACHE, _INSPECTION_CACHE):
            if cache is None:
                continue
            try:
                cache.close()
            except (OSError, sqlite3.Error, RuntimeError):
                pass
        self.destroy()

    def _build_ui(self) -> None:
        self.grid_columnconfigure(0, minsize=224, weight=0)
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(2, weight=1)

        sidebar = ctk.CTkFrame(self, width=224, fg_color=PALETTE["panel"], corner_radius=0)
        sidebar.grid(row=0, column=0, rowspan=4, sticky="nsew")
        sidebar.grid_propagate(False)

        brand = ctk.CTkFrame(sidebar, fg_color="transparent")
        brand.pack(fill="x", padx=17, pady=(21, 23))
        mark = ctk.CTkLabel(
            brand, text="UH", width=42, height=42, corner_radius=14,
            fg_color=PALETTE["accent"], text_color="#FFFFFF",
            font=ctk.CTkFont(size=13, weight="bold"),
        )
        mark.pack(side="left")
        titlebox = ctk.CTkFrame(brand, fg_color="transparent")
        titlebox.pack(side="left", padx=10)
        ctk.CTkLabel(titlebox, text="Utility Hub", text_color=PALETTE["text"],
                     font=ctk.CTkFont(size=15, weight="bold")).pack(anchor="w")
        ctk.CTkLabel(titlebox, text="SOURCE STUDIO", text_color=PALETTE["text_muted"],
                     font=ctk.CTkFont(size=8, weight="bold")).pack(anchor="w", pady=(2, 0))

        self._button(sidebar, "+  Nova extração", self._choose_file,
                     accent=True, width=190, height=39).pack(fill="x", padx=15, pady=(0, 19))

        def section(title: str):
            ctk.CTkLabel(sidebar, text=title, text_color=PALETTE["text_muted"],
                         font=ctk.CTkFont(size=9, weight="bold"), anchor="w").pack(
                             fill="x", padx=19, pady=(8, 4))

        def nav(label: str, command):
            self._button(sidebar, label, command, width=190, height=34).pack(
                fill="x", padx=15, pady=3)

        section("ARQUIVOS")
        nav("Abrir arquivo ou executável", self._choose_file)
        nav("Explorar pasta do projeto", self._choose_folder)
        nav("Extrair vários arquivos", self._choose_batch_files)
        nav("Inspecionar binário", self._inspect_file)
        nav("Análise universal", self._universal_analyze_file)
        nav("Verificar extração", self._verify_last_extraction)

        section("FERRAMENTAS")
        nav("Motores de extração", self._configure_tools)
        nav("Diagnóstico", self._show_engine_diagnostics)
        nav("Ações rápidas  ·  Ctrl+K", self._show_command_palette)

        utility = ctk.CTkFrame(sidebar, fg_color="transparent")
        utility.pack(side="bottom", fill="x", padx=15, pady=(10, 17))
        ctk.CTkFrame(utility, fg_color=PALETTE["border"], height=1).pack(fill="x", pady=(0, 12))
        nav_buttons = ctk.CTkFrame(utility, fg_color="transparent")
        nav_buttons.pack(fill="x")
        self._button(nav_buttons, "Histórico", self._show_history, width=88, height=32).pack(side="left", padx=(0, 5))
        self._button(nav_buttons, "Aparência", self._configure_appearance, width=88, height=32).pack(side="left", padx=5)
        ctk.CTkLabel(
            utility, text="ANÁLISE LOCAL  ·  FONTES SALVAS NA PASTA ESCOLHIDA",
            text_color=PALETTE["text_muted"], justify="left", wraplength=185,
            font=ctk.CTkFont(size=8, weight="bold"),
        ).pack(anchor="w", pady=(11, 0))

        topbar = ctk.CTkFrame(self, fg_color=PALETTE["panel"], corner_radius=0, height=66)
        topbar.grid(row=0, column=1, sticky="ew")
        topbar.grid_propagate(False)
        heading = ctk.CTkFrame(topbar, fg_color="transparent")
        heading.pack(side="left", padx=24, fill="y")
        ctk.CTkLabel(heading, text="Workspace", text_color=PALETTE["text"],
                     font=ctk.CTkFont(size=16, weight="bold")).pack(anchor="w", pady=(12, 0))
        ctk.CTkLabel(heading, text="EXTRAÇÃO  /  INSPEÇÃO  /  CÓDIGO",
                     text_color=PALETTE["text_muted"], font=ctk.CTkFont(size=8, weight="bold")).pack(anchor="w")
        self._status_dot = ctk.CTkLabel(topbar, text="●", text_color=PALETTE["green"], font=ctk.CTkFont(size=12))
        self._status_dot.pack(side="right", padx=(10, 20))
        self._status_lbl = ctk.CTkLabel(topbar, text="Pronto para começar", text_color=PALETTE["text_dim"],
                                        font=ctk.CTkFont(size=10))
        self._status_lbl.pack(side="right")
        self._open_output_btn = self._button(
            topbar, "Abrir resultado", self._open_last_output_folder, width=112, height=30)
        self._open_output_btn.configure(state="disabled")
        self._open_output_btn.pack(side="right", padx=(15, 0))
        self._universal_btn = self._button(
            topbar, "Relatório universal", self._open_universal_report, width=138, height=30)
        self._universal_btn.configure(state="disabled")
        self._universal_btn.pack(side="right", padx=(8, 0))

        hero = ctk.CTkFrame(
            self, fg_color=PALETTE["panel_soft"], corner_radius=16,
            border_width=1, border_color=PALETTE["border"], height=142,
        )
        hero.grid(row=1, column=1, sticky="ew", padx=18, pady=(12, 0))
        hero.grid_propagate(False)
        hero.grid_columnconfigure(0, weight=1)
        hero.grid_rowconfigure(0, weight=1)
        intro = ctk.CTkFrame(hero, fg_color="transparent")
        intro.grid(row=0, column=0, sticky="w", padx=22, pady=(14, 10))
        ctk.CTkLabel(intro, text="CODE RECOVERY WORKSPACE", text_color=PALETTE["cyan"],
                     font=ctk.CTkFont(size=8, weight="bold")).pack(anchor="w", pady=(0, 5))
        ctk.CTkLabel(intro, text="Da aplicação ao código recuperável.", text_color=PALETTE["text"],
                     font=ctk.CTkFont(size=21, weight="bold")).pack(anchor="w")
        ctk.CTkLabel(
            intro,
            text="Recupere fontes e o projeto provável de qualquer executável: Python, .NET, Java, nativo e engines.",
            text_color=PALETTE["text_dim"], font=ctk.CTkFont(size=10),
        ).pack(anchor="w", pady=(4, 0))
        actions = ctk.CTkFrame(hero, fg_color="transparent")
        actions.grid(row=0, column=1, sticky="e", padx=19, pady=20)
        self._button(actions, "Abrir executável", self._choose_file, accent=True, width=145, height=36).pack(
            side="left", padx=4)
        self._button(actions, "Pasta", self._choose_folder, width=80, height=36).pack(side="left", padx=4)
        self._button(actions, "Lote", self._choose_batch_files, width=75, height=36).pack(side="left", padx=4)
        self._activity_bar = ctk.CTkProgressBar(
            hero, height=3, corner_radius=0, fg_color=PALETTE["panel_soft"],
            progress_color=PALETTE["cyan"], mode="indeterminate",
        )
        self._activity_bar.grid(row=1, column=0, columnspan=2, sticky="ew", padx=1, pady=(0, 1))
        self._activity_bar.set(0)

        body = ctk.CTkFrame(self, fg_color=PALETTE["bg"], corner_radius=0)
        body.grid(row=2, column=1, sticky="nsew", padx=18, pady=(13, 11))
        body.grid_rowconfigure(0, weight=1)
        body.grid_columnconfigure(0, minsize=240, weight=1)
        body.grid_columnconfigure(1, minsize=220, weight=1)
        body.grid_columnconfigure(2, minsize=390, weight=2)

        self._build_process_panel(body)
        self._build_sources_panel(body)
        self._build_editor_panel(body)

        footer = ctk.CTkFrame(self, fg_color=PALETTE["panel"], corner_radius=0, height=27)
        footer.grid(row=3, column=1, sticky="ew")
        footer.grid_propagate(False)
        self._footer_lbl = ctk.CTkLabel(footer, text="Pronto  ·  selecione um executável, pacote ou pasta",
                                        text_color=PALETTE["text_muted"], font=ctk.CTkFont(size=9))
        self._footer_lbl.pack(side="left", padx=16)
        self._lines_lbl = ctk.CTkLabel(footer, text="", text_color=PALETTE["text_muted"],
                                       font=ctk.CTkFont(size=9))
        self._lines_lbl.pack(side="right", padx=16)

    def _register_shortcuts(self):
        bindings = {
            "<Control-k>": self._show_command_palette,
            "<Control-K>": self._show_command_palette,
            "<Control-o>": self._choose_file,
            "<Control-O>": self._choose_file,
            "<Control-Shift-o>": self._choose_folder,
            "<Control-Shift-O>": self._choose_folder,
            "<Control-i>": self._inspect_file,
            "<Control-I>": self._inspect_file,
            "<Control-w>": self._close_active_editor_tab,
            "<Control-W>": self._close_active_editor_tab,
            "<Control-Tab>": lambda: self._cycle_editor_tabs(1),
            "<Control-Shift-Tab>": lambda: self._cycle_editor_tabs(-1),
            "<F5>": self._refresh_proc_list,
        }
        for sequence, action in bindings.items():
            self.bind_all(sequence, lambda _event, callback=action: self._run_shortcut(callback))

    @staticmethod
    def _run_shortcut(action):
        action()
        return "break"

    def _show_command_palette(self):
        window = ctk.CTkToplevel(self)
        window.title("Utility Hub · Ações rápidas")
        width, height = 650, 490
        x = max(0, (self.winfo_screenwidth() - width) // 2)
        y = max(0, (self.winfo_screenheight() - height) // 3)
        window.geometry(f"{width}x{height}+{x}+{y}")
        window.minsize(540, 390)
        window.configure(fg_color=PALETTE["bg"])
        window.transient(self)
        window.grab_set()
        window.grid_columnconfigure(0, weight=1)
        window.grid_rowconfigure(2, weight=1)

        ctk.CTkLabel(window, text="O QUE VOCÊ QUER FAZER?", text_color=PALETTE["cyan"],
                     font=ctk.CTkFont(size=10, weight="bold")).grid(
                         row=0, column=0, sticky="w", padx=18, pady=(18, 5))
        query = tk.StringVar()
        search = self._entry(window, query, "Buscar ações, ferramentas e painéis…", height=40)
        search.grid(row=1, column=0, sticky="ew", padx=16, pady=(0, 9))
        panel = ctk.CTkFrame(window, fg_color=PALETTE["panel"], corner_radius=10)
        panel.grid(row=2, column=0, sticky="nsew", padx=16, pady=(0, 8))
        panel.grid_columnconfigure(0, weight=1)
        panel.grid_rowconfigure(0, weight=1)
        actions = [
            ("Abrir arquivo ou pacote", "Ctrl+O", self._choose_file),
            ("Explorar pasta de fontes", "Ctrl+Shift+O", self._choose_folder),
            ("Extrair vários arquivos", "", self._choose_batch_files),
            ("Inspecionar executável", "Ctrl+I", self._inspect_file),
            ("Análise universal do binário", "", self._universal_analyze_file),
            ("Verificar última extração", "", self._verify_last_extraction),
            ("Indexar projeto e buscar símbolos", "", self._index_project),
            ("Analisar qualidade do projeto", "", self._audit_from_palette),
            ("Ver dependências e ciclos", "", self._graph_from_palette),
            ("Atualizar processos", "F5", self._refresh_proc_list),
            ("Configurar motores locais", "", self._configure_tools),
            ("Diagnosticar motores", "", self._show_engine_diagnostics),
            ("Escolher aparência", "", self._configure_appearance),
            ("Limpar cache de inspeção", "", self._clear_analysis_cache),
            ("Fechar aba atual", "Ctrl+W", self._close_active_editor_tab),
            ("Próxima aba", "Ctrl+Tab", lambda: self._cycle_editor_tabs(1)),
            ("Abrir histórico", "", self._show_history),
        ]
        listing = tk.Listbox(
            panel, bg=PALETTE["panel"], fg=PALETTE["text"], selectbackground=PALETTE["accent"],
            selectforeground="#FFFFFF", activestyle="none", relief="flat", bd=0,
            font=("Segoe UI", 11), exportselection=False,
        )
        listing.grid(row=0, column=0, sticky="nsew", padx=(8, 0), pady=8)
        scrollbar = tk.Scrollbar(panel, orient="vertical", command=listing.yview)
        scrollbar.grid(row=0, column=1, sticky="ns", padx=(0, 6), pady=8)
        listing.configure(yscrollcommand=scrollbar.set)
        visible_actions: list[tuple[str, str, Callable]] = []

        def refresh(*_args):
            tokens = [token.casefold() for token in query.get().split() if token]
            visible_actions[:] = [
                row for row in actions
                if all(token in f"{row[0]} {row[1]}".casefold() for token in tokens)
            ]
            listing.delete(0, "end")
            for label, shortcut, _callback in visible_actions:
                listing.insert("end", f"{label:<48} {shortcut}")
            if visible_actions:
                listing.selection_set(0)
                listing.activate(0)
            else:
                listing.insert("end", "Nenhuma ação corresponde à busca.")

        def move_selection(event):
            if not visible_actions:
                return "break"
            current = listing.curselection()
            index = current[0] if current else 0
            target = min(len(visible_actions) - 1, max(0, index + (1 if event.keysym == "Down" else -1)))
            listing.selection_clear(0, "end")
            listing.selection_set(target)
            listing.activate(target)
            listing.see(target)
            return "break"

        def focus_results(_event=None):
            listing.focus_set()
            if visible_actions:
                listing.selection_clear(0, "end")
                listing.selection_set(0)
                listing.activate(0)
            return "break"

        def execute(_event=None):
            selected = listing.curselection()
            if not selected and visible_actions:
                selected = (0,)
            if not selected or selected[0] >= len(visible_actions):
                return "break"
            callback = visible_actions[selected[0]][2]
            window.destroy()
            self.after_idle(callback)
            return "break"

        query.trace_add("write", refresh)
        listing.bind("<Double-Button-1>", execute)
        listing.bind("<Return>", execute)
        listing.bind("<Up>", move_selection)
        listing.bind("<Down>", move_selection)
        search.bind("<Return>", execute)
        search.bind("<Down>", focus_results)
        window.bind("<Escape>", lambda _event: window.destroy())
        ctk.CTkLabel(window, text="↑ ↓ navegar  ·  Enter executar  ·  Esc fechar",
                     text_color=PALETTE["text_muted"], font=ctk.CTkFont(size=9)).grid(
                         row=3, column=0, sticky="w", padx=19, pady=(0, 12))
        refresh()
        search.focus_set()

    def _audit_from_palette(self):
        if self._project_index is None:
            self._index_project()
            return
        self._audit_project_index(self._project_index)

    def _graph_from_palette(self):
        if self._project_index is None:
            self._index_project()
            return
        self._show_dependency_graph(self._project_index)

    def _clear_analysis_cache(self):
        if not messagebox.askyesno(
            "Limpar cache de inspeção",
            "Apagar os relatórios estáticos temporários guardados para acelerar análises repetidas?",
            parent=self,
        ):
            return
        try:
            report_count = inspection_cache().clear()
            project_count = project_index_cache().clear()
        except (OSError, sqlite3.Error) as exc:
            messagebox.showerror("Cache de inspeção", str(exc), parent=self)
            return
        self._set_status(
            f"Cache limpo · {report_count:,} relatório(s) e {project_count:,} arquivo(s) de mapa removido(s)",
            "green",
        )

    def _cache_summary(self) -> str:
        try:
            stats = inspection_cache().stats()
            index_stats = project_index_cache().stats()
            size_mb = stats["payload_bytes"] / (1024 * 1024)
            index_mb = index_stats["payload_bytes"] / (1024 * 1024)
            return (f"Relatórios: {stats['entries']:,} · {size_mb:.1f} MB; "
                    f"mapas: {index_stats['entries']:,} · {index_mb:.1f} MB")
        except (OSError, sqlite3.Error):
            return "Cache temporário indisponível; a inspeção continua sem reaproveitamento."

    @staticmethod
    def _color_value(value, mapping):
        if isinstance(value, str):
            return mapping.get(value.casefold(), value)
        if isinstance(value, tuple):
            return tuple(App._color_value(item, mapping) for item in value)
        if isinstance(value, list):
            return [App._color_value(item, mapping) for item in value]
        return value

    def _recolor_widget_tree(self, widget, mapping):
        color_options = (
            "fg_color", "bg_color", "text_color", "border_color", "hover_color",
            "button_color", "button_hover_color", "progress_color", "scrollbar_button_color",
            "scrollbar_button_hover_color", "insertbackground", "selectbackground", "selectforeground",
            "bg", "fg",
        )
        try:
            configured = widget.configure()
        except (AttributeError, tk.TclError):
            configured = {}
        for option in color_options:
            if option not in configured:
                continue
            try:
                current = widget.cget(option)
                replacement = self._color_value(current, mapping)
                if replacement != current:
                    widget.configure(**{option: replacement})
            except (AttributeError, tk.TclError, TypeError, ValueError):
                continue
        try:
            children = widget.winfo_children()
        except (AttributeError, tk.TclError):
            return
        for child in children:
            self._recolor_widget_tree(child, mapping)

    def _apply_studio_preferences(self, values: dict[str, Any]):
        global MOTION_ENABLED
        old_palette = dict(PALETTE)
        theme_name = values["theme"] if values["theme"] in STUDIO_THEMES else "Midnight"
        new_palette = STUDIO_THEMES[theme_name]
        mapping = {old_palette[key].casefold(): new_palette[key]
                   for key in new_palette if key in old_palette}
        PALETTE.update(new_palette)
        TAG_COLORS.update(CODE_THEME_COLORS[theme_name])
        ctk.set_appearance_mode("light" if theme_name == "Paper" else "dark")
        self._recolor_widget_tree(self, mapping)
        if hasattr(self, "_code_text"):
            for tag, color in TAG_COLORS.items():
                self._code_text.tag_configure(tag, foreground=color)
            if self._current_source:
                self._apply_syntax(self._current_source)
        scale = max(0.8, min(1.35, float(values["scale"])))
        ctk.set_widget_scaling(scale)
        MOTION_ENABLED = bool(values["motion"])
        self._compact_sources = bool(values["compact_sources"])
        self._sources_per_page = 140 if self._compact_sources else 180
        self._theme_name = theme_name
        self._studio_preferences = dict(values)
        try:
            StudioPreferences.save(self._studio_preferences)
        except (OSError, TypeError, ValueError) as exc:
            self._set_status(f"Preferências aplicadas nesta sessão; falha ao salvar: {exc}", "yellow")
        if self._source_entries:
            self._source_page = 1
            self._render_source_page()

    def _configure_appearance(self):
        window = ctk.CTkToplevel(self)
        window.title("Utility Hub · Aparência e acessibilidade")
        window.geometry("760x690")
        window.minsize(650, 590)
        window.configure(fg_color=PALETTE["bg"])
        window.transient(self)
        window.grab_set()
        window.grid_columnconfigure(0, weight=1)
        window.grid_rowconfigure(1, weight=1)
        ctk.CTkLabel(window, text="PERSONALIZE SEU WORKSPACE", text_color=PALETTE["cyan"],
                     font=ctk.CTkFont(size=11, weight="bold")).grid(
                         row=0, column=0, sticky="w", padx=20, pady=(18, 4))
        ctk.CTkLabel(window, text="Paletas, escala da interface e movimento",
                     text_color=PALETTE["text"], font=ctk.CTkFont(size=21, weight="bold")).grid(
                         row=0, column=0, sticky="w", padx=20, pady=(40, 12))
        content = ctk.CTkScrollableFrame(window, fg_color="transparent", corner_radius=8)
        content.grid(row=1, column=0, sticky="nsew", padx=14, pady=4)
        theme_var = tk.StringVar(value=self._theme_name)
        ctk.CTkLabel(content, text="PALETAS DE CORES", text_color=PALETTE["text_dim"],
                     font=ctk.CTkFont(size=10, weight="bold")).pack(anchor="w", padx=5, pady=(5, 4))
        theme_panel = ctk.CTkFrame(content, fg_color="transparent")
        theme_panel.pack(fill="x")
        theme_cards = {}
        for index, (name, colors) in enumerate(STUDIO_THEMES.items()):
            card = ctk.CTkFrame(theme_panel, fg_color=colors["panel"], corner_radius=11,
                                border_width=2, border_color=colors["accent"] if name == self._theme_name else colors["border"])
            card.grid(row=index // 2, column=index % 2, sticky="ew", padx=5, pady=4)
            theme_cards[name] = card
            theme_panel.grid_columnconfigure(index % 2, weight=1, uniform="theme")
            ctk.CTkLabel(card, text=name, fg_color="transparent", text_color=colors["text"],
                         font=ctk.CTkFont(size=12, weight="bold")).pack(anchor="w", padx=12, pady=(9, 5))
            swatches = ctk.CTkFrame(card, fg_color="transparent")
            swatches.pack(fill="x", padx=9, pady=(0, 9))
            for color_key in ("bg", "panel_soft", "card", "accent", "cyan", "green"):
                ctk.CTkFrame(swatches, fg_color=colors[color_key], width=32, height=14,
                             corner_radius=5).pack(side="left", padx=2)
            for widget in (card, *card.winfo_children(), *swatches.winfo_children()):
                widget.bind("<Button-1>", lambda _event, value=name: theme_var.set(value))
            card.bind("<Button-1>", lambda _event, value=name: theme_var.set(value))

        def update_theme_selection(*_args):
            for name, card in theme_cards.items():
                card.configure(border_color=STUDIO_THEMES[name]["accent"] if name == theme_var.get()
                               else STUDIO_THEMES[name]["border"])

        theme_var.trace_add("write", update_theme_selection)

        settings = ctk.CTkFrame(content, fg_color=PALETTE["panel"], corner_radius=11)
        settings.pack(fill="x", padx=5, pady=(13, 6))
        ctk.CTkLabel(settings, text="CACHE DE INSPEÇÃO", text_color=PALETTE["cyan"],
                     font=ctk.CTkFont(size=9, weight="bold")).pack(anchor="w", padx=13, pady=(11, 1))
        ctk.CTkLabel(settings, text=self._cache_summary(), text_color=PALETTE["text_muted"],
                     font=ctk.CTkFont(size=9), anchor="w").pack(fill="x", padx=13, pady=(0, 4))
        scale_var = tk.DoubleVar(value=self._studio_preferences.get("scale", 1.0))
        scale_label = ctk.CTkLabel(settings, text=f"Escala da interface · {scale_var.get():.0%}",
                                   text_color=PALETTE["text"], anchor="w",
                                   font=ctk.CTkFont(size=11, weight="bold"))
        scale_label.pack(fill="x", padx=13, pady=(11, 0))

        def update_scale(value):
            scale_label.configure(text=f"Escala da interface · {float(value):.0%}")

        ctk.CTkSlider(settings, from_=0.8, to=1.35, number_of_steps=11,
                      variable=scale_var, command=update_scale,
                      progress_color=PALETTE["accent"], button_color=PALETTE["cyan"],
                      button_hover_color=PALETTE["accent_hover"]).pack(fill="x", padx=14, pady=(7, 12))
        motion_var = tk.BooleanVar(value=self._studio_preferences.get("motion", True))
        compact_var = tk.BooleanVar(value=self._studio_preferences.get("compact_sources", False))
        ctk.CTkCheckBox(settings, text="Animações e realces de botão", variable=motion_var,
                        text_color=PALETTE["text_dim"], fg_color=PALETTE["accent"],
                        hover_color=PALETTE["accent_hover"]).pack(anchor="w", padx=14, pady=(1, 7))
        ctk.CTkCheckBox(settings, text="Lista compacta de resultados", variable=compact_var,
                        text_color=PALETTE["text_dim"], fg_color=PALETTE["accent"],
                        hover_color=PALETTE["accent_hover"]).pack(anchor="w", padx=14, pady=(0, 11))
        footer = ctk.CTkFrame(window, fg_color=PALETTE["panel"], corner_radius=9)
        footer.grid(row=2, column=0, sticky="ew", padx=15, pady=(5, 14))
        ctk.CTkLabel(footer, text=f"Preferências salvas em {StudioPreferences.path()}",
                     text_color=PALETTE["text_muted"], font=ctk.CTkFont(size=8),
                     wraplength=440, anchor="w").pack(side="left", padx=12, pady=10)
        self._button(footer, "Limpar cache", self._clear_analysis_cache, width=110, height=32).pack(
            side="left", padx=4, pady=7)

        def apply():
            values = {
                "theme": theme_var.get(), "scale": scale_var.get(),
                "motion": motion_var.get(), "compact_sources": compact_var.get(),
            }
            self._apply_studio_preferences(values)
            window.destroy()
            self._set_status(f"Aparência {values['theme']} aplicada", "green")

        self._button(footer, "Aplicar e salvar", apply, accent=True, width=150, height=32).pack(
            side="right", padx=9, pady=7)
        window.focus_force()

    def _inspect_file(self):
        target = filedialog.askopenfilename(
            title="Inspeção estática do arquivo",
            filetypes=[("Arquivos", "*.*")],
        )
        if not target:
            return
        self._set_status("Calculando hashes e lendo metadados estáticos…", "yellow", target)
        threading.Thread(target=self._inspect_file_worker, args=(target,), daemon=True).start()

    def _inspect_file_worker(self, target: str):
        try:
            report = inspect_artifact_cached(target)
            self.after(0, lambda value=report.to_dict(): self._show_analysis_report(value))
        except Exception as exc:
            self.after(0, lambda error=str(exc): self._set_status(f"Inspeção falhou: {error}", "red", target))

    def _show_analysis_report(self, report: dict):
        window = ctk.CTkToplevel(self)
        self._analysis_window = window
        window.title(f"Inspeção estática · {report.get('file', {}).get('name', 'arquivo')}")
        screen_width, screen_height = window.winfo_screenwidth(), window.winfo_screenheight()
        width, height = min(1100, screen_width - 80), min(780, screen_height - 100)
        window.geometry(f"{max(760, width)}x{max(540, height)}")
        window.minsize(700, 500)
        window.configure(fg_color=PALETTE["bg"])
        window.grid_columnconfigure(0, weight=1)
        window.grid_rowconfigure(1, weight=1)
        file_data = report.get("file", {})
        header = ctk.CTkFrame(window, fg_color=PALETTE["panel"], corner_radius=12)
        header.grid(row=0, column=0, sticky="ew", padx=16, pady=(16, 8))
        ctk.CTkLabel(header, text="INSPEÇÃO ESTÁTICA", text_color=PALETTE["cyan"],
                     font=ctk.CTkFont(size=10, weight="bold")).pack(anchor="w", padx=17, pady=(13, 3))
        ctk.CTkLabel(header, text=file_data.get("name", "Arquivo"), text_color=PALETTE["text"],
                     font=ctk.CTkFont(size=19, weight="bold"), anchor="w").pack(fill="x", padx=17)
        ctk.CTkLabel(header, text=f"{file_data.get('format', 'Formato desconhecido')}  ·  "
                     f"{file_data.get('size', 0):,} bytes  ·  {report.get('architecture') or 'arquitetura não identificada'}",
                     text_color=PALETTE["text_dim"], anchor="w", font=ctk.CTkFont(size=10)).pack(
                         fill="x", padx=17, pady=(3, 13))
        body = ctk.CTkScrollableFrame(window, fg_color=PALETTE["bg"], corner_radius=10)
        body.grid(row=1, column=0, sticky="nsew", padx=16, pady=5)

        def add_section(title: str, rows: list[tuple[str, str]]):
            card = ctk.CTkFrame(body, fg_color=PALETTE["panel"], corner_radius=10,
                                border_width=1, border_color=PALETTE["border"])
            card.pack(fill="x", padx=4, pady=5)
            ctk.CTkLabel(card, text=title.upper(), text_color=PALETTE["cyan"],
                         font=ctk.CTkFont(size=10, weight="bold"), anchor="w").pack(
                             fill="x", padx=13, pady=(11, 5))
            for label, value in rows:
                row = ctk.CTkFrame(card, fg_color="transparent")
                row.pack(fill="x", padx=13, pady=2)
                ctk.CTkLabel(row, text=label, width=155, text_color=PALETTE["text_muted"],
                             font=ctk.CTkFont(size=9), anchor="w").pack(side="left", anchor="nw")
                ctk.CTkLabel(row, text=value, text_color=PALETTE["text_dim"],
                             font=ctk.CTkFont(size=9), anchor="w", justify="left",
                             wraplength=max(390, width - 260)).pack(side="left", fill="x", expand=True)

        summary_lines = summarize_report(report)
        add_section("Resumo e identificadores", [(f"{index + 1:02d}", line) for index, line in enumerate(summary_lines)])
        hashes = file_data.get("hashes", {})
        add_section("Hashes", [(name.upper(), value) for name, value in hashes.items()])
        details = report.get("details", {})
        if details:
            detail_rows = []
            for key, value in details.items():
                if isinstance(value, (dict, list)):
                    value = json.dumps(value, ensure_ascii=False)
                elif isinstance(value, int) and any(token in key for token in ("rva", "offset", "base", "checksum")):
                    value = f"0x{value:X}"
                detail_rows.append((key.replace("_", " ").title(), str(value)))
            add_section("Cabeçalhos e metadados", detail_rows)
        section_rows = [(item.get("name", "seção"),
                         f"RVA 0x{item.get('virtual_address', 0):X} · offset 0x{item.get('raw_offset', 0):X} · "
                         f"{item.get('raw_size', 0):,} bytes · entropia {item.get('entropy')}")
                        for item in report.get("sections", [])]
        if section_rows:
            add_section(f"Seções ({len(section_rows)})", section_rows[:300])
        import_rows = []
        for library in report.get("imports", []):
            names = [item.get("name") or f"ordinal {item.get('ordinal')}" for item in library.get("functions", [])]
            import_rows.append((library.get("name", "biblioteca"), ", ".join(names[:24]) +
                                (f" … +{len(names) - 24}" if len(names) > 24 else "")))
        if import_rows:
            add_section(f"Bibliotecas importadas ({len(import_rows)})", import_rows[:300])
        findings = report.get("findings", [])
        if findings:
            add_section(f"Achados para revisão ({len(findings)})",
                        [(f"[{item.get('level', 'info')}] {item.get('title', '')}", item.get("detail", ""))
                         for item in findings[:500]])
        indicator_rows = [(kind, ", ".join(values[:30]) + (f" … +{len(values) - 30}" if len(values) > 30 else ""))
                          for kind, values in report.get("indicators", {}).items()]
        if indicator_rows:
            add_section("Strings identificadas", indicator_rows)

        footer = ctk.CTkFrame(window, fg_color=PALETTE["panel"], corner_radius=10)
        footer.grid(row=2, column=0, sticky="ew", padx=16, pady=(7, 15))
        ctk.CTkLabel(footer, text="Leitura estática · nenhum código do arquivo foi executado",
                     text_color=PALETTE["text_muted"], font=ctk.CTkFont(size=9)).pack(side="left", padx=13, pady=10)

        def export_reports():
            destination = filedialog.askdirectory(title="Pasta para salvar relatórios", parent=window)
            if not destination:
                return
            try:
                written = write_analysis_bundle(report, destination)
                self._set_status(f"Relatórios salvos · {len(written)} arquivos", "green", destination)
                messagebox.showinfo("Relatórios exportados", "\n".join(str(path) for path in written), parent=window)
            except OSError as exc:
                messagebox.showerror("Falha ao exportar", str(exc), parent=window)

        self._button(footer, "Exportar relatórios", export_reports, accent=True, width=155, height=31).pack(
            side="right", padx=8, pady=6)
        self._button(footer, "Copiar SHA-256", lambda: self._copy_analysis_hash(file_data),
                     width=125, height=31).pack(side="right", padx=3, pady=6)
        window.transient(self)
        window.focus_force()
        self._set_status("Inspeção estática concluída", "green", file_data.get("path"))

    def _copy_analysis_hash(self, file_data: dict):
        digest = file_data.get("hashes", {}).get("sha256", "")
        if not digest:
            return
        self.clipboard_clear()
        self.clipboard_append(digest)
        self._set_status("SHA-256 copiado", "green")

    def _show_history(self):
        if self._history is None:
            messagebox.showerror("Histórico indisponível", self._history_error or "O banco local não pôde ser aberto.", parent=self)
            return
        window = ctk.CTkToplevel(self)
        self._history_window = window
        window.title("Utility Hub · Histórico local")
        window.geometry("1040x680")
        window.minsize(760, 500)
        window.configure(fg_color=PALETTE["bg"])
        window.grid_columnconfigure(0, weight=1)
        window.grid_rowconfigure(1, weight=1)
        header = ctk.CTkFrame(window, fg_color=PALETTE["panel"], corner_radius=11)
        header.grid(row=0, column=0, sticky="ew", padx=15, pady=(15, 8))
        header.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(header, text="HISTÓRICO LOCAL", text_color=PALETTE["cyan"],
                     font=ctk.CTkFont(size=10, weight="bold")).grid(row=0, column=0, sticky="w", padx=14, pady=(11, 0))
        stats = self._history.summary()
        ctk.CTkLabel(header, text=f"{stats['total']} execuções  ·  {stats['sources']} fontes  ·  "
                     f"{stats['artifacts']} artefatos  ·  {stats['failures']} limitações",
                     text_color=PALETTE["text_dim"], font=ctk.CTkFont(size=10)).grid(
                         row=1, column=0, sticky="w", padx=14, pady=(2, 11))
        actions = ctk.CTkFrame(header, fg_color="transparent")
        actions.grid(row=0, column=1, rowspan=2, sticky="e", padx=9)
        body = ctk.CTkScrollableFrame(window, fg_color=PALETTE["bg"], corner_radius=10)
        body.grid(row=1, column=0, sticky="nsew", padx=15, pady=5)
        search_var = tk.StringVar()
        search = self._entry(header, search_var, "Filtrar por caminho…", height=30)
        search.grid(row=2, column=0, sticky="ew", padx=12, pady=(0, 10))

        def refresh(*_args):
            for widget in body.winfo_children():
                widget.destroy()
            records = self._history.list(limit=200, search=search_var.get().strip() or None)
            if not records:
                ctk.CTkLabel(body, text="Nenhuma execução no histórico.",
                             text_color=PALETTE["text_muted"]).pack(anchor="w", padx=12, pady=16)
            for record in records:
                row = ctk.CTkFrame(body, fg_color=PALETTE["panel"], corner_radius=9,
                                   border_width=1, border_color=PALETTE["border"])
                row.pack(fill="x", padx=4, pady=3)
                top = ctk.CTkFrame(row, fg_color="transparent")
                top.pack(fill="x", padx=11, pady=(8, 2))
                color = "green" if record["status"] == "completed" else "yellow" if record["status"] == "partial" else "red"
                ctk.CTkLabel(top, text=record["status"].upper(), text_color=PALETTE[color],
                             width=86, anchor="w", font=ctk.CTkFont(size=9, weight="bold")).pack(side="left")
                ctk.CTkLabel(top, text=f"{record['action']} · {format_job_duration(record.get('duration_seconds'))}",
                             text_color=PALETTE["text_dim"], anchor="w",
                             font=ctk.CTkFont(size=9)).pack(side="left", padx=8)
                ctk.CTkLabel(row, text=record["target_path"], text_color=PALETTE["text"], anchor="w",
                             wraplength=820, justify="left", font=ctk.CTkFont(size=9)).pack(fill="x", padx=11, pady=(2, 3))
                detail = f"{record['source_count']} fontes · {record['artifact_count']} artefatos · {record['failure_count']} limitações"
                if record.get("output_path"):
                    detail += f" · saída: {record['output_path']}"
                ctk.CTkLabel(row, text=detail, text_color=PALETTE["text_muted"], anchor="w",
                             wraplength=820, font=ctk.CTkFont(size=8)).pack(fill="x", padx=11, pady=(0, 8))
            if self._history_error:
                ctk.CTkLabel(body, text=self._history_error, text_color=PALETTE["yellow"]).pack(anchor="w", padx=12)

        def export(format_name: str):
            path = filedialog.asksaveasfilename(parent=window, title="Exportar histórico",
                defaultextension=f".{format_name}", initialfile=f"historico_utility_hub.{format_name}",
                filetypes=[(f"{format_name.upper()}", f"*.{format_name}")])
            if path:
                try:
                    export_history(self._history, path, format=format_name)
                    self._set_status("Histórico exportado", "green", path)
                except OSError as exc:
                    messagebox.showerror("Falha ao exportar histórico", str(exc), parent=window)

        def clear_history():
            if not messagebox.askyesno("Limpar histórico", "Apagar todas as execuções registradas neste computador?", parent=window):
                return
            self._history.clear()
            refresh()
            self._set_status("Histórico local apagado", "green")

        self._button(actions, "Atualizar", refresh, width=88, height=29).pack(side="left", padx=3)
        self._button(actions, "Exportar JSON", lambda: export("json"), width=105, height=29).pack(side="left", padx=3)
        self._button(actions, "Exportar CSV", lambda: export("csv"), width=100, height=29).pack(side="left", padx=3)
        self._button(actions, "Limpar", clear_history, width=65, height=29).pack(side="left", padx=3)
        search_var.trace_add("write", refresh)
        refresh()
        window.transient(self)
        window.focus_force()

    def _history_finish(self, job_id: Optional[str], **values):
        if job_id and self._history:
            try:
                self._history.finish(job_id, **values)
                if self._history_window and self._history_window.winfo_exists():
                    self.after(0, self._refresh_history_window)
            except (OSError, RuntimeError, ValueError) as exc:
                self._history_error = str(exc)

    def _refresh_history_window(self):
        if self._history_window and self._history_window.winfo_exists():
            self._history_window.destroy()
            self._history_window = None
            self._show_history()

    def _config_path(self) -> Path:
        if os.environ.get("APPDATA"):
            base = Path(os.environ["APPDATA"])
        elif os.environ.get("XDG_CONFIG_HOME"):
            base = Path(os.environ["XDG_CONFIG_HOME"])
        else:
            base = Path.home() / ".config"
        return base / "Utility Hub" / "Py Source Finder" / "tools.json"

    def _load_tool_paths(self) -> dict:
        try:
            data = json.loads(self._config_path().read_text(encoding="utf-8"))
            return {key: value for key, value in data.items()
            if key in {"pyinstaller", "ilspy", "ghidra", "ida", "pyc_decompiler",
                       "jadx", "java", "innoextract", "sevenzip", "upx"} and isinstance(value, str)}
        except (OSError, ValueError, TypeError):
            return {}

    def _show_engine_diagnostics(self):
        window = ctk.CTkToplevel(self)
        window.title("Utility Hub · Diagnóstico dos motores")
        window.geometry("980x740")
        window.minsize(820, 590)
        window.configure(fg_color=PALETTE["bg"])
        window.transient(self)
        window.grab_set()
        window.grid_columnconfigure(0, weight=1)
        window.grid_rowconfigure(1, weight=1)

        header = ctk.CTkFrame(window, fg_color=PALETTE["panel"], corner_radius=12)
        header.grid(row=0, column=0, sticky="ew", padx=15, pady=(15, 8))
        ctk.CTkLabel(header, text="DIAGNÓSTICO DOS MOTORES LOCAIS",
                     text_color=PALETTE["cyan"], font=ctk.CTkFont(size=10, weight="bold")).pack(
                         anchor="w", padx=16, pady=(12, 3))
        ctk.CTkLabel(
            header,
            text="Confere caminhos configurados e, quando solicitado, consulta a versão de cada ferramenta em um processo separado.",
            text_color=PALETTE["text_dim"], font=ctk.CTkFont(size=10), anchor="w", wraplength=860,
        ).pack(fill="x", padx=16, pady=(0, 12))

        content = ctk.CTkScrollableFrame(
            window, fg_color=PALETTE["bg"], corner_radius=0,
            scrollbar_button_color=PALETTE["border"], scrollbar_button_hover_color=PALETTE["accent"],
        )
        content.grid(row=1, column=0, sticky="nsew", padx=15, pady=4)
        matrix_title = ctk.CTkLabel(content, text="CAPACIDADES DISPONÍVEIS", text_color=PALETTE["text_dim"],
                                    font=ctk.CTkFont(size=10, weight="bold"))
        matrix_title.pack(anchor="w", padx=4, pady=(5, 4))
        matrix_panel = ctk.CTkFrame(content, fg_color="transparent")
        matrix_panel.pack(fill="x", pady=(0, 10))
        for column in range(2):
            matrix_panel.grid_columnconfigure(column, weight=1, uniform="capability")
        ctk.CTkLabel(content, text="MOTORES", text_color=PALETTE["text_dim"],
                     font=ctk.CTkFont(size=10, weight="bold")).pack(anchor="w", padx=4, pady=(2, 4))
        engine_panel = ctk.CTkFrame(content, fg_color="transparent")
        engine_panel.pack(fill="x", pady=(0, 8))
        detail_box = ctk.CTkTextbox(
            content, height=118, fg_color=PALETTE["panel"], text_color=PALETTE["text_dim"],
            font=ctk.CTkFont(family="Consolas", size=9), wrap="word",
        )
        detail_box.pack(fill="x", padx=2, pady=(2, 10))
        detail_box.configure(state="disabled")
        current_records: list[EngineCheck] = []
        selected_record: list[Optional[EngineCheck]] = [None]
        status_var = tk.StringVar(value="Lendo caminhos instalados…")

        def set_detail(value: str):
            detail_box.configure(state="normal")
            detail_box.delete("1.0", "end")
            detail_box.insert("1.0", value)
            detail_box.configure(state="disabled")

        def render(records: list[EngineCheck]):
            current_records[:] = records
            for widget in matrix_panel.winfo_children():
                widget.destroy()
            for widget in engine_panel.winfo_children():
                widget.destroy()
            for index, item in enumerate(EngineDiagnostics.feature_matrix(records)):
                color = PALETTE["green"] if item["ready"] == "sim" else PALETTE["yellow"]
                card = ctk.CTkFrame(matrix_panel, fg_color=PALETTE["panel"], corner_radius=8,
                                    border_width=1, border_color=PALETTE["border"])
                card.grid(row=index // 2, column=index % 2, sticky="ew", padx=4, pady=3)
                ctk.CTkLabel(card, text=item["feature"], text_color=PALETTE["text"], anchor="w",
                             font=ctk.CTkFont(size=10, weight="bold")).pack(fill="x", padx=10, pady=(7, 1))
                ctk.CTkLabel(card, text=f"{item['ready'].upper()} · {item['engines']} · {item['description']}",
                             text_color=color if item["ready"] == "sim" else PALETTE["text_muted"],
                             anchor="w", wraplength=405, justify="left",
                             font=ctk.CTkFont(size=8)).pack(fill="x", padx=10, pady=(0, 7))
            good = {"respondeu", "localizado", "módulo disponível"}
            available = sum(item.status in good for item in records)
            status_var.set(f"{available}/{len(records)} motores localizados ou responsivos · escolha uma linha para ver instruções.")
            for item in records:
                state_color = PALETTE["green"] if item.status in good else (
                    PALETTE["red"] if item.status in {"caminho inválido", "falha ao iniciar", "tempo limite"}
                    else PALETTE["yellow"]
                )
                row = ctk.CTkFrame(engine_panel, fg_color=PALETTE["panel"], corner_radius=8,
                                   border_width=1, border_color=PALETTE["border"])
                row.pack(fill="x", padx=3, pady=3)
                row.grid_columnconfigure(1, weight=1)
                title = ctk.CTkLabel(row, text=item.name, width=175, text_color=PALETTE["text"],
                                     anchor="w", font=ctk.CTkFont(size=9, weight="bold"))
                title.grid(row=0, column=0, sticky="w", padx=9, pady=(7, 1))
                version = item.version or item.status
                value = ctk.CTkLabel(row, text=version[:160], text_color=state_color, anchor="w",
                                     font=ctk.CTkFont(size=9))
                value.grid(row=0, column=1, sticky="ew", padx=5, pady=(7, 1))
                path_label = ctk.CTkLabel(row, text=item.path or item.setup, text_color=PALETTE["text_muted"],
                                          anchor="w", wraplength=640, font=ctk.CTkFont(size=8))
                path_label.grid(row=1, column=0, columnspan=2, sticky="ew", padx=9, pady=(1, 7))

                def select(_event=None, value=item):
                    selected_record[0] = value
                    body = [f"Motor: {value.name}", f"Estado: {value.status}",
                            f"Caminho: {value.path or 'não localizado'}",
                            f"O que faz: {value.capabilities}", f"Instalação/configuração: {value.setup}"]
                    if value.output:
                        body.extend(["", "SAÍDA DA VERIFICAÇÃO", value.output])
                    set_detail("\n".join(body))

                for widget in (row, title, version, path_label):
                    widget.bind("<Button-1>", select)

        def load_initial():
            try:
                records = EngineDiagnostics.collect(self._tool_paths)
                self.after(0, lambda value=records: render(value))
            except Exception as exc:
                self.after(0, lambda error=str(exc): status_var.set(f"Falha: {error}"))

        def run_checks():
            verify_button.configure(state="disabled", text="Verificando…")
            status_var.set("Consultando ferramentas em processos isolados, com limite de 12 s por motor…")

            def progress(record: EngineCheck):
                current = sum(1 for item in current_records if item.key == record.key)
                self.after(0, lambda value=record: status_var.set(f"Verificando {value.name}…"))

            def worker():
                try:
                    records = EngineDiagnostics.collect(self._tool_paths, probe_versions=True, progress=progress)
                    self.after(0, lambda value=records: render(value))
                except Exception as exc:
                    self.after(0, lambda error=str(exc): status_var.set(f"Falha no diagnóstico: {error}"))
                finally:
                    self.after(0, lambda: verify_button.configure(state="normal", text="Testar versões"))

            threading.Thread(target=worker, daemon=True).start()

        footer = ctk.CTkFrame(window, fg_color=PALETTE["panel"], corner_radius=10)
        footer.grid(row=2, column=0, sticky="ew", padx=15, pady=(5, 14))
        ctk.CTkLabel(footer, textvariable=status_var, text_color=PALETTE["text_muted"],
                     font=ctk.CTkFont(size=9), anchor="w").pack(side="left", padx=10, pady=10)

        def export_diagnostics():
            destination = filedialog.askdirectory(title="Pasta para salvar o diagnóstico", parent=window)
            if not destination:
                return
            try:
                written = EngineDiagnostics.export_report(current_records, destination)
            except OSError as exc:
                messagebox.showerror("Falha ao exportar diagnóstico", str(exc), parent=window)
                return
            messagebox.showinfo("Diagnóstico exportado", "\n".join(str(path) for path in written), parent=window)

        self._button(footer, "Copiar instrução", lambda: self._copy_engine_setup(selected_record[0]),
                     width=140, height=30).pack(side="right", padx=4, pady=6)
        self._button(footer, "Exportar relatório", export_diagnostics, width=145, height=30).pack(
            side="right", padx=4, pady=6)
        verify_button = self._button(footer, "Testar versões", run_checks, accent=True, width=140, height=30)
        verify_button.pack(side="right", padx=4, pady=6)
        threading.Thread(target=load_initial, daemon=True).start()
        window.focus_force()

    def _copy_engine_setup(self, record: Optional[EngineCheck]):
        if not record:
            return
        self.clipboard_clear()
        self.clipboard_append(record.setup)
        self._set_status(f"Instrução copiada · {record.name}", "green")

    def _configure_tools(self):
        window = ctk.CTkToplevel(self)
        window.title("Utility Hub • Ferramentas externas")
        window.configure(fg_color=PALETTE["bg"])
        window.transient(self)
        window.grab_set()
        screen_height = window.winfo_screenheight()
        dialog_height = max(520, min(720, screen_height - 110))
        window.geometry(f"800x{dialog_height}")
        window.minsize(690, min(560, dialog_height))

        ctk.CTkLabel(window, text="Conecte os motores de análise", text_color=PALETTE["text"],
                     font=ctk.CTkFont(size=22, weight="bold")).pack(anchor="w", padx=25, pady=(20, 4))
        ctk.CTkLabel(window, text="Os conectores já estão no Utility Hub. Motores instalados aparecem preenchidos e os resultados vão para a pasta escolhida.",
                     text_color=PALETTE["text_dim"], font=ctk.CTkFont(size=11)).pack(anchor="w", padx=25, pady=(0, 10))

        tools_panel = ctk.CTkScrollableFrame(
            window, fg_color="transparent", corner_radius=10,
            scrollbar_button_color=PALETTE["border"],
            scrollbar_button_hover_color=PALETTE["accent"],
        )
        tools_panel.pack(fill="both", expand=True, padx=14, pady=(0, 0))

        settings = [
            ("pyinstaller", "PYTHON / PYINSTALLER", "pyinstxtractor-ng.exe", "Instalação oficial automática ao selecionar um EXE PyInstaller",
             ("Ferramenta", "*.exe *.py *.bat *.cmd")),
            ("pyc_decompiler", "BYTECODE / .PYC", "pycdc.exe ou outro descompilador", "Instalado junto do extrator PyInstaller quando necessário",
             ("Descompilador .pyc", "*.exe *.py *.bat *.cmd")),
            ("ilspy", ".NET / C#", "ilspycmd", "dotnet tool install --global ilspycmd",
             ("Ferramenta", "*.exe *.cmd *.bat")),
            ("jadx", "JAVA / ANDROID / APK / AAB", "jadx.bat", "Descompila DEX, APK, AAB e JAR para Java; configure o launcher JADX",
             ("JADX", "*.bat *.cmd *.exe")),
            ("java", "JAVA / RUNTIME DO JADX", "java.exe", "Runtime Java opcional quando a distribuição do JADX precisa dele",
             ("Java", "*.exe")),
            ("innoextract", "INSTALADORES INNO SETUP", "innoextract.exe", "Extrai o conteúdo do instalador sem executá-lo",
             ("innoextract", "*.exe")),
            ("sevenzip", "ARQUIVOS E INSTALADORES", "7z.exe / 7zz.exe", "Fallback para contêineres suportados pelo 7-Zip",
             ("7-Zip", "*.exe")),
            ("upx", "EXECUTÁVEIS COMPACTADOS UPX", "upx.exe", "Descompacta uma cópia temporária e tenta novamente",
             ("UPX", "*.exe")),
            ("ida", "NATIVO / IDA PRO + HEX-RAYS", "idat.exe ou idat64.exe", "IDA Pro com o descompilador Hex-Rays habilitado",
             ("IDA em lote", "*.exe")),
            ("ghidra", "NATIVO / C / C++", "analyzeHeadless.bat", "Ghidra • selecione support/analyzeHeadless.bat",
             ("Ghidra headless", "*.bat *.cmd *.sh *.exe")),
        ]
        variables = {}
        detected_count = 0
        for key, title, placeholder, hint, filetype in settings:
            detected = self._tool_paths.get(key) or SourceFinder._resolve_tool(key, self._tool_paths)
            if detected:
                detected_count += 1
            card = ctk.CTkFrame(tools_panel, fg_color=PALETTE["panel"], corner_radius=11,
                                border_width=1, border_color=PALETTE["border"])
            card.pack(fill="x", padx=8, pady=5)
            ctk.CTkLabel(card, text=title, text_color=PALETTE["cyan"],
                         font=ctk.CTkFont(size=9, weight="bold")).pack(anchor="w", padx=13, pady=(10, 0))
            row = ctk.CTkFrame(card, fg_color="transparent")
            row.pack(fill="x", padx=10, pady=(5, 3))
            variable = tk.StringVar(value=detected or "")
            variables[key] = variable
            self._entry(row, variable, placeholder, height=31).pack(side="left", fill="x", expand=True, padx=(0, 7))
            AnimatedButton(
                row, text="Procurar", command=lambda var=variable, kind=filetype: self._browse_tool(var, kind, window),
                width=78, height=30, corner_radius=7, fg_color=PALETTE["card"],
                hover_color=PALETTE["card_hover"], text_color=PALETTE["text"], font=ctk.CTkFont(size=10),
            ).pack(side="right")
            if detected:
                status_text = "Caminho configurado" if self._tool_paths.get(key) else "Detectado automaticamente"
                if key == "ida":
                    status_text = "IDA localizado • licença/Hex-Rays necessários"
            else:
                status_text = "Não detectado • instale ou indique o caminho"
            status_color = PALETTE["green"] if detected else PALETTE["yellow"]
            status_row = ctk.CTkFrame(card, fg_color="transparent")
            status_row.pack(fill="x", padx=13, pady=(0, 9))
            ctk.CTkLabel(status_row, text=status_text, text_color=status_color,
                         font=ctk.CTkFont(size=9, weight="bold")).pack(side="left")
            ctk.CTkLabel(status_row, text=hint, text_color=PALETTE["text_muted"],
                         font=ctk.CTkFont(size=9)).pack(side="right")

        footer = ctk.CTkFrame(window, fg_color="transparent")
        footer.pack(fill="x", padx=22, pady=(7, 15))
        ctk.CTkLabel(footer, text=f"{detected_count}/{len(settings)} motores localizados • busca automática ativa.",
                     text_color=PALETTE["text_muted"], font=ctk.CTkFont(size=9)).pack(side="left")

        def save_tools():
            self._tool_paths = {key: variable.get().strip() for key, variable in variables.items()
                                if variable.get().strip()}
            config = self._config_path()
            try:
                config.parent.mkdir(parents=True, exist_ok=True)
                config.write_text(json.dumps(self._tool_paths, indent=2), encoding="utf-8")
            except OSError as exc:
                messagebox.showerror("Utility Hub", f"Não foi possível salvar as ferramentas:\n{exc}", parent=window)
                return
            window.destroy()
            self._set_status("Ferramentas atualizadas", "green", str(config))

        AnimatedButton(
            footer, text="Salvar configuração", command=save_tools, width=160, height=34,
            corner_radius=8, fg_color=PALETTE["accent"], hover_color=PALETTE["accent_hover"],
            text_color="#FFFFFF", font=ctk.CTkFont(size=10, weight="bold"),
        ).pack(side="right")
        return window

    def _browse_tool(self, variable: tk.StringVar, filetype: tuple[str, str], parent=None):
        path = filedialog.askopenfilename(
            title=f"Localizar {filetype[0]}",
            parent=parent,
            filetypes=[(filetype[0], filetype[1]), ("Todos os arquivos", "*.*")],
        )
        if path:
            variable.set(path)

    @staticmethod
    def _button(parent, text, command, accent=False, width=120, height=34):
        return AnimatedButton(
            parent, text=text, command=command, width=width, height=height,
            corner_radius=9, fg_color=PALETTE["accent"] if accent else PALETTE["card"],
            hover_color=PALETTE["accent_hover"] if accent else PALETTE["card_hover"],
            text_color="#FFFFFF" if accent else PALETTE["text"],
            font=ctk.CTkFont(size=11, weight="bold" if accent else "normal"),
        )

    def _section_header(self, parent, title, detail=None, action=None):
        row = ctk.CTkFrame(parent, fg_color="transparent", height=44)
        row.pack(fill="x", padx=14, pady=(10, 4))
        row.pack_propagate(False)
        text_area = ctk.CTkFrame(row, fg_color="transparent")
        text_area.pack(side="left", fill="y")
        ctk.CTkLabel(text_area, text=title.upper(), text_color=PALETTE["text_dim"],
                     font=ctk.CTkFont(size=10, weight="bold")).pack(anchor="w", pady=(3, 0))
        if detail:
            ctk.CTkLabel(text_area, text=detail, text_color=PALETTE["text_muted"],
                         font=ctk.CTkFont(size=9)).pack(anchor="w", pady=(2, 0))
        if action:
            action.pack(side="right", pady=5)
        return row

    def _build_process_panel(self, parent):
        panel = ctk.CTkFrame(parent, fg_color=PALETTE["panel"], corner_radius=14,
                             border_width=1, border_color=PALETTE["border"])
        panel.grid(row=0, column=0, sticky="nsew", padx=(0, 8))
        header = self._section_header(panel, "Processos Python", "Selecione um para localizar o script.")
        self._small_button(header, "Atualizar", self._refresh_proc_list).pack(side="right", pady=5)

        self._filter_var = tk.StringVar()
        self._filter_var.trace_add("write", lambda *_: self._apply_filter())
        self._entry(panel, self._filter_var, "Filtrar por nome, PID ou arquivo").pack(fill="x", padx=13, pady=(3, 8))

        self._proc_frame = ctk.CTkScrollableFrame(panel, fg_color="transparent", corner_radius=0,
                                                  scrollbar_button_color=PALETTE["border"],
                                                  scrollbar_button_hover_color=PALETTE["accent"])
        self._proc_frame.pack(fill="both", expand=True, padx=5, pady=(0, 8))
        if psutil is None:
            ctk.CTkLabel(panel, text="Processos: instale psutil", text_color=PALETTE["yellow"],
                         font=ctk.CTkFont(size=10)).pack(pady=3)

        divider = ctk.CTkFrame(panel, fg_color=PALETTE["border"], height=1)
        divider.pack(fill="x", padx=13, pady=(1, 10))
        ctk.CTkLabel(panel, text="ABRIR POR PID", text_color=PALETTE["text_muted"],
                     font=ctk.CTkFont(size=9, weight="bold")).pack(anchor="w", padx=14)
        pid_row = ctk.CTkFrame(panel, fg_color="transparent")
        pid_row.pack(fill="x", padx=12, pady=(6, 12))
        self._pid_entry = self._entry(pid_row, tk.StringVar(), "Número do PID")
        self._pid_entry.pack(side="left", fill="x", expand=True)
        self._button(pid_row, "Localizar", self._find_manual_pid, accent=True, width=78).pack(side="left", padx=(7, 0))

    def _build_sources_panel(self, parent):
        panel = ctk.CTkFrame(parent, fg_color=PALETTE["panel"], corner_radius=14,
                             border_width=1, border_color=PALETTE["border"])
        panel.grid(row=0, column=1, sticky="nsew", padx=8)
        header = self._section_header(panel, "Fontes encontradas", "Abra um item para visualizar.")
        self._button(header, "Mapa", self._index_project, width=56, height=27).pack(side="right", pady=5)
        self._source_frame = ctk.CTkScrollableFrame(panel, fg_color="transparent", corner_radius=0,
                                                     scrollbar_button_color=PALETTE["border"],
                                                     scrollbar_button_hover_color=PALETTE["accent"])
        self._source_frame.pack(fill="both", expand=True, padx=5, pady=(0, 6))
        self._source_empty = ctk.CTkLabel(self._source_frame, text="A lista aparece aqui\napós uma busca ou extração.",
                                          justify="left", text_color=PALETTE["text_muted"],
                                          font=ctk.CTkFont(size=11))
        self._source_empty.pack(anchor="w", padx=12, pady=15)
        self._source_footer = ctk.CTkLabel(panel, text="Sem extração ativa", text_color=PALETTE["text_muted"],
                                           font=ctk.CTkFont(size=9), anchor="w")
        self._source_footer.pack(fill="x", padx=14, pady=(3, 11))

    def _build_editor_panel(self, parent):
        panel = ctk.CTkFrame(parent, fg_color=PALETTE["panel"], corner_radius=14,
                             border_width=1, border_color=PALETTE["border"])
        panel.grid(row=0, column=2, sticky="nsew", padx=(8, 0))
        panel.grid_rowconfigure(3, weight=1)
        panel.grid_columnconfigure(0, weight=1)

        bar = ctk.CTkFrame(panel, fg_color="transparent", height=48)
        bar.grid(row=0, column=0, sticky="ew", padx=9, pady=(7, 2))
        bar.grid_propagate(False)
        self._file_path_lbl = ctk.CTkLabel(bar, text="Nenhum arquivo aberto", text_color=PALETTE["text_muted"],
                                           font=ctk.CTkFont(family="Consolas", size=10), anchor="w")
        self._file_path_lbl.pack(side="left", fill="x", expand=True, padx=5)
        self._button(bar, "Copiar", self._copy_source, width=63, height=30).pack(side="right", padx=3)
        self._button(bar, "Salvar", self._save_source, width=63, height=30).pack(side="right", padx=3)

        search_row = ctk.CTkFrame(panel, fg_color=PALETTE["panel_soft"], corner_radius=9, height=39)
        search_row.grid(row=1, column=0, sticky="ew", padx=12, pady=(0, 8))
        search_row.grid_propagate(False)
        self._search_var = tk.StringVar()
        self._search_entry = self._entry(search_row, self._search_var, "Buscar neste arquivo…", height=29)
        self._search_entry.pack(
            side="left", fill="x", expand=True, padx=(7, 5), pady=5)
        self._search_entry.bind("<Return>", lambda _event: self._do_search())
        self._button(search_row, "Encontrar", self._do_search, width=77, height=28).pack(side="right", padx=6, pady=5)

        self._tabs_frame = ctk.CTkFrame(panel, fg_color="transparent", corner_radius=0, height=31)
        self._tabs_frame.grid_propagate(False)
        self._tabs_frame.grid(row=2, column=0, sticky="ew", padx=10, pady=(0, 4))
        self._tabs_frame.grid_columnconfigure(1, weight=1)
        self._tabs_container = ctk.CTkFrame(self._tabs_frame, fg_color="transparent", corner_radius=0)
        self._tabs_container.grid(row=0, column=1, sticky="ew")

        editor = ctk.CTkFrame(panel, fg_color=PALETTE["bg"], corner_radius=10)
        editor.grid(row=3, column=0, sticky="nsew", padx=12, pady=(0, 8))
        editor.grid_rowconfigure(0, weight=1)
        editor.grid_columnconfigure(1, weight=1)
        self._line_canvas = tk.Canvas(editor, width=48, bg=PALETTE["panel_soft"], bd=0,
                                      highlightthickness=0)
        self._line_canvas.grid(row=0, column=0, sticky="ns")
        scrollbar_y = tk.Scrollbar(editor, orient="vertical", width=12)
        scrollbar_y.grid(row=0, column=2, sticky="ns")
        scrollbar_x = tk.Scrollbar(editor, orient="horizontal")
        scrollbar_x.grid(row=1, column=1, sticky="ew")
        families = set(tkfont.families())
        font_name = next((name for name in ("JetBrains Mono", "Cascadia Code", "Consolas") if name in families), "Courier New")
        self._code_text = tk.Text(
            editor, font=(font_name, 11), bg=PALETTE["bg"], fg=PALETTE["text"],
            insertbackground=PALETTE["cyan"], selectbackground="#36477A", selectforeground="#FFFFFF",
            wrap="none", bd=0, highlightthickness=0, padx=12, pady=10,
            undo=False, yscrollcommand=scrollbar_y.set, xscrollcommand=scrollbar_x.set,
            state="disabled", cursor="xterm",
        )
        self._code_text.grid(row=0, column=1, sticky="nsew")
        scrollbar_y.config(command=self._sync_scroll)
        scrollbar_x.config(command=self._code_text.xview)
        for tag, color in TAG_COLORS.items():
            self._code_text.tag_configure(tag, foreground=color)
        self._code_text.tag_configure("search_hl", background=PALETTE["yellow"], foreground="#111111")
        self._code_text.bind("<Configure>", self._update_line_numbers)
        self._code_text.bind("<KeyRelease>", self._update_line_numbers)
        self._code_text.bind("<Control-f>", lambda event: self._focus_search())
        self._code_text.bind("<Control-s>", lambda event: self._save_source())
        self._code_text.bind("<MouseWheel>", self._wheel_line_numbers)

        self._welcome_panel = ctk.CTkFrame(
            panel, fg_color="#0D1424", corner_radius=12,
            border_width=1, border_color=PALETTE["border"],
        )
        self._welcome_panel.grid(row=3, column=0, sticky="nsew", padx=12, pady=(0, 8))
        for column in range(3):
            self._welcome_panel.grid_columnconfigure(column, weight=1, uniform="welcome")
        self._welcome_panel.grid_rowconfigure(3, weight=1)
        ctk.CTkLabel(self._welcome_panel, text="✦  UTILITY HUB  /  REVERSE ENGINEERING",
                     text_color=PALETTE["cyan"], font=ctk.CTkFont(size=10, weight="bold")).grid(
                         row=0, column=0, columnspan=3, sticky="w", padx=30, pady=(34, 12))
        ctk.CTkLabel(self._welcome_panel, text="Abra o binário.\nExplore o código.",
                     text_color=PALETTE["text"], justify="left",
                     font=ctk.CTkFont(size=27, weight="bold")).grid(
                         row=1, column=0, columnspan=3, sticky="w", padx=30)
        ctk.CTkLabel(
            self._welcome_panel,
            text="Analise qualquer executável, identifique a linguagem e o projeto provável, e exporte fontes, metadados e artefatos de reconstrução em uma pasta organizada.",
            text_color=PALETTE["text_dim"], justify="left", wraplength=420,
            font=ctk.CTkFont(size=12),
        ).grid(row=2, column=0, columnspan=3, sticky="w", padx=30, pady=(9, 21))

        steps = [
            ("01  PYTHON / EXECUTÁVEIS", "PyInstaller, py2exe, cx_Freeze, bytecode e arquivos ZIP anexados."),
            ("02  JAVA / .NET / ELECTRON", "JADX, ILSpy, APK/AAB/JAR e parser integrado de ASAR."),
            ("03  UNIVERSAL / RECONSTRUÇÃO", "Formato, linguagem e projeto provável; pseudocódigo nativo com IDA/Ghidra."),
        ]
        for column, (title, description) in enumerate(steps):
            card = ctk.CTkFrame(self._welcome_panel, fg_color=PALETTE["panel"], corner_radius=10,
                                border_width=1, border_color=PALETTE["border"])
            card.grid(row=3, column=column, sticky="nsew", padx=(30 if column == 0 else 5, 5 if column < 2 else 30), pady=4)
            ctk.CTkLabel(card, text=title, text_color=PALETTE["accent_hover"], anchor="w",
                         font=ctk.CTkFont(size=9, weight="bold")).pack(fill="x", padx=12, pady=(12, 5))
            ctk.CTkLabel(card, text=description, text_color=PALETTE["text_dim"], anchor="w",
                         justify="left", wraplength=145, font=ctk.CTkFont(size=9)).pack(
                             fill="x", padx=12, pady=(0, 12))
        welcome_actions = ctk.CTkFrame(self._welcome_panel, fg_color="transparent")
        welcome_actions.grid(row=4, column=0, columnspan=3, sticky="w", padx=25, pady=(17, 12))
        self._button(welcome_actions, "Abrir arquivo ou pacote", self._choose_file,
                     accent=True, width=190, height=39).pack(side="left", padx=5)
        self._button(welcome_actions, "Explorar projeto", self._choose_folder,
                     width=155, height=39).pack(side="left", padx=5)
        ctk.CTkLabel(
            self._welcome_panel,
            text="EXE  ·  DLL  ·  APK  ·  AAB  ·  JAR  ·  ASAR  ·  ZIP  ·  INSTALADORES",
            text_color=PALETTE["text_muted"], font=ctk.CTkFont(size=9),
        ).grid(row=5, column=0, columnspan=3, sticky="w", padx=30, pady=(0, 22))

        self._info_strip = ctk.CTkFrame(panel, fg_color="transparent", height=23)
        self._info_strip.grid(row=4, column=0, sticky="ew", padx=14, pady=(0, 6))
        self._info_lbl = ctk.CTkLabel(self._info_strip, text="", text_color=PALETTE["text_muted"],
                                      font=ctk.CTkFont(size=9), anchor="w")
        self._info_lbl.pack(side="left")
        self._strategy_lbl = ctk.CTkLabel(self._info_strip, text="", text_color=PALETTE["green"],
                                          font=ctk.CTkFont(size=9), anchor="e")
        self._strategy_lbl.pack(side="right")

    @staticmethod
    def _entry(parent, variable, placeholder, height=34):
        return ctk.CTkEntry(
            parent, textvariable=variable, placeholder_text=placeholder, height=height,
            corner_radius=9, fg_color=PALETTE["bg"], border_color=PALETTE["border"],
            text_color=PALETTE["text"], placeholder_text_color=PALETTE["text_muted"],
            font=ctk.CTkFont(size=10),
        )

    def _small_button(self, parent, text, command):
        return AnimatedButton(parent, text=text, command=command, width=72, height=27,
                             corner_radius=7, fg_color=PALETTE["card"], hover_color=PALETTE["card_hover"],
                             text_color=PALETTE["text_dim"], font=ctk.CTkFont(size=9))

    def _bind_card_activation(self, card, widgets, command):
        base_color = PALETTE["border"]

        def activate(_event=None):
            card.configure(border_color=PALETTE["cyan"], fg_color=PALETTE["card_hover"])
            self.after(115, lambda: card.configure(border_color=base_color, fg_color=PALETTE["card"]))
            self.after(40, command)
            return "break"

        def enter(_event=None):
            card.configure(fg_color=PALETTE["card_hover"], border_color=PALETTE["accent"])

        def leave(_event=None):
            card.configure(fg_color=PALETTE["card"], border_color=base_color)

        for widget in [card, *widgets]:
            widget.bind("<Button-1>", activate)
            widget.bind("<Enter>", enter)
            widget.bind("<Leave>", leave)

    @staticmethod
    def _card_children(parent):
        children = []
        for child in parent.winfo_children():
            children.append(child)
            children.extend(App._card_children(child))
        return children

    def _show_welcome(self):
        self._welcome_panel.grid()
        self._welcome_panel.lift()
        self._file_path_lbl.configure(text="Visão geral", text_color=PALETTE["cyan"])
        self._info_lbl.configure(text="O app identifica o formato e combina a saída de código com relatórios claros sobre o que foi recuperado.")
        self._strategy_lbl.configure(text="PRONTO PARA COMEÇAR")

    def _set_status(self, text: str, color: str = "text_dim", detail: Optional[str] = None):
        self._status_lbl.configure(text=text)
        self._status_dot.configure(text_color=PALETTE.get(color, color))
        if detail:
            self._footer_lbl.configure(text=detail)

    def _set_busy(self, busy: bool, message: Optional[str] = None):
        self._busy = busy
        if self._activity_bar is not None:
            if busy:
                self._activity_bar.start()
            else:
                self._activity_bar.stop()
                self._activity_bar.set(0)
        self._set_status(message or ("Processando…" if busy else "Pronto para começar"),
                         "yellow" if busy else "green")

    def _refresh_proc_list(self):
        if psutil is None:
            self._render_proc_list([])
            self._set_status("psutil não instalado", "yellow", "Instale com: pip install psutil")
            return
        self._set_status("Atualizando processos…", "yellow")
        threading.Thread(target=self._fetch_processes, daemon=True).start()

    def _fetch_processes(self):
        processes = SourceFinder.list_python_processes()
        self.after(0, lambda: self._render_proc_list(processes))

    def _render_proc_list(self, processes: list[dict]):
        self._proc_list = processes
        self._apply_filter()
        self._set_status(f"{len(processes)} processo(s) Python", "green")

    def _apply_filter(self, *_):
        if not hasattr(self, "_proc_frame"):
            return
        query = self._filter_var.get().lower().strip()
        visible = [item for item in self._proc_list if not query or query in str(item["pid"])
                   or query in item["name"].lower() or query in item.get("script", "").lower()]
        for widget in self._proc_frame.winfo_children():
            widget.destroy()
        if not visible:
            ctk.CTkLabel(self._proc_frame, text="Nenhum processo correspondente.",
                         text_color=PALETTE["text_muted"], font=ctk.CTkFont(size=10)).pack(anchor="w", padx=12, pady=14)
            return
        for process in visible:
            self._make_process_card(process)

    def _make_process_card(self, process: dict):
        card = ctk.CTkFrame(self._proc_frame, fg_color=PALETTE["card"], corner_radius=10,
                            border_width=1, border_color=PALETTE["border"])
        card.pack(fill="x", padx=5, pady=4)
        top = ctk.CTkFrame(card, fg_color="transparent")
        top.pack(fill="x", padx=10, pady=(8, 1))
        ctk.CTkLabel(top, text=f"PID {process['pid']}", text_color=PALETTE["cyan"],
                     font=ctk.CTkFont(family="Consolas", size=10, weight="bold")).pack(side="left")
        ctk.CTkLabel(top, text=f"● {process['status']}", text_color=PALETTE["green"],
                     font=ctk.CTkFont(size=9)).pack(side="right")
        ctk.CTkLabel(card, text=process["name"], text_color=PALETTE["text"], anchor="w",
                     font=ctk.CTkFont(size=11, weight="bold")).pack(fill="x", padx=10, pady=(2, 0))
        path = process.get("script") or ""
        if len(path) > 43:
            path = "…" + path[-42:]
        ctk.CTkLabel(card, text=path or "Caminho não identificado", text_color=PALETTE["text_muted"],
                     anchor="w", wraplength=240, justify="left",
                     font=ctk.CTkFont(family="Consolas", size=9)).pack(fill="x", padx=10, pady=(3, 8))
        self._bind_card_activation(card, self._card_children(card),
                                   lambda pid=process["pid"]: self._find_source(pid))

    def _find_manual_pid(self):
        raw = self._pid_entry.get().strip()
        if not raw.isdecimal():
            self._set_status("Informe um PID numérico", "red")
            return
        self._find_source(int(raw))

    def _find_source(self, pid: int):
        if self._busy:
            return
        self._set_busy(True, f"Procurando fonte do PID {pid}…")
        self._clear_editor("Buscando o arquivo principal do processo…")
        threading.Thread(target=self._find_source_worker, args=(pid,), daemon=True).start()

    def _find_source_worker(self, pid: int):
        try:
            result = SourceFinder.find_by_pid(pid, self._tool_paths)
        except Exception as exc:
            result = {"pid": pid, "name": "?", "source": None,
                      "error": f"Erro ao localizar a fonte: {exc}", "metadata": {}}
        self.after(0, lambda: self._display_process_result(result))

    def _display_process_result(self, result: dict):
        self._set_busy(False)
        if result.get("source") is None:
            error = result.get("error") or "Nenhuma fonte foi encontrada."
            self._clear_editor(error)
            self._set_status("Fonte não localizada", "red", error)
            self._info_lbl.configure(text=f"PID {result['pid']} • {result['name']}")
            self._strategy_lbl.configure(text="")
            return
        source = result["source"]
        path = result.get("file_path") or "?"
        self._current_source, self._current_path = source, path
        display = path if len(path) < 92 else "…" + path[-90:]
        self._file_path_lbl.configure(text=display, text_color=PALETTE["blue"])
        lines, chars = source.count("\n") + 1, len(source)
        meta = result.get("metadata", {})
        self._info_lbl.configure(text=f"PID {result['pid']} • {result['name']} • {lines:,} linhas • {chars:,} caracteres")
        self._strategy_lbl.configure(text=result.get("strategy") or "")
        self._lines_lbl.configure(text=f"{lines:,} linhas  ·  {chars:,} caracteres")
        self._load_code(source)
        self._set_source_entries([{"file": Path(path.split("::")[-1]).name, "saved_path": path,
                                   "source": source, "lines": lines,
                                   "method": result.get("strategy", "fonte") }],
                                 f"Fonte principal • usuário: {meta.get('user', '?')}")
        self._set_status("Fonte localizada", "green", path)

    def _choose_file(self):
        path = filedialog.askopenfilename(
            title="Abrir fonte, pacote ou executável",
            filetypes=[("Python / pacote / binário", "*.py *.pyw *.pyc *.zip *.pyz *.whl *.egg *.pex *.jar *.apk *.aab *.asar *.dex *.exe *.dll *.pyd *.sys *.ocx *.com *.so *.dylib *.msi *.cab *.appx *.msix *.7z *.rar *.iso *.wim *.tar *.tgz *.gz *.bz2 *.xz"),
                       ("Todos os arquivos", "*.*")],
        )
        if path:
            self._begin_extraction(path)

    def _choose_batch_files(self):
        targets = filedialog.askopenfilenames(
            title="Selecione vários executáveis, fontes ou pacotes",
            filetypes=[("Executáveis, fontes e pacotes",
                        "*.py *.pyw *.pyc *.pyz *.zip *.whl *.egg *.pex *.jar *.apk *.aab *.asar *.dex "
                        "*.exe *.dll *.pyd *.sys *.ocx *.com *.so *.dylib *.msi *.cab *.appx *.msix "
                        "*.7z *.rar *.iso *.wim *.tar *.tgz *.gz *.bz2 *.xz"),
                       ("Todos os arquivos", "*.*")],
        )
        if targets:
            self._begin_batch_extraction(list(targets))

    def _begin_batch_extraction(self, targets: list[str]):
        if self._busy:
            return
        normalized = list(dict.fromkeys(str(Path(item).expanduser().resolve()) for item in targets))
        normalized = [item for item in normalized if Path(item).is_file()]
        if not normalized:
            messagebox.showerror("Extração em lote", "Nenhum arquivo selecionado ainda está disponível.", parent=self)
            return
        if len(normalized) == 1:
            self._begin_extraction(normalized[0])
            return
        install_missing_tools = False
        pyinstaller_targets = [
            target for target in normalized
            if SourceFinder._is_binary_target(target) and SourceFinder._has_pyinstaller_cookie(target)
            and (not SourceFinder._resolve_tool("pyinstaller", self._tool_paths)
                 or not SourceFinder._resolve_tool("pyc_decompiler", self._tool_paths))
        ]
        if pyinstaller_targets:
            install_missing_tools = messagebox.askyesno(
                "Preparar motores Python",
                f"{len(pyinstaller_targets)} executável(is) usam PyInstaller e precisam de motores ausentes.\n\n"
                "Baixar os motores oficiais do GitHub, verificar os SHA-256 e instalá-los uma vez "
                "na pasta de ferramentas do seu usuário? Os arquivos selecionados permanecem no computador.",
                parent=self,
            )
            if not install_missing_tools:
                self._set_status("O lote seguirá sem baixar os motores ausentes", "yellow")
        output_root = filedialog.askdirectory(title="Escolha a pasta para o resultado do lote", parent=self)
        if not output_root:
            return
        self._set_busy(True, f"Preparando lote de {len(normalized)} arquivos…")
        self._clear_editor("Cada item será processado pelo motor correspondente e salvo em uma subpasta.")
        self._set_source_entries([], "Extração em lote em andamento…")
        threading.Thread(
            target=self._batch_extraction_worker,
            args=(normalized, output_root, install_missing_tools),
            daemon=True,
        ).start()

    def _batch_extraction_worker(self, targets: list[str], output_root: str,
                                 install_missing_tools: bool = False):
        job_id = None
        batch_directory: Optional[Path] = None
        if self._history:
            try:
                job_id = self._history.start(
                    "extração em lote", targets[0], tools=self._tool_paths,
                    metadata={"targets": targets, "item_count": len(targets)},
                )
            except (OSError, RuntimeError, ValueError) as exc:
                self._history_error = str(exc)
        try:
            batch_directory = SourceFinder._new_output_directory(Path(output_root), "utility_hub_lote")
            files: list[dict] = []
            artifacts: list[dict] = []
            failures: list[dict] = []
            items: list[dict] = []
            source_count = partial_source_count = complete_source_count = 0

            for ordinal, target in enumerate(targets, start=1):
                target_path = Path(target)
                slug = re.sub(r"[^A-Za-z0-9._-]+", "_", target_path.stem).strip("._-")[:52] or "arquivo"
                if slug.upper() in {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)),
                                   *(f"LPT{i}" for i in range(1, 10))}:
                    slug = f"arquivo_{slug}"
                target_root = batch_directory / f"{ordinal:02d}_{slug}"
                target_label = f"{ordinal}/{len(targets)} · {target_path.name}"

                def progress(message: str, label: str = target_label, root: Path = batch_directory):
                    self.after(0, lambda value=message, current=label, destination=root:
                               self._set_status(f"{current}  ·  {value}", "yellow", str(destination)))

                try:
                    target_root.mkdir(parents=True, exist_ok=False)
                    if SourceFinder._is_binary_target(target_path):
                        result = SourceFinder.extract_binary(
                            target_path, target_root, self._tool_paths, progress,
                            install_missing_tools=install_missing_tools,
                        )
                    else:
                        result = SourceFinder.extract_target(target_path, target_root, progress, self._tool_paths)
                    subdirectory = Path(result["destination"]).resolve()
                    relative_root = PurePosixPath(subdirectory.relative_to(batch_directory).as_posix())
                    report = result.get("manifest", {})
                    item_files = report.get("files", [])
                    item_artifacts = report.get("artifacts", [])
                    item_failures = report.get("failures", [])

                    def qualify(entry: dict) -> dict:
                        row = dict(entry)
                        relative_file = PurePosixPath(str(row.get("file", "")).replace("\\", "/"))
                        row["file"] = (relative_root / relative_file).as_posix()
                        row["batch_target"] = target
                        return row

                    files.extend(qualify(entry) for entry in item_files)
                    artifacts.extend(qualify(entry) for entry in item_artifacts)
                    for entry in item_failures:
                        failures.append({**entry, "batch_target": target})
                    item_sources = max(0, int(report.get("source_count", 0)))
                    item_partial = max(0, int(report.get("partial_source_count", 0)))
                    item_failed = max(int(report.get("failed_count", 0)), len(item_failures))
                    for missing_detail in range(max(0, item_failed - len(item_failures))):
                        failures.append({
                            "file": target,
                            "reason": "O relatório do item registra uma limitação sem detalhe individual.",
                            "batch_target": target,
                        })
                    source_count += item_sources
                    partial_source_count += item_partial
                    complete_source_count += max(0, item_sources - item_partial)
                    items.append({
                        "target": target,
                        "output": relative_root.as_posix(),
                        "status": "partial" if item_failed else "completed",
                        "binary_type": report.get("binary_type", target_path.suffix.upper().lstrip(".")),
                        "method": report.get("method", "extração por formato"),
                        "source_count": item_sources,
                        "artifact_count": len(item_artifacts),
                        "failed_count": item_failed,
                    })
                except Exception as exc:
                    reason = f"{type(exc).__name__}: {exc}"
                    failures.append({"file": target, "reason": reason, "batch_target": target})
                    items.append({
                        "target": target, "output": target_root.name, "status": "failed",
                        "binary_type": target_path.suffix.upper().lstrip(".") or "arquivo",
                        "method": "extração não concluída", "source_count": 0,
                        "artifact_count": 0, "failed_count": 1, "error": reason,
                    })

            manifest = {
                "app": APP_NAME,
                "created_at": _dt.datetime.now().astimezone().isoformat(timespec="seconds"),
                "target": f"Lote com {len(targets)} arquivos",
                "targets": targets,
                "output": str(batch_directory),
                "binary_type": f"Lote de {len(targets)} arquivos",
                "method": "extração individual com motores selecionados pelo formato",
                "source_count": source_count,
                "complete_source_count": complete_source_count,
                "partial_source_count": partial_source_count,
                "artifact_count": len(artifacts),
                "failed_count": len(failures),
                "files": files,
                "artifacts": artifacts,
                "failures": failures,
                "items": items,
            }
            (batch_directory / "manifest.json").write_text(
                json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
            report_lines = [
                f"{APP_NAME} — relatório de extração em lote",
                f"Arquivos selecionados: {len(targets)}",
                f"Fontes recuperadas: {source_count} ({complete_source_count} completas, {partial_source_count} parciais)",
                f"Artefatos preservados: {len(artifacts)}",
                f"Itens com limitações: {len(failures)}",
                f"Destino: {batch_directory}",
                "",
                "RESULTADOS POR ARQUIVO",
            ]
            for item in items:
                report_lines.append(
                    f"[{item['status'].upper()}] {item['target']} — {item['binary_type']} — "
                    f"{item['source_count']} fonte(s), {item['artifact_count']} artefato(s) — "
                    f"{item['output']}"
                )
                if item.get("error"):
                    report_lines.append(f"  Erro: {item['error']}")
            if failures:
                report_lines.extend(["", "LIMITAÇÕES E FALHAS"])
                report_lines.extend(f"- {row.get('file', row.get('batch_target', 'item'))}: {row.get('reason', 'item não recuperado')}"
                                    for row in failures)
            (batch_directory / "relatorio.txt").write_text("\n".join(report_lines) + "\n", encoding="utf-8")
            self._history_finish(
                job_id,
                status="partial" if failures else "completed",
                output_path=batch_directory,
                source_count=source_count,
                artifact_count=len(artifacts),
                failure_count=len(failures),
                metadata={"targets": targets, "item_count": len(targets)},
            )
            result = {"destination": str(batch_directory), "manifest": manifest}
            self.after(0, lambda value=result: self._display_extraction(value))
        except Exception as exc:
            self._history_finish(job_id, status="failed", error=str(exc))
            self.after(0, lambda error=str(exc): self._extraction_failed(error))

    def _choose_folder(self):
        path = filedialog.askdirectory(title="Escolha a pasta do projeto Python")
        if path:
            self._begin_extraction(path)

    def _missing_binary_engines(self, target: str) -> list[str]:
        """List engines that would materially improve this binary's extraction."""
        missing: list[str] = []
        if not SourceFinder._is_binary_target(target):
            return missing
        if (SourceFinder._has_pyinstaller_cookie(target)
                and (not SourceFinder._resolve_tool("pyinstaller", self._tool_paths)
                     or not SourceFinder._resolve_tool("pyc_decompiler", self._tool_paths))):
            missing.append("extrator PyInstaller e descompilador .pyc")
        try:
            is_dotnet = (SourceFinder._is_managed_pe(target)
                         or SourceFinder._managed_apphost_assembly(target) is not None)
            if is_dotnet and not SourceFinder._resolve_tool("ilspy", self._tool_paths):
                missing.append("ILSpy para reconstruir o código C#")
        except OSError:
            pass
        if (Path(target).suffix.lower() in {".apk", ".aab", ".jar", ".dex"}
                and not SourceFinder._resolve_tool("jadx", self._tool_paths)):
            missing.append("JADX para reconstruir o código Java")
        return missing

    def _begin_extraction(self, target: str):
        if self._busy:
            return
        install_missing_tools = False
        missing_engines = self._missing_binary_engines(target)
        if missing_engines:
            install_missing_tools = messagebox.askyesno(
                "Preparar motores de recuperação",
                "Um ou mais motores necessários não estão instalados:\n\n"
                + "\n".join(f"• {item}" for item in missing_engines)
                + "\n\nBaixar os motores oficiais e instalá-los uma vez na pasta de "
                  "ferramentas do usuário? O arquivo escolhido permanece no computador.",
                parent=self,
            )
            if not install_missing_tools:
                self._set_status("O arquivo será analisado com os motores já instalados", "yellow")
        output_root = filedialog.askdirectory(title="Escolha onde salvar a extração")
        if not output_root:
            return
        self._set_busy(True, "Preparando a extração…")
        self._clear_editor("Preparando arquivos e preservando a estrutura de pastas…")
        self._set_source_entries([], "Extração em andamento…")
        threading.Thread(
            target=self._extraction_worker,
            args=(target, output_root, install_missing_tools),
            daemon=True,
        ).start()

    def _extraction_worker(self, target: str, output_root: str, install_missing_tools: bool = False):
        job_id = None
        if self._history:
            try:
                job_id = self._history.start(
                    "extração", target, tools=self._tool_paths,
                    metadata={"install_missing_tools": bool(install_missing_tools)},
                )
            except (OSError, RuntimeError, ValueError) as exc:
                self._history_error = str(exc)
        try:
            progress = lambda message: self.after(0, lambda value=message: self._set_status(value, "yellow"))
            if SourceFinder._is_binary_target(target):
                result = SourceFinder.extract_binary(
                    target, output_root, self._tool_paths, progress,
                    install_missing_tools=install_missing_tools,
                )
            else:
                result = SourceFinder.extract_target(target, output_root, progress, self._tool_paths)
            manifest = result.get("manifest", {})
            failures = manifest.get("failed_count", 0)
            self._history_finish(
                job_id,
                status="partial" if failures else "completed",
                output_path=result.get("destination"),
                source_count=manifest.get("source_count", 0),
                artifact_count=manifest.get("artifact_count", len(manifest.get("artifacts", []))),
                failure_count=failures,
                metadata={"binary_type": manifest.get("binary_type"), "method": manifest.get("method")},
            )
            self.after(0, lambda: self._display_extraction(result))
        except Exception as exc:
            self._history_finish(job_id, status="failed", error=str(exc))
            self.after(0, lambda error=str(exc): self._extraction_failed(error))

    def _extraction_failed(self, error: str):
        self._set_busy(False)
        self._set_status("Extração não concluída", "red", error)
        self._clear_editor(f"Não foi possível concluir a extração.\n\n{error}")
        self._set_source_entries([], "A extração não gerou arquivos.")

    def _display_extraction(self, result: dict):
        self._set_busy(False)
        manifest = result["manifest"]
        self._last_extraction = result
        self._last_output_directory = result.get("destination")
        universal = manifest.get("universal")
        self._last_universal = universal if isinstance(universal, dict) and universal.get("ok") else None
        if getattr(self, "_open_output_btn", None) is not None:
            self._open_output_btn.configure(state="normal")
        if getattr(self, "_universal_btn", None) is not None:
            self._universal_btn.configure(state="normal" if self._last_universal else "disabled")
        entries = []
        for item in manifest["files"]:
            entries.append({**item, "saved_path": str(Path(result["destination"]) / Path(item["file"]))})
        artifacts = manifest.get("artifacts", [])
        for item in artifacts:
            entries.append({
                **item,
                "saved_path": str(Path(result["destination"]) / Path(item["file"])),
                "binary_artifact": True,
            })
        footer = f"{manifest['source_count']} fonte(s)"
        partial_count = int(manifest.get("partial_source_count", 0))
        if partial_count:
            footer += f" • {partial_count} descompilação(ões) parcial(is)"
        if artifacts:
            footer += f" • {len(artifacts)} bytecode(s) preservado(s)"
        if self._last_universal:
            footer += f" • análise universal: {self._last_universal.get('stats', {}).get('artifacts', 0)} artefato(s)"
        if manifest["failed_count"]:
            footer += f" • {manifest['failed_count']} item(ns) com limitações"
        self._set_source_entries(entries, footer)
        if entries:
            self._open_source_entry(entries[0])
        else:
            self._clear_editor("Nenhum arquivo de código foi recuperado.\n\nConsulte relatorio.txt para ver os itens analisados e o motivo de cada falha.")
        self._set_status(
            f"Extração concluída • {manifest['source_count']} fonte(s) • "
            f"{partial_count} parcial(is) • {len(artifacts)} artefato(s)",
            "yellow" if partial_count or not entries else "green", result["destination"],
        )
        if manifest["failed_count"]:
            self._info_lbl.configure(text=f"{manifest['failed_count']} item(ns) sem recuperação • veja relatorio.txt")
        elif self._last_universal:
            self._info_lbl.configure(
                text=f"{self._last_universal.get('language_label') or manifest.get('binary_type', 'binário')} • "
                     f"{self._last_universal.get('project_type') or 'análise concluída'} • "
                     f"{manifest.get('source_count', 0)} fonte(s) recuperada(s)")
        elif manifest.get("binary_type"):
            self._info_lbl.configure(text=f"{manifest['binary_type']} • {manifest.get('method', 'análise concluída')}")
        else:
            self._info_lbl.configure(text=f"{manifest['source_count']} arquivo(s) de fonte recuperados")

    def _open_last_output_folder(self):
        destination = self._last_output_directory
        if not destination or not Path(destination).is_dir():
            self._set_status("Pasta de resultado não encontrada", "red")
            return
        try:
            if os.name == "nt":
                os.startfile(str(destination))
            elif sys.platform == "darwin":
                subprocess.Popen(["open", str(destination)])
            else:
                subprocess.Popen(["xdg-open", str(destination)])
        except OSError as exc:
            self._set_status("Não foi possível abrir a pasta", "red", str(exc))

    @staticmethod
    def _open_path(path):
        target = Path(path)
        try:
            if os.name == "nt":
                os.startfile(str(target))
            elif sys.platform == "darwin":
                subprocess.Popen(["open", str(target)])
            else:
                subprocess.Popen(["xdg-open", str(target)])
        except OSError:
            pass

    def _universal_analyze_file(self):
        if self._busy:
            return
        if universal_engine is None:
            messagebox.showerror(
                "Análise universal",
                "O módulo universal_recovery.py não está disponível. Mantenha-o na mesma pasta do aplicativo.",
                parent=self,
            )
            return
        path = filedialog.askopenfilename(
            title="Análise universal de qualquer executável",
            filetypes=[("Executáveis, pacotes e binários",
                        "*.exe *.dll *.pyd *.sys *.ocx *.com *.so *.dylib *.bin "
                        "*.jar *.apk *.aab *.dex *.asar *.pyc *.msi *.cab *.appx *.msix *.zip"),
                       ("Todos os arquivos", "*.*")],
        )
        if not path:
            return
        output_root = filedialog.askdirectory(title="Escolha onde salvar a análise universal")
        if not output_root:
            return
        self._set_busy(True, "Preparando a análise universal…")
        self._clear_editor(
            "O motor universal examina formato, linguagem, metadados, strings, recursos "
            "e gera os artefatos de reconstrução.")
        self._set_source_entries([], "Análise universal em andamento…")
        threading.Thread(
            target=self._universal_analysis_worker,
            args=(path, output_root),
            daemon=True,
        ).start()

    def _universal_analysis_worker(self, target: str, output_root: str):
        try:
            destination = SourceFinder._new_output_directory(Path(output_root), "utility_hub_universal")

            def progress(message: str) -> None:
                self.after(0, lambda value=message, root=str(destination):
                           self._set_status(value, "yellow", root))

            report = universal_engine.analyze(
                target, destination / "analise_universal",
                progress=progress,
                probe_symbols=True,
                extract_artifacts=True,
            )
            payload = report.to_dict()
            self.after(0, lambda data=payload, root=str(destination):
                       self._display_universal_result(target, root, data))
        except Exception as exc:
            error = str(exc)
            self.after(0, lambda value=error: self._extraction_failed(f"Análise universal: {value}"))

    def _display_universal_result(self, target: str, destination: str, payload: dict):
        self._set_busy(False)
        classification = payload.get("classification") or {}
        stats = payload.get("stats") or {}
        universal_directory = Path(destination) / "analise_universal"
        summary = {
            "ok": True,
            "target": target,
            "directory": str(universal_directory),
            "report_html": str(universal_directory / "relatorio.html"),
            "report_markdown": str(universal_directory / "relatorio.md"),
            "report_json": str(universal_directory / "relatorio.json"),
            "classification": classification,
            "language": classification.get("language", ""),
            "language_label": classification.get("language_label", ""),
            "confidence": classification.get("confidence", 0),
            "project_type": classification.get("project_type", ""),
            "build_system": classification.get("build_system", ""),
            "target_framework": classification.get("target_framework", ""),
            "detections": payload.get("detections", []),
            "stats": stats,
            "recommendations": payload.get("recommendations", []),
            "warnings": payload.get("warnings", []),
        }
        self._last_universal = summary
        self._last_output_directory = destination
        if getattr(self, "_open_output_btn", None) is not None:
            self._open_output_btn.configure(state="normal")
        if getattr(self, "_universal_btn", None) is not None:
            self._universal_btn.configure(state="normal")
        lines = [
            "ANÁLISE UNIVERSAL CONCLUÍDA",
            "",
            f"Alvo: {target}",
            f"Linguagem: {classification.get('language_label') or '—'} "
            f"({classification.get('confidence', 0)}% de confiança)",
            f"Projeto provável: {classification.get('project_type') or '—'}",
            f"Sistema de build: {classification.get('build_system') or '—'}",
            f"Target framework: {classification.get('target_framework') or '—'}",
            "",
            f"Strings: {stats.get('strings', 0):,}  ·  imports: {stats.get('imports', 0):,}  ·  "
            f"recursos: {stats.get('resources', 0):,}  ·  artefatos: {stats.get('artifacts', 0):,}",
            f"Pacote: {universal_directory}",
            "",
            "Detecções:",
        ]
        for item in summary["detections"][:24]:
            lines.append(f"  · {item.get('label', '?')} — {item.get('confidence', 0)}% "
                         f"({item.get('category', '')})")
        if summary["warnings"]:
            lines.extend(["", "Avisos:"])
            lines.extend(f"  ! {warning}" for warning in summary["warnings"][:12])
        self._clear_editor("\n".join(lines))
        self._set_source_entries([], f"Análise universal • {stats.get('artifacts', 0)} artefato(s)")
        self._set_status(
            f"Análise universal concluída • {classification.get('language_label') or 'formato'} • "
            f"{stats.get('artifacts', 0)} artefato(s)",
            "green", destination,
        )
        self._info_lbl.configure(
            text=f"{classification.get('project_type') or 'binário'} • relatório universal disponível")
        self._open_universal_report()

    def _open_universal_report(self):
        summary = getattr(self, "_last_universal", None)
        if not summary or not summary.get("ok"):
            messagebox.showinfo(
                "Relatório universal",
                "Faça uma extração primeiro. A análise universal é gerada automaticamente "
                "para cada binário extraído.",
                parent=self,
            )
            return
        self._show_universal_report(summary)

    @staticmethod
    def _render_markdown_textbox(textbox, content: str) -> None:
        """Render headings, bullets, rules and inline emphasis into a CTkTextbox."""
        widget = getattr(textbox, "_textbox", None)
        if widget is None:
            textbox.insert("1.0", content)
            return
        widget.tag_configure("h1", foreground=PALETTE["accent_hover"],
                             font=("Segoe UI", 15, "bold"), spacing1=14, spacing3=6)
        widget.tag_configure("h2", foreground=PALETTE["cyan"],
                             font=("Segoe UI", 12, "bold"), spacing1=10, spacing3=4)
        widget.tag_configure("h3", foreground=PALETTE["blue"],
                             font=("Segoe UI", 10, "bold"), spacing1=8, spacing3=2)
        widget.tag_configure("bold", foreground=PALETTE["text"])
        widget.tag_configure("code", foreground=PALETTE["yellow"],
                             background=PALETTE["panel_soft"])
        widget.tag_configure("bullet", foreground=PALETTE["accent_hover"])
        widget.tag_configure("rule", foreground=PALETTE["border"])
        widget.tag_configure("muted", foreground=PALETTE["text_muted"])
        in_code = False
        for raw_line in content.splitlines():
            stripped = raw_line.strip()
            if stripped.startswith("```"):
                in_code = not in_code
                continue
            if in_code:
                widget.insert("end", raw_line + "\n", ("code",))
                continue
            if not stripped:
                widget.insert("end", "\n")
                continue
            if stripped.startswith("#"):
                level = len(stripped) - len(stripped.lstrip("#"))
                title = stripped[level:].strip()
                widget.insert("end", title + "\n", (f"h{min(level, 3)}",))
                continue
            if stripped.startswith(("- ", "* ")):
                widget.insert("end", "  • ", ("bullet",))
                stripped = stripped[2:]
            elif stripped.startswith("> "):
                widget.insert("end", "  " + stripped[2:] + "\n", ("muted",))
                continue
            elif stripped in {"---", "***", "___"}:
                widget.insert("end", "─" * 60 + "\n", ("rule",))
                continue
            for part in re.split(r"(\*\*[^*]+\*\*|`[^`]+`)", stripped):
                if not part:
                    continue
                if part.startswith("**") and part.endswith("**") and len(part) > 4:
                    widget.insert("end", part[2:-2], ("bold",))
                elif part.startswith("`") and part.endswith("`") and len(part) > 2:
                    widget.insert("end", part[1:-1], ("code",))
                else:
                    widget.insert("end", part)
            widget.insert("end", "\n")

    def _show_universal_report(self, summary: dict):
        directory = Path(summary.get("directory") or "")
        markdown_path = Path(summary.get("report_markdown") or "")
        window = ctk.CTkToplevel(self)
        window.title("Utility Hub · Análise universal")
        width = min(1180, max(880, window.winfo_screenwidth() - 160))
        height = min(820, max(600, window.winfo_screenheight() - 120))
        x = max(0, (window.winfo_screenwidth() - width) // 2)
        y = max(0, (window.winfo_screenheight() - height) // 3)
        window.geometry(f"{width}x{height}+{x}+{y}")
        window.minsize(760, 520)
        window.configure(fg_color=PALETTE["bg"])
        window.transient(self)
        window.grid_columnconfigure(0, weight=1)
        window.grid_rowconfigure(2, weight=1)

        classification = summary.get("classification") or {}
        stats = summary.get("stats") or {}
        header = ctk.CTkFrame(window, fg_color=PALETTE["panel"], corner_radius=12)
        header.grid(row=0, column=0, sticky="ew", padx=15, pady=(15, 8))
        ctk.CTkLabel(header, text="ANÁLISE UNIVERSAL  /  RECONSTRUÇÃO", text_color=PALETTE["cyan"],
                     font=ctk.CTkFont(size=10, weight="bold")).pack(anchor="w", padx=16, pady=(12, 3))
        title = (f"{classification.get('language_label') or 'Formato não identificado'} · "
                 f"{classification.get('project_type') or 'binário'}")
        ctk.CTkLabel(header, text=title, text_color=PALETTE["text"], anchor="w",
                     font=ctk.CTkFont(size=16, weight="bold")).pack(fill="x", padx=16)
        ctk.CTkLabel(header, text=str(summary.get("target") or directory),
                     text_color=PALETTE["text_muted"], anchor="w",
                     font=ctk.CTkFont(family="Consolas", size=9)).pack(fill="x", padx=16, pady=(4, 0))
        chips = ctk.CTkFrame(header, fg_color="transparent")
        chips.pack(fill="x", padx=16, pady=(9, 12))
        chips_data = (
            ("Confiança", f"{classification.get('confidence', 0)}%", PALETTE["green"]),
            ("Build", classification.get("build_system") or "—", PALETTE["blue"]),
            ("Framework", classification.get("target_framework") or "—", PALETTE["accent_hover"]),
            ("Artefatos", f"{stats.get('artifacts', 0):,}", PALETTE["yellow"]),
            ("Detecções", f"{len(summary.get('detections', [])):,}", PALETTE["cyan"]),
            ("Strings", f"{stats.get('strings', 0):,}", PALETTE["text_dim"]),
        )
        for label, value, color in chips_data:
            chip = ctk.CTkFrame(chips, fg_color=PALETTE["panel_soft"], corner_radius=8,
                                border_width=1, border_color=PALETTE["border"])
            chip.pack(side="left", padx=(0, 7))
            ctk.CTkLabel(chip, text=label.upper(), text_color=PALETTE["text_muted"],
                         font=ctk.CTkFont(size=8, weight="bold")).pack(anchor="w", padx=10, pady=(6, 0))
            ctk.CTkLabel(chip, text=str(value), text_color=color,
                         font=ctk.CTkFont(size=11, weight="bold")).pack(anchor="w", padx=10, pady=(0, 6))

        body = ctk.CTkFrame(window, fg_color=PALETTE["panel"], corner_radius=10)
        body.grid(row=2, column=0, sticky="nsew", padx=15, pady=5)
        body.grid_columnconfigure(0, weight=1)
        body.grid_rowconfigure(0, weight=1)
        content = ""
        try:
            content = markdown_path.read_text(encoding="utf-8", errors="replace")[:400_000]
        except OSError as exc:
            content = f"Não foi possível ler o relatório em Markdown:\n{exc}"
        report_text = ctk.CTkTextbox(
            body, fg_color=PALETTE["bg"], text_color=PALETTE["text_dim"],
            font=ctk.CTkFont(family="Consolas", size=10), wrap="word",
        )
        report_text.grid(row=0, column=0, sticky="nsew", padx=10, pady=10)
        self._render_markdown_textbox(report_text, content)
        report_text.configure(state="disabled")

        footer = ctk.CTkFrame(window, fg_color=PALETTE["panel"], corner_radius=10)
        footer.grid(row=3, column=0, sticky="ew", padx=15, pady=(6, 14))
        ctk.CTkLabel(
            footer,
            text="Relatórios HTML, Markdown, JSON e os artefatos de reconstrução estão na pasta da extração.",
            text_color=PALETTE["text_muted"], font=ctk.CTkFont(size=9),
        ).pack(side="left", padx=14, pady=10)
        self._button(footer, "Fechar", window.destroy, width=92, height=32).pack(
            side="right", padx=(4, 12), pady=8)
        self._button(footer, "Abrir pasta", lambda: self._open_path(directory),
                     width=108, height=32).pack(side="right", padx=4, pady=8)
        self._button(footer, "Abrir HTML", lambda: self._open_path(summary.get("report_html", "")),
                     accent=True, width=108, height=32).pack(side="right", padx=4, pady=8)
        window.after(80, window.lift)

    def _verify_last_extraction(self):
        if self._verification_running:
            self._set_status("A verificação da extração já está em andamento", "yellow")
            return
        result = self._last_extraction
        if not result:
            messagebox.showinfo("Verificar extração", "Faça uma extração antes de verificar os arquivos gerados.", parent=self)
            return
        self._verification_running = True
        self._set_status("Conferindo caminhos, tamanhos e sintaxe Python…", "yellow", result.get("destination"))
        verifier = ExtractionVerifier()

        def progress(event: dict):
            completed = int(event.get("completed", 0))
            total = max(1, int(event.get("total", 0)))
            if completed == total or completed % 50 == 0:
                message = f"Verificando arquivos… {completed:,}/{total:,} · {event.get('verified', 0):,} presentes"
                self.after(0, lambda value=message: self._set_status(value, "yellow", result.get("destination")))

        threading.Thread(
            target=self._verify_extraction_worker,
            args=(result, verifier, progress),
            daemon=True,
        ).start()

    def _verify_extraction_worker(self, result: dict, verifier: ExtractionVerifier, progress):
        try:
            report = verifier.verify(result, progress=progress)
            self.after(0, lambda value=report: self._show_verification_report(value))
        except Exception as exc:
            self.after(0, lambda error=str(exc): self._verification_failed(error, result.get("destination", "")))

    def _verification_failed(self, error: str, destination: str):
        self._verification_running = False
        self._set_status(f"Verificação falhou: {error}", "red", destination)
        messagebox.showerror("Verificar extração", error, parent=self)

    def _show_verification_report(self, report: VerificationReport):
        self._verification_running = False
        summary = report.summary()
        window = ctk.CTkToplevel(self)
        window.title("Utility Hub · Verificação da extração")
        width = min(1080, max(800, window.winfo_screenwidth() - 120))
        height = min(730, max(530, window.winfo_screenheight() - 130))
        window.geometry(f"{width}x{height}")
        window.minsize(720, 490)
        window.configure(fg_color=PALETTE["bg"])
        window.grid_columnconfigure(0, weight=1)
        window.grid_rowconfigure(1, weight=1)

        header = ctk.CTkFrame(window, fg_color=PALETTE["panel"], corner_radius=12)
        header.grid(row=0, column=0, sticky="ew", padx=15, pady=(15, 8))
        ctk.CTkLabel(header, text="VERIFICAÇÃO DA EXTRAÇÃO", text_color=PALETTE["cyan"],
                     font=ctk.CTkFont(size=10, weight="bold")).pack(anchor="w", padx=15, pady=(11, 3))
        ctk.CTkLabel(header, text=report.output_directory, text_color=PALETTE["text"], anchor="w",
                     font=ctk.CTkFont(size=11, weight="bold")).pack(fill="x", padx=15)
        ctk.CTkLabel(
            header,
            text=(f"{summary['verified_count']:,} arquivos presentes  ·  {summary['missing_count']:,} ausentes  ·  "
                  f"{summary['size_mismatch_count']:,} tamanhos divergentes  ·  "
                  f"{summary['syntax_error_count']:,} erros Python  ·  {summary['failure_count']:,} limitações originais"),
            text_color=PALETTE["text_dim"], anchor="w", font=ctk.CTkFont(size=10),
        ).pack(fill="x", padx=15, pady=(5, 11))

        body = ctk.CTkFrame(window, fg_color=PALETTE["panel"], corner_radius=10)
        body.grid(row=1, column=0, sticky="nsew", padx=15, pady=5)
        body.grid_columnconfigure(0, weight=1)
        body.grid_columnconfigure(1, weight=1)
        body.grid_rowconfigure(0, weight=1)
        finding_list = tk.Listbox(
            body, bg=PALETTE["bg"], fg=PALETTE["text"], selectbackground=PALETTE["accent"],
            selectforeground="#FFFFFF", activestyle="none", relief="flat", bd=0,
            font=("Consolas", 9), exportselection=False,
        )
        finding_list.grid(row=0, column=0, sticky="nsew", padx=(9, 0), pady=9)
        list_scroll = tk.Scrollbar(body, orient="vertical", command=finding_list.yview)
        list_scroll.grid(row=0, column=0, sticky="nse", padx=(0, 3), pady=9)
        finding_list.configure(yscrollcommand=list_scroll.set)
        detail_text = ctk.CTkTextbox(body, fg_color=PALETTE["bg"], text_color=PALETTE["text_dim"],
                                     font=ctk.CTkFont(family="Consolas", size=9), wrap="word")
        detail_text.grid(row=0, column=1, sticky="nsew", padx=(6, 9), pady=9)
        detail_text.configure(state="disabled")
        for item in report.findings:
            location = item.path or "extração"
            finding_list.insert("end", f"[{item.severity.upper():<7}] {item.code:<8} {location} · {item.message}")

        def selected_finding(_event=None):
            selection = finding_list.curselection()
            if not selection or selection[0] >= len(report.findings):
                return
            item = report.findings[selection[0]]
            content = [item.message]
            if item.path:
                content.extend(["", f"Arquivo: {item.path}"])
            if item.expected:
                content.append(f"Esperado: {item.expected}")
            if item.observed:
                content.append(f"Encontrado: {item.observed}")
            detail_text.configure(state="normal")
            detail_text.delete("1.0", "end")
            detail_text.insert("1.0", "\n".join(content))
            detail_text.configure(state="disabled")

        def open_selected(_event=None):
            selection = finding_list.curselection()
            if not selection or selection[0] >= len(report.findings):
                return
            item = report.findings[selection[0]]
            if not item.path:
                return
            root = Path(report.output_directory).resolve()
            source_path = root.joinpath(*item.path.replace("\\", "/").split("/"))
            try:
                source_path = source_path.resolve(strict=True)
                if not source_path.is_relative_to(root) or not source_path.is_file():
                    return
            except (OSError, ValueError, RuntimeError):
                return
            self._open_source_entry({
                "file": source_path.name,
                "saved_path": str(source_path),
                "method": "verificação da extração",
                "binary_artifact": source_path.suffix.casefold() in BINARY_ARTIFACT_EXTENSIONS,
            })
            self.lift()

        finding_list.bind("<<ListboxSelect>>", selected_finding)
        finding_list.bind("<Double-Button-1>", open_selected)
        footer = ctk.CTkFrame(window, fg_color=PALETTE["panel"], corner_radius=10)
        footer.grid(row=2, column=0, sticky="ew", padx=15, pady=(6, 14))
        ctk.CTkLabel(footer, text="Verificação estática · os arquivos recuperados não foram executados",
                     text_color=PALETTE["text_muted"], font=ctk.CTkFont(size=9)).pack(
                         side="left", padx=12, pady=10)

        def export_report():
            destination = filedialog.askdirectory(title="Pasta para salvar o resultado", parent=window)
            if not destination:
                return
            try:
                written = export_verification_report(report, destination)
            except OSError as exc:
                messagebox.showerror("Falha ao exportar", str(exc), parent=window)
                return
            messagebox.showinfo("Relatório exportado", "\n".join(str(path) for path in written), parent=window)

        self._button(footer, "Abrir arquivo", open_selected, width=120, height=30).pack(
            side="right", padx=4, pady=6)
        self._button(footer, "Exportar JSON / Markdown", export_report, accent=True,
                     width=190, height=30).pack(side="right", padx=4, pady=6)
        window.transient(self)
        window.focus_force()
        self._set_status(f"Verificação concluída • {summary['verified_count']:,} arquivo(s) presente(s)",
                         "green" if not summary["missing_count"] and not summary["size_mismatch_count"] else "yellow",
                         report.output_directory)

    def _index_project(self):
        if self._project_indexing:
            self._set_status("O mapa do projeto já está sendo preparado", "yellow")
            return
        initial = self._last_output_directory
        if not initial or not Path(initial).is_dir():
            initial = str(Path.home())
        root = filedialog.askdirectory(
            title="Escolha a pasta com fontes recuperadas",
            initialdir=initial,
        )
        if not root:
            return
        indexer = SourceProjectIndexer(
            max_files=100_000,
            max_file_bytes=8 * 1024 * 1024,
            max_total_bytes=1024 * 1024 * 1024,
        )
        self._project_indexer = indexer
        self._project_indexing = True
        self._set_status("Lendo arquivos e construindo o mapa local do projeto…", "yellow", root)

        def progress(event: dict):
            completed = int(event.get("completed", 0))
            total = max(1, int(event.get("total", 0)))
            if completed == total or completed % 100 == 0:
                hits = int(event.get("cache_hits", 0))
                misses = int(event.get("cache_misses", 0))
                message = (f"Mapeando projeto… {completed:,}/{total:,} · "
                           f"cache {hits:,} reaproveitados / {misses:,} novos")
                self.after(0, lambda value=message: self._set_status(value, "yellow", root))

        threading.Thread(
            target=self._index_project_worker,
            args=(root, indexer, progress),
            daemon=True,
        ).start()

    def _index_project_worker(self, root: str, indexer: SourceProjectIndexer, progress):
        try:
            result = indexer.scan(root, progress=progress)
            self.after(0, lambda value=result: self._show_project_index(value))
        except Exception as exc:
            self.after(0, lambda error=str(exc): self._project_index_failed(error, root))

    def _project_index_failed(self, error: str, root: str):
        self._project_indexing = False
        self._project_indexer = None
        self._set_status(f"Não foi possível mapear o projeto: {error}", "red", root)
        messagebox.showerror("Mapa do projeto", error, parent=self)

    def _show_project_index(self, index: ProjectIndex):
        self._project_indexing = False
        self._project_indexer = None
        self._project_index = index
        summary = index.to_dict()["summary"]
        window = ctk.CTkToplevel(self)
        self._project_index_window = window
        window.title("Utility Hub · Mapa do projeto")
        width = min(1180, max(850, window.winfo_screenwidth() - 100))
        height = min(800, max(580, window.winfo_screenheight() - 120))
        window.geometry(f"{width}x{height}")
        window.minsize(780, 520)
        window.configure(fg_color=PALETTE["bg"])
        window.grid_columnconfigure(0, weight=1)
        window.grid_rowconfigure(2, weight=1)

        header = ctk.CTkFrame(window, fg_color=PALETTE["panel"], corner_radius=12)
        header.grid(row=0, column=0, sticky="ew", padx=15, pady=(15, 8))
        ctk.CTkLabel(header, text="MAPA ESTÁTICO DO PROJETO", text_color=PALETTE["cyan"],
                     font=ctk.CTkFont(size=10, weight="bold")).pack(anchor="w", padx=16, pady=(12, 3))
        ctk.CTkLabel(header, text=index.root, text_color=PALETTE["text"], anchor="w",
                     font=ctk.CTkFont(size=13, weight="bold")).pack(fill="x", padx=16)
        language_summary = "  ·  ".join(
            f"{name}: {count:,}" for name, count in sorted(index.language_counts().items())
        ) or "Nenhum arquivo-fonte compatível foi localizado"
        ctk.CTkLabel(
            header,
            text=(f"{summary['file_count']:,} arquivos  ·  {summary['symbol_count']:,} símbolos  ·  "
                  f"{summary['reference_count']:,} referências  ·  "
                  f"{summary['duplicate_name_count']:,} nomes duplicados"),
            text_color=PALETTE["text_dim"], anchor="w", font=ctk.CTkFont(size=10),
        ).pack(fill="x", padx=16, pady=(5, 1))
        ctk.CTkLabel(header, text=language_summary, text_color=PALETTE["text_muted"], anchor="w",
                     font=ctk.CTkFont(size=9), wraplength=width - 60).pack(
                         fill="x", padx=16, pady=(1, 12))

        filters = ctk.CTkFrame(window, fg_color=PALETTE["panel_soft"], corner_radius=10)
        filters.grid(row=1, column=0, sticky="ew", padx=15, pady=5)
        query_var = tk.StringVar()
        query_entry = self._entry(filters, query_var, "Filtrar caminhos ou linguagens…", height=31)
        query_entry.pack(side="left", fill="x", expand=True, padx=(8, 5), pady=7)
        language_var = tk.StringVar(value="Todas as linguagens")
        language_values = ["Todas as linguagens", *sorted(index.language_counts())]
        language_picker = ctk.CTkOptionMenu(
            filters, variable=language_var, values=language_values, width=170, height=31,
            fg_color=PALETTE["card"], button_color=PALETTE["accent"],
            button_hover_color=PALETTE["accent_hover"], text_color=PALETTE["text"],
        )
        language_picker.pack(side="left", padx=5, pady=7)

        content = ctk.CTkFrame(window, fg_color=PALETTE["bg"], corner_radius=0)
        content.grid(row=2, column=0, sticky="nsew", padx=15, pady=5)
        content.grid_columnconfigure(0, weight=1, uniform="index")
        content.grid_columnconfigure(1, weight=1, uniform="index")
        content.grid_rowconfigure(0, weight=1)
        left = ctk.CTkFrame(content, fg_color=PALETTE["panel"], corner_radius=10)
        left.grid(row=0, column=0, sticky="nsew", padx=(0, 5))
        right = ctk.CTkFrame(content, fg_color=PALETTE["panel"], corner_radius=10)
        right.grid(row=0, column=1, sticky="nsew", padx=(5, 0))
        left.grid_columnconfigure(0, weight=1)
        left.grid_rowconfigure(1, weight=1)
        right.grid_columnconfigure(0, weight=1)
        right.grid_rowconfigure(1, weight=1)
        results_label = ctk.CTkLabel(left, text="Arquivos", text_color=PALETTE["text_dim"], anchor="w",
                                     font=ctk.CTkFont(size=10, weight="bold"))
        results_label.grid(row=0, column=0, sticky="ew", padx=12, pady=(10, 5))
        file_list = tk.Listbox(
            left, bg=PALETTE["bg"], fg=PALETTE["text"], selectbackground=PALETTE["accent"],
            selectforeground="#FFFFFF", activestyle="none", relief="flat", bd=0,
            font=("Consolas", 9), exportselection=False, selectmode="extended",
        )
        file_list.grid(row=1, column=0, sticky="nsew", padx=(9, 0), pady=(0, 9))
        list_scroll = tk.Scrollbar(left, orient="vertical", command=file_list.yview)
        list_scroll.grid(row=1, column=1, sticky="ns", padx=(0, 8), pady=(0, 9))
        file_list.configure(yscrollcommand=list_scroll.set)
        detail_header = ctk.CTkLabel(right, text="Selecione um arquivo", text_color=PALETTE["text_dim"],
                                     anchor="w", font=ctk.CTkFont(size=10, weight="bold"))
        detail_header.grid(row=0, column=0, sticky="ew", padx=12, pady=(10, 5))
        detail_text = ctk.CTkTextbox(
            right, fg_color=PALETTE["bg"], text_color=PALETTE["text_dim"],
            font=ctk.CTkFont(family="Consolas", size=9), wrap="none",
        )
        detail_text.grid(row=1, column=0, sticky="nsew", padx=9, pady=(0, 9))
        detail_text.configure(state="disabled")
        current_rows: list[IndexedFile] = []

        def write_detail(value: str):
            detail_text.configure(state="normal")
            detail_text.delete("1.0", "end")
            detail_text.insert("1.0", value)
            detail_text.configure(state="disabled")

        def render_rows(*_args):
            query = query_var.get().strip().casefold()
            language = language_var.get()
            current_rows.clear()
            current_rows.extend(
                item for item in index.files
                if (language == "Todas as linguagens" or item.language == language)
                and (not query or query in item.path.casefold() or query in item.language.casefold())
            )
            file_list.delete(0, "end")
            cap = 10_000
            for item in current_rows[:cap]:
                file_list.insert("end", f"{item.path}  [{item.language}]")
            shown = min(len(current_rows), cap)
            suffix = f" · exibindo {shown:,}" if len(current_rows) > cap else ""
            results_label.configure(text=f"{len(current_rows):,} arquivos{suffix}")

        def selected_file(_event=None):
            selection = file_list.curselection()
            if not selection or selection[0] >= len(current_rows):
                return
            item = current_rows[selection[0]]
            detail_header.configure(text=f"{item.path}  ·  {item.language}")
            lines = [
                f"Arquivo: {item.path}", f"Linguagem: {item.language}",
                f"Tamanho: {item.bytes:,} bytes", f"Linhas: {item.lines:,}",
                f"SHA-256: {item.sha256}", f"Símbolos: {len(item.symbols):,}",
                f"Referências: {len(item.references):,}", "", "SÍMBOLOS",
            ]
            if item.symbols:
                lines.extend(
                    f"  L{symbol.line:<6} {symbol.kind:<18} {symbol.qualified_name or symbol.name}"
                    for symbol in item.symbols[:500]
                )
                if len(item.symbols) > 500:
                    lines.append(f"  … +{len(item.symbols) - 500:,} símbolos")
            else:
                lines.append("  Nenhum símbolo foi extraído.")
            lines.extend(["", "REFERÊNCIAS"])
            if item.references:
                lines.extend(
                    f"  L{reference.line:<6} {reference.name}"
                    + (f"  → {reference.resolved_path}" if reference.resolved_path else "")
                    for reference in item.references[:500]
                )
                if len(item.references) > 500:
                    lines.append(f"  … +{len(item.references) - 500:,} referências")
            else:
                lines.append("  Nenhuma referência reconhecida.")
            if item.parse_error:
                lines.extend(["", "ERRO DE LEITURA", f"  {item.parse_error}"])
            write_detail("\n".join(lines))

        def open_selected(_event=None):
            selection = file_list.curselection()
            if not selection or selection[0] >= len(current_rows):
                return
            item = current_rows[selection[0]]
            path = Path(index.root) / Path(*item.path.split("/"))
            self._open_source_entry({"file": path.name, "saved_path": str(path), "method": "mapa estático"})
            self.lift()

        search_state = {"cancel": None}
        search_button = None

        def finish_content_search(query: str, matches: list[dict[str, Any]], cancel_event: threading.Event):
            if not window.winfo_exists():
                return
            if search_state["cancel"] is cancel_event:
                search_state["cancel"] = None
            lines = [f"RESULTADOS PARA: {query}", f"Exibindo até {len(matches):,} linha(s)", ""]
            lines.extend(
                f"{item['path']}:{item['line']}  [{item['language']}]\n  {item['text']}"
                for item in matches
            )
            if not matches:
                lines.append("Nenhuma correspondência.")
            if cancel_event.is_set():
                lines.extend(["", "Busca cancelada."])
            elif len(matches) >= 1000:
                lines.extend(["", "Limite de 1.000 correspondências atingido."])
            write_detail("\n\n".join(lines))
            detail_header.configure(text=f"{len(matches):,} correspondência(s)")
            if search_button is not None:
                search_button.configure(text="Buscar no conteúdo")
            self._set_status(f"Busca concluída · {len(matches):,} correspondência(s)", "green", index.root)

        def update_search_progress(query: str, event: dict[str, Any]):
            if not window.winfo_exists():
                return
            detail_header.configure(
                text=(f"Buscando {event['completed']:,}/{event['total']:,} arquivos · "
                      f"{event['matches']:,} correspondência(s)")
            )

        def fail_content_search(error: str, cancel_event: threading.Event):
            if not window.winfo_exists():
                return
            if search_state["cancel"] is cancel_event:
                search_state["cancel"] = None
            write_detail(f"A busca não foi concluída: {error}")
            detail_header.configure(text="Falha na busca")
            if search_button is not None:
                search_button.configure(text="Buscar no conteúdo")

        def run_content_search(query: str, cancel_event: threading.Event):
            def progress(event):
                self.after(0, lambda value=event: update_search_progress(query, value))

            try:
                matches = index.search(query, max_results=1000, cancel_event=cancel_event, progress=progress)
            except Exception as exc:
                self.after(0, lambda error=str(exc): fail_content_search(error, cancel_event))
                return
            self.after(0, lambda: finish_content_search(query, matches, cancel_event))

        def search_contents():
            active = search_state["cancel"]
            if active is not None:
                active.set()
                detail_header.configure(text="Cancelando busca…")
                return
            query = query_var.get().strip()
            if not query:
                write_detail("Digite uma expressão no campo de filtro e use Buscar no conteúdo.")
                return
            cancel_event = threading.Event()
            search_state["cancel"] = cancel_event
            detail_header.configure(text="Iniciando busca…")
            if search_button is not None:
                search_button.configure(text="Cancelar busca")
            threading.Thread(
                target=run_content_search, args=(query, cancel_event),
                name="utilityhub-project-search", daemon=True,
            ).start()

        def show_duplicates():
            duplicates = index.duplicate_symbols()
            lines = ["NOMES DEFINIDOS EM MAIS DE UM LOCAL", ""]
            for name, symbols in sorted(duplicates.items()):
                lines.append(f"{name}  ({len(symbols)} definições)")
                lines.extend(f"  {item.path}:{item.line}  [{item.language}]" for item in symbols)
                lines.append("")
            write_detail("\n".join(lines) if duplicates else "Nenhum nome de símbolo duplicado foi encontrado.")
            detail_header.configure(text=f"{len(duplicates):,} nomes duplicados")

        def compare_selected():
            selected = file_list.curselection()
            if len(selected) != 2:
                messagebox.showinfo("Comparar fontes", "Selecione exatamente dois arquivos na lista.", parent=window)
                return
            pair = [current_rows[index] for index in selected]
            paths = [Path(index.root).joinpath(*item.path.split("/")) for item in pair]
            try:
                for path in paths:
                    if not path.resolve(strict=True).is_relative_to(Path(index.root).resolve()):
                        raise ValueError("O caminho escolhido sai da pasta indexada.")
                    if path.stat().st_size > 8 * 1024 * 1024:
                        raise ValueError(f"{path.name} excede o limite de 8 MiB da comparação visual.")
                texts = [SourceFinder._decode_source(path.read_bytes()) for path in paths]
            except (OSError, ValueError, RuntimeError) as exc:
                messagebox.showerror("Comparar fontes", str(exc), parent=window)
                return
            self._show_source_diff(paths[0], texts[0], paths[1], texts[1])

        query_var.trace_add("write", render_rows)
        language_var.trace_add("write", render_rows)
        file_list.bind("<<ListboxSelect>>", selected_file)
        file_list.bind("<Double-Button-1>", open_selected)
        render_rows()

        footer = ctk.CTkFrame(window, fg_color=PALETTE["panel"], corner_radius=10)
        footer.grid(row=3, column=0, sticky="ew", padx=15, pady=(6, 14))
        ctk.CTkLabel(
            footer,
            text="Indexação estática · lê arquivos como texto · nenhum código do projeto é executado",
            text_color=PALETTE["text_muted"], font=ctk.CTkFont(size=9),
        ).pack(side="left", padx=12, pady=10)
        self._button(footer, "Painel visual", lambda: self._show_project_dashboard(index),
                     accent=True, width=125, height=30).pack(side="right", padx=4, pady=6)

        def export_index():
            destination = filedialog.askdirectory(title="Pasta para salvar o mapa", parent=window)
            if not destination:
                return
            try:
                written = export_project_index(index, destination, ("json", "md", "csv"))
            except (OSError, ValueError, TypeError) as exc:
                messagebox.showerror("Falha ao exportar mapa", str(exc), parent=window)
                return
            self._set_status(f"Mapa do projeto exportado • {len(written)} relatórios", "green", destination)
            messagebox.showinfo("Mapa exportado", "\n".join(str(path) for path in written), parent=window)

        self._button(footer, "Nomes duplicados", show_duplicates, width=135, height=30).pack(
            side="right", padx=4, pady=6)
        self._button(footer, "Comparar dois", compare_selected, width=125, height=30).pack(
            side="right", padx=4, pady=6)
        self._button(footer, "Mapa de dependências", lambda: self._show_dependency_graph(index, window),
                     width=165, height=30).pack(side="right", padx=4, pady=6)
        self._button(footer, "Revisão de qualidade", lambda: self._audit_project_index(index),
                     accent=True, width=165, height=30).pack(side="right", padx=4, pady=6)
        search_button = self._button(footer, "Buscar no conteúdo", search_contents, width=150, height=30)
        search_button.pack(side="right", padx=4, pady=6)
        self._button(footer, "Exportar JSON / MD / CSV", export_index, accent=True,
                     width=190, height=30).pack(side="right", padx=4, pady=6)
        self._button(footer, "Abrir selecionado", open_selected, width=140, height=30).pack(
            side="right", padx=4, pady=6)
        window.transient(self)
        window.focus_force()
        self._set_status(
            f"Mapa estático concluído • {summary['file_count']:,} arquivo(s) • {summary['symbol_count']:,} símbolo(s)",
            "green", index.root,
        )

    def _show_project_dashboard(self, index: ProjectIndex):
        files = list(index.files)
        languages = sorted(index.language_counts().items(), key=lambda item: (-item[1], item[0].casefold()))
        language_rows = languages[:8]
        if len(languages) > 8:
            language_rows.append(("Outras", sum(count for _name, count in languages[8:])))
        total_lines = sum(item.lines for item in files)
        total_symbols = sum(len(item.symbols) for item in files)
        total_references = sum(len(item.references) for item in files)
        duplicates = len(index.duplicate_symbols())
        top_files = sorted(files, key=lambda item: (-item.lines, item.path.casefold()))[:10]
        symbol_kinds: dict[str, int] = {}
        for record in files:
            for symbol in record.symbols:
                symbol_kinds[symbol.kind] = symbol_kinds.get(symbol.kind, 0) + 1

        window = ctk.CTkToplevel(self)
        window.title("Utility Hub · Painel visual do projeto")
        width = min(1180, max(880, window.winfo_screenwidth() - 90))
        height = min(820, max(620, window.winfo_screenheight() - 100))
        window.geometry(f"{width}x{height}")
        window.minsize(780, 570)
        window.configure(fg_color=PALETTE["bg"])
        window.transient(self)
        window.grid_columnconfigure(0, weight=1)
        window.grid_rowconfigure(2, weight=1)

        header = ctk.CTkFrame(window, fg_color=PALETTE["panel"], corner_radius=12)
        header.grid(row=0, column=0, sticky="ew", padx=15, pady=(15, 9))
        ctk.CTkLabel(header, text="VISÃO GERAL DO PROJETO", text_color=PALETTE["cyan"],
                     font=ctk.CTkFont(size=10, weight="bold")).pack(anchor="w", padx=16, pady=(11, 2))
        ctk.CTkLabel(header, text=Path(index.root).name or index.root, text_color=PALETTE["text"],
                     font=ctk.CTkFont(size=20, weight="bold"), anchor="w").pack(fill="x", padx=16)
        ctk.CTkLabel(header, text=index.root, text_color=PALETTE["text_muted"],
                     font=ctk.CTkFont(size=9), anchor="w").pack(fill="x", padx=16, pady=(2, 11))

        cards = ctk.CTkFrame(window, fg_color="transparent")
        cards.grid(row=1, column=0, sticky="ew", padx=12, pady=(0, 6))
        for column in range(4):
            cards.grid_columnconfigure(column, weight=1, uniform="dashboard_metric")
        metrics = (
            ("ARQUIVOS INDEXADOS", f"{len(files):,}", "text"),
            ("LINHAS DE CÓDIGO", f"{total_lines:,}", "cyan"),
            ("SÍMBOLOS", f"{total_symbols:,}", "accent"),
            ("NOMES DUPLICADOS", f"{duplicates:,}", "yellow"),
        )
        for column, (label, value, color_key) in enumerate(metrics):
            card = ctk.CTkFrame(cards, fg_color=PALETTE["panel"], corner_radius=10,
                                border_width=1, border_color=PALETTE["border"])
            card.grid(row=0, column=column, sticky="ew", padx=4, pady=3)
            ctk.CTkLabel(card, text=label, text_color=PALETTE["text_muted"],
                         font=ctk.CTkFont(size=8, weight="bold")).pack(anchor="w", padx=11, pady=(9, 2))
            ctk.CTkLabel(card, text=value, text_color=PALETTE[color_key],
                         font=ctk.CTkFont(size=23, weight="bold")).pack(anchor="w", padx=11, pady=(0, 9))

        body = ctk.CTkFrame(window, fg_color="transparent")
        body.grid(row=2, column=0, sticky="nsew", padx=15, pady=4)
        body.grid_columnconfigure(0, weight=1, uniform="dashboard_chart")
        body.grid_columnconfigure(1, weight=1, uniform="dashboard_chart")
        body.grid_rowconfigure(0, weight=1)
        body.grid_rowconfigure(1, weight=1)
        language_panel = ctk.CTkFrame(body, fg_color=PALETTE["panel"], corner_radius=11)
        language_panel.grid(row=0, column=0, sticky="nsew", padx=(0, 5), pady=(0, 5))
        files_panel = ctk.CTkFrame(body, fg_color=PALETTE["panel"], corner_radius=11)
        files_panel.grid(row=0, column=1, sticky="nsew", padx=(5, 0), pady=(0, 5))
        symbols_panel = ctk.CTkFrame(body, fg_color=PALETTE["panel"], corner_radius=11)
        symbols_panel.grid(row=1, column=0, sticky="nsew", padx=(0, 5), pady=(5, 0))
        health_panel = ctk.CTkFrame(body, fg_color=PALETTE["panel"], corner_radius=11)
        health_panel.grid(row=1, column=1, sticky="nsew", padx=(5, 0), pady=(5, 0))

        def make_chart_panel(parent, title, subtitle):
            ctk.CTkLabel(parent, text=title, text_color=PALETTE["text"], anchor="w",
                         font=ctk.CTkFont(size=11, weight="bold")).pack(fill="x", padx=13, pady=(11, 1))
            ctk.CTkLabel(parent, text=subtitle, text_color=PALETTE["text_muted"], anchor="w",
                         font=ctk.CTkFont(size=8)).pack(fill="x", padx=13, pady=(0, 2))
            chart = tk.Canvas(parent, bg=PALETTE["panel"], bd=0, highlightthickness=0)
            chart.pack(fill="both", expand=True, padx=7, pady=(2, 8))
            return chart

        language_chart = make_chart_panel(language_panel, "Linguagens", "Participação dos arquivos mapeados")
        files_chart = make_chart_panel(files_panel, "Arquivos com mais linhas", "Tamanho relativo dentro do projeto")
        symbols_chart = make_chart_panel(symbols_panel, "Tipos de símbolo", "Classes, funções, módulos e definições encontradas")
        health_chart = make_chart_panel(health_panel, "Cobertura da análise", "Referências, parse e avisos gerados durante a leitura")
        chart_colors = [PALETTE["accent"], PALETTE["cyan"], PALETTE["green"], PALETTE["yellow"],
                        PALETTE["blue"], "#C77DFF", "#FF8E72", "#7ED6A5", PALETTE["text_muted"]]

        def redraw_donut(_event=None):
            language_chart.delete("all")
            chart_width = max(180, language_chart.winfo_width())
            chart_height = max(150, language_chart.winfo_height())
            center_x = min(155, chart_width * 0.32)
            center_y = chart_height * 0.48
            radius = min(82, chart_height * 0.38, chart_width * 0.23)
            total = max(1, sum(value for _name, value in language_rows))
            start = 90
            for index, (name, count) in enumerate(language_rows):
                extent = -360 * count / total
                color = chart_colors[index % len(chart_colors)]
                language_chart.create_arc(center_x - radius, center_y - radius,
                                          center_x + radius, center_y + radius,
                                          start=start, extent=extent, style="pieslice",
                                          fill=color, outline=PALETTE["panel"], width=2,
                                          tags=(f"language:{name}",))
                start += extent
            hole = radius * 0.62
            language_chart.create_oval(center_x - hole, center_y - hole,
                                       center_x + hole, center_y + hole,
                                       fill=PALETTE["panel"], outline=PALETTE["panel"])
            language_chart.create_text(center_x, center_y - 5, text=f"{len(files):,}",
                                       fill=PALETTE["text"], font=("Segoe UI", 17, "bold"))
            language_chart.create_text(center_x, center_y + 15, text="arquivos",
                                       fill=PALETTE["text_muted"], font=("Segoe UI", 8))
            legend_x = min(chart_width - 150, center_x + radius + 22)
            for index, (name, count) in enumerate(language_rows):
                y = max(18, center_y - (len(language_rows) * 12) + index * 24)
                color = chart_colors[index % len(chart_colors)]
                language_chart.create_oval(legend_x, y - 4, legend_x + 8, y + 4, fill=color, outline="")
                language_chart.create_text(legend_x + 14, y, anchor="w", text=name[:18],
                                           fill=PALETTE["text_dim"], font=("Segoe UI", 8))
                language_chart.create_text(chart_width - 12, y, anchor="e", text=f"{count:,}",
                                           fill=PALETTE["text"], font=("Consolas", 8, "bold"))

        def redraw_files(_event=None):
            files_chart.delete("all")
            chart_width = max(200, files_chart.winfo_width())
            chart_height = max(150, files_chart.winfo_height())
            if not top_files:
                files_chart.create_text(chart_width / 2, chart_height / 2, text="Nenhum arquivo indexado",
                                        fill=PALETTE["text_muted"], font=("Segoe UI", 10))
                return
            max_lines = max(1, top_files[0].lines)
            row_height = max(16, min(26, (chart_height - 24) / len(top_files)))
            label_width = min(210, max(110, chart_width * 0.40))
            bar_width = max(50, chart_width - label_width - 62)
            for index, record in enumerate(top_files):
                y = 13 + index * row_height
                name = record.path if len(record.path) <= 32 else "…" + record.path[-31:]
                files_chart.create_text(7, y + 5, anchor="w", text=name,
                                        fill=PALETTE["text_dim"], font=("Consolas", 8))
                x1 = label_width
                x2 = x1 + bar_width * record.lines / max_lines
                color = chart_colors[index % len(chart_colors)]
                files_chart.create_rectangle(x1, y, max(x1 + 2, x2), y + 11,
                                             fill=color, outline="", tags=(f"file:{record.path}",))
                files_chart.create_text(chart_width - 4, y + 5, anchor="e", text=f"{record.lines:,}",
                                        fill=PALETTE["text"], font=("Consolas", 8, "bold"))

        def redraw_symbols(_event=None):
            symbols_chart.delete("all")
            chart_width = max(200, symbols_chart.winfo_width())
            chart_height = max(150, symbols_chart.winfo_height())
            rows = sorted(symbol_kinds.items(), key=lambda item: (-item[1], item[0].casefold()))[:8]
            if not rows:
                symbols_chart.create_text(chart_width / 2, chart_height / 2,
                                          text="Nenhum símbolo reconhecido",
                                          fill=PALETTE["text_muted"], font=("Segoe UI", 10))
                return
            maximum = max(1, rows[0][1])
            row_height = max(17, min(29, (chart_height - 20) / len(rows)))
            bar_width = max(60, chart_width - 180)
            for index, (kind, count) in enumerate(rows):
                y = 12 + index * row_height
                symbols_chart.create_text(8, y + 5, anchor="w", text=kind[:22],
                                          fill=PALETTE["text_dim"], font=("Segoe UI", 8))
                x1 = 150
                x2 = x1 + bar_width * count / maximum
                color = chart_colors[index % len(chart_colors)]
                symbols_chart.create_rectangle(x1, y, max(x1 + 2, x2), y + 11,
                                               fill=color, outline="")
                symbols_chart.create_text(chart_width - 6, y + 5, anchor="e", text=f"{count:,}",
                                          fill=PALETTE["text"], font=("Consolas", 8, "bold"))

        def redraw_health(_event=None):
            health_chart.delete("all")
            chart_width = max(200, health_chart.winfo_width())
            rows = [
                ("Arquivos com símbolos", sum(bool(item.symbols) for item in files), len(files), PALETTE["cyan"]),
                ("Arquivos com referências", sum(bool(item.references) for item in files), len(files), PALETTE["accent"]),
                ("Arquivos com erro de parse", sum(bool(item.parse_error) for item in files), len(files), PALETTE["red"]),
                ("Referências mapeadas", sum(bool(ref.resolved_path) for item in files for ref in item.references),
                 total_references, PALETTE["green"]),
            ]
            for index, (label, value, total, color) in enumerate(rows):
                y = 18 + index * 34
                health_chart.create_text(8, y, anchor="w", text=label,
                                         fill=PALETTE["text_dim"], font=("Segoe UI", 8))
                health_chart.create_text(chart_width - 8, y, anchor="e",
                                         text=f"{value:,}/{total:,}" if index < 3 else f"{value:,}/{total:,}",
                                         fill=PALETTE["text"], font=("Consolas", 8, "bold"))
                track_left, track_right = 8, chart_width - 8
                percent = value / max(1, total)
                health_chart.create_rectangle(track_left, y + 8, track_right, y + 15,
                                              fill=PALETTE["card"], outline="")
                health_chart.create_rectangle(track_left, y + 8,
                                              track_left + (track_right - track_left) * percent,
                                              y + 15, fill=color, outline="")
            health_chart.create_text(9, 157, anchor="w",
                                     text=f"{total_references:,} referências totais · {len(index.warnings):,} observações de leitura",
                                     fill=PALETTE["text_muted"], font=("Segoe UI", 8))

        for chart, callback in ((language_chart, redraw_donut), (files_chart, redraw_files),
                                (symbols_chart, redraw_symbols), (health_chart, redraw_health)):
            chart.bind("<Configure>", callback)
            chart.after(40, callback)

        footer = ctk.CTkFrame(window, fg_color=PALETTE["panel"], corner_radius=9)
        footer.grid(row=3, column=0, sticky="ew", padx=15, pady=(6, 14))
        ctk.CTkLabel(footer, text=f"{total_references:,} referências · {len(index.warnings):,} observações · fonte estática",
                     text_color=PALETTE["text_muted"], font=ctk.CTkFont(size=9)).pack(side="left", padx=12, pady=9)
        self._button(footer, "Fechar", window.destroy, width=92, height=30).pack(side="right", padx=8, pady=6)
        self._button(footer, "Auditar código", lambda: self._audit_project_index(index), accent=True,
                     width=130, height=30).pack(side="right", padx=4, pady=6)
        self._button(footer, "Grafo", lambda: self._show_dependency_graph(index, window),
                     width=90, height=30).pack(side="right", padx=4, pady=6)
        window.focus_force()

    def _show_source_diff(self, first_path: Path, first_text: str, second_path: Path, second_text: str):
        first_lines, second_lines = first_text.splitlines(keepends=True), second_text.splitlines(keepends=True)
        if max(len(first_lines), len(second_lines)) > 15_000:
            messagebox.showerror("Comparar fontes", "A comparação visual está limitada a 15.000 linhas por arquivo.", parent=self)
            return
        operations = difflib.SequenceMatcher(a=first_lines, b=second_lines, autojunk=True).get_opcodes()
        changed_blocks = sum(tag != "equal" for tag, *_range in operations)
        output_rows = sum(max(i2 - i1, j2 - j1) for _tag, i1, i2, j1, j2 in operations)
        if output_rows > 30_000:
            messagebox.showerror("Comparar fontes", "O resultado alinhado ultrapassa 30.000 linhas.", parent=self)
            return

        window = ctk.CTkToplevel(self)
        window.title("Utility Hub · Comparação de fontes")
        width = min(1420, max(900, window.winfo_screenwidth() - 70))
        height = min(850, max(580, window.winfo_screenheight() - 90))
        window.geometry(f"{width}x{height}")
        window.minsize(800, 520)
        window.configure(fg_color=PALETTE["bg"])
        window.transient(self)
        window.grid_columnconfigure(0, weight=1)
        window.grid_rowconfigure(1, weight=1)

        header = ctk.CTkFrame(window, fg_color=PALETTE["panel"], corner_radius=10)
        header.grid(row=0, column=0, sticky="ew", padx=14, pady=(14, 8))
        ctk.CTkLabel(header, text="COMPARAÇÃO LADO A LADO", text_color=PALETTE["cyan"],
                     font=ctk.CTkFont(size=10, weight="bold")).pack(anchor="w", padx=13, pady=(10, 2))
        ctk.CTkLabel(header, text=f"{changed_blocks:,} blocos alterados · {output_rows:,} linhas alinhadas",
                     text_color=PALETTE["text_dim"], font=ctk.CTkFont(size=10)).pack(anchor="w", padx=13, pady=(0, 9))

        body = ctk.CTkFrame(window, fg_color=PALETTE["bg"], corner_radius=0)
        body.grid(row=1, column=0, sticky="nsew", padx=14, pady=4)
        body.grid_columnconfigure(0, weight=1, uniform="diff")
        body.grid_columnconfigure(1, weight=1, uniform="diff")
        body.grid_columnconfigure(2, minsize=14)
        body.grid_rowconfigure(0, weight=1)
        panes = []
        for column, path in enumerate((first_path, second_path)):
            panel = ctk.CTkFrame(body, fg_color=PALETTE["panel"], corner_radius=9)
            panel.grid(row=0, column=column, sticky="nsew", padx=4)
            panel.grid_columnconfigure(0, weight=1)
            panel.grid_rowconfigure(1, weight=1)
            ctk.CTkLabel(panel, text=path.name, text_color=PALETTE["text"], anchor="w",
                         font=ctk.CTkFont(size=10, weight="bold")).grid(
                             row=0, column=0, sticky="ew", padx=10, pady=(9, 4))
            text_widget = tk.Text(
                panel, bg=PALETTE["bg"], fg=PALETTE["text_dim"], insertbackground=PALETTE["cyan"],
                selectbackground=PALETTE["accent"], relief="flat", bd=0, wrap="none",
                font=("Consolas", 9), undo=False, maxundo=0,
            )
            text_widget.grid(row=1, column=0, sticky="nsew", padx=(8, 0), pady=(0, 8))
            text_widget.tag_configure("equal", foreground=PALETTE["text_dim"])
            text_widget.tag_configure("removed", foreground="#FFD7DE", background="#4A1F2B")
            text_widget.tag_configure("added", foreground="#D7FFEA", background="#163B2B")
            panes.append(text_widget)
        left_text, right_text = panes
        scrollbar = tk.Scrollbar(body, orient="vertical")
        scrollbar.grid(row=0, column=2, sticky="ns", padx=(0, 1), pady=3)
        left_text.configure(yscrollcommand=scrollbar.set)
        right_text.configure(yscrollcommand=scrollbar.set)
        scrollbar.configure(command=lambda *args: (left_text.yview(*args), right_text.yview(*args)))

        left_chunks: list[tuple[str, str]] = []
        right_chunks: list[tuple[str, str]] = []
        for operation, i1, i2, j1, j2 in operations:
            old_chunk, new_chunk = first_lines[i1:i2], second_lines[j1:j2]
            if operation == "equal":
                left_chunks.append(("equal", "".join(old_chunk)))
                right_chunks.append(("equal", "".join(new_chunk)))
                continue
            row_count = max(len(old_chunk), len(new_chunk))
            if operation in {"replace", "delete"}:
                padded = old_chunk + ["\n"] * max(0, row_count - len(old_chunk))
                left_chunks.append(("removed", "".join(padded)))
            else:
                left_chunks.append(("equal", "\n" * row_count))
            if operation in {"replace", "insert"}:
                padded = new_chunk + ["\n"] * max(0, row_count - len(new_chunk))
                right_chunks.append(("added", "".join(padded)))
            else:
                right_chunks.append(("equal", "\n" * row_count))

        for widget, chunks in ((left_text, left_chunks), (right_text, right_chunks)):
            widget.configure(state="normal")
            for tag, content in chunks:
                if content:
                    widget.insert("end", content, tag)
            widget.configure(state="disabled")

        def sync_mousewheel(event, source, peer):
            if not event.delta:
                return "break"
            amount = -1 if event.delta > 0 else 1
            source.yview_scroll(amount, "units")
            peer.yview_scroll(amount, "units")
            return "break"

        left_text.bind("<MouseWheel>", lambda event: sync_mousewheel(event, left_text, right_text))
        right_text.bind("<MouseWheel>", lambda event: sync_mousewheel(event, right_text, left_text))
        footer = ctk.CTkFrame(window, fg_color=PALETTE["panel"], corner_radius=9)
        footer.grid(row=2, column=0, sticky="ew", padx=14, pady=(6, 13))
        ctk.CTkLabel(footer, text="Verde = inserido no segundo arquivo · vermelho = removido do primeiro",
                     text_color=PALETTE["text_muted"], font=ctk.CTkFont(size=9)).pack(side="left", padx=12, pady=9)

        def export_patch():
            destination = filedialog.asksaveasfilename(
                parent=window, title="Salvar patch unificado", defaultextension=".patch",
                initialfile=f"{first_path.stem}_vs_{second_path.stem}.patch",
                filetypes=[("Patch unificado", "*.patch *.diff"), ("Todos os arquivos", "*.*")],
            )
            if not destination:
                return
            patch_text = "".join(difflib.unified_diff(
                first_lines, second_lines, fromfile=str(first_path), tofile=str(second_path), lineterm="\n",
            ))
            try:
                Path(destination).write_text(patch_text, encoding="utf-8", newline="")
            except OSError as exc:
                messagebox.showerror("Salvar comparação", str(exc), parent=window)
                return
            self._set_status("Patch unificado salvo", "green", destination)

        self._button(footer, "Fechar", window.destroy, width=90, height=30).pack(side="right", padx=8, pady=6)
        self._button(footer, "Salvar patch", export_patch, accent=True, width=120, height=30).pack(
            side="right", padx=4, pady=6)
        window.focus_force()

    def _audit_project_index(self, index: ProjectIndex):
        if self._quality_auditing:
            self._set_status("A revisão de qualidade já está em andamento", "yellow", index.root)
            return
        self._quality_auditing = True
        auditor = SourceProjectAuditor()
        self._set_status("Calculando métricas e conferindo arquivos recuperados…", "yellow", index.root)

        def progress(event: dict):
            completed = int(event.get("completed", 0))
            total = max(1, int(event.get("total", 0)))
            if completed == total or completed % 100 == 0:
                message = f"Revisando projeto… {completed:,}/{total:,} arquivos · {event.get('findings', 0):,} achados"
                self.after(0, lambda value=message: self._set_status(value, "yellow", index.root))

        threading.Thread(
            target=self._audit_project_worker,
            args=(index, auditor, progress),
            daemon=True,
        ).start()

    def _audit_project_worker(self, index: ProjectIndex, auditor: SourceProjectAuditor, progress):
        try:
            report = auditor.audit(index, progress=progress)
            self.after(0, lambda value=report: self._show_quality_report(value))
        except Exception as exc:
            self.after(0, lambda error=str(exc): self._quality_audit_failed(error, index.root))

    def _quality_audit_failed(self, error: str, root: str):
        self._quality_auditing = False
        self._set_status(f"Revisão de qualidade falhou: {error}", "red", root)
        messagebox.showerror("Revisão do projeto", error, parent=self)

    def _show_quality_report(self, report: QualityReport):
        self._quality_auditing = False
        self._quality_report = report
        summary = report.summary()
        window = ctk.CTkToplevel(self)
        window.title("Utility Hub · Revisão de qualidade")
        width = min(1160, max(850, window.winfo_screenwidth() - 100))
        height = min(790, max(560, window.winfo_screenheight() - 110))
        window.geometry(f"{width}x{height}")
        window.minsize(760, 520)
        window.configure(fg_color=PALETTE["bg"])
        window.grid_columnconfigure(0, weight=1)
        window.grid_rowconfigure(2, weight=1)

        header = ctk.CTkFrame(window, fg_color=PALETTE["panel"], corner_radius=12)
        header.grid(row=0, column=0, sticky="ew", padx=15, pady=(15, 8))
        ctk.CTkLabel(header, text="REVISÃO ESTÁTICA DO CÓDIGO RECUPERADO",
                     text_color=PALETTE["cyan"], font=ctk.CTkFont(size=10, weight="bold")).pack(
                         anchor="w", padx=16, pady=(12, 4))
        ctk.CTkLabel(header, text=report.root, text_color=PALETTE["text"], anchor="w",
                     font=ctk.CTkFont(size=12, weight="bold")).pack(fill="x", padx=16)
        severity_counts = summary["severity_counts"]
        ctk.CTkLabel(
            header,
            text=(f"{summary['file_count']:,} arquivos  ·  {summary['code_line_count']:,} linhas de código  ·  "
                  f"{summary['function_count']:,} funções  ·  {summary['class_count']:,} classes  ·  "
                  f"{severity_counts.get('error', 0):,} erros  ·  {severity_counts.get('warning', 0):,} avisos  ·  "
                  f"{severity_counts.get('info', 0):,} notas"),
            text_color=PALETTE["text_dim"], anchor="w", font=ctk.CTkFont(size=10),
        ).pack(fill="x", padx=16, pady=(5, 12))

        controls = ctk.CTkFrame(window, fg_color=PALETTE["panel_soft"], corner_radius=10)
        controls.grid(row=1, column=0, sticky="ew", padx=15, pady=5)
        query_var = tk.StringVar()
        self._entry(controls, query_var, "Filtrar por descrição, código ou caminho…", height=30).pack(
            side="left", fill="x", expand=True, padx=(8, 5), pady=7)
        severity_var = tk.StringVar(value="Todos os níveis")
        ctk.CTkOptionMenu(
            controls, variable=severity_var,
            values=["Todos os níveis", "error", "warning", "info"],
            width=150, height=30, fg_color=PALETTE["card"],
            button_color=PALETTE["accent"], text_color=PALETTE["text"],
        ).pack(side="left", padx=5, pady=7)

        body = ctk.CTkFrame(window, fg_color=PALETTE["bg"], corner_radius=0)
        body.grid(row=2, column=0, sticky="nsew", padx=15, pady=5)
        body.grid_columnconfigure(0, weight=1, uniform="quality")
        body.grid_columnconfigure(1, weight=1, uniform="quality")
        body.grid_rowconfigure(0, weight=1)
        list_panel = ctk.CTkFrame(body, fg_color=PALETTE["panel"], corner_radius=10)
        list_panel.grid(row=0, column=0, sticky="nsew", padx=(0, 5))
        detail_panel = ctk.CTkFrame(body, fg_color=PALETTE["panel"], corner_radius=10)
        detail_panel.grid(row=0, column=1, sticky="nsew", padx=(5, 0))
        list_panel.grid_columnconfigure(0, weight=1)
        list_panel.grid_rowconfigure(1, weight=1)
        detail_panel.grid_columnconfigure(0, weight=1)
        detail_panel.grid_rowconfigure(1, weight=1)
        list_title = ctk.CTkLabel(list_panel, text="Achados", text_color=PALETTE["text_dim"], anchor="w",
                                  font=ctk.CTkFont(size=10, weight="bold"))
        list_title.grid(row=0, column=0, sticky="ew", padx=12, pady=(10, 5))
        finding_list = tk.Listbox(
            list_panel, bg=PALETTE["bg"], fg=PALETTE["text"], selectbackground=PALETTE["accent"],
            selectforeground="#FFFFFF", activestyle="none", relief="flat", bd=0,
            font=("Consolas", 9), exportselection=False,
        )
        finding_list.grid(row=1, column=0, sticky="nsew", padx=(9, 0), pady=(0, 9))
        list_scroll = tk.Scrollbar(list_panel, orient="vertical", command=finding_list.yview)
        list_scroll.grid(row=1, column=1, sticky="ns", padx=(0, 8), pady=(0, 9))
        finding_list.configure(yscrollcommand=list_scroll.set)
        detail_title = ctk.CTkLabel(detail_panel, text="Selecione um achado", text_color=PALETTE["text_dim"],
                                    anchor="w", font=ctk.CTkFont(size=10, weight="bold"))
        detail_title.grid(row=0, column=0, sticky="ew", padx=12, pady=(10, 5))
        detail_text = ctk.CTkTextbox(
            detail_panel, fg_color=PALETTE["bg"], text_color=PALETTE["text_dim"], wrap="word",
            font=ctk.CTkFont(family="Consolas", size=9),
        )
        detail_text.grid(row=1, column=0, sticky="nsew", padx=9, pady=(0, 9))
        detail_text.configure(state="disabled")
        filtered: list[QualityFinding] = []

        def set_detail(text: str):
            detail_text.configure(state="normal")
            detail_text.delete("1.0", "end")
            detail_text.insert("1.0", text)
            detail_text.configure(state="disabled")

        def render_findings(*_args):
            query = query_var.get().strip().casefold()
            severity = severity_var.get()
            filtered.clear()
            filtered.extend(
                finding for finding in report.findings
                if (severity == "Todos os níveis" or finding.severity == severity)
                and (not query or query in finding.message.casefold()
                     or query in finding.code.casefold() or query in finding.path.casefold())
            )
            finding_list.delete(0, "end")
            cap = 10_000
            for finding in filtered[:cap]:
                location = f"{finding.path}:{finding.line}" if finding.path and finding.line else finding.path or "projeto"
                finding_list.insert("end", f"[{finding.severity.upper():<7}] {finding.code:<9} {location} · {finding.message}")
            list_title.configure(text=f"{len(filtered):,} achado(s)" + (f" · exibindo {cap:,}" if len(filtered) > cap else ""))

        def selected_finding(_event=None):
            selection = finding_list.curselection()
            if not selection or selection[0] >= len(filtered):
                return
            item = filtered[selection[0]]
            detail_title.configure(text=f"{item.severity.upper()} · {item.code}")
            parts = [item.message]
            if item.path:
                parts.extend(["", f"Arquivo: {item.path}"])
            if item.line:
                parts.append(f"Linha: {item.line}")
            if item.evidence:
                parts.extend(["", "CONTEXTO", item.evidence])
            set_detail("\n".join(parts))

        def open_finding(_event=None):
            selection = finding_list.curselection()
            if not selection or selection[0] >= len(filtered):
                return
            finding = filtered[selection[0]]
            if not finding.path:
                return
            source_path = Path(report.root) / Path(*finding.path.split("/"))
            self._open_source_entry({"file": source_path.name, "saved_path": str(source_path),
                                     "method": "revisão de qualidade"})
            self.lift()

        query_var.trace_add("write", render_findings)
        severity_var.trace_add("write", render_findings)
        finding_list.bind("<<ListboxSelect>>", selected_finding)
        finding_list.bind("<Double-Button-1>", open_finding)
        render_findings()

        footer = ctk.CTkFrame(window, fg_color=PALETTE["panel"], corner_radius=10)
        footer.grid(row=3, column=0, sticky="ew", padx=15, pady=(6, 14))
        ctk.CTkLabel(footer, text="Auditoria local de texto · sem execução de módulos ou compiladores",
                     text_color=PALETTE["text_muted"], font=ctk.CTkFont(size=9)).pack(
                         side="left", padx=12, pady=10)

        def export_report():
            destination = filedialog.askdirectory(title="Pasta para salvar a revisão", parent=window)
            if not destination:
                return
            try:
                written = export_quality_report(report, destination)
            except (OSError, ValueError, TypeError) as exc:
                messagebox.showerror("Falha ao exportar revisão", str(exc), parent=window)
                return
            self._set_status(f"Revisão exportada • {len(written)} relatórios", "green", destination)
            messagebox.showinfo("Revisão exportada", "\n".join(str(path) for path in written), parent=window)

        self._button(footer, "Abrir arquivo", open_finding, width=120, height=30).pack(
            side="right", padx=4, pady=6)
        self._button(footer, "Exportar HTML / SARIF / CSV", export_report, accent=True,
                     width=215, height=30).pack(side="right", padx=4, pady=6)
        window.transient(self)
        window.focus_force()
        self._set_status(f"Revisão concluída • {summary['finding_count']:,} achados estáticos", "green", report.root)

    def _show_dependency_graph(self, index: ProjectIndex, owner=None):
        self._set_status("Montando o grafo local de dependências…", "yellow", index.root)
        threading.Thread(
            target=self._dependency_graph_worker,
            args=(index,),
            daemon=True,
        ).start()

    def _dependency_graph_worker(self, index: ProjectIndex):
        try:
            graph = build_dependency_graph(index)
            summary = graph.summary()
            cycles = [component for component in graph.strongly_connected_components() if len(component) > 1]
            self.after(0, lambda value=graph, stats=summary, groups=cycles:
                       self._present_dependency_graph(value, stats, groups))
        except Exception as exc:
            self.after(0, lambda error=str(exc): self._set_status(f"Grafo indisponível: {error}", "red"))

    def _present_dependency_graph(self, graph: DependencyGraph, summary: dict, cycles: list[list[str]]):
        self._dependency_graph = graph
        window = ctk.CTkToplevel(self)
        window.title("Utility Hub · Grafo de dependências")
        width = min(1160, max(850, window.winfo_screenwidth() - 100))
        height = min(780, max(540, window.winfo_screenheight() - 120))
        window.geometry(f"{width}x{height}")
        window.minsize(760, 500)
        window.configure(fg_color=PALETTE["bg"])
        window.grid_columnconfigure(0, weight=1)
        window.grid_rowconfigure(2, weight=1)

        header = ctk.CTkFrame(window, fg_color=PALETTE["panel"], corner_radius=12)
        header.grid(row=0, column=0, sticky="ew", padx=15, pady=(15, 8))
        ctk.CTkLabel(header, text="GRAFO LOCAL DE DEPENDÊNCIAS", text_color=PALETTE["cyan"],
                     font=ctk.CTkFont(size=10, weight="bold")).pack(anchor="w", padx=15, pady=(11, 3))
        ctk.CTkLabel(header, text=graph.root, text_color=PALETTE["text"], anchor="w",
                     font=ctk.CTkFont(size=12, weight="bold")).pack(fill="x", padx=15)
        ctk.CTkLabel(
            header,
            text=(f"{summary['node_count']:,} arquivos  ·  {summary['edge_count']:,} relações locais  ·  "
                  f"{summary['cycle_group_count']:,} ciclos  ·  "
                  f"{summary['unresolved_reference_count']:,} referências externas ou sem destino local"),
            text_color=PALETTE["text_dim"], anchor="w", font=ctk.CTkFont(size=10),
        ).pack(fill="x", padx=15, pady=(5, 11))

        controls = ctk.CTkFrame(window, fg_color=PALETTE["panel_soft"], corner_radius=10)
        controls.grid(row=1, column=0, sticky="ew", padx=15, pady=5)
        query_var = tk.StringVar()
        self._entry(controls, query_var, "Filtrar caminhos…", height=30).pack(
            side="left", fill="x", expand=True, padx=(8, 5), pady=7)
        direction_var = tk.StringVar(value="dependents")
        ctk.CTkOptionMenu(controls, variable=direction_var, values=["dependents", "dependencies"],
                         width=150, height=30, fg_color=PALETTE["card"],
                         button_color=PALETTE["accent"], text_color=PALETTE["text"]).pack(
                             side="left", padx=5, pady=7)

        body = ctk.CTkFrame(window, fg_color=PALETTE["bg"], corner_radius=0)
        body.grid(row=2, column=0, sticky="nsew", padx=15, pady=5)
        body.grid_columnconfigure(0, weight=1, uniform="graph")
        body.grid_columnconfigure(1, weight=1, uniform="graph")
        body.grid_rowconfigure(0, weight=1)
        left = ctk.CTkFrame(body, fg_color=PALETTE["panel"], corner_radius=10)
        left.grid(row=0, column=0, sticky="nsew", padx=(0, 5))
        right = ctk.CTkFrame(body, fg_color=PALETTE["panel"], corner_radius=10)
        right.grid(row=0, column=1, sticky="nsew", padx=(5, 0))
        left.grid_columnconfigure(0, weight=1)
        left.grid_rowconfigure(1, weight=1)
        right.grid_columnconfigure(0, weight=1)
        right.grid_rowconfigure(1, weight=1)
        node_title = ctk.CTkLabel(left, text="Arquivos", text_color=PALETTE["text_dim"], anchor="w",
                                  font=ctk.CTkFont(size=10, weight="bold"))
        node_title.grid(row=0, column=0, sticky="ew", padx=12, pady=(10, 5))
        node_list = tk.Listbox(left, bg=PALETTE["bg"], fg=PALETTE["text"],
                               selectbackground=PALETTE["accent"], selectforeground="#FFFFFF",
                               activestyle="none", relief="flat", bd=0, font=("Consolas", 9),
                               exportselection=False)
        node_list.grid(row=1, column=0, sticky="nsew", padx=(9, 0), pady=(0, 9))
        scroll = tk.Scrollbar(left, orient="vertical", command=node_list.yview)
        scroll.grid(row=1, column=1, sticky="ns", padx=(0, 8), pady=(0, 9))
        node_list.configure(yscrollcommand=scroll.set)
        detail_title = ctk.CTkLabel(right, text="Selecione um arquivo", text_color=PALETTE["text_dim"],
                                    anchor="w", font=ctk.CTkFont(size=10, weight="bold"))
        detail_title.grid(row=0, column=0, sticky="ew", padx=12, pady=(10, 5))
        detail_text = ctk.CTkTextbox(right, fg_color=PALETTE["bg"], text_color=PALETTE["text_dim"],
                                     wrap="none", font=ctk.CTkFont(family="Consolas", size=9))
        detail_text.grid(row=1, column=0, sticky="nsew", padx=9, pady=(0, 9))
        detail_text.configure(state="disabled")
        current_rows: list[str] = []

        def set_detail(value: str):
            detail_text.configure(state="normal")
            detail_text.delete("1.0", "end")
            detail_text.insert("1.0", value)
            detail_text.configure(state="disabled")

        def render_nodes(*_args):
            query = query_var.get().strip().casefold()
            current_rows.clear()
            current_rows.extend(path for path in sorted(graph.nodes, key=str.casefold)
                                if not query or query in path.casefold())
            node_list.delete(0, "end")
            cap = 10_000
            for path in current_rows[:cap]:
                node_list.insert("end", path)
            node_title.configure(text=f"{len(current_rows):,} arquivos" +
                                 (f" · exibindo {cap:,}" if len(current_rows) > cap else ""))

        def selected_node(_event=None):
            selection = node_list.curselection()
            if not selection or selection[0] >= len(current_rows):
                return
            path = current_rows[selection[0]]
            node = graph.nodes[path]
            try:
                impacts = graph.impact(path, direction=direction_var.get())
            except (KeyError, ValueError):
                impacts = []
            adjacency = graph.adjacency()
            reverse = graph.reverse_adjacency()
            direct_dependencies = sorted(adjacency.get(path, ()))
            direct_dependents = sorted(reverse.get(path, ()))
            lines = [
                f"Arquivo: {node.path}", f"Linguagem: {node.language}",
                f"Linhas: {node.lines:,}", f"Símbolos: {node.symbols:,}",
                f"SHA-256: {node.sha256}", "", f"DEPENDÊNCIAS DIRETAS ({len(direct_dependencies):,})",
            ]
            lines.extend(f"  → {item}" for item in direct_dependencies[:300])
            lines.extend(["", f"USADO DIRETAMENTE POR ({len(direct_dependents):,})"])
            lines.extend(f"  ← {item}" for item in direct_dependents[:300])
            lines.extend(["", f"IMPACTO TRANSITIVO · {direction_var.get()} ({len(impacts):,})"])
            lines.extend(f"  Nível {item['depth']}: {item['path']}" for item in impacts[:1000])
            set_detail("\n".join(lines))
            detail_title.configure(text=f"{len(impacts):,} arquivos relacionados")

        def open_selected(_event=None):
            selection = node_list.curselection()
            if not selection or selection[0] >= len(current_rows):
                return
            path = current_rows[selection[0]]
            source_path = Path(graph.root) / Path(*path.split("/"))
            self._open_source_entry({"file": source_path.name, "saved_path": str(source_path),
                                     "method": "grafo de dependências"})
            self.lift()

        query_var.trace_add("write", render_nodes)
        direction_var.trace_add("write", selected_node)
        node_list.bind("<<ListboxSelect>>", selected_node)
        node_list.bind("<Double-Button-1>", open_selected)
        render_nodes()
        if cycles:
            cycle_lines = [f"GRUPOS COM DEPENDÊNCIA CIRCULAR ({len(cycles):,})", ""]
            for group in cycles[:100]:
                cycle_lines.append(" → ".join(group))
            set_detail("\n".join(cycle_lines))
            detail_title.configure(text="Dependências circulares")

        footer = ctk.CTkFrame(window, fg_color=PALETTE["panel"], corner_radius=10)
        footer.grid(row=3, column=0, sticky="ew", padx=15, pady=(6, 14))
        ctk.CTkLabel(footer, text="Relações resolvidas no projeto local · caminhos externos ficam registrados como não locais",
                     text_color=PALETTE["text_muted"], font=ctk.CTkFont(size=9)).pack(
                         side="left", padx=12, pady=10)

        def export_graph():
            destination = filedialog.askdirectory(title="Pasta para salvar o grafo", parent=window)
            if not destination:
                return
            try:
                written = export_dependency_graph(graph, destination)
            except (OSError, ValueError, TypeError) as exc:
                messagebox.showerror("Falha ao exportar grafo", str(exc), parent=window)
                return
            self._set_status(f"Grafo exportado • {len(written)} formatos", "green", destination)
            messagebox.showinfo("Grafo exportado", "\n".join(str(path) for path in written), parent=window)

        self._button(footer, "Abrir arquivo", open_selected, width=120, height=30).pack(
            side="right", padx=4, pady=6)
        self._button(footer, "Exportar JSON / Markdown / DOT / Mermaid", export_graph,
                     accent=True, width=270, height=30).pack(side="right", padx=4, pady=6)
        window.transient(self)
        window.focus_force()
        self._set_status(f"Grafo pronto • {summary['node_count']:,} arquivos · {summary['edge_count']:,} relações", "green", graph.root)

    def _set_source_entries(self, entries: list[dict], footer: str):
        self._source_entries = entries
        self._source_page = 1
        self._source_footer_text = footer
        self._render_source_page()

    def _render_source_page(self):
        for widget in self._source_frame.winfo_children():
            widget.destroy()
        entries = self._source_entries
        footer = self._source_footer_text
        if not entries:
            ctk.CTkLabel(self._source_frame, text="Nenhuma fonte nesta lista.", text_color=PALETTE["text_muted"],
                         font=ctk.CTkFont(size=10), wraplength=190, justify="left").pack(anchor="w", padx=12, pady=14)
        else:
            visible_count = min(len(entries), self._source_page * self._sources_per_page)
            card_vertical = 1 if self._compact_sources else 3
            label_top = 4 if self._compact_sources else 7
            label_bottom = 1 if self._compact_sources else 2
            detail_bottom = 4 if self._compact_sources else 7
            label_size = 9 if self._compact_sources else 10
            for item in entries[:visible_count]:
                card = ctk.CTkFrame(self._source_frame, fg_color=PALETTE["card"], corner_radius=8,
                                    border_width=1, border_color=PALETTE["border"])
                card.pack(fill="x", padx=4, pady=card_vertical)
                filename = item.get("file") or Path(item.get("saved_path", "")).name
                ctk.CTkLabel(card, text=filename, text_color=PALETTE["text"], anchor="w",
                             wraplength=190, justify="left", font=ctk.CTkFont(size=label_size, weight="bold")).pack(
                                 fill="x", padx=8, pady=(label_top, label_bottom))
                detail = f"{item.get('lines', '?')} linhas  ·  {item.get('method', 'fonte')}"
                ctk.CTkLabel(card, text=detail, text_color=PALETTE["text_muted"], anchor="w",
                             font=ctk.CTkFont(size=8)).pack(fill="x", padx=8, pady=(0, detail_bottom))
                self._bind_card_activation(card, self._card_children(card),
                                           lambda row=item: self._open_source_entry(row))
            if visible_count < len(entries):
                self._button(self._source_frame, f"Carregar mais  ·  {visible_count}/{len(entries)}",
                             self._load_more_sources, width=190, height=32).pack(pady=(8, 12))
                footer = f"{visible_count} de {len(entries)} • {self._source_footer_text}"
            else:
                footer = self._source_footer_text
        self._source_footer.configure(text=footer)

    def _load_more_sources(self):
        self._source_page += 1
        self._render_source_page()

    @staticmethod
    def _editor_tab_key(path: str | os.PathLike[str]) -> str:
        return os.path.normcase(str(Path(path).expanduser().resolve(strict=False)))

    def _render_editor_tabs(self):
        for widget in self._tabs_container.winfo_children():
            widget.destroy()
        keys = list(self._open_tabs)
        for widget in getattr(self, "_tab_navigation", []):
            widget.destroy()
        self._tab_navigation = []
        if not keys:
            self._tab_offset = 0
            ctk.CTkLabel(self._tabs_container, text="Abra fontes para criar abas de trabalho",
                         text_color=PALETTE["text_muted"], font=ctk.CTkFont(size=8)).pack(
                             side="left", padx=5, pady=2)
            return
        frame_width = self._tabs_frame.winfo_width()
        if frame_width < 250:
            frame_width = max(350, int(self.winfo_width() * 0.5))
        capacity = max(1, min(8, (frame_width - 58) // 142))
        if len(keys) > capacity:
            previous = self._button(self._tabs_frame, "‹", lambda: self._scroll_editor_tabs(-1),
                                    width=24, height=25)
            previous.grid(row=0, column=0, sticky="w", padx=(0, 2), pady=2)
            following = self._button(self._tabs_frame, "›", lambda: self._scroll_editor_tabs(1),
                                     width=24, height=25)
            following.grid(row=0, column=2, sticky="e", padx=(2, 0), pady=2)
            self._tab_navigation = [previous, following]
            capacity = max(1, min(8, (frame_width - 64) // 142))
        max_offset = max(0, len(keys) - capacity)
        self._tab_offset = max(0, min(self._tab_offset, max_offset))
        if self._active_tab in keys:
            active_index = keys.index(self._active_tab)
            if active_index < self._tab_offset:
                self._tab_offset = active_index
            elif active_index >= self._tab_offset + capacity:
                self._tab_offset = active_index - capacity + 1
        visible_keys = keys[self._tab_offset:self._tab_offset + capacity]
        for key in visible_keys:
            document = self._open_tabs[key]
            selected = key == self._active_tab
            color = PALETTE["panel_soft"] if selected else PALETTE["panel"]
            tab = ctk.CTkFrame(self._tabs_container, fg_color=color, corner_radius=7,
                               border_width=1, border_color=PALETTE["accent"] if selected else PALETTE["border"])
            tab.pack(side="left", padx=2, pady=1)
            filename = Path(document["path"]).name
            if len(filename) > 19:
                filename = filename[:8] + "…" + filename[-8:]
            label = f"● {filename}" if selected else filename
            AnimatedButton(
                tab, text=label, command=lambda value=key: self._activate_editor_tab(value),
                width=min(138, max(78, len(label) * 6)), height=24, corner_radius=6,
                fg_color="transparent", hover_color=PALETTE["card_hover"],
                text_color=PALETTE["text"] if selected else PALETTE["text_dim"],
                font=ctk.CTkFont(size=8, weight="bold" if selected else "normal"),
            ).pack(side="left", padx=(2, 0), pady=2)
            AnimatedButton(
                tab, text="×", command=lambda value=key: self._close_editor_tab(value),
                width=22, height=24, corner_radius=6, fg_color="transparent",
                hover_color=PALETTE["red"], text_color=PALETTE["text_muted"],
                font=ctk.CTkFont(size=12, weight="bold"),
            ).pack(side="right", padx=(0, 2), pady=2)

    def _scroll_editor_tabs(self, direction: int):
        keys = list(self._open_tabs)
        if len(keys) < 2:
            return
        frame_width = max(self._tabs_frame.winfo_width(), int(self.winfo_width() * 0.5), 350)
        capacity = max(1, min(8, (frame_width - 64) // 142))
        self._tab_offset = max(0, min(len(keys) - capacity, self._tab_offset + int(direction)))
        self._render_editor_tabs()

    def _remember_editor_tab(self, path, *, source, preview, method, info, line_label,
                             binary=False, binary_note=""):
        key = self._editor_tab_key(path)
        self._open_tabs[key] = {
            "path": str(path), "source": source, "preview": preview,
            "method": method, "info": info, "line_label": line_label,
            "binary": binary, "binary_note": binary_note,
        }
        while len(self._open_tabs) > 24:
            oldest = next(iter(self._open_tabs))
            if oldest == key and len(self._open_tabs) > 1:
                oldest = next(candidate for candidate in self._open_tabs if candidate != key)
            self._open_tabs.pop(oldest, None)
        self._active_tab = key
        self._render_editor_tabs()

    def _activate_editor_tab(self, key: str) -> bool:
        document = self._open_tabs.get(key)
        if document is None:
            return False
        self._open_tabs.pop(key)
        self._open_tabs[key] = document
        self._active_tab = key
        self._current_path = document["path"]
        self._current_source = document["source"]
        self._search_var.set("")
        self._search_matches.clear()
        self._search_index = 0
        self._welcome_panel.grid_remove()
        display_path = document["path"]
        if len(display_path) > 92:
            display_path = "…" + display_path[-90:]
        self._file_path_lbl.configure(text=display_path, text_color=PALETTE["blue"])
        self._strategy_lbl.configure(text=document["method"])
        self._info_lbl.configure(text=document["info"])
        self._lines_lbl.configure(text=document["line_label"])
        self._load_code(document["binary_note"] if document["binary"] else document["preview"],
                        highlight=not document["binary"] and document["source"] is not None)
        if document["binary"]:
            self._set_status("Artefato binário aberto · use Salvar para copiar", "yellow", document["path"])
        elif document["source"] is None:
            self._set_status("Prévia parcial do arquivo grande", "yellow", document["path"])
        else:
            self._set_status("Fonte aberta", "green", document["path"])
        self._render_editor_tabs()
        return True

    def _close_editor_tab(self, key: str):
        was_active = key == self._active_tab
        self._open_tabs.pop(key, None)
        if was_active:
            self._active_tab = None
            if self._open_tabs:
                self._activate_editor_tab(next(reversed(self._open_tabs)))
            else:
                self._clear_editor()
                self._show_welcome()
        self._render_editor_tabs()

    def _close_active_editor_tab(self):
        if self._active_tab:
            self._close_editor_tab(self._active_tab)

    def _cycle_editor_tabs(self, direction: int):
        keys = list(self._open_tabs)
        if len(keys) < 2:
            return
        try:
            current = keys.index(self._active_tab)
        except ValueError:
            current = 0
        self._activate_editor_tab(keys[(current + direction) % len(keys)])

    def _open_source_entry(self, entry: dict):
        path = entry.get("saved_path") or entry.get("origin")
        if not path:
            return
        if "::" in path:
            # Archive previews are already shown in the extraction output folder.
            path = path.split("::")[-1]
        path = str(path)
        if self._activate_editor_tab(self._editor_tab_key(path)):
            return
        if entry.get("binary_artifact"):
            try:
                file_size = Path(path).stat().st_size
            except OSError as exc:
                self._set_status(f"Não foi possível abrir: {exc}", "red")
                return
            suffix = Path(path).suffix.casefold()
            artifact_type = {
                ".pyc": "Bytecode Python preservado (.pyc)",
                ".pyo": "Bytecode Python otimizado preservado (.pyo)",
                ".pyd": "Extensão binária Python preservada (.pyd)",
                ".dll": "Biblioteca Windows preservada (.dll)",
                ".so": "Biblioteca Linux/Android preservada (.so)",
                ".dylib": "Biblioteca macOS preservada (.dylib)",
                ".dex": "Bytecode Android preservado (.dex)",
                ".class": "Bytecode Java preservado (.class)",
                ".wasm": "Módulo WebAssembly preservado (.wasm)",
            }.get(suffix, f"Artefato binário preservado ({suffix or 'sem extensão'})")
            self._clear_editor(
                f"{artifact_type}.\n\n"
                "Este item é binário, não texto-fonte editável. Use Salvar para copiar o arquivo extraído."
            )
            self._current_path = path
            display_path = path if len(path) < 92 else "…" + path[-90:]
            self._file_path_lbl.configure(text=display_path, text_color=PALETTE["blue"])
            self._info_lbl.configure(text=f"Artefato binário • {file_size:,} bytes")
            self._strategy_lbl.configure(text=entry.get("method", "artefato extraído"))
            self._lines_lbl.configure(text="Arquivo binário • não é texto editável")
            self._remember_editor_tab(
                path, source=None, preview="", method=entry.get("method", "artefato extraído"),
                info=f"Artefato binário • {file_size:,} bytes",
                line_label="Arquivo binário • não é texto editável", binary=True,
                binary_note=(f"{artifact_type}.\n\nEste item é binário, não texto-fonte editável. "
                             "Use Salvar para copiar o arquivo extraído."),
            )
            self._set_status("Artefato aberto • use Salvar para copiar", "yellow", path)
            return
        source = entry.get("source")
        if source is None:
            try:
                file_size = Path(path).stat().st_size
            except OSError:
                file_size = 0
            if file_size > 8 * 1024 * 1024:
                try:
                    with Path(path).open("rb") as handle:
                        preview_bytes = handle.read(4 * 1024 * 1024)
                    preview = SourceFinder._decode_source(preview_bytes)
                except OSError as exc:
                    self._set_status(f"Não foi possível abrir: {exc}", "red")
                    return
                self._current_source, self._current_path = None, path
                display_path = path if len(path) < 92 else "…" + path[-90:]
                self._file_path_lbl.configure(text=display_path, text_color=PALETTE["blue"])
                self._info_lbl.configure(text=f"Arquivo grande • {file_size / (1024 * 1024):.1f} MB • prévia inicial de 4 MB")
                self._strategy_lbl.configure(text="Prévia parcial • arquivo completo preservado no disco")
                self._lines_lbl.configure(text="Prévia limitada para manter o painel responsivo")
                self._load_code("// Prévia parcial do arquivo.\n// Use Salvar para copiar o arquivo completo.\n\n" + preview,
                                highlight=False)
                preview_text = "// Prévia parcial do arquivo.\n// Use Salvar para copiar o arquivo completo.\n\n" + preview
                self._remember_editor_tab(
                    path, source=None, preview=preview_text,
                    method="Prévia parcial • arquivo completo preservado no disco",
                    info=f"Arquivo grande • {file_size / (1024 * 1024):.1f} MB • prévia inicial de 4 MB",
                    line_label="Prévia limitada para manter o painel responsivo",
                )
                self._set_status("Prévia otimizada de arquivo grande", "yellow", path)
                return
            source = SourceFinder._read_safe(path)
        if source is None:
            self._set_status("Não foi possível abrir esta fonte", "red", path)
            return
        self._current_source, self._current_path = source, path
        display_path = path if len(path) < 92 else "…" + path[-90:]
        self._file_path_lbl.configure(text=display_path, text_color=PALETTE["blue"])
        lines, chars = source.count("\n") + 1, len(source)
        self._info_lbl.configure(text=f"{lines:,} linhas • {chars:,} caracteres")
        self._strategy_lbl.configure(text=entry.get("method", "fonte"))
        self._lines_lbl.configure(text=f"{lines:,} linhas  ·  {chars:,} caracteres")
        self._load_code(source)
        self._remember_editor_tab(
            path, source=source, preview=source, method=entry.get("method", "fonte"),
            info=f"{lines:,} linhas • {chars:,} caracteres",
            line_label=f"{lines:,} linhas  ·  {chars:,} caracteres",
        )
        self._set_status("Fonte aberta", "green", path)

    def _load_code(self, source: str, highlight: bool = True):
        self._welcome_panel.grid_remove()
        self._code_text.configure(state="normal")
        self._code_text.delete("1.0", "end")
        self._code_text.insert("1.0", source)
        self._code_text.tag_remove("search_hl", "1.0", "end")
        if highlight and len(source) <= 1_500_000:
            self._apply_syntax(source)
        else:
            for tag in TAG_COLORS:
                self._code_text.tag_remove(tag, "1.0", "end")
        self._code_text.configure(state="disabled")
        self.after(40, self._update_line_numbers)

    def _clear_editor(self, message=""):
        self._welcome_panel.grid_remove()
        self._code_text.configure(state="normal")
        self._code_text.delete("1.0", "end")
        if message:
            self._code_text.insert("1.0", message)
        self._code_text.configure(state="disabled")
        self._current_source = None
        self._current_path = None
        self._file_path_lbl.configure(text="Nenhum arquivo aberto", text_color=PALETTE["text_muted"])
        self._lines_lbl.configure(text="")
        self.after(40, self._update_line_numbers)

    def _apply_syntax(self, content: str):
        for tag in TAG_COLORS:
            self._code_text.tag_remove(tag, "1.0", "end")
        extension = Path(self._current_path or "").suffix.lower()
        rules = SYNTAX_RULES_BY_EXTENSION.get(extension, SYNTAX_RULES)
        if len(content) > MAX_SYNTAX_HIGHLIGHT_CHARS:
            self._set_status("Realce de sintaxe pausado neste arquivo grande para manter a edição responsiva", "yellow",
                             self._current_path)
            return
        matches_applied = 0
        for tag, pattern in rules:
            for match in re.finditer(pattern, content, re.MULTILINE):
                self._code_text.tag_add(tag, f"1.0+{match.start()}c", f"1.0+{match.end()}c")
                matches_applied += 1
                if matches_applied >= MAX_SYNTAX_HIGHLIGHT_MATCHES:
                    self._set_status("Realce limitado ao primeiro bloco do arquivo para preservar a velocidade", "yellow",
                                     self._current_path)
                    return

    def _sync_scroll(self, *args):
        self._code_text.yview(*args)
        self._update_line_numbers()

    def _wheel_line_numbers(self, event):
        self.after_idle(self._update_line_numbers)

    def _update_line_numbers(self, event=None):
        self._line_canvas.delete("all")
        index = self._code_text.index("@0,0")
        while True:
            info = self._code_text.dlineinfo(index)
            if info is None:
                break
            self._line_canvas.create_text(39, info[1] + 8, anchor="ne",
                                          text=index.split(".")[0], fill=PALETTE["text_muted"],
                                          font=("Consolas", 9))
            next_index = self._code_text.index(f"{index}+1line")
            if self._code_text.compare(next_index, "<=", index):
                break
            index = next_index

    def _focus_search(self):
        self._search_entry.focus_set()
        return "break"

    def _do_search(self):
        query = self._search_var.get().strip()
        self._code_text.tag_remove("search_hl", "1.0", "end")
        self._search_matches = []
        self._search_index = 0
        if not query or self._current_source is None:
            return
        content = self._current_source
        start = 0
        while True:
            found = content.lower().find(query.lower(), start)
            if found < 0:
                break
            self._search_matches.append(found)
            self._code_text.tag_add("search_hl", f"1.0+{found}c", f"1.0+{found + len(query)}c")
            start = found + max(1, len(query))
        if self._search_matches:
            self._code_text.see(f"1.0+{self._search_matches[0]}c")
            self._set_status(f"{len(self._search_matches)} resultado(s) para “{query}”", "yellow")
        else:
            self._set_status(f"Nenhum resultado para “{query}”", "red")

    def _save_source(self):
        if self._current_source is None and not (self._current_path and Path(self._current_path).is_file()):
            return
        initial = Path(self._current_path).name if self._current_path and "::" not in self._current_path else "fonte.py"
        extension = Path(initial).suffix or ".py"
        path = filedialog.asksaveasfilename(
            title="Salvar código-fonte", defaultextension=extension, initialfile=initial,
            filetypes=[("Arquivos de código", "*.py *.pyw *.cs *.c *.cpp *.h *.hpp"),
                       ("Bytecode Python", "*.pyc"),
                       ("Todos os arquivos", "*.*")])
        if not path:
            return
        try:
            if self._current_source is None:
                shutil.copyfile(self._current_path, path)
            else:
                try:
                    Path(path).write_text(self._current_source, encoding="utf-8", newline="")
                except TypeError:
                    with Path(path).open("w", encoding="utf-8", newline="") as handle:
                        handle.write(self._current_source)
        except OSError as exc:
            self._set_status(f"Falha ao salvar: {exc}", "red")
            return
        self._set_status("Arquivo salvo", "green", path)

    def _copy_source(self):
        if self._current_source is None:
            if self._current_path and Path(self._current_path).is_file():
                self._set_status("Use Salvar para copiar o arquivo completo", "yellow", self._current_path)
            return
        self.clipboard_clear()
        self.clipboard_append(self._current_source)
        self._set_status("Código copiado para a área de transferência", "green")

# ===== MÓDULO INTEGRADO: artifact_inspector.py =====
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


def _hashes_entropy_stream(handle: BinaryIO, file_size: int, *,
                           algorithms: Sequence[str] = ("md5", "sha1", "sha256"),
                           sample_limit: int = MAX_SAMPLE_BYTES) -> tuple[dict[str, str], Optional[float]]:
    """Compute whole-file hashes and bounded-prefix entropy in one sequential read."""
    digesters = {name: hashlib.new(name) for name in algorithms}
    sample_size = max(0, min(int(file_size), int(sample_limit)))
    counts = [0] * 256
    sampled = 0
    handle.seek(0)
    while True:
        chunk = handle.read(CHUNK_SIZE)
        if not chunk:
            break
        for digester in digesters.values():
            digester.update(chunk)
        if sampled < sample_size:
            sample = chunk[:sample_size - sampled]
            for value, count in Counter(sample).items():
                counts[value] += count
            sampled += len(sample)
    hashes = {name: digester.hexdigest() for name, digester in digesters.items()}
    entropy = None
    if sampled:
        entropy = -sum((count / sampled) * math.log2(count / sampled) for count in counts if count)
    return hashes, entropy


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


class CLRMetadataReader:
    """Bounds-checked reader for ECMA-335 assembly, type, and method metadata."""

    MAX_METADATA_BYTES = 64 * 1024 * 1024
    MAX_TOTAL_ROWS = 4_000_000
    CODED_INDEXES = {
        "TypeDefOrRef": (2, (2, 1, 27)),
        "HasConstant": (2, (4, 8, 23)),
        "HasCustomAttribute": (5, (6, 4, 1, 2, 8, 9, 10, 14, 23, 20, 17, 26, 27, 32, 35, 38, 39, 40, 42, 44, 43)),
        "HasFieldMarshal": (1, (4, 8)),
        "HasDeclSecurity": (2, (2, 6, 32)),
        "MemberRefParent": (3, (2, 1, 26, 6, 27)),
        "HasSemantics": (1, (20, 23)),
        "MethodDefOrRef": (1, (6, 10)),
        "MemberForwarded": (1, (4, 6)),
        "Implementation": (2, (38, 35, 39)),
        "CustomAttributeType": (3, (6, 10)),
        "ResolutionScope": (2, (0, 26, 35, 1)),
        "TypeOrMethodDef": (1, (2, 6)),
    }
    TABLE_SCHEMAS = {
        0: ("u2", "str", "guid", "guid", "guid"),
        1: ("coded:ResolutionScope", "str", "str"),
        2: ("u4", "str", "str", "coded:TypeDefOrRef", "table:4", "table:6"),
        3: ("table:4",), 4: ("u2", "str", "blob"), 5: ("table:6",),
        6: ("u4", "u2", "u2", "str", "blob", "table:8"),
        7: ("table:8",), 8: ("u2", "u2", "str"),
        9: ("table:2", "coded:TypeDefOrRef"),
        10: ("coded:MemberRefParent", "str", "blob"),
        11: ("u2", "coded:HasConstant", "blob"),
        12: ("coded:HasCustomAttribute", "coded:CustomAttributeType", "blob"),
        13: ("coded:HasFieldMarshal", "blob"), 14: ("u2", "coded:HasDeclSecurity", "blob"),
        15: ("u2", "u4", "table:2"), 16: ("u4", "table:4"), 17: ("blob",),
        18: ("table:2", "table:20"), 19: ("table:20",),
        20: ("u2", "str", "coded:TypeDefOrRef"),
        21: ("table:2", "table:23"), 22: ("table:23",), 23: ("u2", "str", "blob"),
        24: ("u2", "table:6", "coded:HasSemantics"),
        25: ("table:2", "coded:MethodDefOrRef", "coded:MethodDefOrRef"),
        26: ("str",), 27: ("blob",), 28: ("u2", "coded:MemberForwarded", "str", "table:26"),
        29: ("u4", "table:4"), 30: ("u4", "u4"), 31: ("u4",),
        32: ("u4", "u2", "u2", "u2", "u2", "u4", "blob", "str", "str"),
        33: ("u4",), 34: ("u4", "u4", "u4"),
        35: ("u2", "u2", "u2", "u2", "u4", "blob", "str", "str", "blob"),
        36: ("u4", "table:35"), 37: ("u4", "u4", "u4", "table:35"),
        38: ("u4", "str", "blob"), 39: ("u4", "u4", "str", "str", "coded:Implementation"),
        40: ("u4", "u4", "str", "coded:Implementation"),
        41: ("table:2", "table:2"), 42: ("u2", "u2", "coded:TypeOrMethodDef", "str"),
        43: ("coded:MethodDefOrRef", "blob"), 44: ("table:42", "coded:TypeDefOrRef"),
    }

    @staticmethod
    def _align(value: int, boundary: int = 4) -> int:
        return (value + boundary - 1) & ~(boundary - 1)

    @staticmethod
    def _u(data: bytes, offset: int, width: int) -> int:
        if width not in (2, 4) or offset < 0 or offset + width > len(data):
            raise InspectionError("Índice de metadata .NET fora dos limites do fluxo.")
        return int.from_bytes(data[offset:offset + width], "little")

    @staticmethod
    def _compressed_uint(data: bytes, offset: int) -> tuple[int, int]:
        if offset >= len(data):
            return 0, 0
        first = data[offset]
        if first & 0x80 == 0:
            return first, 1
        if first & 0xC0 == 0x80 and offset + 2 <= len(data):
            return ((first & 0x3F) << 8) | data[offset + 1], 2
        if first & 0xE0 == 0xC0 and offset + 4 <= len(data):
            value = ((first & 0x1F) << 24) | (data[offset + 1] << 16) | (data[offset + 2] << 8) | data[offset + 3]
            return value, 4
        return 0, 0

    @classmethod
    def parse(cls, data: bytes) -> dict[str, Any]:
        if not data or len(data) > cls.MAX_METADATA_BYTES:
            return {"parsed": False, "error": "Fluxo de metadata ausente ou maior que 64 MiB."}
        try:
            return cls._parse(data)
        except (InspectionError, IndexError, OverflowError, struct.error, UnicodeDecodeError, ValueError) as exc:
            return {"parsed": False, "error": str(exc)}

    @classmethod
    def _parse(cls, data: bytes) -> dict[str, Any]:
        if len(data) < 20 or data[:4] != b"BSJB":
            raise InspectionError("Assinatura BSJB da raiz de metadata .NET não encontrada.")
        version_size = cls._u(data, 12, 4)
        if version_size > 4096 or 16 + version_size > len(data):
            raise InspectionError("Campo de versão da metadata .NET inválido.")
        version = data[16:16 + version_size].split(b"\0", 1)[0].decode("ascii", errors="replace")
        cursor = cls._align(16 + version_size)
        if cursor + 4 > len(data):
            raise InspectionError("Cabeçalho de streams da metadata .NET truncado.")
        flags, stream_count = struct.unpack_from("<HH", data, cursor)
        cursor += 4
        if stream_count > 64:
            raise InspectionError("Quantidade de streams da metadata excede o limite de 64.")
        streams: dict[str, bytes] = {}
        for _ in range(stream_count):
            if cursor + 8 > len(data):
                raise InspectionError("Descritor de stream .NET truncado.")
            offset, size = struct.unpack_from("<II", data, cursor)
            cursor += 8
            name_end = data.find(b"\0", cursor, min(len(data), cursor + 32))
            if name_end < 0:
                raise InspectionError("Nome de stream .NET sem terminador.")
            name = data[cursor:name_end].decode("ascii", errors="replace")
            cursor = cls._align(name_end + 1)
            if offset > len(data) or size > len(data) - offset:
                raise InspectionError(f"Stream {name!r} ultrapassa a raiz de metadata.")
            streams[name] = data[offset:offset + size]
        table_stream_name = next((name for name in ("#~", "#-") if name in streams), None)
        result: dict[str, Any] = {
            "parsed": True, "metadata_version": version, "flags": flags,
            "streams": {name: len(value) for name, value in streams.items()},
            "assembly": None, "module": None, "assembly_references": [],
            "types": [], "methods": [], "table_counts": {},
        }
        if table_stream_name is None:
            result["parsed"] = False
            result["error"] = "Stream de tabelas #~ ou #- não encontrado."
            return result
        cls._read_tables(streams[table_stream_name], streams, result)
        return result

    @classmethod
    def _read_tables(cls, tables: bytes, streams: dict[str, bytes], result: dict[str, Any]) -> None:
        if len(tables) < 24:
            raise InspectionError("Cabeçalho do stream de tabelas .NET truncado.")
        heap_sizes = tables[6]
        valid_mask = int.from_bytes(tables[8:16], "little")
        cursor = 24
        row_counts = [0] * 64
        total_rows = 0
        for table_id in range(64):
            if valid_mask & (1 << table_id):
                if cursor + 4 > len(tables):
                    raise InspectionError("Contagem de linhas de metadata .NET truncada.")
                count = struct.unpack_from("<I", tables, cursor)[0]
                cursor += 4
                total_rows += count
                if total_rows > cls.MAX_TOTAL_ROWS:
                    raise InspectionError("Metadata contém mais de quatro milhões de linhas.")
                row_counts[table_id] = count
        result["table_counts"] = {
            str(index): count for index, count in enumerate(row_counts) if count
        }
        if any(row_counts[index] and index not in cls.TABLE_SCHEMAS for index in range(45)):
            raise InspectionError("Metadata usa uma tabela CLI não mapeada antes do fim das tabelas ECMA-335.")
        heap_width = {
            "str": 4 if heap_sizes & 0x01 else 2,
            "guid": 4 if heap_sizes & 0x02 else 2,
            "blob": 4 if heap_sizes & 0x04 else 2,
        }

        def column_width(column: str) -> int:
            if column in {"u2", "u4"}:
                return 2 if column == "u2" else 4
            if column in heap_width:
                return heap_width[column]
            if column.startswith("table:"):
                target = int(column.split(":", 1)[1])
                return 2 if row_counts[target] < 65_536 else 4
            if column.startswith("coded:"):
                name = column.split(":", 1)[1]
                tag_bits, targets = cls.CODED_INDEXES[name]
                largest = max((row_counts[target] for target in targets), default=0)
                return 2 if largest < (1 << (16 - tag_bits)) else 4
            raise InspectionError(f"Coluna de metadata desconhecida: {column}.")

        table_offsets: dict[int, tuple[int, int]] = {}
        for table_id in range(45):
            count = row_counts[table_id]
            if not count:
                continue
            schema = cls.TABLE_SCHEMAS[table_id]
            row_size = sum(column_width(column) for column in schema)
            byte_size = row_size * count
            if byte_size > len(tables) or cursor > len(tables) - byte_size:
                raise InspectionError(f"Tabela CLI {table_id} excede o stream de metadata.")
            table_offsets[table_id] = (cursor, row_size)
            cursor += byte_size

        strings = streams.get("#Strings", b"")
        guids = streams.get("#GUID", b"")

        def read_string(index: int) -> str:
            if index <= 0 or index >= len(strings):
                return ""
            end = strings.find(b"\0", index, min(len(strings), index + 16_384))
            if end < 0:
                end = min(len(strings), index + 16_384)
            return strings[index:end].decode("utf-8", errors="replace")

        def read_guid(index: int) -> Optional[str]:
            start = (index - 1) * 16
            if index <= 0 or start < 0 or start + 16 > len(guids):
                return None
            return str(uuid.UUID(bytes_le=guids[start:start + 16]))

        def table_rows(table_id: int):
            table_info = table_offsets.get(table_id)
            if not table_info:
                return
            start, row_size = table_info
            schema = cls.TABLE_SCHEMAS[table_id]
            widths = [column_width(column) for column in schema]
            for row_index in range(row_counts[table_id]):
                row_offset = start + row_index * row_size
                values = []
                offset = row_offset
                for width in widths:
                    values.append(cls._u(tables, offset, width))
                    offset += width
                yield values

        module_rows = table_rows(0)
        first_module = next(module_rows, None)
        if first_module:
            result["module"] = {"name": read_string(first_module[1]), "mvid": read_guid(first_module[2]),
                                "generation": first_module[0]}
        assembly_rows = table_rows(32)
        first_assembly = next(assembly_rows, None)
        if first_assembly:
            hash_algorithm, major, minor, build, revision, flags, public_key, name, culture = first_assembly
            result["assembly"] = {
                "name": read_string(name), "culture": read_string(culture) or "neutral",
                "version": f"{major}.{minor}.{build}.{revision}", "flags": flags,
                "hash_algorithm": f"0x{hash_algorithm:08X}",
                "public_key_blob_index": public_key,
            }
        references = []
        for row in table_rows(35) or ():
            major, minor, build, revision, flags, key_or_token, name, culture, hash_value = row
            references.append({
                "name": read_string(name), "culture": read_string(culture) or "neutral",
                "version": f"{major}.{minor}.{build}.{revision}", "flags": flags,
                "public_key_or_token_blob_index": key_or_token, "hash_blob_index": hash_value,
            })
            if len(references) >= 5000:
                break
        result["assembly_references"] = references
        methods = []
        for row in table_rows(6) or ():
            rva, impl_flags, flags, name, signature, first_param = row
            if len(methods) < 1000:
                methods.append({"name": read_string(name), "rva": rva,
                                "implementation_flags": impl_flags, "flags": flags,
                                "signature_blob_index": signature, "first_parameter_row": first_param})
        result["method_count"] = row_counts[6]
        result["methods"] = methods
        types = []
        type_rows = list(table_rows(2) or ())
        for index, row in enumerate(type_rows):
            flags, name, namespace, extends, first_field, first_method = row
            next_method = type_rows[index + 1][5] if index + 1 < len(type_rows) else row_counts[6] + 1
            if len(types) < 5000:
                type_name = read_string(name)
                namespace_name = read_string(namespace)
                types.append({
                    "name": type_name, "namespace": namespace_name,
                    "full_name": f"{namespace_name}.{type_name}" if namespace_name else type_name,
                    "flags": flags, "extends_coded_index": extends,
                    "method_count": max(0, next_method - first_method),
                })
        result["type_count"] = row_counts[2]
        result["types"] = types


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
        details["tls"] = self._tls_details()
        details["resources"] = self._parse_resources()
        details["base_relocations"] = self._base_relocations()
        details["certificate_records"] = self._certificate_records()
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

    def _certificate_records(self) -> list[dict[str, Any]]:
        directory = next((item for item in self.directories if item.index == 4), None)
        if not directory or not directory.rva or not directory.size:
            return []
        cursor = directory.rva
        end = min(self.file_size, cursor + directory.size)
        records = []
        while cursor + 8 <= end and len(records) < 4096:
            raw = self.reader.read_at(cursor, 8)
            if len(raw) != 8:
                break
            length, revision, certificate_type = struct.unpack("<IHH", raw)
            if length < 8 or length > end - cursor:
                break
            payload = self.reader.read_at(cursor + 8, min(length - 8, 1024 * 1024))
            records.append({
                "offset": cursor,
                "length": length,
                "revision": revision,
                "certificate_type": certificate_type,
                "certificate_type_name": {1: "X509", 2: "PKCS_SIGNED_DATA"}.get(certificate_type, "desconhecido"),
                "payload_bytes_sampled": len(payload),
                "payload_sha256_sample": hashlib.sha256(payload).hexdigest() if payload else None,
            })
            cursor += (length + 7) & ~7
        return records

    def _tls_details(self) -> dict[str, Any]:
        directory = self._directory(9)
        if not directory or not directory.file_offset:
            return {"present": False}
        width = self.pointer_size
        structure_size = 40 if width == 8 else 24
        raw = self.reader.read_at(directory.file_offset, structure_size)
        if len(raw) != structure_size:
            return {"present": True, "header_mapped": False}
        if width == 8:
            start, end, index_va, callbacks_va, zero_fill, characteristics = struct.unpack("<QQQQII", raw)
        else:
            start, end, index_va, callbacks_va, zero_fill, characteristics = struct.unpack("<IIIIII", raw)
        callbacks_rva = callbacks_va - self.image_base if callbacks_va >= self.image_base else None
        callbacks_offset = self.rva_to_offset(callbacks_rva) if callbacks_rva is not None else None
        callback_entries = []
        if callbacks_offset is not None:
            for index in range(256):
                value = self.reader.u64(callbacks_offset + index * 8) if width == 8 else self.reader.u32(callbacks_offset + index * 4)
                if value is None or value == 0:
                    break
                callback_entries.append({
                    "virtual_address": value,
                    "rva": value - self.image_base if value >= self.image_base else None,
                })
        return {
            "present": True,
            "start_raw_data_va": start,
            "end_raw_data_va": end,
            "index_va": index_va,
            "callbacks_va": callbacks_va,
            "callbacks_rva": callbacks_rva,
            "callbacks_file_offset": callbacks_offset,
            "callback_count": len(callback_entries),
            "callbacks": callback_entries,
            "zero_fill_size": zero_fill,
            "characteristics": characteristics,
        }

    def _resource_name(self, name_value: int, resource_base_rva: int) -> str:
        if not name_value & 0x80000000:
            resource_id = name_value & 0xFFFF
            return {1: "CURSOR", 2: "BITMAP", 3: "ICON", 4: "MENU", 5: "DIALOG",
                    6: "STRING", 9: "ACCELERATOR", 10: "RCDATA", 12: "GROUP_CURSOR",
                    14: "GROUP_ICON", 16: "VERSION", 24: "MANIFEST"}.get(resource_id, f"ID_{resource_id}")
        name_rva = resource_base_rva + (name_value & 0x7FFFFFFF)
        name_offset = self.rva_to_offset(name_rva)
        if name_offset is None:
            return "<nome não mapeado>"
        length = self.reader.u16(name_offset)
        if length is None or length > 4096:
            return "<nome inválido>"
        raw = self.reader.read_at(name_offset + 2, length * 2)
        if len(raw) != length * 2:
            return "<nome truncado>"
        return raw.decode("utf-16le", errors="replace")

    def _parse_resources(self) -> dict[str, Any]:
        directory = self._directory(2)
        if not directory or not directory.file_offset:
            return {"present": False, "entries": []}
        base_rva = directory.rva
        base_offset = directory.file_offset
        entry_limit = 20_000
        records: list[dict[str, Any]] = []
        type_counts: Counter[str] = Counter()
        visited: set[int] = set()

        def walk(relative_offset: int, path_names: tuple[str, ...], depth: int) -> None:
            if depth > 4 or relative_offset in visited or len(records) >= entry_limit:
                return
            visited.add(relative_offset)
            table_offset = base_offset + relative_offset
            header = self.reader.read_at(table_offset, 16)
            if len(header) != 16:
                return
            named_count, id_count = struct.unpack_from("<HH", header, 12)
            count = min(named_count + id_count, entry_limit - len(records))
            for index in range(count):
                raw = self.reader.read_at(table_offset + 16 + index * 8, 8)
                if len(raw) != 8:
                    break
                name_value, target_value = struct.unpack("<II", raw)
                name = self._resource_name(name_value, base_rva)
                next_path = path_names + (name,)
                target_offset = target_value & 0x7FFFFFFF
                if target_value & 0x80000000:
                    walk(target_offset, next_path, depth + 1)
                    continue
                data_entry_rva = base_rva + target_offset
                data_entry_offset = self.rva_to_offset(data_entry_rva)
                if data_entry_offset is None:
                    continue
                data_entry = self.reader.read_at(data_entry_offset, 16)
                if len(data_entry) != 16:
                    continue
                data_rva, size, codepage, reserved = struct.unpack("<IIII", data_entry)
                data_offset = self.rva_to_offset(data_rva)
                if data_offset is None:
                    continue
                record = {
                    "path": list(next_path), "type": next_path[0] if next_path else "unknown",
                    "name": next_path[1] if len(next_path) > 1 else None,
                    "language": next_path[2] if len(next_path) > 2 else None,
                    "data_rva": data_rva, "data_file_offset": data_offset,
                    "size": size, "codepage": codepage, "reserved": reserved,
                    "range_valid": data_offset <= self.file_size and size <= self.file_size - data_offset,
                }
                records.append(record)
                type_counts[record["type"]] += 1
        walk(0, (), 0)
        for record in records:
            if record["type"] == "MANIFEST" and record["range_valid"] and record["size"] <= 2 * 1024 * 1024:
                raw = self.reader.read_at(record["data_file_offset"], record["size"])
                record["manifest_preview"] = raw.decode("utf-8-sig", errors="replace")[:32_000]
        return {"present": True, "count": len(records), "type_counts": dict(type_counts),
                "entries": records, "truncated": len(records) >= entry_limit}

    def _base_relocations(self) -> dict[str, Any]:
        directory = self._directory(5)
        if not directory or not directory.file_offset:
            return {"present": False, "blocks": 0, "entries": 0, "types": {}}
        cursor = directory.file_offset
        end = min(self.file_size, cursor + directory.size)
        blocks = 0
        entries = 0
        types: Counter[str] = Counter()
        samples = []
        while cursor + 8 <= end and blocks < 100_000:
            header = self.reader.read_at(cursor, 8)
            if len(header) != 8:
                break
            page_rva, block_size = struct.unpack("<II", header)
            if block_size < 8 or block_size > end - cursor:
                break
            count = min((block_size - 8) // 2, 65536)
            for index in range(count):
                value = self.reader.u16(cursor + 8 + index * 2)
                if value is None:
                    break
                relocation_type = value >> 12
                offset = value & 0xFFF
                name = {0: "ABSOLUTE", 1: "HIGH", 2: "LOW", 3: "HIGHLOW", 4: "HIGHADJ",
                        5: "MIPS_JMPADDR/ARM_MOV32", 7: "THUMB_MOV32", 10: "DIR64"}.get(
                            relocation_type, f"TYPE_{relocation_type}")
                types[name] += 1
                entries += 1
                if len(samples) < 128 and relocation_type:
                    samples.append({"type": name, "rva": page_rva + offset})
            cursor += block_size
            blocks += 1
        return {"present": True, "blocks": blocks, "entries": entries,
                "types": dict(types), "samples": samples}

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
        result = {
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
        if metadata_offset is not None and metadata_size <= CLRMetadataReader.MAX_METADATA_BYTES:
            metadata_blob = self.reader.read_at(metadata_offset, metadata_size)
            if len(metadata_blob) == metadata_size:
                result["metadata"] = CLRMetadataReader.parse(metadata_blob)
            else:
                result["metadata"] = {"parsed": False, "error": "Stream de metadata .NET truncado no arquivo."}
        elif metadata_size:
            result["metadata"] = {"parsed": False, "error": "Metadata .NET maior que o limite de 64 MiB."}
        return result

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


ELF_MACHINE_NAMES = {
    0: "No machine", 2: "SPARC", 3: "x86", 8: "MIPS", 20: "PowerPC",
    21: "PowerPC64", 22: "S390", 40: "ARM", 42: "SuperH", 43: "SPARC v9",
    50: "IA-64", 62: "x86-64", 83: "AVR", 183: "AArch64", 243: "RISC-V",
    258: "LoongArch",
}

ELF_TYPE_NAMES = {0: "NONE", 1: "REL", 2: "EXEC", 3: "DYN", 4: "CORE"}
ELF_PROGRAM_TYPES = {
    0: "NULL", 1: "LOAD", 2: "DYNAMIC", 3: "INTERP", 4: "NOTE",
    5: "SHLIB", 6: "PHDR", 7: "TLS", 0x6474E550: "GNU_EH_FRAME",
    0x6474E551: "GNU_STACK", 0x6474E552: "GNU_RELRO",
}
ELF_SECTION_TYPES = {
    0: "NULL", 1: "PROGBITS", 2: "SYMTAB", 3: "STRTAB", 4: "RELA",
    5: "HASH", 6: "DYNAMIC", 7: "NOTE", 8: "NOBITS", 9: "REL",
    10: "SHLIB", 11: "DYNSYM", 14: "INIT_ARRAY", 15: "FINI_ARRAY",
    16: "PREINIT_ARRAY", 17: "GROUP", 18: "SYMTAB_SHNDX", 0x6FFFFFF6: "GNU_HASH",
    0x6FFFFFFD: "GNU_VERDEF", 0x6FFFFFFE: "GNU_VERNEED", 0x6FFFFFFF: "GNU_VERSYM",
}
ELF_SECTION_FLAG_NAMES = {0x1: "WRITE", 0x2: "ALLOC", 0x4: "EXECINSTR", 0x10: "MERGE",
                          0x20: "STRINGS", 0x40: "INFO_LINK", 0x80: "LINK_ORDER",
                          0x100: "OS_NONCONFORMING", 0x200: "GROUP", 0x400: "TLS",
                          0x80000000: "EXCLUDE"}
ELF_DYNAMIC_TAGS = {
    0: "NULL", 1: "NEEDED", 2: "PLTRELSZ", 3: "PLTGOT", 4: "HASH", 5: "STRTAB",
    6: "SYMTAB", 7: "RELA", 8: "RELASZ", 9: "RELAENT", 10: "STRSZ", 11: "SYMENT",
    12: "INIT", 13: "FINI", 14: "SONAME", 15: "RPATH", 17: "REL", 18: "RELSZ",
    19: "RELENT", 20: "PLTREL", 21: "DEBUG", 22: "TEXTREL", 23: "JMPREL",
    24: "BIND_NOW", 25: "INIT_ARRAY", 26: "FINI_ARRAY", 27: "INIT_ARRAYSZ",
    28: "FINI_ARRAYSZ", 29: "RUNPATH", 30: "FLAGS", 0x6FFFFFFB: "FLAGS_1",
    0x6FFFFFF0: "VERSYM", 0x6FFFFFFC: "VERDEF", 0x6FFFFFFE: "VERNEED",
}


class ELFParser:
    """Read ELF headers, segments, sections, dynamic libraries and symbols."""

    def __init__(self, reader: BoundedReader, file_size: int):
        self.reader = reader
        self.file_size = file_size
        self.bits = 0
        self.endian = "<"
        self.endian_name = "little"
        self.header: dict[str, Any] = {}
        self.segments: list[dict[str, Any]] = []
        self.section_rows: list[dict[str, Any]] = []
        self.notes: list[dict[str, Any]] = []
        self.dynamic: list[dict[str, Any]] = []
        self.dependencies: list[str] = []
        self.runpaths: list[str] = []
        self.symbol_rows: list[dict[str, Any]] = []

    def parse(self) -> dict[str, Any]:
        ident = self.reader.read_at(0, 16)
        if len(ident) != 16 or ident[:4] != b"\x7fELF":
            raise InspectionError("ELF identification header inválido.")
        elf_class, data_encoding, ident_version = ident[4], ident[5], ident[6]
        if elf_class not in (1, 2):
            raise InspectionError(f"ELF class inválida: {elf_class}.")
        if data_encoding not in (1, 2):
            raise InspectionError(f"ELF byte order inválida: {data_encoding}.")
        self.bits = 32 if elf_class == 1 else 64
        self.endian = "<" if data_encoding == 1 else ">"
        self.endian_name = "little" if data_encoding == 1 else "big"
        header_size = 52 if self.bits == 32 else 64
        raw = self.reader.read_at(0, header_size)
        if len(raw) != header_size:
            raise InspectionError("ELF header truncado.")
        if self.bits == 32:
            fields = struct.unpack_from(self.endian + "HHIIIIIHHHHHH", raw, 16)
            (etype, machine, version, entry, phoff, shoff, flags, ehsize,
             phentsize, phnum, shentsize, shnum, shstrndx) = fields
        else:
            fields = struct.unpack_from(self.endian + "HHIQQQIHHHHHH", raw, 16)
            (etype, machine, version, entry, phoff, shoff, flags, ehsize,
             phentsize, phnum, shentsize, shnum, shstrndx) = fields
        if phnum > 8192 or shnum > 32768:
            raise InspectionError("A tabela ELF excede o limite de entradas analisáveis.")
        if phoff > self.file_size or shoff > self.file_size:
            raise InspectionError("A tabela ELF aponta para fora do arquivo.")
        self.header = {
            "class": f"ELF{self.bits}", "bits": self.bits, "endianness": self.endian_name,
            "ident_version": ident_version, "type": etype, "type_name": ELF_TYPE_NAMES.get(etype, f"TYPE_{etype}"),
            "machine": machine, "machine_name": ELF_MACHINE_NAMES.get(machine, f"Machine {machine}"),
            "version": version, "entry_point": entry, "entry_point_file_offset": self.va_to_offset(entry),
            "program_header_offset": phoff, "section_header_offset": shoff,
            "flags": flags, "header_size": ehsize, "program_header_entry_size": phentsize,
            "program_header_count": phnum, "section_header_entry_size": shentsize,
            "section_header_count": shnum, "section_name_table_index": shstrndx,
        }
        self.segments = self._read_segments(phoff, phentsize, phnum)
        self.header["entry_point_file_offset"] = self.va_to_offset(entry)
        self.section_rows = self._read_sections(shoff, shentsize, shnum, shstrndx)
        self._read_notes()
        self._read_dynamic()
        self._read_symbols()
        interpreter = next((item.get("interpreter") for item in self.segments if item.get("interpreter")), None)
        if interpreter:
            self.header["interpreter"] = interpreter
        build_id = next((note.get("description_hex") for note in self.notes
                         if note.get("name") == "GNU" and note.get("type") == 3), None)
        if build_id:
            self.header["gnu_build_id"] = build_id
        imports = [row for row in self.symbol_rows if row.get("undefined") and row.get("name")]
        exports = [row for row in self.symbol_rows if not row.get("undefined") and row.get("binding") in {1, 2} and row.get("name")]
        libraries = [ImportLibrary("ELF dynamic symbols", [
            ImportFunction(row.get("name"), None, None, row.get("value")) for row in imports
        ])] if imports else []
        export_rows = [ExportFunction(index + 1, row.get("name"), int(row.get("value", 0)))
                       for index, row in enumerate(exports)]
        section_records = [SectionRecord(
            name=row["name"], virtual_address=row["address"], virtual_size=row["size"],
            raw_offset=row["offset"], raw_size=row["size"], characteristics=row["flags_value"],
            entropy=row.get("entropy"), mapped_end_rva=row["address"] + row["size"],
            file_end=row["offset"] + row["size"], file_range_valid=row["range_valid"], flags=row["flags"],
        ) for row in self.section_rows if row.get("type") != 8]
        findings = self._findings()
        details = dict(self.header)
        details["segments"] = self.segments
        details["dynamic_dependencies"] = self.dependencies
        details["runpaths"] = self.runpaths
        details["notes"] = self.notes
        details["symbols"] = {"total": len(self.symbol_rows), "imports": len(imports), "exports": len(exports)}
        details["sections_summary"] = {"total": len(self.section_rows), "loadable": sum("ALLOC" in row["flags"] for row in self.section_rows)}
        return {"architecture": self.header["machine_name"], "details": details,
                "sections": section_records, "directories": [], "imports": libraries,
                "exports": export_rows, "findings": findings}

    def _unpack(self, fmt: str, offset: int) -> Optional[tuple]:
        size = struct.calcsize(self.endian + fmt)
        raw = self.reader.read_at(offset, size)
        if len(raw) != size:
            return None
        return struct.unpack(self.endian + fmt, raw)

    def _read_segments(self, offset: int, entry_size: int, count: int) -> list[dict[str, Any]]:
        expected = 32 if self.bits == 32 else 56
        if count and entry_size < expected:
            return []
        result = []
        for index in range(count):
            row_offset = offset + index * entry_size
            if self.bits == 32:
                values = self._unpack("IIIIIIII", row_offset)
                if not values:
                    break
                ptype, p_offset, vaddr, paddr, filesz, memsz, pflags, align = values
            else:
                values = self._unpack("IIQQQQQQ", row_offset)
                if not values:
                    break
                ptype, pflags, p_offset, vaddr, paddr, filesz, memsz, align = values
            valid = p_offset <= self.file_size and filesz <= self.file_size - p_offset
            item = {"type": ptype, "type_name": ELF_PROGRAM_TYPES.get(ptype, f"PT_{ptype:X}"),
                    "offset": p_offset, "virtual_address": vaddr, "physical_address": paddr,
                    "file_size": filesz, "memory_size": memsz, "flags_value": pflags,
                    "flags": [name for bit, name in ((4, "R"), (2, "W"), (1, "X")) if pflags & bit],
                    "alignment": align, "file_range_valid": valid}
            if ptype == 3 and valid and filesz <= 1024 * 1024:
                item["interpreter"] = self.reader.read_at(p_offset, filesz).split(b"\0", 1)[0].decode("utf-8", errors="replace")
            result.append(item)
        return result

    def _read_sections(self, offset: int, entry_size: int, count: int, string_index: int) -> list[dict[str, Any]]:
        expected = 40 if self.bits == 32 else 64
        if not count or entry_size < expected or string_index >= count:
            return []
        rows = []
        for index in range(count):
            row_offset = offset + index * entry_size
            if self.bits == 32:
                values = self._unpack("IIIIIIIIII", row_offset)
            else:
                values = self._unpack("IIQQQQIIQQ", row_offset)
            if not values:
                break
            name_index, stype, sflags, address, file_offset, size, link, info, alignment, entsize = values
            valid = stype == 8 or (file_offset <= self.file_size and size <= self.file_size - file_offset)
            rows.append({"name_index": name_index, "name": "", "type": stype,
                         "type_name": ELF_SECTION_TYPES.get(stype, f"SHT_{stype:X}"),
                         "flags_value": sflags, "flags": _flags(sflags, ELF_SECTION_FLAG_NAMES),
                         "address": address, "offset": file_offset, "size": size,
                         "link": link, "info": info, "alignment": alignment,
                         "entry_size": entsize, "range_valid": valid})
        if string_index >= len(rows):
            return rows
        string_section = rows[string_index]
        if not string_section["range_valid"]:
            return rows
        names = self.reader.read_at(string_section["offset"], min(string_section["size"], 8 * 1024 * 1024))
        for row in rows:
            index = row["name_index"]
            if index < len(names):
                end = names.find(b"\0", index)
                if end < 0:
                    end = len(names)
                row["name"] = names[index:end].decode("utf-8", errors="replace")
            if row["type"] != 8 and row["range_valid"] and row["size"]:
                row["entropy"] = _safe_fraction(_entropy(self.reader.read_at(row["offset"], min(row["size"], 8 * 1024 * 1024))))
        return rows

    def va_to_offset(self, address: int) -> Optional[int]:
        for segment in self.segments:
            start = segment["virtual_address"]
            size = segment["file_size"]
            if start <= address < start + size:
                offset = segment["offset"] + address - start
                return offset if 0 <= offset < self.file_size else None
        return None

    def _read_notes(self) -> None:
        for section in self.section_rows:
            if section["type"] != 7 or not section["range_valid"] or section["size"] > 8 * 1024 * 1024:
                continue
            cursor = section["offset"]
            end = cursor + section["size"]
            while cursor + 12 <= end and len(self.notes) < 4096:
                values = self._unpack("III", cursor)
                if not values:
                    break
                namesz, descsz, ntype = values
                cursor += 12
                if namesz > end - cursor or descsz > end - cursor + namesz:
                    break
                name_data = self.reader.read_at(cursor, namesz)
                name = name_data.rstrip(b"\0").decode("ascii", errors="replace")
                cursor = (cursor + namesz + 3) & ~3
                description = self.reader.read_at(cursor, descsz)
                cursor = (cursor + descsz + 3) & ~3
                self.notes.append({"name": name, "type": ntype, "description_size": descsz,
                                   "description_hex": description.hex()[:512]})

    def _read_dynamic(self) -> None:
        string_table_address = None
        string_table_size = 0
        rows = []
        word = 4 if self.bits == 32 else 8
        fmt = "iI" if self.bits == 32 else "qQ"
        for section in self.section_rows:
            if section["type"] != 6 or not section["range_valid"]:
                continue
            entry_size = section["entry_size"] or word * 2
            count = min(section["size"] // entry_size, 65536)
            for index in range(count):
                values = self._unpack(fmt, section["offset"] + index * entry_size)
                if not values:
                    break
                tag, value = values
                rows.append({"tag": tag, "tag_name": ELF_DYNAMIC_TAGS.get(tag, f"DT_{tag:X}"), "value": value})
                if tag == 0:
                    break
        for row in rows:
            if row["tag"] == 5:
                string_table_address = row["value"]
            elif row["tag"] == 10:
                string_table_size = row["value"]
        string_offset = self.va_to_offset(string_table_address) if string_table_address is not None else None
        string_table = self.reader.read_at(string_offset, min(string_table_size, 32 * 1024 * 1024)) if string_offset is not None else b""
        for row in rows:
            tag = row["tag"]
            if tag in (1, 14, 15, 29) and string_table:
                index = row["value"]
                if index < len(string_table):
                    end = string_table.find(b"\0", index)
                    if end < 0:
                        end = len(string_table)
                    value = string_table[index:end].decode("utf-8", errors="replace")
                    row["string"] = value
                    if tag == 1:
                        self.dependencies.append(value)
                    elif tag == 14:
                        self.header["soname"] = value
                    else:
                        self.runpaths.append(value)
        self.dynamic = rows

    def _read_symbols(self) -> None:
        for section in self.section_rows:
            if section["type"] not in (2, 11) or not section["range_valid"]:
                continue
            if section["link"] >= len(self.section_rows):
                continue
            strings_section = self.section_rows[section["link"]]
            if not strings_section["range_valid"]:
                continue
            strings = self.reader.read_at(strings_section["offset"], min(strings_section["size"], 32 * 1024 * 1024))
            expected = (16 if self.bits == 32 else 24)
            entry_size = section["entry_size"] or expected
            if entry_size < expected:
                continue
            count = min(section["size"] // entry_size, 200_000)
            for index in range(count):
                row_offset = section["offset"] + index * entry_size
                if self.bits == 32:
                    values = self._unpack("IIIBBH", row_offset)
                    if not values:
                        break
                    name_index, value, size, info, other, shndx = values
                else:
                    values = self._unpack("IBBHQQ", row_offset)
                    if not values:
                        break
                    name_index, info, other, shndx, value, size = values
                if not name_index or name_index >= len(strings):
                    continue
                end = strings.find(b"\0", name_index)
                if end < 0:
                    end = len(strings)
                name = strings[name_index:end].decode("utf-8", errors="replace")
                if not name:
                    continue
                self.symbol_rows.append({"name": name, "value": value, "size": size,
                                         "binding": info >> 4, "type": info & 0xF,
                                         "visibility": other & 0x3, "section_index": shndx,
                                         "undefined": shndx == 0, "table": section["type_name"]})

    def _findings(self) -> list[dict[str, str]]:
        findings = []
        if self.header.get("type") == 3:
            findings.append({"level": "info", "title": "ELF dinâmico/PIE", "detail":
                             "O arquivo tem tipo ET_DYN; isso pode indicar uma biblioteca compartilhada ou um executável PIE."})
        stack = next((item for item in self.segments if item["type"] == 0x6474E551), None)
        if stack and "X" in stack["flags"]:
            findings.append({"level": "review", "title": "Pilha executável", "detail":
                             "O segmento GNU_STACK possui permissão de execução."})
        if self.runpaths:
            findings.append({"level": "review", "title": "Runpath definido", "detail":
                             f"RPATH/RUNPATH: {', '.join(self.runpaths)}"})
        if not self.header.get("entry_point_file_offset") and self.header.get("entry_point"):
            findings.append({"level": "warning", "title": "Entry point ELF não mapeado", "detail":
                             "O endereço virtual do entry point não pertence ao intervalo de bytes de um segmento LOAD."})
        return findings


MACHO_CPU_NAMES = {7: "x86", 0x01000007: "x86-64", 12: "ARM", 0x0100000C: "ARM64",
                   18: "PowerPC", 0x01000012: "PowerPC64"}
MACHO_FILE_TYPES = {1: "OBJECT", 2: "EXECUTE", 3: "FVMLIB", 4: "CORE", 5: "PRELOAD",
                    6: "DYLIB", 7: "DYLINKER", 8: "BUNDLE", 9: "DYLIB_STUB", 10: "DSYM", 11: "KEXT_BUNDLE"}
MACHO_LOAD_COMMANDS = {
    0x1: "LC_SEGMENT", 0x2: "LC_SYMTAB", 0xB: "LC_DYSYMTAB", 0xC: "LC_LOAD_DYLIB",
    0xD: "LC_ID_DYLIB", 0x18: "LC_LOAD_WEAK_DYLIB", 0x1B: "LC_UUID",
    0x1D: "LC_CODE_SIGNATURE", 0x1F: "LC_REEXPORT_DYLIB", 0x20: "LC_LAZY_LOAD_DYLIB",
    0x21: "LC_ENCRYPTION_INFO", 0x22: "LC_DYLD_INFO", 0x23: "LC_LOAD_UPWARD_DYLIB",
    0x24: "LC_VERSION_MIN_MACOSX", 0x25: "LC_VERSION_MIN_IPHONEOS", 0x26: "LC_FUNCTION_STARTS",
    0x29: "LC_DATA_IN_CODE", 0x2C: "LC_ENCRYPTION_INFO_64", 0x32: "LC_BUILD_VERSION",
    0x8000001C: "LC_RPATH", 0x80000028: "LC_MAIN", 0x80000033: "LC_DYLD_EXPORTS_TRIE",
}


class MachOParser:
    """Read thin/fat Mach-O headers, segments, dylib links, UUID and signatures."""

    MAGICS = {
        b"\xfe\xed\xfa\xce": (">", 32), b"\xce\xfa\xed\xfe": ("<", 32),
        b"\xfe\xed\xfa\xcf": (">", 64), b"\xcf\xfa\xed\xfe": ("<", 64),
    }

    def __init__(self, reader: BoundedReader, file_size: int):
        self.reader = reader
        self.file_size = file_size
        self.endian = "<"
        self.bits = 0
        self.base_offset = 0
        self.commands: list[dict[str, Any]] = []
        self.segments: list[dict[str, Any]] = []
        self.dylibs: list[str] = []
        self.rpaths: list[str] = []
        self.symbols: list[dict[str, Any]] = []
        self.details: dict[str, Any] = {}

    def parse(self) -> dict[str, Any]:
        magic = self.reader.read_at(0, 4)
        if magic in (b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca",
                     b"\xca\xfe\xba\xbf", b"\xbf\xba\xfe\xca"):
            details = self._parse_fat(magic)
            return {"architecture": "Universal Mach-O", "details": details, "sections": [],
                    "directories": [], "imports": [], "exports": [], "findings": []}
        if magic not in self.MAGICS:
            raise InspectionError("Mach-O magic não reconhecido.")
        self.endian, self.bits = self.MAGICS[magic]
        header_size = 28 if self.bits == 32 else 32
        raw = self.reader.read_at(0, header_size)
        if len(raw) != header_size:
            raise InspectionError("Mach-O header truncado.")
        if self.bits == 32:
            _, cpu, subtype, filetype, ncmds, sizeofcmds, flags = struct.unpack(self.endian + "IiiIIII", raw)
            reserved = None
        else:
            _, cpu, subtype, filetype, ncmds, sizeofcmds, flags, reserved = struct.unpack(self.endian + "IiiIIIII", raw)
        if ncmds > 100_000 or sizeofcmds > self.file_size - header_size:
            raise InspectionError("Load commands Mach-O excedem os limites do arquivo.")
        self.details = {
            "class": f"Mach-O {self.bits}-bit", "endianness": "little" if self.endian == "<" else "big",
            "cpu_type": cpu, "cpu_name": MACHO_CPU_NAMES.get(cpu, f"CPU {cpu}"),
            "cpu_subtype": subtype, "file_type": filetype,
            "file_type_name": MACHO_FILE_TYPES.get(filetype, f"FILETYPE_{filetype}"),
            "load_command_count": ncmds, "load_commands_bytes": sizeofcmds,
            "flags": flags, "reserved": reserved,
        }
        cursor = header_size
        command_end = header_size + sizeofcmds
        symtab = None
        for index in range(ncmds):
            head = self.reader.read_at(cursor, 8)
            if len(head) != 8:
                break
            cmd, cmdsize = struct.unpack(self.endian + "II", head)
            if cmdsize < 8 or cmdsize > command_end - cursor:
                raise InspectionError(f"Load command {index} possui tamanho inválido.")
            data = self.reader.read_at(cursor, cmdsize)
            if len(data) != cmdsize:
                break
            record = self._parse_command(cmd, data, cursor)
            self.commands.append(record)
            if record.get("segment"):
                self.segments.append(record["segment"])
            if record.get("dylib"):
                self.dylibs.append(record["dylib"])
            if record.get("rpath"):
                self.rpaths.append(record["rpath"])
            if record.get("symtab"):
                symtab = record["symtab"]
            if record.get("uuid"):
                self.details["uuid"] = record["uuid"]
            if record.get("code_signature"):
                self.details["code_signature"] = record["code_signature"]
            if record.get("encryption"):
                self.details["encryption"] = record["encryption"]
            if record.get("entry_point") is not None:
                self.details["entry_point_file_offset"] = record["entry_point"]
            if record.get("build_version"):
                self.details["build_version"] = record["build_version"]
            cursor += cmdsize
        if symtab:
            self.symbols = self._read_symbols(symtab)
        self.details["segments"] = self.segments
        self.details["dylibs"] = self.dylibs
        self.details["rpaths"] = self.rpaths
        self.details["load_commands"] = self.commands[:5000]
        self.details["symbols_summary"] = {
            "total": len(self.symbols),
            "undefined": sum(item.get("undefined", False) for item in self.symbols),
            "defined_external": sum(not item.get("undefined", False) and item.get("external") for item in self.symbols),
        }
        sections = []
        for segment in self.segments:
            for section in segment.get("sections", []):
                sections.append(SectionRecord(
                    name=section["name"], virtual_address=section["address"], virtual_size=section["size"],
                    raw_offset=section["offset"], raw_size=section["size"],
                    characteristics=section["flags_value"], entropy=section.get("entropy"),
                    mapped_end_rva=section["address"] + section["size"],
                    file_end=section["offset"] + section["size"],
                    file_range_valid=section["range_valid"], flags=section["flags"],
                ))
        imports = [item for item in self.symbols if item.get("undefined") and item.get("name")]
        exports = [item for item in self.symbols if not item.get("undefined") and item.get("external") and item.get("name")]
        import_groups = [ImportLibrary("Mach-O undefined symbols", [
            ImportFunction(item["name"], None, None, item.get("value")) for item in imports
        ])] if imports else []
        export_rows = [ExportFunction(index + 1, item["name"], item.get("value", 0))
                       for index, item in enumerate(exports)]
        return {"architecture": self.details["cpu_name"], "details": self.details,
                "sections": sections, "directories": [], "imports": import_groups,
                "exports": export_rows, "findings": self._findings()}

    def _parse_fat(self, magic: bytes) -> dict[str, Any]:
        is_64 = magic in (b"\xca\xfe\xba\xbf", b"\xbf\xba\xfe\xca")
        endian = ">" if magic in (b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf") else "<"
        header = self.reader.read_at(0, 8)
        if len(header) != 8:
            raise InspectionError("Fat Mach-O header truncado.")
        count = struct.unpack_from(endian + "I", header, 4)[0]
        if count > 4096:
            raise InspectionError("O Mach-O universal declara muitas arquiteturas.")
        entry_size = 32 if is_64 else 20
        architectures = []
        for index in range(count):
            raw = self.reader.read_at(8 + index * entry_size, entry_size)
            if len(raw) != entry_size:
                break
            if is_64:
                cpu, subtype, offset, size, align, reserved = struct.unpack(endian + "iiQQII", raw)
            else:
                cpu, subtype, offset, size, align = struct.unpack(endian + "iiIII", raw)
                reserved = None
            valid = offset <= self.file_size and size <= self.file_size - offset
            architectures.append({"cpu_type": cpu, "cpu_name": MACHO_CPU_NAMES.get(cpu, f"CPU {cpu}"),
                                  "cpu_subtype": subtype, "offset": offset, "size": size,
                                  "alignment": align, "reserved": reserved, "range_valid": valid})
        return {"format": "FAT64" if is_64 else "FAT32", "endianness": "big" if endian == ">" else "little",
                "architecture_count": count, "architectures": architectures}

    def _parse_command(self, command: int, data: bytes, command_offset: int) -> dict[str, Any]:
        masked = command & 0x7FFFFFFF
        result: dict[str, Any] = {"command": command, "name": MACHO_LOAD_COMMANDS.get(command, MACHO_LOAD_COMMANDS.get(masked, f"LC_{command:X}")),
                                  "size": len(data), "file_offset": command_offset}
        if masked in (1, 0x19):
            is_64 = masked == 0x19
            segsize = 72 if is_64 else 56
            if len(data) < segsize:
                return result
            name = data[8:24].split(b"\0", 1)[0].decode("utf-8", errors="replace")
            if is_64:
                vmaddr, vmsize, fileoff, filesize = struct.unpack_from(self.endian + "QQQQ", data, 24)
                maxprot, initprot, nsects, segflags = struct.unpack_from(self.endian + "IIII", data, 56)
                section_size, base = 80, 72
            else:
                vmaddr, vmsize, fileoff, filesize = struct.unpack_from(self.endian + "IIII", data, 24)
                maxprot, initprot, nsects, segflags = struct.unpack_from(self.endian + "IIII", data, 40)
                section_size, base = 68, 56
            sections = []
            for index in range(min(nsects, 8192)):
                start = base + index * section_size
                raw = data[start:start + section_size]
                if len(raw) < section_size:
                    break
                sectname = raw[:16].split(b"\0", 1)[0].decode("utf-8", errors="replace")
                segname = raw[16:32].split(b"\0", 1)[0].decode("utf-8", errors="replace")
                if is_64:
                    addr, size = struct.unpack_from(self.endian + "QQ", raw, 32)
                    offset, align, reloff, nreloc, flags = struct.unpack_from(self.endian + "IIIII", raw, 48)
                else:
                    addr, size, offset, align, reloff, nreloc, flags, reserved1, reserved2 = struct.unpack_from(self.endian + "IIIIIIIII", raw, 32)
                valid = offset <= self.file_size and size <= self.file_size - offset
                entropy = _safe_fraction(_entropy(self.reader.read_at(offset, min(size, 8 * 1024 * 1024)))) if valid and size else None
                sections.append({"name": f"{segname},{sectname}", "segment": segname, "section": sectname,
                                 "address": addr, "size": size, "offset": offset, "alignment": align,
                                 "relocation_offset": reloff, "relocation_count": nreloc, "flags_value": flags,
                                 "flags": [f"SECTION_TYPE_{flags & 0xFF:X}"], "range_valid": valid, "entropy": entropy})
            segment = {"name": name, "vm_address": vmaddr, "vm_size": vmsize, "file_offset": fileoff,
                       "file_size": filesize, "max_protection": maxprot, "initial_protection": initprot,
                       "section_count": nsects, "flags": segflags, "range_valid":
                       fileoff <= self.file_size and filesize <= self.file_size - fileoff,
                       "sections": sections}
            result["segment"] = segment
        elif masked in (0xC, 0xD, 0x18, 0x1F, 0x20, 0x23):
            if len(data) >= 24:
                name_offset, timestamp, current, compatibility = struct.unpack_from(self.endian + "IIII", data, 8)
                if 0 <= name_offset < len(data):
                    name = data[name_offset:].split(b"\0", 1)[0].decode("utf-8", errors="replace")
                    result["dylib"] = name
                    result["dylib_version"] = {"timestamp": timestamp, "current": current, "compatibility": compatibility}
        elif masked == 0x1B and len(data) >= 24:
            result["uuid"] = data[8:24].hex()
        elif masked == 0x1D and len(data) >= 16:
            dataoff, datasize = struct.unpack_from(self.endian + "II", data, 8)
            result["code_signature"] = {"offset": dataoff, "size": datasize,
                                         "range_valid": dataoff <= self.file_size and datasize <= self.file_size - dataoff}
        elif masked in (0x21, 0x2C) and len(data) >= 20:
            cryptoff, cryptsize, cryptid = struct.unpack_from(self.endian + "III", data, 8)
            result["encryption"] = {"offset": cryptoff, "size": cryptsize, "crypt_id": cryptid,
                                    "encrypted": cryptid != 0}
        elif masked == 0x2 and len(data) >= 24:
            symoff, nsyms, stroff, strsize = struct.unpack_from(self.endian + "IIII", data, 8)
            result["symtab"] = {"symbol_offset": symoff, "symbol_count": nsyms,
                                "string_offset": stroff, "string_size": strsize}
        elif command == 0x8000001C and len(data) >= 12:
            path_offset = struct.unpack_from(self.endian + "I", data, 8)[0]
            if path_offset < len(data):
                result["rpath"] = data[path_offset:].split(b"\0", 1)[0].decode("utf-8", errors="replace")
        elif command == 0x80000028 and len(data) >= 24:
            entryoff, stacksize = struct.unpack_from(self.endian + "QQ", data, 8)
            result["entry_point"] = entryoff
            result["main_stack_size"] = stacksize
        elif masked == 0x32 and len(data) >= 24:
            platform, minimum, sdk, ntools = struct.unpack_from(self.endian + "IIII", data, 8)
            result["build_version"] = {"platform": platform, "minimum_os": minimum, "sdk": sdk, "tool_count": ntools}
        return result

    def _read_symbols(self, symtab: dict[str, Any]) -> list[dict[str, Any]]:
        symoff, nsyms = symtab["symbol_offset"], min(symtab["symbol_count"], 200_000)
        stroff, strsize = symtab["string_offset"], symtab["string_size"]
        width = 16 if self.bits == 64 else 12
        if symoff > self.file_size or nsyms * width > self.file_size - symoff:
            return []
        strings = self.reader.read_at(stroff, min(strsize, 32 * 1024 * 1024))
        result = []
        for index in range(nsyms):
            offset = symoff + index * width
            if self.bits == 64:
                values = self.reader.read_at(offset, 16)
                if len(values) != 16:
                    break
                strx, n_type, n_sect, n_desc, value = struct.unpack(self.endian + "IBBHQ", values)
            else:
                values = self.reader.read_at(offset, 12)
                if len(values) != 12:
                    break
                strx, value, n_type, n_sect, n_desc = struct.unpack(self.endian + "II BBH", values)
            if strx >= len(strings):
                name = ""
            else:
                end = strings.find(b"\0", strx)
                if end < 0:
                    end = len(strings)
                name = strings[strx:end].decode("utf-8", errors="replace")
            external = bool(n_type & 0x01)
            undefined = (n_type & 0x0E) == 0
            result.append({"name": name, "value": value, "type": n_type, "section": n_sect,
                           "description": n_desc, "external": external, "undefined": undefined})
        return result

    def _findings(self) -> list[dict[str, str]]:
        findings = []
        encryption = self.details.get("encryption")
        if encryption and encryption.get("encrypted"):
            findings.append({"level": "review", "title": "Mach-O com criptografia registrada", "detail":
                             f"LC_ENCRYPTION_INFO indica cryptid {encryption.get('crypt_id')}."})
        if self.rpaths:
            findings.append({"level": "review", "title": "LC_RPATH definido", "detail": ", ".join(self.rpaths)})
        if self.details.get("file_type") == 6:
            findings.append({"level": "info", "title": "Biblioteca dinâmica Mach-O", "detail":
                             "O header marca o arquivo como dylib."})
        return findings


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
        hashes, entropy_value = _hashes_entropy_stream(handle, file_size)
        entropy = _safe_fraction(entropy_value)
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
        elif prefix.startswith(b"\x7fELF"):
            try:
                elf_result = ELFParser(reader, file_size).parse()
                format_name = "ELF"
                architecture = elf_result["architecture"]
                details = elf_result["details"]
                sections = elf_result["sections"]
                directories = elf_result["directories"]
                imports = elf_result["imports"]
                exports = elf_result["exports"]
                findings.extend(elf_result["findings"])
            except (InspectionError, struct.error, OverflowError, ValueError) as exc:
                format_name = "ELF (cabeçalho inválido ou incompleto)"
                findings.append({"level": "warning", "title": "Cabeçalhos ELF incompletos", "detail": str(exc)})
        elif prefix[:4] in MachOParser.MAGICS or prefix[:4] in {
            b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca", b"\xca\xfe\xba\xbf", b"\xbf\xba\xfe\xca",
        }:
            try:
                macho_result = MachOParser(reader, file_size).parse()
                format_name = "Mach-O"
                architecture = macho_result["architecture"]
                details = macho_result["details"]
                sections = macho_result["sections"]
                directories = macho_result["directories"]
                imports = macho_result["imports"]
                exports = macho_result["exports"]
                findings.extend(macho_result["findings"])
            except (InspectionError, struct.error, OverflowError, ValueError) as exc:
                format_name = "Mach-O (cabeçalho inválido ou incompleto)"
                findings.append({"level": "warning", "title": "Cabeçalhos Mach-O incompletos", "detail": str(exc)})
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


INSPECTION_CACHE_SCHEMA = "utilityhub.inspection-cache.v1"
INSPECTION_CACHE_LIMIT_BYTES = 192 * 1024 * 1024
INSPECTION_CACHE_LIMIT_ENTRIES = 600
INSPECTION_CACHE_MAX_REPORT_BYTES = 16 * 1024 * 1024


def _inspection_cache_path() -> Path:
    if os.environ.get("LOCALAPPDATA"):
        root = Path(os.environ["LOCALAPPDATA"])
    elif os.environ.get("APPDATA"):
        root = Path(os.environ["APPDATA"])
    elif os.environ.get("XDG_CACHE_HOME"):
        root = Path(os.environ["XDG_CACHE_HOME"])
    else:
        root = Path.home() / ".cache"
    return root / "Utility Hub" / "Py Source Finder" / "cache" / "inspections.sqlite3"


class InspectionCache:
    """Thread-safe SQLite cache for static reports, invalidated by file identity and options."""

    def __init__(self, path: str | os.PathLike[str] | None = None, *,
                 max_bytes: int = INSPECTION_CACHE_LIMIT_BYTES,
                 max_entries: int = INSPECTION_CACHE_LIMIT_ENTRIES):
        self.path = Path(path).expanduser().resolve() if path else _inspection_cache_path()
        self.max_bytes = max(1024 * 1024, int(max_bytes))
        self.max_entries = max(1, int(max_entries))
        self._lock = threading.RLock()
        self._connection = None
        self._initialize()

    def _connect(self):
        if self._connection is not None:
            return self._connection
        self.path.parent.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(self.path, timeout=8.0, check_same_thread=False)
        connection.execute("PRAGMA busy_timeout=8000")
        self._connection = connection
        return self._connection

    def _initialize(self):
        with self._lock:
            connection = self._connect()
            try:
                connection.execute("PRAGMA journal_mode=WAL")
                connection.execute("PRAGMA synchronous=NORMAL")
                connection.execute(
                    "CREATE TABLE IF NOT EXISTS inspection_cache ("
                    "cache_key TEXT PRIMARY KEY, schema_name TEXT NOT NULL, source_path TEXT NOT NULL, "
                    "source_size INTEGER NOT NULL, source_mtime INTEGER NOT NULL, source_ctime INTEGER NOT NULL, "
                    "options_json TEXT NOT NULL, payload_json TEXT NOT NULL, payload_size INTEGER NOT NULL, "
                    "created_at TEXT NOT NULL, accessed_at REAL NOT NULL)"
                )
                connection.execute("CREATE INDEX IF NOT EXISTS idx_inspection_cache_access "
                                   "ON inspection_cache(accessed_at)")
                connection.commit()
            except sqlite3.Error:
                try:
                    connection.close()
                except sqlite3.Error:
                    pass
                self._connection = None

    @staticmethod
    def _identity(path: str | os.PathLike[str]) -> tuple[str, int, int, int]:
        target = Path(path).expanduser().resolve(strict=True)
        metadata = target.stat()
        if not target.is_file():
            raise InspectionError("O caminho informado não é um arquivo regular.")
        return (os.path.normcase(str(target)), metadata.st_size,
                getattr(metadata, "st_mtime_ns", int(metadata.st_mtime * 1_000_000_000)),
                getattr(metadata, "st_ctime_ns", int(metadata.st_ctime * 1_000_000_000)))

    @staticmethod
    def _key(identity: tuple[str, int, int, int], options: dict[str, Any]) -> tuple[str, str]:
        options_json = json.dumps(options, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        material = "\0".join((INSPECTION_CACHE_SCHEMA, *map(str, identity), options_json))
        return hashlib.sha256(material.encode("utf-8", errors="surrogatepass")).hexdigest(), options_json

    @staticmethod
    def _from_dict(data: dict[str, Any]) -> ArtifactReport:
        file_data = data.get("file") or {}
        imports = []
        for library in data.get("imports", []):
            imports.append(ImportLibrary(
                name=str(library.get("name", "")),
                original_thunk_rva=int(library.get("original_thunk_rva", 0)),
                first_thunk_rva=int(library.get("first_thunk_rva", 0)),
                functions=[ImportFunction(**item) for item in library.get("functions", [])],
            ))
        return ArtifactReport(
            path=str(file_data.get("path", "")), file_name=str(file_data.get("name", "")),
            file_size=int(file_data.get("size", 0)), created_at=str(data.get("created_at", "")),
            format=str(file_data.get("format", "Desconhecido")),
            hashes=dict(file_data.get("hashes") or {}), entropy=file_data.get("entropy"),
            architecture=data.get("architecture"), details=dict(data.get("details") or {}),
            sections=[SectionRecord(**item) for item in data.get("sections", [])],
            directories=[DataDirectory(**item) for item in data.get("directories", [])],
            imports=imports, exports=[ExportFunction(**item) for item in data.get("exports", [])],
            strings=list(data.get("strings") or []),
            indicators={str(key): list(value) for key, value in (data.get("indicators") or {}).items()},
            import_hints=[dict(item) for item in data.get("import_hints", [])],
            findings=[dict(item) for item in data.get("findings", [])],
            notes=list(data.get("notes") or []),
        )

    def get(self, path: str | os.PathLike[str], options: dict[str, Any]) -> Optional[ArtifactReport]:
        try:
            identity = self._identity(path)
            cache_key, options_json = self._key(identity, options)
        except (OSError, ValueError, RuntimeError):
            return None
        with self._lock:
            connection = None
            try:
                connection = self._connect()
                row = connection.execute(
                    "SELECT schema_name, options_json, payload_json FROM inspection_cache WHERE cache_key=?",
                    (cache_key,),
                ).fetchone()
                if row is None:
                    return None
                if row[0] != INSPECTION_CACHE_SCHEMA or row[1] != options_json:
                    connection.execute("DELETE FROM inspection_cache WHERE cache_key=?", (cache_key,))
                    connection.commit()
                    return None
                report = self._from_dict(json.loads(row[2]))
                if self._identity(path) != identity:
                    return None
                return report
            except (OSError, sqlite3.Error, json.JSONDecodeError, TypeError, ValueError, KeyError,
                    AttributeError, OverflowError, IndexError):
                if connection is not None:
                    try:
                        connection.execute("DELETE FROM inspection_cache WHERE cache_key=?", (cache_key,))
                        connection.commit()
                    except sqlite3.Error:
                        pass
                return None

    def put(self, report: ArtifactReport, identity: tuple[str, int, int, int], options: dict[str, Any]) -> bool:
        try:
            cache_key, options_json = self._key(identity, options)
            payload = json.dumps(report.to_dict(), ensure_ascii=False, separators=(",", ":"))
        except (TypeError, ValueError, AttributeError):
            return False
        payload_size = len(payload.encode("utf-8"))
        if payload_size > min(self.max_bytes // 4, INSPECTION_CACHE_MAX_REPORT_BYTES):
            return False
        timestamp = _dt.datetime.now().astimezone().isoformat(timespec="seconds")
        with self._lock:
            connection = None
            try:
                connection = self._connect()
                connection.execute(
                    "INSERT INTO inspection_cache(cache_key,schema_name,source_path,source_size,source_mtime,"
                    "source_ctime,options_json,payload_json,payload_size,created_at,accessed_at) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(cache_key) DO UPDATE SET "
                    "payload_json=excluded.payload_json,payload_size=excluded.payload_size,"
                    "created_at=excluded.created_at,accessed_at=excluded.accessed_at",
                    (cache_key, INSPECTION_CACHE_SCHEMA, identity[0], identity[1], identity[2], identity[3],
                     options_json, payload, payload_size, timestamp, time.time()),
                )
                connection.commit()
                self._trim(connection)
                return True
            except (OSError, sqlite3.Error, TypeError, ValueError):
                if connection is not None:
                    try:
                        connection.rollback()
                    except sqlite3.Error:
                        pass
                return False

    def _trim(self, connection):
        count, total_bytes = connection.execute(
            "SELECT COUNT(*), COALESCE(SUM(payload_size),0) FROM inspection_cache"
        ).fetchone()
        while count > self.max_entries or total_bytes > self.max_bytes:
            row = connection.execute(
                "SELECT cache_key,payload_size FROM inspection_cache ORDER BY accessed_at ASC LIMIT 1"
            ).fetchone()
            if row is None:
                break
            connection.execute("DELETE FROM inspection_cache WHERE cache_key=?", (row[0],))
            count -= 1
            total_bytes -= int(row[1])
        connection.commit()

    def stats(self) -> dict[str, Any]:
        with self._lock:
            connection = None
            try:
                connection = self._connect()
                count, total_bytes = connection.execute(
                    "SELECT COUNT(*), COALESCE(SUM(payload_size),0) FROM inspection_cache"
                ).fetchone()
                return {"entries": int(count), "payload_bytes": int(total_bytes),
                        "limit_entries": self.max_entries, "limit_bytes": self.max_bytes,
                        "database": str(self.path)}
            except (OSError, sqlite3.Error):
                return {"entries": 0, "payload_bytes": 0, "limit_entries": self.max_entries,
                        "limit_bytes": self.max_bytes, "database": str(self.path), "error": "indisponível"}

    def clear(self) -> int:
        with self._lock:
            connection = None
            try:
                connection = self._connect()
                connection.execute("DELETE FROM inspection_cache")
                removed = connection.execute("SELECT changes()").fetchone()[0]
                connection.commit()
                return int(removed)
            except (OSError, sqlite3.Error):
                return 0

    def close(self) -> None:
        with self._lock:
            if self._connection is not None:
                try:
                    self._connection.close()
                finally:
                    self._connection = None


_INSPECTION_CACHE: Optional[InspectionCache] = None
_INSPECTION_CACHE_LOCK = threading.Lock()


def inspection_cache() -> InspectionCache:
    global _INSPECTION_CACHE
    if _INSPECTION_CACHE is None:
        with _INSPECTION_CACHE_LOCK:
            if _INSPECTION_CACHE is None:
                _INSPECTION_CACHE = InspectionCache()
    return _INSPECTION_CACHE


def inspect_artifact_cached(path: str | os.PathLike[str], *, extract_strings: bool = True,
                            min_string_length: int = DEFAULT_MIN_STRING_LENGTH,
                            max_strings: int = MAX_STRING_COUNT,
                            cache: Optional[InspectionCache] = None) -> ArtifactReport:
    """Reuse a report while its file fingerprint and analysis options remain unchanged."""
    options = {"extract_strings": bool(extract_strings),
               "min_string_length": max(3, int(min_string_length)),
               "max_strings": max(0, min(int(max_strings), MAX_STRING_COUNT))}
    try:
        active_cache = cache or inspection_cache()
    except (OSError, sqlite3.Error):
        return inspect_artifact(path, extract_strings=extract_strings,
                                min_string_length=min_string_length, max_strings=max_strings)
    cached = active_cache.get(path, options)
    if cached is not None:
        return cached
    try:
        identity = active_cache._identity(path)
    except (OSError, ValueError, RuntimeError):
        identity = None
    report = inspect_artifact(path, extract_strings=extract_strings,
                              min_string_length=min_string_length, max_strings=max_strings)
    if identity is not None:
        try:
            if active_cache._identity(path) == identity:
                active_cache.put(report, identity, options)
        except (OSError, ValueError, RuntimeError):
            pass
    return report


def inspect_many(paths: Iterable[str | os.PathLike[str]], *, stop_on_error: bool = False,
                 extract_strings: bool = True) -> list[dict[str, Any]]:
    """Inspect multiple files, retaining per-file errors as records."""
    results: list[dict[str, Any]] = []
    for raw_path in paths:
        path = str(raw_path)
        try:
            results.append({"path": path, "ok": True,
                            "analysis": inspect_artifact_cached(raw_path, extract_strings=extract_strings).to_dict()})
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


# ===== MÓDULO INTEGRADO: analysis_reports.py =====
"""Exportação de relatórios estáticos do Utility Hub.

Os relatórios funcionam sem rede e sem dependências externas. HTML recebe
escape em todos os valores dinâmicos; caminhos e nomes de arquivo não viram
marcação executável. Cada arquivo é salvo por substituição atômica para que um
fechamento inesperado não deixe o relatório pela metade.
"""


import csv
import datetime as _dt
import html
import json
import os
import re
import tempfile
from pathlib import Path
from typing import Any, Iterable, Optional, TextIO


REPORT_SCHEMA = "utilityhub.analysis-report.v1"
_LEVEL_ORDER = {"critical": 0, "high": 1, "review": 2, "warning": 3, "info": 4}
_LEVEL_LABELS = {
    "critical": "CRÍTICO",
    "high": "ALTO",
    "review": "REVISAR",
    "warning": "AVISO",
    "info": "INFO",
}
_LEVEL_COLORS = {
    "critical": "#ff657a",
    "high": "#ff9b69",
    "review": "#f5c76b",
    "warning": "#7cb8ff",
    "info": "#57d7e8",
}


def _as_dict(report: Any) -> dict[str, Any]:
    if hasattr(report, "to_dict"):
        result = report.to_dict()
    elif isinstance(report, dict):
        result = dict(report)
    else:
        raise TypeError("O relatório precisa ser um dict ou implementar to_dict().")
    if not isinstance(result, dict):
        raise TypeError("to_dict() precisa retornar um dict.")
    return result


def _file_data(report: dict[str, Any]) -> dict[str, Any]:
    value = report.get("file", {})
    return value if isinstance(value, dict) else {}


def _details(report: dict[str, Any]) -> dict[str, Any]:
    value = report.get("details", {})
    return value if isinstance(value, dict) else {}


def _display(value: Any, empty: str = "—") -> str:
    if value is None or value == "":
        return empty
    if isinstance(value, bool):
        return "Sim" if value else "Não"
    if isinstance(value, int):
        return f"{value:,}".replace(",", ".")
    if isinstance(value, float):
        return f"{value:.5f}".rstrip("0").rstrip(".")
    if isinstance(value, (list, tuple)):
        return ", ".join(_display(item, "") for item in value) or empty
    if isinstance(value, dict):
        return json.dumps(value, ensure_ascii=False, sort_keys=True)
    return str(value)


def _escape(value: Any) -> str:
    return html.escape(_display(value), quote=True)


def _pretty_bytes(value: Any) -> str:
    try:
        number = int(value)
    except (TypeError, ValueError, OverflowError):
        return "—"
    if number < 0:
        return f"{number:,} bytes".replace(",", ".")
    units = ("bytes", "KB", "MB", "GB", "TB")
    amount = float(number)
    unit = units[0]
    for candidate in units:
        unit = candidate
        if amount < 1024 or candidate == units[-1]:
            break
        amount /= 1024
    if unit == "bytes":
        return f"{number:,} bytes".replace(",", ".")
    return f"{amount:.2f} {unit}"


def _safe_slug(value: str, fallback: str = "analise") -> str:
    text = re.sub(r"[^A-Za-z0-9._-]+", "_", value.strip())
    text = text.strip("._-")[:96]
    return text or fallback


def _stable_timestamp(report: dict[str, Any]) -> str:
    created = report.get("created_at")
    if created:
        return str(created)
    return _dt.datetime.now().astimezone().isoformat(timespec="seconds")


def _key_values(report: dict[str, Any]) -> list[tuple[str, Any]]:
    file_data = _file_data(report)
    details = _details(report)
    values: list[tuple[str, Any]] = [
        ("Nome", file_data.get("name")),
        ("Caminho", file_data.get("path")),
        ("Formato", file_data.get("format")),
        ("Tamanho", _pretty_bytes(file_data.get("size"))),
        ("Arquitetura", report.get("architecture")),
        ("Entropia da amostra", file_data.get("entropy")),
        ("SHA-256", file_data.get("hashes", {}).get("sha256") if isinstance(file_data.get("hashes"), dict) else None),
    ]
    if details:
        for field, label in (
            ("machine_name", "Máquina"),
            ("timestamp_utc", "Timestamp do cabeçalho (UTC)"),
            ("image_base", "Image base"),
            ("entry_point_rva", "Entry point RVA"),
            ("entry_point_file_offset", "Entry point no arquivo"),
            ("subsystem_name", "Subsystem"),
            ("is_dll", "Marcado como DLL"),
            ("optional_header_format", "Optional header"),
        ):
            if field in details:
                value = details[field]
                if field in {"image_base", "entry_point_rva", "entry_point_file_offset"} and value is not None:
                    value = f"0x{int(value):X}"
                values.append((label, value))
    hashes = file_data.get("hashes", {})
    if isinstance(hashes, dict):
        for key in ("md5", "sha1"):
            if hashes.get(key):
                values.append((key.upper(), hashes[key]))
    return values


def _table(headers: Iterable[str], rows: Iterable[Iterable[Any]], *, empty: str = "Nenhum item encontrado.") -> str:
    header_html = "".join(f"<th scope=\"col\">{_escape(header)}</th>" for header in headers)
    body_rows = []
    for row in rows:
        values = [f"<td>{_escape(value)}</td>" for value in row]
        body_rows.append("<tr>" + "".join(values) + "</tr>")
    body = "".join(body_rows) or f"<tr><td class=\"empty\" colspan=\"99\">{_escape(empty)}</td></tr>"
    return f"<div class=\"table-wrap\"><table><thead><tr>{header_html}</tr></thead><tbody>{body}</tbody></table></div>"


def _section_html(report: dict[str, Any]) -> str:
    return _table(
        ("Seção", "RVA", "Tamanho virtual", "Offset bruto", "Bytes", "Entropia", "Atributos", "Intervalo válido"),
        ((item.get("name"), f"0x{item.get('virtual_address', 0):X}", item.get("virtual_size"),
          f"0x{item.get('raw_offset', 0):X}", item.get("raw_size"), item.get("entropy"),
          ", ".join(item.get("flags", [])), item.get("file_range_valid"))
         for item in report.get("sections", []) if isinstance(item, dict)),
    )


def _directory_html(report: dict[str, Any]) -> str:
    rows = []
    for item in report.get("directories", []):
        if not isinstance(item, dict):
            continue
        rows.append((item.get("name"), item.get("index"), f"0x{item.get('rva', 0):X}",
                     item.get("size"),
                     f"0x{item['file_offset']:X}" if item.get("file_offset") is not None else None,
                     item.get("mapped")))
    return _table(("Diretório", "Índice", "RVA / offset", "Tamanho", "Offset no arquivo", "Mapeado"), rows)


def _imports_html(report: dict[str, Any]) -> str:
    rows = []
    for library in report.get("imports", []):
        if not isinstance(library, dict):
            continue
        functions = library.get("functions", [])
        if not functions:
            rows.append((library.get("name"), "—", "—", "—"))
            continue
        for function in functions:
            if not isinstance(function, dict):
                continue
            name = function.get("name") or "—"
            ordinal = function.get("ordinal")
            rows.append((library.get("name"), name, ordinal, function.get("hint")))
    return _table(("Biblioteca", "Função", "Ordinal", "Hint"), rows,
                  empty="O arquivo não contém imports mapeados.")


def _exports_html(report: dict[str, Any]) -> str:
    rows = []
    for item in report.get("exports", []):
        if isinstance(item, dict):
            rows.append((item.get("ordinal"), item.get("name") or "(sem nome)",
                         f"0x{item.get('rva', 0):X}", item.get("forwarder")))
    return _table(("Ordinal", "Nome", "RVA", "Forwarder"), rows,
                  empty="O arquivo não contém exports mapeados.")


def _findings_html(report: dict[str, Any]) -> str:
    findings = report.get("findings", [])
    rows = []
    for finding in sorted((item for item in findings if isinstance(item, dict)),
                          key=lambda item: _LEVEL_ORDER.get(str(item.get("level", "info")), 99)):
        level = str(finding.get("level", "info")).lower()
        color = _LEVEL_COLORS.get(level, _LEVEL_COLORS["info"])
        label = _LEVEL_LABELS.get(level, level.upper())
        rows.append((f"<span class=\"badge\" style=\"--badge:{color}\">{_escape(label)}</span>",
                     _escape(finding.get("title")), _escape(finding.get("detail"))))
    if rows:
        header_html = "<th>Nível</th><th>Observação</th><th>Detalhe</th>"
        row_html = "".join(f"<tr><td>{level}</td><td>{title}</td><td>{detail}</td></tr>"
                           for level, title, detail in rows)
        return f"<div class=\"table-wrap\"><table><thead><tr>{header_html}</tr></thead><tbody>{row_html}</tbody></table></div>"
    return "<p class=\"muted\">Nenhum achado foi registrado.</p>"


def _indicators_html(report: dict[str, Any]) -> str:
    indicators = report.get("indicators", {})
    blocks = []
    if not isinstance(indicators, dict):
        return "<p class=\"muted\">Nenhum indicador encontrado.</p>"
    for kind, values in sorted(indicators.items()):
        escaped_values = "".join(f"<li><code>{_escape(value)}</code></li>" for value in values)
        blocks.append(f"<details class=\"indicator\"><summary>{_escape(kind)} <span>{len(values)}</span></summary><ul>{escaped_values}</ul></details>")
    return "".join(blocks) or "<p class=\"muted\">Nenhum indicador encontrado.</p>"


def _strings_html(report: dict[str, Any], limit: int = 10_000) -> str:
    strings = report.get("strings", [])
    shown = strings[:max(0, limit)] if isinstance(strings, list) else []
    rows = ((index + 1, value) for index, value in enumerate(shown))
    extra = f"<p class=\"muted\">Mostrando {len(shown):,} de {len(strings):,} strings.</p>" if len(strings) > len(shown) else ""
    return extra + _table(("#", "String imprimível"), rows, empty="Strings não foram extraídas para este relatório.")


def render_html(report: Any) -> str:
    """Build a self-contained, offline HTML report."""
    data = _as_dict(report)
    file_data = _file_data(data)
    name = _escape(file_data.get("name", "Análise de arquivo"))
    format_name = _escape(file_data.get("format", "Formato desconhecido"))
    facts = _table(("Propriedade", "Valor"), _key_values(data))
    entropy = file_data.get("entropy")
    entropy_note = ""
    if entropy is not None:
        entropy_note = f"<span class=\"metric-value\">{float(entropy):.3f}</span><span class=\"metric-label\">entropia da amostra</span>"
    hash_value = file_data.get("hashes", {}).get("sha256", "") if isinstance(file_data.get("hashes"), dict) else ""
    short_hash = hash_value[:16] + "…" if len(hash_value) > 20 else hash_value
    metrics = (
        f"<div class=\"metric\"><span class=\"metric-value\">{_escape(_pretty_bytes(file_data.get('size')))}</span><span class=\"metric-label\">tamanho</span></div>"
        f"<div class=\"metric\"><span class=\"metric-value\">{_escape(len(data.get('sections', [])))}</span><span class=\"metric-label\">seções</span></div>"
        f"<div class=\"metric\"><span class=\"metric-value\">{_escape(len(data.get('imports', [])))}</span><span class=\"metric-label\">bibliotecas importadas</span></div>"
        f"<div class=\"metric\"><span class=\"metric-value\">{_escape(len(data.get('findings', [])))}</span><span class=\"metric-label\">observações</span></div>"
        + (f"<div class=\"metric\">{entropy_note}</div>" if entropy_note else "")
    )
    notes_html = "".join(f"<li>{_escape(note)}</li>" for note in data.get("notes", []))
    created = _escape(_stable_timestamp(data))
    details = _details(data)
    clr_details = details.get("clr")
    clr_section = ""
    if isinstance(clr_details, dict) and clr_details.get("present"):
        clr_section = "<section><h2>.NET / CLR</h2>" + _table(
            ("Campo", "Valor"), ((key, value) for key, value in clr_details.items())) + "</section>"
    debug_records = details.get("debug_records", [])
    debug_section = ""
    if debug_records:
        debug_section = "<section><h2>Depuração e símbolos</h2>" + _table(
            ("Tipo", "Timestamp", "PDB", "Dados"),
            ((record.get("type"), record.get("timestamp"),
              record.get("pdb", {}).get("path") if isinstance(record.get("pdb"), dict) else None,
              record.get("data_size")) for record in debug_records if isinstance(record, dict))) + "</section>"
    return f"""<!doctype html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="dark">
<meta name="description" content="Relatório estático de metadados do Utility Hub">
<title>{name} · Utility Hub</title>
<style>
:root {{ color-scheme: dark; --bg:#080d18; --panel:#101827; --panel2:#141f32; --line:#26354e; --text:#eef3fc; --muted:#9aa9c2; --cyan:#57d7e8; --violet:#9386ff; --green:#52d49a; }}
* {{ box-sizing:border-box; }}
body {{ margin:0; background:radial-gradient(ellipse at 80% -20%,#243150 0,transparent 45%),var(--bg); color:var(--text); font:14px/1.55 Segoe UI,Arial,sans-serif; }}
header {{ padding:42px max(24px,calc((100% - 1280px)/2)) 30px; border-bottom:1px solid var(--line); background:#0c1321e8; }}
.brand {{ color:var(--cyan); font-size:11px; font-weight:700; letter-spacing:.16em; text-transform:uppercase; }}
h1 {{ margin:12px 0 4px; font-size:clamp(25px,4vw,42px); line-height:1.1; letter-spacing:-.035em; overflow-wrap:anywhere; }}
.subtitle {{ color:var(--muted); margin:0; }}
main {{ width:min(1280px,calc(100% - 40px)); margin:26px auto 64px; }}
.metrics {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(150px,1fr)); gap:10px; margin-bottom:18px; }}
.metric,.card {{ background:linear-gradient(145deg,#121d30,#0f1727); border:1px solid var(--line); border-radius:12px; }}
.metric {{ padding:15px 17px; min-height:83px; display:flex; flex-direction:column; justify-content:center; }}
.metric-value {{ color:var(--cyan); font:700 18px/1.25 Consolas,monospace; overflow-wrap:anywhere; }}
.metric-label {{ color:var(--muted); font-size:11px; margin-top:5px; }}
.card {{ padding:18px; margin:13px 0; overflow:hidden; }}
h2 {{ font-size:17px; margin:0 0 13px; letter-spacing:-.015em; }}
.table-wrap {{ max-width:100%; overflow:auto; border:1px solid var(--line); border-radius:8px; }}
table {{ border-collapse:collapse; width:100%; min-width:640px; font-size:12px; }}
th {{ color:var(--cyan); text-align:left; background:#141f32; font-size:10px; text-transform:uppercase; letter-spacing:.07em; position:sticky; top:0; }}
th,td {{ padding:9px 11px; border-bottom:1px solid #202d43; vertical-align:top; }}
tbody tr:last-child td {{ border-bottom:0; }}
tbody tr:hover {{ background:#162238; }}
td {{ overflow-wrap:anywhere; }}
td code,code {{ color:#a9d6ff; font:11px/1.5 Consolas,monospace; }}
.empty,.muted {{ color:var(--muted); }}
.badge {{ display:inline-block; padding:2px 7px; border:1px solid var(--badge); border-radius:999px; color:var(--badge); font-size:10px; font-weight:700; letter-spacing:.04em; white-space:nowrap; }}
.indicator {{ margin:7px 0; border:1px solid var(--line); border-radius:8px; background:#111b2c; }}
.indicator summary {{ cursor:pointer; padding:9px 12px; color:var(--cyan); font-weight:650; }}
.indicator summary span {{ float:right; color:var(--muted); }}
.indicator ul {{ margin:0; padding:4px 30px 12px; }}
.indicator li {{ padding:3px 0; overflow-wrap:anywhere; }}
.notice {{ border-left:3px solid var(--cyan); color:var(--muted); padding:4px 0 4px 13px; }}
footer {{ color:var(--muted); padding:22px 0 0; font-size:11px; }}
@media(max-width:640px) {{ header {{ padding:28px 20px 24px; }} main {{ width:calc(100% - 24px); margin-top:14px; }} .card {{ padding:13px; }} }}
@media print {{ body {{ color:#111; background:white; }} header,.metric,.card {{ color:#111; background:white; border-color:#bbb; }} .metric-value,th,h2,.brand {{ color:#123; }} td,th {{ border-color:#ccc; }} .table-wrap {{ overflow:visible; }} table {{ min-width:0; }} .indicator {{ break-inside:avoid; }} }}
</style>
</head>
<body>
<header><div class="brand">Utility Hub · Inspeção estática</div><h1>{name}</h1><p class="subtitle">{format_name} · criado em {created}</p></header>
<main>
<div class="metrics">{metrics}</div>
<section class="card"><h2>Resumo do arquivo</h2>{facts}</section>
<section class="card"><h2>Achados para revisão</h2>{_findings_html(data)}</section>
<section class="card"><h2>Indicadores extraídos de strings</h2>{_indicators_html(data)}</section>
<section class="card"><h2>Seções</h2>{_section_html(data)}</section>
<section class="card"><h2>Diretórios PE</h2>{_directory_html(data)}</section>
<section class="card"><h2>Bibliotecas e funções importadas</h2>{_imports_html(data)}</section>
<section class="card"><h2>Funções exportadas</h2>{_exports_html(data)}</section>
{clr_section}
{debug_section}
<section class="card"><h2>Strings imprimíveis</h2>{_strings_html(data)}</section>
<section class="card"><h2>Notas de interpretação</h2><ul>{notes_html}</ul><p class="notice">Este relatório apresenta metadados estáticos. Indicadores e heurísticas precisam de interpretação contextual.</p></section>
<footer>Relatório local e autocontido · Utility Hub · Schema {_escape(data.get('schema', REPORT_SCHEMA))}</footer>
</main>
</body>
</html>"""


def render_markdown(report: Any) -> str:
    """Build a compact Markdown report for documentation and issue tracking."""
    data = _as_dict(report)
    file_data = _file_data(data)
    lines = [
        f"# Inspeção: {_display(file_data.get('name'))}",
        "",
        f"- **Formato:** {_display(file_data.get('format'))}",
        f"- **Tamanho:** {_pretty_bytes(file_data.get('size'))}",
        f"- **Arquitetura:** {_display(data.get('architecture'))}",
        f"- **SHA-256:** `{_display(file_data.get('hashes', {}).get('sha256') if isinstance(file_data.get('hashes'), dict) else None)}`",
        f"- **Criado:** {_stable_timestamp(data)}",
        "",
        "## Resumo técnico",
        "",
    ]
    details = _details(data)
    for label, field in (("Image base", "image_base"), ("Entry point RVA", "entry_point_rva"),
                         ("Entry point no arquivo", "entry_point_file_offset"),
                         ("Subsystem", "subsystem_name"), ("PE32+", "is_64_bit")):
        if field in details:
            value = details[field]
            if field in {"image_base", "entry_point_rva", "entry_point_file_offset"} and value is not None:
                value = f"0x{int(value):X}"
            lines.append(f"- **{label}:** {_display(value)}")
    lines.extend(["", "## Achados", ""])
    findings = data.get("findings", [])
    if findings:
        for finding in findings:
            lines.append(f"- **{_display(finding.get('level')).upper()} · {_display(finding.get('title'))}:** {_display(finding.get('detail'))}")
    else:
        lines.append("Nenhum achado foi registrado.")
    lines.extend(["", "## Indicadores", ""])
    indicators = data.get("indicators", {})
    if indicators:
        for kind, values in sorted(indicators.items()):
            lines.append(f"### {kind}")
            lines.extend(f"- `{str(value).replace('`', '\\`')}`" for value in values)
            lines.append("")
    else:
        lines.append("Nenhum indicador encontrado nas strings analisadas.")
    lines.extend(["", "## Seções", "", "| Nome | RVA | Offset | Bytes | Entropia | Atributos |", "|---|---:|---:|---:|---:|---|"])
    for section in data.get("sections", []):
        lines.append("| " + " | ".join((
            _display(section.get("name")).replace("|", "\\|"),
            f"0x{section.get('virtual_address', 0):X}",
            f"0x{section.get('raw_offset', 0):X}",
            _display(section.get("raw_size")),
            _display(section.get("entropy")),
            _display(section.get("flags")),
        )) + " |")
    lines.extend(["", "## Imports", ""])
    if data.get("imports"):
        for library in data["imports"]:
            lines.append(f"### `{_display(library.get('name'))}`")
            names = [item.get("name") or f"ordinal {item.get('ordinal')}" for item in library.get("functions", [])]
            lines.append(", ".join(f"`{name}`" for name in names) if names else "Sem nomes de função mapeados.")
            lines.append("")
    else:
        lines.append("Nenhum import mapeado.")
    lines.extend(["", "## Notas", ""])
    lines.extend(f"- {_display(note)}" for note in data.get("notes", []))
    return "\n".join(lines).rstrip() + "\n"


def render_csv(report: Any) -> str:
    """Flatten sections, imports, exports and findings into UTF-8 CSV."""
    data = _as_dict(report)
    import io

    buffer = io.StringIO(newline="")
    writer = csv.writer(buffer, dialect="excel")
    writer.writerow(("tipo", "nome", "detalhe", "rva", "offset", "tamanho", "entropia", "sha256"))
    file_data = _file_data(data)
    sha256 = file_data.get("hashes", {}).get("sha256", "") if isinstance(file_data.get("hashes"), dict) else ""
    writer.writerow(("arquivo", file_data.get("name", ""), file_data.get("format", ""), "", "",
                     file_data.get("size", ""), file_data.get("entropy", ""), sha256))
    for section in data.get("sections", []):
        writer.writerow(("seção", section.get("name", ""), ", ".join(section.get("flags", [])),
                         section.get("virtual_address", ""), section.get("raw_offset", ""),
                         section.get("raw_size", ""), section.get("entropy", ""), sha256))
    for library in data.get("imports", []):
        for function in library.get("functions", []):
            writer.writerow(("import", library.get("name", ""), function.get("name") or "",
                             "", "", "", "", sha256))
    for export in data.get("exports", []):
        writer.writerow(("export", export.get("name") or "", f"ordinal {export.get('ordinal', '')}",
                         export.get("rva", ""), "", "", "", sha256))
    for finding in data.get("findings", []):
        writer.writerow(("achado", finding.get("title", ""), finding.get("detail", ""),
                         "", "", finding.get("level", ""), "", sha256))
    return buffer.getvalue()


def render_json(report: Any) -> str:
    data = _as_dict(report)
    data.setdefault("report_schema", REPORT_SCHEMA)
    return json.dumps(data, ensure_ascii=False, indent=2, sort_keys=True)


def _atomic_write(path: Path, text: str, encoding: str = "utf-8") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    file_descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    temporary = Path(temporary_name)
    try:
        with os.fdopen(file_descriptor, "w", encoding=encoding, newline="") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    except BaseException:
        try:
            temporary.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    return path


def write_analysis_bundle(report: Any, destination: str | os.PathLike[str], *,
                          stem: Optional[str] = None,
                          formats: Iterable[str] = ("json", "html", "md", "csv")) -> list[Path]:
    """Write selected portable report formats to ``destination``.

    ``destination`` is treated as a directory. Existing files with the same
    output names are atomically replaced; unrelated files remain untouched.
    """
    data = _as_dict(report)
    output_directory = Path(destination).expanduser().resolve()
    output_directory.mkdir(parents=True, exist_ok=True)
    file_data = _file_data(data)
    report_stem = _safe_slug(stem or str(file_data.get("name", "analise")).rsplit(".", 1)[0])
    renderers = {"json": render_json, "html": render_html, "md": render_markdown, "csv": render_csv}
    written = []
    seen = set()
    for output_format in formats:
        output_format = str(output_format).strip().lower().lstrip(".")
        if output_format in seen:
            continue
        seen.add(output_format)
        renderer = renderers.get(output_format)
        if renderer is None:
            raise ValueError(f"Formato de relatório não suportado: {output_format}")
        output_path = output_directory / f"{report_stem}.analysis.{output_format}"
        written.append(_atomic_write(output_path, renderer(data)))
    return written


def write_report_index(reports: Iterable[Any], destination: str | os.PathLike[str],
                       title: str = "Índice de análises") -> Path:
    """Write a compact HTML index for a batch of inspection reports."""
    output_path = Path(destination).expanduser().resolve()
    rows = []
    for report in reports:
        data = _as_dict(report)
        file_data = _file_data(data)
        name = _escape(file_data.get("name", "Arquivo"))
        fmt = _escape(file_data.get("format", "Desconhecido"))
        size = _escape(_pretty_bytes(file_data.get("size")))
        sha = _escape(file_data.get("hashes", {}).get("sha256", "") if isinstance(file_data.get("hashes"), dict) else "")
        finding_count = int(data.get("findings_count", len(data.get("findings", []))) or 0)
        rows.append(f"<tr><td>{name}</td><td>{fmt}</td><td>{size}</td><td><code>{sha}</code></td><td>{finding_count}</td></tr>")
    body = "".join(rows) or "<tr><td colspan=\"5\">Nenhum arquivo analisado.</td></tr>"
    page = f"""<!doctype html><html lang="pt-BR"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{_escape(title)}</title>
<style>body{{margin:0;padding:32px;background:#090d18;color:#eef1fa;font:14px/1.5 Segoe UI,Arial}}main{{max-width:1200px;margin:auto}}h1{{color:#57d7e8}}table{{border-collapse:collapse;width:100%;background:#101727}}th,td{{padding:10px;border:1px solid #26354e;text-align:left;overflow-wrap:anywhere}}th{{color:#57d7e8}}code{{font:11px Consolas;color:#a9d6ff}}</style></head>
<body><main><h1>{_escape(title)}</h1><p>Relatórios locais · {len(rows)} arquivo(s)</p><table><thead><tr><th>Arquivo</th><th>Formato</th><th>Tamanho</th><th>SHA-256</th><th>Achados</th></tr></thead><tbody>{body}</tbody></table></main></body></html>"""
    return _atomic_write(output_path, page)


def load_report(path: str | os.PathLike[str]) -> dict[str, Any]:
    """Read a JSON report and normalize errors into actionable messages."""
    report_path = Path(path).expanduser().resolve()
    try:
        with report_path.open("r", encoding="utf-8-sig") as handle:
            value = json.load(handle)
    except OSError as exc:
        raise ValueError(f"Não foi possível ler o relatório: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise ValueError(f"JSON inválido na linha {exc.lineno}, coluna {exc.colno}: {exc.msg}") from exc
    if not isinstance(value, dict):
        raise ValueError("O JSON do relatório precisa conter um objeto na raiz.")
    return value


def compare_reports(first: Any, second: Any) -> dict[str, Any]:
    """Compare two reports by stable file hashes and PE metadata fields."""
    left = _as_dict(first)
    right = _as_dict(second)
    left_file, right_file = _file_data(left), _file_data(right)
    left_hashes = left_file.get("hashes", {}) if isinstance(left_file.get("hashes"), dict) else {}
    right_hashes = right_file.get("hashes", {}) if isinstance(right_file.get("hashes"), dict) else {}
    keys = ("sha256", "sha1", "md5")
    hash_comparison = {
        key: {"first": left_hashes.get(key), "second": right_hashes.get(key),
              "equal": left_hashes.get(key) == right_hashes.get(key)}
        for key in keys if left_hashes.get(key) is not None or right_hashes.get(key) is not None
    }
    left_details, right_details = _details(left), _details(right)
    fields = ("machine_name", "timestamp_utc", "image_base", "entry_point_rva", "subsystem_name", "is_dll")
    metadata = {field: {"first": left_details.get(field), "second": right_details.get(field),
                        "equal": left_details.get(field) == right_details.get(field)}
                for field in fields if field in left_details or field in right_details}
    def names(report: dict[str, Any], collection: str, name_key: str) -> set[str]:
        output = set()
        for item in report.get(collection, []):
            if isinstance(item, dict):
                value = item.get(name_key)
                if value:
                    output.add(str(value).casefold())
        return output
    left_sections = names(left, "sections", "name")
    right_sections = names(right, "sections", "name")
    left_libraries = {str(item.get("name", "")).casefold() for item in left.get("imports", []) if isinstance(item, dict)}
    right_libraries = {str(item.get("name", "")).casefold() for item in right.get("imports", []) if isinstance(item, dict)}
    return {
        "schema": "utilityhub.analysis-diff.v1",
        "files": {"first": left_file.get("name"), "second": right_file.get("name")},
        "hashes": hash_comparison,
        "metadata": metadata,
        "sections": {"only_first": sorted(left_sections - right_sections),
                     "only_second": sorted(right_sections - left_sections),
                     "common": sorted(left_sections & right_sections)},
        "import_libraries": {"only_first": sorted(left_libraries - right_libraries),
                             "only_second": sorted(right_libraries - left_libraries),
                             "common": sorted(left_libraries & right_libraries)},
        "counts": {
            "first": {"sections": len(left.get("sections", [])), "imports": len(left.get("imports", [])),
                      "exports": len(left.get("exports", [])), "findings": len(left.get("findings", []))},
            "second": {"sections": len(right.get("sections", [])), "imports": len(right.get("imports", [])),
                       "exports": len(right.get("exports", [])), "findings": len(right.get("findings", []))},
        },
    }


def render_diff_markdown(diff: dict[str, Any]) -> str:
    files = diff.get("files", {})
    lines = [f"# Comparação: {_display(files.get('first'))} × {_display(files.get('second'))}", ""]
    lines.append("## Hashes")
    for name, item in diff.get("hashes", {}).items():
        lines.append(f"- **{name.upper()}:** {_display(item.get('first'))} → {_display(item.get('second'))} ({'igual' if item.get('equal') else 'diferente'})")
    lines.extend(["", "## Metadados"])
    for name, item in diff.get("metadata", {}).items():
        lines.append(f"- **{name}:** {_display(item.get('first'))} → {_display(item.get('second'))}")
    for section in ("sections", "import_libraries"):
        label = "Seções" if section == "sections" else "Bibliotecas importadas"
        value = diff.get(section, {})
        lines.extend(["", f"## {label}"])
        lines.append(f"- Só no primeiro: {', '.join(value.get('only_first', [])) or '—'}")
        lines.append(f"- Só no segundo: {', '.join(value.get('only_second', [])) or '—'}")
        lines.append(f"- Em comum: {', '.join(value.get('common', [])) or '—'}")
    return "\n".join(lines) + "\n"


# ===== MÓDULO INTEGRADO: extraction_history.py =====
"""Private, local history of extraction and inspection jobs.

History is stored in a SQLite database under the current user's application
data directory. The module makes no network requests, stores no source contents,
and opens a short-lived connection per operation so worker threads stay isolated.
"""


import datetime as _dt
import json
import os
import sqlite3
import time
import uuid
from pathlib import Path
from typing import Any, Iterable, Optional


SCHEMA_VERSION = 1
DEFAULT_HISTORY_LIMIT = 500
MAX_JSON_BYTES = 2 * 1024 * 1024


def _utc_now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="milliseconds")


def _json_safe(value: Any, *, max_bytes: int = MAX_JSON_BYTES) -> str:
    try:
        encoded = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    except (TypeError, ValueError, OverflowError):
        encoded = json.dumps({"note": "metadata was not JSON serializable"})
    if len(encoded.encode("utf-8", errors="replace")) > max_bytes:
        return json.dumps({"note": "metadata omitted because it exceeded the history size limit"})
    return encoded


def default_history_path() -> Path:
    if os.environ.get("APPDATA"):
        root = Path(os.environ["APPDATA"])
    elif os.environ.get("XDG_STATE_HOME"):
        root = Path(os.environ["XDG_STATE_HOME"])
    elif os.environ.get("LOCALAPPDATA"):
        root = Path(os.environ["LOCALAPPDATA"])
    else:
        root = Path.home() / ".local" / "state"
    return root / "Utility Hub" / "Py Source Finder" / "history.sqlite3"


def history_path_candidates() -> list[Path]:
    """Ordena os locais para o banco de histórico, do preferido ao último recurso.

    O SQLite precisa criar os arquivos de WAL (``-wal``/``-shm``) ao lado do
    banco, então o diretório tem que ser gravável de verdade. Se a pasta do
    APPDATA existir mas estiver sem permissão de escrita (redirecionamento,
    OneDrive, antivírus, sandbox), cai para o próximo candidato em vez de
    derrubar o aplicativo na inicialização.
    """
    candidates: list[Path] = []
    seen: set[str] = set()

    def add(root: Path) -> None:
        path = (root / "Utility Hub" / "Py Source Finder" / "history.sqlite3").resolve()
        key = os.path.normcase(str(path))
        if key not in seen:
            seen.add(key)
            candidates.append(path)

    if os.environ.get("APPDATA"):
        add(Path(os.environ["APPDATA"]))
    if os.environ.get("LOCALAPPDATA"):
        add(Path(os.environ["LOCALAPPDATA"]))
    add(Path.home() / ".local" / "state")
    add(Path(tempfile.gettempdir()))
    return candidates


class HistoryStore:
    """Transactional job history with bounded retention and JSON metadata."""

    def __init__(self, path: Optional[str | os.PathLike[str]] = None,
                 retention_limit: int = DEFAULT_HISTORY_LIMIT):
        self.retention_limit = max(10, int(retention_limit))
        if path is not None:
            self.path = Path(path).expanduser().resolve()
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self._initialize()
            return
        last_error: Optional[BaseException] = None
        for candidate in history_path_candidates():
            try:
                candidate.parent.mkdir(parents=True, exist_ok=True)
                self.path = candidate
                self._initialize()
                return
            except (OSError, sqlite3.Error) as exc:
                last_error = exc
                continue
        if last_error is not None:
            raise last_error
        raise RuntimeError("Não foi possível abrir o banco de histórico em nenhum local.")

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=15, isolation_level="DEFERRED")
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA busy_timeout = 15000")
        return connection

    def _initialize(self) -> None:
        with self._connect() as connection:
            connection.execute("PRAGMA journal_mode = WAL")
            connection.execute("PRAGMA synchronous = NORMAL")
            connection.executescript("""
                CREATE TABLE IF NOT EXISTS history_meta (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS jobs (
                    job_id TEXT PRIMARY KEY,
                    started_at TEXT NOT NULL,
                    finished_at TEXT,
                    duration_seconds REAL,
                    action TEXT NOT NULL,
                    target_path TEXT NOT NULL,
                    output_path TEXT,
                    status TEXT NOT NULL,
                    source_count INTEGER NOT NULL DEFAULT 0,
                    artifact_count INTEGER NOT NULL DEFAULT 0,
                    failure_count INTEGER NOT NULL DEFAULT 0,
                    tool_summary TEXT NOT NULL DEFAULT '{}',
                    metadata TEXT NOT NULL DEFAULT '{}',
                    error TEXT
                );
                CREATE INDEX IF NOT EXISTS idx_jobs_started_at ON jobs(started_at DESC);
                CREATE INDEX IF NOT EXISTS idx_jobs_status ON jobs(status);
            """)
            connection.execute(
                "INSERT INTO history_meta(key, value) VALUES('schema_version', ?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (str(SCHEMA_VERSION),),
            )

    def start(self, action: str, target_path: str | os.PathLike[str],
              *, tools: Optional[dict[str, Any]] = None,
              metadata: Optional[dict[str, Any]] = None,
              started_at: Optional[str] = None) -> str:
        """Create a running job and return its stable UUID."""
        job_id = uuid.uuid4().hex
        target = str(Path(target_path).expanduser().resolve())
        now = started_at or _utc_now()
        with self._connect() as connection:
            connection.execute(
                "INSERT INTO jobs(job_id, started_at, action, target_path, status, tool_summary, metadata) "
                "VALUES(?, ?, ?, ?, 'running', ?, ?)",
                (job_id, now, str(action)[:80], target,
                 _json_safe(tools or {}), _json_safe(metadata or {})),
            )
            self._prune(connection)
        return job_id

    def finish(self, job_id: str, *, status: str = "completed",
               output_path: Optional[str | os.PathLike[str]] = None,
               source_count: int = 0, artifact_count: int = 0,
               failure_count: int = 0, tools: Optional[dict[str, Any]] = None,
               metadata: Optional[dict[str, Any]] = None,
               error: Optional[str] = None, finished_at: Optional[str] = None) -> bool:
        """Complete a job; returns False when no matching active record exists."""
        terminal_status = str(status).strip().lower()
        if terminal_status not in {"completed", "partial", "failed", "cancelled"}:
            raise ValueError("status deve ser completed, partial, failed ou cancelled.")
        now = finished_at or _utc_now()
        resolved_output = str(Path(output_path).expanduser().resolve()) if output_path else None
        safe_error = str(error)[:12_000] if error else None
        with self._connect() as connection:
            cursor = connection.execute(
                "UPDATE jobs SET finished_at=?, duration_seconds=max(0, "
                "(julianday(?) - julianday(started_at)) * 86400), output_path=?, status=?, "
                "source_count=?, artifact_count=?, failure_count=?, "
                "tool_summary=COALESCE(?, tool_summary), "
                "metadata=CASE WHEN ? IS NULL THEN metadata ELSE ? END, error=? "
                "WHERE job_id=? AND status='running'",
                (now, now, resolved_output, terminal_status, max(0, int(source_count)),
                 max(0, int(artifact_count)), max(0, int(failure_count)),
                 _json_safe(tools) if tools is not None else None,
                 _json_safe(metadata) if metadata is not None else None,
                 _json_safe(metadata) if metadata is not None else None,
                 safe_error, job_id),
            )
            self._prune(connection)
            return cursor.rowcount > 0

    def record(self, action: str, target_path: str | os.PathLike[str], *,
               status: str = "completed", output_path: Optional[str | os.PathLike[str]] = None,
               source_count: int = 0, artifact_count: int = 0, failure_count: int = 0,
               tools: Optional[dict[str, Any]] = None, metadata: Optional[dict[str, Any]] = None,
               error: Optional[str] = None, started_at: Optional[str] = None) -> str:
        job_id = self.start(action, target_path, tools=tools, metadata=metadata, started_at=started_at)
        self.finish(job_id, status=status, output_path=output_path, source_count=source_count,
                    artifact_count=artifact_count, failure_count=failure_count,
                    tools=tools, metadata=metadata, error=error)
        return job_id

    def get(self, job_id: str) -> Optional[dict[str, Any]]:
        with self._connect() as connection:
            row = connection.execute("SELECT * FROM jobs WHERE job_id=?", (job_id,)).fetchone()
        return self._decode_row(row) if row else None

    def list(self, *, limit: int = 100, offset: int = 0,
             status: Optional[str] = None, action: Optional[str] = None,
             search: Optional[str] = None) -> list[dict[str, Any]]:
        limit = max(1, min(1000, int(limit)))
        offset = max(0, int(offset))
        clauses = []
        parameters: list[Any] = []
        if status:
            clauses.append("status=?")
            parameters.append(str(status).lower())
        if action:
            clauses.append("action=?")
            parameters.append(str(action))
        if search:
            clauses.append("(target_path LIKE ? OR output_path LIKE ? OR error LIKE ?)")
            value = f"%{search}%"
            parameters.extend((value, value, value))
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        sql = f"SELECT * FROM jobs{where} ORDER BY started_at DESC LIMIT ? OFFSET ?"
        parameters.extend((limit, offset))
        with self._connect() as connection:
            rows = connection.execute(sql, parameters).fetchall()
        return [self._decode_row(row) for row in rows]

    def summary(self) -> dict[str, Any]:
        with self._connect() as connection:
            row = connection.execute("""
                SELECT COUNT(*) AS total,
                       SUM(CASE WHEN status='completed' THEN 1 ELSE 0 END) AS completed,
                       SUM(CASE WHEN status='partial' THEN 1 ELSE 0 END) AS partial,
                       SUM(CASE WHEN status='failed' THEN 1 ELSE 0 END) AS failed,
                       SUM(CASE WHEN status='cancelled' THEN 1 ELSE 0 END) AS cancelled,
                       SUM(source_count) AS sources,
                       SUM(artifact_count) AS artifacts,
                       SUM(failure_count) AS failures,
                       AVG(duration_seconds) AS avg_duration
                FROM jobs
            """).fetchone()
            action_rows = connection.execute(
                "SELECT action, COUNT(*) AS count FROM jobs GROUP BY action ORDER BY count DESC"
            ).fetchall()
        return {
            "total": int(row["total"] or 0),
            "completed": int(row["completed"] or 0),
            "partial": int(row["partial"] or 0),
            "failed": int(row["failed"] or 0),
            "cancelled": int(row["cancelled"] or 0),
            "sources": int(row["sources"] or 0),
            "artifacts": int(row["artifacts"] or 0),
            "failures": int(row["failures"] or 0),
            "avg_duration_seconds": round(float(row["avg_duration"] or 0), 3),
            "actions": {item["action"]: int(item["count"]) for item in action_rows},
        }

    def delete(self, job_id: str) -> bool:
        with self._connect() as connection:
            cursor = connection.execute("DELETE FROM jobs WHERE job_id=?", (job_id,))
            return cursor.rowcount > 0

    def clear(self, *, keep_recent: int = 0) -> int:
        keep_recent = max(0, int(keep_recent))
        with self._connect() as connection:
            if keep_recent:
                cursor = connection.execute("""
                    DELETE FROM jobs WHERE job_id NOT IN (
                        SELECT job_id FROM jobs ORDER BY started_at DESC LIMIT ?
                    )
                """, (keep_recent,))
            else:
                cursor = connection.execute("DELETE FROM jobs")
            return cursor.rowcount

    def export_json(self, *, limit: int = 1000) -> dict[str, Any]:
        return {
            "schema": "utilityhub.extraction-history.v1",
            "exported_at": _utc_now(),
            "summary": self.summary(),
            "jobs": self.list(limit=limit),
        }

    def export_csv(self, *, limit: int = 1000) -> str:
        import csv
        import io

        buffer = io.StringIO(newline="")
        columns = ("job_id", "started_at", "finished_at", "duration_seconds", "action", "target_path",
                   "output_path", "status", "source_count", "artifact_count", "failure_count", "error")
        writer = csv.DictWriter(buffer, fieldnames=columns, extrasaction="ignore")
        writer.writeheader()
        for item in self.list(limit=limit):
            writer.writerow(item)
        return buffer.getvalue()

    def _prune(self, connection: sqlite3.Connection) -> None:
        connection.execute("""
            DELETE FROM jobs WHERE job_id IN (
                SELECT job_id FROM jobs ORDER BY started_at DESC LIMIT -1 OFFSET ?
            )
        """, (self.retention_limit,))

    @staticmethod
    def _decode_row(row: sqlite3.Row) -> dict[str, Any]:
        value = dict(row)
        for name in ("tool_summary", "metadata"):
            try:
                value[name] = json.loads(value.get(name) or "{}")
            except (TypeError, json.JSONDecodeError):
                value[name] = {}
        return value


def format_job_duration(seconds: Any) -> str:
    try:
        total = max(0, int(float(seconds or 0)))
    except (TypeError, ValueError, OverflowError):
        return "—"
    minutes, remaining = divmod(total, 60)
    hours, minutes = divmod(minutes, 60)
    if hours:
        return f"{hours}h {minutes:02d}m {remaining:02d}s"
    if minutes:
        return f"{minutes}m {remaining:02d}s"
    return f"{remaining}s"


def export_history(store: HistoryStore, destination: str | os.PathLike[str],
                   *, format: str = "json", limit: int = 1000) -> Path:
    output = Path(destination).expanduser().resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    if format.lower() == "json":
        payload = json.dumps(store.export_json(limit=limit), ensure_ascii=False, indent=2)
    elif format.lower() == "csv":
        payload = store.export_csv(limit=limit)
    else:
        raise ValueError("Formato de exportação do histórico deve ser json ou csv.")
    temporary = output.with_name(output.name + ".tmp")
    temporary.write_text(payload, encoding="utf-8", newline="")
    temporary.replace(output)
    return output


# ===== MÓDULO INTEGRADO: batch_inspector.py =====
"""Bounded parallel inspection for folders and file selections."""


import concurrent.futures
import datetime as _dt
import json
import os
import threading
import uuid
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator, Optional



DEFAULT_MAX_FILES = 20_000
DEFAULT_MAX_WORKERS = 4
MAX_WORKERS = 16
DEFAULT_EXTENSIONS = {
    ".exe", ".dll", ".sys", ".ocx", ".com", ".pyd", ".so", ".dylib",
    ".bin", ".elf", ".apk", ".jar", ".pyc", ".zip", ".pdf", ".wasm",
}


class BatchCancelled(RuntimeError):
    """Raised when the caller requests cancellation before the batch starts."""


def _safe_slug(value: str) -> str:
    cleaned = "".join(char if char.isalnum() or char in "._-" else "_" for char in value)
    return cleaned.strip("._-")[:96] or "artifact"


def iter_files(inputs: Iterable[str | os.PathLike[str]], *,
               recursive: bool = True,
               extensions: Optional[set[str]] = None,
               max_files: int = DEFAULT_MAX_FILES,
               follow_symlinks: bool = False,
               exclude_directories: Optional[set[str]] = None) -> Iterator[Path]:
    """Yield unique files in a stable order without following links by default."""
    extension_filter = {extension.lower() if extension.startswith(".") else f".{extension.lower()}"
                        for extension in extensions} if extensions else None
    excluded = {item.casefold() for item in (exclude_directories or {".git", ".venv", "venv", "node_modules", "__pycache__"})}
    found: dict[str, Path] = {}
    for raw in inputs:
        target = Path(raw).expanduser().resolve(strict=False)
        if target.is_file():
            if extension_filter and target.suffix.lower() not in extension_filter:
                continue
            found.setdefault(os.path.normcase(str(target)), target)
            if len(found) >= max_files:
                break
            continue
        if not target.is_dir():
            continue
        if not recursive:
            try:
                children = sorted(target.iterdir(), key=lambda item: item.name.casefold())
            except OSError:
                continue
            for child in children:
                if not child.is_file() or (extension_filter and child.suffix.lower() not in extension_filter):
                    continue
                found.setdefault(os.path.normcase(str(child.resolve(strict=False))), child.resolve(strict=False))
                if len(found) >= max_files:
                    break
            continue
        def on_walk_error(_error: OSError) -> None:
            return
        for root, directories, files in os.walk(target, topdown=True, followlinks=follow_symlinks,
                                                onerror=on_walk_error):
            directories[:] = sorted(
                (name for name in directories if name.casefold() not in excluded
                 and (follow_symlinks or not (Path(root) / name).is_symlink())),
                key=str.casefold,
            )
            for name in sorted(files, key=str.casefold):
                path = Path(root) / name
                if extension_filter and path.suffix.lower() not in extension_filter:
                    continue
                try:
                    if not path.is_file() or (not follow_symlinks and path.is_symlink()):
                        continue
                    resolved = path.resolve(strict=False)
                except OSError:
                    continue
                found.setdefault(os.path.normcase(str(resolved)), resolved)
                if len(found) >= max_files:
                    break
            if len(found) >= max_files:
                break
    yield from sorted(found.values(), key=lambda item: (str(item).casefold(), str(item)))


def _status_for_report(report: dict[str, Any]) -> str:
    findings = report.get("findings", [])
    mapped_sections = all(item.get("file_range_valid", True) for item in report.get("sections", []))
    has_parse_warning = any(item.get("level") == "warning" and "cabeçalho" in item.get("title", "").lower()
                            for item in findings)
    return "partial" if has_parse_warning or not mapped_sections else "completed"


def inspect_batch(inputs: Iterable[str | os.PathLike[str]],
                  output_directory: str | os.PathLike[str], *,
                  recursive: bool = True,
                  extensions: Optional[set[str]] = None,
                  max_files: int = DEFAULT_MAX_FILES,
                  max_workers: int = DEFAULT_MAX_WORKERS,
                  extract_strings: bool = True,
                  progress: Optional[Callable[[dict[str, Any]], None]] = None,
                  cancelled: Optional[threading.Event] = None,
                  write_html: bool = True) -> dict[str, Any]:
    """Inspect a file set concurrently and save one bundle plus a batch index.

    Each file's report is written into a folder named with its safe basename
    and short SHA-256. Parallel workers are capped, callbacks run on the caller
    thread as results arrive, and the cancellation event stops queued work.
    """
    output = Path(output_directory).expanduser().resolve()
    output.mkdir(parents=True, exist_ok=True)
    limit = max(1, min(DEFAULT_MAX_FILES, int(max_files)))
    files = list(iter_files(inputs, recursive=recursive, extensions=extensions, max_files=limit))
    if not files:
        raise FileNotFoundError("Nenhum arquivo compatível foi encontrado nos caminhos informados.")
    worker_plan = RuntimeTuning.plan(
        len(files), max_workers,
        memory_per_worker=96 * 1024 * 1024,
    )
    workers = min(MAX_WORKERS, worker_plan["workers"])
    max_inflight = max(workers, min(worker_plan["max_inflight"], workers * 2))
    cancel_event = cancelled or threading.Event()
    batch_id = uuid.uuid4().hex[:12]
    started = _dt.datetime.now().astimezone().isoformat(timespec="seconds")
    results: list[dict[str, Any]] = []
    digest_owners: dict[str, str] = {}
    reserved_folders: set[str] = set()
    completed = 0
    failed = 0
    processed_paths: set[str] = set()

    def analyze(path: Path) -> tuple[Path, dict[str, Any] | None, str | None]:
        if cancel_event.is_set():
            return path, None, "Cancelado antes da análise."
        try:
            report = inspect_artifact_cached(path, extract_strings=extract_strings).to_dict()
            return path, report, None
        except (OSError, InspectionError, ValueError) as exc:
            return path, None, str(exc)

    def process_future(future, path: Path) -> None:
        nonlocal completed, failed
        try:
            result_path, report, error = future.result()
        except concurrent.futures.CancelledError:
            result_path, report, error = path, None, "Cancelado antes da análise."
        except Exception as exc:
            result_path, report, error = path, None, f"Falha inesperada: {type(exc).__name__}: {exc}"
        completed += 1
        processed_paths.add(os.path.normcase(str(result_path)))
        if report is None:
            status = "cancelled" if str(error).startswith("Cancelado") else "failed"
            failed += status == "failed"
            results.append({"path": str(result_path), "status": status, "error": error})
        else:
            sha256 = report.get("file", {}).get("hashes", {}).get("sha256", "")
            duplicate_of = digest_owners.get(sha256) if sha256 else None
            if sha256:
                digest_owners.setdefault(sha256, str(result_path))
            base_name = _safe_slug(result_path.stem)
            suffix = sha256[:10] if sha256 else uuid.uuid4().hex[:10]
            folder_name = f"{base_name}_{suffix}"
            candidate = folder_name
            duplicate_index = 2
            while candidate.casefold() in reserved_folders:
                candidate = f"{folder_name}_{duplicate_index}"
                duplicate_index += 1
            reserved_folders.add(candidate.casefold())
            report_folder = output / candidate
            report_folder.mkdir(parents=True, exist_ok=True)
            formats = ("json", "html", "md", "csv") if write_html else ("json", "md", "csv")
            outputs = write_analysis_bundle(report, report_folder, stem=base_name, formats=formats)
            file_data = report.get("file", {})
            results.append({
                "path": str(result_path),
                "status": _status_for_report(report),
                "sha256": sha256,
                "duplicate_of": duplicate_of,
                "format": file_data.get("format"),
                "size": file_data.get("size"),
                "architecture": report.get("architecture"),
                "report_directory": str(report_folder),
                "report_files": [str(item) for item in outputs],
                "findings": len(report.get("findings", [])),
                "section_count": len(report.get("sections", [])),
                "import_library_count": len(report.get("imports", [])),
                "export_count": len(report.get("exports", [])),
            })
        if progress:
            progress({"batch_id": batch_id, "completed": completed, "total": len(files),
                      "failed": failed, "current": str(path), "status": results[-1]["status"]})

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers, thread_name_prefix="utilityhub-inspect") as pool:
        future_map: dict[concurrent.futures.Future, Path] = {}
        file_iterator = iter(files)

        def refill_queue():
            while len(future_map) < max_inflight and not cancel_event.is_set():
                try:
                    path = next(file_iterator)
                except StopIteration:
                    return
                future_map[pool.submit(analyze, path)] = path

        refill_queue()
        while future_map:
            done, _waiting = concurrent.futures.wait(
                future_map, return_when=concurrent.futures.FIRST_COMPLETED,
            )
            for future in done:
                path = future_map.pop(future)
                process_future(future, path)
            if cancel_event.is_set():
                for future in future_map:
                    future.cancel()
            else:
                refill_queue()

    if cancel_event.is_set():
        for path in files:
            identity = os.path.normcase(str(path))
            if identity not in processed_paths:
                completed += 1
                results.append({"path": str(path), "status": "cancelled",
                                "error": "Cancelado antes da análise."})

    results.sort(key=lambda item: (item.get("path", "").casefold(), item.get("path", "")))
    reports_for_index = [
        {
            "file": {
                "name": Path(item["path"]).name,
                "format": item.get("format"),
                "size": item.get("size"),
                "hashes": {"sha256": item.get("sha256", "")},
            },
            "findings_count": item.get("findings", 0),
        }
        for item in results if item.get("status") in {"completed", "partial"}
    ]
    index_path = output / f"batch_{batch_id}.html"
    write_report_index(reports_for_index, index_path, title=f"Utility Hub · Batch {batch_id}")
    finished = _dt.datetime.now().astimezone().isoformat(timespec="seconds")
    summary = {
        "schema": "utilityhub.batch-inspection.v1",
        "batch_id": batch_id,
        "started_at": started,
        "finished_at": finished,
        "output_directory": str(output),
        "total": len(files),
        "completed": sum(1 for item in results if item.get("status") == "completed"),
        "partial": sum(1 for item in results if item.get("status") == "partial"),
        "failed": sum(1 for item in results if item.get("status") == "failed"),
        "cancelled": sum(1 for item in results if item.get("error") == "Cancelado antes da análise."),
        "duplicate_hashes": sum(1 for item in results if item.get("duplicate_of")),
        "workers": workers,
        "worker_plan": worker_plan,
        "recursive": recursive,
        "index_html": str(index_path),
        "results": results,
    }
    summary_path = output / f"batch_{batch_id}.json"
    temporary = summary_path.with_name(summary_path.name + ".tmp")
    temporary.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    temporary.replace(summary_path)
    if cancel_event.is_set():
        summary["cancel_requested"] = True
    return summary


def progress_text(event: dict[str, Any]) -> str:
    completed = int(event.get("completed", 0))
    total = max(1, int(event.get("total", 1)))
    percent = min(100, round(completed * 100 / total))
    return f"{percent:3d}% · {completed:,}/{total:,} · {event.get('status', 'running')} · {event.get('current', '')}"


def summarize_batch(result: dict[str, Any]) -> str:
    return (f"Analisados: {result.get('completed', 0):,} · parciais: {result.get('partial', 0):,} · "
            f"falhas: {result.get('failed', 0):,} · duplicados: {result.get('duplicate_hashes', 0):,}")


# ===== MÓDULO INTEGRADO: sourcefinder_cli.py =====
"""Command-line workflows for Py Source Finder.

The graphical app remains the default. Run ``python "Py source finder.py"
--cli --help`` for reproducible batch inspection, extraction, engine status,
and local history export.
"""


import argparse
import importlib.util
import json
import os
import sys
import threading
from pathlib import Path
from typing import Any, Optional, Sequence



def _load_application_module():
    source_path = Path(__file__).with_name("Py source finder.py").resolve()
    module_name = "utility_hub_py_source_finder"
    current = sys.modules.get(module_name)
    if current is not None:
        return current
    spec = importlib.util.spec_from_file_location(module_name, source_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Não foi possível carregar o aplicativo: {source_path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    try:
        spec.loader.exec_module(module)
    except BaseException:
        sys.modules.pop(module_name, None)
        raise
    return module


def _json_output(value: Any) -> None:
    print(json.dumps(value, ensure_ascii=False, indent=2, default=str))


def _cmd_inspect(arguments: argparse.Namespace) -> int:
    try:
        report = inspect_artifact_cached(arguments.file, extract_strings=not arguments.no_strings)
        if arguments.json:
            _json_output(report.to_dict())
        else:
            for line in summarize_report(report):
                print(line)
            for finding in report.findings:
                print(f"[{finding['level']}] {finding['title']}: {finding['detail']}")
            if report.notes:
                print("\nNotas:")
                for note in report.notes:
                    print(f"- {note}")
        if arguments.report_directory:
            files = write_analysis_bundle(report, arguments.report_directory,
                                          formats=arguments.formats)
            if not arguments.json:
                print("\nRelatórios:")
                for path in files:
                    print(f"- {path}")
        return 0
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"Falha na inspeção: {exc}", file=sys.stderr)
        return 2


def _cmd_batch_inspect(arguments: argparse.Namespace) -> int:
    cancel = threading.Event()
    try:
        def progress(event: dict[str, Any]) -> None:
            if not arguments.json:
                print(progress_text(event), flush=True)
        result = inspect_batch(
            arguments.paths,
            arguments.output,
            recursive=not arguments.shallow,
            max_files=arguments.max_files,
            max_workers=arguments.workers,
            extract_strings=not arguments.no_strings,
            progress=progress,
            cancelled=cancel,
            write_html=not arguments.no_html,
        )
        if arguments.json:
            _json_output(result)
        else:
            print(summarize_batch(result))
            print(f"Pasta: {result['output_directory']}")
            print(f"Índice: {result['index_html']}")
        return 0 if result.get("failed", 0) == 0 else 1
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"Falha no lote: {exc}", file=sys.stderr)
        return 2


def _cmd_extract(arguments: argparse.Namespace) -> int:
    try:
        module = _load_application_module()
        finder = module.SourceFinder
        keys = ("pyinstaller", "pyc_decompiler", "ilspy", "jadx", "java", "ida", "ghidra")
        tool_paths = {key: finder._resolve_tool(key) for key in keys}

        def progress(message: str) -> None:
            if not arguments.json:
                print(message, flush=True)

        if finder._is_binary_target(arguments.target):
            result = finder.extract_binary(
                arguments.target,
                arguments.output,
                tool_paths,
                progress=progress,
                install_missing_tools=arguments.install_tools,
            )
        else:
            result = finder.extract_target(arguments.target, arguments.output,
                                           progress=progress,
                                           tool_paths=tool_paths)
        manifest = result["manifest"]
        summary = {
            "destination": result["destination"],
            "source_count": manifest.get("source_count", 0),
            "artifact_count": manifest.get("artifact_count", len(manifest.get("artifacts", []))),
            "failure_count": manifest.get("failed_count", 0),
            "binary_type": manifest.get("binary_type"),
            "method": manifest.get("method"),
            "universal": manifest.get("universal"),
            "files": manifest.get("files", []),
            "artifacts": manifest.get("artifacts", []),
            "failures": manifest.get("failures", []),
        }
        if arguments.json:
            _json_output(summary)
        else:
            print(f"Destino: {result['destination']}")
            print(f"Fontes: {summary['source_count']} · artefatos: {summary['artifact_count']} · limitações: {summary['failure_count']}")
        return 0 if summary["failure_count"] == 0 else 1
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"Falha na extração: {exc}", file=sys.stderr)
        return 2


def _cmd_analyze(arguments: argparse.Namespace) -> int:
    try:
        module = _load_application_module()
        engine = getattr(module, "universal_engine", None)
        if engine is None:
            raise RuntimeError("O módulo universal_recovery.py não está disponível nesta instalação.")
        destination: Optional[Path] = None
        if arguments.output:
            destination = Path(arguments.output).expanduser().resolve()
        elif not arguments.no_extract:
            destination = Path(str(arguments.target) + ".analise").expanduser().resolve()
        quiet = bool(arguments.json or arguments.quiet)

        def progress(message: str) -> None:
            if not quiet:
                print(f"[*] {message}", flush=True)

        report = engine.analyze(
            arguments.target, destination,
            progress=progress,
            probe_symbols=not arguments.no_pdb,
            extract_artifacts=not arguments.no_extract,
        )
        payload = report.to_dict()
        if arguments.json:
            payload.pop("_strings_full", None)
            _json_output(payload)
        else:
            for line in report.summary_lines():
                print(line)
            warnings = payload.get("warnings") or []
            if warnings:
                print("\nAvisos:")
                for warning in warnings:
                    print(f"- {warning}")
            if destination is not None:
                print(f"\nPacote: {destination}")
        return 0
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"Falha na análise universal: {exc}", file=sys.stderr)
        return 2


def _cmd_verify(arguments: argparse.Namespace) -> int:
    output = Path(arguments.directory).expanduser().resolve()
    manifest_path = Path(arguments.manifest).expanduser().resolve() if arguments.manifest else output / "manifest.json"
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
        if not isinstance(manifest, dict):
            raise ValueError("O manifesto precisa conter um objeto JSON.")
        result = {"destination": str(output), "manifest": manifest}

        def progress(event: dict[str, Any]) -> None:
            if not arguments.json:
                completed = int(event.get("completed", 0))
                total = int(event.get("total", 0))
                if completed == total or completed % 100 == 0:
                    print(f"Verificados {completed:,}/{total:,}: {event.get('path', '')}", flush=True)

        report = ExtractionVerifier().verify(result, hash_files=arguments.hash, progress=progress)
        if arguments.report_directory:
            written = export_verification_report(report, arguments.report_directory)
            if not arguments.json:
                print("Relatórios:")
                for path in written:
                    print(f"- {path}")
        if arguments.json:
            _json_output(report.to_dict())
        else:
            summary = report.summary()
            print(f"Pasta: {report.output_directory}")
            print(f"Presentes: {summary['verified_count']:,} · ausentes: {summary['missing_count']:,} · "
                  f"tamanhos divergentes: {summary['size_mismatch_count']:,} · "
                  f"sintaxe Python inválida: {summary['syntax_error_count']:,}")
            for item in report.findings:
                print(f"[{item.severity}] {item.code} {item.path}: {item.message}")
        has_errors = bool(report.missing_count or report.size_mismatch_count or report.syntax_error_count)
        return 1 if has_errors or report.failure_count else 0
    except (OSError, UnicodeError, json.JSONDecodeError, NotADirectoryError, ValueError, TypeError) as exc:
        print(f"Falha ao verificar a extração: {exc}", file=sys.stderr)
        return 2


def _cmd_tools(arguments: argparse.Namespace) -> int:
    try:
        module = _load_application_module()
        if os.environ.get("APPDATA"):
            config_root = Path(os.environ["APPDATA"])
        elif os.environ.get("XDG_CONFIG_HOME"):
            config_root = Path(os.environ["XDG_CONFIG_HOME"])
        else:
            config_root = Path.home() / ".config"
        config_path = config_root / "Utility Hub" / "Py Source Finder" / "tools.json"
        try:
            configured = json.loads(config_path.read_text(encoding="utf-8"))
            if not isinstance(configured, dict):
                configured = {}
        except (OSError, ValueError, TypeError):
            configured = {}
        records = EngineDiagnostics.collect(configured, probe_versions=arguments.probe)
        capabilities = EngineDiagnostics.feature_matrix(records)
        if arguments.report_directory:
            EngineDiagnostics.export_report(records, arguments.report_directory)
        if arguments.json:
            _json_output({"engines": [item.to_dict() for item in records], "capabilities": capabilities})
        else:
            for item in records:
                print(f"{item.key:<18} {item.status:<24} {item.version or item.path or item.setup}")
            print("\nCapacidades:")
            for item in capabilities:
                print(f"{'OK' if item['ready'] == 'sim' else '--'}  {item['feature']}: {item['engines']}")
            if arguments.report_directory:
                print(f"\nRelatórios salvos em: {Path(arguments.report_directory).resolve()}")
        return 0
    except (OSError, RuntimeError) as exc:
        print(f"Falha ao consultar motores: {exc}", file=sys.stderr)
        return 2


def _cmd_history(arguments: argparse.Namespace) -> int:
    try:
        store = HistoryStore()
        if arguments.export:
            destination = export_history(store, arguments.export, format=arguments.format,
                                         limit=arguments.limit)
            print(destination)
            return 0
        result = {"summary": store.summary(), "jobs": store.list(limit=arguments.limit)}
        if arguments.json:
            _json_output(result)
        else:
            summary = result["summary"]
            print(f"Execuções: {summary['total']} · concluídas: {summary['completed']} · parciais: {summary['partial']} · falhas: {summary['failed']}")
            for item in result["jobs"]:
                print(f"{item['started_at']} · {item['status']:<9} · {item['action']:<14} · {item['target_path']}")
        return 0
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"Falha ao ler o histórico: {exc}", file=sys.stderr)
        return 2


def _cmd_cache(arguments: argparse.Namespace) -> int:
    try:
        cache = inspection_cache()
        index_cache = project_index_cache()
        removed = cache.clear() if arguments.clear else None
        removed_index = index_cache.clear() if arguments.clear else None
        result = cache.stats()
        result["project_index"] = index_cache.stats()
        if removed is not None:
            result["removed_entries"] = removed
            result["removed_project_index_entries"] = removed_index
        if arguments.json:
            _json_output(result)
        else:
            if removed is not None:
                print(f"Removidos: {removed:,} relatório(s) e {removed_index:,} arquivo(s) de mapa")
            print(f"Cache: {result['entries']:,}/{result['limit_entries']:,} relatórios · "
                  f"{result['payload_bytes'] / (1024 * 1024):.1f}/"
                  f"{result['limit_bytes'] / (1024 * 1024):.0f} MB")
            print(f"Local: {result['database']}")
            project = result["project_index"]
            print(f"Mapa: {project['entries']:,}/{project['limit_entries']:,} arquivos · "
                  f"{project['payload_bytes'] / (1024 * 1024):.1f}/"
                  f"{project['limit_bytes'] / (1024 * 1024):.0f} MB")
            print(f"Local: {project['database']}")
        return 0
    except (OSError, sqlite3.Error, ValueError, RuntimeError) as exc:
        print(f"Falha ao consultar o cache: {exc}", file=sys.stderr)
        return 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="Py Source Finder",
        description="Utility Hub: extração de fontes e inspeção estática local.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Exemplos:\n  --cli inspect arquivo.exe --report-directory relatorio\n  --cli analyze programa.exe --output recuperados\n  --cli batch-inspect pasta --output relatorios --workers 4\n  --cli extract programa.exe --output recuperados --install-tools\n  --cli verify recuperados --hash --report-directory verificacao\n  --cli tools --probe --report-directory motores",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    inspect_parser = subparsers.add_parser("inspect", help="Inspeciona um arquivo sem executá-lo")
    inspect_parser.add_argument("file")
    inspect_parser.add_argument("--no-strings", action="store_true")
    inspect_parser.add_argument("--json", action="store_true")
    inspect_parser.add_argument("--report-directory")
    inspect_parser.add_argument("--formats", nargs="+", default=["json", "html", "md", "csv"],
                                 choices=("json", "html", "md", "csv"))
    inspect_parser.set_defaults(handler=_cmd_inspect)

    batch_parser = subparsers.add_parser("batch-inspect", help="Inspeciona arquivos em lote e gera índice HTML")
    batch_parser.add_argument("paths", nargs="+")
    batch_parser.add_argument("--output", required=True)
    batch_parser.add_argument("--workers", type=int, default=4)
    batch_parser.add_argument("--max-files", type=int, default=20_000)
    batch_parser.add_argument("--shallow", action="store_true")
    batch_parser.add_argument("--no-strings", action="store_true")
    batch_parser.add_argument("--no-html", action="store_true")
    batch_parser.add_argument("--json", action="store_true")
    batch_parser.set_defaults(handler=_cmd_batch_inspect)

    analyze_parser = subparsers.add_parser(
        "analyze", help="Executa a análise universal e grava o pacote de reconstrução")
    analyze_parser.add_argument("target")
    analyze_parser.add_argument("--output", help="Pasta do pacote de análise (padrão: ao lado do alvo)")
    analyze_parser.add_argument("--no-extract", action="store_true", help="Só analisa, sem gravar artefatos")
    analyze_parser.add_argument("--no-pdb", action="store_true", help="Não consulta símbolos PDB")
    analyze_parser.add_argument("--quiet", action="store_true", help="Silencia o progresso")
    analyze_parser.add_argument("--json", action="store_true")
    analyze_parser.set_defaults(handler=_cmd_analyze)

    extract_parser = subparsers.add_parser("extract", help="Executa a extração configurada")
    extract_parser.add_argument("target")
    extract_parser.add_argument("--output", required=True)
    extract_parser.add_argument("--install-tools", action="store_true",
                                help="Permite baixar motores oficiais que estejam ausentes")
    extract_parser.add_argument("--json", action="store_true")
    extract_parser.set_defaults(handler=_cmd_extract)

    verify_parser = subparsers.add_parser("verify", help="Valida arquivos extraídos contra manifest.json")
    verify_parser.add_argument("directory", help="Pasta de saída da extração")
    verify_parser.add_argument("--manifest", help="Usa um manifesto JSON alternativo")
    verify_parser.add_argument("--hash", action="store_true", help="Calcula SHA-256 dos arquivos listados")
    verify_parser.add_argument("--report-directory", help="Exporta os relatórios JSON e Markdown")
    verify_parser.add_argument("--json", action="store_true")
    verify_parser.set_defaults(handler=_cmd_verify)

    tools_parser = subparsers.add_parser("tools", help="Mostra os motores reconhecidos e seus caminhos")
    tools_parser.add_argument("--probe", action="store_true", help="Consulta versões em processos isolados")
    tools_parser.add_argument("--report-directory", help="Exporta relatórios JSON e Markdown")
    tools_parser.add_argument("--json", action="store_true")
    tools_parser.set_defaults(handler=_cmd_tools)

    history_parser = subparsers.add_parser("history", help="Consulta ou exporta o histórico local")
    history_parser.add_argument("--limit", type=int, default=100)
    history_parser.add_argument("--json", action="store_true")
    history_parser.add_argument("--export")
    history_parser.add_argument("--format", choices=("json", "csv"), default="json")
    history_parser.set_defaults(handler=_cmd_history)

    cache_parser = subparsers.add_parser("cache", help="Consulta ou limpa os caches temporários")
    cache_parser.add_argument("--clear", action="store_true", help="Apaga relatórios e índices temporários em cache")
    cache_parser.add_argument("--json", action="store_true")
    cache_parser.set_defaults(handler=_cmd_cache)
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    arguments = parser.parse_args(argv)
    return int(arguments.handler(arguments))


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--cli":
        # JSON reports contain arrows and accented paths; keep stdout UTF-8 even
        # when the command is piped on a legacy Windows code page.
        for _stream in (sys.stdout, sys.stderr):
            try:
                _stream.reconfigure(encoding="utf-8", errors="replace")
            except (AttributeError, OSError, ValueError):
                pass
        raise SystemExit(main(sys.argv[2:]))
    app = App()
    app.mainloop()
