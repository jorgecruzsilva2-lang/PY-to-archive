"""Static project index for extracted and reconstructed source trees."""

from __future__ import annotations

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
               max_results: int = 2000) -> list[dict[str, Any]]:
        needle = query if case_sensitive else query.casefold()
        pattern = re.compile(query if case_sensitive else query, 0 if case_sensitive else re.IGNORECASE) if regex else None
        results = []
        for file_record in self.files:
            try:
                full_path = Path(self.root) / Path(*file_record.path.split("/"))
                content = full_path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for line_number, line in enumerate(content.splitlines(), start=1):
                matched = bool(pattern.search(line)) if pattern else (needle in (line if case_sensitive else line.casefold()))
                if matched:
                    results.append({"path": file_record.path, "line": line_number,
                                    "text": line.strip()[:1000], "language": file_record.language})
                    if len(results) >= max_results:
                        return results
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


class SourceProjectIndexer:
    """Build a navigable static map without importing or running project code."""

    def __init__(self, *, max_files: int = DEFAULT_MAX_FILES,
                 max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
                 max_total_bytes: int = DEFAULT_TOTAL_BYTES,
                 ignored_directories: Optional[set[str]] = None):
        self.max_files = max(1, min(int(max_files), 500_000))
        self.max_file_bytes = max(1024, min(int(max_file_bytes), 128 * 1024 * 1024))
        self.max_total_bytes = max(self.max_file_bytes, min(int(max_total_bytes), 8 * 1024 * 1024 * 1024))
        self.ignored_directories = {item.casefold() for item in (ignored_directories or INDEX_IGNORED_DIRECTORIES)}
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
        total_bytes = 0
        for index, path in enumerate(paths, start=1):
            if self.cancelled.is_set():
                warnings.append("Indexação cancelada pelo usuário.")
                break
            try:
                size = path.stat().st_size
            except OSError as exc:
                warnings.append(f"{path}: stat falhou: {exc}")
                continue
            if size > self.max_file_bytes:
                warnings.append(f"{path.relative_to(root_path).as_posix()}: arquivo acima do limite de {self.max_file_bytes:,} bytes.")
                continue
            if total_bytes + size > self.max_total_bytes:
                warnings.append(f"Limite total de {self.max_total_bytes:,} bytes atingido; os arquivos seguintes não foram lidos.")
                break
            total_bytes += size
            record = self._index_file(root_path, path)
            if record:
                files.append(record)
            if progress:
                progress({"completed": index, "total": len(paths), "path": str(path),
                          "indexed": len(files), "bytes": total_bytes})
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

    def _index_file(self, root: Path, path: Path) -> Optional[IndexedFile]:
        try:
            data = path.read_bytes()
        except OSError:
            return None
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
        return record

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
        if patterns:
            for kind, pattern in patterns:
                for match in pattern.finditer(text):
                    name = match.group(1)
                    line = text.count("\n", 0, match.start()) + 1
                    record.symbols.append(IndexedSymbol(name, kind, record.language, record.path, line,
                                                        name, not name.startswith("_")))
        reference_pattern = COMMON_REFERENCE_PATTERNS.get(record.language)
        if reference_pattern:
            for match in reference_pattern.finditer(text):
                line = text.count("\n", 0, match.start()) + 1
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
