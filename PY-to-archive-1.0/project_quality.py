"""Static quality audit for recovered source trees.

The auditor reads bounded source files as data. It does not import modules,
invoke compilers, run project scripts, or require a language server.
"""

from __future__ import annotations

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

