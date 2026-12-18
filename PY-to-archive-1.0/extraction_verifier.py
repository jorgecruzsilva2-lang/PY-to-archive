"""Integrity and readability checks for files listed in an extraction manifest."""

from __future__ import annotations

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

