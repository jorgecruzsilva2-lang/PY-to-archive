"""Bounded parallel inspection for folders and file selections."""

from __future__ import annotations

import concurrent.futures
import datetime as _dt
import json
import os
import threading
import uuid
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator, Optional

from analysis_reports import write_analysis_bundle, write_report_index
from artifact_inspector import InspectionError, inspect_artifact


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
    workers = max(1, min(MAX_WORKERS, int(max_workers)))
    files = list(iter_files(inputs, recursive=recursive, extensions=extensions, max_files=limit))
    if not files:
        raise FileNotFoundError("Nenhum arquivo compatível foi encontrado nos caminhos informados.")
    cancel_event = cancelled or threading.Event()
    batch_id = uuid.uuid4().hex[:12]
    started = _dt.datetime.now().astimezone().isoformat(timespec="seconds")
    results: list[dict[str, Any]] = []
    digest_owners: dict[str, str] = {}
    reserved_folders: set[str] = set()
    completed = 0
    failed = 0

    def analyze(path: Path) -> tuple[Path, dict[str, Any] | None, str | None]:
        if cancel_event.is_set():
            return path, None, "Cancelado antes da análise."
        try:
            report = inspect_artifact(path, extract_strings=extract_strings).to_dict()
            return path, report, None
        except (OSError, InspectionError, ValueError) as exc:
            return path, None, str(exc)

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers, thread_name_prefix="utilityhub-inspect") as pool:
        future_map = {pool.submit(analyze, path): path for path in files}
        for future in concurrent.futures.as_completed(future_map):
            if cancel_event.is_set():
                for pending in future_map:
                    pending.cancel()
            path = future_map[future]
            try:
                result_path, report, error = future.result()
            except concurrent.futures.CancelledError:
                result_path, report, error = path, None, "Cancelado antes da análise."
            except Exception as exc:
                result_path, report, error = path, None, f"Falha inesperada: {type(exc).__name__}: {exc}"
            completed += 1
            if report is None:
                failed += 1
                results.append({"path": str(result_path), "status": "failed", "error": error})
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
                record = {
                    "path": str(result_path),
                    "status": _status_for_report(report),
                    "sha256": sha256,
                    "duplicate_of": duplicate_of,
                    "format": report.get("file", {}).get("format"),
                    "architecture": report.get("architecture"),
                    "report_directory": str(report_folder),
                    "report_files": [str(item) for item in outputs],
                    "findings": len(report.get("findings", [])),
                    "section_count": len(report.get("sections", [])),
                    "import_library_count": len(report.get("imports", [])),
                    "export_count": len(report.get("exports", [])),
                }
                results.append(record)
            if progress:
                progress({"batch_id": batch_id, "completed": completed, "total": len(files),
                          "failed": failed, "current": str(path), "status": results[-1]["status"]})

    results.sort(key=lambda item: (item.get("path", "").casefold(), item.get("path", "")))
    reports_for_index = []
    for item in results:
        json_candidates = item.get("report_files", [])
        json_path = next((Path(candidate) for candidate in json_candidates if candidate.endswith(".analysis.json")), None)
        if json_path:
            try:
                reports_for_index.append(json.loads(json_path.read_text(encoding="utf-8")))
            except (OSError, json.JSONDecodeError):
                continue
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
