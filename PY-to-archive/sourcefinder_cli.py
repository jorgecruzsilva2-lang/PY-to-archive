"""Command-line workflows for Py Source Finder.

The graphical app remains the default. Run ``python "Py source finder.py"
--cli --help`` for reproducible batch inspection, extraction, engine status,
and local history export.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import sys
import threading
from pathlib import Path
from typing import Any, Optional, Sequence

from analysis_reports import write_analysis_bundle
from artifact_inspector import inspect_artifact, summarize_report
from batch_inspector import inspect_batch, progress_text, summarize_batch
from extraction_history import HistoryStore, export_history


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
        report = inspect_artifact(arguments.file, extract_strings=not arguments.no_strings)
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
        keys = ("pyinstaller", "pyc_decompiler", "ilspy", "ida", "ghidra")
        tool_paths = {key: finder._resolve_tool(key) for key in keys}
        if finder._is_binary_target(arguments.target):
            result = finder.extract_binary(
                arguments.target,
                arguments.output,
                tool_paths,
                progress=lambda message: print(message, flush=True),
                install_missing_tools=arguments.install_tools,
            )
        else:
            result = finder.extract_target(arguments.target, arguments.output,
                                           progress=lambda message: print(message, flush=True),
                                           tool_paths=tool_paths)
        manifest = result["manifest"]
        summary = {
            "destination": result["destination"],
            "source_count": manifest.get("source_count", 0),
            "artifact_count": manifest.get("artifact_count", len(manifest.get("artifacts", []))),
            "failure_count": manifest.get("failed_count", 0),
            "binary_type": manifest.get("binary_type"),
            "method": manifest.get("method"),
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


def _cmd_tools(arguments: argparse.Namespace) -> int:
    try:
        module = _load_application_module()
        keys = ("pyinstaller", "pyc_decompiler", "ilspy", "ida", "ghidra")
        records = []
        for key in keys:
            path = module.SourceFinder._resolve_tool(key)
            record = {"engine": key, "available": bool(path), "path": path}
            if path and not path.startswith("module:"):
                candidate = Path(path)
                record["exists"] = candidate.is_file() or candidate.is_dir()
                if candidate.is_file():
                    try:
                        record["size"] = candidate.stat().st_size
                    except OSError:
                        record["size"] = None
            records.append(record)
        if arguments.json:
            _json_output(records)
        else:
            for item in records:
                state = "DISPONÍVEL" if item["available"] else "NÃO CONFIGURADO"
                print(f"{item['engine']:<18} {state:<17} {item.get('path') or ''}")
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


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="Py Source Finder",
        description="Utility Hub: extração de fontes e inspeção estática local.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Exemplos:\n  --cli inspect arquivo.exe --report-directory relatorio\n  --cli batch-inspect pasta --output relatorios --workers 4\n  --cli extract programa.exe --output recuperados --install-tools",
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

    extract_parser = subparsers.add_parser("extract", help="Executa a extração configurada")
    extract_parser.add_argument("target")
    extract_parser.add_argument("--output", required=True)
    extract_parser.add_argument("--install-tools", action="store_true",
                                help="Permite baixar motores oficiais que estejam ausentes")
    extract_parser.add_argument("--json", action="store_true")
    extract_parser.set_defaults(handler=_cmd_extract)

    tools_parser = subparsers.add_parser("tools", help="Mostra os motores reconhecidos e seus caminhos")
    tools_parser.add_argument("--json", action="store_true")
    tools_parser.set_defaults(handler=_cmd_tools)

    history_parser = subparsers.add_parser("history", help="Consulta ou exporta o histórico local")
    history_parser.add_argument("--limit", type=int, default=100)
    history_parser.add_argument("--json", action="store_true")
    history_parser.add_argument("--export")
    history_parser.add_argument("--format", choices=("json", "csv"), default="json")
    history_parser.set_defaults(handler=_cmd_history)
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    arguments = parser.parse_args(argv)
    return int(arguments.handler(arguments))


if __name__ == "__main__":
    raise SystemExit(main())
