"""Exportação de relatórios estáticos do Utility Hub.

Os relatórios funcionam sem rede e sem dependências externas. HTML recebe
escape em todos os valores dinâmicos; caminhos e nomes de arquivo não viram
marcação executável. Cada arquivo é salvo por substituição atômica para que um
fechamento inesperado não deixe o relatório pela metade.
"""

from __future__ import annotations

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
        rows.append(f"<tr><td>{name}</td><td>{fmt}</td><td>{size}</td><td><code>{sha}</code></td><td>{len(data.get('findings', []))}</td></tr>")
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
