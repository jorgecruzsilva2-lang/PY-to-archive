# Utility Hub — Py Source Finder
<div align="center">

Aplicativo desktop para localizar arquivos Python em projetos e pacotes, recuperar
fontes e reconstruir o projeto provável de **qualquer executável** — Python, .NET,
Java, nativo e engines de jogo — com motores configurados pelo usuário e uma análise
universal integrada.
# ⚡ Utility Hub — Source Studio (`All-in-One`)

## Iniciar
### Engenharia Reversa Estática, Descompilação Universal e Segurança em um Único Clique

```powershell

python -m pip install -r requirements.txt


python ".\Py source finder.py"

```
![Windows Only](https://img.shields.io/badge/Plataforma-Somente%20Windows%2010%2F11%20(64--bit)-0078D6?style=for-the-badge&logo=windows&logoColor=white)
![Python](https://img.shields.io/badge/Python-3.14-3776AB?style=for-the-badge&logo=python&logoColor=white)
![UI](https://img.shields.io/badge/Visual-Suite%20Pro%20Dark-0F172A?style=for-the-badge)
![Idiomas](https://img.shields.io/badge/Idiomas-PT--BR%20%7C%20EN--US%20%7C%20ES-2ea043?style=for-the-badge)

O workspace abre diretamente, sem uma animação de carregamento que simule progresso.
A lista de processos Python é atualizada em segundo plano depois que a janela aparece.
Em **Ferramentas**, o app detecta os motores instalados e aceita caminhos portáteis.
**Desenvolvido por `ZMcomunnity` & `UtilityHub`**

## Código e módulos
---

`Py source finder.py` contém a aplicação executável e integra a inspeção de
binários, relatórios, processamento em lote, histórico, verificação de extração,
mapa de projeto e linha de comando. Os arquivos com esses recursos também ficam
na pasta para desenvolvimento e uso independente; a interface principal não
precisa importá-los para abrir.
> ⚠️ **Exclusivo para Windows:** este software foi projetado e otimizado **somente para Windows (10 e 11 — 64 bits)**.  
> 🛡️ **Análise 100% Estática:** nenhum binário analisado é executado. Tudo roda em segundo plano sem abrir janelas de CMD.

- `universal_recovery.py` — análise universal: formato, linguagem, metadados de runtime,
  strings, recursos, projeto provável e pacote de reconstrução para qualquer executável.
- `artifact_inspector.py` — hashes, metadados PE, ELF, Mach-O, strings e imports.
- `analysis_reports.py` — exportação autocontida em HTML, JSON, Markdown e CSV.
- `batch_inspector.py` — inspeção paralela de pastas e criação de índice HTML.
- `extraction_history.py` — histórico local SQLite, exportável em JSON e CSV.
- `extraction_verifier.py` — confere manifesto, arquivos, tamanhos, sintaxe Python e hashes opcionais.
- `source_index.py`, `project_quality.py`, `project_graph.py` — índice, auditoria e dependências locais.
- `sourcefinder_cli.py` — interface de linha de comando.
</div>

## Análise universal
---
