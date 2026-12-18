<div align="center">

# 🔍 Utility Hub — Py Source Finder

### Explore e analise o funcionamento de executáveis com uma interface moderna, intuitiva e organizada.

![Python](https://img.shields.io/badge/Python-3.14-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Interface](https://img.shields.io/badge/UI-CustomTkinter-1f6feb?style=for-the-badge)
![Plataforma](https://img.shields.io/badge/Windows-0078D6?style=for-the-badge&logo=windows&logoColor=white)
![Análise](https://img.shields.io/badge/Análise-Estática-2ea043?style=for-the-badge)

**Feito por ZMcomunnity e UtilityHub**   

</div>

---

## ✨ O que é

O **Utility Hub** é um aplicativo desktop que localiza arquivos Python em projetos e pacotes, recupera fontes e reconstrói o projeto provável de **qualquer executável** — Python, .NET, Java, nativo e engines de jogo.

Tudo em um só lugar: extração, **análise universal**, inspeção estática, relatórios, histórico e verificação.

> 🛡️ A análise é **estática**: o programa **não executa** o binário analisado.

---

## 🚀 Destaques

| | Recurso | Descrição |
| :-: | --- | --- |
| 🧠 | **Análise universal** | Identifica contêiner (PE, ELF, Mach-O, JAR/APK, ASAR, PCK, MSI/CAB), linguagem provável com percentual de confiança, tipo de projeto e sistema de build |
| 📦 | **Extração e recuperação** | Extrai pacotes e tenta descompilar o código para recuperar fontes |
| 🔬 | **Inspeção estática** | Hashes, cabeçalhos, arquitetura, seções, imports, exports e strings |
| 📊 | **Relatórios** | Exportação em HTML, JSON, Markdown e CSV |
| 🗂️ | **Lote** | Processa vários arquivos em paralelo e gera um índice HTML |
| 🕘 | **Histórico** | Registro local em SQLite, exportável em JSON e CSV |
| ✅ | **Verificação** | Confere manifesto, arquivos, tamanhos, sintaxe Python e hashes SHA-256 |
| 🗺️ | **Mapa de projeto** | Símbolos, referências, duplicatas e ciclos de dependência |
| 🎨 | **Interface moderna** | Cinco paletas, painéis redimensionáveis, editor com abas e comparação de fontes |
| ⌨️ | **Linha de comando** | Todos os recursos principais disponíveis sem abrir a janela |

---

## 📥 Instalação

**Requisitos:** Python 3.14 (64 bits) e as dependências do `requirements.txt` (`customtkinter` e `psutil`).

```powershell
python -m pip install -r requirements.txt
python ".\Py source finder.py"
```

No Windows, você também pode simplesmente dar dois cliques em **`Executar Utility Hub.bat`**.

---

## 🖥️ Uso rápido

1. Abra o programa.
2. Escolha **Abrir arquivo** ou **Abrir pasta**, ou use **Análise universal** na barra lateral.
3. Selecione a pasta de destino da extração.
4. Veja os resultados no workspace e abra o **Relatório universal** no topo.

### ⌨️ Atalhos

| Atalho | Ação |
| --- | --- |
| `Ctrl + K` | Paleta de ações |
| `Ctrl + O` | Abrir arquivo |
| `Ctrl + Shift + O` | Abrir pasta |
| `Ctrl + I` | Inspecionar arquivo |
| `F5` | Atualizar lista de processos |

---

## 🧰 Linha de comando

O modo gráfico é o padrão. Acrescente `--cli` para usar sem a janela:

```powershell
# Ajuda
python ".\Py source finder.py" --cli --help

# Inspeção estática com relatório
python ".\Py source finder.py" --cli inspect .\programa.exe --report-directory .\relatorio

# Análise universal
python ".\Py source finder.py" --cli analyze .\programa.exe --output .\recuperados

# Inspeção em lote
python ".\Py source finder.py" --cli batch-inspect .\entrada --output .\relatorios --workers 4

# Extração
python ".\Py source finder.py" --cli extract .\programa.exe --output .\extraido

# Verificação da saída
python ".\Py source finder.py" --cli verify .\extraido --hash --report-directory .\verificacao

# Motores externos, histórico e cache
python ".\Py source finder.py" --cli tools
python ".\Py source finder.py" --cli history --limit 50
python ".\Py source finder.py" --cli cache
```

---

## 🧩 Formatos suportados

| Formato | O que o programa faz |
| --- | --- |
| 🐍 **Python / PyInstaller** | Extrai o pacote e tenta descompilar os `.pyc` |
| 🐍 **Outros empacotadores Python** | Reconhece py2exe, cx_Freeze, Nuitka, PyOxidizer e PyArmor |
| 🔷 **.NET** | Reconstrói projeto C# com ILSpy, inclusive single-file |
| ☕ **Java / Android** | APK, AAB, DEX e JAR com JADX |
| ⚛️ **Electron** | Extrai `app.asar` com parser integrado |
| 📀 **Instaladores** | Inno Setup (`innoextract`) e contêineres suportados (7-Zip) |
| ⚙️ **C / C++ nativo** | Pseudocódigo via IDA/Hex-Rays ou Ghidra e esqueleto de reconstrução |
| 🎮 **Outros runtimes** | Go, Rust, Delphi, AutoIt, Godot (PCK), Unity IL2CPP e Unreal |

> Os motores externos (`jadx`, `innoextract`, `7z`, `upx`, ILSpy, IDA, Ghidra) são **opcionais** e configurados na tela **Ferramentas**.

---

## 📁 Estrutura do projeto

```text
PY-to-archive/
├── Py source finder.py      # Aplicação principal
├── universal_recovery.py    # Motor de análise universal
├── artifact_inspector.py    # Hashes, PE, ELF, Mach-O, strings e imports
├── analysis_reports.py      # Exportação HTML / JSON / Markdown / CSV
├── batch_inspector.py       # Inspeção em lote
├── extraction_history.py    # Histórico em SQLite
├── extraction_verifier.py   # Verificação de extrações
├── source_index.py          # Índice de fontes
├── project_quality.py       # Auditoria do projeto
├── project_graph.py         # Grafo de dependências
├── sourcefinder_cli.py      # Interface de linha de comando
├── Executar Utility Hub.bat # Atalho de execução no Windows
├── requirements.txt
├── DISTRIBUICAO.md          # Licenças e distribuição dos motores
└── tools/                   # Motores externos configurados
```

---

## 📄 Distribuição e licenças

Antes de empacotar motores externos, leia o [`DISTRIBUICAO.md`](DISTRIBUICAO.md). Ele registra dependências, formatos de saída e as licenças de redistribuição de cada motor.

---

<div align="center">

**ZMcomunnity** • Feito com 🐍 Python

⭐ Se o projeto te ajudou, deixe uma estrela no repositório!

</div>
