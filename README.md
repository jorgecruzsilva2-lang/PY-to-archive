<div align="center">

# ⚡ Utility Hub — Source Studio

### Descompile. Recupere. Entenda — em **um único clique**.

**Suíte desktop `All-in-One` de engenharia reversa estática e recuperação de código-fonte.**

`Python` · `C / C++ / Assembly` · `.NET / C#` · `Java / Android` · `JS / Electron` · `Go` · `Rust` · `Unity` · `Flutter` · `WASM`

<br>

![Windows Only](https://img.shields.io/badge/WINDOWS_ONLY-10_%C2%B7_11_%C2%B7_64--BIT-0078D6?style=for-the-badge&logo=windows&logoColor=white)
![Python 3.14](https://img.shields.io/badge/PYTHON-3.14-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Suite Pro UI](https://img.shields.io/badge/UI-SUITE_PRO-7C3AED?style=for-the-badge)
![3 Idiomas](https://img.shields.io/badge/3_IDIOMAS-PT--BR_%C2%B7_EN--US_%C2%B7_ES-10B981?style=for-the-badge&logo=googletranslate&logoColor=white)
![Análise Estática](https://img.shields.io/badge/AN%C3%81LISE-EST%C3%81TICA-F97316?style=for-the-badge)

<br>

🛠️ **Desenvolvido por ZMcomunnity e UtilityHub**

<sub>Repositório <code>PY-to-archive</code></sub>

<br>

[Visão geral](#-visão-geral) · [Início rápido](#-início-rápido) · [Pipeline](#-pipeline-tudo-em-um) · [Segurança](#-segurança-e-produtividade) · [CLI](#-modo-cli) · [Estrutura](#-estrutura-do-projeto) · [Créditos](#-créditos-e-licenças)

</div>

---

> [!IMPORTANT]
> **🖥️ EXCLUSIVO PARA WINDOWS — Windows 10 e 11 (64 bits).**
>
> O Utility Hub — Source Studio **não funciona em Linux nem em macOS**. O inicializador (`Executar Utility Hub.bat` + `bootstrap_utility_hub.ps1`) e todo o ambiente portátil foram construídos exclusivamente para Windows.
>
> Isso vale para o sistema onde o programa **roda**: a partir do Windows, você continua podendo analisar artefatos de outras plataformas, como ELF, Mach-O, APK/AAB e JAR.

## ✨ Visão Geral

O **Utility Hub — Source Studio** reúne em uma única janela o que normalmente exigiria uma dezena de ferramentas separadas. Arraste o programa-alvo, clique em **`⚡ Descompilar Programa`** e o **Pipeline Tudo-em-Um** aciona todas as frentes de análise em conjunto — em **segundo plano, sem abrir janelas de CMD**.

| ⚡ Um clique | 🧠 Tudo-em-Um | 🛡 Segurança integrada |
|:--:|:--:|:--:|
| `⚡ Descompilar Programa` dispara o fluxo completo de recuperação | UPX, Python, nativo, .NET, Java/Android, JS, Go, Rust, Unity, Flutter, WASM e instaladores no **mesmo pipeline** | Scanner de IOCs com **pontuação de risco** (`🛡 Segurança`) |

> [!NOTE]
> **Análise estática.** O Source Studio **não executa o binário analisado**. Para binários compactados com UPX, o Auto-Unpack trabalha em **uma cópia** do arquivo.

## 🚀 Início Rápido

| Passo | Ação |
|:--:|:--|
| **1** | **Baixe** o projeto em **Code → Download ZIP** e extraia em uma pasta de sua preferência. |
| **2** | **Dê duplo clique** em `Executar Utility Hub.bat`. |
| **3** | **Arraste o programa-alvo** para a janela e clique em **`⚡ Descompilar Programa`**. O código principal abre automaticamente no editor. |

> [!TIP]
> **Inicialização zero-erro.** O `Executar Utility Hub.bat` aciona o `bootstrap_utility_hub.ps1`, que instala sozinho tudo o que estiver faltando:
>
> - 🐍 **Python 3.14 portátil** — ignorando o stub da Microsoft Store
> - 📚 **Dependências**: `customtkinter`, `psutil` e `capstone`
> - 🧰 **Motores portáteis** ausentes — via `--cli setup-tools`
>
> Assim que a interface gráfica abre, a janela do CMD **fecha sozinha**.

<details>
<summary><b>🔧 Instalação manual</b> <i>(opcional — clique para expandir)</i></summary>

<br>

Use apenas se preferir **não** usar o inicializador automático.

1. Instale o **Python 3.14 (64 bits)** para Windows pelo instalador oficial em [python.org](https://www.python.org/downloads/windows/). Evite o atalho (*stub*) da Microsoft Store.
2. Abra um terminal na pasta do projeto e instale as dependências:

   ```powershell
   python -m pip install -r requirements.txt
   ```

3. Instale os motores portáteis que estiverem faltando:

   ```powershell
   python "Py source finder.py" --cli setup-tools
   ```

4. Inicie a interface gráfica:

   ```powershell
   python "Py source finder.py"
   ```

</details>

## 🧠 Pipeline Tudo-em-Um

Um único botão aciona **todas as forças juntas**.

```mermaid
flowchart TD
    A(["📥 Programa-alvo<br/>arrastar e soltar"]) --> B["⚡ Descompilar Programa"]
    B --> C{"Compactado com UPX?"}
    C -- "Sim" --> D["🗜️ Auto-Unpack<br/>desempacota uma cópia"]
    D --> E["🧠 Pipeline Tudo-em-Um<br/>REA + motores por formato"]
    C -- "Não" --> E
    E --> F["📂 Saída organizada<br/>código principal na raiz"]
    F --> G["🛡 Segurança e IOCs"]
    F --> H["🔎 Busca Global"]
    F --> I["📦 Exportar .zip"]

    classDef hero fill:#7C3AED,stroke:#5B21B6,color:#ffffff;
    class B,E hero;
```

| Módulo | Motores e recursos |
|:--|:--|
| 🧩 **REA Embutido** | `morluto/rea` integrado direto no fluxo principal, com **instalação automática local** e **Node portátil** |
| 🗜️ **Auto-Unpack UPX** | Detecta binários compactados com UPX e **desempacota uma cópia** automaticamente antes de analisar |
| 🐍 **Python Avançado** | PyInstaller (`pyinstxtractor-ng`) · `pycdc` · fallback `dis` / `marshal` · detecção de **Nuitka**, **Cython** e **PyArmor** · extração da chave criptográfica (`pyimod00_crypto_key`) |
| ⚙️ **Nativo** · C / C++ / Assembly | **IDA / Hex-Rays** · **Ghidra** · **Rizin** · **Capstone Disassembler** · reconstrução de pseudocódigo C profundo · XREFs (`CALL` / `LEA RIP`) · RTTI C++ · `exports.def` · ELF / Mach-O · LLVM Bitcode / IR |
| 🔷 **.NET / C#** | **ILSpy** (`ilspycmd`) · single-file bundles · user strings |
| ☕ **Java / Android** | APK · AAB · DEX · JAR com **JADX** (`--deobf`) · parsing de `classes*.dex` e AXML |
| 🟨 **JS / Electron / Mobile** | Extração de **ASAR** + SourceMaps · formatação de JS · extrator de bytecode **Hermes** (`HBC` / React Native) |
| 🦀 **Go · Rust · Unity · Flutter · WASM** | Pacotes e funções **Go** · crates **Rust** · metadados **Unity IL2CPP** (`global-metadata.dat`) · snapshots **Flutter/Dart** (`libapp.so`) · módulos **WASM** (`.wat`) |
| 📦 **Arquivos e Instaladores** | **7-Zip** · **innoextract** · extração recursiva de subcomponentes internos |

## 🔐 Segurança e Produtividade

### 🛡️ Scanner de Segurança & IOCs — `🛡 Segurança`

Varredura de indicadores de comprometimento (IOCs) com **pontuação de risco**:

| 🌐 Rede e Webhooks | 🔑 Segredos e APIs | 🕵️ Evasão |
|:--|:--|:--|
| URLs e endereços IP | Segredos expostos | Anti-debug |
| Webhooks de Discord, Telegram e Slack | APIs sensíveis | Anti-VM |

### ⚙️ Produtividade

| Recurso | Como funciona |
|:--|:--|
| 🎯 **Foco no Código Principal** | Só o(s) arquivo(s) principal(is) ficam **soltos na raiz** da saída; o restante é organizado em pastas ([veja abaixo](#-organização-da-saída)) |
| 🔎 **Busca Global** · <kbd>Ctrl</kbd>+<kbd>Shift</kbd>+<kbd>F</kbd> | Pesquisa texto, URLs, tokens ou funções em **toda a extração** e abre o arquivo direto **na linha encontrada** |
| 📦 **Exportação em 1 clique** · `📦 Exportar .zip` | Empacota o resultado em um `.zip` |
| 🖱️ **Drag & Drop** | Arraste o programa-alvo direto para a janela |
| 📊 **Progresso real** · `✕ Cancelar` | Barra de **progresso percentual real** e botão para cancelar o processamento |
| 📝 **Abertura automática** | O código principal abre sozinho no editor ao final |
| 🌍 **3 idiomas em tempo real** | Português (BR) · English (US) · Español |
| 🎨 **Visual Suite Pro responsivo** | 8 temas: `SuitePro` · `Obsidian` · `Cyber` · `Midnight` · `Aurora` · `Violet` · `Ember` · `Paper` |

## 📂 Organização da Saída

O resultado fica limpo: **apenas o(s) arquivo(s) principal(is) ficam soltos na raiz**; bibliotecas e relatórios vão para pastas dedicadas.

```text
pasta-de-saida/
├── arquivo(s) principal(is)    # soltos na raiz — o código que você quer ler
├── dependencias/               # bibliotecas e dependências
├── arquivos_suporte/           # arquivos de suporte
├── rea_engine/                 # resultados do motor REA
└── universal_analysis/         # relatórios da análise universal
```

## 💻 Modo CLI

O Source Studio também pode ser usado e automatizado pelo terminal, com `--cli`.

<details>
<summary><b>⌨️ Comandos avançados da CLI</b> <i>(clique para expandir)</i></summary>

<br>

**Forma geral** — execute na pasta do projeto:

```powershell
python "Py source finder.py" --cli <comando> [opções]
```

| Comando | Função |
|:--|:--|
| `setup-tools` | Instala os motores portáteis que estiverem faltando |
| `extract --deep --install-tools` | Extração profunda, instalando os motores faltantes durante o processo |
| `inspect` | Inspeção de um artefato |
| `analyze` | Análise e geração de relatórios |
| `batch-inspect` | Inspeção em lote de vários artefatos |
| `verify` | Verificação de uma extração |
| `tools` | Consulta das ferramentas e motores integrados |
| `history` | Histórico de extrações |
| `cache` | Gerenciamento do cache |

**Exemplos**

```powershell
# Instala os motores portáteis que estiverem faltando
python "Py source finder.py" --cli setup-tools

# Extração profunda, instalando as ferramentas necessárias
python "Py source finder.py" --cli extract --deep --install-tools "C:\caminho\do\programa.exe"

# Histórico de extrações
python "Py source finder.py" --cli history
```

</details>

## 📁 Estrutura do Projeto

```text
PY-to-archive/
├── Py source finder.py          # Aplicação principal — interface Suite Pro
├── universal_recovery.py        # Motor de recuperação universal (Pipeline Tudo-em-Um)
├── artifact_inspector.py        # Inspeção de artefatos
├── analysis_reports.py          # Relatórios de análise
├── batch_inspector.py           # Inspeção em lote
├── extraction_history.py        # Histórico de extrações
├── extraction_verifier.py       # Verificação de extrações
├── source_index.py              # Índice do código-fonte extraído
├── project_quality.py           # Qualidade do projeto
├── project_graph.py             # Grafo do projeto
├── sourcefinder_cli.py          # Modo CLI (--cli)
├── bootstrap_utility_hub.ps1    # Inicializador zero-erro (PowerShell)
├── Executar Utility Hub.bat     # Ponto de entrada — duplo clique
├── requirements.txt             # Dependências Python
├── DISTRIBUICAO.md              # Informações de distribuição
└── tools/                       # Motores e ferramentas portáteis
```

## 🧾 Créditos e Licenças

### 👥 Autoria

O **Utility Hub — Source Studio** (`PY-to-archive`) foi desenvolvido por **ZMcomunnity** e **UtilityHub**.

### 🧰 Ferramentas de terceiros

O Source Studio orquestra motores e utilitários criados por outras equipes — todo o crédito pertence aos seus autores e mantenedores. **Cada ferramenta mantém a sua própria licença.**

| Ferramenta | Papel no pipeline |
|:--|:--|
| **REA** (`morluto/rea`) · **Node.js** portátil | Motor embutido no fluxo principal |
| **UPX** | Auto-Unpack de binários compactados |
| **pyinstxtractor-ng** · **pycdc** | Extração PyInstaller e descompilação Python |
| **IDA / Hex-Rays** · **Ghidra** · **Rizin** · **Capstone** | Análise e descompilação nativa |
| **ILSpy** (`ilspycmd`) | .NET / C# |
| **JADX** | Java / Android |
| **7-Zip** · **innoextract** | Arquivos e instaladores |
| `customtkinter` · `psutil` | Dependências Python |

> [!NOTE]
> Nomes e marcas pertencem aos seus respectivos proprietários. Ferramentas comerciais, como o IDA / Hex-Rays, podem exigir licença própria do usuário.

### 📜 Distribuição

Informações sobre a distribuição do projeto: [`DISTRIBUICAO.md`](DISTRIBUICAO.md).

> [!WARNING]
> **Uso responsável.** Utilize o Source Studio apenas em software **seu** ou com **autorização** de quem detém os direitos. Respeite a legislação, os direitos autorais e os termos de licença aplicáveis.

---

<div align="center">

**⚡ Utility Hub — Source Studio** · `All-in-One`

**Desenvolvido por ZMcomunnity e UtilityHub**

![Windows Only](https://img.shields.io/badge/WINDOWS_ONLY-10_%C2%B7_11_%C2%B7_64--BIT-0078D6?style=for-the-badge&logo=windows&logoColor=white)

<sub>© ZMcomunnity · UtilityHub — <code>PY-to-archive</code></sub>

⭐ Se o projeto te ajudou, deixe uma estrela no repositório.

[⬆️ Voltar ao topo](#readme)

</div>
