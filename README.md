 <div align="center">

# ⚡ PY-to-archive
## Utility Hub — Source Studio

### ALL-IN-ONE SOURCE RECOVERY & STATIC REVERSE ENGINEERING SUITE

**Desenvolvido por ZMcomunnity & UtilityHub**

Uma suíte desktop profissional que reúne múltiplos motores de análise, engenharia reversa estática e recuperação de código-fonte em uma única interface. Analise, extraia, inspecione e organize artefatos com um único clique.

<br>

![Windows Only](https://img.shields.io/badge/PLATFORM-WINDOWS%20ONLY-0078D6?style=for-the-badge&logo=windows&logoColor=white)
![Python](https://img.shields.io/badge/PYTHON-3.14-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Suite Pro](https://img.shields.io/badge/INTERFACE-SUITE%20PRO-8A2BE2?style=for-the-badge)
![Languages](https://img.shields.io/badge/LANGUAGES-3-00A67E?style=for-the-badge)
![Static Analysis](https://img.shields.io/badge/ANALYSIS-STATIC%20ONLY-EA580C?style=for-the-badge)

![Status](https://img.shields.io/badge/TYPE-DESKTOP%20APPLICATION-24292F?style=flat-square)
![Architecture](https://img.shields.io/badge/ARCHITECTURE-MODULAR-6366F1?style=flat-square)
![Automation](https://img.shields.io/badge/PIPELINE-AUTOMATED-16A34A?style=flat-square)

**Windows 10 / Windows 11 · 64 bits**

</div>

---

> [!CAUTION]
> **PLATAFORMA EXCLUSIVA: WINDOWS 10 E WINDOWS 11 (64 BITS).**
>
> O Utility Hub — Source Studio foi desenvolvido exclusivamente para Windows. Não possui suporte para Linux ou macOS. Não tente executar o programa nesses sistemas operacionais.

> [!IMPORTANT]
> **ENGENHARIA REVERSA ESTÁTICA — NÃO EXECUTA O BINÁRIO ANALISADO.**
>
> O programa trabalha com inspeção, leitura de estruturas, extração de artefatos e reconstrução de código. O executável analisado não é iniciado pelo pipeline de descompilação.

---

# 📌 Índice

- [Visão geral](#-visão-geral)
- [Pipeline All-in-One](#-pipeline-all-in-one)
- [Motores de recuperação](#-motores-de-recuperação)
- [Scanner de segurança](#-scanner-de-segurança--iocs)
- [Interface Suite Pro](#-interface-suite-pro)
- [Produtividade](#-produtividade-e-organização)
- [Inicialização automática](#-inicialização-zero-erro)
- [Instalação](#-instalação)
- [Modo CLI](#-modo-cli)
- [Estrutura do projeto](#-estrutura-do-projeto)
- [Organização da extração](#-organização-da-extração)
- [Requisitos](#-requisitos-do-sistema)
- [Créditos e licenças](#-créditos-e-licenças)

---

# 🚀 Visão geral

O **Utility Hub — Source Studio (All-in-One)** é uma suíte desktop de engenharia reversa estática criada para centralizar diferentes tecnologias de análise e recuperação de código-fonte em um único ambiente.

Em vez de depender de ferramentas isoladas, configurações manuais e processos separados, o Utility Hub integra diferentes motores em um pipeline automatizado.

Seu principal recurso é:

<div align="center">

## ⚡ Descompilar Programa

**Um clique. Múltiplos motores. Uma análise integrada.**

</div>

Ao iniciar uma extração, o sistema identifica o formato do arquivo, seleciona os mecanismos aplicáveis e executa as etapas de recuperação em segundo plano, sem abrir janelas de CMD durante o processamento.

### Principais características

| Recurso | Descrição |
|---|---|
| ⚡ All-in-One | Pipeline integrado de recuperação |
| 🔬 Análise estática | Inspeção sem executar o binário analisado |
| 🧩 Multiformato | Suporte a diferentes ecossistemas |
| 🛠 Motores integrados | Ferramentas especializadas em um único fluxo |
| 📦 Exportação | Pacotes ZIP em um clique |
| 🛡 Segurança | Identificação de IOCs e indicadores suspeitos |
| 🌐 Multilíngue | Português, inglês e espanhol |
| 🎨 Suite Pro | Interface com oito temas visuais |
| 🔎 Busca global | Pesquisa em toda a extração |
| 🖥 CLI | Operações avançadas por terminal |

---

# ⚙️ Pipeline All-in-One

O diferencial do Source Studio é a integração de diferentes tecnologias em um único fluxo de trabalho.

Ao clicar em **⚡ Descompilar Programa**, o sistema aciona os mecanismos aplicáveis ao arquivo selecionado.

### Fluxo de processamento

```text
              ┌────────────────────────┐
              │   ARQUIVO DE ENTRADA   │
              └────────────┬───────────┘
                           │
                           ▼
              ┌────────────────────────┐
              │ IDENTIFICAÇÃO DO FORMATO│
              └────────────┬───────────┘
                           │
                           ▼
              ┌────────────────────────┐
              │    DETECÇÃO DE UPX     │
              │  Auto-Unpack de cópia  │
              └────────────┬───────────┘
                           │
                           ▼
              ┌────────────────────────┐
              │   PIPELINE ALL-IN-ONE  │
              └────────────┬───────────┘
                           │
          ┌────────────────┼────────────────┐
          ▼                ▼                ▼
     ┌──────────┐    ┌───────────┐    ┌───────────┐
     │ PYTHON   │    │ NATIVO    │    │   .NET    │
     └──────────┘    └───────────┘    └───────────┘
          │                │                │
          └────────────────┼────────────────┘
                           │
               ┌───────────┴───────────┐
               ▼                       ▼
        ┌─────────────┐         ┌─────────────┐
        │ OUTROS      │         │ SEGURANÇA   │
        │ FORMATOS    │         │ E IOCs      │
        └──────┬──────┘         └──────┬──────┘
               │                       │
               └───────────┬───────────┘
                           ▼
              ┌────────────────────────┐
              │ ORGANIZAÇÃO DOS DADOS  │
              └────────────┬───────────┘
                           ▼
              ┌────────────────────────┐
              │ CÓDIGO E RELATÓRIOS    │
              └────────────────────────┘
```

### REA Embutido

Integração direta do motor **REA (`morluto/rea`)** no fluxo principal.

- Instalação automática local.
- Utilização de Node portátil.
- Integração com o processo de recuperação.
- Execução sem necessidade de configuração manual independente.

### Auto-Unpack UPX

O sistema identifica binários compactados com UPX e desempacota automaticamente uma cópia antes da análise.

Isso permite trabalhar com uma versão preparada para inspeção, preservando o arquivo original.

---

# 🔬 Motores de recuperação

O Utility Hub reúne mecanismos especializados para diferentes linguagens, plataformas e formatos de executáveis.

## 1. Python avançado

Recursos voltados à recuperação e inspeção de aplicações Python compiladas ou empacotadas.

| Tecnologia | Funcionalidade |
|---|---|
| PyInstaller | Extração de aplicações empacotadas |
| pyinstxtractor-ng | Extração de estruturas PyInstaller |
| pycdc | Recuperação de código Python |
| `dis` / `marshal` | Fallback para inspeção de bytecode |
| Nuitka | Detecção de aplicações compiladas |
| Cython | Detecção de componentes compilados |
| PyArmor | Detecção de proteção e empacotamento |
| `pyimod00_crypto_key` | Extração de chave criptográfica |

## 2. Nativo — C / C++ / Assembly

Recursos de análise de binários nativos e reconstrução de estruturas de baixo nível.

**Tecnologias integradas:**

- IDA / Hex-Rays.
- Ghidra.
- Rizin.
- Capstone Disassembler.

**Capacidades:**

- Reconstrução de pseudocódigo C profundo.
- Análise de referências cruzadas (XREFs).
- Identificação de instruções `CALL`.
- Análise de referências `LEA RIP`.
- Inspeção de RTTI C++.
- Reconstrução de `exports.def`.
- Análise de estruturas ELF.
- Análise de estruturas Mach-O.
- Inspeção de LLVM Bitcode / IR.

## 3. .NET / C#

Integração com ferramentas especializadas na inspeção de aplicações .NET.

- ILSpy (`ilspycmd`).
- Extração de single-file bundles.
- Recuperação de user strings.
- Análise de estruturas e componentes .NET.

## 4. Java / Android

Recuperação e inspeção de aplicações e pacotes do ecossistema Java e Android.

- APK.
- AAB.
- DEX.
- JAR.
- JADX com `--deobf`.
- Parsing de `classes*.dex`.
- Parsing de AXML.

## 5. JavaScript / Electron / Mobile

Análise de aplicações baseadas em JavaScript e tecnologias mobile.

- Extração de arquivos ASAR.
- Recuperação de SourceMaps.
- Formatação de JavaScript.
- Extração de bytecode Hermes.
- Inspeção de HBC.
- Suporte a estruturas React Native.

## 6. Go, Rust, Unity, Flutter e WASM

Suporte a diferentes ecossistemas compilados e ambientes multiplataforma.

| Ecossistema | Recursos |
|---|---|
| Go | Recuperação de pacotes e funções |
| Rust | Inspeção de crates |
| Unity | Metadados IL2CPP (`global-metadata.dat`) |
| Flutter / Dart | Snapshots (`libapp.so`) |
| WASM | Recuperação de módulos e conversão para `.wat` |

## 7. Arquivos e instaladores

Inspeção e extração de estruturas compactadas e instaladores.

- 7-Zip.
- innoextract.
- Extração recursiva de subcomponentes internos.

---

# 🛡 Scanner de Segurança & IOCs

O módulo **🛡 Segurança** permite inspecionar artefatos extraídos e identificar indicadores potencialmente relevantes para investigações técnicas.

### Capacidades de detecção

| Categoria | Indicadores |
|---|---|
| 🌐 URLs | Endereços e endpoints encontrados |
| 🌍 IPs | Endereços IPv4 identificados |
| 💬 Webhooks | Discord, Telegram e Slack |
| 🔑 Segredos | Possíveis credenciais expostas |
| 🔐 APIs | Referências a APIs sensíveis |
| 🕵️ Anti-debug | Indicadores de mecanismos anti-debug |
| 🖥 Anti-VM | Indicadores de detecção de máquinas virtuais |

### Pontuação de risco

O scanner reúne os indicadores encontrados e apresenta uma pontuação de risco para auxiliar na avaliação dos arquivos analisados.

> [!NOTE]
> A identificação de indicadores não representa, isoladamente, uma confirmação de comportamento malicioso. Os resultados devem ser interpretados dentro do contexto da análise.

---

# 🎨 Interface Suite Pro

Uma interface desktop desenvolvida para oferecer uma experiência organizada, moderna e funcional.

### Recursos visuais

- Interface responsiva.
- Organização por módulos.
- Controles integrados.
- Execução de tarefas em segundo plano.
- Barra de progresso percentual real.
- Feedback durante o processamento.
- Botão de cancelamento.
- Suporte a três idiomas em tempo real.

### 8 temas disponíveis

<div align="center">

| Tema | Identidade visual |
|---|---|
| SuitePro | Padrão profissional |
| Obsidian | Escuro e minimalista |
| Cyber | Estética tecnológica |
| Midnight | Noturno |
| Aurora | Tons luminosos |
| Violet | Roxo |
| Ember | Tons quentes |
| Paper | Claro e limpo |

</div>

### Idiomas

- 🇧🇷 Português (BR)
- 🇺🇸 English (US)
- 🇪🇸 Español

A troca de idioma acontece em tempo real, diretamente pela interface.

---

# ⚡ Produtividade e organização

O Source Studio também oferece ferramentas para facilitar a navegação e o gerenciamento das extrações.

### 🔎 Busca Global

Atalho:

`Ctrl + Shift + F`

Pesquisa em toda a extração por:

- Textos.
- URLs.
- Tokens.
- Funções.
- Outros conteúdos textuais encontrados.

Ao localizar um resultado, o sistema permite abrir diretamente o arquivo correspondente na linha encontrada.

### 📦 Exportação ZIP

Com o botão **📦 Exportar .zip**, é possível compactar a extração em um único pacote.

### 🖱 Drag & Drop

Permite arrastar arquivos diretamente para a janela do programa.

### 📊 Progresso real

A interface apresenta o percentual de progresso do processamento.

### ✕ Cancelamento

O botão **✕ Cancelar** permite interromper uma operação em andamento.

### 📝 Abertura automática

Após a recuperação, o código principal pode ser aberto automaticamente no editor.

---

# 📁 Organização da extração

Um dos objetivos do Utility Hub é manter os resultados organizados e facilitar o acesso ao código principal.

O sistema mantém apenas o(s) arquivo(s) principal(is) solto(s) na raiz da pasta de saída.

Os demais componentes são distribuídos em diretórios específicos:

```text
OUTPUT/
│
├── main.py
├── recovered_source.cpp
│
├── dependencias/
│   └── bibliotecas e componentes
│
├── arquivos_suporte/
│   └── arquivos auxiliares
│
├── rea_engine/
│   └── artefatos do motor REA
│
└── universal_analysis/
    └── relatórios e dados de análise
```

Essa organização facilita a localização dos arquivos relevantes sem misturar o código principal com bibliotecas, dependências e relatórios.

---

# 🚀 Inicialização Zero-Erro

O projeto possui um sistema de inicialização automatizado para reduzir a necessidade de configurações manuais.

Os arquivos responsáveis são:

- `Executar Utility Hub.bat`
- `bootstrap_utility_hub.ps1`

### O que acontece durante a inicialização?

1. Verificação do ambiente Python.
2. Instalação automática do Python 3.14 portátil, quando necessário.
3. Identificação e ignoramento do stub da Microsoft Store.
4. Instalação das dependências necessárias.
5. Verificação dos motores portáteis.
6. Preparação do ambiente gráfico.
7. Inicialização da interface.

### Dependências principais

- `customtkinter`
- `psutil`
- `capstone`

O sistema também permite preparar os motores portáteis ausentes através de:

`--cli setup-tools`

> [!TIP]
> O CMD é utilizado apenas durante a inicialização. Assim que a interface gráfica abre, a janela do CMD é fechada automaticamente.

---

# 💻 Instalação

## Método recomendado — Inicialização automática

O método recomendado é utilizar o inicializador disponibilizado no repositório.

1. Baixe ou clone o repositório.
2. Extraia os arquivos, caso tenha baixado o ZIP.
3. Entre na pasta principal.
4. Execute `Executar Utility Hub.bat`.
5. Aguarde a preparação automática do ambiente.
6. Utilize a interface gráfica.

<details>
<summary><strong>📦 Instalação manual — Usuários avançados</strong></summary>

### 1. Requisitos

- Windows 10 ou Windows 11.
- Arquitetura de 64 bits.
- Python 3.14.
- PowerShell disponível.

### 2. Instalação das dependências

Na pasta do projeto, execute:

```powershell
python -m pip install -r requirements.txt
```

### 3. Preparação dos motores

```powershell
python "Py source finder.py" --cli setup-tools
```

### 4. Inicialização

```powershell
python "Py source finder.py"
```

A instalação manual pode exigir a preparação individual de componentes dependendo do ambiente.

</details>

---

# ⌨️ Modo CLI

Além da interface gráfica, o Utility Hub possui uma interface de linha de comando para operações avançadas e automação.

O modo CLI é iniciado utilizando:

```powershell
python "Py source finder.py" --cli
```

### Comandos disponíveis

| Comando | Função |
|---|---|
| `setup-tools` | Preparação dos motores |
| `extract` | Extração e recuperação |
| `inspect` | Inspeção de arquivos |
| `analyze` | Análise de artefatos |
| `batch-inspect` | Inspeção em lote |
| `verify` | Verificação de extrações |
| `tools` | Consulta dos motores disponíveis |
| `history` | Histórico de operações |
| `cache` | Gerenciamento de cache |

<details>
<summary><strong>🔧 Exemplos avançados de CLI</strong></summary>

### Preparar ferramentas

```powershell
python "Py source finder.py" --cli setup-tools
```

### Extração profunda

```powershell
python "Py source finder.py" --cli extract --deep --install-tools
```

### Inspecionar arquivos

```powershell
python "Py source finder.py" --cli inspect
```

### Analisar artefatos

```powershell
python "Py source finder.py" --cli analyze
```

### Inspeção em lote

```powershell
python "Py source finder.py" --cli batch-inspect
```

### Verificar extrações

```powershell
python "Py source finder.py" --cli verify
```

### Consultar ferramentas

```powershell
python "Py source finder.py" --cli tools
```

### Consultar histórico

```powershell
python "Py source finder.py" --cli history
```

### Gerenciar cache

```powershell
python "Py source finder.py" --cli cache
```

> **Observação:** os comandos avançados utilizam os argumentos e parâmetros definidos pela implementação do CLI. Opções adicionais podem depender da operação selecionada.

</details>

---

# 🏗 Estrutura do projeto

O projeto utiliza uma arquitetura modular, separando a interface gráfica, os mecanismos de recuperação, os sistemas de análise e os componentes de inicialização.

```text
PY-to-archive/
│
├── Py source finder.py
│
├── universal_recovery.py
├── artifact_inspector.py
├── analysis_reports.py
├── batch_inspector.py
├── extraction_history.py
├── extraction_verifier.py
├── source_index.py
├── project_quality.py
├── project_graph.py
├── sourcefinder_cli.py
│
├── bootstrap_utility_hub.ps1
├── Executar Utility Hub.bat
│
├── requirements.txt
├── DISTRIBUICAO.md
│
└── tools/
    └── Motores e ferramentas portáteis
```

### Responsabilidade dos módulos

| Arquivo | Responsabilidade |
|---|---|
| `Py source finder.py` | Aplicação principal e interface |
| `universal_recovery.py` | Recuperação universal de artefatos |
| `artifact_inspector.py` | Inspeção de arquivos |
| `analysis_reports.py` | Geração de relatórios |
| `batch_inspector.py` | Processamento em lote |
| `extraction_history.py` | Histórico de extrações |
| `extraction_verifier.py` | Verificação dos resultados |
| `source_index.py` | Indexação e busca de código |
| `project_quality.py` | Análise de qualidade do projeto |
| `project_graph.py` | Estruturas e relações do projeto |
| `sourcefinder_cli.py` | Interface de linha de comando |
| `bootstrap_utility_hub.ps1` | Preparação automática do ambiente |
| `Executar Utility Hub.bat` | Inicializador do programa |
| `requirements.txt` | Dependências Python |
| `DISTRIBUICAO.md` | Informações de distribuição |
| `tools/` | Motores e ferramentas portáteis |

---

# 🖥 Requisitos do sistema

<badge color="success">PLATAFORMA SUPORTADA</badge>

| Componente | Requisito |
|---|---|
| Sistema operacional | Windows 10 / Windows 11 |
| Arquitetura | 64 bits (x64) |
| Python | 3.14 portátil |
| Interface | Desktop Suite Pro |
| Dependências | Instaladas automaticamente |
| Motores | Preparação automática disponível |
| Terminal | PowerShell / CMD para inicialização |

<badge color="danger">NÃO SUPORTADO</badge>

- Linux.
- macOS.
- Windows de 32 bits.

---

# 🔐 Segurança e uso responsável

O Utility Hub — Source Studio foi desenvolvido para análise estática, inspeção técnica, recuperação de código e investigação de artefatos.

Utilize o software somente em arquivos que você possui ou para os quais tenha autorização de análise.

**Importante:**

- A análise estática não garante a identificação de todos os comportamentos de um programa.
- Código recuperado pode apresentar diferenças em relação ao código-fonte original.
- Bibliotecas e ferramentas externas mantêm suas próprias licenças.
- A presença de um indicador suspeito não confirma automaticamente uma infecção.
- A análise não substitui uma avaliação completa de segurança.

---

# ❓ Perguntas frequentes

<details>
<summary><strong>O Utility Hub executa o programa analisado?</strong></summary>

Não. O pipeline de descompilação é baseado em engenharia reversa estática e não executa o binário analisado.

</details>

<details>
<summary><strong>É necessário instalar todas as ferramentas manualmente?</strong></summary>

Não. O sistema possui inicialização automatizada, instalação local do REA e preparação dos motores portáteis disponíveis.

</details>

<details>
<summary><strong>O programa funciona em Linux ou macOS?</strong></summary>

Não. O Utility Hub é exclusivo para Windows 10 e Windows 11 de 64 bits.

</details>

<details>
<summary><strong>Consigo analisar arquivos de diferentes linguagens?</strong></summary>

Sim. O pipeline reúne mecanismos para Python, C/C++, Assembly, .NET, Java, Android, JavaScript, Electron, Go, Rust, Unity, Flutter e WASM, entre outros formatos suportados pelos motores integrados.

</details>

<details>
<summary><strong>O código recuperado será idêntico ao original?</strong></summary>

Não necessariamente. O resultado depende do formato, do compilador, das proteções aplicadas e das informações preservadas no binário.

</details>

<details>
<summary><strong>Posso utilizar somente o terminal?</strong></summary>

Sim. O programa oferece modo CLI para operações de preparação, extração, inspeção, análise, verificação e gerenciamento.

</details>

---

# 🏆 Créditos e licenças

## Desenvolvido por

<div align="center">

### ZMcomunnity × UtilityHub

**UTILITY HUB — SOURCE STUDIO**

*Engineering. Recovery. Analysis.*

</div>

O PY-to-archive integra diferentes tecnologias e ferramentas de terceiros para oferecer uma experiência unificada de engenharia reversa estática.

### Tecnologias e projetos integrados

Entre os projetos e ferramentas utilizados estão:

- REA — `morluto/rea`
- PyInstaller / pyinstxtractor-ng
- pycdc
- IDA / Hex-Rays
- Ghidra
- Rizin
- Capstone
- ILSpy
- JADX
- Hermes
- 7-Zip
- innoextract

Cada ferramenta integrada mantém seus respectivos autores, direitos autorais e condições de licenciamento.

O uso, redistribuição e eventual modificação de componentes de terceiros devem respeitar as respectivas licenças.

> [!IMPORTANT]
> Os nomes de produtos, ferramentas e projetos mencionados pertencem aos seus respectivos proprietários. Sua integração não representa necessariamente parceria, patrocínio ou endosso oficial.

### Autoria e desenvolvimento

**Projeto desenvolvido por ZMcomunnity e UtilityHub.**

Todos os direitos sobre os componentes originais do projeto permanecem sujeitos às condições de licenciamento e distribuição estabelecidas pelos seus respectivos autores.

---

<div align="center">

# ⚡ UTILITY HUB — SOURCE STUDIO

### ALL-IN-ONE STATIC REVERSE ENGINEERING

**Um ambiente. Múltiplos motores. Um fluxo de recuperação.**

Desenvolvido com dedicação por

## ZMcomunnity × UtilityHub

`PY-to-archive`

<sub>Windows 10 / Windows 11 · 64 bits · Exclusivo para Windows</sub>

</div>
