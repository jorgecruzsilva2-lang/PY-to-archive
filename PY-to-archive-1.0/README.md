# Utility Hub — Py Source Finder

Aplicativo desktop para localizar arquivos Python em projetos e pacotes, recuperar
fontes e reconstruir o projeto provável de **qualquer executável** — Python, .NET,
Java, nativo e engines de jogo — com motores configurados pelo usuário e uma análise
universal integrada.

## Iniciar

```powershell
python -m pip install -r requirements.txt
python ".\Py source finder.py"
```

O workspace abre diretamente, sem uma animação de carregamento que simule progresso.
A lista de processos Python é atualizada em segundo plano depois que a janela aparece.
Em **Ferramentas**, o app detecta os motores instalados e aceita caminhos portáteis.

## Código e módulos

`Py source finder.py` contém a aplicação executável e integra a inspeção de
binários, relatórios, processamento em lote, histórico, verificação de extração,
mapa de projeto e linha de comando. Os arquivos com esses recursos também ficam
na pasta para desenvolvimento e uso independente; a interface principal não
precisa importá-los para abrir.

- `universal_recovery.py` — análise universal: formato, linguagem, metadados de runtime,
  strings, recursos, projeto provável e pacote de reconstrução para qualquer executável.
- `artifact_inspector.py` — hashes, metadados PE, ELF, Mach-O, strings e imports.
- `analysis_reports.py` — exportação autocontida em HTML, JSON, Markdown e CSV.
- `batch_inspector.py` — inspeção paralela de pastas e criação de índice HTML.
- `extraction_history.py` — histórico local SQLite, exportável em JSON e CSV.
- `extraction_verifier.py` — confere manifesto, arquivos, tamanhos, sintaxe Python e hashes opcionais.
- `source_index.py`, `project_quality.py`, `project_graph.py` — índice, auditoria e dependências locais.
- `sourcefinder_cli.py` — interface de linha de comando.

## Análise universal

Todo binário extraído recebe automaticamente uma **análise universal**, e o mesmo
motor pode ser executado sozinho pelo botão **Análise universal** na barra lateral.
Ele identifica o contêiner (PE, ELF, Mach-O, JAR/APK, ASAR, PCK, MSI/CAB e
instaladores), a linguagem provável com percentual de confiança, o tipo de projeto,
o sistema de build e o target framework. Também lê metadados de runtime, extrai
strings categorizadas, recursos, arquivos ZIP/PCK/ASAR embutidos e, quando os
motores externos estão disponíveis, integra o código C# do ILSpy e o Java do JADX.

A saída fica em `analise_universal/`, ao lado dos fontes recuperados:

- `relatorio.html` — relatório navegável com todas as seções.
- `relatorio.md` / `relatorio.json` — as mesmas informações em texto e dados.
- `manifesto.json` — inventário completo, hashes e classificação.
- `metadados/` — um arquivo por runtime detectado (CLR, Go, Rust, Python, Delphi,
  Electron, Godot, Java, Unity, Unreal, AutoIt, PDB).
- `strings/` — strings agrupadas por categoria (URLs, caminhos, erros, chaves etc.).
- `recursos/` — recursos PE extraídos com nomes e tipos.
- `zip_embutido/`, `pck/`, `asar/` — conteúdo de contêineres reconhecidos.
- `reconstrucao/` — esqueleto do projeto: arquivos de build, assinaturas, API
  recuperada, instruções de decompilação e fontes já recuperáveis.

O relatório abre na interface pelo botão **Relatório universal** com o Markdown
completo e atalhos para a pasta e o HTML. A análise não executa o binário.

## Formatos e saídas

- **Python/PyInstaller:** extrai arquivos do pacote; tenta descompilar `.pyc` quando há
  um motor compatível. O `pycdc` tenta primeiro o refinamento opcional `--cure` e recua
  para a saída normal quando a versão instalada não oferece essa opção. Se o motor retornar
  `Decompyle incomplete`, tenta os outros
  descompiladores configurados; quando todos retornam saída parcial, salva o fonte como
  `.partial.py`, preserva o `.pyc` original e marca a limitação no manifesto e relatório.
- **Python/Windows:** reconhece sinais de py2exe, cx_Freeze, Nuitka, PyOxidizer,
  PyArmor e launchers conhecidos. Lê ZIP anexado e `library.zip` adjacente quando
  disponíveis; executáveis Nuitka/PyOxidizer nativos seguem para análise estática
  ou pseudocódigo.
- **.NET:** exporta um projeto C# reconstruído pelo ILSpy, separa os arquivos por namespace
  quando a versão do motor permite e usa nomes de variáveis dos PDBs encontrados.
- **.NET single-file:** reconhece o bundle gerenciado e recupera assemblies e arquivos empacotados; o ILSpy pode reconstruir as assemblies .NET compatíveis.
- **Java/Android:** APK, AAB, DEX e JAR usam JADX quando configurado; sem JADX, o
  programa ainda tenta preservar `.class`, `.dex` e fontes já presentes no pacote.
- **Electron:** extrai `app.asar` e recursos ASAR com o parser integrado, inclusive
  arquivos `*.asar.unpacked` adjacentes.
- **Instaladores:** Inno Setup com `innoextract`; contêineres suportados com 7-Zip.
  UPX pode descompactar uma cópia temporária antes de repetir a análise.
- **C/C++ nativo:** exporta pseudocódigo pelo IDA/Hex-Rays ou Ghidra e gera o
  esqueleto de reconstrução com imports, exports, strings e assinaturas de função.
- **Outros runtimes:** Go (buildinfo + pclntab), Rust, Delphi, AutoIt, Godot (PCK),
  Unity IL2CPP e Unreal recebem detecção e metadados próprios, além do esqueleto de
  reconstrução correspondente.
- **Pastas e arquivos Python:** reúne fontes, mantém a estrutura e cria um manifesto e
  um relatório.
- **Projetos extraídos:** mapeia símbolos e referências, aponta duplicatas e ciclos de dependência, e exporta a auditoria.
- **Extração em lote:** selecione vários executáveis, fontes ou pacotes; cada item é processado pelo
  motor adequado e salvo em sua própria subpasta. Um `manifest.json` e `relatorio.txt` no diretório
  principal resumem os resultados, inclusive quando algum item falha.

Em **Ferramentas**, configure `jadx`, `innoextract`, `7z` e `upx` para habilitar as
rotas opcionais. A inspeção estática identifica formatos, hashes e possíveis
empacotadores; uma assinatura heurística indica caminhos de análise, não confirma
o compilador ou a origem do executável.

Escolha uma pasta de destino ao iniciar a extração. O resultado inclui `manifest.json`
e `relatorio.txt`.

## Inspeção estática

Use **Inspecionar arquivo** para ver hashes, cabeçalhos, arquitetura, seções,
imports, exports, strings e indicadores. Essa leitura não executa o arquivo. Os
relatórios podem ser salvos em HTML, JSON, Markdown e CSV. Em arquivos PE, os
RVAs e offsets são apresentados apenas quando o mapeamento pôde ser derivado do
cabeçalho e das seções encontrados.

O painel **Histórico** guarda localmente os caminhos, resultados e duração das
extrações. Ele não armazena o conteúdo dos fontes. Você pode exportar o histórico
ou apagá-lo pelo painel.

## Linha de comando

O modo gráfico continua sendo o padrão. Acrescente `--cli` para executar comandos
sem abrir a janela:

```powershell
python ".\Py source finder.py" --cli --help
python ".\Py source finder.py" --cli inspect .\programa.exe --report-directory .\relatorio
python ".\Py source finder.py" --cli analyze .\programa.exe --output .\recuperados
python ".\Py source finder.py" --cli batch-inspect .\entrada --output .\relatorios --workers 4
python ".\Py source finder.py" --cli tools
python ".\Py source finder.py" --cli tools --probe --report-directory .\motores
python ".\Py source finder.py" --cli history --limit 50
python ".\Py source finder.py" --cli extract .\programa.exe --output .\extraido --install-tools
python ".\Py source finder.py" --cli verify .\extraido --hash --report-directory .\verificacao
```

`analyze` executa somente a análise universal e grava o pacote de reconstrução
(`relatorio.html`, Markdown, JSON, metadados, strings, recursos e esqueleto). Aceita
`--no-extract` para analisar sem gravar artefatos e `--json` para saída de dados.

`verify` lê `manifest.json` da pasta, compara presença e tamanho dos itens listados,
valida a sintaxe dos fontes Python e pode calcular SHA-256. O comando retorna
código diferente de zero quando encontra arquivos ausentes, divergências, erros de
sintaxe ou itens que a extração registrou como não recuperados.

O comando `cache` mostra o espaço usado pelos relatórios estáticos e pelo mapa
incremental de projetos; `cache --clear` remove os dois caches temporários. O cache
de inspeção invalida cada relatório quando tamanho, datas do arquivo ou opções de
análise mudam. O mapa reaproveita símbolos e referências por arquivo quando o
tamanho, as datas e a versão do analisador permanecem iguais.

O processamento em lote limita as tarefas simultâneas com base no número de arquivos,
memória disponível e limite configurado. Relatórios são gravados conforme cada arquivo
termina; o índice HTML usa apenas os campos de resumo e não relê todos os relatórios
completos para ser montado.

O workspace usa navegação lateral, painéis redimensionáveis e uma barra de atividade durante tarefas.
O botão **Relatório universal** no topo abre o relatório da última extração; **Análise
universal** na barra lateral (e na paleta de ações) analisa qualquer arquivo isolado,
inclusive formatos que a extração normal não trata.
Em **Aparência**, escolha entre cinco paletas, ajuste a escala da janela, reduza as
animações e compacte a lista de resultados. `Ctrl+K` abre a paleta de ações; `Ctrl+O`,
`Ctrl+Shift+O`, `Ctrl+I` e `F5` abrem arquivo, pasta, inspeção e atualização de processos.
O editor realça Python, C/C++, C#, Java, JavaScript, TypeScript, JSON, SQL, HTML, CSS
e shell, limitando o realce em fontes muito grandes para preservar a resposta da interface.
O editor aceita várias abas e permite comparar duas fontes com exportação de patch. O
mapa de projeto inclui um painel visual com distribuição de linguagens, símbolos e cobertura.
A busca pelo conteúdo percorre os arquivos em fluxo, mostra o avanço sem travar a janela e
usa o mesmo botão para cancelar uma pesquisa em andamento.

O modo lote limita a concorrência, ignora links simbólicos por padrão, evita
pastas comuns de cache e identifica duplicados pelo SHA-256. Cada arquivo gera
seu conjunto de relatórios e o lote grava um índice HTML.

## Publicação comercial

Consulte [DISTRIBUICAO.md](DISTRIBUICAO.md) antes de empacotar motores externos. Ele
registra as dependências, formatos de saída e licenças de redistribuição relevantes.
