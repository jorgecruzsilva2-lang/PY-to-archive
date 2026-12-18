# Utility Hub — preparação para distribuição

## Instalação da interface

Use Python 3.14 de 64 bits e instale as dependências listadas em `requirements.txt`.
O CustomTkinter fornece a interface; o psutil habilita a lista de processos Python.

## Motores reconhecidos pelo programa

O Utility Hub inclui conectores para os motores abaixo. A tela **Ferramentas**
detecta instalações conhecidas, permite configurar caminhos portáteis e testa as
versões em processos separados. O relatório de diagnóstico registra os motores
localizados e quais rotas de análise estão disponíveis.

| Formato | Motor | Como a saída é obtida |
| --- | --- | --- |
| EXE PyInstaller | pyinstxtractor-ng | Extrai os arquivos e módulos `.pyc` do pacote. Na primeira tentativa, o app pede autorização, baixa a versão oficial e valida o SHA-256. |
| Bytecode Python | pycdc-rs; decompyle3/uncompyle6 como alternativas | Reconstrói arquivos `.py` conforme o bytecode; tenta o refinamento `--cure` e recua para a saída normal quando o motor não oferece essa opção. |
| .NET | ILSpy | Gera um projeto C# reconstruído, organiza arquivos por namespace e usa nomes dos PDBs disponíveis. O app baixa o pacote oficial `ilspycmd` 9.1.0.7988 do NuGet na primeira utilização, após confirmação. |
| Análise universal | Motor interno `universal_recovery.py` | Identifica contêiner, linguagem e projeto provável de qualquer arquivo; grava metadados, strings, recursos, contêineres extraídos e esqueleto de reconstrução. Não executa o alvo. |
| Binário nativo | IDA Pro + Hex-Rays | Exporta pseudocódigo C das funções reconhecidas pelo IDA. |
| Binário nativo | Ghidra | Exporta pseudocódigo C das funções reconhecidas pelo Ghidra. |
| Java / Android | JADX | Reconstrói Java de APK, AAB, DEX, JAR e formatos compatíveis. O app baixa a versão oficial do GitHub na primeira utilização, após confirmação. |
| Electron | Parser ASAR integrado | Extrai fontes/recursos indexados no `app.asar`. |
| Instaladores | innoextract / 7-Zip | Extrai arquivos de contêineres reconhecidos pelos motores. |
| Executáveis compactados | UPX | Descompacta uma cópia de trabalho e repete a análise. |
| Diagnóstico de ambiente | Java, Python e motores listados | Verifica presença, caminhos configurados e versões consultáveis. |
| .NET single-file | Leitor integrado + ILSpy | Lê o manifesto do bundle, recupera os itens empacotados e tenta reconstruir assemblies gerenciadas. |

O detector de executáveis identifica sinais conhecidos de py2exe, cx_Freeze,
Nuitka, PyOxidizer, PyArmor, Electron, Launch4j, UPX, Inno Setup e NSIS. A
detecção é heurística e fica registrada como evidência, não como confirmação.
Arquivos compilados em nativo seguem para pseudocódigo quando IDA ou Ghidra estão
configurados; essa saída não recupera o fonte original.

O comando `--cli verify` confere a saída usando `manifest.json`, registra arquivos
ausentes ou com tamanho divergente e valida sintaxe dos fontes Python. A opção
`--hash` calcula SHA-256 por arquivo. A interface gráfica oferece a mesma
verificação após uma extração.

## Distribuição dos motores

Não inclua IDA Pro no instalador do Utility Hub. A licença padrão da Hex-Rays restringe
a distribuição de aplicações que incorporem IDA; a integração para produto distribuído
exige a licença OEM apropriada. O conector continua opcional e usa uma instalação local.

ILSpy usa MIT ([repositório oficial](https://github.com/icsharpcode/ILSpy)) e o app
instala o pacote NuGet oficial `ilspycmd` 9.1.0.7988 sob confirmação do usuário,
sem redistribuir o binário no instalador. JADX usa Apache 2.0
([repositório oficial](https://github.com/skylot/jadx)) e também é baixado do GitHub
oficial na primeira utilização. Ghidra usa
Apache 2.0 ([repositório oficial](https://github.com/NationalSecurityAgency/ghidra)).
Para incluí-los no instalador, forneça os avisos de licença e terceiros correspondentes.
A distribuição atual do Ghidra requer JDK 25 de 64 bits e pelo menos 1 GB de espaço
([requisitos oficiais](https://github.com/NationalSecurityAgency/ghidra/blob/master/GhidraDocs/GettingStarted.md)).

pyinstxtractor-ng ([repositório](https://github.com/pyinstxtractor/pyinstxtractor-ng)) usa
GPL-3.0. A instalação sob confirmação baixa o binário do GitHub oficial, verifica o
SHA-256 e grava o aviso e o texto da licença ao lado do executável. A redistribuição no
instalador comercial exige cumprir a GPL, inclusive fornecer o código-fonte correspondente.

O pycdc-rs ([repositório e licença MIT](https://github.com/ejfkdev/pycdc)) usa MIT; o
Utility Hub baixa sua versão Windows oficial e valida o SHA-256. O projeto declara suporte
a bytecode Python 2.0–3.15 e oferece o passe opcional `--cure`; a compatibilidade efetiva
depende do arquivo e da versão instalada. As alternativas `decompyle3` e `uncompyle6` são
componentes separados; verifique as licenças de cada cópia antes de incluí-las em um instalador.

O extrator oficial pyinstxtractor-go usa MIT, mas seu README lista limitações para PYZ
criptografado e para a extração de PYZ em executáveis Python 2. O app mantém pyinstxtractor-ng
como rota principal por sua cobertura declarada; qualquer troca de motor precisa preservar
essas diferenças no diagnóstico e no relatório.

Para IDA Pro, consulte a [EULA da Hex-Rays](https://hex-rays.com/eula) e negocie uma
licença OEM quando a integração fizer parte de um produto distribuído.

JADX, UPX, 7-Zip e innoextract são motores opcionais instalados pelo usuário; o
Utility Hub só armazena seus caminhos e chama os programas existentes. Antes de
redistribuir qualquer um deles junto de um instalador comercial, valide a licença
e inclua os avisos e fontes que essa licença exigir. Referências oficiais:
[JADX](https://github.com/skylot/jadx), [UPX](https://github.com/upx/upx),
[7-Zip](https://www.7-zip.org/), [innoextract](https://github.com/dscharrer/innoextract)
e [Electron ASAR](https://github.com/electron/asar).

## Limites técnicos da extração

O EXE precisa conter bytecode, IL ou estruturas que o motor consiga analisar. O código
Python pode ser reconstruído a partir de `.pyc`, C# a partir de IL .NET, e binários
nativos produzem pseudocódigo. Comentários, nomes removidos pelo compilador e a
formatação do fonte original não são recuperáveis de modo geral.

A análise universal é estática e não executa o alvo. Ela recupera o que estiver
presente no arquivo — metadados, símbolos, recursos, strings e contêineres — e
gera um esqueleto de projeto verificável; código nativo compilado sem símbolos não
volta ao fonte original. O esqueleto inclui instruções concretas para completar a
reconstrução com IDA/Ghidra quando aplicável.
