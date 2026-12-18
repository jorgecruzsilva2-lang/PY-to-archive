# Motores portáteis do Utility Hub

O programa procura automaticamente os executáveis abaixo nesta pasta e também na pasta
de ferramentas do perfil do usuário. Em um EXE PyInstaller, o app pode baixar os dois
motores necessários do GitHub oficial após confirmação, validar seus SHA-256 e guardá-los
no perfil; caminhos selecionados em **Ferramentas** continuam disponíveis como
configuração local.

```text
tools/
├── pyinstaller/pyinstxtractor-ng.exe
├── pyc_decompiler/pycdc.exe  (pycdc-rs)
├── ilspy/ilspycmd.exe
└── ghidra/ghidra_<versão>/support/analyzeHeadless.bat
```

O IDA Pro é detectado quando instalado no computador e pode ser indicado na tela
**Ferramentas**. Não coloque os binários do IDA nesta pasta sem a licença OEM da
Hex-Rays. Veja [DISTRIBUICAO.md](../DISTRIBUICAO.md) antes de adicionar motores de
terceiros a um instalador comercial.
