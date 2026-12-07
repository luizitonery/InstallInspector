# InstallInspector

Analisador estático leve e portável para Windows (`.NET 8` / WinForms) projetado para inspecionar pacotes de instalação (`.MSI` e `.EXE`) e identificar parâmetros silenciosos de instalação, desinstalação e propriedades configuráveis sem executar o binário.

## Funcionalidades

- **Análise 100% Estática e Segura:** Lê metadados e estruturas internas apenas em modo de leitura (`FileAccess.Read`), sem disparar o instalador.
- **Inspeção Nativa de MSI (`msi.dll`):** Lê a tabela `Property`, identifica o `ProductCode`, destaca propriedades configuráveis (em MAIÚSCULAS) e gera os comandos `msiexec /i` e `msiexec /x`.
- **Detecção de Empacotadores EXE:** Reconhece assinaturas binárias de Inno Setup, NSIS, WiX Burn, InstallShield, Advanced Installer, Microsoft IExpress, Squirrel/Electron, Qt Installer Framework, 7-Zip SFX e WinRAR SFX.
- **Extrator de Strings Limpas & Blocos de Ajuda:** Filtra ruído binário compilado para extrair flags reais (`/S`, `/quiet`, `--silent`, `--help`) e blocos de uso embutidos.
- **Detecção e Extração de MSI Embutido:** Identifica payloads MSI dentro de wrappers `.EXE` e permite extraí-los via 7-Zip (ou fallback nativo com confirmação de segurança).
- **Consulta ao Registro Local (Somente Leitura):** Cruza o produto analisado com as chaves `Uninstall` (`HKLM` / `HKCU`) para recuperar `QuietUninstallString` ou `UninstallString` caso já esteja instalado na máquina.
- **Auditoria e Exportação:** Cálculo automático de hash `SHA-256`, suporte a linha de comando (`InstallInspector.exe <caminho>`) e exportação de relatórios em `.TXT` ou `.JSON`.

## Como Usar

1. Baixe o executável único `InstallInspector.exe` na aba **Releases** (não requer instalação nem runtime externo).
2. Arraste e solte qualquer arquivo `.exe` ou `.msi` na janela principal, clique para selecionar ou passe o caminho via CLI:
   ```powershell
   InstallInspector.exe "C:\Caminho\Instalador.msi"
