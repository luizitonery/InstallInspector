using System.Diagnostics;
using System.Text;
using System.Text.RegularExpressions;
using InstallInspector.Models;

namespace InstallInspector.Inspectors;

public static class ExeInspector
{
    private record SignatureRule(string Name, string[] Markers, string InstallArgs, string UninstallNotes, string Confidence);

    private static readonly List<SignatureRule> Rules = new()
    {
        new("Inno Setup",
            new[] { "Inno Setup Setup Data", "Inno Setup Messages", "JR.Inno.Setup" },
            "/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SP-",
            "Executar unins000.exe na pasta de instalação com /VERYSILENT /SUPPRESSMSGBOXES /NORESTART",
            "Alta (Assinatura Binária)"),

        new("NSIS (Nullsoft Scriptable Install System)",
            new[] { "NullsoftInst", "Nullsoft.NSIS.exehead" },
            "/S",
            "Executar Uninstall.exe na pasta de instalação com /S (maiúsculo obrigatório; /D=C:\\Caminho define diretório)",
            "Alta (Assinatura Binária)"),

        new("WiX Burn Bootstrapper",
            new[] { "WixBundle", ".wixburn", "WiX Toolset" },
            "/quiet /norestart",
            "\"<arquivo.exe>\" /uninstall /quiet /norestart",
            "Alta (Assinatura Binária)"),

        new("InstallShield (MSI Wrapper / Suite)",
            new[] { "InstallShield", "ISSetupPrerequisites" },
            "/s /v\"/qn /norestart\"",
            "\"<arquivo.exe>\" /x /s /v\"/qn /norestart\" (ou extraia o MSI interno)",
            "Média-Alta (Assinatura Binária)"),

        new("Advanced Installer",
            new[] { "Advanced Installer", "Caphyon" },
            "/exenoui /qn /norestart",
            "\"<arquivo.exe>\" /x // /qn /norestart",
            "Alta (Assinatura Binária)"),

        new("Microsoft IExpress (SFX Nativo)",
            new[] { "wextract.exe", "WEXTRACT", "ADVPACK.DLL" },
            "/Q:A /R:N",
            "Extrai/executa silenciosamente (/C /T:\"C:\\Destino\" apenas extrai os arquivos)",
            "Alta (Assinatura Binária)"),

        new("Squirrel / Electron Installer",
            new[] { "Squirrel.Windows", "SquirrelSetup" },
            "--silent",
            "Update.exe --uninstall -s",
            "Alta (Assinatura Binária)"),

        new("Qt Installer Framework",
            new[] { "QtInstallerFramework", "QInstaller" },
            "--script silent.qs (ou --accept-licenses --default-answer --confirm-command install)",
            "maintenancetool.exe --confirm-command purge",
            "Alta (Assinatura Binária)"),

        new("7-Zip SFX (Auto-extraível)",
            new[] { "7-Zip SFX", "7zS.sfx", ";!@Install@!UTF-8!" },
            "-y",
            "Extrai arquivos silenciosamente (-o\"C:\\Destino\" para definir pasta)",
            "Alta (Assinatura Binária)"),

        new("WinRAR SFX (Auto-extraível)",
            new[] { "WinRAR SFX", "Rar!" },
            "/s",
            "Extrai arquivos silenciosamente (-d\"C:\\Destino\" para definir pasta)",
            "Alta (Assinatura Binária)")
    };

    public static AnalysisResult Inspect(string filePath)
    {
        var fileInfo = new FileInfo(filePath);
        var verInfo = FileVersionInfo.GetVersionInfo(filePath);

        var result = new AnalysisResult
        {
            FileName = fileInfo.Name,
            FilePath = filePath,
            FileSizeBytes = fileInfo.Length,
            Sha256Hash = MsiInspector.ComputeSha256(filePath),
            ProductName = !string.IsNullOrWhiteSpace(verInfo.ProductName) ? verInfo.ProductName : fileInfo.Name,
            ProductVersion = !string.IsNullOrWhiteSpace(verInfo.ProductVersion) ? verInfo.ProductVersion : "-",
            Manufacturer = !string.IsNullOrWhiteSpace(verInfo.CompanyName) ? verInfo.CompanyName : "-"
        };

        AddMetaIfPresent(result, "FileDescription", verInfo.FileDescription);
        AddMetaIfPresent(result, "ProductName", verInfo.ProductName);
        AddMetaIfPresent(result, "CompanyName", verInfo.CompanyName);
        AddMetaIfPresent(result, "InternalName", verInfo.InternalName);
        AddMetaIfPresent(result, "OriginalFilename", verInfo.OriginalFilename);

        var foundMarkers = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var discoveredFlags = new Dictionary<string, (string Summary, string Full)>(StringComparer.Ordinal);
        bool hasEmbeddedMsi = false;

        var standardFlagRegex = new Regex(@"(?:^|[\s""'(\[,])(--[a-zA-Z0-9][a-zA-Z0-9_-]{1,30}|/[a-zA-Z0-9?][a-zA-Z0-9?_-]{0,22})(?=$|[\s""')\].,:=])", RegexOptions.Compiled);
        var helpBlockFlagRegex = new Regex(@"(?:^|[\s""'(\[,])(--[a-zA-Z0-9][a-zA-Z0-9_-]{1,30}|/[a-zA-Z0-9?][a-zA-Z0-9?_-]{0,22}|-[a-zA-Z0-9?]{1,2})(?=$|[\s""')\].,:=])", RegexOptions.Compiled);

        const int bufferSize = 4 * 1024 * 1024;
        byte[] buffer = new byte[bufferSize];

        using (var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            int bytesRead;
            long totalRead = 0;
            long fileLen = fs.Length;

            while ((bytesRead = fs.Read(buffer, 0, buffer.Length)) > 0)
            {
                var cleanStrings = ExtractPrintableStrings(buffer, bytesRead, minLength: 4);

                for (int i = 0; i < cleanStrings.Count; i++)
                {
                    string s = cleanStrings[i];

                    foreach (var rule in Rules)
                    {
                        foreach (var marker in rule.Markers)
                        {
                            if (s.Contains(marker, StringComparison.OrdinalIgnoreCase))
                                foundMarkers.Add(marker);
                        }
                    }

                    if (!hasEmbeddedMsi &&
                        (s.Contains("SummaryInformation", StringComparison.Ordinal) ||
                         s.Contains("Windows Installer", StringComparison.OrdinalIgnoreCase)))
                    {
                        hasEmbeddedMsi = true;
                    }

                    if (IsHelpTextBlock(s))
                    {
                        var blockBuilder = new StringBuilder(s);
                        for (int j = 1; j <= 4 && (i + j) < cleanStrings.Count; j++)
                        {
                            if (cleanStrings[i + j].Length >= 3)
                                blockBuilder.Append(" | ").Append(cleanStrings[i + j]);
                        }

                        string fullHelpText = blockBuilder.ToString().Trim();
                        ExtractFlagsFromHelpBlock(fullHelpText, helpBlockFlagRegex, discoveredFlags);
                    }
                    else
                    {
                        ExtractFlagsFromRegularString(s, standardFlagRegex, discoveredFlags);
                    }
                }

                totalRead += bytesRead;

                if (fileLen > 8 * 1024 * 1024 && totalRead >= 4 * 1024 * 1024 && fs.Position < fileLen - 2 * 1024 * 1024)
                {
                    fs.Seek(fileLen - 2 * 1024 * 1024, SeekOrigin.Begin);
                }
            }
        }

        var matchedRule = Rules.FirstOrDefault(r => r.Markers.Any(m => foundMarkers.Contains(m)));
        string msiAlert = hasEmbeddedMsi ? " [MSI embutido detectado: clique em Extrair MSI]" : "";

        if (matchedRule != null)
        {
            result.InstallerType = matchedRule.Name + (hasEmbeddedMsi ? " + MSI Embutido" : "");
            result.Confidence = matchedRule.Confidence;
            result.RecommendedInstallCommand = $"\"{fileInfo.Name}\" {matchedRule.InstallArgs}";
            result.RecommendedUninstallCommand = matchedRule.UninstallNotes;
            result.Notes = $"Assinatura(s): {string.Join(", ", foundMarkers)}.{msiAlert}";
        }
        else
        {
            result.InstallerType = hasEmbeddedMsi
                ? "Wrapper EXE com MSI Embutido"
                : "Executável Proprietário / Customizado";
            result.Confidence = (discoveredFlags.Count > 0 || hasEmbeddedMsi) ? "Média-Alta (Strings Limpas)" : "Baixa";
            string bestGuess = GuessBestSwitch(discoveredFlags.Keys);
            result.RecommendedInstallCommand = $"\"{fileInfo.Name}\" {bestGuess}";
            result.RecommendedUninstallCommand = "Verificar chave UninstallString no Registro do Windows após instalar.";
            result.Notes = (discoveredFlags.Count > 0
                ? "Dê duplo clique em qualquer linha da tabela para ver o texto completo."
                : "Nenhuma assinatura padrão encontrada.") + msiAlert;
        }

        if (hasEmbeddedMsi)
        {
            result.HasEmbeddedMsi = true;
            result.Properties.Add(new PropertyItem
            {
                Name = "[Payload MSI]",
                Value = "Estrutura OLE/MSI encontrada dentro do EXE (pode ser extraído via 7-Zip)",
                Source = "Análise Estrutural",
                FullDetails = "Este executável contém um pacote Windows Installer (MSI) embutido em sua estrutura interna. Você pode extrair o arquivo .msi usando o botão 'Extrair MSI' ou via 7-Zip."
            });
        }

        foreach (var kvp in discoveredFlags.OrderBy(k => k.Key, StringComparer.OrdinalIgnoreCase))
        {
            result.Properties.Add(new PropertyItem
            {
                Name = kvp.Key,
                Value = kvp.Value.Summary,
                Source = kvp.Value.Summary.StartsWith("[Bloco de Ajuda]") ? "Texto de Ajuda Embutido" : "Strings Legíveis PE",
                FullDetails = kvp.Value.Full
            });
        }

        var regMatch = RegistryUninstallLookup.FindInstalledMatch(result.ProductName, result.Manufacturer, fileInfo.Name);
        if (regMatch != null)
        {
            result.RecommendedUninstallCommand = regMatch.UninstallCommand;
            result.Properties.Insert(0, new PropertyItem
            {
                Name = "[Registro Local HKLM]",
                Value = $"{regMatch.DisplayName} ({regMatch.DisplayVersion}) -> {regMatch.UninstallCommand}",
                Source = regMatch.IsQuiet ? "QuietUninstallString (Registro)" : "UninstallString (Registro)",
                FullDetails = $"Software localizado no Registro desta máquina:\r\nNome: {regMatch.DisplayName}\r\nVersão: {regMatch.DisplayVersion}\r\nComando de Remoção: {regMatch.UninstallCommand}"
            });
        }

        return result;
    }

    private static List<string> ExtractPrintableStrings(byte[] buffer, int length, int minLength)
    {
        var results = new List<string>();
        var sb = new StringBuilder(128);

        for (int i = 0; i < length; i++)
        {
            byte b = buffer[i];
            if ((b >= 0x20 && b <= 0x7E) || b == 0x09 || b == 0x0A || b == 0x0D)
            {
                sb.Append((char)b);
            }
            else
            {
                if (sb.Length >= minLength)
                {
                    string clean = Regex.Replace(sb.ToString(), @"\s{2,}", " ").Trim();
                    if (clean.Length >= minLength)
                        results.Add(clean);
                }
                sb.Clear();
            }
        }
        if (sb.Length >= minLength)
        {
            string clean = Regex.Replace(sb.ToString(), @"\s{2,}", " ").Trim();
            if (clean.Length >= minLength) results.Add(clean);
        }

        sb.Clear();

        for (int i = 0; i + 1 < length; i += 2)
        {
            byte lo = buffer[i];
            byte hi = buffer[i + 1];
            if (hi == 0x00 && ((lo >= 0x20 && lo <= 0x7E) || lo == 0x09 || lo == 0x0A || lo == 0x0D))
            {
                sb.Append((char)lo);
            }
            else
            {
                if (sb.Length >= minLength)
                {
                    string clean = Regex.Replace(sb.ToString(), @"\s{2,}", " ").Trim();
                    if (clean.Length >= minLength)
                        results.Add(clean);
                }
                sb.Clear();
            }
        }
        if (sb.Length >= minLength)
        {
            string clean = Regex.Replace(sb.ToString(), @"\s{2,}", " ").Trim();
            if (clean.Length >= minLength) results.Add(clean);
        }

        return results;
    }

    private static bool IsHelpTextBlock(string s)
    {
        if (s.Length < 15) return false;
        bool hasHelpIndicator = s.Contains("usage", StringComparison.OrdinalIgnoreCase)
                             || s.Contains("command line", StringComparison.OrdinalIgnoreCase)
                             || s.Contains("options:", StringComparison.OrdinalIgnoreCase)
                             || s.Contains("switches:", StringComparison.OrdinalIgnoreCase);

        bool hasMultipleFlags = Regex.Matches(s, @"(?:^|\s)(?:--[a-zA-Z0-9_-]{2,}|/[a-zA-Z0-9?_-]{1,20}|-[a-zA-Z0-9?]{1,2})(?=$|\s)").Count >= 2;

        return hasHelpIndicator || hasMultipleFlags;
    }

    private static void ExtractFlagsFromHelpBlock(string helpText, Regex regex, Dictionary<string, (string Summary, string Full)> target)
    {
        string preview = helpText.Length > 140 ? helpText.Substring(0, 140) + "..." : helpText;
        string formattedFull = Regex.Replace(helpText, @"\s+(--[a-zA-Z0-9_-]{2,}|/[a-zA-Z0-9?_-]{1,20}|-[a-zA-Z0-9?]{1,2})(?=$|\s)", "\r\n$1");

        foreach (Match m in regex.Matches(helpText))
        {
            string flag = m.Groups[1].Value;
            if (!IsValidFlagName(flag)) continue;

            int afterFlagIndex = m.Index + m.Length;
            string specificDesc = ExtractFlagDescription(helpText, afterFlagIndex);

            string summaryText = !string.IsNullOrWhiteSpace(specificDesc)
                ? $"[Bloco de Ajuda] {specificDesc}"
                : $"[Bloco de Ajuda] {preview}";

            if (!target.TryGetValue(flag, out var existing) || !existing.Summary.StartsWith("[Bloco de Ajuda]"))
            {
                target[flag] = (summaryText, formattedFull);
            }
        }
    }

    private static string ExtractFlagDescription(string text, int startIndex)
    {
        if (startIndex >= text.Length) return string.Empty;
        string remainder = text.Substring(startIndex).TrimStart(' ', ':', '=', '-', '\t', '|');

        var nextFlag = Regex.Match(remainder, @"\s+(?:--[a-zA-Z0-9_-]{2,}|/[a-zA-Z0-9?_-]{1,20}|-[a-zA-Z0-9?]{1,3})(?=$|\s)");
        string desc = nextFlag.Success ? remainder.Substring(0, nextFlag.Index) : remainder;

        desc = desc.Trim();
        return desc.Length > 110 ? desc.Substring(0, 110) + "..." : desc;
    }

    private static void ExtractFlagsFromRegularString(string s, Regex regex, Dictionary<string, (string Summary, string Full)> target)
    {
        if (s.Contains("://") || Regex.IsMatch(s, @"[a-zA-Z]:\\")) return;

        string[] keywords = {
            "silent", "quiet", "norestart", "verysilent", "unattended", "passive",
            "install", "uninstall", "extract", "log", "help", "allusers", "dir",
            "accept", "agree", "force", "nosplash", "config", "response", "proxy"
        };

        foreach (Match m in regex.Matches(s))
        {
            string flag = m.Groups[1].Value;
            if (!IsValidFlagName(flag)) continue;

            bool isValidDoubleDash = (flag.StartsWith("--") && flag.Length >= 5)
                                     || flag == "--s" || flag == "--S" || flag == "--q" || flag == "--Q" || flag == "--h";

            bool isRelevant = isValidDoubleDash
                              || keywords.Any(k => flag.Contains(k, StringComparison.OrdinalIgnoreCase))
                              || flag == "/S" || flag == "/s" || flag == "/q" || flag == "/Q"
                              || flag == "/qn" || flag == "/qb" || flag == "/?" || flag == "/x" || flag == "/X";

            if (!isRelevant) continue;

            if (!target.ContainsKey(flag))
            {
                string cleanedSentence = s.Trim();
                bool hasUsefulContext = cleanedSentence.Length > flag.Length + 4
                                        && cleanedSentence.Length <= 140
                                        && cleanedSentence.Any(char.IsLetter);

                string summary = hasUsefulContext
                    ? cleanedSentence
                    : "Parâmetro encontrado na tabela de strings";

                target[flag] = (summary, cleanedSentence);
            }
        }
    }

    private static bool IsValidFlagName(string flag)
    {
        if (flag.Length < 2) return false;
        if (flag.StartsWith("---")) return false;
        if (flag.EndsWith("-") || flag.EndsWith("_")) return false;
        return true;
    }

    private static string GuessBestSwitch(IEnumerable<string> flags)
    {
        var list = flags.ToList();

        var exactVerysilent = list.FirstOrDefault(f => f.Equals("/verysilent", StringComparison.OrdinalIgnoreCase));
        if (exactVerysilent != null) return $"{exactVerysilent} /SUPPRESSMSGBOXES /NORESTART";

        var exactQuiet = list.FirstOrDefault(f => f.Equals("/quiet", StringComparison.OrdinalIgnoreCase));
        if (exactQuiet != null)
        {
            var norestart = list.FirstOrDefault(f => f.Equals("/norestart", StringComparison.OrdinalIgnoreCase));
            return norestart != null ? $"{exactQuiet} {norestart}" : exactQuiet;
        }

        var exactDoubleSilent = list.FirstOrDefault(f => f.Equals("--silent", StringComparison.OrdinalIgnoreCase));
        if (exactDoubleSilent != null) return exactDoubleSilent;

        var exactSilent = list.FirstOrDefault(f => f.Equals("/silent", StringComparison.OrdinalIgnoreCase));
        if (exactSilent != null) return exactSilent;

        if (list.Contains("/s") && !list.Contains("/S")) return "/s";
        if (list.Contains("/S")) return "/S";
        if (list.Contains("/qn")) return "/qn";
        if (list.Contains("/q")) return "/q";
        if (list.Contains("/Q")) return "/Q";

        return "/quiet  (ou teste /s /S /silent)";
    }

    private static void AddMetaIfPresent(AnalysisResult res, string key, string? val)
    {
        if (!string.IsNullOrWhiteSpace(val))
        {
            res.Properties.Add(new PropertyItem
            {
                Name = key,
                Value = val.Trim(),
                Source = "Metadados PE (VersionInfo)",
                FullDetails = val.Trim()
            });
        }
    }
}
