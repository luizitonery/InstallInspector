using Microsoft.Win32;

namespace InstallInspector.Inspectors;

public static class RegistryUninstallLookup
{
    public record UninstallMatch(string DisplayName, string DisplayVersion, string UninstallCommand, bool IsQuiet);

    private static readonly (RegistryHive Hive, RegistryView View, string Path)[] UninstallLocations =
    {
        (RegistryHive.LocalMachine, RegistryView.Registry64, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
        (RegistryHive.LocalMachine, RegistryView.Registry32, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
        (RegistryHive.CurrentUser,  RegistryView.Registry64, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall")
    };

    public static UninstallMatch? FindInstalledMatch(string productName, string manufacturer, string fileName)
    {
        string cleanProduct = CleanSearchTerm(productName);
        string cleanFile = CleanSearchTerm(Path.GetFileNameWithoutExtension(fileName));

        if (cleanProduct.Length < 3 && cleanFile.Length < 3)
            return null;

        foreach (var (hive, view, path) in UninstallLocations)
        {
            try
            {
                using var baseKey = RegistryKey.OpenBaseKey(hive, view);
                using var uninstallKey = baseKey.OpenSubKey(path, writable: false);
                if (uninstallKey == null) continue;

                foreach (string subKeyName in uninstallKey.GetSubKeyNames())
                {
                    using var appKey = uninstallKey.OpenSubKey(subKeyName, writable: false);
                    if (appKey == null) continue;

                    string? displayName = appKey.GetValue("DisplayName") as string;
                    if (string.IsNullOrWhiteSpace(displayName)) continue;

                    bool matchesProduct = cleanProduct.Length >= 3 &&
                                          displayName.Contains(cleanProduct, StringComparison.OrdinalIgnoreCase);
                    bool matchesFile = cleanFile.Length >= 4 &&
                                       displayName.Contains(cleanFile, StringComparison.OrdinalIgnoreCase);

                    if (!matchesProduct && !matchesFile) continue;

                    string? quietCmd = appKey.GetValue("QuietUninstallString") as string;
                    string? normalCmd = appKey.GetValue("UninstallString") as string;
                    string version = appKey.GetValue("DisplayVersion") as string ?? "-";

                    if (!string.IsNullOrWhiteSpace(quietCmd))
                        return new UninstallMatch(displayName, version, quietCmd.Trim(), IsQuiet: true);

                    if (!string.IsNullOrWhiteSpace(normalCmd))
                    {
                        string adapted = AdaptNormalUninstallToSilent(normalCmd.Trim());
                        return new UninstallMatch(displayName, version, adapted, IsQuiet: false);
                    }
                }
            }
            catch
            {
                // Ignora chaves sem permissão de leitura
            }
        }

        return null;
    }

    private static string AdaptNormalUninstallToSilent(string cmd)
    {
        if (cmd.Contains("msiexec", StringComparison.OrdinalIgnoreCase))
        {
            var guidMatch = System.Text.RegularExpressions.Regex.Match(cmd, @"\{[0-9A-Fa-f-]{36}\}");
            if (guidMatch.Success)
                return $"msiexec /x {guidMatch.Value} /qn /norestart";
        }

        if (cmd.Contains("unins000.exe", StringComparison.OrdinalIgnoreCase))
            return $"{cmd} /VERYSILENT /SUPPRESSMSGBOXES /NORESTART";

        return $"{cmd}  (testar com /S, /silent ou /quiet)";
    }

    private static string CleanSearchTerm(string input)
    {
        if (string.IsNullOrWhiteSpace(input) || input == "-") return string.Empty;

        string cleaned = System.Text.RegularExpressions.Regex.Replace(
            input,
            @"\b(setup|installer|install|x64|x86|64-bit|32-bit|agent|client)\b|\d+(\.\d+)+",
            "",
            System.Text.RegularExpressions.RegexOptions.IgnoreCase);

        return System.Text.RegularExpressions.Regex.Replace(cleaned, @"\s{2,}", " ").Trim();
    }
}