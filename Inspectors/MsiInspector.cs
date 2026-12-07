using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using InstallInspector.Models;

namespace InstallInspector.Inspectors;

public static class MsiInspector
{
    [DllImport("msi.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern uint MsiOpenDatabase(string szDatabasePath, IntPtr szPersist, out IntPtr phDatabase);

    [DllImport("msi.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern uint MsiDatabaseOpenView(IntPtr hDatabase, string szQuery, out IntPtr phView);

    [DllImport("msi.dll", SetLastError = true)]
    private static extern uint MsiViewExecute(IntPtr hView, IntPtr hRecord);

    [DllImport("msi.dll", SetLastError = true)]
    private static extern uint MsiViewFetch(IntPtr hView, out IntPtr phRecord);

    [DllImport("msi.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern uint MsiRecordGetString(IntPtr hRecord, int iField, StringBuilder szValueBuf, ref int pcchValueBuf);

    [DllImport("msi.dll", SetLastError = true)]
    private static extern uint MsiCloseHandle(IntPtr hAny);

    public static AnalysisResult Inspect(string filePath)
    {
        var fileInfo = new FileInfo(filePath);
        var result = new AnalysisResult
        {
            FileName = fileInfo.Name,
            FilePath = filePath,
            FileSizeBytes = fileInfo.Length,
            Sha256Hash = ComputeSha256(filePath),
            InstallerType = "Windows Installer (MSI)",
            Confidence = "Alta (100%)"
        };

        IntPtr hDatabase = IntPtr.Zero;
        IntPtr hView = IntPtr.Zero;

        try
        {
            uint status = MsiOpenDatabase(filePath, IntPtr.Zero, out hDatabase);
            if (status != 0)
            {
                result.Notes = $"Falha ao abrir banco MSI (Código Win32: {status}).";
                return result;
            }

            status = MsiDatabaseOpenView(hDatabase, "SELECT `Property`, `Value` FROM `Property`", out hView);
            if (status != 0)
            {
                result.Notes = "Tabela 'Property' não encontrada neste pacote MSI.";
                return result;
            }

            MsiViewExecute(hView, IntPtr.Zero);

            while (MsiViewFetch(hView, out IntPtr hRecord) == 0)
            {
                try
                {
                    string propName = GetRecordString(hRecord, 1);
                    string propValue = GetRecordString(hRecord, 2);

                    if (!string.IsNullOrWhiteSpace(propName))
                    {
                        result.Properties.Add(new PropertyItem
                        {
                            Name = propName,
                            Value = propValue,
                            Source = "Tabela Property (MSI)",
                            FullDetails = propValue
                        });

                        switch (propName)
                        {
                            case "ProductName": result.ProductName = propValue; break;
                            case "ProductVersion": result.ProductVersion = propValue; break;
                            case "Manufacturer": result.Manufacturer = propValue; break;
                        }
                    }
                }
                finally
                {
                    if (hRecord != IntPtr.Zero) MsiCloseHandle(hRecord);
                }
            }

            result.Properties = result.Properties
                .OrderByDescending(p => p.Name == p.Name.ToUpperInvariant())
                .ThenBy(p => p.Name)
                .ToList();

            var productCode = result.Properties.FirstOrDefault(p => p.Name == "ProductCode")?.Value;
            var hasAllUsers = result.Properties.Any(p => p.Name == "ALLUSERS");

            result.RecommendedInstallCommand = hasAllUsers
                ? $"msiexec /i \"{fileInfo.Name}\" /qn /norestart ALLUSERS=1"
                : $"msiexec /i \"{fileInfo.Name}\" /qn /norestart";

            result.RecommendedUninstallCommand = !string.IsNullOrEmpty(productCode)
                ? $"msiexec /x {productCode} /qn /norestart"
                : $"msiexec /x \"{fileInfo.Name}\" /qn /norestart";

            result.Notes = "Propriedades em MAIÚSCULAS podem ser configuradas na linha de comando. Duplo clique exibe detalhes.";
        }
        finally
        {
            if (hView != IntPtr.Zero) MsiCloseHandle(hView);
            if (hDatabase != IntPtr.Zero) MsiCloseHandle(hDatabase);
        }

        return result;
    }

    public static string ComputeSha256(string filePath)
    {
        using var sha256 = SHA256.Create();
        using var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.Read, 1024 * 1024);
        byte[] hash = sha256.ComputeHash(fs);
        return Convert.ToHexString(hash);
    }

    private static string GetRecordString(IntPtr hRecord, int field)
    {
        int size = 512;
        var sb = new StringBuilder(size);
        uint res = MsiRecordGetString(hRecord, field, sb, ref size);
        if (res == 234)
        {
            size++;
            sb = new StringBuilder(size);
            res = MsiRecordGetString(hRecord, field, sb, ref size);
        }
        return res == 0 ? sb.ToString() : string.Empty;
    }
}