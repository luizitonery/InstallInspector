namespace InstallInspector.Models;

public class AnalysisResult
{
    public string FileName { get; set; } = string.Empty;
    public string FilePath { get; set; } = string.Empty;
    public long FileSizeBytes { get; set; }
    public string Sha256Hash { get; set; } = string.Empty;
    public bool HasEmbeddedMsi { get; set; }
    public string InstallerType { get; set; } = "Desconhecido";
    public string Confidence { get; set; } = "Baixa";
    public string ProductName { get; set; } = "-";
    public string ProductVersion { get; set; } = "-";
    public string Manufacturer { get; set; } = "-";
    public string RecommendedInstallCommand { get; set; } = string.Empty;
    public string RecommendedUninstallCommand { get; set; } = string.Empty;
    public string Notes { get; set; } = string.Empty;
    public List<PropertyItem> Properties { get; set; } = new();
}

public class PropertyItem
{
    public string Name { get; set; } = string.Empty;
    public string Value { get; set; } = string.Empty;
    public string Source { get; set; } = string.Empty;
    public string FullDetails { get; set; } = string.Empty;
}