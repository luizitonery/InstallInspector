using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using InstallInspector.Inspectors;
using InstallInspector.Models;

namespace InstallInspector;

public partial class Form1 : Form
{
    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool ChangeWindowMessageFilterEx(IntPtr hWnd, uint msg, uint action, IntPtr pChangeFilterStruct);

    [DllImport("shell32.dll")]
    private static extern void DragAcceptFiles(IntPtr hwnd, bool fAccept);

    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    private static extern uint DragQueryFile(IntPtr hDrop, uint iFile, StringBuilder? lpszFile, uint cch);

    [DllImport("shell32.dll")]
    private static extern void DragFinish(IntPtr hDrop);

    private const uint WM_DROPFILES = 0x0233;
    private const uint WM_COPYDATA = 0x004A;
    private const uint WM_COPYGLOBALDATA = 0x0049;
    private const uint MSGFLT_ALLOW = 1;

    private readonly string? _initialFilePath;
    private AnalysisResult? _currentResult;

    private Panel dropPanel = null!;
    private Label lblDropZone = null!;
    private TextBox txtType = null!;
    private TextBox txtConfidence = null!;
    private TextBox txtProduct = null!;
    private TextBox txtManufacturer = null!;
    private TextBox txtSha256 = null!;
    private TextBox txtInstallCmd = null!;
    private TextBox txtUninstallCmd = null!;
    private Label lblNotes = null!;
    private Button btnExtractMsi = null!;
    private Button btnExportReport = null!;
    private TextBox txtSearch = null!;
    private DataGridView gridProperties = null!;
    private List<PropertyItem> currentProperties = new();

    public Form1(string? initialFilePath = null)
    {
        _initialFilePath = initialFilePath;
        InitializeUI();
    }

    protected override void OnShown(EventArgs e)
    {
        base.OnShown(e);
        if (!string.IsNullOrWhiteSpace(_initialFilePath) && File.Exists(_initialFilePath))
        {
            AnalyzeFile(_initialFilePath);
        }
    }

    protected override void OnHandleCreated(EventArgs e)
    {
        base.OnHandleCreated(e);
        ChangeWindowMessageFilterEx(Handle, WM_DROPFILES, MSGFLT_ALLOW, IntPtr.Zero);
        ChangeWindowMessageFilterEx(Handle, WM_COPYDATA, MSGFLT_ALLOW, IntPtr.Zero);
        ChangeWindowMessageFilterEx(Handle, WM_COPYGLOBALDATA, MSGFLT_ALLOW, IntPtr.Zero);
        DragAcceptFiles(Handle, true);
    }

    protected override void WndProc(ref Message m)
    {
        if (m.Msg == WM_DROPFILES)
        {
            IntPtr hDrop = m.WParam;
            uint count = DragQueryFile(hDrop, 0xFFFFFFFF, null, 0);
            if (count > 0)
            {
                var sb = new StringBuilder(1024);
                DragQueryFile(hDrop, 0, sb, (uint)sb.Capacity);
                string filePath = sb.ToString();
                if (!string.IsNullOrWhiteSpace(filePath))
                    AnalyzeFile(filePath);
            }
            DragFinish(hDrop);
            return;
        }
        base.WndProc(ref m);
    }

    private void InitializeUI()
    {
        Text = "Installer Inspector — Analisador de Parâmetros Silenciosos";
        Size = new Size(940, 730);
        MinimumSize = new Size(820, 640);
        StartPosition = FormStartPosition.CenterScreen;
        Font = new Font("Segoe UI", 9.5F);
        AllowDrop = true;

        DragEnter += Form1_DragEnter;
        DragDrop += Form1_DragDrop;

        var mainLayout = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            Padding = new Padding(14),
            RowCount = 5,
            ColumnCount = 1
        };
        mainLayout.RowStyles.Add(new RowStyle(SizeType.Absolute, 78));
        mainLayout.RowStyles.Add(new RowStyle(SizeType.Absolute, 118));
        mainLayout.RowStyles.Add(new RowStyle(SizeType.Absolute, 116));
        mainLayout.RowStyles.Add(new RowStyle(SizeType.Absolute, 42));
        mainLayout.RowStyles.Add(new RowStyle(SizeType.Percent, 100));

        // 1. Área Drag & Drop / Botão
        dropPanel = new Panel
        {
            Dock = DockStyle.Fill,
            BackColor = Color.FromArgb(240, 245, 255),
            BorderStyle = BorderStyle.FixedSingle,
            Cursor = Cursors.Hand,
            AllowDrop = true
        };
        lblDropZone = new Label
        {
            Text = "Arraste e solte um instalador (.EXE ou .MSI) aqui\nou clique para selecionar um arquivo...",
            Dock = DockStyle.Fill,
            TextAlign = ContentAlignment.MiddleCenter,
            Font = new Font("Segoe UI Semibold", 10.5F),
            ForeColor = Color.FromArgb(30, 64, 175),
            AllowDrop = true
        };

        dropPanel.DragEnter += Form1_DragEnter;
        dropPanel.DragLeave += Form1_DragLeave;
        dropPanel.DragDrop += Form1_DragDrop;
        lblDropZone.DragEnter += Form1_DragEnter;
        lblDropZone.DragLeave += Form1_DragLeave;
        lblDropZone.DragDrop += Form1_DragDrop;

        lblDropZone.Click += (_, _) => SelectFile();
        dropPanel.Click += (_, _) => SelectFile();

        dropPanel.Controls.Add(lblDropZone);
        mainLayout.Controls.Add(dropPanel, 0, 0);

        // 2. Metadados do Pacote + SHA-256
        var infoGrid = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 4, RowCount = 3, Padding = new Padding(0, 6, 0, 0) };
        infoGrid.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 120));
        infoGrid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 55));
        infoGrid.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 95));
        infoGrid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 45));
        infoGrid.RowStyles.Add(new RowStyle(SizeType.Absolute, 34));
        infoGrid.RowStyles.Add(new RowStyle(SizeType.Absolute, 34));
        infoGrid.RowStyles.Add(new RowStyle(SizeType.Absolute, 34));

        txtType = AddReadOnlyField(infoGrid, "Empacotador:", 0, 0);
        txtConfidence = AddReadOnlyField(infoGrid, "Confiança:", 2, 0);
        txtProduct = AddReadOnlyField(infoGrid, "Produto / Versão:", 0, 1);
        txtManufacturer = AddReadOnlyField(infoGrid, "Fabricante:", 2, 1);

        infoGrid.Controls.Add(new Label { Text = "SHA-256:", Anchor = AnchorStyles.Left, AutoSize = true }, 0, 2);
        var hashPanel = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 2, Margin = new Padding(0) };
        hashPanel.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        hashPanel.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 95));
        hashPanel.RowStyles.Add(new RowStyle(SizeType.Percent, 100));

        txtSha256 = new TextBox { Dock = DockStyle.Fill, ReadOnly = true, BackColor = Color.WhiteSmoke, Font = new Font("Consolas", 8.5F), Margin = new Padding(0, 3, 4, 3) };
        var btnCopyHash = new Button { Text = "Copiar Hash", Dock = DockStyle.Fill, Margin = new Padding(0, 2, 0, 2) };
        btnCopyHash.Click += (_, _) => CopyText(txtSha256.Text);

        hashPanel.Controls.Add(txtSha256, 0, 0);
        hashPanel.Controls.Add(btnCopyHash, 1, 0);
        infoGrid.Controls.Add(hashPanel, 1, 2);
        infoGrid.SetColumnSpan(hashPanel, 3);

        mainLayout.Controls.Add(infoGrid, 0, 1);

        // 3. Comandos Recomendados + Ações
        var cmdGrid = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 3, RowCount = 3 };
        cmdGrid.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 135));
        cmdGrid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        cmdGrid.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 95));
        cmdGrid.RowStyles.Add(new RowStyle(SizeType.Absolute, 35));
        cmdGrid.RowStyles.Add(new RowStyle(SizeType.Absolute, 35));
        cmdGrid.RowStyles.Add(new RowStyle(SizeType.Absolute, 38));

        cmdGrid.Controls.Add(new Label { Text = "Instalação Silenciosa:", Anchor = AnchorStyles.Left, AutoSize = true, Font = new Font("Segoe UI Semibold", 9F) }, 0, 0);
        txtInstallCmd = new TextBox { Dock = DockStyle.Fill, ReadOnly = true, BackColor = Color.White, Font = new Font("Consolas", 9.5F), Margin = new Padding(0, 3, 4, 3) };
        var btnCopyInstall = new Button { Text = "Copiar", Dock = DockStyle.Fill, Margin = new Padding(0, 2, 0, 2) };
        btnCopyInstall.Click += (_, _) => CopyText(txtInstallCmd.Text);
        cmdGrid.Controls.Add(txtInstallCmd, 1, 0);
        cmdGrid.Controls.Add(btnCopyInstall, 2, 0);

        cmdGrid.Controls.Add(new Label { Text = "Desinstalação:", Anchor = AnchorStyles.Left, AutoSize = true, Font = new Font("Segoe UI Semibold", 9F) }, 0, 1);
        txtUninstallCmd = new TextBox { Dock = DockStyle.Fill, ReadOnly = true, BackColor = Color.White, Font = new Font("Consolas", 9.5F), Margin = new Padding(0, 3, 4, 3) };
        var btnCopyUninstall = new Button { Text = "Copiar", Dock = DockStyle.Fill, Margin = new Padding(0, 2, 0, 2) };
        btnCopyUninstall.Click += (_, _) => CopyText(txtUninstallCmd.Text);
        cmdGrid.Controls.Add(txtUninstallCmd, 1, 1);
        cmdGrid.Controls.Add(btnCopyUninstall, 2, 1);

        var actionRow = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 3, Margin = new Padding(0, 2, 0, 0) };
        actionRow.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        actionRow.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 115));
        actionRow.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 135));
        actionRow.RowStyles.Add(new RowStyle(SizeType.Percent, 100));

        lblNotes = new Label { Text = "Aguardando arquivo...", Dock = DockStyle.Fill, ForeColor = Color.DimGray, TextAlign = ContentAlignment.MiddleLeft };
        btnExtractMsi = new Button { Text = "Extrair MSI...", Dock = DockStyle.Fill, Visible = false, Margin = new Padding(4, 2, 4, 2) };
        btnExtractMsi.Click += (_, _) => ExtractEmbeddedMsi();

        btnExportReport = new Button { Text = "Exportar Relatório", Dock = DockStyle.Fill, Enabled = false, Margin = new Padding(4, 2, 0, 2) };
        btnExportReport.Click += (_, _) => ExportReport();

        actionRow.Controls.Add(lblNotes, 0, 0);
        actionRow.Controls.Add(btnExtractMsi, 1, 0);
        actionRow.Controls.Add(btnExportReport, 2, 0);

        cmdGrid.Controls.Add(actionRow, 0, 2);
        cmdGrid.SetColumnSpan(actionRow, 3);
        mainLayout.Controls.Add(cmdGrid, 0, 2);

        // 4. Filtro da tabela
        var filterPanel = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 2, Padding = new Padding(0, 6, 0, 4) };
        filterPanel.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 180));
        filterPanel.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        filterPanel.Controls.Add(new Label { Text = "Filtrar propriedades / flags:", Anchor = AnchorStyles.Left, AutoSize = true }, 0, 0);
        txtSearch = new TextBox { Dock = DockStyle.Fill, PlaceholderText = "Digite para filtrar (ex: ALLUSERS, silent, dir...)" };
        txtSearch.TextChanged += (_, _) => FilterGrid();
        filterPanel.Controls.Add(txtSearch, 1, 0);
        mainLayout.Controls.Add(filterPanel, 0, 3);

        // 5. Tabela de Propriedades / Flags
        gridProperties = new DataGridView
        {
            Dock = DockStyle.Fill,
            ReadOnly = true,
            AllowUserToAddRows = false,
            AllowUserToDeleteRows = false,
            AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill,
            SelectionMode = DataGridViewSelectionMode.FullRowSelect,
            BackgroundColor = Color.White,
            RowHeadersVisible = false
        };
        gridProperties.Columns.Add("Name", "Propriedade / Parâmetro");
        gridProperties.Columns.Add("Value", "Valor / Descrição");
        gridProperties.Columns.Add("Source", "Origem");
        gridProperties.Columns[0].FillWeight = 30;
        gridProperties.Columns[1].FillWeight = 45;
        gridProperties.Columns[2].FillWeight = 25;
        gridProperties.CellDoubleClick += GridProperties_CellDoubleClick;

        mainLayout.Controls.Add(gridProperties, 0, 4);
        Controls.Add(mainLayout);
    }

    private TextBox AddReadOnlyField(TableLayoutPanel panel, string labelText, int col, int row)
    {
        panel.Controls.Add(new Label { Text = labelText, Anchor = AnchorStyles.Left, AutoSize = true }, col, row);
        var tb = new TextBox { Dock = DockStyle.Fill, ReadOnly = true, BackColor = Color.WhiteSmoke, Margin = new Padding(0, 3, 6, 3) };
        panel.Controls.Add(tb, col + 1, row);
        return tb;
    }

    private void Form1_DragEnter(object? sender, DragEventArgs e)
    {
        if (e.Data?.GetDataPresent(DataFormats.FileDrop) == true)
        {
            e.Effect = DragDropEffects.Copy;
            dropPanel.BackColor = Color.FromArgb(219, 234, 254);
        }
    }

    private void Form1_DragLeave(object? sender, EventArgs e)
    {
        dropPanel.BackColor = Color.FromArgb(240, 245, 255);
    }

    private void Form1_DragDrop(object? sender, DragEventArgs e)
    {
        dropPanel.BackColor = Color.FromArgb(240, 245, 255);
        if (e.Data?.GetData(DataFormats.FileDrop) is string[] files && files.Length > 0)
            AnalyzeFile(files[0]);
    }

    private void SelectFile()
    {
        using var ofd = new OpenFileDialog
        {
            Filter = "Instaladores (*.exe;*.msi)|*.exe;*.msi|Todos os arquivos (*.*)|*.*",
            Title = "Selecione o instalador para analisar"
        };
        if (ofd.ShowDialog() == DialogResult.OK)
            AnalyzeFile(ofd.FileName);
    }

    private async void AnalyzeFile(string filePath)
    {
        lblDropZone.Text = $"Analisando: {Path.GetFileName(filePath)}...";
        UseWaitCursor = true;

        try
        {
            string ext = Path.GetExtension(filePath).ToLowerInvariant();
            AnalysisResult res = await Task.Run(() =>
                ext == ".msi" ? MsiInspector.Inspect(filePath) : ExeInspector.Inspect(filePath));

            _currentResult = res;
            txtType.Text = res.InstallerType;
            txtConfidence.Text = res.Confidence;
            txtProduct.Text = $"{res.ProductName} ({res.ProductVersion})";
            txtManufacturer.Text = res.Manufacturer;
            txtSha256.Text = res.Sha256Hash;
            txtInstallCmd.Text = res.RecommendedInstallCommand;
            txtUninstallCmd.Text = res.RecommendedUninstallCommand;
            lblNotes.Text = res.Notes;

            btnExtractMsi.Visible = res.HasEmbeddedMsi;
            btnExportReport.Enabled = true;

            currentProperties = res.Properties;
            FilterGrid();
            lblDropZone.Text = $"Arquivo analisado: {res.FileName} ({res.FileSizeBytes / (1024.0 * 1024.0):F2} MB)\nArraste outro arquivo ou clique aqui para trocar";
        }
        catch (Exception ex)
        {
            MessageBox.Show($"Erro ({ex.GetType().Name}):\n{ex.Message}", "Erro na Análise", MessageBoxButtons.OK, MessageBoxIcon.Error);
            lblDropZone.Text = "Arraste e solte um instalador (.EXE ou .MSI) aqui\nou clique para selecionar um arquivo...";
        }
        finally
        {
            UseWaitCursor = false;
        }
    }

private void ExtractEmbeddedMsi()
    {
        if (_currentResult == null || !File.Exists(_currentResult.FilePath)) return;

        string? sevenZipPath = new[]
        {
            @"C:\Program Files\7-Zip\7z.exe",
            @"C:\Program Files (x86)\7-Zip\7z.exe"
        }.FirstOrDefault(File.Exists);

        if (sevenZipPath == null)
        {
            var confirmNative = MessageBox.Show(
                "O 7-Zip não foi encontrado nos diretórios padrão.\n\n" +
                "Sem o 7-Zip, a extração tentará executar o próprio instalador com o parâmetro '/extract'. " +
                "Faça isso APENAS se o arquivo for de uma fonte confiável.\n\n" +
                "Deseja prosseguir com a execução direta?",
                "Aviso de Segurança — Execução Direta",
                MessageBoxButtons.YesNo,
                MessageBoxIcon.Warning,
                MessageBoxDefaultButton.Button2);

            if (confirmNative != DialogResult.Yes) return;
        }

        using var fbd = new FolderBrowserDialog
        {
            Description = "Selecione a pasta de destino para extrair o pacote interno"
        };
        if (fbd.ShowDialog() != DialogResult.OK) return;

        string targetDir = Path.Combine(fbd.SelectedPath, Path.GetFileNameWithoutExtension(_currentResult.FileName) + "_Extracted");
        Directory.CreateDirectory(targetDir);

        UseWaitCursor = true;
        try
        {
            if (sevenZipPath != null)
            {
                var psi = new ProcessStartInfo
                {
                    FileName = sevenZipPath,
                    Arguments = $"x \"{_currentResult.FilePath}\" -o\"{targetDir}\" -y",
                    UseShellExecute = false,
                    CreateNoWindow = true
                };
                using var proc = Process.Start(psi);
                proc?.WaitForExit(60000);
            }
            else
            {
                var psi = new ProcessStartInfo
                {
                    FileName = _currentResult.FilePath,
                    Arguments = $"/extract:\"{targetDir}\"",
                    UseShellExecute = true
                };
                using var proc = Process.Start(psi);
                proc?.WaitForExit(60000);
            }

            var extractedMsi = Directory.GetFiles(targetDir, "*.msi", SearchOption.AllDirectories).FirstOrDefault();
            if (extractedMsi != null)
            {
                var answer = MessageBox.Show(
                    $"MSI extraído com sucesso:\n{extractedMsi}\n\nDeseja analisar este MSI agora?",
                    "Extração Concluída",
                    MessageBoxButtons.YesNo,
                    MessageBoxIcon.Information);

                if (answer == DialogResult.Yes)
                    AnalyzeFile(extractedMsi);
            }
            else
            {
                MessageBox.Show(
                    $"Extração executada na pasta:\n{targetDir}\n\nAbra a pasta para verificar os arquivos extraídos.",
                    "Extração Finalizada",
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Information);
                Process.Start("explorer.exe", targetDir);
            }
        }
        catch (Exception ex)
        {
            MessageBox.Show($"Não foi possível extrair automaticamente: {ex.Message}", "Aviso", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
        finally
        {
            UseWaitCursor = false;
        }
    }

    private void ExportReport()
    {
        if (_currentResult == null) return;

        using var sfd = new SaveFileDialog
        {
            Filter = "Relatório de Texto (*.txt)|*.txt|Dados Estruturados (*.json)|*.json",
            FileName = $"{Path.GetFileNameWithoutExtension(_currentResult.FileName)}_Report.txt",
            Title = "Exportar Relatório de Análise"
        };

        if (sfd.ShowDialog() != DialogResult.OK) return;

        if (Path.GetExtension(sfd.FileName).Equals(".json", StringComparison.OrdinalIgnoreCase))
        {
            var options = new JsonSerializerOptions { WriteIndented = true };
            File.WriteAllText(sfd.FileName, JsonSerializer.Serialize(_currentResult, options), Encoding.UTF8);
        }
        else
        {
            var sb = new StringBuilder();
            sb.AppendLine("============================================================");
            sb.AppendLine("RELATÓRIO DE ANÁLISE DE INSTALADOR — INSTALLER INSPECTOR");
            sb.AppendLine("============================================================");
            sb.AppendLine($"Arquivo:        {_currentResult.FileName}");
            sb.AppendLine($"Tamanho:        {_currentResult.FileSizeBytes / (1024.0 * 1024.0):F2} MB");
            sb.AppendLine($"SHA-256:        {_currentResult.Sha256Hash}");
            sb.AppendLine($"Empacotador:    {_currentResult.InstallerType}");
            sb.AppendLine($"Confiança:      {_currentResult.Confidence}");
            sb.AppendLine($"Produto:        {_currentResult.ProductName} ({_currentResult.ProductVersion})");
            sb.AppendLine($"Fabricante:     {_currentResult.Manufacturer}");
            sb.AppendLine();
            sb.AppendLine($"Instalação:     {_currentResult.RecommendedInstallCommand}");
            sb.AppendLine($"Desinstalação:  {_currentResult.RecommendedUninstallCommand}");
            sb.AppendLine("------------------------------------------------------------");
            sb.AppendLine("PROPRIEDADES / PARÂMETROS EXTRAÍDOS:");
            sb.AppendLine("------------------------------------------------------------");

            foreach (var p in _currentResult.Properties)
                sb.AppendLine($"[{p.Source}] {p.Name} = {p.Value}");

            File.WriteAllText(sfd.FileName, sb.ToString(), Encoding.UTF8);
        }

        MessageBox.Show("Relatório exportado com sucesso!", "Exportação", MessageBoxButtons.OK, MessageBoxIcon.Information);
    }

    private void FilterGrid()
    {
        string term = txtSearch.Text.Trim();
        gridProperties.Rows.Clear();

        var filtered = string.IsNullOrEmpty(term)
            ? currentProperties
            : currentProperties.Where(p =>
                p.Name.Contains(term, StringComparison.OrdinalIgnoreCase) ||
                p.Value.Contains(term, StringComparison.OrdinalIgnoreCase));

        foreach (var item in filtered)
        {
            int rowIndex = gridProperties.Rows.Add(item.Name, item.Value, item.Source);
            gridProperties.Rows[rowIndex].Tag = item;
        }
    }

    private void GridProperties_CellDoubleClick(object? sender, DataGridViewCellEventArgs e)
    {
        if (e.RowIndex < 0) return;

        if (gridProperties.Rows[e.RowIndex].Tag is PropertyItem item)
        {
            ShowDetailsPopup(item);
        }
    }

    private void ShowDetailsPopup(PropertyItem item)
    {
        string content = !string.IsNullOrWhiteSpace(item.FullDetails) ? item.FullDetails : item.Value;

        using var popup = new Form
        {
            Text = $"Detalhes completos — {item.Name}",
            Size = new Size(640, 380),
            MinimumSize = new Size(450, 260),
            StartPosition = FormStartPosition.CenterParent,
            FormBorderStyle = FormBorderStyle.SizableToolWindow,
            Font = new Font("Segoe UI", 9.5F)
        };

        var layout = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            Padding = new Padding(12),
            RowCount = 3,
            ColumnCount = 1
        };
        layout.RowStyles.Add(new RowStyle(SizeType.Absolute, 28));
        layout.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        layout.RowStyles.Add(new RowStyle(SizeType.Absolute, 38));

        var lblHeader = new Label
        {
            Text = $"Parâmetro: {item.Name}   |   Origem: {item.Source}",
            Dock = DockStyle.Fill,
            Font = new Font("Segoe UI Semibold", 9.5F),
            ForeColor = Color.FromArgb(30, 64, 175)
        };

        var txtDetails = new TextBox
        {
            Dock = DockStyle.Fill,
            Multiline = true,
            ReadOnly = true,
            ScrollBars = ScrollBars.Vertical,
            BackColor = Color.White,
            Font = new Font("Consolas", 10F),
            Text = content
        };

        var btnPanel = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill,
            FlowDirection = FlowDirection.RightToLeft,
            Padding = new Padding(0, 4, 0, 0)
        };

        var btnClose = new Button { Text = "Fechar", Width = 90, Height = 28 };
        btnClose.Click += (_, _) => popup.Close();

        var btnCopy = new Button { Text = "Copiar Texto", Width = 110, Height = 28 };
        btnCopy.Click += (_, _) =>
        {
            Clipboard.SetText(content);
            btnCopy.Text = "Copiado!";
        };

        btnPanel.Controls.Add(btnClose);
        btnPanel.Controls.Add(btnCopy);

        layout.Controls.Add(lblHeader, 0, 0);
        layout.Controls.Add(txtDetails, 0, 1);
        layout.Controls.Add(btnPanel, 0, 2);

        popup.Controls.Add(layout);
        popup.ShowDialog(this);
    }

    private static void CopyText(string text)
    {
        if (!string.IsNullOrWhiteSpace(text))
            Clipboard.SetText(text);
    }
}
