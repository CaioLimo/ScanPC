#Requires -Version 5.1
<#
.SYNOPSIS
    ScanPC - varredura de segurança SOMENTE LEITURA para Windows 10/11.

.DESCRIPTION
    Procura sinais de programas maliciosos escondidos no PC:
      - processos ocultos do Gerenciador de Tarefas (comparação cruzada por força bruta de PIDs)
      - processos disfarçados de processos do Windows, rodando de arquivo apagado ou de pasta temporária
      - conexões de rede de programas suspeitos (+ monitoramento opcional por N minutos)
      - persistência: Registro (Run), pasta Inicializar, Winlogon, IFEO, AppInit, LSA,
        tarefas agendadas (inclusive ocultas), serviços, DLLs de svchost, drivers, WMI
      - Microsoft Defender desligado, exclusões adicionadas, ameaças já detectadas
      - executáveis recentes/sem assinatura em pastas de usuário, arquivos com extensão dupla
      - ferramentas de acesso remoto, arquivo hosts, proxy, contas ocultas, logins remotos (RDP)

    NÃO apaga, move nem altera nada. Gera um relatório HTML e um CSV.

.PARAMETER OutputDir
    Pasta do relatório. Padrão: Área de Trabalho.
.PARAMETER RecentDays
    Janela (dias) para arquivos e eventos "recentes". Padrão: 30.
.PARAMETER WatchMinutes
    Monitora as conexões de rede por N minutos (pega programas que enviam dados de tempos em tempos).
.PARAMETER DefenderFullScan
    Roda também a verificação COMPLETA do Microsoft Defender (lê todos os arquivos do disco; pode levar horas).
.PARAMETER SkipFiles
    Pula a varredura de arquivos nas pastas de usuário.

.EXAMPLE
    .\ScanPC.ps1
.EXAMPLE
    .\ScanPC.ps1 -WatchMinutes 15 -DefenderFullScan
#>
[CmdletBinding()]
param(
    [string]$OutputDir = [Environment]::GetFolderPath('Desktop'),
    [ValidateRange(1, 365)][int]$RecentDays = 30,
    [ValidateRange(0, 240)][int]$WatchMinutes = 0,
    [switch]$DefenderFullScan,
    [switch]$SkipFiles
)

Set-StrictMode -Off
$ErrorActionPreference = 'Continue'

# =====================================================================================
#  Ambiente
# =====================================================================================
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
    Write-Error 'O ScanPC roda apenas no Windows.'; exit 1
}
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    Write-Error 'Use o Windows PowerShell de 64 bits (não a versão "(x86)").'; exit 1
}

$StartTime = Get-Date
$Since     = $StartTime.AddDays(-$RecentDays)
$IsAdmin   = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
                [Security.Principal.WindowsBuiltInRole]::Administrator)
$Sys32     = Join-Path $env:SystemRoot 'System32'
$Wow64     = Join-Path $env:SystemRoot 'SysWOW64'

$TotalSteps = 13 + [int]($WatchMinutes -gt 0) - [int][bool]$SkipFiles
$script:StepNo = 0

if (-not $IsAdmin) {
    Write-Warning 'Rodando SEM administrador: várias verificações ficarão incompletas. Use ScanPC.bat (botão direito > Executar como administrador).'
}

if (-not ('ScanPCNative' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;

public static class ScanPCNative {
    const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
    const uint STILL_ACTIVE = 259;

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool GetExitCodeProcess(IntPtr h, out uint code);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern bool QueryFullProcessImageNameW(IntPtr h, int flags, StringBuilder name, ref int size);

    // 0 = nao existe, 1 = vivo, 2 = existe (acesso negado)
    public static int Probe(int pid) {
        IntPtr h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (h == IntPtr.Zero) return Marshal.GetLastWin32Error() == 5 ? 2 : 0;
        try {
            uint code;
            if (GetExitCodeProcess(h, out code) && code != STILL_ACTIVE) return 0;
            return 1;
        } finally { CloseHandle(h); }
    }

    public static int[] LivePids(int maxPid) {
        var list = new List<int>();
        for (int pid = 4; pid <= maxPid; pid += 4) if (Probe(pid) != 0) list.Add(pid);
        return list.ToArray();
    }

    public static string ImagePath(int pid) {
        IntPtr h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (h == IntPtr.Zero) return null;
        try {
            var sb = new StringBuilder(1024);
            int size = sb.Capacity;
            return QueryFullProcessImageNameW(h, 0, sb, ref size) ? sb.ToString() : null;
        } finally { CloseHandle(h); }
    }
}
'@
}

# Perfis de usuário (SID -> nome, pastas)
$SidNames    = @{}
$ProfileDirs = New-Object System.Collections.Generic.List[string]
foreach ($k in @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList' -ErrorAction SilentlyContinue)) {
    if ($k.PSChildName -notmatch '^S-1-5-21-') { continue }
    $pp = [Environment]::ExpandEnvironmentVariables([string]$k.GetValue('ProfileImagePath'))
    if (-not $pp) { continue }
    $SidNames[$k.PSChildName] = Split-Path -Leaf $pp
    if (Test-Path -LiteralPath $pp) { $ProfileDirs.Add($pp) }
}
if ($ProfileDirs.Count -eq 0) { $ProfileDirs.Add($env:USERPROFILE) }

# Hives de usuários carregados (todos os usuários logados)
$UserHives = @(Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue |
    Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' } |
    ForEach-Object { 'Registry::HKEY_USERS\' + $_.PSChildName })
if ($UserHives.Count -eq 0) { $UserHives = @('HKCU:') }

# Pastas onde qualquer usuário/programa consegue gravar (malware adora)
$UserWritableRoots = @(
    @($env:TEMP, $env:TMP, $env:APPDATA, $env:LOCALAPPDATA, $env:ProgramData, $env:PUBLIC,
      (Join-Path $env:SystemRoot 'Temp'), (Join-Path $env:SystemDrive 'Users'),
      (Join-Path $env:SystemDrive '$Recycle.Bin'), (Join-Path $env:SystemDrive 'PerfLogs')) + $ProfileDirs |
    Where-Object { $_ } | ForEach-Object { $_.TrimEnd('\') + '\' } | Select-Object -Unique
)
$StoreRoots = @((Join-Path $env:ProgramFiles 'WindowsApps') + '\', (Join-Path $env:SystemRoot 'SystemApps') + '\')

$SevNames = @('Alta', 'Media', 'Baixa', 'Info')
$SevOrder = @{ Alta = 0; Media = 1; Baixa = 2; Info = 3 }

$ScriptExtRx = '(?i)\.(ps1|psm1|vbs|vbe|js|jse|wsf|wsh|hta|bat|cmd)$'
$StrongSuspiciousCmd = '(?i)(-e(nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{20,}|frombase64string|downloadstring|downloadfile|net\.webclient|\biex\b|invoke-expression|certutil(\.exe)?\s.*-urlcache|bitsadmin(\.exe)?\s.*/transfer|mshta(\.exe)?\s+["'']?(https?|vbscript|javascript):|regsvr32(\.exe)?\s.*/i:\s*https?)'
$WeakSuspiciousCmd   = '(?i)(-w(indowstyle)?\s+h(idden)?\b|invoke-webrequest|\biwr\s|start-bitstransfer|https?://\d{1,3}(\.\d{1,3}){3})'
$LolBins = @('rundll32.exe', 'regsvr32.exe', 'wscript.exe', 'cscript.exe', 'mshta.exe', 'powershell.exe',
             'pwsh.exe', 'cmd.exe', 'conhost.exe', 'msiexec.exe', 'forfiles.exe')

# =====================================================================================
#  Funções auxiliares
# =====================================================================================
$script:Findings = New-Object System.Collections.Generic.List[object]

function Add-Finding {
    param(
        [ValidateSet('Alta', 'Media', 'Baixa', 'Info')][string]$Severity,
        [string]$Category, [string]$Item, [string]$Detail, [string]$Path = ''
    )
    $script:Findings.Add([pscustomobject]@{
        Severidade = $Severity; Categoria = $Category; Item = $Item
        Detalhe = $Detail; Caminho = $Path; SHA256 = ''
    })
}

function Write-Step([string]$Text) {
    $script:StepNo++
    Write-Host ('[{0}/{1}] {2}' -f $script:StepNo, $TotalSteps, $Text) -ForegroundColor Cyan
}

function Test-UnderRoot([string]$Path, [string[]]$Roots) {
    if (-not $Path) { return $false }
    foreach ($r in $Roots) { if ($Path.StartsWith($r, [StringComparison]::OrdinalIgnoreCase)) { return $true } }
    return $false
}

function Test-UserWritable([string]$Path) { Test-UnderRoot $Path $UserWritableRoots }

$script:SigCache = @{}
function Get-SigInfo([string]$Path) {
    $key = $Path.ToLowerInvariant()
    if ($script:SigCache.ContainsKey($key)) { return $script:SigCache[$key] }
    $info = [pscustomobject]@{ Exists = $false; Status = 'Missing'; Signer = ''; IsMicrosoft = $false }
    if (Test-Path -LiteralPath $Path -PathType Leaf) {
        $info.Exists = $true
        try {
            $s = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
            $info.Status = [string]$s.Status
            if ($s.SignerCertificate) {
                $info.Signer = $s.SignerCertificate.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
                $info.IsMicrosoft = ($info.Signer -match 'Microsoft')
            }
        } catch { $info.Status = 'ErroAoLer' }
    }
    $script:SigCache[$key] = $info
    return $info
}

# Avalia um executável (e opcionalmente a linha de comando que o inicia).
# Level: 0=Alta 1=Media 2=Baixa 3=Info
function Test-Executable {
    param([string]$Path, [string]$CommandLine = '')
    $lvl = 3
    $reasons = New-Object System.Collections.Generic.List[string]
    $exists = $false; $isMs = $false; $trusted = $false; $signer = ''

    if ($CommandLine) {
        if ($CommandLine -match $StrongSuspiciousCmd) {
            $lvl = 0; $reasons.Add('linha de comando com padrão típico de malware (download/código ofuscado)')
        } elseif ($CommandLine -match $WeakSuspiciousCmd) {
            $lvl = [Math]::Min($lvl, 1); $reasons.Add('linha de comando roda escondida ou acessa a internet')
        }
    }

    if ($Path) {
        if (Test-UnderRoot $Path $StoreRoots) {
            $exists = $true; $trusted = $true; $isMs = ($Path -match '\\Microsoft\.')
        } else {
            $sig = Get-SigInfo $Path
            $exists = $sig.Exists; $trusted = ($sig.Status -eq 'Valid')
            $isMs = ($sig.IsMicrosoft -and $trusted); $signer = $sig.Signer
            $uw = Test-UserWritable $Path
            if (-not $sig.Exists) {
                $lvl = [Math]::Min($lvl, 2); $reasons.Add('arquivo não encontrado')
            } elseif ($Path -match $ScriptExtRx) {
                if ($uw) { $lvl = [Math]::Min($lvl, 1); $reasons.Add('script em pasta de usuário/temporária') }
            } elseif ($sig.Status -eq 'HashMismatch') {
                $lvl = 0; $reasons.Add('assinatura digital ADULTERADA (arquivo modificado depois de assinado)')
            } elseif (-not $trusted) {
                if ($uw) { $lvl = 0; $reasons.Add("sem assinatura digital válida ($($sig.Status)) e em pasta de usuário/temporária") }
                else     { $lvl = [Math]::Min($lvl, 1); $reasons.Add("sem assinatura digital válida ($($sig.Status))") }
            } elseif ($uw) {
                $reasons.Add("assinado por '$($sig.Signer)'; fica em pasta de usuário")
            } else {
                $reasons.Add("assinado por '$($sig.Signer)'")
            }
        }
    }
    [pscustomobject]@{
        Level = $lvl; Reasons = ($reasons -join '; '); Exists = $exists
        Trusted = $trusted; IsMicrosoft = $isMs; Signer = $signer; Exe = $Path
    }
}

# Extrai o executável de uma linha de comando
function Get-ExePath([string]$Command) {
    if ([string]::IsNullOrWhiteSpace($Command)) { return $null }
    $c = [Environment]::ExpandEnvironmentVariables($Command.Trim())
    if ($c -match '^"([^"]+)"') { $p = $Matches[1] }
    elseif ($c -match '^(.+?\.(exe|com|scr|pif|bat|cmd|ps1|vbs|vbe|js|jse|wsf|hta|dll|cpl|sys|msc))(?=$|[\s,"])') { $p = $Matches[1] }
    else { $p = ($c -split '\s+')[0] }
    $p = $p.Trim()
    if ($p.StartsWith('\??\')) { $p = $p.Substring(4) }
    if ($p -match '^(?i)\\SystemRoot\\') { $p = $env:SystemRoot + $p.Substring(11) }
    elseif ($p -match '^(?i)system32\\') { $p = $env:SystemRoot.TrimEnd('\') + '\' + $p }
    if (-not $p) { return $null }
    if (-not [IO.Path]::IsPathRooted($p)) {
        $found = Get-Command -Name $p -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if (-not $found -and $p -notmatch '\.\w{2,4}$') {
            $found = Get-Command -Name "$p.exe" -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        }
        if ($found) { $p = $found.Path }
    }
    return $p
}

# Para rundll32/regsvr32/wscript/powershell etc: acha o arquivo que eles executam
function Get-InnerTarget([string]$Command, [string]$HostPath) {
    if (-not $HostPath) { return $null }
    $leaf = ($HostPath -split '[\\/]')[-1].ToLowerInvariant()
    if ($LolBins -notcontains $leaf) { return $null }
    $c = [Environment]::ExpandEnvironmentVariables($Command)
    $rx = '(?i)[a-z]:\\[^"<>|*?\r\n]+?\.(dll|ocx|cpl|vbs|vbe|js|jse|wsf|hta|ps1|bat|cmd|exe|scr)(?=$|[\s,"''])'
    foreach ($m in [regex]::Matches($c, $rx)) {
        if (($m.Value -split '\\')[-1] -ieq $leaf) { continue }
        return $m.Value
    }
    return $null
}

function Merge-Risk($Main, $Other, [string]$Label) {
    if (-not $Other) { return $Main }
    if ($Other.Reasons) { $Main.Reasons = (@($Main.Reasons, "$Label -> $($Other.Reasons)") | Where-Object { $_ }) -join '; ' }
    if ($Other.Level -lt $Main.Level) { $Main.Level = $Other.Level }
    if (-not $Other.IsMicrosoft) { $Main.IsMicrosoft = $false }
    return $Main
}

function Get-CommandRisk([string]$Command) {
    $exe = Get-ExePath $Command
    $r = Test-Executable -Path $exe -CommandLine $Command
    $inner = Get-InnerTarget -Command $Command -HostPath $exe
    if ($inner) { $r = Merge-Risk $r (Test-Executable -Path $inner) "alvo $inner" }
    return $r
}

function Add-RiskFinding {
    param($Risk, [string]$Category, [string]$Item, [string]$Command, [string]$Extra = '',
          [int]$MinLevel = 3, [switch]$SkipInfoIfMicrosoft)
    $lvl = [Math]::Min($Risk.Level, $MinLevel)
    if ($lvl -eq 3 -and $SkipInfoIfMicrosoft -and $Risk.IsMicrosoft) { return }
    $detail = (@($Command, $Risk.Reasons, $Extra) | Where-Object { $_ }) -join ' | '
    Add-Finding -Severity $SevNames[$lvl] -Category $Category -Item $Item -Detail $detail -Path ([string]$Risk.Exe)
}

function Add-CommandFinding {
    param([string]$Category, [string]$Item, [string]$Command, [string]$Extra = '',
          [int]$MinLevel = 3, [switch]$SkipInfoIfMicrosoft)
    $r = Get-CommandRisk $Command
    Add-RiskFinding -Risk $r -Category $Category -Item $Item -Command $Command -Extra $Extra `
                    -MinLevel $MinLevel -SkipInfoIfMicrosoft:$SkipInfoIfMicrosoft
}

function Get-FriendlyKey([string]$k) {
    if ($k -match '^Registry::HKEY_USERS\\([^\\]+)(.*)$') {
        $sid = $Matches[1]; $rest = $Matches[2]
        $who = if ($SidNames.ContainsKey($sid)) { $SidNames[$sid] } else { $sid }
        return "HKU\$who$rest"
    }
    return ($k -replace '^HKLM:\\?', 'HKLM\' -replace '^HKCU:\\?', 'HKCU\')
}

function Get-Levenshtein([string]$a, [string]$b) {
    $n = $a.Length; $m = $b.Length
    $prev = New-Object 'int[]' ($m + 1)
    $cur  = New-Object 'int[]' ($m + 1)
    for ($j = 0; $j -le $m; $j++) { $prev[$j] = $j }
    for ($i = 1; $i -le $n; $i++) {
        $cur[0] = $i
        for ($j = 1; $j -le $m; $j++) {
            $cost = 1
            if ($a[$i - 1] -ceq $b[$j - 1]) { $cost = 0 }
            $best = $prev[$j] + 1
            $ins  = $cur[$j - 1] + 1
            $sub  = $prev[$j - 1] + $cost
            if ($ins -lt $best) { $best = $ins }
            if ($sub -lt $best) { $best = $sub }
            $cur[$j] = $best
        }
        $tmp = $prev; $prev = $cur; $cur = $tmp
    }
    return $prev[$m]
}

function Test-IsExternal([string]$Ip) {
    if (-not $Ip) { return $false }
    if ($Ip -in @('0.0.0.0', '::', '::1')) { return $false }
    if ($Ip.StartsWith('127.') -or $Ip.StartsWith('::ffff:127.')) { return $false }
    return $true
}

function Get-ProcInfo([int]$ProcId) {
    $p = $procById[$ProcId]
    $path = $null; $name = $null; $cmd = ''
    if ($p) { $path = $p.ExecutablePath; $name = $p.Name; $cmd = [string]$p.CommandLine }
    if (-not $path) { $path = [ScanPCNative]::ImagePath($ProcId) }
    if (-not $name) {
        $name = if ($path) { [IO.Path]::GetFileName($path) } elseif ($ProcId -eq 4) { 'System' } else { '?' }
    }
    [pscustomobject]@{ Path = $path; Name = $name; Leaf = ([string]$name).ToLowerInvariant(); CommandLine = $cmd }
}

function Get-EventsSafe([hashtable]$Filter, [int]$Max = 100) {
    try { return @(Get-WinEvent -FilterHashtable $Filter -MaxEvents $Max -ErrorAction Stop) } catch { return @() }
}

function Get-FilesSafe([string]$Root, $ExtSet, $SkipDirs) {
    $out = New-Object System.Collections.Generic.List[IO.FileInfo]
    if (-not $Root -or -not (Test-Path -LiteralPath $Root -PathType Container)) { return , $out }
    $stack = New-Object System.Collections.Generic.Stack[IO.DirectoryInfo]
    $stack.Push([IO.DirectoryInfo]$Root)
    while ($stack.Count -gt 0) {
        $d = $stack.Pop()
        try {
            foreach ($f in $d.EnumerateFiles()) {
                if ($f.Attributes -band [IO.FileAttributes]::ReparsePoint) { continue }
                if ($ExtSet.Contains($f.Extension)) { $out.Add($f) }
            }
        } catch {}
        try {
            foreach ($sd in $d.EnumerateDirectories()) {
                if ($sd.Attributes -band [IO.FileAttributes]::ReparsePoint) { continue }
                if ($SkipDirs.Contains($sd.Name)) { continue }
                $stack.Push($sd)
            }
        } catch {}
    }
    return , $out
}

# =====================================================================================
#  1. Processos ocultos
# =====================================================================================
Write-Step 'Procurando processos ocultos (comparação cruzada)'
$cimProcs = @(Get-CimInstance -ClassName Win32_Process -ErrorAction SilentlyContinue)
$procById = @{}
foreach ($p in $cimProcs) { $procById[[int]$p.ProcessId] = $p }

$listed = @{}
foreach ($p in $cimProcs) { $listed[[int]$p.ProcessId] = $true }
foreach ($p in @(Get-Process -ErrorAction SilentlyContinue)) { $listed[[int]$p.Id] = $true }
$maxListed = [int](($listed.Keys | Measure-Object -Maximum).Maximum)
$limit = [int][Math]::Min(4194304, [Math]::Max(131072, $maxListed * 2))

$brute = [ScanPCNative]::LivePids($limit)
foreach ($p in @(Get-Process -ErrorAction SilentlyContinue)) { $listed[[int]$p.Id] = $true }
$candidates = @($brute | Where-Object { -not $listed.ContainsKey([int]$_) })
if ($candidates.Count) { Start-Sleep -Milliseconds 800 }
$current = @{}
foreach ($p in @(Get-Process -ErrorAction SilentlyContinue)) { $current[[int]$p.Id] = $true }
foreach ($p in @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue)) { $current[[int]$p.ProcessId] = $true }

$hiddenFound = 0
foreach ($procId in $candidates) {
    if ($current.ContainsKey([int]$procId)) { continue }
    if ([ScanPCNative]::Probe($procId) -eq 0) { continue }
    $img = [ScanPCNative]::ImagePath($procId)
    $hiddenFound++
    $extra = ''
    if ($img) { $extra = (Test-Executable -Path $img).Reasons }
    Add-Finding Alta 'Processos ocultos' ("Processo oculto PID $procId") (
        "Existe no sistema, mas NÃO aparece na lista de processos do Windows (nem no Gerenciador de Tarefas). " +
        "Sinal forte de rootkit. $extra") ([string]$img)
}
if ($hiddenFound -eq 0) {
    Add-Finding Info 'Processos ocultos' 'Comparação cruzada de PIDs' ("Nenhum processo oculto encontrado ({0} PIDs testados)." -f [int]($limit / 4))
}

# =====================================================================================
#  2. Processos em execução
# =====================================================================================
Write-Step 'Analisando processos em execução'
$SystemProcs = @{
    'smss.exe' = @($Sys32); 'csrss.exe' = @($Sys32); 'wininit.exe' = @($Sys32); 'winlogon.exe' = @($Sys32)
    'services.exe' = @($Sys32); 'lsass.exe' = @($Sys32); 'lsaiso.exe' = @($Sys32); 'svchost.exe' = @($Sys32, $Wow64)
    'taskhostw.exe' = @($Sys32); 'sihost.exe' = @($Sys32); 'dwm.exe' = @($Sys32); 'spoolsv.exe' = @($Sys32)
    'conhost.exe' = @($Sys32); 'dllhost.exe' = @($Sys32, $Wow64); 'rundll32.exe' = @($Sys32, $Wow64)
    'ctfmon.exe' = @($Sys32, $Wow64); 'fontdrvhost.exe' = @($Sys32); 'runtimebroker.exe' = @($Sys32)
    'searchindexer.exe' = @($Sys32); 'wmiprvse.exe' = @("$Sys32\wbem", "$Wow64\wbem")
    'explorer.exe' = @($env:SystemRoot, $Wow64); 'taskmgr.exe' = @($Sys32, $Wow64)
}

$byPath = @($cimProcs | Where-Object { $_.ExecutablePath } | Group-Object -Property { $_.ExecutablePath.ToLowerInvariant() })
foreach ($g in $byPath) {
    $first = $g.Group[0]
    $path  = $first.ExecutablePath
    $leaf  = [IO.Path]::GetFileName($path).ToLowerInvariant()
    $pids  = ($g.Group | ForEach-Object { $_.ProcessId }) -join ', '
    $cmds  = @($g.Group | ForEach-Object { $_.CommandLine } | Where-Object { $_ } | Select-Object -Unique)
    $r = Test-Executable -Path $path -CommandLine ($cmds -join ' || ')
    $lvl = $r.Level
    $reasons = New-Object System.Collections.Generic.List[string]
    if ($r.Reasons) { $reasons.Add($r.Reasons) }

    if (-not $r.Exists) {
        $lvl = 0; $reasons.Clear()
        $reasons.Add('o arquivo do processo NÃO existe mais no disco (apagado depois de iniciar, técnica comum de malware)')
    }
    if ($SystemProcs.ContainsKey($leaf)) {
        $dir = Split-Path -Path $path -Parent
        $ok = $false
        foreach ($d in $SystemProcs[$leaf]) { if ($dir -ieq $d) { $ok = $true } }
        if (-not $ok) {
            $lvl = 0; $reasons.Add("nome de processo do Windows rodando da pasta errada (esperado: $($SystemProcs[$leaf] -join ' ou '))")
        }
    } elseif (-not $r.IsMicrosoft) {
        $base = [IO.Path]::GetFileNameWithoutExtension($leaf)
        foreach ($sp in $SystemProcs.Keys) {
            $sb = [IO.Path]::GetFileNameWithoutExtension($sp)
            if ($base.Length -lt 5 -or $sb.Length -lt 5) { continue }
            $maxD = if ($sb.Length -ge 7) { 2 } else { 1 }
            $dist = Get-Levenshtein $base $sb
            if ($dist -gt 0 -and $dist -le $maxD) {
                $lvl = 0; $reasons.Add("nome quase igual ao do processo do Windows '$sp' (possível disfarce)"); break
            }
        }
    }
    if ($lvl -eq 3 -and $r.IsMicrosoft) { continue }
    $cmdShow = if ($cmds.Count) { [string]$cmds[0] } else { '' }
    if ($cmdShow.Length -gt 400) { $cmdShow = $cmdShow.Substring(0, 400) + '...' }
    Add-Finding $SevNames[$lvl] 'Processos' ('{0} (PID {1})' -f $first.Name, $pids) ((@($reasons) + $cmdShow | Where-Object { $_ }) -join ' | ') $path
}

# Processos do sistema com pai errado / duplicados
$ExpectedParent = @{ 'lsass.exe' = 'wininit.exe'; 'services.exe' = 'wininit.exe'; 'lsaiso.exe' = 'wininit.exe'; 'svchost.exe' = 'services.exe' }
foreach ($p in $cimProcs) {
    $n = ([string]$p.Name).ToLowerInvariant()
    if (-not $ExpectedParent.ContainsKey($n)) { continue }
    $parent = $procById[[int]$p.ParentProcessId]
    if (-not $parent) { continue }
    if ($parent.CreationDate -and $p.CreationDate -and $parent.CreationDate -gt $p.CreationDate) { continue } # PID reutilizado
    if (([string]$parent.Name).ToLowerInvariant() -ne $ExpectedParent[$n]) {
        Add-Finding Alta 'Processos' ('{0} (PID {1}) com processo-pai inesperado' -f $p.Name, $p.ProcessId) (
            'pai: {0} (PID {1}); esperado: {2}. Processo do sistema iniciado por outro programa indica disfarce.' -f
            $parent.Name, $parent.ProcessId, $ExpectedParent[$n]) ([string]$p.ExecutablePath)
    }
}
$lsassCount = @($cimProcs | Where-Object { $_.Name -ieq 'lsass.exe' }).Count
if ($lsassCount -gt 1) {
    Add-Finding Alta 'Processos' "lsass.exe duplicado ($lsassCount instâncias)" 'Só deve existir um lsass.exe. Cópias extras costumam ser malware roubando senhas.'
}

# =====================================================================================
#  3. Rede
# =====================================================================================
Write-Step 'Analisando conexões de rede'
$NetHosts = @('powershell.exe', 'pwsh.exe', 'wscript.exe', 'cscript.exe', 'mshta.exe', 'rundll32.exe', 'regsvr32.exe',
              'certutil.exe', 'bitsadmin.exe', 'msbuild.exe', 'installutil.exe', 'cmd.exe', 'regasm.exe', 'regsvcs.exe')
$tcp = @(Get-NetTCPConnection -ErrorAction SilentlyContinue)
if (-not $tcp.Count) { Add-Finding Baixa 'Rede' 'Conexões TCP' 'Não foi possível listar as conexões de rede.' }

$est = @($tcp | Where-Object { $_.State -eq 'Established' -and (Test-IsExternal $_.RemoteAddress) })
foreach ($g in @($est | Group-Object -Property OwningProcess)) {
    $procId = [int]$g.Name
    $info = Get-ProcInfo $procId
    $remotes = @($g.Group | ForEach-Object { '{0}:{1}' -f $_.RemoteAddress, $_.RemotePort } | Select-Object -Unique)
    $remShow = ($remotes | Select-Object -First 15) -join ', '
    if ($remotes.Count -gt 15) { $remShow += " (+$($remotes.Count - 15))" }
    if (-not $info.Path) { Add-Finding Info 'Rede' ('{0} (PID {1})' -f $info.Name, $procId) "conectado a: $remShow"; continue }
    $r = Test-Executable -Path $info.Path -CommandLine $info.CommandLine
    $lvl = $r.Level
    $why = @(); if ($r.Reasons) { $why += $r.Reasons }
    if ($NetHosts -contains $info.Leaf) {
        $lvl = [Math]::Min($lvl, 1); $why += 'ferramenta/interpretador do Windows conectado à rede (usado por malware para baixar ou enviar dados)'
    }
    if ($lvl -eq 3 -and $r.IsMicrosoft) { continue }
    Add-Finding $SevNames[$lvl] 'Rede' ('{0} (PID {1}) conectado a {2} endereço(s)' -f $info.Name, $procId, $remotes.Count) (
        (@($why) + "conexões: $remShow") -join ' | ') $info.Path
}

$lis = @($tcp | Where-Object { $_.State -eq 'Listen' -and $_.LocalAddress -notin @('127.0.0.1', '::1') })
foreach ($g in @($lis | Group-Object -Property OwningProcess)) {
    $procId = [int]$g.Name
    $info = Get-ProcInfo $procId
    if (-not $info.Path) { continue }
    $r = Test-Executable -Path $info.Path -CommandLine $info.CommandLine
    if ($r.Level -eq 3) { continue }
    $ports = ($g.Group | ForEach-Object { $_.LocalPort } | Sort-Object -Unique) -join ', '
    Add-Finding $SevNames[$r.Level] 'Rede' ('{0} (PID {1}) aceitando conexões nas portas {2}' -f $info.Name, $procId, $ports) $r.Reasons $info.Path
}

# =====================================================================================
#  4. Inicialização automática
# =====================================================================================
Write-Step 'Programas que iniciam com o Windows'
$RunSubKeys = @(
    'Software\Microsoft\Windows\CurrentVersion\Run', 'Software\Microsoft\Windows\CurrentVersion\RunOnce',
    'Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run',
    'Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run', 'Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce'
)
foreach ($root in @('HKLM:') + $UserHives) {
    foreach ($sk in $RunSubKeys) {
        $kp = "$root\$sk"
        $key = Get-Item -LiteralPath $kp -ErrorAction SilentlyContinue
        if (-not $key) { continue }
        foreach ($vn in $key.GetValueNames()) {
            if ([string]::IsNullOrEmpty($vn)) { continue }
            $val = [string]$key.GetValue($vn)
            if (-not $val) { continue }
            Add-CommandFinding -Category 'Inicialização automática' -Item ('{0} -> {1}' -f (Get-FriendlyKey $kp), $vn) -Command $val
        }
    }
    # Load/Run legados em ...\Windows NT\CurrentVersion\Windows
    if ($root -ne 'HKLM:') {
        $wk = Get-Item -LiteralPath "$root\Software\Microsoft\Windows NT\CurrentVersion\Windows" -ErrorAction SilentlyContinue
        foreach ($vn in 'Load', 'Run') {
            $v = if ($wk) { [string]$wk.GetValue($vn) } else { '' }
            if ($v.Trim()) {
                Add-CommandFinding -Category 'Inicialização automática' -Item ('{0} -> {1}' -f (Get-FriendlyKey "$root\Software\Microsoft\Windows NT\CurrentVersion\Windows"), $vn) `
                    -Command $v -MinLevel 1 -Extra 'local de inicialização antigo, raramente usado por programas legítimos'
            }
        }
    }
}

# Pastas "Inicializar"
$startupDirs = New-Object System.Collections.Generic.List[string]
$startupDirs.Add([Environment]::GetFolderPath('CommonStartup'))
foreach ($pd in $ProfileDirs) { $startupDirs.Add((Join-Path $pd 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup')) }
$wsh = $null
try { $wsh = New-Object -ComObject WScript.Shell } catch {}
foreach ($dir in ($startupDirs | Select-Object -Unique)) {
    if (-not (Test-Path -LiteralPath $dir)) { continue }
    foreach ($f in @(Get-ChildItem -LiteralPath $dir -File -Force -ErrorAction SilentlyContinue)) {
        if ($f.Name -ieq 'desktop.ini') { continue }
        if ($f.Extension -ieq '.lnk') {
            $cmd = ''
            try { $lnk = $wsh.CreateShortcut($f.FullName); if ($lnk.TargetPath) { $cmd = ('"{0}" {1}' -f $lnk.TargetPath, $lnk.Arguments).Trim() } } catch {}
            if ($cmd) { Add-CommandFinding -Category 'Inicialização automática' -Item "Pasta Inicializar: $($f.Name)" -Command $cmd }
            else { Add-Finding Baixa 'Inicialização automática' "Pasta Inicializar: $($f.Name)" 'atalho sem destino legível' $f.FullName }
        } else {
            Add-CommandFinding -Category 'Inicialização automática' -Item "Pasta Inicializar: $($f.Name)" -Command ('"{0}"' -f $f.FullName) `
                -MinLevel 2 -Extra 'arquivo colocado direto na pasta Inicializar (programas normais usam atalho)'
        }
    }
}

# =====================================================================================
#  5. Ganchos do sistema (Winlogon, IFEO, AppInit, LSA, modo de teste)
# =====================================================================================
Write-Step 'Ganchos do sistema (Winlogon, IFEO, AppInit, LSA)'
$catHook = 'Ganchos do sistema'
$wl = Get-Item 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -ErrorAction SilentlyContinue
if ($wl) {
    $shell = ([string]$wl.GetValue('Shell')).Trim()
    if ($shell -and $shell -notmatch '^(?i)explorer\.exe,?$') {
        Add-Finding Alta $catHook 'Winlogon\Shell alterado' "Valor: '$shell' (esperado: explorer.exe). Programa roda a cada login." (Get-ExePath $shell)
    }
    $ui = ([string]$wl.GetValue('Userinit')).Trim().TrimEnd(',')
    $extraUi = @($ui -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ -and $_ -notmatch '(?i)(^|\\)userinit\.exe$' })
    if ($extraUi.Count) {
        Add-Finding Alta $catHook 'Winlogon\Userinit alterado' "Valor: '$ui'. Programas extras: $($extraUi -join ', ')" ([string]$extraUi[0])
    }
}
foreach ($h in $UserHives) {
    $uwl = Get-Item -LiteralPath "$h\Software\Microsoft\Windows NT\CurrentVersion\Winlogon" -ErrorAction SilentlyContinue
    if ($uwl -and $uwl.GetValue('Shell')) {
        Add-Finding Alta $catHook ('Shell por usuário: {0}' -f (Get-FriendlyKey $h)) "Valor: '$($uwl.GetValue('Shell'))'" (Get-ExePath ([string]$uwl.GetValue('Shell')))
    }
}

$AccessibilityExe = @('sethc.exe', 'utilman.exe', 'osk.exe', 'magnify.exe', 'narrator.exe', 'displayswitch.exe', 'atbroker.exe')
foreach ($ifeo in 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options',
                  'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options') {
    foreach ($k in @(Get-ChildItem -LiteralPath $ifeo -ErrorAction SilentlyContinue)) {
        $dbg = [string]$k.GetValue('Debugger')
        $exeName = $k.PSChildName.ToLowerInvariant()
        if ($dbg) {
            if ($AccessibilityExe -contains $exeName) {
                Add-Finding Alta $catHook "IFEO: $exeName sequestrado" "Debugger = '$dbg'. Permite abrir um programa na tela de login sem senha (backdoor clássico)." (Get-ExePath $dbg)
            } elseif ($exeName -eq 'taskmgr.exe') {
                Add-Finding Media $catHook 'IFEO: Gerenciador de Tarefas substituído' "Debugger = '$dbg'. Normal se VOCÊ instalou o Process Explorer; senão, um programa está substituindo o Gerenciador de Tarefas." (Get-ExePath $dbg)
            } else {
                Add-CommandFinding -Category $catHook -Item "IFEO Debugger: $exeName" -Command $dbg -MinLevel 1 -Extra 'outro programa é executado no lugar deste'
            }
        }
        $gf = $k.GetValue('GlobalFlag')
        if ($gf -is [int] -and ($gf -band 0x200)) {
            $spe = Get-Item -LiteralPath "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit\$($k.PSChildName)" -ErrorAction SilentlyContinue
            $mon = if ($spe) { [string]$spe.GetValue('MonitorProcess') } else { '' }
            if ($mon) { Add-Finding Alta $catHook "SilentProcessExit: $exeName" "MonitorProcess = '$mon' (executado quando $exeName fecha)" (Get-ExePath $mon) }
        }
    }
}

foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows') {
    $it = Get-Item -LiteralPath $k -ErrorAction SilentlyContinue
    $v = if ($it) { ([string]$it.GetValue('AppInit_DLLs')).Trim() } else { '' }
    if ($v) { Add-Finding Alta $catHook 'AppInit_DLLs configurado' "DLL(s) carregada(s) em quase todos os programas: $v" $v }
}
$acd = Get-Item 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls' -ErrorAction SilentlyContinue
if ($acd) {
    foreach ($vn in $acd.GetValueNames()) {
        if ($vn) { Add-Finding Alta $catHook "AppCertDlls: $vn" "DLL injetada em processos: $($acd.GetValue($vn))" ([string]$acd.GetValue($vn)) }
    }
}

$lsa = Get-Item 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -ErrorAction SilentlyContinue
if ($lsa) {
    foreach ($vn in 'Authentication Packages', 'Notification Packages', 'Security Packages') {
        foreach ($pkg in @($lsa.GetValue($vn))) {
            $pkg = ([string]$pkg).Trim().Trim('"')
            if (-not $pkg) { continue }
            $dll = if ($pkg -match '\\') { $pkg } elseif ($pkg -match '(?i)\.dll$') { Join-Path $Sys32 $pkg } else { Join-Path $Sys32 "$pkg.dll" }
            $r = Test-Executable -Path $dll
            if (-not $r.Exists) { Add-Finding Baixa $catHook "LSA $vn`: $pkg" 'DLL não encontrada' $dll }
            elseif (-not $r.IsMicrosoft) {
                Add-Finding Alta $catHook "LSA $vn`: $pkg" "Pacote não-Microsoft carregado no lsass (pode capturar senhas). $($r.Reasons)" $dll
            }
        }
    }
}

$sso = [string](Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control' -Name SystemStartOptions -ErrorAction SilentlyContinue).SystemStartOptions
if ($sso -match '(?i)TESTSIGNING') { Add-Finding Alta $catHook 'Modo de teste de drivers ATIVO' 'Permite carregar drivers sem assinatura (usado por rootkits).' }
if ($sso -match '(?i)DISABLE_INTEGRITY_CHECKS') { Add-Finding Alta $catHook 'Verificação de integridade DESLIGADA' 'nointegritychecks ativo no boot.' }
if ($IsAdmin) {
    try { if (-not (Confirm-SecureBootUEFI -ErrorAction Stop)) { Add-Finding Baixa $catHook 'Secure Boot desligado' 'Secure Boot dificulta rootkits de inicialização.' } } catch {}
}

# =====================================================================================
#  6. Tarefas agendadas
# =====================================================================================
Write-Step 'Tarefas agendadas'
$catTask = 'Tarefas agendadas'
$tasks = @(Get-ScheduledTask -ErrorAction SilentlyContinue)
$knownTasks = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
foreach ($t in $tasks) {
    [void]$knownTasks.Add($t.TaskPath + $t.TaskName)
    $isMsTask = $t.TaskPath -like '\Microsoft\*'
    $hidden = ($t.Settings -and $t.Settings.Hidden -and -not $isMsTask)
    foreach ($a in @($t.Actions)) {
        if (-not $a) { continue }
        $exe = [string]$a.Execute
        if (-not $exe.Trim()) { continue }
        $exe = $exe.Trim()
        $cmd = if ($exe.StartsWith('"')) { "$exe $($a.Arguments)" } else { "`"$exe`" $($a.Arguments)" }
        $extra = @("estado: $($t.State)")
        if ($hidden) { $extra += 'tarefa marcada como OCULTA' }
        Add-CommandFinding -Category $catTask -Item ($t.TaskPath + $t.TaskName) -Command $cmd.Trim() -Extra ($extra -join '; ') `
            -MinLevel $(if ($hidden) { 2 } else { 3 }) -SkipInfoIfMicrosoft:$isMsTask
    }
}

if ($IsAdmin -and $tasks.Count) {
    # Tarefa existe no disco mas não aparece no Agendador
    $tasksDir = Join-Path $Sys32 'Tasks'
    foreach ($f in @(Get-ChildItem -LiteralPath $tasksDir -Recurse -File -Force -ErrorAction SilentlyContinue)) {
        $rel = '\' + $f.FullName.Substring($tasksDir.Length).TrimStart('\')
        if ($knownTasks.Contains($rel)) { continue }
        $cmd = ''
        try {
            [xml]$x = Get-Content -LiteralPath $f.FullName -Raw -ErrorAction Stop
            $cmd = (@($x.Task.Actions.Exec) | Where-Object { $_ } | ForEach-Object { "$($_.Command) $($_.Arguments)" }) -join ' || '
        } catch {}
        Add-Finding Alta $catTask "Tarefa OCULTA: $rel" "Existe em $tasksDir mas não aparece no Agendador de Tarefas. Comando: $cmd" (Get-ExePath $cmd)
    }
    # Técnica "Tarrask": remove o descritor de segurança (SD) para esconder a tarefa
    foreach ($k in @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree' -Recurse -ErrorAction SilentlyContinue)) {
        try {
            if ($k.GetValue('Id') -and ($k.GetValueNames() -notcontains 'SD')) {
                $tp = $k.Name -replace '^.*\\TaskCache\\Tree', ''
                Add-Finding Alta $catTask "Tarefa OCULTA (sem SD): $tp" 'A tarefa teve o descritor de segurança removido do Registro para ficar invisível (técnica Tarrask).'
            }
        } catch {}
    }
}

# =====================================================================================
#  7. Serviços e drivers
# =====================================================================================
Write-Step 'Serviços e drivers'
$svcs = @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue)
foreach ($s in $svcs) {
    if (-not $s.PathName) { continue }
    $r = Get-CommandRisk $s.PathName
    if ($r.Exe -match '(?i)\\svchost\.exe$') {
        $svcKey = "HKLM:\SYSTEM\CurrentControlSet\Services\$($s.Name)"
        $dll = $null
        foreach ($kp in "$svcKey\Parameters", $svcKey) {
            $it = Get-Item -LiteralPath $kp -ErrorAction SilentlyContinue
            if ($it -and $it.GetValue('ServiceDll')) { $dll = [Environment]::ExpandEnvironmentVariables([string]$it.GetValue('ServiceDll')); break }
        }
        if ($dll) { $r = Merge-Risk $r (Test-Executable -Path $dll) "DLL $dll" }
    }
    Add-RiskFinding -Risk $r -Category 'Serviços' -Item ('{0} ({1})' -f $s.DisplayName, $s.Name) -Command $s.PathName `
        -Extra ('estado: {0}, início: {1}, conta: {2}' -f $s.State, $s.StartMode, $s.StartName) -SkipInfoIfMicrosoft
}

$drv = @(Get-CimInstance Win32_SystemDriver -ErrorAction SilentlyContinue)
foreach ($d in @($drv | Where-Object { $_.State -eq 'Running' })) {
    if (-not $d.PathName) { continue }
    $r = Test-Executable -Path (Get-ExePath $d.PathName)
    if ($r.Exists -and -not $r.Trusted) { $r.Level = 0; $r.Reasons += '; driver de kernel sem assinatura válida carregado' }
    Add-RiskFinding -Risk $r -Category 'Drivers' -Item ('{0} ({1})' -f $d.DisplayName, $d.Name) -Command $d.PathName -SkipInfoIfMicrosoft
}

# Serviços/drivers no Registro que o Windows não lista (ocultos)
if ($svcs.Count -and $drv.Count) {
    $scm = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($s in $svcs) { [void]$scm.Add($s.Name) }
    foreach ($d in $drv) { [void]$scm.Add($d.Name) }
    foreach ($k in @(Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' -ErrorAction SilentlyContinue)) {
        $t = $k.GetValue('Type')
        if ($t -isnot [int] -or @(1, 2, 16, 32, 272, 288) -notcontains $t) { continue }
        if ($k.GetValue('DeleteFlag') -eq 1) { continue }
        if ($scm.Contains($k.PSChildName)) { continue }
        $img = [string]$k.GetValue('ImagePath')
        Add-Finding Media 'Serviços' "Serviço/driver não listado: $($k.PSChildName)" (
            "Registrado no Registro mas não aparece na lista de serviços do Windows (pode estar oculto). ImagePath: $img") (Get-ExePath $img)
    }
}

# =====================================================================================
#  8. WMI
# =====================================================================================
Write-Step 'Persistência via WMI'
foreach ($c in @(Get-CimInstance -Namespace 'root\subscription' -ClassName __EventConsumer -ErrorAction SilentlyContinue)) {
    $cls = $c.CimClass.CimClassName
    switch ($cls) {
        'CommandLineEventConsumer' {
            $cmd = (@($c.ExecutablePath, $c.CommandLineTemplate) | Where-Object { $_ }) -join ' '
            Add-Finding Alta 'WMI' "Consumidor WMI: $($c.Name)" "Executa comando quando um evento ocorre (persistência invisível): $cmd" (Get-ExePath $cmd)
        }
        'ActiveScriptEventConsumer' {
            $txt = if ($c.ScriptFileName) { $c.ScriptFileName } else { ([string]$c.ScriptText) }
            if ($txt.Length -gt 300) { $txt = $txt.Substring(0, 300) + '...' }
            Add-Finding Alta 'WMI' "Consumidor WMI: $($c.Name)" "Executa script ($($c.ScriptingEngine)) quando um evento ocorre: $txt" ([string]$c.ScriptFileName)
        }
        default {
            if ($c.Name -ne 'SCM Event Log Consumer') { Add-Finding Baixa 'WMI' "Consumidor WMI: $($c.Name)" "Tipo: $cls" }
        }
    }
}

# =====================================================================================
#  9. Acesso remoto e contas
# =====================================================================================
Write-Step 'Ferramentas de acesso remoto e contas de usuário'
$RatRx = '(?i)\b(quasar|remcos|njrat|asyncrat|darkcomet|nanocore|netwire|warzone|ave_?maria|dcrat|xworm|venomrat|bitrat|orcus)'
$RemoteToolRx = '(?i)(anydesk|teamviewer|rustdesk|screenconnect|connectwise|splashtop|ammyy|aeroadmin|supremo|remote ?utilities|rutserv|rfusclient|ultravnc|tightvnc|winvnc|tvnserver|realvnc|vncserver|\bradmin|logmein|gotoassist|dwagent|dwservice|netsupport|client32\.exe|meshagent|\batera|zoho ?assist|remoting_host|ngrok|cloudflared|\bfrpc|\bplink\.exe|\bchisel)'
$rtSeen = @{}
$rtItems = @()
foreach ($p in $cimProcs) { $rtItems += [pscustomobject]@{ Kind = 'Processo'; Name = $p.Name; Text = "$($p.Name) $($p.ExecutablePath)"; Path = $p.ExecutablePath } }
foreach ($s in $svcs) { $rtItems += [pscustomobject]@{ Kind = 'Serviço'; Name = $s.Name; Text = "$($s.Name) $($s.DisplayName) $($s.PathName)"; Path = (Get-ExePath $s.PathName) } }
foreach ($it in $rtItems) {
    $key = "$($it.Kind)|$($it.Name)".ToLowerInvariant()
    if ($rtSeen.ContainsKey($key)) { continue }
    if ($it.Text -match $RatRx) {
        $rtSeen[$key] = $true
        Add-Finding Alta 'Acesso remoto' "$($it.Kind): $($it.Name)" "Nome de trojan de acesso remoto conhecido ('$($Matches[0])')." ([string]$it.Path)
    } elseif ($it.Text -match $RemoteToolRx) {
        $rtSeen[$key] = $true
        Add-Finding Media 'Acesso remoto' "$($it.Kind): $($it.Name)" "Ferramenta de acesso remoto ('$($Matches[0])'). Se não foi você que instalou, alguém pode estar controlando o PC." ([string]$it.Path)
    }
}

$ts = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -ErrorAction SilentlyContinue
if ($ts -and $ts.fDenyTSConnections -eq 0) {
    Add-Finding Baixa 'Acesso remoto' 'Área de Trabalho Remota (RDP) habilitada' 'Se você não usa, desative em Configurações > Sistema > Área de Trabalho Remota.'
}

$ul = Get-Item 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList' -ErrorAction SilentlyContinue
if ($ul) {
    foreach ($vn in $ul.GetValueNames()) {
        if ($vn -and $ul.GetValue($vn) -eq 0) {
            Add-Finding Media 'Contas' "Conta escondida da tela de login: $vn" 'Contas ocultas são usadas para acesso escondido (algumas são criadas por programas legítimos).'
        }
    }
}
try {
    foreach ($u in @(Get-LocalUser -ErrorAction Stop | Where-Object { $_.Enabled })) {
        $sid = [string]$u.SID
        if ($sid -match '-501$') { Add-Finding Media 'Contas' "Conta Convidado ativa: $($u.Name)" 'A conta Convidado deveria estar desativada.' }
        elseif ($sid -match '-500$') { Add-Finding Baixa 'Contas' "Administrador interno ativo: $($u.Name)" 'A conta Administrador interna normalmente fica desativada.' }
    }
    $adm = @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop | ForEach-Object { $_.Name })
    Add-Finding Info 'Contas' 'Administradores locais' ($adm -join ', ')
} catch {}

# =====================================================================================
#  10. Hosts e proxy
# =====================================================================================
Write-Step 'Arquivo hosts e proxy'
$hostsPath = Join-Path $Sys32 'drivers\etc\hosts'
$SecurityDomains  = '(?i)(windowsupdate|update\.microsoft|wdcp\.microsoft|definitionupdates|virustotal|kaspersky|eset\.|avast|avg\.com|norton|mcafee|bitdefender|malwarebytes|sophos|trendmicro|avira|safebrowsing)'
$SensitiveDomains = '(?i)(microsoft|windows\.com|live\.com|outlook|google|gmail|facebook|instagram|whatsapp|apple|icloud|paypal|mercadopago|mercadolivre|nubank|itau|bradesco|santander|caixa|bb\.com|bancobrasil|inter\.co|c6bank|picpay|sicoob|sicredi|binance|coinbase|steam|epicgames|discord|github)'
$blocked = 0
foreach ($line in @(Get-Content -LiteralPath $hostsPath -ErrorAction SilentlyContinue)) {
    $l = ($line -replace '#.*$', '').Trim()
    if (-not $l) { continue }
    $parts = @($l -split '\s+')
    if ($parts.Count -lt 2) { continue }
    $ip = $parts[0]; $names = ($parts[1..($parts.Count - 1)] -join ' ')
    if ($names -match '^(?i)localhost(\.localdomain)?$') { continue }
    $isLocal = $ip -match '^(127\.|0\.0\.0\.0$|::1$)'
    if ($isLocal) {
        if ($names -match $SecurityDomains) { Add-Finding Alta 'Rede' "hosts bloqueia: $names" 'Bloqueio de sites de antivírus/atualização (malware faz isso para não ser removido).' $hostsPath }
        else { $blocked++ }
    } elseif ($names -match $SensitiveDomains) {
        Add-Finding Alta 'Rede' "hosts redireciona: $names -> $ip" 'Site importante redirecionado para outro servidor (possível página falsa para roubar senha).' $hostsPath
    } else {
        Add-Finding Media 'Rede' "hosts redireciona: $names -> $ip" 'Entrada manual no arquivo hosts.' $hostsPath
    }
}
if ($blocked) { Add-Finding Info 'Rede' "hosts: $blocked domínio(s) bloqueado(s)" 'Comum em bloqueadores de anúncio.' $hostsPath }

foreach ($h in $UserHives) {
    $is = Get-Item -LiteralPath "$h\Software\Microsoft\Windows\CurrentVersion\Internet Settings" -ErrorAction SilentlyContinue
    if (-not $is) { continue }
    if ($is.GetValue('ProxyEnable') -eq 1) {
        Add-Finding Media 'Rede' ('Proxy ativado ({0})' -f (Get-FriendlyKey $h)) "Servidor: $($is.GetValue('ProxyServer')). Todo o tráfego web passa por ele. Normal só em rede de empresa."
    }
    $pac = [string]$is.GetValue('AutoConfigURL')
    if ($pac) { Add-Finding Media 'Rede' ('Script de proxy automático ({0})' -f (Get-FriendlyKey $h)) "PAC: $pac. Normal só em rede de empresa." }
}

# =====================================================================================
#  11. Eventos recentes
# =====================================================================================
Write-Step "Eventos dos últimos $RecentDays dias"
$catEv = 'Eventos recentes'
foreach ($e in Get-EventsSafe @{ LogName = 'System'; Id = 7045; StartTime = $Since } 200) {
    $svcName = [string]$e.Properties[0].Value; $img = [string]$e.Properties[1].Value
    Add-CommandFinding -Category $catEv -Item ('Serviço instalado em {0:dd/MM/yyyy HH:mm}: {1}' -f $e.TimeCreated, $svcName) -Command $img -SkipInfoIfMicrosoft
}

foreach ($e in Get-EventsSafe @{ LogName = 'Microsoft-Windows-Windows Defender/Operational'; Id = 5001, 5007, 5010, 5012; StartTime = $Since } 500) {
    $when = '{0:dd/MM/yyyy HH:mm}' -f $e.TimeCreated
    if ($e.Id -eq 5007) {
        if ($e.Message -match '(?i)Exclusions\\[^\r\n]*') { Add-Finding Media $catEv "Exclusão adicionada ao Defender em $when" $Matches[0] }
    } else {
        Add-Finding Media $catEv "Proteção do Defender desligada em $when" "Evento $($e.Id)"
    }
}

$psEv = Get-EventsSafe @{ LogName = 'Microsoft-Windows-PowerShell/Operational'; Id = 4104; Level = 3; StartTime = $Since } 300
$ownIds = @{}
foreach ($e in $psEv) {
    if ([string]$e.Properties[2].Value -match 'ScanPC' -or [string]$e.Properties[4].Value -match 'ScanPC') { $ownIds[[string]$e.Properties[3].Value] = $true }
}
$shown = 0
foreach ($e in $psEv) {
    if ($ownIds.ContainsKey([string]$e.Properties[3].Value)) { continue }
    if ($shown++ -ge 25) { break }
    $txt = ([string]$e.Properties[2].Value) -replace '\s+', ' '
    if ($txt.Length -gt 300) { $txt = $txt.Substring(0, 300) + '...' }
    Add-Finding Media $catEv ('Script PowerShell suspeito em {0:dd/MM/yyyy HH:mm}' -f $e.TimeCreated) $txt ([string]$e.Properties[4].Value)
}

if ($IsAdmin) {
    $ms = [int64]$RecentDays * 86400000
    try {
        $xp = "*[System[(EventID=4624) and TimeCreated[timediff(@SystemTime) <= $ms]] and EventData[Data[@Name='LogonType']='10']]"
        foreach ($e in @(Get-WinEvent -LogName Security -FilterXPath $xp -MaxEvents 50 -ErrorAction Stop)) {
            Add-Finding Media $catEv ('Login remoto (RDP) em {0:dd/MM/yyyy HH:mm}' -f $e.TimeCreated) (
                'usuário: {0}\{1}, origem: {2}' -f $e.Properties[6].Value, $e.Properties[5].Value, $e.Properties[18].Value)
        }
    } catch {}
    foreach ($e in Get-EventsSafe @{ LogName = 'Security'; Id = 4720; StartTime = $Since } 50) {
        Add-Finding Media $catEv ('Conta de usuário criada em {0:dd/MM/yyyy HH:mm}' -f $e.TimeCreated) ('conta: {0}, criada por: {1}' -f $e.Properties[0].Value, $e.Properties[4].Value)
    }
    foreach ($e in Get-EventsSafe @{ LogName = 'Security'; Id = 4732; StartTime = $Since } 50) {
        Add-Finding Media $catEv ('Membro adicionado a grupo local em {0:dd/MM/yyyy HH:mm}' -f $e.TimeCreated) ('grupo: {0}, membro: {1}, por: {2}' -f $e.Properties[2].Value, $e.Properties[1].Value, $e.Properties[6].Value)
    }
}

# =====================================================================================
#  12. Arquivos em pastas de usuário
# =====================================================================================
if (-not $SkipFiles) {
    Write-Step 'Varrendo arquivos executáveis em pastas de usuário (pode demorar)'
    $catFile = 'Arquivos'
    $ExeLike    = @('.exe', '.scr', '.com', '.pif', '.cpl')
    $ScriptLike = @('.vbs', '.vbe', '.jse', '.wsf', '.hta', '.ps1', '.bat', '.cmd')
    $extSet = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($x in $ExeLike + $ScriptLike + @('.dll', '.sys', '.js', '.lnk')) { [void]$extSet.Add($x) }
    $skipDirs = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($x in 'node_modules', '.git', '__pycache__', 'site-packages', 'WinSxS') { [void]$skipDirs.Add($x) }

    $roots = New-Object System.Collections.Generic.List[string]
    $shallow = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($pd in $ProfileDirs) {
        foreach ($sub in 'AppData\Roaming', 'AppData\Local', 'Downloads', 'Desktop', 'Documents') { $roots.Add((Join-Path $pd $sub)) }
        foreach ($sub in 'AppData\Roaming', 'AppData\Local', 'AppData\Local\Temp') { [void]$shallow.Add((Join-Path $pd $sub)) }
    }
    foreach ($x in $env:ProgramData, $env:PUBLIC, (Join-Path $env:SystemRoot 'Temp')) { if ($x) { $roots.Add($x); [void]$shallow.Add($x) } }

    $DoubleExt = '(?i)\.(pdf|docx?|xlsx?|pptx?|txt|rtf|jpe?g|png|gif|bmp|mp3|mp4|avi|mkv|zip|rar|7z)\s*\.(exe|scr|com|pif|cpl|bat|cmd|vbs|vbe|js|jse|wsf|hta|ps1|lnk)$'
    $RtlO = [string][char]0x202E
    $seenFiles = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $fileFindings = 0; $MaxFileFindings = 300; $scanned = 0

    foreach ($root in $roots) {
        Write-Host "      $root" -ForegroundColor DarkGray
        foreach ($f in (Get-FilesSafe $root $extSet $skipDirs)) {
            if (-not $seenFiles.Add($f.FullName)) { continue }
            $scanned++
            if ($fileFindings -ge $MaxFileFindings) { break }
            $ext = $f.Extension.ToLowerInvariant()

            if ($f.Name -match $DoubleExt -or $f.Name.Contains($RtlO)) {
                $fileFindings++
                Add-Finding Alta $catFile "Extensão disfarçada: $($f.Name)" 'Arquivo executável fingindo ser documento/imagem (ex.: foto.jpg.exe).' $f.FullName
                continue
            }
            if ($f.LastWriteTime -lt $Since -and $f.CreationTime -lt $Since) { continue }
            if ($ext -eq '.js' -or $ext -eq '.lnk') { continue }

            $hiddenAttr = [bool]($f.Attributes -band ([IO.FileAttributes]::Hidden -bor [IO.FileAttributes]::System))
            $inDownloads = $f.FullName -match '(?i)\\Downloads\\'
            $lvl = 3; $why = ''

            if ($ExeLike -contains $ext -or $ext -eq '.dll' -or $ext -eq '.sys') {
                $sig = Get-SigInfo $f.FullName
                if ($sig.Status -eq 'Valid' -and -not $hiddenAttr) { continue }
                if ($sig.Status -eq 'HashMismatch') { $lvl = 0; $why = 'assinatura ADULTERADA' }
                elseif ($ext -eq '.sys') { $lvl = 1; $why = "driver de kernel em pasta de usuário ($($sig.Status))" }
                elseif ($ext -eq '.dll') {
                    if ($sig.Status -eq 'Valid') { continue }
                    if ($hiddenAttr) { $lvl = 0; $why = 'DLL sem assinatura e com atributo oculto/sistema' }
                    elseif ($shallow.Contains($f.DirectoryName)) { $lvl = 1; $why = 'DLL sem assinatura solta na raiz de pasta de usuário' }
                    else { continue }
                } else {
                    if ($hiddenAttr -and $sig.Status -ne 'Valid') { $lvl = 0; $why = 'executável sem assinatura e com atributo oculto/sistema' }
                    elseif ($hiddenAttr) { $lvl = 2; $why = "executável com atributo oculto (assinado por '$($sig.Signer)')" }
                    elseif ($inDownloads) { $lvl = 2; $why = "executável baixado recentemente, sem assinatura ($($sig.Status))" }
                    else { $lvl = 1; $why = "executável recente sem assinatura digital ($($sig.Status))" }
                }
            } elseif ($ScriptLike -contains $ext) {
                $lvl = if ($hiddenAttr) { 1 } else { 2 }
                $why = 'script recente em pasta de usuário' + $(if ($hiddenAttr) { ' (oculto)' } else { '' })
            }
            if ($lvl -lt 3) {
                $fileFindings++
                Add-Finding $SevNames[$lvl] $catFile $f.Name ('{0} | modificado em {1:dd/MM/yyyy HH:mm}' -f $why, $f.LastWriteTime) $f.FullName
            }
        }
    }
    if ($fileFindings -ge $MaxFileFindings) { Add-Finding Info $catFile 'Limite atingido' "Mostrando só os primeiros $MaxFileFindings arquivos." }
    Add-Finding Info $catFile 'Arquivos verificados' "$scanned arquivos executáveis/scripts analisados em pastas de usuário."
}

# =====================================================================================
#  13. Microsoft Defender
# =====================================================================================
if ($DefenderFullScan) {
    Write-Step 'Verificação COMPLETA do Microsoft Defender (lê todo o disco; pode levar horas)'
    try { Start-MpScan -ScanType FullScan -ErrorAction Stop }
    catch { Add-Finding Baixa 'Microsoft Defender' 'Verificação completa' "Não foi possível executar: $($_.Exception.Message)" }
} else {
    Write-Step 'Microsoft Defender'
}
$catDef = 'Microsoft Defender'
$avProducts = @(Get-CimInstance -Namespace 'root\SecurityCenter2' -ClassName AntiVirusProduct -ErrorAction SilentlyContinue)
$thirdParty = @($avProducts | Where-Object { $_.displayName -notmatch 'Windows Defender|Microsoft Defender' })
if ($avProducts.Count) { Add-Finding Info $catDef 'Antivírus registrados' (($avProducts | ForEach-Object { $_.displayName }) -join ', ') }
$mp = $null
try { $mp = Get-MpComputerStatus -ErrorAction Stop } catch {}
if (-not $mp) {
    if (-not $thirdParty.Count) { Add-Finding Alta $catDef 'Status do Defender' 'Não foi possível consultar o Defender e nenhum outro antivírus foi encontrado.' }
} else {
    if (-not $mp.AntivirusEnabled -or -not $mp.RealTimeProtectionEnabled) {
        if ($thirdParty.Count) { Add-Finding Info $catDef 'Defender em modo passivo' "Outro antivírus ativo: $(($thirdParty | ForEach-Object { $_.displayName }) -join ', ')" }
        else { Add-Finding Alta $catDef 'Proteção em tempo real DESLIGADA' 'Malware costuma desligar o Defender. Ligue em Segurança do Windows > Proteção contra vírus e ameaças.' }
    } else {
        if (-not $mp.BehaviorMonitorEnabled) { Add-Finding Media $catDef 'Monitoramento de comportamento desligado' '' }
        if ($mp.PSObject.Properties['IsTamperProtected'] -and -not $mp.IsTamperProtected) {
            Add-Finding Baixa $catDef 'Proteção contra adulteração desligada' 'Sem ela, programas conseguem desligar o Defender.'
        }
        if ($mp.AntivirusSignatureAge -gt 7) { Add-Finding Media $catDef 'Definições de vírus desatualizadas' "Última atualização há $($mp.AntivirusSignatureAge) dias." }
    }
    try {
        $pref = Get-MpPreference -ErrorAction Stop
        foreach ($x in @($pref.ExclusionPath | Where-Object { $_ -and $_ -notmatch '^N/A' })) {
            $broad = ($x.TrimEnd('\').Length -le 2) -or ($x -match '(?i)(\\Users|\\AppData|\\Temp|\\ProgramData|\\Downloads|\\Desktop|^%|\*)') -or ($x -match '(?i)^[a-z]:\\Windows\\?$')
            Add-Finding $(if ($broad) { 'Alta' } else { 'Media' }) $catDef "Exclusão de pasta: $x" 'O Defender NÃO verifica esse local. Malware costuma se adicionar aqui.' $x
        }
        foreach ($x in @($pref.ExclusionExtension | Where-Object { $_ -and $_ -notmatch '^N/A' })) {
            $sev = if ($x -match '(?i)^\.?(exe|dll|ps1|bat|cmd|vbs|js|scr|com|hta)$') { 'Alta' } else { 'Media' }
            Add-Finding $sev $catDef "Exclusão de extensão: $x" 'O Defender ignora arquivos com essa extensão.'
        }
        foreach ($x in @($pref.ExclusionProcess | Where-Object { $_ -and $_ -notmatch '^N/A' })) {
            $sev = if (Test-UserWritable $x) { 'Alta' } else { 'Media' }
            Add-Finding $sev $catDef "Exclusão de processo: $x" 'O Defender ignora o que esse programa faz.' $x
        }
        if (@($pref.ExclusionPath) -match '^N/A') { Add-Finding Baixa $catDef 'Exclusões' 'Rode como administrador para ver as exclusões do Defender.' }
    } catch {}
    try {
        $threats = @{}
        foreach ($t in @(Get-MpThreat -ErrorAction Stop)) { $threats[[string]$t.ThreatID] = $t }
        foreach ($d in @(Get-MpThreatDetection -ErrorAction Stop | Sort-Object InitialDetectionTime -Descending | Select-Object -First 50)) {
            $t = $threats[[string]$d.ThreatID]
            $name = if ($t) { $t.ThreatName } else { "ID $($d.ThreatID)" }
            $active = [bool]($t -and $t.IsActive)
            $res = (@($d.Resources) | ForEach-Object { $_ -replace '^\w+:_', '' }) -join '; '
            $status = if ($active) { 'AINDA ATIVA' } elseif ($d.ActionSuccess) { 'removida/em quarentena' } else { 'a ação do Defender FALHOU' }
            $sev = if ($active -or -not $d.ActionSuccess) { 'Alta' } else { 'Baixa' }
            Add-Finding $sev $catDef "Ameaça detectada: $name" ('{0:dd/MM/yyyy HH:mm} | {1} | {2}' -f $d.InitialDetectionTime, $status, $res)
        }
    } catch {}
}

# =====================================================================================
#  14. Monitoramento de rede (opcional)
# =====================================================================================
if ($WatchMinutes -gt 0) {
    Write-Step "Monitorando conexões de rede por $WatchMinutes minuto(s) - use o PC normalmente"
    $seen = @{}
    $end = (Get-Date).AddMinutes($WatchMinutes)
    while ((Get-Date) -lt $end) {
        foreach ($c in @(Get-NetTCPConnection -State Established, SynSent -ErrorAction SilentlyContinue)) {
            if (-not (Test-IsExternal $c.RemoteAddress)) { continue }
            $procId = [int]$c.OwningProcess
            $img = [ScanPCNative]::ImagePath($procId)
            if (-not $img) { $img = "PID $procId" }
            $k = $img.ToLowerInvariant()
            if (-not $seen.ContainsKey($k)) {
                $seen[$k] = [pscustomobject]@{ Path = $img; First = Get-Date; Remotes = (New-Object 'System.Collections.Generic.HashSet[string]') }
            }
            [void]$seen[$k].Remotes.Add(('{0}:{1}' -f $c.RemoteAddress, $c.RemotePort))
        }
        $left = [Math]::Max(0, [int]($end - (Get-Date)).TotalSeconds)
        $pct = [Math]::Max(0, [Math]::Min(100, 100 - (100 * $left / ($WatchMinutes * 60))))
        Write-Progress -Activity 'Monitorando rede' -Status "$left s restantes - $($seen.Count) programa(s) com conexões" -PercentComplete $pct
        Start-Sleep -Seconds 2
    }
    Write-Progress -Activity 'Monitorando rede' -Completed
    foreach ($s in $seen.Values) {
        $rem = @($s.Remotes)
        $remShow = ($rem | Select-Object -First 20) -join ', '
        if ($s.Path -like 'PID *') { Add-Finding Info 'Rede (monitoramento)' $s.Path "conexões: $remShow"; continue }
        $r = Test-Executable -Path $s.Path
        $lvl = $r.Level
        if ($NetHosts -contains ([IO.Path]::GetFileName($s.Path).ToLowerInvariant())) { $lvl = [Math]::Min($lvl, 1) }
        if ($lvl -eq 3 -and $r.IsMicrosoft) { continue }
        Add-Finding $SevNames[$lvl] 'Rede (monitoramento)' ('{0}: {1} destino(s)' -f [IO.Path]::GetFileName($s.Path), $rem.Count) (
            (@($r.Reasons, ('primeira conexão às {0:HH:mm:ss}' -f $s.First), "destinos: $remShow") | Where-Object { $_ }) -join ' | ') $s.Path
    }
}

# =====================================================================================
#  Relatório
# =====================================================================================
Write-Host 'Gerando relatório...' -ForegroundColor Cyan
$hashed = 0
foreach ($f in $script:Findings) {
    if ($hashed -ge 300 -or $f.Severidade -eq 'Info' -or -not $f.Caminho) { continue }
    try {
        $fi = Get-Item -LiteralPath $f.Caminho -Force -ErrorAction Stop
        if ($fi.PSIsContainer -or $fi.Length -gt 200MB) { continue }
        $f.SHA256 = (Get-FileHash -LiteralPath $f.Caminho -Algorithm SHA256 -ErrorAction Stop).Hash
        $hashed++
    } catch {}
}

$sorted = @($script:Findings | Sort-Object @{ Expression = { $SevOrder[$_.Severidade] } }, Categoria, Item)
$cnt = @{}
foreach ($s in $SevNames) { $cnt[$s] = @($sorted | Where-Object { $_.Severidade -eq $s }).Count }
$SevDisplay = @{ Alta = 'Alta'; Media = 'Média'; Baixa = 'Baixa'; Info = 'Info' }

if (-not (Test-Path -LiteralPath $OutputDir)) { New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null }
$stamp    = Get-Date -Format 'yyyyMMdd-HHmmss'
$htmlPath = Join-Path $OutputDir "ScanPC-$stamp.html"
$csvPath  = Join-Path $OutputDir "ScanPC-$stamp.csv"

function HtmlE([string]$s) { [System.Net.WebUtility]::HtmlEncode($s) }
$rows = New-Object System.Text.StringBuilder
foreach ($f in $sorted) {
    $vt = if ($f.SHA256) { '<br><a href="https://www.virustotal.com/gui/file/{0}" target="_blank" rel="noopener">ver no VirusTotal</a>' -f $f.SHA256 } else { '' }
    [void]$rows.AppendFormat('<tr data-sev="{0}"><td><span class="b b-{0}">{1}</span></td><td>{2}</td><td>{3}</td><td>{4}</td><td class="p">{5}{6}</td></tr>',
        $f.Severidade, $SevDisplay[$f.Severidade], (HtmlE $f.Categoria), (HtmlE $f.Item), (HtmlE $f.Detalhe), (HtmlE $f.Caminho), $vt)
    [void]$rows.AppendLine()
}

$os = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
$duration = [int]((Get-Date) - $StartTime).TotalSeconds
$verdict = if ($cnt.Alta) { "<p class='v vA'>Foram encontrados <b>$($cnt.Alta)</b> item(ns) de severidade ALTA. Veja abaixo e siga os próximos passos.</p>" }
           elseif ($cnt.Media) { "<p class='v vM'>Nenhum item de severidade alta, mas há <b>$($cnt.Media)</b> item(ns) de severidade média para conferir.</p>" }
           else { "<p class='v vOk'>Nenhum sinal relevante encontrado pelas verificações deste script.</p>" }
$adminNote = if ($IsAdmin) { 'sim' } else { "<b style='color:#c62828'>NÃO (resultado incompleto)</b>" }

$html = @"
<!DOCTYPE html>
<html lang="pt-BR"><head><meta charset="utf-8"><title>ScanPC - $env:COMPUTERNAME - $stamp</title>
<style>
body{font-family:Segoe UI,Arial,sans-serif;margin:24px;color:#1d1d1f;background:#f6f7f9}
h1{margin:0 0 4px}h2{margin-top:28px}.meta{color:#555;font-size:13px}
.cards{display:flex;gap:12px;margin:16px 0}.card{flex:1;padding:14px;border-radius:8px;color:#fff;font-size:14px}
.card b{display:block;font-size:28px}.cA{background:#c62828}.cM{background:#ef6c00}.cB{background:#f9a825;color:#222}.cI{background:#607d8b}
.v{padding:12px 14px;border-radius:6px;font-size:15px}.vA{background:#ffebee;border-left:5px solid #c62828}.vM{background:#fff3e0;border-left:5px solid #ef6c00}.vOk{background:#e8f5e9;border-left:5px solid #2e7d32}
.f{margin:12px 0;display:flex;gap:14px;align-items:center;flex-wrap:wrap}.f input[type=text]{padding:6px 8px;width:320px}
table{border-collapse:collapse;width:100%;background:#fff;font-size:13px}th,td{border:1px solid #ddd;padding:6px 8px;text-align:left;vertical-align:top}
th{background:#eceff1;position:sticky;top:0}td.p{font-family:Consolas,monospace;font-size:12px;word-break:break-all}
.b{padding:2px 8px;border-radius:10px;color:#fff;font-size:12px;white-space:nowrap}.b-Alta{background:#c62828}.b-Media{background:#ef6c00}.b-Baixa{background:#f9a825;color:#222}.b-Info{background:#607d8b}
li{margin:6px 0}code{background:#eceff1;padding:1px 4px;border-radius:3px}
</style></head><body>
<h1>ScanPC - relatório de segurança</h1>
<div class="meta">Computador: <b>$(HtmlE $env:COMPUTERNAME)</b> | Usuário: $(HtmlE $env:USERNAME) | Administrador: $adminNote |
$(HtmlE $os.Caption) $(HtmlE $os.Version) | $(Get-Date -Format 'dd/MM/yyyy HH:mm') | duração: $duration s</div>
<div class="cards">
<div class="card cA"><b>$($cnt.Alta)</b>Alta</div><div class="card cM"><b>$($cnt.Media)</b>Média</div>
<div class="card cB"><b>$($cnt.Baixa)</b>Baixa</div><div class="card cI"><b>$($cnt.Info)</b>Informativo</div></div>
$verdict
<h2>O que significa cada nível</h2>
<ul>
<li><b>Alta</b>: sinal forte de malware (processo oculto, disfarce, assinatura adulterada, persistência escondida). Investigue já.</li>
<li><b>Média</b>: incomum, mas pode ser legítimo (programa sem assinatura, ferramenta de acesso remoto, proxy). Confira se foi você que instalou.</li>
<li><b>Baixa</b>: detalhe de configuração ou resto de programa desinstalado.</li>
<li><b>Info</b>: inventário (programas de terceiros rodando, iniciando com o Windows, conectados à internet). Útil para achar algo que você não reconhece.</li>
</ul>
<h2>Achados</h2>
<div class="f">
<label><input type="checkbox" class="sf" value="Alta" checked> Alta</label>
<label><input type="checkbox" class="sf" value="Media" checked> Média</label>
<label><input type="checkbox" class="sf" value="Baixa" checked> Baixa</label>
<label><input type="checkbox" class="sf" value="Info"> Info</label>
<input type="text" id="q" placeholder="Filtrar por texto (nome, pasta, IP...)">
</div>
<table id="t"><thead><tr><th>Severidade</th><th>Categoria</th><th>Item</th><th>Detalhe</th><th>Caminho</th></tr></thead>
<tbody>
$($rows.ToString())
</tbody></table>
<h2>Próximos passos</h2>
<ol>
<li>Para cada item <b>Alta</b>/<b>Média</b> com arquivo, clique em <i>ver no VirusTotal</i> (consulta só o hash, não envia o arquivo).</li>
<li>Rode a <b>Verificação Offline do Microsoft Defender</b>: ela reinicia o PC e verifica antes do Windows carregar, o que pega rootkits.
Segurança do Windows &gt; Proteção contra vírus e ameaças &gt; Opções de verificação &gt; Verificação offline. Ou, como administrador: <code>Start-MpWDOScan</code>.</li>
<li>Para investigar a fundo, use o <b>Autoruns</b> e o <b>Process Explorer</b> (Sysinternals, da Microsoft) com a opção de checar no VirusTotal.</li>
<li>Se confirmar infecção: desconecte o PC da internet, troque as senhas (e-mail, banco, redes sociais) <b>usando outro aparelho</b>, ative a verificação em duas etapas e considere reinstalar o Windows do zero.</li>
<li><b>Limitação</b>: um rootkit de kernel pode enganar qualquer programa que roda dentro do mesmo Windows, inclusive este. Um resultado limpo aqui não é garantia; a verificação offline é o complemento certo.</li>
</ol>
<script>
function af(){var q=document.getElementById('q').value.toLowerCase();var on={};
document.querySelectorAll('.sf').forEach(function(c){on[c.value]=c.checked;});
document.querySelectorAll('#t tbody tr').forEach(function(r){var ok=on[r.getAttribute('data-sev')]&&(!q||r.textContent.toLowerCase().indexOf(q)>=0);r.style.display=ok?'':'none';});}
document.querySelectorAll('.sf').forEach(function(c){c.addEventListener('change',af);});
document.getElementById('q').addEventListener('input',af);af();
</script>
</body></html>
"@

[IO.File]::WriteAllText($htmlPath, $html, (New-Object System.Text.UTF8Encoding($true)))
$sorted | Select-Object Severidade, Categoria, Item, Detalhe, Caminho, SHA256 |
    Export-Csv -LiteralPath $csvPath -NoTypeInformation -Encoding UTF8 -Delimiter ';'

Write-Host ''
Write-Host ('Resultado: {0} Alta | {1} Média | {2} Baixa | {3} Info' -f $cnt.Alta, $cnt.Media, $cnt.Baixa, $cnt.Info) -ForegroundColor White
foreach ($f in @($sorted | Where-Object { $_.Severidade -eq 'Alta' } | Select-Object -First 25)) {
    Write-Host ("  [ALTA]  {0}: {1}" -f $f.Categoria, $f.Item) -ForegroundColor Red
}
foreach ($f in @($sorted | Where-Object { $_.Severidade -eq 'Media' } | Select-Object -First 15)) {
    Write-Host ("  [MÉDIA] {0}: {1}" -f $f.Categoria, $f.Item) -ForegroundColor Yellow
}
Write-Host ''
Write-Host "Relatório HTML: $htmlPath" -ForegroundColor Green
Write-Host "Planilha CSV:   $csvPath" -ForegroundColor Green
try { Start-Process -FilePath $htmlPath } catch {}
