# Hosted CI only. No installer, no engine, no traffic: the release shell
# running disconnected, not the memory footprint of a working firewall.
$ErrorActionPreference = 'Stop'
if ($env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or $env:RUNNER_OS -ne 'Windows') {
    throw 'Use an isolated GitHub-hosted Windows runner'
}
if ((Get-Process -Name iris, iris-engine -ErrorAction SilentlyContinue) -or
    (Get-CimInstance Win32_Service -Filter "Name='IrisEngine'") -or
    (Test-Path "$env:ProgramFiles\rot\installer\rot-installer.exe") -or
    (Test-Path "$env:LOCALAPPDATA\Programs\rot-installer\rot-installer.exe") -or
    (Get-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name Iris -ErrorAction SilentlyContinue)) {
    throw 'Expected a clean runner without Iris or the shared installer'
}

# Stage ONLY the desktop binary. Use the same pinned process-tree accounting
# as Termie; check its content before dot-sourcing any downloaded code.
$dir = New-Item -ItemType Directory -Path (Join-Path $env:RUNNER_TEMP 'iris-idle')
$exe = Join-Path $dir.FullName 'iris.exe'
Copy-Item -LiteralPath 'target/release/iris.exe' -Destination $exe
$sampler = Join-Path $dir.FullName 'process-memory.ps1'
$revision = 'b9801a7bedad517b462f23914fdbf285f30165bc'
Invoke-WebRequest -UseBasicParsing -TimeoutSec 30 -OutFile $sampler -Uri "https://raw.githubusercontent.com/zeo/termie/$revision/tests/idle/process-memory.ps1"
if ((Get-FileHash -LiteralPath $sampler -Algorithm SHA256).Hash -ne '9d630c57fece2b5579764e16dcedf512de9ee5b1dcab28b46671594126c3aad8') {
    throw 'Unexpected memory sampler content'
}
. $sampler

Add-Type @'
using System;
using System.Runtime.InteropServices;
public static class IrisWindow {
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern IntPtr FindWindowEx(
        IntPtr parent, IntPtr after, string cls, string title);
    [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr hwnd, out uint pid);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr hwnd);
    [DllImport("user32.dll")] public static extern bool PostMessage(IntPtr hwnd, uint msg, UIntPtr w, IntPtr l);
    [DllImport("user32.dll")] public static extern bool IsIconic(IntPtr hwnd);
    [DllImport("user32.dll")] public static extern bool IsWindow(IntPtr hwnd);
    [DllImport("user32.dll")] public static extern IntPtr SendMessageTimeout(
        IntPtr hwnd, uint msg, UIntPtr w, IntPtr l, uint flags, uint timeout, out UIntPtr result);

    // Process.MainWindowHandle can select winit's zero-size WS_VISIBLE
    // "Winit Thread Event Target". Match the real top-level windows by PID.
    public static IntPtr Find(uint pid, string cls, string title) {
        IntPtr h = IntPtr.Zero;
        while ((h = FindWindowEx(IntPtr.Zero, h, cls, title)) != IntPtr.Zero) {
            uint owner;
            GetWindowThreadProcessId(h, out owner);
            if (owner == pid) return h;
        }
        return IntPtr.Zero;
    }
    public static IntPtr MainFor(uint pid) { return Find(pid, "Window Class", "Iris"); }
    public static IntPtr TrayFor(uint pid) { return Find(pid, "ceri-tray", "ceri tray"); }
}
'@

function Test-State([bool]$Visible) {
    $app.Refresh()
    if ($app.HasExited) { throw 'Iris exited during the diagnostic' }
    if ([IrisWindow]::TrayFor($app.Id) -eq [IntPtr]::Zero) { return $false }
    $window = [IrisWindow]::MainFor($app.Id)
    if (!$Visible) { return $window -eq [IntPtr]::Zero }
    return $window -ne [IntPtr]::Zero -and [IrisWindow]::IsWindowVisible($window) -and ![IrisWindow]::IsIconic($window)
}

function Assert-Responsive([bool]$Visible) {
    $window = if ($Visible) { [IrisWindow]::MainFor($app.Id) } else { [IrisWindow]::TrayFor($app.Id) }
    $result = [UIntPtr]::Zero
    # WM_NULL with SMTO_ABORTIFHUNG, outside the sampling period.
    if ([IrisWindow]::SendMessageTimeout($window, 0, [UIntPtr]::Zero, [IntPtr]::Zero, 2, 2000, [ref]$result) -eq [IntPtr]::Zero) {
        throw 'Iris window did not respond'
    }
}

function Record-Phase([string]$Phase, [bool]$Visible) {
    $timer = [Diagnostics.Stopwatch]::StartNew()
    while (!(Test-State $Visible)) {
        if ($timer.Elapsed.TotalSeconds -gt 20) { throw "Window state timed out: $Phase" }
        Start-Sleep -Milliseconds 100
    }
    Start-Sleep -Seconds 15
    Assert-Responsive $Visible
    $report = Measure-IdleMemory -RootId $app.Id -Phase $Phase -Samples 5 -IntervalMs 1000 -Verify {
        if (!(Test-State $Visible)) { throw "Window state changed during $Phase" }
        if (Get-Process -Name iris-engine -ErrorAction SilentlyContinue) { throw 'Unexpected engine' }
    }
    Assert-Responsive $Visible
    $report | ConvertTo-Json -Depth 9 -Compress
}

function Start-Iris([string]$Arguments) {
    $info = [Diagnostics.ProcessStartInfo]::new()
    $info.FileName = $exe
    $info.WorkingDirectory = $dir.FullName
    $info.Arguments = $Arguments
    $info.UseShellExecute = $false
    return [Diagnostics.Process]::Start($info)
}

function Show-Iris {
    # A normal second launch asks the original --tray process to reveal main.
    $other = Start-Iris ''
    try {
        if (!$other.WaitForExit(10000) -or $other.ExitCode -ne 0) { throw 'Single-instance reveal failed' }
    } finally {
        if (!$other.HasExited) { $other.Kill() }
        $other.Dispose()
    }
}

$os = Get-CimInstance Win32_OperatingSystem
Write-Output "$($os.Caption) $($os.Version); release UI only, engine absent; 15s settle, 5 samples 1s apart; private memory excludes shared pages"
$app = Start-Iris '--tray'
try {
    Record-Phase 'cold-tray' $false
    Show-Iris
    Record-Phase 'visible' $true
    $previous = [IrisWindow]::MainFor($app.Id)
    # WM_CLOSE, targeted only at the Iris main window in the original process.
    if ($previous -eq [IntPtr]::Zero -or ![IrisWindow]::PostMessage($previous, 0x10, [UIntPtr]::Zero, [IntPtr]::Zero)) {
        throw 'Could not request window close'
    }
    Record-Phase 'closed-to-tray' $false
    if ([IrisWindow]::IsWindow($previous)) { throw 'Main window was hidden instead of destroyed' }
    Show-Iris
    Record-Phase 'reopened' $true
} finally {
    # Closing the window intentionally leaves the app running.
    if (!$app.HasExited) { $app.Kill() }
    $app.Dispose()
}
