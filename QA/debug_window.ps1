$ErrorActionPreference='Stop'
$r=Split-Path -Parent $PSScriptRoot; $ev=Join-Path $PSScriptRoot 'evidence'
$tag='debug'+[DateTime]::UtcNow.ToString('HHmmssfff'); $log=Join-Path $ev 'debugger_ui.log'
$src=Join-Path $r 'MyNetworkChat.cpp'; $line=(Select-String -LiteralPath $src -SimpleMatch 'if (client == INVALID_SOCKET)').LineNumber
function Log([string]$s){Add-Content -LiteralPath $log -Value ("{0} {1}" -f [DateTime]::UtcNow.ToString('HH:mm:ss.fff'),$s) -Encoding UTF8}
Set-Content -LiteralPath $log -Value 'Visual Studio Insiders DTE, isolated Debug x64 process on loopback.' -Encoding UTF8
$dte=$null;$peer=$null;$childId=$null
$rows=@();$summary=[ordered]@{status='FAIL';file='MyNetworkChat.cpp';line=$line;condition='client != (SOCKET)-1';debug_sha256=(Get-FileHash (Join-Path $r 'x64\Debug\MyNetworkChat.exe')).Hash}
try {
    $dte=New-Object -ComObject 'VisualStudio.DTE.18.0'
    $dte.SuppressUI=$true;Log "Created dedicated VS $($dte.Version)"
    Log "Start isolated debugger without changing the user solution configuration."
    $dbg=$dte.Debugger
    $bps=$dbg.Breakpoints.Add('',$src,[int]$line,1,$summary.condition,1,'C++')
    Log "Breakpoint count=$($bps.Count); line=$line; condition=$($bps.Item(1).Condition)"
    $py='C:\Program Files\LibreOffice\program\python.exe'
    $peer=Start-Process -FilePath $py -ArgumentList @((Join-Path $PSScriptRoot 'debug_peer.py'),$tag) -PassThru -WindowStyle Hidden
    $pidPath=Join-Path $ev "$tag.pid"; for($i=0;$i -lt 100 -and !(Test-Path $pidPath);$i++){Start-Sleep -Milliseconds 100}
    $childId=[int](Get-Content $pidPath);Log "Target PID $childId"
    $target=$null;foreach($p in $dbg.LocalProcesses){if($p.ProcessID -eq $childId){$target=$p;break}}
    if(!$target){throw 'Cannot find dedicated test process'}
    $target.Attach();Log 'Attached native debugger.'
    Start-Sleep -Milliseconds 600
    Set-Content -LiteralPath (Join-Path $ev "$tag.go") -Value 'Trigger one local message'
    $end=[DateTime]::UtcNow.AddSeconds(25)
    while([DateTime]::UtcNow -lt $end){try { if($dbg.CurrentThread -and $dbg.CurrentStackFrame){break} }catch{};Start-Sleep -Milliseconds 180}
    if(!$dbg.CurrentStackFrame){throw "No breakpoint; mode=$($dbg.CurrentMode)"}
    $current=$dbg.CurrentThread;$summary.hit_thread=$current.ID
    $summary.frame=$dbg.CurrentStackFrame.FunctionName
    $summary.client=$dbg.GetExpression('client').Value
    Log "Hit thread=$($summary.hit_thread) frame=$($summary.frame) client=$($summary.client)"
    foreach($t in $dbg.CurrentProgram.Threads){
        $frames=@();foreach($f in $t.StackFrames){$frames += [string]$f.FunctionName}
        $rows += [ordered]@{tid=$t.ID;name=$t.Name;frames=$frames}
    }
    $summary.threads=$rows
    if(($summary.frame -notmatch 'TcpServer::run') -or !$rows.Count){throw 'Not paused at TcpServer::run'}
    try {
        $dte.ExecuteCommand("Debug.Threads")
        Start-Sleep -Milliseconds 700
        $h=[IntPtr]([Int64]$dte.MainWindow.HWnd)
        Add-Type -AssemblyName System.Drawing
        Add-Type -Namespace QAUI -Name Native -MemberDefinition @"
[System.Runtime.InteropServices.DllImport("user32.dll")] public static extern bool PrintWindow(System.IntPtr h,System.IntPtr dc,uint flags);
[System.Runtime.InteropServices.DllImport("user32.dll")] public static extern bool GetWindowRect(System.IntPtr h,out RECT rect);
public struct RECT { public int l,t,r,b; }
"@
        $rect=New-Object 'QAUI.Native+RECT'
        if(![QAUI.Native]::GetWindowRect($h,[ref]$rect)){throw 'No private debugger window rectangle'}
        $w=$rect.r-$rect.l;$height=$rect.b-$rect.t;if($w -lt 100 -or $height -lt 100){throw "Private window hidden: $w x $height"}
        $bmp=New-Object Drawing.Bitmap($w,$height);$g=[Drawing.Graphics]::FromImage($bmp);$dc=$g.GetHdc();$ok=[QAUI.Native]::PrintWindow($h,$dc,2);$g.ReleaseHdc($dc);$g.Dispose()
        $palette=New-Object 'Collections.Generic.HashSet[int]'
        for($yy=20;$yy -lt $height;$yy+=15){for($xx=10;$xx -lt $w;$xx+=15){[void]$palette.Add($bmp.GetPixel($xx,$yy).ToArgb())}}
        if($ok -and $palette.Count -gt 20){$png=Join-Path $ev 'ide-threads-original.png';$bmp.Save($png,[Drawing.Imaging.ImageFormat]::Png);Log "Private window captured $w x $height, $($palette.Count) sampled colors"}else{Log "Private window not drawn, no screenshot retained: $ok $($palette.Count) colors"};$bmp.Dispose()
    } catch {Log ("UI not available: " + $_.Exception.Message)}
    $dbg.Go($false);$peer.WaitForExit(13000)|Out-Null
    if(!($peer.HasExited -and $peer.ExitCode -eq 0)){throw "Peer did not exit after debugger was resumed"}
    $summary.status='PASS';Log 'Resumed and received expected protocol ACK.'
} catch {$summary.error=$_.Exception.Message;Log ("FAIL " + $_.InvocationInfo.PositionMessage + " " + $_.Exception.ToString())}
finally {
    if($dte){try{if($dte.Debugger.CurrentMode -ne 0){$dte.Debugger.DetachAll()}}catch{};try{$dte.Quit()}catch{}}
    if($childId){$left=Get-Process -Id $childId -ErrorAction SilentlyContinue;if($left -and $left.Path -eq (Join-Path $r 'x64\Debug\MyNetworkChat.exe')){Stop-Process -InputObject $left}}
    if($peer -and !$peer.HasExited){$peer.Kill()}
    $summary|ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $ev 'debugger_ui.json') -Encoding UTF8
}
$summary|ConvertTo-Json -Depth 2
if($summary.status -ne 'PASS'){exit 1}
