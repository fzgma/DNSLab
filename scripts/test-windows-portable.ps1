param(
    [Parameter(Mandatory = $true)][string]$BuildDirectory,
    [string]$Configuration = ''
)
$ErrorActionPreference = 'Stop'

# 仅复制交付文件到临时目录，以系统 PATH 验证启动，再运行原构建目录的全部测试。
$dnslabBuild = (Resolve-Path -LiteralPath $BuildDirectory).Path
$dnslabPrograms = if ($Configuration) { Join-Path $dnslabBuild $Configuration } else { $dnslabBuild }
$dnslabCtest = (Get-Command ctest -CommandType Application | Select-Object -First 1).Source
$dnslabTemporary = Join-Path ([System.IO.Path]::GetTempPath()) ('dnslab-portable-' + [guid]::NewGuid())
$dnslabFiles = @('dnslab.exe', 'dnslab_tests.exe', 'dnslab_integration_tests.exe', 'report-v1.schema.json', 'report-v2.schema.json', 'diagnosis-v1.schema.json', 'diagnostic-profile-v1.schema.json', 'trace-v1.schema.json', 'mail-v1.schema.json')
$dnslabOriginalPath = $env:PATH
$dnslabStatus = 0
New-Item -ItemType Directory -Path $dnslabTemporary | Out-Null
try {
    foreach ($dnslabFile in $dnslabFiles) {
        Copy-Item -LiteralPath (Join-Path $dnslabPrograms $dnslabFile) -Destination $dnslabTemporary
    }
    $env:PATH = "$env:SystemRoot\System32;$env:SystemRoot"
    Push-Location -LiteralPath $dnslabTemporary
    try {
        & .\dnslab.exe --version
        if ($LASTEXITCODE -ne 0) { throw "独立运行主程序失败：$LASTEXITCODE" }
        foreach ($dnslabTest in @('dnslab_tests.exe', 'dnslab_integration_tests.exe')) {
            & (Join-Path $dnslabTemporary $dnslabTest) --list-tests > $null
            if ($LASTEXITCODE -ne 0) { throw "独立启动 $dnslabTest 失败：$LASTEXITCODE" }
        }
    } finally {
        Pop-Location
    }
    $dnslabLogs = Join-Path $dnslabBuild 'test-results'
    New-Item -ItemType Directory -Path $dnslabLogs -Force | Out-Null
    $dnslabArguments = @('--test-dir', $dnslabBuild, '--output-on-failure', '--no-tests=error')
    if ($Configuration) { $dnslabArguments += @('-C', $Configuration) }
    foreach ($dnslabLabel in @('smoke', 'unit', 'integration')) {
        & $dnslabCtest @dnslabArguments -L "^$dnslabLabel`$" `
            --output-log (Join-Path $dnslabLogs "$dnslabLabel.log") `
            --output-junit (Join-Path $dnslabLogs "$dnslabLabel.xml")
        if ($LASTEXITCODE -ne 0) { $dnslabStatus = 1 }
    }
} finally {
    $env:PATH = $dnslabOriginalPath
    # 只删除本次创建的固定文件及空目录，不递归清理其他路径。
    foreach ($dnslabFile in $dnslabFiles) {
        $dnslabTemporaryFile = Join-Path $dnslabTemporary $dnslabFile
        if (Test-Path -LiteralPath $dnslabTemporaryFile) { Remove-Item -LiteralPath $dnslabTemporaryFile }
    }
    Remove-Item -LiteralPath $dnslabTemporary
}
exit $dnslabStatus
