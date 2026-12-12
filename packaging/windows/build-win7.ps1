<#
.SYNOPSIS
    构建 Windows 便携版 unhold.exe 和 unhold-cli.exe（支持 x64 与 x86）
.DESCRIPTION
    当本地存在 YY-Thunks 与 VC-LTL 目录时自动注入链接器参数，将高版本 Win8/Win10 API 降级桥接至 Win7；
    CI 可直接指定下载解压后的 YY-Thunks 对象文件。
.EXAMPLE
    .\packaging\windows\build-win7.ps1 -Arch x64 -YyThunksDir C:\deps\YY-Thunks -VcLtlDir C:\deps\VC-LTL
#>
param(
    [ValidateSet("x64", "x86")]
    [string]$Arch = "x64",
    [string]$YyThunksDir = $env:YY_THUNKS_DIR,
    [string]$VcLtlDir = $env:VC_LTL_DIR,
    [string]$YyThunksObj
)

$ErrorActionPreference = "Stop"
$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..\..")

$Target = if ($Arch -eq "x64") { "x86_64-pc-windows-msvc" } else { "i686-pc-windows-msvc" }
# 接入 YY-Thunks 需使用 MSVC link.exe（rust-lld 对 .obj 与 raw-dylib 重复导入符号严格报错）
$RustFlags = @("-C", "linker=link.exe", "-C", "target-feature=+crt-static")
if ($Arch -eq "x86") {
    $RustFlags += @("-C", "link-arg=/SAFESEH:NO")
}

if (!$YyThunksObj -and $YyThunksDir) {
    $YyThunksObj = Join-Path $YyThunksDir "objs\$Arch\YY_Thunks_for_Win7.obj"
}
if ($YyThunksObj) {
    $ThunkObj = (Resolve-Path -LiteralPath $YyThunksObj).Path
    Write-Host "[build-win7] 注入 YY-Thunks: $ThunkObj"
    $RustFlags += @("-C", "link-arg=$ThunkObj")
}

if ($VcLtlDir) {
    $LtlLib = (Resolve-Path -LiteralPath (Join-Path $VcLtlDir "TargetPlatform\6.1.7600.0\lib\$Arch")).Path
    Write-Host "[build-win7] 注入 VC-LTL 库目录: $LtlLib"
    $RustFlags += @("-C", "link-arg=/LIBPATH:$LtlLib")
}

function Build-UnholdBinary($Package, $Binary, $Subsystem) {
    cargo rustc --release --locked --target $Target --target-dir target -p $Package --bin $Binary -- -C "link-arg=/SUBSYSTEM:$Subsystem,6.01"
    if ($LASTEXITCODE -ne 0) {
        throw "$Binary 构建失败，Cargo 退出码 $LASTEXITCODE"
    }
}

$PreviousFlags = $env:CARGO_ENCODED_RUSTFLAGS
Push-Location -LiteralPath $RepoRoot
try {
    # 使用参数分隔符保留依赖路径中的空格。子系统参数只传给最终的可执行文件。
    $env:CARGO_ENCODED_RUSTFLAGS = $RustFlags -join [char]31
    Build-UnholdBinary "unhold-app" "unhold" "WINDOWS"
    Build-UnholdBinary "unhold-cli" "unhold-cli" "CONSOLE"

    $OutDir = Join-Path $RepoRoot "dist\windows-$Arch"
    New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
    Copy-Item -LiteralPath "target\$Target\release\unhold.exe", "target\$Target\release\unhold-cli.exe" -Destination $OutDir -Force
    Write-Host "[build-win7] 构建完成，产物位于 $OutDir"
} finally {
    $env:CARGO_ENCODED_RUSTFLAGS = $PreviousFlags
    Pop-Location
}
