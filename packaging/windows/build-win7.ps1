<#
.SYNOPSIS
    构建兼容 Windows 7 SP1 / 10 / 11 的绿色单文件 unhold.exe（支持 x64 与 x86）
.DESCRIPTION
    当本地存在 YY-Thunks 与 VC-LTL 目录时自动注入链接器参数，将高版本 Win8/Win10 API 降级桥接至 Win7；
    亦支持配合 x86_64-win7-windows-msvc / i686-win7-windows-msvc target 使用。
.EXAMPLE
    .\packaging\windows\build-win7.ps1 -Arch x64 -YyThunksDir C:\deps\YY-Thunks -VcLtlDir C:\deps\VC-LTL
#>
param(
    [ValidateSet("x64", "x86")]
    [string]$Arch = "x64",
    [string]$YyThunksDir = $env:YY_THUNKS_DIR,
    [string]$VcLtlDir = $env:VC_LTL_DIR
)

$ErrorActionPreference = "Stop"
$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..\..")
Set-Location $RepoRoot

$Target = if ($Arch -eq "x64") { "x86_64-pc-windows-msvc" } else { "i686-pc-windows-msvc" }
$SubDir = if ($Arch -eq "x64") { "x64" } else { "x86" }
# 接入 YY-Thunks 需使用 MSVC link.exe（rust-lld 对 .obj 与 raw-dylib 重复导入符号严格报错）
$RustFlags = @("-C", "linker=link.exe", "-C", "target-feature=+crt-static")
if ($Arch -eq "x86") {
    $RustFlags += @("-C", "link-arg=/SAFESEH:NO")
}

if ($YyThunksDir -and (Test-Path $YyThunksDir)) {
    $ThunkObj = Join-Path $YyThunksDir "objs\$SubDir\YY_Thunks_for_Win7.obj"
    if (Test-Path $ThunkObj) {
        Write-Host "[build-win7] 注入 YY-Thunks: $ThunkObj"
        $RustFlags += @("-C", "link-arg=$ThunkObj")
    } else {
        Write-Warning "未找到 $ThunkObj，请检查 YY-Thunks 目录结构"
    }
}

if ($VcLtlDir -and (Test-Path $VcLtlDir)) {
    $LtlLib = Join-Path $VcLtlDir "TargetPlatform\6.1.7600.0\lib\$SubDir"
    if (Test-Path $LtlLib) {
        Write-Host "[build-win7] 注入 VC-LTL 库目录: $LtlLib"
        $RustFlags += @("-C", "link-arg=/LIBPATH:$LtlLib")
    }
}

$SubsystemVer = if ($Arch -eq "x64") { "6.01" } else { "6.01" }
$RustFlags += @("-C", "link-arg=/SUBSYSTEM:WINDOWS,$SubsystemVer")

$env:RUSTFLAGS = ($RustFlags -join " ")
Write-Host "[build-win7] 开始构建目标 $Target ..."
cargo build --release --target $Target -p unhold-app -p unhold-cli

$OutDir = Join-Path $RepoRoot "dist\windows-$Arch"
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
Copy-Item "target\$Target\release\unhold.exe" (Join-Path $OutDir "unhold.exe") -Force
Copy-Item "target\$Target\release\unhold-cli.exe" (Join-Path $OutDir "unhold-cli.exe") -Force
Write-Host "[build-win7] 构建完成，产物位于: $OutDir"
