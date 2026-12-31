param(
    [switch]$Offline,
    [string]$Serial = ""
)

$ErrorActionPreference = "Stop"
$androidRoot = Split-Path -Parent $PSScriptRoot
Set-Location $androidRoot

$gradleArgs = @(":core:assembleDebugAndroidTest", "--no-daemon")
if ($Offline) { $gradleArgs += "--offline" }
& .\gradlew.bat @gradleArgs
if ($LASTEXITCODE -ne 0) { throw "assembleDebugAndroidTest failed" }

$apk = Join-Path $androidRoot "core\build\outputs\apk\androidTest\debug\core-debug-androidTest.apk"
if (-not (Test-Path -LiteralPath $apk)) { throw "test APK not found: $apk" }

$adb = "adb"
if ($Serial -ne "") { $adbArgs = @("-s", $Serial) } else { $adbArgs = @() }

& $adb @adbArgs wait-for-device
if ($LASTEXITCODE -ne 0) { throw "no Android device/emulator" }
$booted = (& $adb @adbArgs shell getprop sys.boot_completed).Trim()
if ($booted -ne "1") { throw "device is not fully booted" }

& $adb @adbArgs install -r -t $apk
if ($LASTEXITCODE -ne 0) { throw "adb install failed" }

$result = & $adb @adbArgs shell am instrument -w -r `
    com.tessera.core.test/androidx.test.runner.AndroidJUnitRunner 2>&1
$result | ForEach-Object { Write-Output $_ }
if ($result -match "FAILURES!!!") { throw "instrumentation tests failed" }
Write-Output "instrumentation-ok"
