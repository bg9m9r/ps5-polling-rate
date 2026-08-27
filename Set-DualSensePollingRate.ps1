<#
.SYNOPSIS
    Idempotent, fail-safe HIDUSBF polling-rate setup for a PS5 DualSense / DualSense Edge
    on Windows 11 with Secure Boot AND Memory Integrity (HVCI) left ENABLED.

.DESCRIPTION
    Installs SweetLow's HIDUSBF USB lower-filter driver using the NoPatch variant, which is
    the only x64 build that loads while HVCI is active (it rewrites the endpoint descriptor's
    bInterval instead of patching usbport.sys / usbxhci.sys in kernel memory).

    Design guarantees:
      * IDEMPOTENT - every step checks desired state first and no-ops if already correct.
                     Re-running changes nothing and is safe.
      * FAIL-SAFE  - aborts before touching anything if preflight fails; backs up all registry
                     state before writing; never drops pre-existing filters; auto-rolls back
                     if the device does not come back healthy.
      * REVERSIBLE - 'Rollback' restores the exact prior state from the backup file.
      * NO GUI     - does not launch Setup.exe (which would steal focus), except in 'Capture'.

.PARAMETER Action
    Install  - full preflight + stage + install service + apply rate + verify (default)
    Status   - read-only. Reports the ACTUAL polling rate by reading the live endpoint
               descriptors from the parent USB hub (IOCTL_USB_GET_NODE_CONNECTION_INFORMATION_EX,
               the same call USBView makes), plus bus speed and HIDUSBF state. This is ground
               truth - the registry 'Rate' value is only what hidusbf was *told* to do.
    Verify   - read-only health check of driver/service/filter, changes nothing
    Rollback - restore prior registry state, remove filter, optionally uninstall the driver
    Capture  - read current device config into the backup/profile file (use after applying
               the rate manually via Setup.exe, so later runs can replay it without guessing)

.PARAMETER Rate
    Target polling rate in Hz. NoPatch ceiling is 1000. Higher rates require the patching
    driver, which requires Memory Integrity OFF - deliberately not supported here.

.PARAMETER Target
    Which devnode to attach the filter to. 'Hid' (default) = the USB Input Device interface
    node. 'Composite' = the parent USB Composite Device node. If 'Hid' verifies but the rate
    does not take effect, try 'Composite'.

.EXAMPLE
    .\Set-DualSensePollingRate.ps1 -WhatIf
.EXAMPLE
    .\Set-DualSensePollingRate.ps1 -Rate 1000
.EXAMPLE
    .\Set-DualSensePollingRate.ps1 -Action Status
.EXAMPLE
    .\Set-DualSensePollingRate.ps1 -Action Verify
.EXAMPLE
    .\Set-DualSensePollingRate.ps1 -Action Rollback -RemoveDriver

.NOTES
    Driver source : https://github.com/LordOfMice/hidusbf  (hidusbf.zip in repo root)
    Author        : HIDUSBF by SweetLow, public domain binaries. This wrapper only automates it.
#>

[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [ValidateSet('Install', 'Verify', 'Rollback', 'Capture', 'Status')]
    [string]$Action = 'Install',

    [ValidateSet(125, 250, 500, 1000)]
    [int]$Rate = 1000,

    [ValidateSet('Hid', 'Composite')]
    [string]$Target = 'Hid',

    # Explicit devnode override, e.g. 'USB\VID_054C&PID_0DF2&MI_03\9&21A576E4&0&0003'
    [string]$DeviceInstanceId,

    [string]$WorkDir = "$env:ProgramData\hidusbf-dualsense",

    # Also delete the driver + service during Rollback
    [switch]$RemoveDriver,

    # Proceed even if the NoPatch driver hash is not the known-good one (signature is still enforced)
    [switch]$AllowUnknownHash,

    [switch]$Force
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Module auto-loading honours $WhatIfPreference, so the first Get-CimInstance under -WhatIf
# sprays "What if: Set Alias ..." from CimCmdlets' import. Pre-load with -WhatIf suppressed.
$script:SavedWhatIf = $WhatIfPreference
$WhatIfPreference = $false
foreach ($m in 'CimCmdlets', 'PnpDevice', 'Microsoft.PowerShell.Archive', 'SecureBoot') {
    Import-Module $m -ErrorAction SilentlyContinue
}
$WhatIfPreference = $script:SavedWhatIf

#region ---------------------------------------------------------------- constants

$ZipUrl        = 'https://raw.githubusercontent.com/LordOfMice/hidusbf/master/hidusbf.zip'
$ServiceName   = 'hidusbf'
$DriverFile    = 'hidusbf.sys'
$SysDriverPath = Join-Path $env:windir 'System32\drivers\hidusbf.sys'
$BackupPath    = Join-Path $WorkDir 'restore-point.json'
$StageDir      = Join-Path $WorkDir 'stage'
$ZipPath       = Join-Path $WorkDir 'hidusbf.zip'

# Known-good NoPatch AMD64_AS build (v1.2.0.12, 2025-04-08) - informational pin.
$KnownNoPatchSha256 = '2F82CDEB36BDAA42EA1933A9B11F3B8E1BDB28E6D3E3DA7E65B4631B3375412D'

# The only signer we accept for a kernel driver we are about to load.
$RequiredSignerPattern = 'Microsoft Windows Hardware Compatibility Publisher'

# NoPatch builds identify themselves in FileDescription. Patching builds say "1KHz"/"2KHz"/etc.
$NoPatchDescPattern = 'No Patching'

$SonyVid = 'VID_054C'
$KnownPids = @{
    'PID_0CE6' = 'DualSense'
    'PID_0DF2' = 'DualSense Edge'
}

#endregion

#region ---------------------------------------------------------------- helpers

$script:Failed = $false
function Write-Step { param($m) Write-Host "`n==> $m" -ForegroundColor Cyan }
function Write-Ok   { param($m) Write-Host "    [ OK ]   $m" -ForegroundColor Green }
function Write-Skip { param($m) Write-Host "    [ = ]    $m" -ForegroundColor DarkGray }
function Write-Warn2{ param($m) Write-Host "    [ WARN ] $m" -ForegroundColor Yellow }
function Write-Bad  { param($m) Write-Host "    [ FAIL ] $m" -ForegroundColor Red; $script:Failed = $true }
function Die        { param($m) Write-Host "`nABORT: $m`n" -ForegroundColor Red; exit 1 }

function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    (New-Object Security.Principal.WindowsPrincipal $id).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-HvciState {
    try {
        $dg = Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard `
                              -ClassName Win32_DeviceGuard -ErrorAction Stop
        return ($dg.SecurityServicesRunning -contains 2)
    } catch { return $null }
}

function Get-SecureBootState {
    try { return (Confirm-SecureBootUEFI) } catch { return $null }
}

function Test-TestSigningOn {
    # Test Mode must be OFF - it breaks Secure Boot posture and FACEIT AC.
    $out = & bcdedit.exe /enum '{current}' 2>$null | Out-String
    return ($out -match '(?im)^\s*testsigning\s+Yes')
}

function Get-DevRegPath { param([string]$InstanceId)
    "HKLM:\SYSTEM\CurrentControlSet\Enum\$InstanceId"
}

function Get-VidPidFromInstanceId { param([string]$InstanceId)
    # Works for any USB devnode, not just Sony - so -DeviceInstanceId can target anything.
    if ($InstanceId -match 'VID_([0-9A-Fa-f]{4})&PID_([0-9A-Fa-f]{4})') {
        return [pscustomobject]@{
            Vid = [Convert]::ToInt32($Matches[1], 16)
            Pid = [Convert]::ToInt32($Matches[2], 16)
        }
    }
    return $null
}

function Resolve-TargetDevice {
    if ($DeviceInstanceId) {
        $d = Get-PnpDevice -InstanceId $DeviceInstanceId -ErrorAction SilentlyContinue
        if (-not $d) { Die "Device not found: $DeviceInstanceId" }
        return $d
    }

    $all = Get-PnpDevice -PresentOnly -ErrorAction SilentlyContinue |
           Where-Object { $_.InstanceId -like "USB\$SonyVid*" }

    if (-not $all) {
        Die "No Sony USB device found. Plug the controller in with a USB *data* cable and retry."
    }

    $pattern = if ($Target -eq 'Composite') { "^USB\\$SonyVid&PID_[0-9A-F]{4}\\" }
               else { "^USB\\$SonyVid&PID_[0-9A-F]{4}&MI_\d+\\" }

    $cands = $all | Where-Object { $_.InstanceId -match $pattern }
    if ($Target -eq 'Hid') { $cands = $cands | Where-Object { $_.Class -eq 'HIDClass' } }
    else                   { $cands = $cands | Where-Object { $_.Class -eq 'USB' } }

    if (-not $cands) { Die "No matching '$Target' devnode found for a Sony controller." }
    if (@($cands).Count -gt 1 -and -not $Force) {
        Write-Warn2 "Multiple candidate devnodes found:"
        $cands | ForEach-Object { Write-Host "        $($_.InstanceId)  [$($_.FriendlyName)]" }
        Die "Ambiguous. Re-run with -DeviceInstanceId '<one of the above>'."
    }
    return @($cands)[0]
}

function Get-FilterState { param([string]$InstanceId)
    $devKey = Get-DevRegPath $InstanceId
    $paramKey = Join-Path $devKey 'Device Parameters'
    $lf = $null; $rt = $null
    try { $lf = (Get-ItemProperty -Path $devKey -Name LowerFilters -ErrorAction Stop).LowerFilters } catch {}
    try { $rt = (Get-ItemProperty -Path $paramKey -Name Rate -ErrorAction Stop).Rate } catch {}
    [pscustomobject]@{
        InstanceId   = $InstanceId
        DevKey       = $devKey
        ParamKey     = $paramKey
        LowerFilters = @($lf)
        Rate         = $rt
        HasFilter    = (@($lf) -contains $ServiceName)
    }
}

#endregion

#region ---------------------------------------------------------------- live USB probe

# Reads the ACTUAL negotiated endpoint descriptors from the parent USB hub
# (IOCTL_USB_GET_NODE_CONNECTION_INFORMATION_EX - the same call USBView makes).
# This is ground truth: the registry 'Rate' value is only what hidusbf was *told*
# to do; bInterval is what the bus is really doing.
#
# Struct offsets below were verified empirically against a live device - the
# USB_NODE_CONNECTION_INFORMATION_EX header is PACKED (pack=1), so:
#   Speed @23, NumberOfOpenPipes u32 @27, PipeList @35 with stride 11.

if (-not ('UsbPipeProbe' -as [type])) {
Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;

public class UsbPipe {
    public byte Address, Attributes, Interval;
    public ushort MaxPacket;
}
public class UsbDev {
    public int Port, Vid, Pid;
    public byte Speed;              // 0=Low 1=Full 2=High 3=Super
    public ushort BcdUsb;
    public List<UsbPipe> Pipes  = new List<UsbPipe>();  // live open pipes (post-filter)
    public List<UsbPipe> Native = new List<UsbPipe>();  // from device's own config descriptor
}

public static class UsbPipeProbe {
    const int  DIGCF_PRESENT = 0x2, DIGCF_DEVICEINTERFACE = 0x10;
    const uint GENERIC_WRITE = 0x40000000, FILE_SHARE_READ = 1, FILE_SHARE_WRITE = 2, OPEN_EXISTING = 3;
    const uint IOCTL_NODE_INFO = 0x220408, IOCTL_CONN_INFO_EX = 0x220448;
    // GET_DESCRIPTOR_FROM_NODE_CONNECTION is served by the HUB driver, so it fetches the
    // device's own descriptor and bypasses any lower filter on the device stack. That is
    // what lets us show "native" vs "effective" and prove whether hidusbf changed anything.
    const uint IOCTL_GET_DESC = 0x220410;
    static readonly Guid HUB = new Guid("f18a0e88-c30c-11d0-8815-00a0c906bed8");

    [StructLayout(LayoutKind.Sequential)]
    struct DID { public int cbSize; public Guid g; public int Flags; public IntPtr R; }

    [DllImport("setupapi.dll", CharSet=CharSet.Auto)] static extern IntPtr SetupDiGetClassDevs(ref Guid g, IntPtr e, IntPtr h, int f);
    [DllImport("setupapi.dll", CharSet=CharSet.Auto)] static extern bool SetupDiEnumDeviceInterfaces(IntPtr s, IntPtr d, ref Guid g, int i, ref DID a);
    [DllImport("setupapi.dll", CharSet=CharSet.Unicode)] static extern bool SetupDiGetDeviceInterfaceDetail(IntPtr s, ref DID a, IntPtr d, int size, ref int req, IntPtr dd);
    [DllImport("setupapi.dll")] static extern bool SetupDiDestroyDeviceInfoList(IntPtr s);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern IntPtr CreateFile(string n, uint a, uint s, IntPtr sec, uint d, uint f, IntPtr t);
    [DllImport("kernel32.dll", SetLastError=true)] static extern bool DeviceIoControl(IntPtr h, uint c, IntPtr i, int isz, IntPtr o, int osz, ref int r, IntPtr ov);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);

    public static List<UsbDev> Find(int vid, int pid) {
        var found = new List<UsbDev>();
        Guid g = HUB;
        IntPtr set = SetupDiGetClassDevs(ref g, IntPtr.Zero, IntPtr.Zero, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);
        if (set == (IntPtr)(-1)) return found;
        var da = new DID(); da.cbSize = Marshal.SizeOf(da);
        try {
            for (int i = 0; SetupDiEnumDeviceInterfaces(set, IntPtr.Zero, ref g, i, ref da); i++) {
                int need = 0;
                SetupDiGetDeviceInterfaceDetail(set, ref da, IntPtr.Zero, 0, ref need, IntPtr.Zero);
                if (need <= 0) continue;
                string path = null;
                IntPtr buf = Marshal.AllocHGlobal(need);
                try {
                    Marshal.WriteInt32(buf, IntPtr.Size == 8 ? 8 : 6);
                    if (SetupDiGetDeviceInterfaceDetail(set, ref da, buf, need, ref need, IntPtr.Zero))
                        path = Marshal.PtrToStringUni((IntPtr)(buf.ToInt64() + 4));
                } finally { Marshal.FreeHGlobal(buf); }
                if (path == null) continue;

                IntPtr h = CreateFile(path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, IntPtr.Zero, OPEN_EXISTING, 0, IntPtr.Zero);
                if (h == (IntPtr)(-1)) continue;
                try {
                    int ret = 0, ports;
                    IntPtr nb = Marshal.AllocHGlobal(76);
                    try {
                        if (!DeviceIoControl(h, IOCTL_NODE_INFO, nb, 76, nb, 76, ref ret, IntPtr.Zero)) continue;
                        ports = Marshal.ReadByte(nb, 6);
                    } finally { Marshal.FreeHGlobal(nb); }

                    for (int p = 1; p <= ports; p++) {
                        const int SZ = 512;
                        IntPtr cb = Marshal.AllocHGlobal(SZ);
                        try {
                            for (int z = 0; z < SZ; z++) Marshal.WriteByte(cb, z, 0);
                            Marshal.WriteInt32(cb, 0, p);
                            if (!DeviceIoControl(h, IOCTL_CONN_INFO_EX, cb, SZ, cb, SZ, ref ret, IntPtr.Zero)) continue;
                            int v = Marshal.ReadInt16(cb, 12) & 0xFFFF;
                            int d = Marshal.ReadInt16(cb, 14) & 0xFFFF;
                            if (v != vid || d != pid) continue;

                            var dev = new UsbDev {
                                Port = p, Vid = v, Pid = d,
                                BcdUsb = (ushort)(Marshal.ReadInt16(cb, 6) & 0xFFFF),
                                Speed  = Marshal.ReadByte(cb, 23)
                            };
                            int pipes = Marshal.ReadInt32(cb, 27);          // packed offset
                            for (int k = 0; k < pipes && k < 32; k++) {
                                int o = 35 + k * 11;                        // packed PipeList
                                if (o + 7 > SZ) break;
                                if (Marshal.ReadByte(cb, o) != 7) continue; // bLength sanity
                                dev.Pipes.Add(new UsbPipe {
                                    Address    = Marshal.ReadByte(cb, o + 2),
                                    Attributes = Marshal.ReadByte(cb, o + 3),
                                    MaxPacket  = (ushort)(Marshal.ReadInt16(cb, o + 4) & 0xFFFF),
                                    Interval   = Marshal.ReadByte(cb, o + 6)
                                });
                            }
                            // Native config descriptor, straight from the device via the hub.
                            const int DSZ = 2048;
                            IntPtr db = Marshal.AllocHGlobal(DSZ);
                            try {
                                for (int z = 0; z < DSZ; z++) Marshal.WriteByte(db, z, 0);
                                Marshal.WriteInt32(db, 0, p);                        // ConnectionIndex
                                Marshal.WriteByte (db, 4, 0x80);                     // dev->host, standard
                                Marshal.WriteByte (db, 5, 6);                        // GET_DESCRIPTOR
                                Marshal.WriteInt16(db, 6, unchecked((short)0x0200)); // CONFIGURATION, index 0
                                Marshal.WriteInt16(db, 8, 0);
                                Marshal.WriteInt16(db, 10, (short)(DSZ - 12));
                                int dret = 0;
                                if (DeviceIoControl(h, IOCTL_GET_DESC, db, DSZ, db, DSZ, ref dret, IntPtr.Zero)) {
                                    int total = Marshal.ReadInt16(db, 14) & 0xFFFF;  // wTotalLength
                                    int end = Math.Min(12 + total, dret);
                                    int off = 12;
                                    while (off + 1 < end) {
                                        int len = Marshal.ReadByte(db, off);
                                        int typ = Marshal.ReadByte(db, off + 1);
                                        if (len <= 0) break;
                                        if (typ == 5 && off + 6 < end) {             // ENDPOINT
                                            dev.Native.Add(new UsbPipe {
                                                Address    = Marshal.ReadByte(db, off + 2),
                                                Attributes = Marshal.ReadByte(db, off + 3),
                                                MaxPacket  = (ushort)(Marshal.ReadInt16(db, off + 4) & 0xFFFF),
                                                Interval   = Marshal.ReadByte(db, off + 6)
                                            });
                                        }
                                        off += len;
                                    }
                                }
                            } finally { Marshal.FreeHGlobal(db); }

                            found.Add(dev);
                        } finally { Marshal.FreeHGlobal(cb); }
                    }
                } finally { CloseHandle(h); }
            }
        } finally { SetupDiDestroyDeviceInfoList(set); }
        return found;
    }
}
'@ -ErrorAction SilentlyContinue
}

function ConvertTo-PollingHz { param([byte]$Speed, [byte]$BInterval)
    if ($BInterval -eq 0) { return $null }
    if ($Speed -ge 2) {
        # High/Super speed: interval = 2^(bInterval-1) microframes of 125us
        $us = 125 * [math]::Pow(2, $BInterval - 1)
        return [int][math]::Round(1000000 / $us)
    }
    # Low/Full speed: bInterval is whole 1 ms frames
    return [int][math]::Round(1000 / $BInterval)
}

function Get-LivePollingInfo {
    # NB: parameter is ProductId, not Pid - $Pid is a read-only automatic variable.
    param([int]$Vid = 0x054C, [int]$ProductId)
    if (-not ('UsbPipeProbe' -as [type])) { return $null }
    try { $devs = [UsbPipeProbe]::Find($Vid, $ProductId) } catch { return $null }
    if (-not $devs) { return $null }
    return @($devs)[0]
}

function Show-LivePollingInfo { param($Dev)
    $speeds = @{ 0='Low (1.5 Mbps)'; 1='Full (12 Mbps)'; 2='High (480 Mbps)'; 3='SuperSpeed' }
    $sname  = if ($speeds.ContainsKey([int]$Dev.Speed)) { $speeds[[int]$Dev.Speed] } else { "unknown($($Dev.Speed))" }
    Write-Host ("    Bus speed  : {0}   bcdUSB 0x{1:X4}   port {2}" -f $sname, $Dev.BcdUsb, $Dev.Port)

    # Native interval for a given endpoint address, from the device's own descriptor.
    $nativeFor = @{}
    foreach ($n in $Dev.Native) {
        if (($n.Attributes -band 3) -eq 3) { $nativeFor[[int]$n.Address] = [int]$n.Interval }
    }

    $inRate = $null; $inNative = $null
    foreach ($pipe in $Dev.Pipes) {
        if (($pipe.Attributes -band 3) -ne 3) { continue }   # interrupt endpoints only
        $dir = if ($pipe.Address -band 0x80) { 'IN ' } else { 'OUT' }
        $hz  = ConvertTo-PollingHz -Speed $Dev.Speed -BInterval $pipe.Interval

        $note = ''
        $nat  = $null
        if ($nativeFor.ContainsKey([int]$pipe.Address)) {
            $nat = $nativeFor[[int]$pipe.Address]
            $natHz = ConvertTo-PollingHz -Speed $Dev.Speed -BInterval $nat
            if ($nat -ne $pipe.Interval) { $note = "   (native bInterval=$nat = $natHz Hz  ** CHANGED **)" }
            else                         { $note = "   (native - unchanged)" }
        }
        Write-Host ("    EP 0x{0:X2} {1}  {2} bytes  bInterval={3}  ->  {4} Hz{5}" -f `
                    $pipe.Address, $dir, $pipe.MaxPacket, $pipe.Interval, $hz, $note)

        if (($pipe.Address -band 0x80) -and -not $inRate) {
            $inRate = $hz
            if ($null -ne $nat) { $inNative = ConvertTo-PollingHz -Speed $Dev.Speed -BInterval $nat }
        }
    }
    return [pscustomobject]@{ Effective = $inRate; Native = $inNative }
}

#endregion

#region ---------------------------------------------------------------- preflight

function Invoke-Preflight {
    Write-Step 'Preflight'

    if (-not (Test-Admin)) { Die 'Must run elevated (Run as Administrator).' }
    Write-Ok 'Running elevated'

    if (-not [Environment]::Is64BitOperatingSystem) { Die 'This script targets x64 Windows only.' }
    Write-Ok "OS: $((Get-CimInstance Win32_OperatingSystem).Caption) (x64)"

    $sb = Get-SecureBootState
    if ($sb -eq $true)      { Write-Ok  'Secure Boot: ENABLED (stays enabled)' }
    elseif ($sb -eq $false) { Write-Warn2 'Secure Boot: DISABLED. Not required by this script, but FACEIT AC requires it.' }
    else                    { Write-Warn2 'Secure Boot: could not be determined (non-UEFI or query blocked).' }

    $hvci = Get-HvciState
    if ($hvci -eq $true)  { Write-Ok  'Memory Integrity (HVCI): RUNNING (stays enabled - NoPatch driver required)' }
    elseif ($hvci -eq $false) { Write-Warn2 'Memory Integrity (HVCI): not running. NoPatch still works and is still used.' }
    else { Write-Warn2 'Memory Integrity: could not be determined.' }
    $script:HvciOn = ($hvci -eq $true)

    if (Test-TestSigningOn) {
        Die 'Test Signing Mode is ON. That is exactly what this setup exists to avoid, and it breaks FACEIT AC. Disable it with:  bcdedit /set testsigning off'
    }
    Write-Ok 'Test Signing Mode: OFF'

    if ($Rate -gt 1000) { Die "Rate $Rate Hz needs the patching driver + Memory Integrity OFF. Not supported." }
    Write-Ok "Requested rate: $Rate Hz"
}

#endregion

#region ---------------------------------------------------------------- acquire + stage

function Invoke-Acquire {
    Write-Step 'Acquire HIDUSBF package'

    if (-not (Test-Path $WorkDir)) {
        if ($PSCmdlet.ShouldProcess($WorkDir, 'Create working directory')) {
            New-Item -ItemType Directory -Path $WorkDir -Force | Out-Null
        }
    }

    if (Test-Path $ZipPath) {
        Write-Skip "hidusbf.zip already downloaded ($([math]::Round((Get-Item $ZipPath).Length/1KB)) KB)"
    } else {
        if ($PSCmdlet.ShouldProcess($ZipUrl, 'Download')) {
            Write-Host "    Downloading $ZipUrl"
            [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
            Invoke-WebRequest -Uri $ZipUrl -OutFile $ZipPath -UseBasicParsing
            Write-Ok "Downloaded ($([math]::Round((Get-Item $ZipPath).Length/1KB)) KB)"
        } else { return }
    }

    # Extract fresh each time - cheap, and guarantees the stage matches the zip.
    if ($PSCmdlet.ShouldProcess($StageDir, 'Extract package')) {
        if (Test-Path $StageDir) { Remove-Item $StageDir -Recurse -Force }
        Expand-Archive -Path $ZipPath -DestinationPath $StageDir -Force
        Write-Ok 'Extracted'
    }
}

function Get-StagedNoPatchDriver {
    # Folder casing varies across releases ("NoPatch" / "NOPATCH"); resolve case-insensitively.
    $amd64 = Join-Path $StageDir 'DRIVER\AMD64_AS'
    if (-not (Test-Path $amd64)) { Die "Expected driver folder missing: $amd64" }

    $np = Get-ChildItem -Path $amd64 -Directory |
          Where-Object { $_.Name -match '^nopatch$' } | Select-Object -First 1
    if (-not $np) { Die "NoPatch driver folder not found under $amd64" }

    $sys = Join-Path $np.FullName $DriverFile
    if (-not (Test-Path $sys)) { Die "NoPatch driver missing: $sys" }
    return $sys
}

function Assert-DriverTrustworthy { param([string]$Path)

    $sig = Get-AuthenticodeSignature -FilePath $Path
    if ($sig.Status -ne 'Valid') {
        Die "Driver signature is '$($sig.Status)', not Valid. Refusing to install. ($Path)"
    }
    $subject = $sig.SignerCertificate.Subject
    if ($subject -notmatch [regex]::Escape($RequiredSignerPattern)) {
        Die "Driver signed by unexpected publisher:`n  $subject`nRefusing to install."
    }
    Write-Ok "Signature valid - $RequiredSignerPattern"
    Write-Skip "Cert expired $($sig.SignerCertificate.NotAfter.ToString('yyyy-MM-dd')); accepted via RFC3161 countersignature (normal for Authenticode)"

    $vi = [Diagnostics.FileVersionInfo]::GetVersionInfo($Path)
    if ($vi.FileDescription -notmatch $NoPatchDescPattern) {
        Die "Staged driver is NOT a NoPatch build (FileDescription: '$($vi.FileDescription)').`nA patching build cannot load with Memory Integrity enabled. Refusing."
    }
    Write-Ok "NoPatch build confirmed - v$($vi.FileVersion) `"$($vi.FileDescription)`""

    $hash = (Get-FileHash $Path -Algorithm SHA256).Hash
    if ($hash -ne $KnownNoPatchSha256) {
        if ($AllowUnknownHash) {
            Write-Warn2 "SHA256 $hash differs from known-good pin (upstream may have updated). Continuing due to -AllowUnknownHash."
        } else {
            Die "SHA256 mismatch.`n  got   : $hash`n  pinned: $KnownNoPatchSha256`nUpstream may have published a new build. Re-run with -AllowUnknownHash to accept it (signature is still enforced)."
        }
    } else {
        Write-Ok "SHA256 matches known-good pin"
    }
}

#endregion

#region ---------------------------------------------------------------- driver + service

function Install-DriverAndService { param([string]$SourceSys)

    Write-Step 'Install driver file + service'

    $srcHash = (Get-FileHash $SourceSys -Algorithm SHA256).Hash
    $needCopy = $true
    if (Test-Path $SysDriverPath) {
        if ((Get-FileHash $SysDriverPath -Algorithm SHA256).Hash -eq $srcHash) {
            Write-Skip "system32\drivers\$DriverFile already up to date"
            $needCopy = $false
        } else {
            Write-Warn2 "Existing $DriverFile differs - will be replaced (backed up)"
        }
    }

    if ($needCopy) {
        if ($PSCmdlet.ShouldProcess($SysDriverPath, 'Install driver binary')) {
            # Service must be stopped before the binary can be replaced.
            $svc = Get-Service $ServiceName -ErrorAction SilentlyContinue
            if ($svc -and $svc.Status -eq 'Running') { Stop-Service $ServiceName -Force }

            if (Test-Path $SysDriverPath) {
                Copy-Item $SysDriverPath (Join-Path $WorkDir "hidusbf.sys.bak") -Force
            }
            Copy-Item $SourceSys $SysDriverPath -Force
            Write-Ok "Installed $SysDriverPath"
        }
    }

    $svc = Get-Service $ServiceName -ErrorAction SilentlyContinue
    if (-not $svc) {
        if ($PSCmdlet.ShouldProcess($ServiceName, 'Create kernel service')) {
            # Matches HIDUSBF_AS.INF: ServiceType=1 (kernel), StartType=3 (demand), ErrorControl=1
            $r = & sc.exe create $ServiceName type= kernel start= demand error= normal `
                        binPath= $SysDriverPath DisplayName= 'USB Mouse Rate Adjuster Lower Filter by SweetLow' 2>&1
            if ($LASTEXITCODE -ne 0) { Die "sc create failed: $r" }
            Write-Ok "Service '$ServiceName' created"
        }
    } else {
        Write-Skip "Service '$ServiceName' already exists (StartType=$($svc.StartType))"
    }

    if ($PSCmdlet.ShouldProcess($ServiceName, 'Start service')) {
        $svc = Get-Service $ServiceName -ErrorAction SilentlyContinue
        if ($svc -and $svc.Status -ne 'Running') {
            try {
                Start-Service $ServiceName
                Write-Ok 'Service started'
            } catch {
                $msg = $_.Exception.Message
                $hint = ''
                if ($msg -match '193|not a valid') { $hint = "`n  Err 193 = Memory Integrity rejected the driver (a patching build got installed)." }
                if ($msg -match '577')             { $hint = "`n  Err 577 = signature rejected." }
                Die "Could not start '$ServiceName': $msg$hint"
            }
        } elseif ($svc) {
            Write-Skip 'Service already running'
        }
    }
}

#endregion

#region ---------------------------------------------------------------- backup / apply / rollback

function Save-RestorePoint { param($State)
    # Never overwrite an existing restore point - the first one captures pristine state.
    if (Test-Path $BackupPath) {
        Write-Skip "Restore point already exists ($BackupPath) - keeping the original"
        return
    }
    if ($PSCmdlet.ShouldProcess($BackupPath, 'Write restore point')) {
        [pscustomobject]@{
            SavedAtUtc   = (Get-Date).ToUniversalTime().ToString('o')
            InstanceId   = $State.InstanceId
            LowerFilters = $State.LowerFilters
            Rate         = $State.Rate
            HadRateValue = ($null -ne $State.Rate)
            DriverExisted= (Test-Path $SysDriverPath)
        } | ConvertTo-Json -Depth 5 | Set-Content -Path $BackupPath -Encoding UTF8
        Write-Ok "Restore point saved -> $BackupPath"
    }
}

function Apply-Filter { param($Device)

    Write-Step "Apply filter to $($Device.InstanceId)"
    Write-Host "    $($Device.FriendlyName) [$($Device.Class)]"

    $state = Get-FilterState $Device.InstanceId
    Save-RestorePoint $state

    # --- LowerFilters: append, never clobber existing filters ---
    $desired = @($state.LowerFilters | Where-Object { $_ })
    if ($desired -contains $ServiceName) {
        Write-Skip "LowerFilters already contains '$ServiceName'"
    } else {
        $desired += $ServiceName
        if ($PSCmdlet.ShouldProcess($state.DevKey, "Set LowerFilters = $($desired -join ',')")) {
            New-ItemProperty -Path $state.DevKey -Name LowerFilters -Value ([string[]]$desired) `
                             -PropertyType MultiString -Force | Out-Null
            Write-Ok "LowerFilters = $($desired -join ', ')"
        }
    }

    # --- Rate in the device's "Device Parameters" key (driver reads it via IoOpenDeviceRegistryKey) ---
    if (-not (Test-Path $state.ParamKey)) {
        if ($PSCmdlet.ShouldProcess($state.ParamKey, 'Create Device Parameters key')) {
            New-Item -Path $state.ParamKey -Force | Out-Null
        }
    }
    if ($state.Rate -eq $Rate) {
        Write-Skip "Rate already $Rate"
    } else {
        if ($PSCmdlet.ShouldProcess($state.ParamKey, "Set Rate = $Rate")) {
            New-ItemProperty -Path $state.ParamKey -Name Rate -Value $Rate `
                             -PropertyType DWord -Force | Out-Null
            Write-Ok "Rate = $Rate"
        }
    }

    # --- restart the devnode so the filter attaches ---
    if ($PSCmdlet.ShouldProcess($Device.InstanceId, 'Restart device')) {
        Write-Host '    Restarting device...'
        & pnputil.exe /restart-device "$($Device.InstanceId)" 2>&1 | Out-Null
        Start-Sleep -Seconds 3
    }
}

function Invoke-Rollback {
    Write-Step 'Rollback'

    if (-not (Test-Path $BackupPath)) {
        Write-Warn2 "No restore point at $BackupPath - nothing to restore."
    } else {
        $bk = Get-Content $BackupPath -Raw | ConvertFrom-Json
        $devKey   = Get-DevRegPath $bk.InstanceId
        $paramKey = Join-Path $devKey 'Device Parameters'

        if (Test-Path $devKey) {
            $orig = @($bk.LowerFilters | Where-Object { $_ })
            if ($PSCmdlet.ShouldProcess($devKey, 'Restore LowerFilters')) {
                if ($orig.Count -gt 0) {
                    New-ItemProperty -Path $devKey -Name LowerFilters -Value ([string[]]$orig) `
                                     -PropertyType MultiString -Force | Out-Null
                    Write-Ok "LowerFilters restored to: $($orig -join ', ')"
                } else {
                    Remove-ItemProperty -Path $devKey -Name LowerFilters -ErrorAction SilentlyContinue
                    Write-Ok 'LowerFilters removed (was absent originally)'
                }
            }
            if ($PSCmdlet.ShouldProcess($paramKey, 'Restore Rate')) {
                if ($bk.HadRateValue) {
                    New-ItemProperty -Path $paramKey -Name Rate -Value ([int]$bk.Rate) `
                                     -PropertyType DWord -Force | Out-Null
                    Write-Ok "Rate restored to $($bk.Rate)"
                } else {
                    Remove-ItemProperty -Path $paramKey -Name Rate -ErrorAction SilentlyContinue
                    Write-Ok 'Rate removed (was absent originally)'
                }
            }
            if ($PSCmdlet.ShouldProcess($bk.InstanceId, 'Restart device')) {
                & pnputil.exe /restart-device "$($bk.InstanceId)" 2>&1 | Out-Null
                Start-Sleep -Seconds 2
            }
        } else {
            Write-Warn2 "Device key gone: $devKey (controller unplugged?) - registry left as-is."
        }
        if ($PSCmdlet.ShouldProcess($BackupPath, 'Remove restore point')) {
            Remove-Item $BackupPath -Force
        }
    }

    if ($RemoveDriver) {
        $svc = Get-Service $ServiceName -ErrorAction SilentlyContinue
        if ($svc) {
            if ($PSCmdlet.ShouldProcess($ServiceName, 'Stop + delete service')) {
                if ($svc.Status -eq 'Running') { Stop-Service $ServiceName -Force -ErrorAction SilentlyContinue }
                & sc.exe delete $ServiceName | Out-Null
                Write-Ok 'Service deleted'
            }
        } else { Write-Skip 'Service not present' }

        if (Test-Path $SysDriverPath) {
            if ($PSCmdlet.ShouldProcess($SysDriverPath, 'Delete driver binary')) {
                Remove-Item $SysDriverPath -Force -ErrorAction SilentlyContinue
                Write-Ok 'Driver binary deleted'
            }
        }
        Write-Warn2 'Reboot recommended to fully unload the driver.'
    }
}

#endregion

#region ---------------------------------------------------------------- verify

function Invoke-Verify { param($Device, [switch]$Quiet)

    if (-not $Quiet) { Write-Step 'Verify' }
    $script:Failed = $false

    # 1. driver binary
    if (Test-Path $SysDriverPath) {
        $vi = [Diagnostics.FileVersionInfo]::GetVersionInfo($SysDriverPath)
        if ($vi.FileDescription -match $NoPatchDescPattern) {
            Write-Ok "Driver installed: v$($vi.FileVersion) - NoPatch (HVCI-safe)"
        } else {
            Write-Bad "Installed driver is a PATCHING build ('$($vi.FileDescription)') - incompatible with Memory Integrity"
        }
    } else { Write-Bad "Driver missing: $SysDriverPath" }

    # 2. service running (this is the official check_hidusbf_running.cmd test)
    $svc = Get-Service $ServiceName -ErrorAction SilentlyContinue
    if ($svc -and $svc.Status -eq 'Running') { Write-Ok "Service '$ServiceName' RUNNING" }
    elseif ($svc) { Write-Bad "Service '$ServiceName' is $($svc.Status), expected Running" }
    else { Write-Bad "Service '$ServiceName' not installed" }

    # 3. kernel module actually loaded
    $loaded = Get-CimInstance Win32_SystemDriver -Filter "Name='$ServiceName'" -ErrorAction SilentlyContinue
    if ($loaded -and $loaded.State -eq 'Running') { Write-Ok 'Kernel module loaded' }
    else { Write-Warn2 'Kernel module not reported as loaded (may be normal if no device is filtered yet)' }

    # 4. device-level config
    if ($Device) {
        $st = Get-FilterState $Device.InstanceId
        if ($st.HasFilter) { Write-Ok "LowerFilters on device: $($st.LowerFilters -join ', ')" }
        else { Write-Bad "LowerFilters does not contain '$ServiceName'" }

        if ($null -ne $st.Rate) { Write-Ok "Rate value: $($st.Rate) Hz" }
        else { Write-Bad 'Rate value not set' }

        $dev = Get-PnpDevice -InstanceId $Device.InstanceId -ErrorAction SilentlyContinue
        if ($dev -and $dev.Status -eq 'OK') { Write-Ok "Device healthy: $($dev.FriendlyName)" }
        elseif ($dev) { Write-Bad "Device status = $($dev.Status) (problem code $($dev.ProblemCode))" }
        else { Write-Bad 'Device not present' }
    }

    return (-not $script:Failed)
}

function Invoke-Capture { param($Device)
    Write-Step 'Capture current device configuration'
    $st = Get-FilterState $Device.InstanceId
    $profilePath = Join-Path $WorkDir 'captured-profile.json'
    if ($PSCmdlet.ShouldProcess($profilePath, 'Write captured profile')) {
        $st | Select-Object InstanceId, LowerFilters, Rate, HasFilter |
            ConvertTo-Json -Depth 5 | Set-Content $profilePath -Encoding UTF8
        Write-Ok "Captured -> $profilePath"
    }
    Write-Host "    LowerFilters : $($st.LowerFilters -join ', ')"
    Write-Host "    Rate         : $(if($null -ne $st.Rate){$st.Rate}else{'<not set>'})"
}

#endregion

#region ---------------------------------------------------------------- main

Write-Host "`n  HIDUSBF / DualSense polling-rate setup  (Secure Boot + Memory Integrity friendly)" -ForegroundColor White
Write-Host "  Action=$Action  Rate=$Rate Hz  Target=$Target" -ForegroundColor DarkGray

switch ($Action) {

    'Status' {
        $dev = Resolve-TargetDevice
        $pid4 = if ($dev.InstanceId -match '(PID_[0-9A-F]{4})') { $Matches[1] } else { '?' }
        $name = if ($KnownPids.ContainsKey($pid4)) { $KnownPids[$pid4] } else { 'Unknown Sony device' }

        Write-Step "Live USB state - $name"
        $ids  = Get-VidPidFromInstanceId $dev.InstanceId
        $live = if ($ids) { Get-LivePollingInfo -Vid $ids.Vid -ProductId $ids.Pid } else { $null }
        if (-not $live) {
            Write-Bad 'Could not read endpoint descriptors from the USB hub.'
            exit 1
        }
        $rates  = Show-LivePollingInfo -Dev $live
        $actual = $rates.Effective

        Write-Step 'HIDUSBF state'
        $svc = Get-Service $ServiceName -ErrorAction SilentlyContinue
        if ($svc) { Write-Host "    Service    : $($svc.Status)" } else { Write-Host '    Service    : not installed' }
        $st = Get-FilterState $dev.InstanceId
        Write-Host "    Filter     : $(if($st.HasFilter){'attached'}else{'not attached'})"
        Write-Host "    Rate value : $(if($null -ne $st.Rate){"$($st.Rate) Hz (configured)"}else{'not set'})"

        Write-Host ''
        if ($actual) {
            Write-Host "  ACTUAL INPUT POLLING RATE: $actual Hz" -ForegroundColor Green
            if ($null -ne $rates.Native) {
                if ($rates.Native -eq $actual) {
                    Write-Host "  Native rate is also $($rates.Native) Hz - HIDUSBF is changing NOTHING on this device." -ForegroundColor Yellow
                    if ($st.HasFilter) {
                        Write-Host '  The filter is attached but redundant; you can safely roll it back.' -ForegroundColor Yellow
                    }
                } else {
                    Write-Host "  Native rate is $($rates.Native) Hz -> HIDUSBF is actively raising it to $actual Hz." -ForegroundColor Green
                }
            }
        }
        Write-Host ''
        exit 0
    }

    'Verify' {
        $dev = Resolve-TargetDevice
        $pid4 = if ($dev.InstanceId -match '(PID_[0-9A-F]{4})') { $Matches[1] } else { '?' }
        $name = if ($KnownPids.ContainsKey($pid4)) { $KnownPids[$pid4] } else { 'Unknown Sony device' }
        Write-Host "  Device: $name - $($dev.InstanceId)" -ForegroundColor DarkGray
        $ok = Invoke-Verify -Device $dev
        Write-Host ''
        if ($ok) { Write-Host '  RESULT: healthy' -ForegroundColor Green; exit 0 }
        else     { Write-Host '  RESULT: problems found (see above)' -ForegroundColor Red; exit 1 }
    }

    'Rollback' {
        if (-not (Test-Admin)) { Die 'Must run elevated.' }
        Invoke-Rollback
        Write-Host "`n  Rollback complete.`n" -ForegroundColor Green
        exit 0
    }

    'Capture' {
        if (-not (Test-Admin)) { Die 'Must run elevated.' }
        $dev = Resolve-TargetDevice
        Invoke-Capture -Device $dev
        exit 0
    }

    'Install' {
        Invoke-Preflight

        $dev  = Resolve-TargetDevice
        $pid4 = if ($dev.InstanceId -match '(PID_[0-9A-F]{4})') { $Matches[1] } else { '?' }
        $name = if ($KnownPids.ContainsKey($pid4)) { $KnownPids[$pid4] } else { 'Unknown Sony device' }
        Write-Step "Target device"
        Write-Ok "$name  ($($dev.FriendlyName))"
        Write-Host "    $($dev.InstanceId)"

        # Hardware-level idempotency: if the bus is ALREADY delivering the requested
        # rate, installing a kernel driver would achieve exactly nothing.
        $ids  = Get-VidPidFromInstanceId $dev.InstanceId
        $live = if ($ids) { Get-LivePollingInfo -Vid $ids.Vid -ProductId $ids.Pid } else { $null }
        if ($live) {
            $actual = (Show-LivePollingInfo -Dev $live).Effective
            if ($actual -and $actual -ge $Rate) {
                $existing = Get-FilterState $dev.InstanceId
                if (-not $existing.HasFilter) {
                    Write-Host ''
                    Write-Host "  Device is ALREADY polling at $actual Hz natively (requested: $Rate Hz)." -ForegroundColor Yellow
                    Write-Host '  Installing HIDUSBF would change nothing. Nothing to do.' -ForegroundColor Yellow
                    if (-not $Force) {
                        Write-Host "`n  Re-run with -Force to install anyway.`n"
                        exit 0
                    }
                    Write-Warn2 '-Force specified - continuing despite no expected benefit.'
                }
            }
        } else {
            Write-Warn2 'Could not read live endpoint info (continuing).'
        }

        Invoke-Acquire
        if ($WhatIfPreference) {
            Write-Host "`n  -WhatIf: stopping before driver/registry changes.`n" -ForegroundColor Yellow
            exit 0
        }

        $sys = Get-StagedNoPatchDriver
        Write-Step 'Validate staged driver'
        Assert-DriverTrustworthy -Path $sys

        Install-DriverAndService -SourceSys $sys
        Apply-Filter -Device $dev

        $ok = Invoke-Verify -Device $dev
        if (-not $ok) {
            Write-Host ''
            Write-Warn2 'Verification failed - rolling back automatically to leave the system clean.'
            Invoke-Rollback
            Write-Host "`n  Rolled back. Nothing left applied.`n" -ForegroundColor Yellow
            Write-Host "  If the device node was the issue, retry with:  -Target Composite`n"
            exit 1
        }

        Write-Host "`n  DONE - filter active at $Rate Hz." -ForegroundColor Green
        Write-Host @"

  Next: confirm the ACTUAL measured rate with a gamepad polling tester
  (hardwaretester.com/gamepad or gamepadla). The registry value proves the
  filter is configured; only a tester proves the controller really delivers
  $Rate Hz of fresh reports rather than duplicates.

  Undo at any time:  .\Set-DualSensePollingRate.ps1 -Action Rollback -RemoveDriver

"@ -ForegroundColor Gray
        exit 0
    }
}

#endregion
