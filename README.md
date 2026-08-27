# PS5 Controller Polling Rate (HIDUSBF) — Secure Boot + Memory Integrity friendly

A PowerShell wrapper around [SweetLow's HIDUSBF](https://github.com/LordOfMice/hidusbf) that raises a
PlayStation controller's USB polling rate on **Windows 11 with Secure Boot AND Memory Integrity (HVCI)
left enabled** — no Test Mode, no `bcdedit`, no disabling Secure Boot.

It is **idempotent** (re-running changes nothing), **fail-safe** (aborts before touching anything if
preflight fails, backs up registry state, auto-rolls back if verification fails), and **GUI-free**
(never launches `SETUP.EXE`, so it won't steal focus out of a game).

---

## ⚠️ Read this first: you may not need it at all

Some controllers already poll at 1000 Hz natively. **Check before you install anything:**

```bash
powershell -NoProfile -ExecutionPolicy Bypass -File .\Set-DualSensePollingRate.ps1 -Action Status
```

This reads the **live endpoint descriptors from the USB hub** (`IOCTL_USB_GET_NODE_CONNECTION_INFORMATION_EX`
— the same call USBView makes) *and* fetches the device's own native config descriptor, then shows both:

```
==> Live USB state - DualSense Edge
    Bus speed  : High (480 Mbps)   bcdUSB 0x0200   port 2
    EP 0x84 IN   64 bytes  bInterval=4  ->  1000 Hz   (native - unchanged)
    EP 0x03 OUT  64 bytes  bInterval=6  ->  250 Hz   (native - unchanged)

  ACTUAL INPUT POLLING RATE: 1000 Hz
  Native rate is also 1000 Hz - HIDUSBF is changing NOTHING on this device.
```

`EP …  IN` is the one that matters — that's your input latency. If it already says 1000 Hz, stop here.

`Status` is read-only and needs no admin rights.

---

## What actually works, and what's unverified

Be honest with yourself about this table before installing a kernel driver.

| Device | Native USB rate | Does this help? |
|---|---|---|
| **DualSense Edge** (`PID_0DF2`) | **1000 Hz** — verified on real hardware | **No.** Already maxed. The filter attaches but changes nothing. |
| **DualSense** (`PID_0CE6`) | 250 Hz (`bInterval=6`, High Speed) | Expected 250 → 1000 Hz — **not verified on hardware** (see below) |
| DualShock 4 | varies | Detected automatically; unverified |
| Non-Sony controllers | — | Not auto-detected; use `-DeviceInstanceId` |

### The one honest caveat

Upstream's README scopes the HVCI-safe **NoPatch** driver to *"overclocking of **Full Speed** USB devices"*.
The DualSense family enumerates as **High Speed** (480 Mbps). On the Edge this never mattered, because the
Edge is already at 1000 Hz and the driver had nothing to do — so **this repo has not empirically proven that
NoPatch can raise a High Speed device's rate.**

The reasoning says it should: at High Speed a 1 ms interval (`bInterval=4`) is entirely spec-legal, so no
host-controller patching is required — the driver only has to rewrite the descriptor. But reasoning isn't
proof.

**You will know in one command.** After installing, run `-Action Status`. It compares native vs effective
and tells you plainly:

- `Native rate is 250 Hz -> HIDUSBF is actively raising it to 1000 Hz.` → it worked
- `Native rate is also 250 Hz - HIDUSBF is changing NOTHING on this device.` → it didn't; roll back

If it didn't work, `-Action Rollback -RemoveDriver` leaves no trace. Please open an issue with your
controller model either way.

---

## Requirements

- Windows 11 x64 (works on Windows 10 x64 too)
- Windows PowerShell 5.1 **or** PowerShell 7+ — both tested
- Admin rights for `Install` / `Rollback` (not for `Status`)
- Test Signing Mode **off** (the script hard-aborts if it's on — that's the whole point)
- Controller connected with a **data** USB cable, not a charge-only one

Secure Boot and Memory Integrity should stay **on**. The script never asks you to disable them.

---

## Usage

Every command needs `-NoProfile -ExecutionPolicy Bypass` — the bypass is **process-scoped** and does not
change your system's execution policy.

### 1. Check what you have (no admin needed)

```bash
powershell -NoProfile -ExecutionPolicy Bypass -File .\Set-DualSensePollingRate.ps1 -Action Status
```

### 2. Dry run — shows every step, changes nothing

```bash
powershell -NoProfile -ExecutionPolicy Bypass -File .\Set-DualSensePollingRate.ps1 -WhatIf
```

### 3. Install (elevated PowerShell)

```bash
powershell -NoProfile -ExecutionPolicy Bypass -File .\Set-DualSensePollingRate.ps1 -Rate 1000
```

Your controller will disconnect and reconnect for a few seconds — that's the device restart, not a failure.

If it's already at the requested rate, the script says so and **exits without installing anything**.
Use `-Force` to override that.

### 4. Confirm

```bash
powershell -NoProfile -ExecutionPolicy Bypass -File .\Set-DualSensePollingRate.ps1 -Action Status
```

### 5. Undo, completely

```bash
powershell -NoProfile -ExecutionPolicy Bypass -File .\Set-DualSensePollingRate.ps1 -Action Rollback -RemoveDriver
```

Restores the exact prior registry state from the backup, removes the filter, deletes the service and driver.
Reboot afterwards to fully unload the driver.

---

## Actions

| Action | Admin | What it does |
|---|---|---|
| `Install` *(default)* | yes | Preflight → download → verify signature → install NoPatch driver → apply rate → verify |
| `Status` | no | Live + native polling rate from the USB hub, plus HIDUSBF state |
| `Verify` | no | Health check of driver / service / filter / device |
| `Rollback` | yes | Restore prior state; `-RemoveDriver` also deletes driver + service |
| `Capture` | yes | Snapshot current device config to JSON (for replaying a `SETUP.EXE`-applied config headlessly) |

## Parameters

| Parameter | Default | Notes |
|---|---|---|
| `-Rate` | `1000` | One of `125`, `250`, `500`, `1000`. See "Why not 8000 Hz?" |
| `-Target` | `Hid` | `Hid` = USB Input Device interface node; `Composite` = parent composite node. Try `Composite` if `Hid` verifies but nothing changes. |
| `-DeviceInstanceId` | auto | Target any USB devnode explicitly, including non-Sony devices |
| `-WorkDir` | `%ProgramData%\hidusbf-dualsense` | Download/stage/backup location |
| `-RemoveDriver` | off | With `Rollback`, also delete driver + service |
| `-AllowUnknownHash` | off | Accept a NoPatch build whose SHA256 isn't the pinned one (signature is still enforced) |
| `-Force` | off | Install even when already at the target rate; resolve ambiguous devnodes |
| `-WhatIf` | off | Dry run |

---

## Why not 8000 Hz?

`-Rate` deliberately caps at 1000. Higher rates need HIDUSBF's **patching** driver, which live-patches
`usbport.sys` / `usbxhci.sys` in kernel memory — exactly what HVCI blocks. It fails with **error 193**.
`SETUP.EXE` says so itself: *"Patching versions of HIDUSBF.SYS are supported only for systems with
DISABLED Memory Integrity."*

So 8000 Hz means turning Memory Integrity off. If you play on FACEIT that's not a trade you can make —
FACEIT AC has required VBS/IOMMU since November 2025, so disabling it stops FACEIT launching entirely.

And it would almost certainly buy nothing anyway: gamepad firmware doesn't generate 8000 fresh reports
per second. Above the controller's internal rate you just get duplicates padding the gaps. 8 kHz is a
mouse-sensor spec.

---

## How it stays safe

- **Signature enforced.** Refuses to install unless Authenticode status is `Valid` *and* the signer is
  `Microsoft Windows Hardware Compatibility Publisher`. Hash-pinned to the known-good NoPatch build.
- **NoPatch enforced.** Upstream's default `AMD64_AS\hidusbf.sys` is byte-identical to the **1kHz patching**
  build — running `SETUP.EXE` normally installs the HVCI-incompatible driver. This script checks the
  binary's `FileDescription` for `No Patching` and refuses anything else.
- **Never clobbers existing filters.** `LowerFilters` is appended to, not overwritten.
- **Backup before write.** First run records pristine state to `restore-point.json` and never overwrites it.
- **Auto-rollback.** If post-install verification fails, it reverts itself rather than leaving you half-configured.
- **Hard-aborts** on: not elevated, not x64, Test Signing on, rate > 1000, bad signature, wrong signer,
  patching build, hash mismatch, ambiguous device.

## Anti-cheat

HIDUSBF is a signed USB filter driver, not a cheat — it doesn't touch game memory. Historically, bans in
this space came from pairing it with driver-signature-bypass loaders (ATSIV and friends), which anti-cheats
explicitly prohibit. This script uses none of that: Microsoft-signed driver, Secure Boot on, Test Mode off,
HVCI on.

That said, there is no official statement from any anti-cheat vendor permitting HIDUSBF specifically, so
the risk isn't zero. This is the cleanest configuration available; judge it for yourself.

---

## Credits & licence

- **HIDUSBF** by **SweetLow** — public-domain binaries, <https://github.com/LordOfMice/hidusbf>.
  This repo downloads `hidusbf.zip` from there at runtime and redistributes nothing.
- Wrapper script and documentation © 2026 **Brett Gamerson**, released under the
  [MIT License](LICENSE).
