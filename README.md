<div align="center">

# Drac v1.0 — Windows VPN Hotspot Orchestrator

**Share your active Windows VPN tunnel over Mobile Hotspot — dialog-free, crash-safe, and leak-protected.**

![Platform](https://img.shields.io/badge/Platform-Windows%2010%20%7C%2011-0078D4?style=flat-square&logo=windows)
![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=flat-square&logo=python&logoColor=white)
![Engine](https://img.shields.io/badge/Engine-ICS%20%2B%20WinDivert%20L3%20NAT-10B981?style=flat-square)
![License](https://img.shields.io/badge/License-MIT-2563EB?style=flat-square)

**[Download `Drac.exe` (Releases)](../../releases)** &nbsp;•&nbsp; **[English Guide](#english)** &nbsp;•&nbsp; **[راهنمای فارسی](#persian)**

</div>

---

<a id="english"></a>

## Overview

**Drac** shares an active Windows VPN connection (`WireGuard`, `OpenVPN`, `Wintun`, `v2rayN` / `Xray` / `sing-box` / `Clash`) through the built-in Windows 10/11 Mobile Hotspot so phones, TVs, and other devices get clean VPN access without manual network-sharing dialogs or stale system settings.

## Key Features

- **`Full Auto` Smart DNS (Default):** Automatically adapts DNS behavior to the active VPN tunnel:
  - **WireGuard / OpenVPN / Standard TUN:** Applies **Multi-DNS** (`1.1.1.1`, `8.8.8.8`, `1.0.0.1`, `9.9.9.9`) first with cache flush, relay settle retry, and resolver rotation so mobile apps (`YouTube`, `Instagram`, browsers) work with zero manual phone DNS configuration — falling back to `No-DNS` only if all DNS probes fail while the tunnel remains reachable.
  - **Proxy-TUN Cores (`v2rayN`, `Xray`, `sing-box`, `Clash`, `Mihomo`, `NekoBox`, `Hiddify`):** Detects internal DNS management and immediately starts in **`No DNS (Bypass)`** without modifying physical WAN DNS or loading leak blocks.
  - Manual **`Multi-DNS`** and **`No DNS (Bypass)`** overrides are always selectable under **Advanced**.
- **Dialog-Free ICS + Automatic `WinDivert L3 NAT` Fallback:** Configures Windows Internet Connection Sharing (`ICS`) silently on a dedicated STA COM thread (repairing stale WMI `HomeNet` flags when needed) and switches seamlessly to **`WinDivert L3 NAT`** whenever Windows rejects ICS binding.
- **Instant Mid-Connect Cancel:** Press the power button again at any time during `Connecting...` (`Tap button to cancel`) to abort cleanly and revert network state immediately.
- **Anti-Loop, Leak Isolation & Crash-Safe Watchdog:** Enforces IPv4 anti-loop `Forwarding`, isolates IPv6 on the hotspot virtual adapter, blocks WAN DNS/DoT leaks (when DNS mode is active), verifies end-to-end health before going green, monitors tunnel health every `3.5s`, and restores snapshotted settings on stop, exit, or crash recovery via `%APPDATA%\Drac\state_snapshot.json`.
- **Privacy & Clean Portable EXE:** Hotspot credentials are encrypted locally with **Windows DPAPI** (`%APPDATA%\Drac\config.json`). Packaged **`Drac.exe`** runs write lightweight logs inside `%APPDATA%\Drac\drac.log` (never cluttering your Desktop or Downloads folder), while source runs log in the app directory.

### DNS Modes at a Glance

| VPN Type | Recommended Mode | What `Full Auto` Does |
| --- | --- | --- |
| **WireGuard / OpenVPN** | `Multi-DNS` | Starts with Multi-DNS (`1.1.1.1` / `8.8.8.8` / `1.0.0.1` / `9.9.9.9`), retries & rotates resolvers on relay lag, falls back to `No-DNS` only on persistent DNS failure |
| **v2rayN / Xray / sing-box / Clash** | `No DNS (Bypass)` | Detects proxy-TUN core immediately and starts cleanly without touching OS/WAN DNS or blocking port 53/853 |

## Quick Start

### Option 1: Standalone `Drac.exe` (Recommended for Users)
1. Download **`Drac.exe`** from **[Releases](../../releases)**.
2. Connect your VPN client on Windows.
3. Run `Drac.exe` and accept the Administrator prompt (UAC).
4. Set a **Network Name (SSID)** and **Password** (`8+` characters), then click the power button.

### Option 2: Run from Source / Build Yourself

```powershell
# 1. Install dependencies (Windows 10/11, Python 3.10+)
py -m pip install -r requirements.txt

# 2. Launch elevated without a console window
.\Start_Drac.bat

# 3. Run in debug mode (keeps console output)
py main.py --debug

# 4. Build standalone dist\Drac.exe via PyInstaller
.\build.bat
```

## Troubleshooting & Limitations

- **WireGuard Kill-Switch (`Block untunneled traffic`):** WireGuard's strict WFP kill-switch can block hotspot DHCP (`UDP 67/68`) and `192.168.137.0/24` LAN packets. Drac never modifies your `.conf` files; disable WireGuard's kill-switch option or allow LAN subnets if clients cannot connect.
- **Proxy-Only Clients (No TUN/TAP Adapter):** Clients running strictly as local HTTP/SOCKS5 proxies without creating a virtual TUN/TAP adapter cannot be shared via Windows ICS. Enable **TUN mode** in your VPN client for seamless sharing.
- **Stalled Media Apps (`YouTube`, `Instagram`):** If TCP sites load on phones while video streams stall, enable **Block QUIC** (`UDP/443`) under **Advanced** to enforce TCP/HTTPS fallback.
- **Windows `0x80040201` ICS Restriction:** Windows ICS allows only one shared Public→Private pair at a time. Keeping **Engine** on `Auto (ICS → NAT)` lets Drac automatically route through `WinDivert L3 NAT` if ICS is unavailable.

<details>
<summary><strong>Developer Architecture &amp; CLI Diagnostics (Click to expand)</strong></summary>

- **`main.py` / `Start_Drac.bat`** — UAC elevation, console-free launcher, dirty-snapshot crash recovery, Win32 signal/close cleanup, frameless DPI-rounded `pywebview` shell (`420×640`), and System Tray controls.
- **`core/config_manager.py`** — DPAPI-encrypted `%APPDATA%\Drac\config.json` storage with one-time v2 migration to `Full Auto`.
- **`core/logger.py`** — Rotating UTF-8 diagnostics (`%APPDATA%\Drac\drac.log` when frozen as `Drac.exe`; app directory when run from source).
- **`core/win_net.py`** — Fast `netsh` / Winreg / PowerShell network inspection, `ms_tcpip6` control, fast `psutil` port 53 check, and log redaction.
- **`core/state_guard.py`** — Atomic crash-recovery snapshot & restoration (`Forwarding`, `WeakHostSend`, `NlMtu`, `ms_tcpip6`, uplink DNS, ICS bindings, firewall rules).
- **`core/adapter_detector.py`** — Dynamic `0.0.0.0/0` & `/1` VPN tunnel detection, physical uplink discovery, and virtual hotspot detection (`192.168.137.1/24`).
- **`core/ics_manager.py`** — Dialog-free COM STA ICS binding ladder + WMI `HomeNet` repair + other-bitness COM support.
- **`core/routing_guard.py`** — Anti-loop IPv4 Forwarding guard across uplink, VPN, and hotspot adapters.
- **`core/traffic_fix.py`** (`core/leak_protection.py`) — Tier 1 Multi-DNS + flush/rotation retry, proxy-TUN auto-detection, WAN DNS/DoT firewall blocks, IPv6 isolation, optional MTU / QUIC / MSS hooks.
- **`core/dns_redirect.py` / `core/l3_nat.py`** — Optional WinDivert Tier 2 DNS redirector and full L3 NAT fallback engine.
- **`core/proxy_mode.py`** — Optional HTTP/CONNECT (`8888`) + SOCKS5 (`1080`) hotspot relay.
- **`core/preflight.py` / `core/health_check.py` / `core/watchdog.py`** — Preflight checks, concurrent ICMP+DNS+HTTPS + local relay health gate, and 3.5s self-healing watchdog.
- **`core/api_bridge.py`** — Thread-safe `pywebview` API bridge with mid-connect cancellation and diagnostic export.
- **`diagnostics.py` / `tests/test_drac_core.py`** — Read-only diagnostics CLI (`--dry-run`, `--export`, `--test-ics-bind`) and hermetic pytest suite (`py -m pytest -q`).

```powershell
py diagnostics.py --dry-run
py diagnostics.py --dry-run --export
py -m pytest -q
```

</details>

---

<div dir="rtl" lang="fa">

<a id="persian"></a>

## راهنمای فارسی — Drac v1.0

**Drac** یک ابزار سبک و متن‌باز برای اشتراک‌گذاری اینترنت VPN کامپیوتر (`WireGuard`، `OpenVPN`، `v2rayN`، `Xray`، `sing-box` و `Clash`) روی هات‌اسپات داخلی ویندوز ۱۰ و ۱۱ است؛ طراحی‌شده برای رساندن اینترنت پایدار و بدون نشت به گوشی، تلویزیون و کنسول، بدون نیاز به تنظیم دستی یا بازکردن پنجره‌های ویندوز.

### ویژگی‌های اصلی

- **مدیریت هوشمند DNS در حالت پیش‌فرض (`Full Auto`):**
  - **برای `WireGuard` و `OpenVPN`:** ابتدا با **`Multi-DNS`** (`1.1.1.1`، `8.8.8.8`، `1.0.0.1`، `9.9.9.9`) بالا می‌آید و در صورت تاخیر اولیهٔ ویندوز، کش را پاک کرده و سرورهای DNS را می‌چرخاند تا یوتیوب و سایت‌ها روی گوشی بدون نیاز به DNS دستی باز شوند؛ و فقط اگر DNS به‌طور کامل جواب نداد به `No-DNS` سوییچ می‌کند.
  - **برای هسته‌های پروکسی-تانل (`v2rayN`، `Xray`، `sing-box`، `Clash`، `Mihomo`، `NekoBox`، `Hiddify`):** به‌صورت خودکار این هسته‌ها را شناسایی کرده و بدون دست‌کاری DNS کارت شبکهٔ اصلی، مستقیم با **`No DNS (Bypass)`** متصل می‌شود.
  - در بخش **Advanced** همچنان می‌توانید دستی بین **`Multi-DNS`** و **`No DNS (Bypass)`** انتخاب کنید.
- **اتصال خودکار `ICS` + جایگزین `WinDivert L3 NAT`:** اشتراک‌گذاری ویندوز را بدون هیچ دیالوگی در پس‌زمینه متصل می‌کند و در سیستم‌هایی که ویندوز اجازهٔ ICS را ندهد، به‌طور خودکار موتور **`WinDivert L3 NAT`** را جایگزین می‌کند.
- **لغو فوری وسط اتصال:** اگر حین `Connecting...` پشیمان شدید، کافی است دوباره روی دکمهٔ پاور بزنید تا اتصال لغو شده و تنظیمات شبکه بلافاصله برگردد.
- **جلوگیری از نشت و بازگردانی ایمن:** مسدودسازی نشت IPv6 و DNS روی کارت اصلی، تنظیم ضد-حلقهٔ Forwarding، پایش خودکار وضعیت هر ۳.۵ ثانیه (`Watchdog`) و بازگردانی کامل تنظیمات پس از خروج یا کرش ناگهانی.
- **حریم خصوصی و تمیزی سیستم:** رمز هات‌اسپات فقط به‌صورت رمزنگاری‌شده با Windows DPAPI روی سیستم خودتان (`%APPDATA%\Drac\config.json`) ذخیره می‌شود. در نسخهٔ **`Drac.exe`** فایل لاگ هم داخل `%APPDATA%\Drac\drac.log` نگه داشته می‌شود تا دسکتاپ شما شلوغ نشود.

| نوع VPN | حالت پیشنهادی | عملکرد `Full Auto` |
| --- | --- | --- |
| **WireGuard / OpenVPN** | `Multi-DNS` | ابتدا با استخر Multi-DNS تلاش و در صورت نیاز DNS را چرخش می‌دهد؛ فقط با شکست کامل همهٔ تلاش‌ها به `No-DNS` می‌رود |
| **v2rayN / Xray / sing-box / Clash** | `No DNS (Bypass)` | مستقیم بدون تغییر DNS شبکهٔ اصلی و بدون خطا متصل می‌شود |

### نحوهٔ استفاده

#### روش اول: فایل آمادهٔ `Drac.exe` (پیشنهادی برای کاربران عادی)
1. آخرین نسخهٔ **`Drac.exe`** را از بخش **[Releases](../../releases)** در همین صفحه دانلود کنید.
2. ابتدا VPN خود را روی ویندوز متصل کنید.
3. فایل `Drac.exe` را اجرا کرده و پیام دسترسی Administrator (پنجرهٔ UAC) را تایید کنید.
4. نام و رمز دلخواه هات‌اسپات (حداقل ۸ کاراکتر) را وارد کرده و دکمهٔ پاور را بزنید.

#### روش دوم: اجرا از سورس‌کد و ساخت EXE (ویندوز ۱۰/۱۱ و Python 3.10+)

```powershell
# ۱. نصب کتابخانه‌های مورد نیاز
py -m pip install -r requirements.txt

# ۲. اجرای سریع و بدون پنجرهٔ کنسول
.\Start_Drac.bat

# ۳. اجرا در حالت دیباگ با نمایش کنسول
py main.py --debug

# ۴. ساخت تک‌فایل اجرایی dist\Drac.exe
.\build.bat
```

### نکات مهم و رفع مشکل

- **مشکل IP نگرفتن دستگاه‌ها در `WireGuard`:** گزینهٔ `Block untunneled traffic` (Kill-Switch خود WireGuard) ممکن است ترافیک DHCP و شبکهٔ محلی هات‌اسپات (`192.168.137.0/24`) را ببندد. Drac به تنظیمات شخصی `.conf` شما دست نمی‌زند؛ در صورت بروز مشکل، این گزینه را داخل WireGuard خاموش کنید.
- **حالت TUN در `v2rayN` و کلاینت‌های مشابه:** VPNهایی که فقط پروکسی محلی HTTP/SOCKS5 هستند و کارت شبکهٔ مجازی نمی‌سازند از طریق هات‌اسپات ICS قابل اشتراک‌گذاری نیستند؛ برای استفاده با Drac حالت **TUN** را فعال کنید.
- **گیرکردن ویدیوهای سنگین روی گوشی (`YouTube` / `Instagram`):** اگر سایت‌ها باز می‌شوند ولی ویدیوها لود نمی‌شوند، از بخش **Advanced** گزینهٔ **`Block QUIC`** را روشن کنید.

</div>

---

## License

Licensed under the [MIT License](LICENSE) — © 2026 Soroush Dracule.
