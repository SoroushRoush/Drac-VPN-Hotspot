<div dir="rtl" lang="fa">

<div align="center">

# Drac v1.0 — اشتراک‌گذاری امن و خودکار VPN روی هات‌اسپات ویندوز

**اینترنت VPN کامپیوتر خود را بدون نیاز به تنظیم دستی یا بازکردن پنجره‌های ویندوز روی گوشی، تلویزیون و سایر دستگاه‌ها به اشتراک بگذارید.**

![Platform](https://img.shields.io/badge/Platform-Windows%2010%20%7C%2011-0078D4?style=flat-square&logo=windows)
![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=flat-square&logo=python&logoColor=white)
![Engine](https://img.shields.io/badge/Engine-ICS%20%2B%20WinDivert%20L3%20NAT-10B981?style=flat-square)
![License](https://img.shields.io/badge/License-MIT-2563EB?style=flat-square)

**[دانلود `Drac.exe` از Releases](../../releases)** &nbsp;•&nbsp; **[English (README.md)](README.md)** &nbsp;•&nbsp; **فارسی**

</div>

---

## معرفی

**Drac** یک ابزار سبک و متن‌باز برای اشتراک‌گذاری اتصال VPN فعال ویندوز (`WireGuard`، `OpenVPN`، `Wintun`، `v2rayN`، `Xray`، `sing-box` و `Clash`) از طریق هات‌اسپات داخلی ویندوز ۱۰ و ۱۱ است؛ به‌طوری‌که دستگاه‌های متصل بدون نشت DNS/IPv6 و بدون به‌هم‌ریختن تنظیمات سیستم پس از خروج، اینترنت آزاد داشته باشند.

## ویژگی‌های اصلی

- **مدیریت هوشمند DNS در حالت پیش‌فرض (`Full Auto`):**
  - **برای `WireGuard` و `OpenVPN`:** ابتدا با **`Multi-DNS`** (`1.1.1.1`، `8.8.8.8`، `1.0.0.1`، `9.9.9.9`) بالا می‌آید و در صورت تأخیر اولیهٔ ویندوز، کش را پاک کرده و سرورهای DNS را می‌چرخاند تا یوتیوب، اینستاگرام و سایت‌ها روی گوشی بدون تنظیم دستی باز شوند؛ و فقط اگر DNS به‌طور مداوم شکست بخورد به `No-DNS` سوییچ می‌کند.
  - **برای هسته‌های پروکسی-تانل (`v2rayN`، `Xray`، `sing-box`، `Clash`، `Mihomo`، `NekoBox`، `Hiddify`):** به‌صورت خودکار این هسته‌ها را شناسایی کرده و بدون دست‌کاری DNS کارت شبکهٔ اصلی، مستقیم با **`No DNS (Bypass)`** متصل می‌شود.
  - در بخش **Advanced** همچنان می‌توانید دستی بین **`Multi-DNS`** و **`No DNS (Bypass)`** انتخاب کنید.
- **اتصال بدون دیالوگ `ICS` + جایگزین خودکار `WinDivert L3 NAT`:** اشتراک‌گذاری اینترنت ویندوز را در پس‌زمینه متصل می‌کند (همراه با تعمیر خودکار پرچم‌های خراب `HomeNet` در صورت نیاز) و در سیستم‌هایی که ویندوز اجازهٔ ICS را ندهد، به‌طور خودکار از موتور **`WinDivert L3 NAT`** استفاده می‌کند.
- **لغو فوری وسط اتصال:** در هر لحظه هنگام `Connecting...` می‌توانید دوباره روی دکمهٔ پاور بزنید (`Tap button to cancel`) تا عملیات لغو و تنظیمات شبکه بلافاصله برگردانده شوند.
- **جلوگیری از نشت، ضد-حلقه و بازیابی ایمن:** مسدودسازی نشت IPv6 و DNS روی کارت اصلی، تنظیم ضد-حلقهٔ Forwarding، بررسی سلامت انتها-به-انتها قبل از سبزشدن وضعیت، پایش خودکار وضعیت هر ۳.۵ ثانیه (`Watchdog`) و بازگردانی کامل تنظیمات ذخیره‌شده در `%APPDATA%\Drac\state_snapshot.json` پس از خروج یا کرش ناگهانی.
- **حریم خصوصی و فایل اجرایی تمیز:** رمز هات‌اسپات فقط به‌صورت رمزنگاری‌شده با **Windows DPAPI** روی سیستم خودتان (`%APPDATA%\Drac\config.json`) ذخیره می‌شود. در نسخهٔ **`Drac.exe`** فایل لاگ هم کنار تنظیمات در `%APPDATA%\Drac\drac.log` نگه داشته می‌شود تا دسکتاپ یا پوشهٔ دانلود شما شلوغ نشود (در اجرای سورس، لاگ داخل پوشهٔ برنامه ثبت می‌شود).

### خلاصهٔ رفتار DNS روی VPNهای مختلف

| نوع VPN | حالت پیشنهادی | عملکرد `Full Auto` |
| --- | --- | --- |
| **WireGuard / OpenVPN** | `Multi-DNS` | ابتدا با استخر Multi-DNS (`1.1.1.1` / `8.8.8.8` / `1.0.0.1` / `9.9.9.9`) تلاش و در صورت نیاز DNS را چرخش می‌دهد؛ فقط با شکست کامل همهٔ تلاش‌ها به `No-DNS` می‌رود |
| **v2rayN / Xray / sing-box / Clash** | `No DNS (Bypass)` | مستقیم بدون تغییر DNS شبکهٔ اصلی و بدون خطا متصل می‌شود |

## شروع سریع

### روش اول: استفاده از فایل آمادهٔ `Drac.exe` (پیشنهادی برای کاربران عادی)
1. آخرین نسخهٔ **`Drac.exe`** را از صفحهٔ **[Releases](../../releases)** دانلود کنید.
2. ابتدا VPN خود را روی ویندوز متصل کنید.
3. فایل `Drac.exe` را اجرا کرده و دسترسی Administrator (پنجرهٔ UAC) را تایید کنید.
4. نام شبکه (SSID) و رمز دلخواه هات‌اسپات (حداقل ۸ کاراکتر) را وارد کرده و دکمهٔ پاور را بزنید.

### روش دوم: اجرا از سورس‌کد و ساخت EXE (ویندوز ۱۰/۱۱ و Python 3.10+)

<div dir="ltr" align="left">

```powershell
# 1. Install dependencies
py -m pip install -r requirements.txt

# 2. Launch elevated without a console window
.\Start_Drac.bat

# 3. Run in debug mode (with console output)
py main.py --debug

# 4. Build standalone dist\Drac.exe via PyInstaller
.\build.bat
```

</div>

## نکات مهم و رفع مشکل

- **مشکل IP نگرفتن دستگاه‌ها در `WireGuard`:** گزینهٔ `Block untunneled traffic` (Kill-Switch خود WireGuard) ممکن است ترافیک DHCP و شبکهٔ محلی هات‌اسپات (`192.168.137.0/24`) را ببندد. Drac به تنظیمات شخصی `.conf` شما دست نمی‌زند؛ در صورت بروز مشکل، این گزینه را داخل WireGuard خاموش کنید.
- **حالت TUN در `v2rayN` و کلاینت‌های مشابه:** VPNهایی که فقط پروکسی محلی HTTP/SOCKS5 هستند و کارت شبکهٔ مجازی نمی‌سازند از طریق هات‌اسپات ICS قابل اشتراک‌گذاری نیستند؛ برای استفاده با Drac حالت **TUN** را فعال کنید.
- **گیرکردن ویدیوهای سنگین روی گوشی (`YouTube` / `Instagram`):** اگر سایت‌ها باز می‌شوند ولی ویدیوها لود نمی‌شوند، از بخش **Advanced** گزینهٔ **`Block QUIC`** را روشن کنید.
- **محدودیت `0x80040201` در ویندوز ICS:** سرویس ICS ویندوز در هر لحظه فقط یک اشتراک Public→Private را نگه می‌دارد؛ روی حالت پیش‌فرض **Engine** (`Auto (ICS → NAT)`) اگر ICS خطا بدهد Drac خودکار از `WinDivert L3 NAT` استفاده می‌کند.

<details>
<summary><strong>معماری فنی ماژول‌ها و دستورات تشخیصی CLI (برای توسعه‌دهندگان)</strong></summary>

- **`main.py` / `Start_Drac.bat`** — دریافت دسترسی Admin، اجرای بدون کنسول، بازیابی وضعیت پس از کرش، مدیریت پاک‌سازی هنگام بستن و رابط گرافیکی `pywebview` (`420×640`) به همراه آیکون System Tray.
- **`core/config_manager.py`** — ذخیرهٔ رمزنگاری‌شدهٔ تنظیمات با DPAPI و مهاجرت یک‌باره به `Full Auto`.
- **`core/logger.py`** — ثبت لاگ چرخشی UTF-8 (در `%APPDATA%\Drac\drac.log` برای `.exe` و در پوشهٔ برنامه برای اجرای سورس).
- **`core/win_net.py` / `core/state_guard.py`** — خواندن و ویرایش سریع تنظیمات رابط شبکه، گرفتن اسنپ‌شات و بازگردانی ایمن همهٔ تغییرات هنگام توقف یا خطا.
- **`core/adapter_detector.py` / `core/ics_manager.py` / `core/routing_guard.py`** — شناسایی خودکار تانل VPN و کارت فیزیکی اصلی، بایند بدون دیالوگ ICS روی ترد اختصاصی STA COM و حفاظت Forwarding ضد-حلقه.
- **`core/traffic_fix.py` / `core/dns_redirect.py` / `core/l3_nat.py` / `core/proxy_mode.py`** — استخر Multi-DNS با تلاش مجدد و چرخش، تشخیص هسته‌های پروکسی-تانل، مسدودسازی نشت DNS/IPv6، موتور جایگزین `WinDivert L3 NAT` و رلهٔ اختیاری پروکسی.
- **`core/preflight.py` / `core/health_check.py` / `core/watchdog.py` / `core/api_bridge.py`** — بررسی پیش‌نیازها، تست هم‌زمان سلامت اتصال، پایش ۳.۵ ثانیه‌ای و پل ارتباطی امن با قابلیت لغو وسط اتصال.
- **`diagnostics.py` / `tests/test_drac_core.py`** — اسکریپت عیب‌یابی فقط-خواندنی و مجموعهٔ تست‌های واحد ایزوله.

<div dir="ltr" align="left">

```powershell
py diagnostics.py --dry-run
py diagnostics.py --dry-run --export
py -m pytest -q
```

</div>

</details>

---

## لایسنس (License)

منتشرشده تحت مجوز **[MIT License](LICENSE)** — © 2026 Soroush Dracule.

</div>
