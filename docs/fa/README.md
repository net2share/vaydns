<!-- translated from: cf37c21508a4 -->
# VayDNS

[English](../../README.md)

<div dir="rtl">

یک تونل DNS که در فضای کاربر (userspace) اجرا می‌شود و از DoH و DoT و DNS ساده روی UDP یا TCP پشتیبانی می‌کند. این تونل کانکشن‌های TCP را داخل پیام‌های DNS جابه‌جا می‌کند، برای شبکه‌هایی که تقریباً هیچ چیز دیگری از آن‌ها رد نمی‌شود.

<a id="features"></a>

## قابلیت‌ها

- **چند روش انتقال:** DNS روی HTTPS (یعنی DoH) و DNS روی TLS (یعنی DoT) و DNS ساده روی UDP یا TCP
- **رسیدن مطمئن دیتا:** پروتکل سشن KCP/smux، که دیتای نرسیده را خودکار دوباره می‌فرستد
- **رمزنگاری سرتاسری:** پروتکل Noise، که در آن هویت سرور با کلید عمومی تأیید می‌شود
- **استتار فینگرپرینت TLS:** کانکشن‌های TLS کلاینت شبیه کانکشن‌های یک مرورگر به نظر می‌رسند، یا تصادفی (با uTLS)
- **مقاومت در برابر سانسور:** جواب‌های جعلی نادیده گرفته می‌شوند، پورت‌های مبدأ کوئری‌های UDP مدام عوض می‌شوند، و دیتایی که یک فیلتر دور می‌اندازد، به شکل دیگری دوباره فرستاده می‌شود
- **ریکاوری خودکار:** کلاینت در قطعی‌های حداکثر ۲ دقیقه‌ای کانکشن‌ها را نگه می‌دارد (به شرطی که سایت یا برنامهٔ آن طرف هم صبر کند)، و [خودش دوباره وصل می‌شود](https://net2share.com/fa/vaydns/client-flags/#what-the-client-does-by-itself)

<a id="architecture"></a>

## معماری

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/architecture-dark.svg">
  <img src="../images/architecture-light.svg" alt="یک مرورگر روی کامپیوتر شما به vaydns-client وصل می‌شود. کلاینت از طریق شبکهٔ محدودشده به یک ریزالور DNS می‌رسد. ریزالور به vaydns-server روی سرور شما می‌رسد، که به یک پروکسی وصل می‌شود. تونل بین کلاینت و سرور به صورت سرتاسری رمزنگاری شده است.">
</picture>

تونل VayDNS در لایهٔ کاربرد (application layer) کار می‌کند و در فضای کاربر اجرا می‌شود. یک پورت TCP محلی را از طریق یک ریزالور DNS به یک پورت TCP یا سوکت یونیکس در طرف دیگر وصل می‌کند. رابط TUN/TAP یا پروکسی داخلی ندارد: در سمت سرور، یک پروکسی SOCKS یا HTTP کنار آن بگذارید. فقط TCP از تونل رد می‌شود. تماس‌های صوتی و تصویری و بازی‌هایی که به UDP نیاز دارند، فقط وقتی کار می‌کنند که پروکسی و برنامهٔ آن، UDP را داخل TCP بفرستند.

کانکشنی که از تونل رد می‌شود، فقط می‌تواند به طور کامل بسته شود. اگر برنامه‌ای سمت ارسال خودش را ببندد و هنوز منتظر جواب باشد، مثل `nc -N`، آن جواب از دست می‌رود. مرورگرها و SSH این‌طور کار نمی‌کنند.

<a id="quick-start"></a>

## شروع سریع

این کوتاه‌ترین راه برای رسیدن به تونلی است که کار می‌کند، برای اولین تست دستی. اینجا کلاینت مستقیم از سرور می‌پرسد، پس هنوز لازم نیست دامنه‌ای از خودتان داشته باشید. برای سروری که می‌خواهید نگه دارید، به جای این روش از [DNSTM](https://net2share.com/fa/vaydns/run-a-server/) استفاده کنید.

1. از [صفحهٔ نسخه‌ها](https://github.com/net2share/vaydns/releases)، `vaydns-server` و `vaydns-client` را دانلود کنید. اسم فایل‌ها را به همین دو اسم تغییر دهید و آن‌ها را قابل اجرا کنید (`chmod +x`).

2. روی سرور، کلیدها را بسازید. `server.pub` را در کامپیوتر خود کپی کنید، و `server.key` را فقط روی سرور نگه دارید.

   ```sh
   ./vaydns-server -gen-key -privkey-file server.key -pubkey-file server.pub
   ```

3. روی سرور، یک پروکسی را اجرا کنید و در یک ترمینال دوم، سرور تونل را. پورت ۵۳۰۰ باید در فایروال برای UDP باز باشد. پروکسی در اینجا Ncat است، از پکیج `ncat` یا `nmap`. این پروکسی فقط برای تست است، چون هر کسی که بتواند از تونل استفاده کند، از طریق آن به پورت‌های محلی سرور هم می‌رسد. برای پروکسی‌های دیگر، [پروکسی‌ها](https://net2share.com/fa/vaydns/proxies/) را ببینید.

   ```sh
   ncat -l -k --proxy-type http 127.0.0.1 8000
   ```

   ```sh
   ./vaydns-server -udp :5300 -privkey-file server.key -domain t.example.com -upstream 127.0.0.1:8000
   ```

4. روی کامپیوتر خود، کلاینت را اجرا کنید. به جای `203.0.113.2` آدرس سرور خودتان را بنویسید:

   ```sh
   ./vaydns-client -udp 203.0.113.2:5300 -pubkey-file server.pub -domain t.example.com -listen 127.0.0.1:7000
   ```

5. در یک ترمینال دوم روی کامپیوتر خود، یک سایت را از طریق تونل باز کنید:

   ```sh
   curl --proxy http://127.0.0.1:7000/ https://wtfismyip.com/text
   ```

اگر کار نکرد، [رفع مشکل](https://net2share.com/fa/vaydns/troubleshooting/) را ببینید.

در استفادهٔ واقعی، کوئری‌ها از یک ریزالور عمومی رد می‌شوند. برای این کار، یک دامنه و پورت ۵۳ لازم است. [DNSTM](https://net2share.com/fa/vaydns/run-a-server/) چنین سروری را با چند دستور راه‌اندازی می‌کند. برای راه‌اندازی دستی، [راه‌اندازی DNS](https://net2share.com/fa/vaydns/dns-setup/) را ببینید. [شروع کار](https://net2share.com/fa/vaydns/getting-started/) هر مرحله را توضیح می‌دهد. فایل‌های مخصوص روترها و راه‌های دیگر رسیدن به ریزالور هم در آن هست.

<a id="documentation"></a>

## مستندات

مستندات آخرین نسخه در وب‌سایت است. مستندات همین شاخه در [docs/](../../docs) است.

| صفحه | چه چیزی در آن هست |
| --- | --- |
| [راه‌اندازی سرور](https://net2share.com/fa/vaydns/run-a-server/) | راه آسان با DNSTM، برای سروری که همیشه در حال اجرا است |
| [شروع کار](https://net2share.com/fa/vaydns/getting-started/) | راه‌اندازی دستی هر دو طرف: دانلود، کلیدها، سرور، کلاینت و اولین تست |
| [راه‌اندازی DNS](https://net2share.com/fa/vaydns/dns-setup/) | زون DNS، چند دامنه، پورت ۵۳ |
| [داکر](https://net2share.com/fa/vaydns/docker/) | ایمیج کانتینر |
| [پروکسی‌ها](https://net2share.com/fa/vaydns/proxies/) | استفاده از HTTP و SOCKS و SSH و Tor پشت تونل، و سوکت‌های یونیکس |
| [فلگ‌های سرور](https://net2share.com/fa/vaydns/server-flags/) و [فلگ‌های کلاینت](https://net2share.com/fa/vaydns/client-flags/) | همهٔ تنظیمات، و کارهایی که کلاینت خودش انجام می‌دهد |
| [ریزالورها](https://net2share.com/fa/vaydns/resolvers/) | محدودیت‌های ریزالورهای عمومی، چند دامنه با هم، نام‌های کوتاه، انواع رکورد |
| [بهینه‌سازی](https://net2share.com/fa/vaydns/tuning/) | سایت‌های کند، اندازه‌های پیلود، سوکت‌های UDP |
| [رفع مشکل](https://net2share.com/fa/vaydns/troubleshooting/) | وقتی چیزی کار نمی‌کند، چه چیزهایی را امتحان کنید |
| [آپدیت](https://net2share.com/fa/vaydns/upgrading/) | نسخه‌های v0.3 و v0.4 و v0.5، شناسه‌های کلاینت، سازگاری با dnstt |
| [امنیت](https://net2share.com/fa/vaydns/security/) | رمزنگاری، کلیدها، و چیزهایی که دیگران می‌توانند ببینند |
| [پروتکل](https://net2share.com/fa/vaydns/protocol/) | تفاوت فرمت پیام با فرمت پیام dnstt، برای پیاده‌سازی‌های دیگر |
| [کتابخانهٔ کلاینت](https://net2share.com/fa/vaydns/client-library/) | استفاده از VayDNS در برنامهٔ Go خودتان |

<a id="client-library"></a>

## کتابخانهٔ کلاینت

پکیج `client` (با آدرس `github.com/net2share/vaydns/client`) یک کتابخانهٔ Go است که می‌توانید با آن VayDNS را در برنامه‌های دیگر به کار ببرید. `Tunnel.Dial` کانکشن‌ها را داخل برنامهٔ شما باز می‌کند، `Tunnel.Serve` کانکشن‌های یک پورت محلی را فوروارد می‌کند، و `Tunnel.Connect` امتحان می‌کند که یک ریزالور کار می‌کند یا نه. برای روش استفاده و مثال‌ها، [docs/client-library.md](https://net2share.com/fa/vaydns/client-library/) را ببینید.

<a id="development"></a>

## توسعه

در [CONTRIBUTING.md](../../CONTRIBUTING.md) نوشته شده است که تست‌ها را چطور اجرا کنید.

<a id="license"></a>

## لایسنس

پروژهٔ VayDNS به صورت فورکی از [dnstt](https://www.bamsoftware.com/software/dnstt/) نوشتهٔ David Fifield شروع شد، و حالا فرمت پیام خودش را دارد. dnstt اصلی در مالکیت عمومی (public domain) است. VayDNS هم با لایسنس [CC0 1.0](../../COPYING) منتشر می‌شود.

</div>
