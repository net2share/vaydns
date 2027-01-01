<!-- translated from: 1bbfb7ff0edf -->
# داکر

<div dir="rtl">

ایمیج `ghcr.io/net2share/vaydns` هر دو برنامه را دارد و آن‌ها را با یوزر ۶۵۵۳۲ اجرا می‌کند، نه با کاربر root. از v0.4.0 به بعد، برای `amd64` و `arm64` و `armv7` است. قبل از آن، فقط برای `amd64` بود.

```sh
# ‎کلیدها در یک ولوم، و کلید عمومی برای کلاینت.
docker run --rm -v vaydns-keys:/keys ghcr.io/net2share/vaydns \
  vaydns-server -gen-key -privkey-file /keys/server.key -pubkey-file /keys/server.pub
docker run --rm -v vaydns-keys:/keys ghcr.io/net2share/vaydns cat /keys/server.pub

# سرور. بالادست، یعنی مقصدی که سرور به آن وصل می‌شود، روی یک هاست یا کانتینر دیگر است.
docker run -d --restart unless-stopped -p 53:53/udp -p 53:53/tcp -v vaydns-keys:/keys ghcr.io/net2share/vaydns \
  vaydns-server -udp :53 -privkey-file /keys/server.key -domain t.example.com -upstream proxy.example:8000

# یا در شبکهٔ هاست، با بالادست روی هاست.
docker run -d --restart unless-stopped --network host -v vaydns-keys:/keys ghcr.io/net2share/vaydns \
  vaydns-server -udp :53 -privkey-file /keys/server.key -domain t.example.com -upstream 127.0.0.1:8000
```

<a id="port-53-in-a-container"></a>

## پورت ۵۳ در کانتینر

شبکه‌های خود داکر به هر یوزری اجازه می‌دهند که روی پورت ۵۳ گوش بدهد. در جاهای دیگر، مثلاً با ‎`--network host` یا در شبکه‌های Podman، برنامه‌ها از قابلیت `NET_BIND_SERVICE` استفاده می‌کنند. پس اگر آنجا ‎`--cap-drop ALL` را به کار می‌برید، ‎`--cap-add NET_BIND_SERVICE` را هم اضافه کنید. گزینهٔ ‎`--security-opt no-new-privileges` ممکن است این قابلیت را خاموش کند: در Podman بدون دسترسی root این‌طور است، و در داکر (تست‌شده با 29.10) وقتی این‌طور است که ‎`--init` یا یک شل برنامه را اجرا کند، ولی نه وقتی که برنامه خودش دستور کانتینر باشد. وقتی این قابلیت خاموش است، روی پورتی بالاتر از ۱۰۲۳ گوش بدهید، مثل ۵۳۰۰، و آن را به عنوان پورت ۵۳ منتشر کنید. یا با ‎`--network host`، پورت ۵۳ را به آن هدایت کنید. برنامهٔ Podman بدون دسترسی root نمی‌تواند روی پورت ۵۳ هاست گوش بدهد، مگر اینکه هاست این اجازه را بدهد.

اگر systemd-resolved روی هاست اجرا می‌شود، ‎`-udp :53` همراه با ‎`--network host` با خطای `address already in use` متوقف می‌شود. در این حالت آدرس هاست را بنویسید، مثل ‎`-udp 203.0.113.2:53`.

<a id="key-files-in-a-container"></a>

## فایل‌های کلید در کانتینر

یوزر داخل کانتینر باید بتواند فایل‌های کلید را بخواند. اگر فایل‌ها در پوشه‌ای از هاست هستند، در داکر با دسترسی root، یا فایل‌ها را به آن یوزر بدهید (`sudo chown 65532 server.key`)، یا کانتینر را با ‎`--user "$(id -u):$(id -g)"`‎ به عنوان صاحب فایل‌ها اجرا کنید. هیچ‌کدام برای Podman بدون دسترسی root درست نیست، چون در آن، شمارهٔ یوزرها داخل کانتینر فرق دارد: آنجا از ‎`--userns keep-id --user "$(id -u):$(id -g)"`‎ استفاده کنید. یوزر داخل کانتینر در هیچ‌کدام از این حالت‌ها نمی‌تواند در پوشهٔ کاری کانتینر بنویسد. پس به ‎`-gen-key` مسیری زیر ‎`/keys` یا زیر یک پوشهٔ دیگر که mount شده است بدهید.

<a id="crash-reports"></a>

## گزارش‌های کرش

بعضی گزارش‌های کرش فقط با ‎`--cap-drop ALL` یا ‎`--user 0` بخش stack را دارند.

<a id="upgrading-from-an-image-before-v030"></a>

## آپدیت از ایمیج‌های قبل از v0.3.0

ایمیج‌های قبل از v0.3.0 با کاربر root اجرا می‌شدند. پس کلیدهایی که ساخته‌اند مال root هستند، و حالا سرور با خطای `permission denied` متوقف می‌شود. یک بار آن‌ها را به یوزر جدید بدهید:

```sh
docker run --rm --user 0 -v vaydns-keys:/keys ghcr.io/net2share/vaydns chown -R 65532:65532 /keys
```

با ‎`--user 0`، کانتینر مثل قبل با کاربر root اجرا می‌شود، اگر به آن نیاز دارید. ایمیجی که با `FROM` از این ایمیج ساخته می‌شود، قبل از `apk add` به `USER 0` نیاز دارد، و بعد از آن دوباره به `USER 65532:65532`.

</div>
