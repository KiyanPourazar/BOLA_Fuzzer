# گزارش هفته ۳

<div dir="rtl" style="text-align: right;">

## هدف هفته
پیاده‌سازی ماژول مدیریت نشست چندهویتی و یک پروب قطعی cross-GET (قبل از موتور تکاملی).

## کارهای انجام‌شده

- پکیج `fuzzer/` اضافه شد: `client.py`، `session.py`، `ownership.py`، `probe_cross_get.py`، CLI با `python -m fuzzer`.
- کلاینت HTTP با بودجهٔ درخواست، شمارش به تفکیک هویت/مسیر/وضعیت، و محدودیت localhost.
- `SessionManager` برای حداقل دو هویت (alice/bob): لاگین جدا، توکن جدا، بدون قاطی شدن هدر `Authorization`.
- کشف مالکیت از `GET /api/orders/` و واکشی پاسخ مرجع مالک.
- پروب cross-GET: bob شناسهٔ سفارش‌های alice را می‌خواند؛ تأیید با predicate شبیه AuthProbe (`200` و `body.id == requested_id`).

## نتیجهٔ اجرا روی testbed

دستور: `python -m fuzzer --config fuzzer/config.yaml`

- مالکیت: alice → سفارش‌های `[1,2,3]` ، bob → `[4,5,6]`
- یافته‌ها: **۳** مورد high  
  - bob → alice روی `/api/orders/1/` ، `/api/orders/2/` ، `/api/orders/3/`
- آمار HTTP: ۱۳ درخواست (۲ لاگین + ۲ لیست + واکشی مرجع + cross-get)
- آزمون واحد: ۶ OK  
- آزمون زنده: `test_cross_get_live` OK

## محدودیت فعلی (عمدی برای هفته ۳)

- فقط منبع دارای list (`orders`) پوشش داده شده.
- هنوز موتور تکاملی، پارسر OpenAPI، و سناریوهای سخت (receipts بدون list، nested، shipments بدون `id`، body id) پیاده نشده‌اند.

## برنامهٔ هفته ۴

- پارسر OpenAPI برای کاندید کردن پارامترهای شبه‌شناسه بدون وابستگی اجباری به list.
- اسکلت موتور جهش + تابع برازندگی روی همان کلاینت/نشست هفته ۳.
- هدف اول: حداقل یک یافته روی سناریوی بدون list (مثلاً receipts با seed دستی).

</div>
