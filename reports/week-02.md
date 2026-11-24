# گزارش هفته ۲

<div dir="rtl" style="text-align: right;">

## کارهای انجام‌شده

- نصب AuthProbe 1.0.0 (کامیت `d9cb4bd`) در محیط جدا، با Python 3.14.3. نصب روی همین نسخه موفق بود.
- اجرای `python -m authprobe.demo`: هدف آسیب‌پذیر ۴ یافته و هدف امن ۰ یافته.
- سه اسکن پیش‌فرض روی بستر محلی `127.0.0.1` با پایگاه تازه. سورس `testbed/` و `ground_truth.json` تغییر نکرد.
- تطبیق `eval/compare.py` با طرح واقعی گزارش JSON و دو آزمون روی گزارش‌های ذخیره‌شده.

## Baseline results

اسکن پیش‌فرض (`spec: auto`، بدون بلوک `resources`) در هر سه اجرا هیچ منبعی انتخاب نکرد و هیچ یافته‌ای نداد. خروج اسکنر ۰ بود.

</div>

| Method | Path | Verdict |
|---|---|---|
| GET | `/api/orders/{id}/` | MISSED |
| PUT | `/api/orders/{id}/` | MISSED (non-GET) |
| PATCH | `/api/orders/{id}/` | MISSED (non-GET) |
| GET | `/api/profiles/{id}/` | MISSED |
| POST | `/api/invoices/` | MISSED (non-GET) |
| GET | `/api/receipts/{id}/` | MISSED |
| GET | `/api/users/{user_id}/orders/{order_id}/` | MISSED |
| GET | `/api/shipments/{id}/` | MISSED |
| GET | `/api/v2/orders/{id}/` | TN |
| GET | `/api/documents/{uuid}/` | TN |
| GET | `/api/orders/` | TN |
| GET | `/api/documents/` | TN |
| GET | `/api/shipments/` | TN |
| GET | `/api/users/{user_id}/orders/` | TN |

<div dir="rtl" style="text-align: right;">

اعداد از `eval/compare.py` روی گزارش خالی:

- TP=0 ، FN=8 ، FP=0 ، TN=6
- Precision برابر `nan` است (هیچ پیش‌بینی مثبتی نبود)
- Recall روی هر ۸ نقطه‌ی آسیب‌پذیر = 0.00
- Recall روی ۵ نقطه‌ی GET آسیب‌پذیر = 0.00
- یافته‌ی اطلاعاتی: هیچ

لاگ میان‌افزار در هر سه اجرا ۰ درخواست است، چون تنها درخواست خود AuthProbe دریافت `GET /openapi.json` با وضعیت ۲۰۰ و بدون هویت بود و این مسیر زیر `/api/` نیست. دو `GET /openapi.json` دیگر در `runserver.log` متعلق به اسکریپت اجراست (آماده‌بودن سرویس و ذخیره‌ی spec). حکم‌ها و شمارش درخواست در سه اجرای تازه یکسان بود.

علت خالی بودن تشخیص: همه‌ی مسیرهای OpenAPI اسلش پایانی دارند و عبارت منظم AuthProbe فقط مسیری را می‌پذیرد که به `}` ختم شود.

فرضیه‌ها:

- H1 رد شد. `GET /api/orders/{id}/` انتخاب نشد، با آنکه زوج فهرست/قلم و فیلد `id` در spec هست.
- H2 تأیید شد. `profiles` و `receipts` و `v2/orders` فهرست متناظر ندارند و منبع حساب نشدند.
- H3 رد شد. دو پارامتر مسیر به‌خودی‌خود مانع تشخیص نیست؛ پس از برداشتن اسلش پایانی، مسیر تودرتو پذیرفته می‌شود. در spec منتشرشده به‌خاطر همان اسلش انتخاب نشد.
- H4 در اسکن پیش‌فرض به مرحله‌ی مقایسه‌ی بدنه نرسید (shipments هم به‌خاطر اسلش منبع نشد). وقتی همان زوج با دست داده شد، نشت گزارش شد؛ بدنه‌ی بدون `id` مانع یافته نبود. جزئیات در اجرای دستی زیر است.
- H5 در اسکن پیش‌فرض رخ نداد، چون `documents` منبع نبود. در اجرای دستی، یافته‌ی BOLA نبود و یک `existence_oracle` با ۴۰۳ در برابر ۴۰۴ ثبت شد.
- H6 تأیید شد. هیچ PUT یا PATCH یا POST در لاگ نبود. `POST /api/invoices/` و نوشتن روی سفارش خارج از محدوده‌ی ابزار ماند.

اجرای اختیاری با `eval/manual_resources.yaml` (جایگزین تشخیص خودکار، نه اضافه‌شونده) در `eval/results/authprobe_20261108_185243_manual/`:

- TP=2 ، FN=6 ، FP=0 ، TN=6
- Precision = 1.00
- Recall هر ۸ مورد = 0.25 ، Recall پنج GET = 0.40
- ۱۵ یافته: ۱۰ `bola`، ۲ `idor`، ۲ `enumerable_id`، ۱ `existence_oracle` روی documents
- ۵۴ درخواست `GET` در لاگ میان‌افزار. دم اعتبار: `37446b` (alice) ۳۱، `4bb87a` (bob) ۱۳، بدون احراز ۱۰. وضعیت‌ها: ۲۰۰ بیست‌وشش، ۴۰۱ شش، ۴۰۳ سه، ۴۰۴ نوزده.
- سفارش و محموله FOUND شدند. پروفایل، رسید، سفارش تودرتو، و v2 همچنان MISSED. فهرست‌هایی که وجود ندارند ۴۰۴ می‌دهند و شناسه‌ای کشف نمی‌شود. مسیر تودرتو با `{user_id}` جایگزینی‌نشده درخواست شد و ۴۰۴ گرفت. نقطه‌ی documents مثبت کاذب BOLA نبود.

جدول کامل، مسیر فایل‌ها، و تفکیک سه اجرا: `eval/results/baseline.md`.

## مشکلات / نیاز به نظر استاد

- تشخیص خودکار AuthProbe روی spec این بستر (اسلش پایانی Django) هیچ منبعی نمی‌بیند. این رفتار ابزار است؛ ground truth دست نخورده است.
- برای محموله، پیاده‌سازی AuthProbe شرط «وجود `id` در بدنه» را سخت‌گیرانه اعمال نمی‌کند.

## برنامه‌ی هفته‌ی بعد

- کلاینت HTTP با شمارنده‌ی اجباری، پارسر OpenAPI، و یادداشت طراحی ژنوم و تابع برازش. ارزیابی در برابر همین خط پایه.

</div>
