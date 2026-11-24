# گزارش پیشرفت (هفته ۴ به بعد — تکمیل هسته)

<div dir="rtl" style="text-align: right;">

## انجام‌شده

- پارسر OpenAPI با پشتیبانی `$ref` و پارامتر id در path/query/body
- موتور تکاملی + تابع برازندگی مبتنی بر شواهد BOLA
- پوشش سناریوهای سخت: بدون list، nested، invoices (body)، PUT/PATCH، shipments بدون id
- ارزیابی نهایی: Recall=1.00 ، Precision=1.00 در برابر AuthProbe با Recall=0.25
- فایل CI گیت‌لب و پیش‌نویس پایان‌نامه در `thesis/DRAFT.md`

## نتیجهٔ کلیدی برای دفاع

فازر ما هر ۸ آسیب‌پذیری کاشته‌شده را پیدا کرد؛ AuthProbe حتی با پیکربندی دستی فقط ۲ مورد را دید.

</div>
