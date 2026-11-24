# گزارش خلاصه پروژه — فازر BOLA تکاملی

**پروژه:** طراحی و پیاده‌سازی فازر هوشمند تکاملی برای کشف آسیب‌پذیری BOLA در REST API  
**دانشجو:** کیان پورآذر  
**ریپو:** `Documents/bola-fuzzer`  
**تاریخ این خلاصه:** ۲۳ نوامبر ۲۰۲۶ (وضعیت محصول: آمادهٔ فصل ارزیابی)

---

## ۱) هدف پروژه

ساخت یک فازر جعبه سیاه که:

1. از OpenAPI کاندید بگیرد  
2. حداقل دو هویت کاربری را همزمان مدیریت کند  
3. با جستجوی تکاملی شناسه‌ها را جهش دهد  
4. با Oracle مبتنی بر شواهد پاسخ، نشت دسترسی سطح شیء (BOLA/IDOR) را تأیید کند  

تفاوت با ابزارهای مرجع:

| ابزار | چه می‌گیرد | چه کم دارد برای BOLA |
|---|---|---|
| RESTler | توالی حالت‌دار | تمرکز روی کرش/۵xx، نه مالکیت |
| EvoMaster | جستجوی تکاملی | برازندگی پوشش کد (جعبه سفید) |
| AuthProbe | چندهویتی + leak predicate | وابسته به list+item و عمدتاً GET |

---

## ۲) کارهای انجام‌شده (به ترتیب)

### هفته ۱ — مطالعه
- مطالعه AuthProbe، RESTler، EvoMaster  
- تعیین نقش هر کدام در معماری پروژه  

### هفته ۲ — بستر و baseline
- تکمیل/استفاده از testbed جنگو آسیب‌پذیر (`testbed/`)  
- ۱۶ تست خودکار برای صحت رفتار آسیب‌پذیر/امن  
- اجرای AuthProbe به‌عنوان baseline  
  - حالت پیش‌فرض: Recall = 0  
  - با پیکربندی دستی: Recall = 0.25 (فقط ۲ از ۸)  

### هفته ۳ — نشست چندهویتی
- `fuzzer/client.py` — HTTP + بودجه + شمارنده  
- `fuzzer/session.py` — لاگین/توکن جدا برای alice و bob  
- پروب قطعی cross-GET روی orders  

### هفته ۴+ — موتور کامل
- پارسر OpenAPI (با `$ref`)  
- موتور تکاملی + تابع برازندگی  
- Oracle (id / owner / شباهت بدنه / issued_to)  
- پوشش سناریوهای سخت: بدون list، nested، body id، PUT/PATCH، wrapper  
- مقایسه با ground truth  
- CI گیت‌لب  
- حالت‌های ablation: `evo` / `seed_only` / `random` / `brute`  

### تقویت ارزیابی
- ۷ micro-testbed جدید با FastAPI (`testbeds/`)  
- رانر چندبستری `eval/run_multi_testbed.py`  

---

## ۳) ساختار ریپو

```
bola-fuzzer/
  fuzzer/          # هسته فازر
  testbed/         # Django shop (بستر اصلی + ۱۶ تست)
  testbeds/        # ۷ API کوچک FastAPI
  eval/            # مقایسه، baseline، ablation، multi
  reports/         # گزارش‌های هفتگی و این خلاصه
  thesis/DRAFT.md  # پیش‌نویس متنی (جدا از کار فنی)
  .gitlab-ci.yml
```

---

## ۴) نتایج اصلی

### الف) در برابر AuthProbe (Django shop)

| ابزار | Precision | Recall |
|---|---:|---:|
| AuthProbe (پیش‌فرض) | — | 0.00 |
| AuthProbe (پیکربندی‌شده) | 1.00 | **0.25** |
| فازر ما | **1.00** | **1.00** |

۸ آسیب‌پذیر پیدا شد، ۶ امن بدون مثبت کاذب.

جزئیات: `eval/results/fuzzer_final.md`

### ب) Ablation روی shop

روی بستر کوچک با smart seed، `seed_only` و `brute` هم Recall=1 می‌گیرند.  
یعنی ادعای پوشش سناریو مهم‌تر از «تکامل همیشه ارزان‌تر است» است.

جزئیات: `eval/results/paper/ablation_summary.md`

### ج) Multi-testbed (۷ API)

| Testbed | Precision | Recall |
|---|---:|---:|
| blog | 1.00 | 1.00 |
| bank | 1.00 | 1.00 |
| files | 1.00 | 1.00 |
| tenant | 1.00 | 1.00 |
| social | 1.00 | 1.00 |
| clinic | 1.00 | 1.00 |
| secure (کنترل منفی) | — | FP=0 |

**Macro Recall = 1.00** ، **Macro Precision = 1.00**

جزئیات: `eval/results/multi/summary.md`

### د) تست‌های خودکار shop
`python manage.py test shop` → **۱۶/۱۶ OK**  
(این‌ها صحت testbed را ثابت می‌کنند، نه پروداکشن را.)

---

## ۵) نحوه اجرای دوباره

```bash
# بستر Django
cd testbed && python manage.py runserver 127.0.0.1:8000
# ترمینال دیگر:
python -m fuzzer --config fuzzer/config.yaml
python eval/compare_fuzzer.py --report fuzzer/out/evo_report.json

# هفت testbed FastAPI + امتیازدهی
python eval/run_multi_testbed.py
```

---

## ۶) محدودیت‌های صادقانه (بخش فنی پروژه)

- نتایج روی APIهای مصنوعی با ground truth است، نه پروداکشن واقعی  
- پیش‌فرض ایمنی: فقط localhost  
- روی پروداکشن بعداً نیاز به تنظیم auth، مجوز، و احتیاط روی متدهای نوشتن است  
- شناسه‌های غیرقابل حدس / ACL پیچیده ممکن است Recall را پایین بیاورند  

---

## ۷) تکمیل ارزیابی (پس از ۱۷ نوامبر)

- **shop-hard + ablation کامل:** `evo` در فضای کور از `seed_only`/`random` جلوتر؛ در برابر `brute` حدود ۱۰× کمتر درخواست برای Success=1  
- **مقایسه منصفانه AuthProbe:** جداول GET-only و all-methods + هزینهٔ کل HTTP  
- **VAmPI:** یافتهٔ BOLA کتاب‌ها با تأیید دستی  
- **دروازهٔ محصول:** `make ready` → `PRODUCT.md`

اعداد نهایی: `eval/results/THESIS_EVAL_TABLES.md`

## ۸) جمع‌بندی یک خطی

هستهٔ فازر، بسترها، ablation سخت، مقایسهٔ منصفانه با AuthProbe و نمونهٔ بیرونی VAmPI بسته‌شده‌اند؛ فاز اجرایی/محصولی برای شروع نگارش پایان‌نامه کامل است.
