# جداول آماده‌ی فصل ارزیابی

تاریخ: ۲۰۲۶-۱۱-۲۳

---

## جدول ۱ — H1 فضای سخت (`shop-hard`)

تنظیم: `N=1000`, `id_max=100000`, `smart_seeds=off`, `blind_pool=on`, `n=10`, هدف Success = پوشش ticket GET+PATCH.

منبع: `ablation_hard/summary_20261117_151512.json`

| حالت | بودجه | Recall (truth سه‌تایی) | Success@2 | Req→all (موفق‌ها) |
|---|---:|---:|---:|---:|
| **evo** | 200 | 0.57±0.16 | **0.70±0.48** | **24±4** |
| random | 200 | 0.03±0.11 | 0 | — |
| seed_only | 200 | 0 | 0 | — |
| brute | 200 | 0.33±0 | 0 | — |
| **evo** | 5000 | **0.67±0** | **1.00±0** | **33±10** |
| random | 5000 | 0.13±0.17 | 0 | — |
| seed_only | 5000 | 0 | 0 | — |
| brute | 5000 | 0.67±0 | 1.00±0 | 330±0 |

**تفسیر یک‌خطی:** با بذر مالکیت‌آگاه خاموش، تکامل برای Success لازم است؛ brute با بودجهٔ بزرگ موفق می‌شود ولی حدود ۱۰× گران‌تر است.

---

## جدول ۲ — مقایسه منصفانه با AuthProbe (Django shop)

جزئیات: `fair_authprobe/FAIR_AUTHPROBE.md`

### ۲-الف) فقط GET (محدودهٔ طراحی AuthProbe)

| ابزار | Precision | Recall | HTTP کل |
|---|---:|---:|---:|
| AuthProbe پیش‌فرض | n/a | 0.00 | ~0 |
| AuthProbe پیکربندی‌شده | 1.00 | 0.40 | 54 |
| فازر ما (evo) | 1.00 | **1.00** | 334 |
| فازر ما (brute) | 1.00 | **1.00** | 352 |

### ۲-ب) همهٔ متدها

| ابزار | Precision | Recall | HTTP کل |
|---|---:|---:|---:|
| AuthProbe پیش‌فرض | n/a | 0.00 | ~0 |
| AuthProbe پیکربندی‌شده | 1.00 | 0.25 | 54 |
| فازر ما (evo) | 1.00 | **1.00** | 334 |
| فازر ما (brute) | 1.00 | **1.00** | 352 |

**جملهٔ مجاز:** روی سناریوهای خارج از تمرکز AuthProbe (بدون list / nested / write / body-id) پوشش بالاتری داریم، با هزینهٔ درخواست بیشتر.

**جملهٔ غیرمجاز:** AuthProbe ابزار ضعیفی است.

---

## تهدید به اعتبار (Threats to Validity)

1. **ساختگی بودن هدف:** بخش عمدهٔ ground truth روی بسترهای خودساخته است؛ تعمیم به APIهای واقعی محدود است تا وقتی هدف بیرونی (VAmPI/crAPI) اضافه شود.
2. **ارزیابی دایره‌ای:** طراحی سناریوها آگاهانه روی شکاف‌های AuthProbe است؛ این برای نشان‌دادن پوشش مفید است، نه برای ادعای برتری عمومی.
3. **تصادفی بودن GA:** نتایج hard با n=10 و mean±std گزارش شده‌اند؛ با seed دیگر ممکن است واریانس بماند.
4. **دو هویت ثابت:** Oracle و seeding برای alice/bob تنظیم شده‌اند؛ نقش‌های پیچیده‌تر یا multi-tenant واقعی آزمون نشده.
5. **سقف Recall روی shop آسان:** با smart seeds، `seed_only`/`brute` هم به Recall=1 می‌رسند؛ ادعای کارایی تکامل فقط از جدول hard پشتیبانی می‌شود.
6. **هزینهٔ bootstrap:** بخش بزرگی از HTTP فازر ما برای کشف مالکیت است؛ مقایسهٔ خام «تعداد درخواست» بدون تفکیک bootstrap/probe گمراه‌کننده است.
7. **secrets بدون list در hard:** در بودجهٔ آزمایش practically پیدا نشدند؛ Success@2 فقط ticket GET+PATCH را هدف گرفته است.

---

## جدول ۳ — هدف بیرونی VAmPI (اعتبار خارجی)

| مورد | نتیجه |
|---|---|
| هدف | `erev0s/vampi` vulnerable @ `:5002` |
| حالت | evo + Bearer JWT |
| یافتهٔ تأییدشده | `GET /books/v1/{book_title}` (BOLA) |
| اعتبارسنجی دستی | بله (لو رفتن `secret` کتاب دیگری) |
| جزئیات | `eval/results/vampi/NOTES.md` |

---

## جدول ۴ — RESTler و EvoMaster روی همان ground truth BOLA (۲۴ نوامبر ۲۰۲۶)

جزئیات: `baselines_restler_evomaster/COMPARISON.md`

| ابزار | Recall گزارش BOLA (Metric A) | یادداشت |
|---|---:|---|
| **فازر ما (evo)** | **1.00** | Oracle چندهویتی |
| AuthProbe (دستی) | 0.25 | baseline قبلی مستقل |
| AuthProbe (پیش‌فرض) | 0.00 | |
| EvoMaster (black-box ~3m) | **0.00** | faultهای عمومی؛ نه BOLA |
| RESTler (test + fuzz-lean) | **0.00** | باکت‌های HTTP 500؛ نه BOLA |

**جملهٔ مجاز:** روی همین ground truth کاشته‌شدهٔ BOLA، فقط فازر ما هر ۸ مورد را گزارش کرد؛ RESTler/EvoMaster در این اجرا یافتهٔ BOLA گزارش نکردند (باگ‌های دیگری مثل 500 دیدند).  
**جملهٔ غیرمجاز:** RESTler یا EvoMaster ابزارهای بی‌ارزشی هستند.

---

## وضعیت فصل ارزیابی

| بلوک طرح آزمایش | وضعیت |
|---|---|
| A/B/C shop-hard + ablation آماری | انجام شد (`ablation_hard/summary_20261117_151512.json`) |
| D مقایسه منصفانه AuthProbe | انجام شد (`fair_authprobe/` + `AUTHPROBE_INDEPENDENT_20261123.md`) |
| E هدف بیرونی VAmPI | انجام شد؛ کمپین کامل در جدول ۵ |
| RESTler / EvoMaster vs BOLA GT | انجام شد (`baselines_restler_evomaster/COMPARISON.md` و جدول ۵) |
| Threats to validity | همین فایل و فصل ۵-۸ پایان‌نامه |
| پنج هدف بیرونی، ۳ تکرار | انجام شد (`eval/results/external/*/LATEST.md`) |

---

## جدول ۵ — پنج API آسیب‌پذیر عمومی (۲۹ نوامبر ۲۰۲۶، ۳ تکرار)

منبع: `eval/results/external/{juice,vampi,crapi,dvra,dvapi}/LATEST.md`.  
معیار الف = گزارش صریح BOLA. اعداد پس از اصلاح هیوریستیک‌اند. اولین اجرای held-out جداست: DVRA برابر ۰٫۵۰ برای فازر ما و AuthProbe؛ DVAPI برابر ۰٫۰۰ برای هر چهار ابزار (`HELDOUT_FIRST_RUN.md`).

| هدف | فازر ما R (P) | AuthProbe خودکار | AuthProbe دستی | EvoMaster | RESTler |
|---|---:|---:|---:|---:|---:|
| Juice Shop (۵/۳) | 1.00 (1.00) | 0.00 | 0.00 | 0.00 | 0.00 |
| VAmPI (۲/۱) | 1.00 (1.00) | 0.00 | 0.00 | 0.00 | 0.00 |
| crAPI (۳/۲) | 1.00 (1.00) | 0.00 | 0.33 (1.00) | 0.00 | 0.00 |
| DVRA held-out (۲/۳) | 1.00 (1.00) | 0.50 (1.00) | 0.50 (1.00) | 0.00 | 0.00 |
| DVAPI held-out (۱/۳) | 1.00 (1.00) | 0.00 | اجرا نشد | 0.00 | 0.00 |

مثبت کاذب فازر ما صفر است. EvoMaster روی crAPI، DVRA و DVAPI همهٔ endpointهای آسیب‌پذیر را با 2xx زد (معیار ب) و باز هم BOLA گزارش نکرد.
