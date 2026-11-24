# طرح آزمایش اصلاحی (۱–۲ هفته) — قبل از بستن فصل ارزیابی

هدف: یا نشان بدهیم **موتور تکاملی** روی فضای سخت، نسبت به `seed_only` / `random` / `brute` ارزش دارد  
یا صادقانه گزارش کنیم که ارزشش محدود به فضاهای بزرگ است.

این طرح پاسخ مستقیم به چهار نقد است:
1. ablation فعلی ادعای تکامل را ضعیف می‌کند  
2. P=R=1 روی بسترهای خودساخته سقف ارزیابی است  
3. مقایسه با AuthProbe باید منصفانه باشد  
4. معیار کارایی (#درخواست / زمان) و هدف بیرونی کم است  

---

## A. متغیرهای مستقل (Independent variables)

| متغیر | سطوح |
|---|---|
| `mode` | `evo`, `seed_only`, `random`, `brute` |
| `search_space` | `easy` (شناسه ۱..۲۰، متوالی) ، `hard` (UUID / شناسه پراکنده، N∈{1k,5k,20k} شیء) |
| `smart_seeds` | `on` / `off` (برای hard حتماً یک بلوک `off`) |
| `budget` | سقف درخواست probe: مثلاً 200 / 1000 / 5000 |
| `target` | `shop-hard` (جدید)، `crAPI`، `VAmPI` (در صورت بالا آمدن) |

ثابت‌ها: دو هویت، همان Oracle، همان OpenAPI parser، seed تصادفی متفاوت per run.

---

## B. معیارهای وابسته (Dependent metrics)

برای هر run ثبت شود:

1. **Recall@budget** روی ground truth آن بستر  
2. **Precision**  
3. **Req→first**: تعداد درخواست probe تا اولین یافتهٔ تأییدشده  
4. **Req→all**: تا پوشش همهٔ BOLAهای کاشته‌شده (یا ∞ اگر با بودجه نرسید)  
5. **Time→first / Time→all** (ثانیه wall-clock)  
6. **Success@budget**: آیا همهٔ vulnها پیدا شدند؟ (0/1)

خروجی آماری (چون تکامل تصادفی است):

- برای هر سلول `(mode × space × budget)` : **n=10 تکرار**  
- گزارش: میانگین ± انحراف معیار (و در صورت امکان میانه)

---

## C. آزمایش ۱ — «آیا تکامل لازم است؟» (حیاتی)

### بستر `shop-hard` (باید ساخته شود)
- حداقل یک resource آسیب‌پذیر BOLA  
- شناسه‌ها **غیرمتوالی** (UUID یا intهای تصادفی پراکنده در بازهٔ بزرگ)  
- تعداد اشیاء: سطوح 1k / 5k / 20k (اگر 20k سنگین است، 1k و 5k کافی است)  
- list endpoint برای مالک وجود داشته باشد تا ownership واقعی قابل کشف باشد، ولی **حدس کور** سخت باشد  
- حداقل یک endpoint بدون list هم بماند  

### پروتکل
```
for N in [1000, 5000]:
  for mode in [evo, seed_only, random, brute]:
    for smart in [off]:          # بلوک اصلی
      for budget in [200, 1000, 5000]:
        for rep in 1..10:
          reseed DB with new random IDs
          run fuzzer(mode, smart_seeds=smart, budget=budget, seed=rep)
          log metrics
```

بلوک فرعی (اختیاری): `smart=on` فقط برای نشان دادن اینکه با بذر مالکیت‌آگاه، فضا دوباره «آسان» می‌شود.

### فرضیه‌ها
- **H1:** در `hard` + `smart=off`، با بودجهٔ محدود، `evo` به Req→all کمتر از `random` و Success بالاتر از `seed_only` می‌رسد.  
- **H2:** `brute` یا تمام بودجه را می‌خورد یا به Timeout/Failure می‌رسد.  
- اگر H1 رد شد → در پایان‌نامه بنویس: «با این Oracle و seeding، تکامل مزیت پایدار نشان نداد؛ ارزش اصلی پوشش سناریو نسبت به AuthProbe است.»

---

## D. آزمایش ۲ — کارایی در برابر AuthProbe (منصفانه)

روی **همان** `shop` فعلی و در صورت امکان `shop-hard`:

| ابزار/حالت | یادداشت منصفانه |
|---|---|
| AuthProbe default | رفتار واقعی ابزار |
| AuthProbe configured (manual resources) | بهترین حالت معقول AuthProbe |
| Our `evo` | پیشنهادی |
| Our `brute` (early-stop on/off جدا گزارش شود) | baseline هزینه |

معیارها: Recall، Precision، **تعداد درخواست**، **زمان**، و تفکیک:
- فقط GET (محدودهٔ طراحی AuthProbe)
- همهٔ متدها (محدودهٔ فازر ما) — در دو جدول جدا

جملهٔ مجاز در متن:
> «روی سناریوهای خارج از تمرکز AuthProbe (بدون list / nested / write / body-id) پوشش بالاتری داریم.»

جملهٔ غیرمجاز:
> «AuthProbe ابزار ضعیفی است.»

---

## E. آزمایش ۳ — هدف بیرونی (ضد ارزیابی دایره‌ای)

حداقل یکی:

1. **VAmPI** (سبک‌تر برای شروع)  
2. **crAPI** (سنگین‌تر، واقعی‌تر)

پروتکل حداقلی:
- دو کاربر بساز / توکن بگیر  
- OpenAPI را به فازر بده  
- فقط localhost / محیط آزمایشی خودت  
- یافته‌ها را **دستی sample-validate** کن (حداقل ۵ مورد)  
- ground truth کامل نداری → معیارها: #یافته‌های تأییدشده، #درخواست، نرخ رد دستی (false alarm تخمینی)

اگر بالا نیامد یا خیلی طول کشید: در گزارش هفتگی به استاد بگو و همان `shop-hard` را اولویت بده.

---

## F′. نتایج `--full` (۱۷ نوامبر ۲۰۲۶) — جدول اصلی فصل ارزیابی

تنظیم: `N=1000`, `id_max=100000`, `smart_seeds=off`, `blind_pool=on`, `expected_vuln=2` (ticket GET+PATCH), `n=10`.  
Recall روی truth سه‌تایی است (شامل secrets) → سقف عملی ≈0.67 وقتی فقط ticketها پیدا شوند.

| mode | budget | Recall | Success@2 | Req→all (وقتی موفق) |
|---|---:|---|---|---|
| **evo** | 200 | 0.57±0.16 | **0.70±0.48** | **24±4** |
| random | 200 | 0.03±0.11 | 0 | — |
| seed_only | 200 | 0 | 0 | — |
| brute | 200 | 0.33±0 | 0 | — |
| **evo** | 1000 | 0.57±0.16 | **0.70±0.48** | **28±9** |
| random | 1000 | 0.03±0.11 | 0 | — |
| seed_only | 1000 | 0.03±0.11 | 0 | — |
| brute | 1000 | 0.67±0 | **1.00±0** | 330±0 |
| **evo** | 5000 | **0.67±0** | **1.00±0** | **33±10** |
| random | 5000 | 0.13±0.17 | 0 | — |
| seed_only | 5000 | 0 | 0 | — |
| brute | 5000 | 0.67±0 | 1.00±0 | 330±0 |

**جمع‌بندی برای متن پایان‌نامه**
- **H1 تأیید:** با `smart=off` روی فضای پراکنده، `evo` ≫ `seed_only` و `random` (Success آن‌ها عملاً صفر).
- **در برابر brute:** با بودجهٔ بزرگ هر دو به Success=1 می‌رسند، ولی `evo` حدود **۱۰×** کمتر درخواست می‌زند (Req→all ≈33 در برابر 330).
- با بودجهٔ خیلی کم (200)، فقط `evo` شانس غیرصفر برای پوشش هر دو متد ticket دارد.
- secrets (no-list) در این بودجه تقریباً پیدا نمی‌شود → در متن جدا به‌عنوان محدودیت فضای کور ذکر شود.

فایل‌ها:  
`eval/results/ablation_hard/runs_20261117_151512.csv`  
`eval/results/ablation_hard/summary_20261117_151512.json`  

پایلوت قبلی (N=200): `summary_20261117_142013.json`

### آزمایش ۲ (AuthProbe منصفانه) — انجام‌شده ۲۰۲۶-۱۱-۲۳
- جداول GET-only / all-methods: `eval/results/fair_authprobe/FAIR_AUTHPROBE.md`
- جداول پایان‌نامه + threats: `eval/results/THESIS_EVAL_TABLES.md`

### آزمایش ۳ (VAmPI) — انجام‌شده ۲۰۲۶-۱۱-۲۳
- یافته: BOLA روی `GET /books/v1/{book_title}` با اعتبارسنجی دستی
- یادداشت: `eval/results/vampi/NOTES.md`

---

## F. خروجی‌های تحویلی قبل از بستن فصل ارزیابی

1. `testbeds/tb_hard.py` + `truth/hard.json` (sparse int IDs)  
2. `eval/run_ablation_stats.py` — n تکرار، CSV/JSON از میانگین±std  
3. جدول‌های آماده برای پایان‌نامه:
   - جدول H1 (hard space)  
   - جدول مقایسه منصفانه با AuthProbe  
   - (اختیاری) جدول VAmPI/crAPI  
4. یک پاراگراف «تهدید به اعتبار» (threats to validity): بستر خودساخته، تصادفی بودن GA، محدودهٔ دو هویت  

---

## G. زمان‌بندی پیشنهادی

| روز | کار |
|---|---|
| ۱–۲ | پیاده‌سازی `shop-hard` + ground truth |
| ۳–۴ | harness آماری (۱۰ تکرار، بودجه، CSV) |
| ۵–۶ | اجرای کامل آزمایش ۱ و رسم/جدول |
| ۷–۸ | مقایسه منصفانه AuthProbe + نوشتن تفسیر |
| ۹–۱۰ | تلاش VAmPI یا crAPI؛ گزارش هفتگی برای دکتر ذاکری |

موازی: نوشتن فصول مقدمه / پیشینه / معماری (بدون قفل کردن اعداد نهایی ارزیابی).

---

## H. دستورهای هدف (پس از پیاده‌سازی)

```bash
# مثال — بعد از آماده شدن harness
python eval/run_ablation_stats.py \
  --target shop-hard --n 10 \
  --modes evo,seed_only,random,brute \
  --budgets 200,1000,5000 \
  --no-smart-seeds \
  --out eval/results/ablation_hard/

python eval/run_ablation_stats.py \
  --target shop --n 5 \
  --modes evo,brute \
  --compare-authprobe \
  --out eval/results/fair_authprobe/
```
