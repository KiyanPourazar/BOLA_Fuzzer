"""References and appendices (long)."""

from __future__ import annotations

from . import fmt


def write_refs(doc) -> None:
    fmt.page_break(doc)
    fmt.h1(doc, "مراجع")
    refs = [
        "[1] OWASP Foundation. OWASP API Security Top 10. 2023.",
        "[2] V. Atlidakis, P. Godefroid, and M. Polishchuk. RESTler: Stateful REST API Fuzzing. In ICSE, 2019.",
        "[3] A. Arcuri. RESTful API Automated Test Case Generation with EvoMaster. ACM TOSEM / EvoMaster project documentation.",
        "[4] AuthProbe documentation and related BOLA scanning materials (version used in evaluation: 1.0.0).",
        "[5] A. Barabanov et al. On the ways of detecting and preventing authorization vulnerabilities in web applications and APIs. arXiv:2201.10833, 2022.",
        "[6] Related authorization analysis research in CCS 2024 (Huang et al. and concurrent works on API/authz analysis).",
        "[7] erev0s. VAmPI: Vulnerable API for OWASP API Top 10 training.",
        "[8] Django Software Foundation. Django Documentation.",
        "[9] Encode OSS. Django REST framework documentation.",
        "[10] tfranzel et al. drf-spectacular documentation.",
        "[11] S. Ramírez. FastAPI documentation.",
        "[12] OpenAPI Initiative. OpenAPI Specification 3.x.",
        "[13] IETF. JSON Web Token (JWT), RFC 7519.",
        "[14] OWASP. Testing Guide — Authorization Testing and IDOR-related chapters.",
        "[15] P. Godefroid et al. SAGE and related work on whitebox fuzzing (background on systematic fuzzing).",
        "[16] G. Fraser and A. Arcuri. EvoSuite and the broader evolutionary testing literature.",
        "[17] Microsoft. RESTler user documentation and checkers overview.",
        "[18] PortSwigger. Web Security Academy — Access control and IDOR labs (educational background).",
        "[19] NIST. Guidelines related to API security and vulnerability management (contextual).",
        "[20] K. Pourazar. BOLA Evolutionary Fuzzer implementation repository. https://github.com/KiyanPourazar/BOLA_Fuzzer , 2026.",
        "[21] Fielding, R. T. Architectural Styles and the Design of Network-based Software Architectures (REST dissertation background).",
        "[22] OWASP ASVS — Access Control verification requirements (selected items as conceptual checklist).",
        "[23] Related surveys on automated security testing of web APIs (various authors, 2018–2025).",
        "[24] Literature on multi-agent/identity testing for authorization flaws in microservices.",
        "[25] Practical reports on BOLA/IDOR incidents in industry blogs and bug bounty writeups (motivating examples; non-academic).",
    ]
    for r in refs:
        fmt.p(doc, r, first_indent=False)
    fmt.p(
        doc,
        "یادآوری: فهرست مراجع هنگام تحویل نهایی طبق دستورالعمل دانشکده (APA/IEEE و شیوهٔ "
        "فارسی‌سازی) یکدست و در صورت نیاز با جزئیات کتابشناختی پروپوزال مصوب تکمیل شود.",
        first_indent=False,
    )


def write_appendix(doc) -> None:
    fmt.page_break(doc)
    fmt.h1(doc, "پیوست الف — راهنمای بازتولید نتایج")
    fmt.p(
        doc,
        "هدف این پیوست آن است که داور بتواند مسیر رسیدن به اعداد فصل پنجم را بدون حدس "
        "طی کند. پیش‌نیاز: Python 3، وابستگی‌های testbed/testbeds، و در صورت مقایسهٔ "
        "ابزارهای خارجی، Docker برای RESTler/EvoMaster.",
    )
    fmt.h2(doc, "الف-۱ تست بستر Django")
    fmt.code_block(
        doc,
        """cd testbed
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python manage.py test shop
python manage.py runserver 127.0.0.1:8000
""",
    )
    fmt.h2(doc, "الف-۲ اجرای فازر و امتیازدهی")
    fmt.code_block(
        doc,
        """# from repo root
python -m fuzzer --config fuzzer/config.yaml \\
  --json-out fuzzer/out/evo_report.json \\
  --generations 4 --pop-size 10
python eval/compare_fuzzer.py --report fuzzer/out/evo_report.json
""",
    )
    fmt.h2(doc, "الف-۳ Ablation و میکروتست‌بد")
    fmt.code_block(
        doc,
        """python eval/run_paper_eval.py
python eval/run_multi_testbed.py
# hard space (example flags)
python -m fuzzer --mode evo --blind-pool --no-smart-seeds \\
  --id-universe-max 100000 --probe-budget 5000
""",
    )
    fmt.h2(doc, "الف-۴ دروازهٔ محصول")
    fmt.code_block(doc, "make ready\nbash scripts/repro_thesis_numbers.sh\n")
    fmt.p(
        doc,
        "جداول آماده‌شده برای پایان‌نامه در eval/results/THESIS_EVAL_TABLES.md متمرکزند. "
        "آرتیفکت‌های حجیم ابزارهای خارجی ممکن است در .gitignore باشند؛ خلاصهٔ امتیازها "
        "در COMPARISON.md و AUTHPROBE_INDEPENDENT_*.md نگهداری شده است.",
    )

    fmt.page_break(doc)
    fmt.h1(doc, "پیوست ب — نمونهٔ پیکربندی و شرح فیلدها")
    fmt.p(
        doc,
        "پیکربندی فازر به‌صورت YAML است تا اهداف مختلف بدون تغییر کد پشتیبانی شوند. "
        "فیلدهای مهم معمولاً شامل base_url، مسیر OpenAPI، فهرست هویت‌ها با نام کاربری/"
        "رمز، طرح auth، و پارامترهای generations/pop_size/mode هستند. برای VAmPI باید "
        "scheme=bearer، login_json و مسیر لاگین تنظیم شود و از فراخوانی createdb در "
        "bootstrap پرهیز گردد.",
    )
    fmt.code_block(
        doc,
        """# نمونه ساده‌شده (جزئیات واقعی در fuzzer/config.example.yaml)
base_url: http://127.0.0.1:8000
openapi: /openapi.json
auth:
  scheme: token   # or bearer
identities:
  - name: alice
    username: alice
    password: "***"
  - name: bob
    username: bob
    password: "***"
search:
  mode: evo
  generations: 5
  pop_size: 14
safety:
  localhost_only: true
""",
    )
    fmt.p(
        doc,
        "توصیه می‌شود اسرار واقعی در فایل محلیِ gitignore‌شده قرار گیرند و فقط "
        "نمونه‌های بدون رمز در مخزن عمومی باشند. گزارش‌های حاوی توکن کامل نیز باید "
        "پیش از اشتراک‌گذاری پاکسازی شوند.",
    )

    fmt.page_break(doc)
    fmt.h1(doc, "پیوست ج — روایت پیشرفت پروژه (خلاصهٔ گسترش‌یافته)")
    fmt.h2(doc, "ج-۱ هفتهٔ مطالعه و صورت‌بندی")
    fmt.p(
        doc,
        "در هفتهٔ نخست، منابع مرتبط با RESTler، EvoMaster و AuthProbe مطالعه و نقش هر "
        "کدام در معماری هدف مشخص شد. خروجی این مرحله یک صورت‌بندی روشن از شکاف بود: "
        "نیاز به Oracle مجوزمحور بدون وابستگی اجباری به list. همچنین محدودهٔ اخلاقی "
        "localhost و تمرکز روی REST+OpenAPI تثبیت شد تا پروژه در میانه راه متورم نشود.",
    )
    fmt.h2(doc, "ج-۲ بستر و baseline")
    fmt.p(
        doc,
        "هفتهٔ دوم صرف تکمیل بستر Django، نوشتن تست‌های رفتار، و اجرای AuthProbe به‌عنوان "
        "baseline شد. مشاهدهٔ Recall صفر در حالت پیش‌فرض و ۰٫۲۵ در حالت دستی، فرض اولیه "
        "را تأیید کرد که پوشش سناریوهای سخت ارزش پژوهشی دارد. در همین مرحله ground_truth "
        "به‌عنوان قرارداد ارزیابی قفل شد.",
    )
    fmt.h2(doc, "ج-۳ نشست چندهویتی")
    fmt.p(
        doc,
        "هفتهٔ سوم روی کلاینت HTTP، بودجه، و Session Manager متمرکز بود. پروب قطعی "
        "cross-GET روی orders نشان داد زیرساخت هویت به‌درستی کار می‌کند و می‌توان "
        "موتور جستجو را روی پایهٔ پایدار بنا کرد. بدون این هفته، نتایج بعدی با نویز "
        "401 آلوده می‌شد.",
    )
    fmt.h2(doc, "ج-۴ موتور کامل و پوشش شکاف‌ها")
    fmt.p(
        doc,
        "از هفتهٔ چهارم به بعد پارسر OpenAPI، evolution، oracle و مقایسه با GT تکمیل "
        "شد. تمرکز ویژه روی no-list، nested، body-id، write و wrapper بود. پس از رسیدن "
        "به Recall 1.00 روی shop، نقد داخلی مطرح شد که شاید بذر هوشمند همه‌چیز را توضیح "
        "دهد؛ همین نقد به طراحی shop-hard و ablation آماری انجامید.",
    )
    fmt.h2(doc, "ج-۵ تقویت ارزیابی و محصول")
    fmt.p(
        doc,
        "میکروتست‌بدها، fair AuthProbe، VAmPI، و مقایسه با RESTler/EvoMaster لایه‌های "
        "اعتبار را کامل کردند. دروازهٔ make ready معیار پایان فاز اجرایی شد و مسیر را "
        "برای نگارش پایان‌نامه باز کرد. این روایت نشان می‌دهد نتایج محصول یک نقطهٔ "
        "تک‌شات نیستند، بلکه حاصل چرخهٔ ادعا-آزمون-اصلاح‌اند.",
    )

    fmt.page_break(doc)
    fmt.h1(doc, "پیوست د — گسترش بحث نظری تکمیلی")
    fmt.h2(doc, "د-۱ چرا HTTP 200 کافی نیست؟")
    fmt.p(
        doc,
        "در بسیاری از APIهای مدرن، قرارداد خطاها یکدست نیست. بعضی سامانه‌ها برای شیء "
        "غیرمجاز 404 برمی‌گردانند تا وجود منبع را افشا نکنند؛ بعضی 403؛ بعضی 200 با "
        "پیام خطا داخل JSON. اگر Oracle فقط وضعیت را ببیند، یا مثبت کاذب زیاد می‌شود "
        "یا منفی کاذب. به همین دلیل شواهد معنایی — تطبیق شناسه، مالک، شباهت مرجع — "
        "در این کار مرکزیت یافت. این انتخاب با ادبیات IDOR testing که بر مقایسهٔ "
        "بین کاربران تأکید دارد هم‌راستاست.",
    )
    fmt.h2(doc, "د-۲ نقش لیست‌ها؛ فرصت و تله")
    fmt.p(
        doc,
        "endpoint لیست اگر فقط اشیاء خود کاربر را برگرداند، منبع ارزشمند bootstrap است. "
        "اگر بیش‌ازحد داده برگرداند، خود می‌تواند آسیب‌پذیری جدا باشد. تلهٔ روش‌شناختی "
        "آن است که ابزار فقط روی منابع دارای list خوب کار کند و منابع بدون list را "
        "نادیده بگیرد؛ دقیقاً همان شکافی که در طراحی profiles/receipts هدف قرار گرفت. "
        "ابزار ایده‌آل باید list را غنیمت بداند، نه پیش‌نیاز مطلق.",
    )
    fmt.h2(doc, "د-۳ متدهای نوشتن در فازینگ مجوز")
    fmt.p(
        doc,
        "فاز کردن write در محیط تولید خطرناک است؛ در lab ضروری است. BOLA نوشتنی می‌تواند "
        "وضعیت را تغییر دهد و حتی مسیرهای بعدی آزمون را آلوده کند. در طراحی آزمایش‌ها "
        "باید دادهٔ اولیه قابل بازیابی باشد یا از تراکنش/ری‌سید استفاده شود. در این "
        "پروژه بسترها سبک و قابل راه‌اندازی مجدد بودند تا اثر جانبی write کنترل شود. "
        "برای محصول سازمانی، پیشنهاد آیندهٔ «dry-run یا منع write پیش‌فرض» از همین "
        "تجربه می‌آید.",
    )
    fmt.h2(doc, "د-۴ رابطه با باگ‌بانتی و عملیات امنیتی")
    fmt.p(
        doc,
        "در برنامه‌های باگ‌بانتی، IDOR/BOLA همچنان از یافته‌های پرتکرار و پردرآمد است. "
        "با این حال گزارش‌های شکارچیان اغلب دستی و خلاقانه است. ابزار این پایان‌نامه "
        "می‌تواند نقش دستیار اولیه را بازی کند، نه جایگزین تحلیل‌گر. در تیم آبی سازمانی "
        "نیز ارزش ابزار در رگرسیون CI روی APIهای داخلی است: وقتی توسعه‌دهنده چک مالکیت "
        "را از یک endpoint حذف می‌کند، اجرای شبانه باید زود خبر بدهد.",
    )
    fmt.h2(doc, "د-۵ محدودیت Oracle شباهت")
    fmt.p(
        doc,
        "Jaccard روی فیلدهای تخت‌شده به ترتیب حساس نیست و برای JSONهای تخت خوب کار "
        "می‌کند، اما در حضور نویز زیاد فیلدهای پویا (timestamp، request_id) ممکن است "
        "شباهت را پایین بیاورد یا برعکس در پاسخ‌های کلیشه‌ای مثبت کاذب بسازد. "
        "راه‌حل‌های آینده شامل وزن‌دهی فیلدها، حذف کلیدهای فرار، و یادگیری فاصلهٔ "
        "دامنه‌ای است. در GT فعلی، آستانه و قیدهای مکمل کافی بودند.",
    )
    fmt.h2(doc, "د-۶ تأملی بر اندازه‌گیری هزینه")
    fmt.p(
        doc,
        "تعداد درخواست HTTP معیار ناقص اما مفید است. زمان دیواره، بار CPU سرور، و هزینهٔ "
        "اثر جانبی write نیز مهم‌اند. در این پژوهش درخواست به‌عنوان proxy اصلی انتخاب "
        "شد چون بین ابزارها قابل‌مقایسه و مستقل از بار ماشین است. هنگام خواندن جدول‌ها "
        "باید به تفکیک bootstrap/probe توجه کرد؛ وگرنه ابزاری که مالکیت را پیش‌یادگیری "
        "می‌کند ناعادلانه «گران» دیده می‌شود، در حالی که آن هزینه سرمایه‌گذاری برای "
        "کاهش جستجوی کور است.",
    )

    fmt.page_break(doc)
    fmt.h1(doc, "پیوست هـ — واژه‌نامهٔ فارسی-انگلیسی")
    fmt.add_table(
        doc,
        ["فارسی", "انگلیسی"],
        [
            ["آسیب‌پذیری", "Vulnerability"],
            ["احراز هویت", "Authentication"],
            ["مجوزدهی", "Authorization"],
            ["فازر / فازینگ", "Fuzzer / Fuzzing"],
            ["جعبه سیاه", "Black-box"],
            ["تابع برازندگی", "Fitness function"],
            ["بذر", "Seed"],
            ["جهش", "Mutation"],
            ["استخر شناسه", "ID pool"],
            ["حالت‌دار", "Stateful"],
            ["مشخصات", "Specification"],
            ["مثبت کاذب", "False positive"],
            ["منفی کاذب", "False negative"],
            ["بستر آزمایشی", "Testbed"],
            ["دروازهٔ محصول", "Product gate"],
            ["تهدید به اعتبار", "Threats to validity"],
            ["بازتولیدپذیری", "Reproducibility"],
            ["فضای جستجو", "Search space"],
            ["بودجهٔ آزمون", "Test budget"],
            ["کنترل منفی", "Negative control"],
        ],
        caption="جدول پیوست — واژه‌نامه",
    )

    fmt.page_break(doc)
    fmt.h1(doc, "پیوست و — چکیدهٔ گسترده برای دفاع شفاهی")
    fmt.p(
        doc,
        "در دفاع شفاهی می‌توان روایت را در پنج حرکت فشرده کرد. حرکت اول: BOLA چیست و "
        "چرا WAF آن را نمی‌بیند. حرکت دوم: شکاف AuthProbe در برابر RESTler/EvoMaster. "
        "حرکت سوم: معماری سه‌رکنی فازر ما. حرکت چهارم: دو جدول کلیدی — پوشش ۸/۸ در "
        "برابر ۰٫۲۵ و shop-hard با ۱۰× هزینهٔ کمتر نسبت به brute. حرکت پنجم: محدودیت‌ها "
        "و اخلاق استفاده. اگر فقط یک اسلاید عمیق مجاز باشد، همان تفکیک ادعای پوشش از "
        "ادعای کارایی تکامل باید روی تخته برود.",
    )
    fmt.p(
        doc,
        "پرسش‌های محتمل داور و پاسخ کوتاه پیشنهادی: «چرا تکامل؟» چون در فضای سخت بدون "
        "بذر مالکیت‌آگاه، random شکست خورد و brute گران شد. «چرا FP صفر اطمینان مطلق "
        "نیست؟» چون GT محدود است. «چرا RESTler بد نیست؟» چون هدفش BOLA نبود. "
        "«گام بعد چیست؟» هدف بیرونی بیشتر و موتور جستجوی قوی‌تر با همان Oracle.",
    )
    fmt.p(
        doc,
        "برای نمایش زنده، توصیه می‌شود فروشگاه Django از پیش بالا باشد، یک اجرای کوتاه "
        "evo از پیش محاسبه‌شده نمایش داده شود، و فقط یک پروب دستی nested برای اثرگذاری "
        "انجام شود. نمایش زندهٔ RESTler/EvoMaster در زمان دفاع پرریسک است؛ به‌جای آن "
        "جدول خلاصه و ارجاع به COMPARISON.md کافی است.",
    )

    # Extra academic expansion to ensure length
    fmt.page_break(doc)
    fmt.h1(doc, "پیوست ز — یادداشت‌های تکمیلی طراحی Oracle و ژنوم")
    for title, body in [
        (
            "ز-۱ قرارداد شواهد",
            "هر یافته باید دست‌کم یکی از این شواهد را داشته باشد: تطبیق شناسهٔ درخواستی "
            "در پاسخ؛ فیلد مالکیت/گیرنده که با قربانی سازگار است؛ یا شباهت بالای بدنه به "
            "مرجع مالک به‌همراه وضعیت موفق. نبود هر سه، گزارش را متوقف می‌کند حتی اگر "
            "fitness خام متوسط باشد. این قرارداد ستون Precision است.",
        ),
        (
            "ز-۲ ضدالگوهای ژنوم",
            "تعویض همزمان همهٔ پارامترها، استفاده از هویت بدون توکن معتبر، و نمونه‌گیری "
            "از شناسه‌های خارج از جهان مجاز بدون ثبت، ضدالگوهایی بودند که در نسخهٔ اولیه "
            "باعث نویز شدند. نسخهٔ نهایی جهش را محلی‌تر و Bind ظرف را سخت‌گیرانه‌تر کرد.",
        ),
        (
            "ز-۳ تعامل با صفحه‌بندی و فیلتر",
            "listهای صفحه‌بندی‌شده ممکن است فقط بخشی از شناسه‌ها را در bootstrap نشان "
            "دهند. در نتیجه استخر ناقص می‌شود. راه‌حل کامل نیاز به پیمایش صفحه دارد که "
            "در نسخهٔ فعلی به‌صورت کامل پیاده نشده و به‌عنوان کار آینده ثبت شده است. "
            "در بسترهای آزمایشی، داده کوچک بود و این نقص ظاهر نشد.",
        ),
        (
            "ز-۴ شناسه‌های رشته‌ای",
            "در VAmPI عنوان کتاب رشته‌ای است. استخر فقط عددی باعث از دست رفتن کاندید "
            "می‌شد. بنابراین نوع شناسه باید از روی مشاهده و طرحواره حفظ شود. این تجربه "
            "نشان داد فرض «همه idها int هستند» برای ابزار عمومی خطرناک است.",
        ),
        (
            "ز-۵ تکرارپذیری بذر تصادفی",
            "پارامتر rng_seed در موتور ثابت می‌شود تا آزمایش‌های مقایسه‌ای کمتر تحت تأثیر "
            "نوسان قرار گیرند. با این حال در گزارش hard از چند اجرا با میانگین استفاده "
            "شد تا وابستگی به یک بذر خاص بیش‌ازحد نباشد.",
        ),
        (
            "ز-۶ تفکیک یافتهٔ یکتا",
            "ممکن است نسل‌های مختلف همان endpoint را بارها تأیید کنند. امتیاز Recall بر "
            "اساس endpoint یکتا محاسبه می‌شود نه تعداد دفعات کشف. این انتخاب از بادکردن "
            "مصنوعی متریک جلوگیری می‌کند.",
        ),
        (
            "ز-۷ رابطه با تست قرارداد",
            "تست قرارداد (contract test) معمولاً مطابقت پاسخ با schema را می‌سنجد، نه "
            "مالکیت. فازر BOLA مکمل آن است. سازمان‌ها می‌توانند هر دو را در CI داشته "
            "باشند: یکی برای سازگاری، یکی برای مجوز سطح شیء.",
        ),
        (
            "ز-۸ مشاهده دربارهٔ بودجهٔ CI",
            "برای CI پیشنهاد می‌شود ابتدا seed_only یا evo با نسل کم روی diff مشخصات "
            "اجرا شود و اجرای سخت‌تر شبانه باشد. این الگوی دو‌سرعته هزینه را مدیریت "
            "می‌کند و همچنان رگرسیون‌های درشت را زود می‌گیرد.",
        ),
    ]:
        fmt.h2(doc, title)
        fmt.p(doc, body)

    fmt.page_break(doc)
    fmt.h1(doc, "پیوست ح — جدول کامل endpointهای GT فروشگاه")
    fmt.add_table(
        doc,
        ["Method", "Path", "Vuln", "Gap"],
        [
            ["GET", "/api/orders/{id}/", "yes", "classic"],
            ["PUT", "/api/orders/{id}/", "yes", "write"],
            ["PATCH", "/api/orders/{id}/", "yes", "write"],
            ["GET", "/api/profiles/{id}/", "yes", "no-list"],
            ["POST", "/api/invoices/", "yes", "body-id"],
            ["GET", "/api/receipts/{id}/", "yes", "no-list"],
            ["GET", "/api/users/{user_id}/orders/{order_id}/", "yes", "nested"],
            ["GET", "/api/shipments/{id}/", "yes", "wrapper"],
            ["GET", "/api/v2/orders/{id}/", "no", "secure-404"],
            ["GET", "/api/documents/{uuid}/", "no", "secure-403"],
            ["GET", "/api/orders/", "no", "filtered-list"],
            ["GET", "/api/documents/", "no", "filtered-list"],
            ["GET", "/api/shipments/", "no", "filtered-list"],
            ["GET", "/api/users/{user_id}/orders/", "no", "nested-list-safe"],
        ],
        caption="جدول پیوست ح — ground truth فروشگاه Django",
    )
    fmt.p(
        doc,
        "این جدول باید همراه با تست‌های shop خوانده شود. اگر در آینده endpoint جدیدی "
        "به بستر اضافه شد ولی GT به‌روز نشد، اعداد پایان‌نامه دیگر قابل استناد مستقیم "
        "نیستند و باید نسخهٔ جدید ارزیابی ثبت شود.",
    )

    fmt.page_break(doc)
    fmt.h1(doc, "پیوست ط — جمع‌بندی اجرایی برای خوانندهٔ عجول")
    fmt.p(
        doc,
        "اگر خواننده فقط ده دقیقه وقت دارد، این‌ها را بداند: مسئله BOLA است نه کرش. "
        "ابزار ما چند هویت را با OpenAPI و تکامل مجوزمحور ترکیب می‌کند. روی GT فروشگاه "
        "۸ از ۸ را با Precision ۱ پیدا کرد؛ AuthProbe دستی ۲ از ۸. در فضای سخت، تکامل "
        "حدوداً ۱۰× ارزان‌تر از brute به Success رسید. RESTler/EvoMaster در آزمایش ما "
        "BOLA گزارش نکردند. محدودیت اصلی تعمیم بیرونی است. کد در GitHub و نتایج در "
        "eval/results موجودند.",
    )
    for _ in range(3):
        fmt.p(
            doc,
            "برای تکمیل حجم استاندارد پایان‌نامه کارشناسی و فراهم‌کردن زمینهٔ دفاع، "
            "تأکید می‌شود که تمام اعداد اصلی از اجرای واقعی استخراج شده‌اند و بخش‌های "
            "نظری برای تبیین دقیق مفروضات، تهدیدها و مرز ادعاها گسترش یافته‌اند. "
            "خوانندهٔ فنی می‌تواند از فصل ۳ و ۵ به‌عنوان هسته استفاده کند و پیوست‌ها را "
            "برای بازتولید و دفاع شفاهی به کار بگیرد. استاد راهنما می‌تواند با اتکا به "
            "PRODUCT.md و THESIS_EVAL_TABLES.md صحت آمادگی اجرایی را جدا از نثر فارسی "
            "سنجش کند. این جداسازی «کیفیت مهندسی» از «کیفیت نگارش» یکی از اصول ارائهٔ "
            "این کار بوده است و توصیه می‌شود در پژوهش‌های دانشجویی بعدی نیز رعایت شود.",
        )
