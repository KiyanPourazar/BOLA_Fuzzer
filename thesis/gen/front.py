"""Front matter: title, abstracts, TOC."""

from __future__ import annotations

from . import fmt


def write(doc) -> None:
    fmt.add_title_block(
        doc,
        [
            "دانشگاه صنعتی امیرکبیر (پلی‌تکنیک تهران)",
            "دانشکده مهندسی کامپیوتر",
            "پایان‌نامه کارشناسی",
            "",
            "طراحی و پیاده‌سازی فازر هوشمند تکاملی",
            "برای کشف آسیب‌پذیری‌های BOLA",
            "در واسط‌های برنامه‌نویسی کاربردی",
            "",
            "نگارش:",
            "کیان پورآذر",
            "",
            "استاد راهنما:",
            "دکتر مرتضی ذاکری",
            "",
            "آذر ۱۴۰۴",
        ],
    )
    fmt.page_break(doc)

    fmt.h1(doc, "تعهدنامه اصالت اثر")
    fmt.p(
        doc,
        "اینجانب کیان پورآذر تعهد می‌نمایم که این پایان‌نامه حاصل پژوهش و تلاش اینجانب است و "
        "هر جا از آثار دیگران بهره برده‌ام، با ذکر منبع مشخص کرده‌ام. استفاده از ابزارهای کمکی "
        "نرم‌افزاری و هوش مصنوعی، در صورت وجود، صرفاً در چارچوب پیاده‌سازی فنی، ویرایش نگارشی "
        "و سامان‌دهی مستندات بوده و مسئولیت صحت علمی ادعاها، ارزیابی تجربی و تفسیر نتایج "
        "بر عهدهٔ نگارنده است. داده‌های ارزیابی گزارش‌شده در این متن از اجرای واقعی روی "
        "بسترهای آزمایشی محلی استخراج شده‌اند و نباید به‌عنوان ادعا دربارهٔ همهٔ APIهای "
        "تولیدی جهان تعبیر شوند.",
    )
    fmt.p(
        doc,
        "همچنین متعهد می‌شوم ابزار پیاده‌سازی‌شده صرفاً برای اهداف آموزشی و آزمایش روی "
        "سامانه‌های مجاز (به‌ویژه localhost) به‌کار رود و استفادهٔ غیرمجاز از آن روی "
        "سامانه‌های دیگران خلاف اخلاق حرفه‌ای و قوانین جاری است.",
    )
    fmt.page_break(doc)

    fmt.h1(doc, "چکیده")
    fmt.p(
        doc,
        "کنترل دسترسی نادرست در سطح شیء که در ادبیات امنیت وب و API با نام‌های "
        "Broken Object Level Authorization (BOLA) و در بسیاری از موارد Insecure Direct Object Reference (IDOR) "
        "شناخته می‌شود، طبق فهرست OWASP API Security Top 10 یکی از خطرناک‌ترین رده‌های "
        "آسیب‌پذیری در واسط‌های برنامه‌نویسی کاربردی است. در این کلاس از نقص‌ها، مهاجم "
        "احرازهویت‌شده بدون نیاز به دور زدن لایهٔ لاگین، صرفاً با دست‌کاری شناسهٔ شیء "
        "(در مسیر، پارامتر پرس‌وجو یا بدنهٔ درخواست) به داده یا عملیات متعلق به کاربر دیگر "
        "دسترسی پیدا می‌کند. ویژگی کلیدی این حملات آن است که درخواست مخرب از نظر ساختار "
        "پروتکل HTTP با درخواست قانونی تمایز ظاهری کمی دارد؛ در نتیجه دیوارهای آتش لایهٔ "
        "برنامه، سامانه‌های تشخیص نفوذ مبتنی بر امضا، و بسیاری از اسکنرهای تک‌هویتی "
        "در برابر آن کم‌اثرند.",
    )
    fmt.p(
        doc,
        "مسئلهٔ کشف سیستماتیک BOLA در عمل با چند چالش درهم‌تنیده روبه‌روست. نخست، فضای "
        "شناسه‌ها می‌تواند بسیار بزرگ، پراکنده یا شبه‌تصادفی باشد و جستجوی کور ناکارآمد "
        "شود. دوم، شناسه لزوماً فقط در یک جایگاه کلاسیک path نیست و ممکن است در بدنهٔ JSON، "
        "مسیرهای تودرتو، یا ترکیب چند پارامتر ظاهر شود. سوم، پاسخ موفق HTTP 200 به‌تنهایی "
        "دلیل کافی برای اعلام آسیب‌پذیری نیست؛ باید شواهدی دال بر تعلق شیء به هویت دیگر "
        "یا شباهت معنادار به پاسخ مرجع مالک وجود داشته باشد. چهارم، ابزارهای موجود یا "
        "عمومی هستند و Oracle مجوزدهی سطح شیء ندارند (مانند بسیاری از کاربردهای RESTler و "
        "EvoMaster)، یا تخصصی‌اند اما به الگوی «فهرست به‌علاوهٔ آیتم» و عمدتاً متد GET "
        "وابسته‌اند (مانند AuthProbe در پیکربندی‌های رایج).",
    )
    fmt.p(
        doc,
        "در این پایان‌نامه یک فازر جعبه سیاه حالت‌دار طراحی و پیاده‌سازی شده است که سه رکن "
        "را در یک خط لولهٔ واحد ترکیب می‌کند: (۱) استخراج خودکار عملیات و پارامترهای "
        "شبه‌شناسه از مشخصات OpenAPI با resolve کردن ارجاع‌های طرحواره؛ (۲) مدیریت همزمان "
        "حداقل دو هویت کاربری با پروفایل‌های احراز هویت Token و Bearer JWT؛ و (۳) جستجوی "
        "تکاملی با تابع برازندگی مبتنی بر شواهد نقض دسترسی سطح شیء، به‌همراه Oracle تأیید "
        "نشت. برخلاف رویکردهای پوشش‌کدمحور، برازندگی این سیستم از روی پاسخ HTTP و مقایسهٔ "
        "چندهویتی محاسبه می‌شود. افزون بر حالت محصول تکاملی، حالت‌های ablation شامل "
        "seed_only، random و brute پیاده‌سازی شده‌اند تا سهم بذر هوشمند از سهم جستجوی "
        "هدایت‌شده قابل تفکیک باشد.",
    )
    fmt.p(
        doc,
        "ارزیابی تجربی چندلایه انجام شد. روی بستر آزمایشی Django با هشت نقطهٔ آسیب‌پذیر "
        "کاشته‌شده و شش نقطهٔ امن، فازر پیشنهادی به Precision و Recall برابر ۱٫۰۰ رسید، "
        "در حالی که AuthProbe در حالت پیکربندی‌شدهٔ دستی Recall برابر ۰٫۲۵ و در حالت "
        "پیش‌فرض Recall برابر ۰٫۰۰ داشت. در فضای جستجوی سخت با شناسه‌های پراکنده و بدون "
        "بذر مالکیت‌آگاه، حالت تکاملی برای رسیدن به Success کامل حدود ده برابر کمتر از "
        "جستجوی فراگیر درخواست HTTP مصرف کرد. روی هفت میکروتست‌بد FastAPI نیز Macro "
        "Precision و Macro Recall برابر ۱٫۰۰ به‌دست آمد. مقایسه با EvoMaster و RESTler "
        "روی همان ground truth نشان داد این ابزارها یافتهٔ BOLA گزارش نکردند، هرچند "
        "کلاس‌های خطای دیگری مانند HTTP 500 را یافتند. روی تصویر آسیب‌پذیر عمومی VAmPI "
        "نیز یک مورد BOLA مستند مربوط به کتاب‌ها به‌صورت دستی تأیید شد.",
    )
    fmt.p(
        doc,
        "کلیدواژه‌ها: BOLA؛ IDOR؛ فازینگ تکاملی؛ OpenAPI؛ امنیت API؛ کنترل دسترسی سطح شیء؛ "
        "Oracle چندهویتی؛ ارزیابی ablation",
        first_indent=False,
    )
    fmt.page_break(doc)

    fmt.h1(doc, "Abstract")
    # English LTR-ish but keep simple paragraphs
    for para in [
        "Broken Object Level Authorization (BOLA), closely related to Insecure Direct Object Reference (IDOR), remains one of the most critical categories in the OWASP API Security Top 10. An authenticated attacker can often access another user’s object simply by manipulating an object identifier in the path, query string, or request body. Because the malicious request is structurally similar to a legitimate one, signature-based defenses and many single-identity scanners fail to detect it.",
        "Systematic BOLA discovery faces intertwined challenges: large or sparse identifier spaces; identifiers appearing outside classic path parameters; the insufficiency of HTTP 200 alone as evidence; and a tooling gap between general-purpose API fuzzers (often optimized for crashes, sequence bugs, or code coverage) and specialized BOLA scanners that are precise on list-plus-item GET patterns but weaker on no-list resources, nested paths, body identifiers, and write methods.",
        "This BSc thesis presents a black-box stateful fuzzer that combines OpenAPI-driven candidate extraction, simultaneous multi-identity session management (Token and Bearer JWT profiles), and evolutionary search guided by an authorization-evidence fitness function together with a leak-confirmation oracle. Ablation modes (seed_only, random, brute) isolate the contribution of ownership-aware seeding from fitness-guided search.",
        "On a Django shop testbed with eight planted vulnerable and six secure endpoints, the proposed fuzzer achieved Precision and Recall of 1.00, while AuthProbe reached Recall 0.25 in a manually configured mode and 0.00 by default. In a hard search space with sparse identifiers and disabled ownership-aware seeds, the evolutionary mode required roughly an order of magnitude fewer HTTP requests than exhaustive search to reach full Success. Across seven FastAPI micro-testbeds, macro Precision and Recall were 1.00. Against the same planted BOLA ground truth, black-box EvoMaster and RESTler reported no BOLA findings (they surfaced other fault classes). On the public VAmPI vulnerable image, a documented books BOLA was manually confirmed.",
        "Keywords: BOLA; IDOR; evolutionary fuzzing; OpenAPI; API security; object-level authorization; multi-identity oracle; ablation study",
    ]:
        para_obj = doc.add_paragraph()
        run = para_obj.add_run(para)
        fmt.set_run_font(run, name="Times New Roman", size=12)
        para_obj.alignment = fmt.WD_ALIGN_PARAGRAPH.JUSTIFY
        para_obj.paragraph_format.line_spacing_rule = fmt.WD_LINE_SPACING.ONE_POINT_FIVE
        para_obj.paragraph_format.first_line_indent = fmt.Cm(0.75)
        para_obj.paragraph_format.space_after = fmt.Pt(8)

    fmt.page_break(doc)
    fmt.h1(doc, "فهرست مطالب")
    toc = [
        "فصل ۱ — مقدمه",
        "    ۱-۱ بیان مسئله",
        "    ۱-۲ اهمیت و ضرورت پژوهش",
        "    ۱-۳ اهداف پژوهش",
        "    ۱-۴ سوالات و فرضیه‌ها",
        "    ۱-۵ نوآوری و سهم پژوهش",
        "    ۱-۶ محدوده، مفروضات و محدودیت‌ها",
        "    ۱-۷ روش پژوهش و نقشهٔ راه",
        "    ۱-۸ ساختار پایان‌نامه",
        "فصل ۲ — مبانی نظری و پیشینه پژوهش",
        "    ۲-۱ امنیت API و مدل تهدید",
        "    ۲-۲ احراز هویت در برابر مجوزدهی",
        "    ۲-۳ تعریف رسمی‌تر BOLA و IDOR",
        "    ۲-۴ فازینگ، آزمون مبتنی بر مدل و Oracle",
        "    ۲-۵ الگوریتم‌های تکاملی در آزمون نرم‌افزار",
        "    ۲-۶ OpenAPI به‌عنوان قرارداد اجرایی",
        "    ۲-۷ مرور ابزارها و آثار مرتبط",
        "    ۲-۸ جمع‌بندی شکاف پژوهشی",
        "فصل ۳ — روش پیشنهادی",
        "    ۳-۱ معماری کلی",
        "    ۳-۲ مدل تهدید و مفروضات امنیتی ابزار",
        "    ۳-۳ استخراج کاندید از OpenAPI",
        "    ۳-۴ مدیریت نشست چندهویتی",
        "    ۳-۵ Bootstrap و نگاشت مالکیت",
        "    ۳-۶ مدل ژنوم و فضای جستجو",
        "    ۳-۷ تابع برازندگی و Oracle تأیید",
        "    ۳-۸ عملگرهای تکاملی و حلقهٔ جستجو",
        "    ۳-۹ حالت‌های ablation و فراگیر",
        "    ۳-۱۰ خروجی، بودجه‌بندی و ایمنی اجرا",
        "فصل ۴ — پیاده‌سازی",
        "    ۴-۱ انتخاب فناوری و ملاحظات مهندسی",
        "    ۴-۲ ساختار مخزن و ماژول‌ها",
        "    ۴-۳ جزئیات هستهٔ فازر",
        "    ۴-۴ بستر Django و ground truth",
        "    ۴-۵ میکروتست‌بدهای FastAPI و shop-hard",
        "    ۴-۶ چارچوب ارزیابی و بازتولیدپذیری",
        "    ۴-۷ یکپارچه‌سازی مداوم و دروازهٔ محصول",
        "فصل ۵ — ارزیابی تجربی",
        "    ۵-۱ طرح آزمایش و معیارها",
        "    ۵-۲ مقایسه با AuthProbe",
        "    ۵-۳ Ablation بستر آسان و سخت",
        "    ۵-۴ میکروتست‌بدها و VAmPI",
        "    ۵-۵ RESTler و EvoMaster",
        "    ۵-۶ مطالعهٔ موردی یافته‌ها",
        "    ۵-۷ تهدید به اعتبار و بحث",
        "فصل ۶ — نتیجه‌گیری و کارهای آینده",
        "مراجع",
        "پیوست‌ها",
    ]
    for item in toc:
        fmt.p(doc, item, first_indent=False)

    fmt.page_break(doc)
    fmt.h1(doc, "فهرست جداول")
    for t in [
        "جدول ۲-۱ مقایسهٔ رویکردهای مرتبط از منظر کشف BOLA",
        "جدول ۳-۱ نگاشت مؤلفه‌ها به مسئولیت‌ها",
        "جدول ۳-۲ قواعد تقریبی امتیازدهی برازندگی",
        "جدول ۴-۱ ماژول‌های بستهٔ fuzzer",
        "جدول ۴-۲ نقاط آسیب‌پذیر و امن بستر Django",
        "جدول ۴-۳ میکروتست‌بدهای FastAPI",
        "جدول ۵-۱ نتایج پوشش در برابر AuthProbe",
        "جدول ۵-۲ مقایسهٔ منصفانه GET-only و همهٔ متدها",
        "جدول ۵-۳ Ablation بستر آسان",
        "جدول ۵-۴ Ablation فضای سخت shop-hard",
        "جدول ۵-۵ نتایج میکروتست‌بدها",
        "جدول ۵-۶ خلاصهٔ VAmPI",
        "جدول ۵-۷ مقایسه با RESTler و EvoMaster",
    ]:
        fmt.p(doc, t, first_indent=False)

    fmt.page_break(doc)
    fmt.h1(doc, "فهرست علائم و اختصارات")
    fmt.add_table(
        doc,
        ["اختصار", "معنا"],
        [
            ["API", "Application Programming Interface"],
            ["BOLA", "Broken Object Level Authorization"],
            ["IDOR", "Insecure Direct Object Reference"],
            ["OWASP", "Open Worldwide Application Security Project"],
            ["REST", "Representational State Transfer"],
            ["OpenAPI", "مشخصات توصیفی واسط REST (Swagger سابق)"],
            ["JWT", "JSON Web Token"],
            ["DRF", "Django REST Framework"],
            ["GA", "Genetic / Evolutionary Algorithm"],
            ["Oracle", "قضاوت‌گر خودکار درستی/نادرستی رفتار"],
            ["TP/FP/FN/TN", "True/False Positive/Negative"],
            ["CI", "Continuous Integration"],
            ["WAF", "Web Application Firewall"],
            ["RBAC/ABAC", "Role/Attribute-Based Access Control"],
        ],
        caption="جدول علائم و اختصارات",
    )
