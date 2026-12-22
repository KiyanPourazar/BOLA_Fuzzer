#!/usr/bin/env python3
"""Fill the official ICEE Word templates. Styles, margins, and columns stay as shipped."""
from __future__ import annotations

import shutil
import zipfile
from copy import deepcopy
from pathlib import Path

from docx import Document
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from lxml import etree

ROOT = Path(__file__).resolve().parent
FA_SRC = Path("/Users/kiyan/Downloads/Farsi_Template(1)(1)_.docx")
EN_SRC = Path("/Users/kiyan/Downloads/a4_.docx")
FA_OUT = ROOT / "ICEE_fa.docx"
EN_OUT = ROOT / "ICEE_en.docx"

W_EN = "http://purl.oclc.org/ooxml/wordprocessingml/main"


def words(text: str) -> int:
    return len(text.replace("—", " ").replace("-", " ").split())


# --- shared scientific text -------------------------------------------------

FA_ABSTRACT = (
    "چکيده - شکستن مجوز سطح شیء وقتی است که سرویس توکن را می‌پذیرد، ولی مالک شیء را وارسی نمی‌کند. "
    "جستجوگر این کار با دو حساب وارد می‌شود، شناسه را از فهرست هر حساب برمی‌دارد، حتی اگر پاسخ داخل فیلد data باشد، "
    "و همان شناسه را با توکن حساب دیگر می‌فرستد. ثبت فقط وقتی انجام می‌شود که بدنه مال حساب دوم باشد. "
    "پژواک همان رشته ارسالی کنار گذاشته می‌شود. در نوشتن، همان درخواست با شناسه ساختگی باید رد شود. "
    "روی فروشگاه آزمایشی دقت هر دو ابزار یک بود. بازخوانی AuthProbe پس از تنظیم دستی ۰٫۲۵ و بازخوانی این جستجوگر ۱٫۰۰ شد. "
    "روی پنج API آموزشی، پس از سه تکرار، بازخوانی موارد برچسب‌خورده برای این جستجوگر ۱٫۰۰ بود و AuthProbe روی Juice Shop و VAmPI گزارش BOLA نداد. "
    "اجرای اول دو هدف کنارگذاشته‌شده، پیش از اصلاح قاعده ورودی، پایین‌تر بود و در متن جدا آمده است."
)

EN_ABSTRACT = (
    "Broken object level authorization occurs when a service accepts a caller’s token but does not check "
    "that the requested object belongs to that caller. The searcher in this paper logs in as two accounts, "
    "reads each account’s lists, and keeps a map from object id to owner. The list may be wrapped in a data field. "
    "It then repeats the call with the first account’s token and the second account’s id. A finding is kept only "
    "when the body is the other account’s object. An echoed request string is discarded. A write counts only if "
    "the same call on a nonexistent id is rejected. On a lab shop, both tools had precision 1. Configured AuthProbe "
    "recall was 0.25 and this searcher reached 1.00, at a higher request cost. On five public training APIs, "
    "after three repetitions, labeled recall was 1.00. AuthProbe reported no BOLA on Juice Shop or VAmPI. "
    "The first run of two held-out targets, before the input rules were adjusted, was lower and is reported separately."
)

FA_KEYS = "كليد واژه- آزمون جعبه‌سیاه، جستجوی تکاملی، شکستن مجوز سطح شیء، مشخصات OpenAPI"
EN_KEYS = "black-box testing, broken object level authorization, evolutionary search, OpenAPI"

FA_BODY = [
    ("h1", "مقدمه"),
    ("p", "فهرست OWASP برای امنیت API، شکستن مجوز سطح شیء را در سال ۲۰۲۳ در ردیف اول گذاشته است [1]. کاربر با توکن خودش وارد می‌شود، شناسه یک سفارش یا سبد یا یادداشت را در مسیر، کوئری یا بدنه عوض می‌کند، و اگر سرور فقط توکن را چک کرده باشد پاسخ موفق می‌گیرد. در گزارش‌های عملی به همین خانواده IDOR هم گفته می‌شود. تفاوتش با نبود احراز هویت این است که اینجا درخواست‌کننده معتبر است و مرز شیء شکسته."),
    ("p", "آزمون دستی این الگو را پیدا می‌کند، به شرط دو حساب و دانستن جای شناسه. روی چند ده مسیر، کار کند می‌شود. RESTler و EvoMaster برای رسیدن به عملیات و دیدن خطای عمومی ساخته شده‌اند [2]، [3]. پاسخ ۲۰۰ به‌تنهایی گزارش BOLA نیست. AuthProbe دو هویت می‌گیرد و شناسه یکی را با توکن دیگری می‌خواند، ولی شناسه را فقط از بدنه‌ای برمی‌دارد که خودش آرایه JSON باشد [4]."),
    ("p", "آنچه این مقاله گزارش می‌کند یک جستجوگر جعبه‌سیاه است، روی بستر خودمان و پنج API آموزشی که روی همین ماشین بالا آمده‌اند. ادعا این نیست که هر API واقعی پوشش داده می‌شود. ادعا این است که با نگاشت مالکیت و یک شرط روی بدنه، موردهایی که به شکل فهرست وابسته‌اند از دست نمی‌روند."),
    ("h1", "روش"),
    ("h2", "ورود و نگاشت مالکیت"),
    ("p", "ورودی آدرس پایه، فایل OpenAPI و دو حساب است. لاگین بسته به هدف JSON، فرم، یا توکن داخل سرآیند پاسخ است. ژنوم یک سه‌تایی است: عملیات، هویت فرستنده، و مقدار پارامترها."),
    ("p", "اول فهرست هر حساب خوانده می‌شود. اگر پاسخ آرایه نباشد و فیلد data یا results داشته باشد، آرایه داخلی خوانده می‌شود. فیلدهای owner و user و UserId با نام و ایمیل دو حساب مقایسه می‌شوند و زوج مسیر و شناسه به مالک وصل می‌شود. بدنه خواندن خود مالک هم به‌عنوان مرجع ذخیره می‌شود."),
    ("p", "بذر از همین نگاشت ساخته می‌شود: توکن حساب اول با شناسه حساب دوم. اگر مسیر چند پارامتر داشته باشد، شناسه ظرف به خود فرستنده بسته می‌شود و فقط شناسه شیء داخلی عوض می‌شود."),
    ("h2", "جستجو و شرط ثبت"),
    ("p", "حلقه روی بذرها جهش می‌زند. شناسه عددی همسایه امتحان می‌شود، فرستنده عوض می‌شود، و اگر چند پارامتر باشد یکی کمی تغییر می‌کند. امتیاز برازندگی پیوسته است. پاسخ ۴۰۱ و ۴۰۳ و ۴۰۴ نزدیک صفر است. پاسخ ۲۰۰ همراه با تطبیق شناسه یا شباهت بدنه به مرجع مالک بالاتر است. شباهت، Jaccard روی جفت‌های تخت‌شده کلید و مقدار است. شباهت به بدنه خود مهاجم نشت حساب نمی‌شود."),
    ("p", "ثبت نهایی از امتیاز جداست. پاسخ باید موفق باشد. بدنه باید با مرجع صاحب اصلی یکی باشد، یا فیلد مالک حساب دوم را نشان بدهد. اگر تنها فرق پاسخ همان رشته‌ای باشد که فرستاده شده، یافته حذف می‌شود. برای PUT و PATCH همان نوشتن با شناسه ناموجود باید رد شود. موفقیت روی شناسه جعلی به معنی تأیید مالکیت نیست."),
    ("p", "نام پارامتر الزاماً id نیست. اگر پارامتر رشته‌ای مسیر، کوئری، یا بدنه PUT و PATCH شبیه نام کاربری یا ایمیل باشد، هر حساب شیء خودش را یک بار می‌خواند. اگر دو بدنه فرق کنند، حساب اول با نام حساب دوم تکرار می‌شود. رمز، توکن و پارامتر صفحه‌بندی از این جابه‌جایی خارج‌اند."),
    ("h1", "آزمایش"),
    ("p", "همه هدف‌ها روی همین ماشین و با اجازه خودمان اجرا شده‌اند. معیار الف این است که ابزار برای مسیر برچسب‌خورده آسیب‌پذیر صریحاً BOLA یا IDOR گفته باشد. پاسخ موفق به‌تنهایی کافی نیست."),
    ("p", "لایه اول فروشگاه Django خودمان است، با خواندن بدون فهرست، مسیر تودرتو، نوشتن، و شناسه داخل بدنه. مقایسه با AuthProbe یک بار فقط روی GET و یک بار روی همه متدها انجام شد. AuthProbe هم با تنظیم پیش‌فرض و هم با معرفی دستی منبع اجرا شد."),
    ("p", "لایه دوم همان فروشگاه با بذر خاموش است. فضای شناسه تا ۱۰۰۰۰۰ و بودجه درخواست ۲۰۰ یا ۵۰۰۰ است. ده تکرار گرفته شد. حالت‌ها تصادفی، فقط بذر، جستجوی خطی و تکاملی‌اند. این لایه برای این است که سهم حلقه از سهم بذر جدا شود."),
    ("p", "لایه سوم پنج API آموزشی است: Juice Shop، VAmPI، crAPI، DVRA و DVAPI [5]–[8]. برای هر کدام حقیقت‌زمینه کوچک و ثابتی نوشته شد. کمپین نهایی سه تکرار است. DVRA و DVAPI تا پیش از دیدن نتیجه در تنظیم قاعده‌ها استفاده نشده بودند."),
    ("p", "بعد از اجرای اول این دو هدف، سه قاعده ورودی عوض شد. توکن DVAPI در سرآیند پاسخ است نه در JSON. یادداشت DVAPI با username در کوئری خطاب می‌شود. در DVRA اگر شماره تلفن رشته بی‌ربط باشد سرور خطای ۵۰۰ می‌دهد و نوشتن واقعی به پاسخ موفق نمی‌رسد، پس پیش‌فرض یک شماره خوش‌ساخت شد. این‌ها استثنای یک آدرس نیستند، ولی چون بعد از دیدن شکست اضافه شده‌اند، اجرای اول در مقاله مانده است."),
    ("h1", "نتایج"),
    ("p", "جدول ۱ فروشگاه خودمان است. AuthProbe پیش‌فرض عملاً به API نرسید. بعد از معرفی دستی منبع‌ها دقیق بود و فقط بخشی از GET را گرفت: بازخوانی ۰٫۴۰ در محدوده GET و ۰٫۲۵ روی همه متدها. جستجوگر هر ۸ مورد برچسب‌خورده را با دقت ۱ گزارش کرد. تعداد درخواست حدود شش برابر بود، چون بخش زیادی صرف یادگیری مالکیت می‌شود."),
    ("cap", "جدول ۱. فروشگاه Django. معیار، گزارش BOLA روی حقیقت‌زمینه کاشته‌شده است."),
    ("t1", None),
    ("p", "جدول ۲ فقط با بذر خاموش معنی دارد. با بذر روشن، روی فضای کوچک تقریباً هر راهبرد معقولی به بازخوانی کامل می‌رسد و نمی‌شود گفت تکامل لازم بوده است. با بودجه ۲۰۰، حالت تکاملی در ۷۰ درصد اجراها هر دو عملیات بلیت را پوشاند. تصادفی و فقط بذر هیچ‌وقت نپوشاندند. جستجوی خطی با بودجه ۵۰۰۰ به همان پوشش رسید، با حدود ده برابر درخواست روی اجراهای موفق."),
    ("cap", "جدول ۲. فضای سخت، ده تکرار، بذر مالکیت‌آگاه خاموش. Success@2 یعنی پوشش GET و PATCH بلیت."),
    ("t2", None),
    ("p", "جدول ۳ کمپین سه تکرار بعد از همان اصلاح‌هاست. دقت جستجوگر در هر پنج سطر یک بود. مثبت کاذب در این جدول صفر بود. AuthProbe خودکار همه‌جا صفر بود، جز DVRA که ۰٫۵۰ شد. روی Juice Shop تنها خروجی‌اش باز بودن فهرست محصولات بدون توکن بود. نوع آن missing_auth است و مسیر در حقیقت‌زمینه عمومی است. فهرست سبد به شکل status و data برمی‌گردد و از آن شناسه درنمی‌آید. روی crAPI در حالت دستی یکی از سه مسیر گرفته شد. روی DVRA خواندن سفارش گرفته شد و تغییر پروفایل نه. حالت دستی DVAPI اجرا نشد. EvoMaster و RESTler در این اجراها یافته BOLA ندادند."),
    ("cap", "جدول ۳. بازخوانی معیار الف، میانگین سه تکرار، پس از اصلاح قاعده ورودی."),
    ("t3", None),
    ("p", "اجرای اول، پیش از اصلاح، جداست. روی DVRA بازخوانی این جستجوگر و AuthProbe هر دو ۰٫۵۰ بود. روی DVAPI هر چهار ابزار صفر بودند. عدد ۱٫۰۰ دو سطر آخر جدول ۳ نتیجه اجرای دوباره بعد از دیدن این شکست است. EvoMaster روی crAPI و DVRA و DVAPI همان مسیرهای آسیب‌پذیر را با پاسخ موفق صدا زد و آن‌ها را BOLA ننوشت. این مشاهده بیشتر به تعریف معیار برمی‌گردد تا به نرسیدن به آدرس."),
    ("h1", "محدودیت‌ها"),
    ("p", "هدف‌ها آموزشی‌اند. از این جدول نمی‌شود مستقیم به API یک سامانه واقعی رفت. بخشی از موردهای فروشگاه با نگاه به جاهایی نوشته شد که AuthProbe از آن‌ها رد می‌شود. این پوشش را نشان می‌دهد و برای برتری کلی کافی نیست. روی فضای آسان با بذر روشن، تکامل مزیت قابل عرضه‌ای نداشت. فقط دو حساب استفاده شد. بودجه EvoMaster و RESTler یک پیکربندی مشخص است، نه همه تنظیم‌های آن دو ابزار."),
    ("h1", "نتیجه‌گیری"),
    ("p", "جستجوگر، مقایسه با AuthProbe، آزمایش بذر خاموش، و کمپین سه تکرار روی پنج API آموزشی انجام شده است. فرق عملی با AuthProbe در خواندن فهرست پیچیده، قبول شناسه در کوئری و بدنه، و شرط بدنه به‌علاوه رد شناسه جعلی در نوشتن است. حلقه تکاملی وقتی بذر خاموش باشد و بودجه کم باشد لازم می‌شود. وقتی بذر روشن باشد معمولاً خود بذر به نقطه مورد نظر می‌رسد."),
    ("p", "ادعای قابل دفاع همین است: روی این هدف‌ها و با این تعریف از BOLA، نگاشت مالکیت به‌علاوه شرط بدنه موردهایی را گزارش کرد که ابزار تخصصی، به خاطر شکل فهرست، گزارش نکرد."),
    ("thanks", "سپاسگزاری"),
    ("p", "این کار در قالب پروژه کارشناسی نویسنده در دانشگاه صنعتی امیرکبیر انجام شده است."),
    ("refs", "مراجع"),
]

EN_BODY = [
    ("h1", "Introduction"),
    ("p", "The OWASP API Security Top 10 for 2023 places broken object level authorization first [1]. A caller presents a valid token, changes an order, basket, or note id in the path, query, or body, and receives a success response if the service checked the token and not the object. The same family is often called IDOR. The caller is authenticated. The failure is the object boundary."),
    ("p", "A tester finds this with two accounts, once the id’s place in the request is known. That does not scale past a few dozen operations. RESTler and EvoMaster are built to reach operations and to surface general faults [2], [3]. A 200 response is not a BOLA report. AuthProbe does take two identities and reads one identity’s id with the other’s token, but it collects ids only when the list body is a raw JSON array [4]."),
    ("p", "This paper describes a black-box searcher and its evaluation on a lab shop and on five training APIs run on the same machine. It does not claim coverage of arbitrary production APIs. It claims that an ownership map, plus a check on the response body, keeps cases that depend on the shape of the list."),
    ("h1", "Method"),
    ("h2", "Login and ownership"),
    ("p", "The inputs are a base URL, an OpenAPI document, and two accounts. Login is JSON, a form, or a token returned in a response header, depending on the target. A genome is an operation, the caller identity, and the parameter values."),
    ("p", "Each account’s lists are read first. If the body is not an array but contains a data or results field, the inner array is used. Fields such as owner, user, and UserId are compared with the two account names and emails. The pair of path and id is stored with its owner. The owner’s own read is kept as a reference body."),
    ("p", "Seeds use that map: the first account’s token with the second account’s id. On a nested path, the container id stays bound to the caller and only the inner object id changes."),
    ("h2", "Search and confirmation"),
    ("p", "The loop mutates seeds. A numeric id moves to a neighbor, the caller identity is swapped, and one parameter changes when several are present. Fitness is continuous. Status 401, 403, and 404 score near zero. A 200 whose id matches, or whose body is similar to the owner’s reference, scores higher. Similarity is a Jaccard index over flattened key-value pairs. Similarity to the caller’s own body is not a leak."),
    ("p", "The recorded finding is separate from the score. The status must be successful. The body must match the owner’s reference, or an owner field must name the other account. If the only difference is the string that was sent, the finding is dropped. For PUT and PATCH, the same write with a nonexistent id must be rejected. Success on a fake id is not evidence of ownership."),
    ("p", "The parameter need not be named id. A single string parameter in the path, the query, or a PUT or PATCH body that looks like a username or an email is tried with each account’s own marker. If the two bodies differ, the first account repeats the call with the second account’s marker. Passwords, tokens, and paging fields are left out."),
    ("h1", "Experimental setup"),
    ("p", "Every target ran on this machine, with permission. Metric A requires the tool to call a labeled vulnerable operation BOLA or IDOR. A successful status alone does not count."),
    ("p", "The first layer is our Django shop, with a read that has no list, a nested path, a write, and an id carried in the body. AuthProbe was compared on GET only, which matches its design, and on all methods. It was run with the default settings and again with resources named by hand."),
    ("p", "The second layer turns ownership seeds off. The id space goes to 100000 and the budget is 200 or 5000 requests, with ten repetitions. The modes are random, seed only, linear scan, and evolutionary search. The point is to separate the loop from the seed."),
    ("p", "The third layer is Juice Shop, VAmPI, crAPI, DVRA, and DVAPI [5]–[8]. Each has a small fixed ground truth, with both vulnerable and benign operations. The recorded campaign has three repetitions. DVRA and DVAPI were not used to tune rules before their first run."),
    ("p", "After that first run, three input rules changed. The DVAPI token is in a response header, not in JSON. A DVAPI note is addressed by username in the query. On DVRA, a nonsense phone string yields HTTP 500, so a real write never reaches success. The default became a well-formed number. These are general input rules, not exceptions for one path. Because they were added after the miss, the first run stays in the paper."),
    ("h1", "Results"),
    ("p", "Table I is the lab shop. Default AuthProbe did not really reach the API. After resources were named by hand it was precise, and it covered only part of the GET cases: recall 0.40 on GET and 0.25 on all methods. The searcher reported all eight labeled cases at precision 1. It sent about six times as many requests, because much of that cost is learning ownership."),
    ("cap", "Lab shop. The metric is a BOLA report on the planted ground truth."),
    ("t1", None),
    ("p", "Table II is meaningful only with seeds off. With seeds on, almost any reasonable strategy reaches full recall on the small space, so the evolutionary loop is not what should be claimed. At a budget of 200, evolutionary search covered both ticket operations in 70 percent of runs. Random search and seed-only never did. A linear scan matched the coverage at a budget of 5000, with about ten times as many requests on the successful runs."),
    ("cap", "Hard space, ten runs, ownership seeds off. Success@2 means both ticket GET and PATCH were covered."),
    ("t2", None),
    ("p", "Table III is the three-repetition campaign after those input changes. Precision of this searcher was 1 on every row, and it produced no false positive in this table. Automatic AuthProbe was 0 everywhere except DVRA, where it was 0.50. On Juice Shop its only output was that the product catalog answers without a token. That probe is missing authentication, and the catalog is labeled public. The basket list is wrapped as status and data, so no basket id is learned. Manual mode took one of three crAPI paths. On DVRA it took the order read and missed the profile update. Manual mode was not run on DVAPI. EvoMaster and RESTler produced no BOLA finding in these runs."),
    ("cap", "Metric A recall, mean of three repetitions, after the input-rule changes."),
    ("t3", None),
    ("p", "The first run, before those changes, is separate. On DVRA this searcher and AuthProbe both had recall 0.50. On DVAPI all four tools were at 0. The 1.00 on the last two rows of Table III is a rerun after that miss was seen. EvoMaster did call the vulnerable crAPI, DVRA, and DVAPI operations with a successful status and still did not label them BOLA. That says more about the metric than about reachability."),
    ("h1", "Limitations"),
    ("p", "The targets are training applications. The table does not transfer by itself to a production API. Part of the lab shop was written with the gaps in AuthProbe in view. That shows coverage. It is not a general ranking. With seeds on, in the easy space, evolution had nothing useful to add. Only two accounts were used. The EvoMaster and RESTler budgets are one configuration, not every setting those tools allow."),
    ("h1", "Conclusion"),
    ("p", "The searcher, the AuthProbe comparison, the seed-off experiment, and the three-repetition campaign on five training APIs are done. The practical difference from AuthProbe is reading a wrapped list, accepting an id in the query or the body, and requiring the body check plus rejection of a fake id on writes. The evolutionary loop matters when seeds are off and the budget is small. When seeds are on, the seed usually already hits the point a tester would try first."),
    ("p", "The claim that fits the evidence is narrow. On these targets, and under this definition of BOLA, the ownership map and the body check reported cases that the specialized tool missed because of the shape of the list."),
    ("h5", "Acknowledgment"),
    ("p", "This work is part of the author’s B.Sc. project at Amirkabir University of Technology."),
    ("h5", "References"),
]

REFS_EN = [
    "OWASP Foundation, OWASP API Security Top 10, 2023.",
    "V. Atlidakis, P. Godefroid, and M. Polishchuk, “RESTler: Stateful REST API fuzzing,” in Proc. IEEE/ACM Int. Conf. Software Engineering (ICSE), 2019, pp. 748–758.",
    "A. Arcuri, “RESTful API automated test case generation with EvoMaster,” ACM Trans. Softw. Eng. Methodol., vol. 28, no. 3, Art. 17, pp. 1–37, 2019.",
    "AuthProbe, version 1.0.0, tool and documentation used for the automatic and manual configurations in this evaluation.",
    "B. Kimminich, OWASP Juice Shop.",
    "erev0s, VAmPI: Vulnerable API for OWASP API Security Top 10 training.",
    "OWASP, Completely Ridiculous API (crAPI).",
    "theowni, Damn Vulnerable RESTaurant API Game.",
    "OpenAPI Initiative, OpenAPI Specification 3.x.",
]

T1 = [
    ["ابزار", "دقت", "بازخوانی", "درخواست"],
    ["AuthProbe پیش‌فرض", "—", "۰٫۰۰", "حدود صفر"],
    ["AuthProbe دستی، فقط GET", "۱٫۰۰", "۰٫۴۰", "۵۴"],
    ["AuthProbe دستی، همه متدها", "۱٫۰۰", "۰٫۲۵", "۵۴"],
    ["جستجوگر این کار", "۱٫۰۰", "۱٫۰۰", "۳۳۴"],
]
T1_EN = [
    ["Tool", "Precision", "Recall", "Requests"],
    ["AuthProbe, default", "—", "0.00", "about 0"],
    ["AuthProbe, manual, GET", "1.00", "0.40", "54"],
    ["AuthProbe, manual, all", "1.00", "0.25", "54"],
    ["This searcher", "1.00", "1.00", "334"],
]
T2 = [
    ["حالت", "بودجه", "Success@2"],
    ["تکاملی", "۲۰۰", "۰٫۷۰ ± ۰٫۴۸"],
    ["تصادفی", "۲۰۰", "۰"],
    ["فقط بذر", "۲۰۰", "۰"],
    ["خطی", "۲۰۰", "۰"],
    ["تکاملی", "۵۰۰۰", "۱٫۰۰"],
    ["خطی", "۵۰۰۰", "۱٫۰۰، حدود ۳۳۰ درخواست"],
]
T2_EN = [
    ["Mode", "Budget", "Success@2"],
    ["Evolutionary", "200", "0.70 ± 0.48"],
    ["Random", "200", "0"],
    ["Seed only", "200", "0"],
    ["Linear", "200", "0"],
    ["Evolutionary", "5000", "1.00"],
    ["Linear", "5000", "1.00, about 330 requests"],
]
T3 = [
    ["هدف", "این کار", "AuthProbe دستی", "EvoMaster و RESTler"],
    ["Juice Shop", "۱٫۰۰", "۰٫۰۰", "۰٫۰۰"],
    ["VAmPI", "۱٫۰۰", "۰٫۰۰", "۰٫۰۰"],
    ["crAPI", "۱٫۰۰", "۰٫۳۳", "۰٫۰۰"],
    ["DVRA", "۱٫۰۰", "۰٫۵۰", "۰٫۰۰"],
    ["DVAPI", "۱٫۰۰", "اجرا نشد", "۰٫۰۰"],
]
T3_EN = [
    ["Target", "This work", "AuthProbe, manual", "EvoMaster and RESTler"],
    ["Juice Shop", "1.00", "0.00", "0.00"],
    ["VAmPI", "1.00", "0.00", "0.00"],
    ["crAPI", "1.00", "0.33", "0.00"],
    ["DVRA", "1.00", "0.50", "0.00"],
    ["DVAPI", "1.00", "not run", "0.00"],
]


def _set_runs(p, text: str) -> None:
    for child in list(p):
        if child.tag != qn("w:pPr"):
            p.remove(child)
    r = OxmlElement("w:r")
    t = OxmlElement("w:t")
    t.set(qn("xml:space"), "preserve")
    t.text = text
    r.append(t)
    p.append(r)


def _clone(src, text: str):
    node = deepcopy(src)
    _set_runs(node, text)
    return node


def _fa_table(rows, proto_p):
    cols = len(rows[0])
    total = 4640
    width = total // cols
    tbl = OxmlElement("w:tbl")
    tblPr = OxmlElement("w:tblPr")
    tblW = OxmlElement("w:tblW")
    tblW.set(qn("w:w"), str(total))
    tblW.set(qn("w:type"), "dxa")
    tblPr.append(tblW)
    jc = OxmlElement("w:jc")
    jc.set(qn("w:val"), "center")
    tblPr.append(jc)
    borders = OxmlElement("w:tblBorders")
    for edge in ("top", "left", "bottom", "right", "insideH", "insideV"):
        el = OxmlElement(f"w:{edge}")
        el.set(qn("w:val"), "single")
        el.set(qn("w:sz"), "4")
        el.set(qn("w:space"), "0")
        el.set(qn("w:color"), "auto")
        borders.append(el)
    tblPr.append(borders)
    bidi = OxmlElement("w:bidiVisual")
    bidi.set(qn("w:val"), "1")
    tblPr.append(bidi)
    tbl.append(tblPr)
    grid = OxmlElement("w:tblGrid")
    for _ in range(cols):
        gc = OxmlElement("w:gridCol")
        gc.set(qn("w:w"), str(width))
        grid.append(gc)
    tbl.append(grid)
    for r_i, row in enumerate(rows):
        tr = OxmlElement("w:tr")
        for val in row:
            tc = OxmlElement("w:tc")
            tcPr = OxmlElement("w:tcPr")
            tcW = OxmlElement("w:tcW")
            tcW.set(qn("w:w"), str(width))
            tcW.set(qn("w:type"), "dxa")
            tcPr.append(tcW)
            tc.append(tcPr)
            p = _clone(proto_p, val)
            # drop first-line indent inherited from body style if present
            pPr = p.find(qn("w:pPr"))
            if pPr is not None:
                ind = pPr.find(qn("w:ind"))
                if ind is not None:
                    pPr.remove(ind)
            tc.append(p)
            tr.append(tc)
        tbl.append(tr)
    return tbl


def fill_farsi() -> None:
    shutil.copy(FA_SRC, FA_OUT)
    doc = Document(FA_OUT)
    body = doc.element.body
    ps = [c for c in body if c.tag == qn("w:p")]
    proto = {
        "h1": ps[9],
        "h2": ps[16],
        "p": ps[10],
        "cap": ps[34],
        "thanks": ps[43],
        "refs_h": ps[45],
        "ref": ps[46],
    }
    _set_runs(ps[0], "کشف شکستن مجوز سطح شیء در رابط‌های REST با جستجوی جعبه‌سیاه چندهویتی")
    _set_runs(ps[1], "کیان پورآذر")
    _set_runs(ps[2], "دانشکده مهندسی کامپیوتر، دانشگاه صنعتی امیرکبیر، تهران، ایران، kiyanpourazar@gmail.com")
    _set_runs(ps[3], "")
    _set_runs(ps[5], FA_ABSTRACT)
    _set_runs(ps[6], FA_KEYS)
    # drop the instruction body, keep the section break on ps[8] and the final sectPr
    for node in ps[9:]:
        body.remove(node)
    sect = body.find(qn("w:sectPr"))
    tables = {"t1": T1, "t2": T2, "t3": T3}
    for kind, text in FA_BODY:
        if kind in tables:
            sect.addprevious(_fa_table(tables[kind], proto["p"]))
            continue
        src = {"h1": proto["h1"], "h2": proto["h2"], "p": proto["p"], "cap": proto["cap"], "thanks": proto["thanks"], "refs": proto["refs_h"]}[kind]
        sect.addprevious(_clone(src, text))
    for ref in REFS_EN:
        sect.addprevious(_clone(proto["ref"], f"[{REFS_EN.index(ref)+1}] {ref}"))
    doc.save(FA_OUT)


def _en_set(p, text: str, *, lead: str | None = None) -> None:
    W = W_EN
    for child in list(p):
        if etree.QName(child).localname != "pPr":
            p.remove(child)
    def run(value, bold=False):
        r = etree.SubElement(p, f"{{{W}}}r")
        if bold:
            rPr = etree.SubElement(r, f"{{{W}}}rPr")
            etree.SubElement(rPr, f"{{{W}}}b")
        t = etree.SubElement(r, f"{{{W}}}t")
        t.set("{http://www.w3.org/XML/1998/namespace}space", "preserve")
        t.text = value
    if lead:
        run(lead, bold=True)
        run(text)
    else:
        run(text)


def _en_lines(p, lines: list[str]) -> None:
    W = W_EN
    for child in list(p):
        if etree.QName(child).localname != "pPr":
            p.remove(child)
    for i, line in enumerate(lines):
        r = etree.SubElement(p, f"{{{W}}}r")
        if i:
            etree.SubElement(r, f"{{{W}}}br")
        t = etree.SubElement(r, f"{{{W}}}t")
        t.text = line


def _en_table(rows) -> etree._Element:
    W = W_EN
    cols = len(rows[0])
    total = 4640
    width = total // cols
    tbl = etree.Element(f"{{{W}}}tbl")
    tblPr = etree.SubElement(tbl, f"{{{W}}}tblPr")
    tblW = etree.SubElement(tblPr, f"{{{W}}}tblW")
    tblW.set(f"{{{W}}}w", str(total))
    tblW.set(f"{{{W}}}type", "dxa")
    jc = etree.SubElement(tblPr, f"{{{W}}}jc")
    jc.set(f"{{{W}}}val", "center")
    borders = etree.SubElement(tblPr, f"{{{W}}}tblBorders")
    for edge in ("top", "start", "bottom", "end", "insideH", "insideV"):
        el = etree.SubElement(borders, f"{{{W}}}{edge}")
        el.set(f"{{{W}}}val", "single")
        el.set(f"{{{W}}}sz", "4")
        el.set(f"{{{W}}}space", "0")
        el.set(f"{{{W}}}color", "auto")
    grid = etree.SubElement(tbl, f"{{{W}}}tblGrid")
    for _ in range(cols):
        gc = etree.SubElement(grid, f"{{{W}}}gridCol")
        gc.set(f"{{{W}}}w", str(width))
    for row in rows:
        tr = etree.SubElement(tbl, f"{{{W}}}tr")
        for val in row:
            tc = etree.SubElement(tr, f"{{{W}}}tc")
            tcPr = etree.SubElement(tc, f"{{{W}}}tcPr")
            tcW = etree.SubElement(tcPr, f"{{{W}}}tcW")
            tcW.set(f"{{{W}}}w", str(width))
            tcW.set(f"{{{W}}}type", "dxa")
            p = etree.SubElement(tc, f"{{{W}}}p")
            pPr = etree.SubElement(p, f"{{{W}}}pPr")
            ps = etree.SubElement(pPr, f"{{{W}}}pStyle")
            ps.set(f"{{{W}}}val", "tablecopy")
            jc_p = etree.SubElement(pPr, f"{{{W}}}jc")
            jc_p.set(f"{{{W}}}val", "center")
            r = etree.SubElement(p, f"{{{W}}}r")
            t = etree.SubElement(r, f"{{{W}}}t")
            t.text = val
    return tbl


def fill_english() -> None:
    work = Path("/tmp/icee_en_pack")
    if work.exists():
        shutil.rmtree(work)
    work.mkdir()
    with zipfile.ZipFile(EN_SRC) as zf:
        zf.extractall(work)
    path = work / "word" / "document.xml"
    tree = etree.parse(str(path))
    W = W_EN
    body = tree.getroot().find(f"{{{W}}}body")
    children = list(body)
    paras = [c for c in children if etree.QName(c).localname == "p"]
    proto = {
        "h1": deepcopy(paras[12]),
        "h2": deepcopy(paras[15]),
        "h5": deepcopy(paras[69]),
        "p": deepcopy(paras[13]),
        "cap": deepcopy(paras[64]),
        "ref": deepcopy(paras[77]),
    }
    _en_set(paras[0], "Black-Box Multi-Identity Search for Broken Object Level Authorization in REST APIs")
    _en_set(paras[1], "")
    _en_lines(
        paras[4],
        [
            "Kiyan Pourazar",
            "Dept. of Computer Engineering",
            "Amirkabir University of Technology",
            "Tehran, Iran",
            "kiyanpourazar@gmail.com",
        ],
    )
    for idx in (1, 2, 3, 5, 6, 7):
        body.remove(paras[idx])
    _en_set(paras[10], EN_ABSTRACT, lead="Abstract— ")
    _en_set(paras[11], EN_KEYS, lead="Keywords— ")

    sect = body.find(f"{{{W}}}sectPr")
    for child in list(body):
        if child is sect:
            continue
        if child in paras[:12]:
            continue
        body.remove(child)
    style_of = {"h1": "h1", "h2": "h2", "h5": "h5", "p": "p", "cap": "cap"}
    tables = {"t1": T1_EN, "t2": T2_EN, "t3": T3_EN}
    for kind, text in EN_BODY:
        if kind in tables:
            sect.addprevious(_en_table(tables[kind]))
            continue
        node = deepcopy(proto[style_of[kind]])
        _en_set(node, text)
        sect.addprevious(node)
    for ref in REFS_EN:
        node = deepcopy(proto["ref"])
        _en_set(node, ref)
        sect.addprevious(node)
    tree.write(str(path), xml_declaration=True, encoding="UTF-8", standalone=True)
    if EN_OUT.exists():
        EN_OUT.unlink()
    with zipfile.ZipFile(EN_OUT, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for file in work.rglob("*"):
            if file.is_file():
                zf.write(file, file.relative_to(work).as_posix())


def main() -> None:
    print("fa abstract words", words(FA_ABSTRACT))
    print("en abstract words", words(EN_ABSTRACT))
    if words(FA_ABSTRACT) > 200 or words(EN_ABSTRACT) > 200:
        raise SystemExit("abstract longer than 200 words")
    fill_farsi()
    fill_english()
    print(FA_OUT)
    print(EN_OUT)


if __name__ == "__main__":
    main()
