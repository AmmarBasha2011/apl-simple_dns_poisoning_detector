"""مولّد تلقائياً — مكتبة simple_dns_poisoning_detector لـ APL.

مكتبة src للغة APL.

كل الأسماء وُلّدت آلياً من معرّفات الحزمة الحقيقية src، وتُرجم كل اسم إلى مسار
Python كامل. كل عنصر يشير إلى كائن Python حقيقي في الحزمة.
"""

import re

SIMPLE_DNS_POISONING_DETECTOR_FUNCS = {
    "سرك_ديتيكتور_ديتيكت_دنس_بويسونينج": "src.detector.detect_dns_poisoning",
    "سرك_ديتيكتور_هل_فاليد_يب": "src.detector.is_valid_ip",
    "سرك_ريبورت_جينيراتور_جينيرات_بدف_ريبورت": "src.report_generator.generate_pdf_report",
    "سرك_وتيلس_إنشاء_ديريكتوري_يف_نوت_يكسيستس": "src.utils.create_directory_if_not_exists",
    "سرك_وتيلس_حمّل_إعداد": "src.utils.load_config",
    "سرك_وتيلس_فورمات_دنس_ريسبونس": "src.utils.format_dns_response",
    "سرك_وتيلس_هل_سوسبيسياوس_يب": "src.utils.is_suspicious_ip",
    "سرك_وتيلس_هل_فاليد_يب": "src.utils.is_valid_ip",
}

SIMPLE_DNS_POISONING_DETECTOR_CONSTS = {
}

IMPORT_MODULES = ['src', 'src.detector', 'src.report_generator', 'src.utils']
IMPORT_CHECK = r"(?<![\w.])(?:src)\."
IMPORT_STATEMENT = "import " + ", ".join(IMPORT_MODULES)

SIMPLE_DNS_POISONING_DETECTOR_HELP = [
    "# simple_dns_poisoning_detector - مكتبة src للغة APL",
]

_SIMPLE_DNS_POISONING_DETECTOR_TOKEN = re.compile(
    r"(?P<dot>\.)?"
    r"(?P<word>(?!\d)[\w\u064B-\u065F\u0670]+)"
    r"(?P<open>\s*\()?"
)

USER_NAMES = set()


def _simple_dns_poisoning_detector_replace(match):
    dot = match.group("dot")
    word = match.group("word")
    open_paren = match.group("open")
    if word in USER_NAMES:
        return match.group(0)
    if dot:
        return match.group(0)
    if word in SIMPLE_DNS_POISONING_DETECTOR_CONSTS:
        return SIMPLE_DNS_POISONING_DETECTOR_CONSTS[word]
    if word in SIMPLE_DNS_POISONING_DETECTOR_FUNCS:
        return SIMPLE_DNS_POISONING_DETECTOR_FUNCS[word] + (open_paren or "")
    return match.group(0)


def SIMPLE_DNS_POISONING_DETECTOR_SUBSTITUTE(text):
    """يترجم كلمات المكتبة في نص واحد ويُرجع المترجم."""
    if not text:
        return text
    return _SIMPLE_DNS_POISONING_DETECTOR_TOKEN.sub(_simple_dns_poisoning_detector_replace, text)
