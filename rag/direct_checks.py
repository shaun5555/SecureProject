"""Small source checks for direct, visible security behavior."""
import re
from typing import NamedTuple


class Rule(NamedTuple):
    languages: tuple
    cwe: str
    pattern: str
    reason: str
    fix: str
    context: str = ""
    parameter: bool = False


JS = ("JavaScript", "TypeScript")
RULES = (
    Rule(JS, "CWE-78",
         r"""\b(?:[A-Za-z_$][\w$]*\.)?exec(?:Sync)?\(\s*(['"])[^'"\n]+\1\s*\+\s*(?P<value>\w+)\s*[,)]""",
         "Fonksiyon parametresi kabugun yorumladigi komut metnine ekleniyor.",
         "Sabit bir programi kabuk kullanmadan ayri argumanlarla cagirin.", "child_process", True),
    Rule(("Java",), "CWE-78",
         r'\bnew\s+ProcessBuilder\(\s*"(?:sh|bash|cmd(?:\.exe)?|powershell)"\s*,\s*"(?:-c|/c|-Command)"\s*,\s*"[^"\n]+"\s*\+\s*(?P<value>\w+)\s*\)',
         "Fonksiyon parametresi acikca baslatilan kabugun komut metnine ekleniyor.",
         "Kabugu kaldirip sabit programa bagimsiz argumanlar verin.", parameter=True),
    Rule(JS, "CWE-79",
         r"\b\w+\.innerHTML\s*=\s*(?P<value>\w+)\s*(?=;|[\r\n}])",
         "Dogrudan fonksiyon parametresi HTML olarak yorumlanan ozellige ataniyor.",
         "Metin icin textContent kullanin veya icerigi uygun baglama gore temizleyin.", parameter=True),
    Rule(("Java",), "CWE-502",
         r"\bnew\s+ObjectInputStream\(\s*(?P<value>\w+)\s*\)\s*\.readObject\(\s*\)",
         "Metot parametresinden gelen akis dogrudan nesne olarak aciliyor.",
         "Veri odakli bir bicim kullanin ve yapisini dogrulayin.", parameter=True),
    Rule(("Python",), "CWE-502",
         r"\bpickle\.loads?\(\s*(?P<value>\w+)\s*\)",
         "Fonksiyon parametresi dogrudan Python nesnesi olarak aciliyor.",
         "Disaridan gelen veri icin semasi dogrulanan veri bicimi kullanin.", parameter=True),
    Rule(("Python",), "CWE-295",
         r"\brequests\.(?:get|post|put|patch|delete|request)\([^)\n]*\bverify\s*=\s*False\b",
         "HTTP istegi TLS sertifika dogrulamasini acikca kapatiyor.",
         "TLS dogrulamasini etkinlestirin ve guvenilir sertifika yapilandirmasi kullanin."),
    Rule(JS, "CWE-295",
         r"\b(?:https|tls)\.(?:get|request|connect)\([^;\n]*\brejectUnauthorized\s*:\s*false\b",
         "TLS baglantisinda gecersiz sertifikalari reddetme devre disi birakiliyor.",
         "Sertifikalari reddetme ve dogrulama davranisini etkin tutun."),
    Rule(("Go",), "CWE-295",
         r"\btls\.Config\s*\{[^}]*\bInsecureSkipVerify\s*:\s*true\b",
         "TLS yapilandirmasi sertifika dogrulamasini atliyor.",
         "Dogrulamayi etkin birakin ve guvenilir sertifika kokleri kullanin."),
    Rule(JS, "CWE-798",
         r"""\b\w+\.(?:login|authenticate)\(\s*\{\s*(?:password|secret|apiKey)\s*:\s*(['"])[^'"\n]+\1""",
         "Kimlik dogrulama cagrisi kaynak koda gomulmus sabit bir deger kullaniyor.",
         "Kimlik bilgisini dis guvenli yapilandirmadan yukleyin."),
    Rule(("Java", "C#"), "CWE-798", r'(?:\breturn\b|=>)\s*"(?:[^"\\\n]|\\.)+"\s*;',
         "Kimlik bilgisi donduren metodun sonucu kaynak koda gomulu sabit bir degerdir.",
         "Kimlik bilgisini dis guvenli yapilandirmadan yukleyin.", "credential_accessor"),
    Rule(("Python",), "CWE-338", r"\brandom\.(?:choice|choices|randrange|randint|random|getrandbits)\s*\(",
         "Guvenlik belirteci ureten fonksiyon genel amacli rastgelelik kullaniyor.",
         "Guvenlik belirtecini secrets moduluyle uretin.", "security_token"),
    Rule(JS, "CWE-338", r"\bMath\.random\s*\(",
         "Guvenlik belirteci Math.random ile uretiliyor.",
         "Guvenlik belirtecinde kriptografik rastgelelik kullanin.", "security_token"),
    Rule(("Java",), "CWE-338",
         r"\bnew\s+(?:java\.util\.)?Random\(\s*\)\s*\.next(?:Long|Int|Double|Bytes|Float|Boolean)\s*\(",
         "Guvenlik belirteci genel amacli java.util.Random ile uretiliyor.",
         "Guvenlik belirtecinde SecureRandom kullanin.", "security_token"),
    Rule(("Java",), "CWE-338",
         r"\bThreadLocalRandom\.current\(\)\.next(?:Long|Int|Double|Float)\s*\(",
         "Guvenlik belirteci genel amacli ThreadLocalRandom ile uretiliyor.",
         "Guvenlik belirtecinde SecureRandom kullanin.", "security_token"),
    Rule(("Java",), "CWE-330",
         r"\breturn\s+new\s+(?:java\.security\.)?SecureRandom\(\s*\)\.nextInt\(\s*(?:[1-9]\d?|100)\s*\)\s*;",
         "Guvenlik kodu guclu bir rastgele sayi kaynagi kullansa bile en fazla yuz farkli deger alabiliyor.",
         "Daha genis bir deger uzayi kullanin ve dogrulama denemelerini sinirlayin.",
         "authentication_token"),
    Rule(("Python", "JavaScript", "TypeScript", "Java"), "CWE-327",
         r"""(?i)\b(?:md5\s*\(|(?:createHash|MessageDigest\.getInstance)\(\s*['"](?:md5|sha-?1)['"]\s*\))""",
         "Guvenlik amaci belirtilen ozet uretiminde zayif bir algoritma kullaniliyor.",
         "Guvenlik amacina uygun guncel dogrulama mekanizmasini kullanin.", "security_digest"),
)

SYNTAX = re.compile(
    r"""(?P<literal>\"\"\"[\s\S]*?\"\"\"|'''[\s\S]*?'''|"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|\x60(?:\\.|[^\\\x60])*\x60)"""
    r"|(?P<comment>/\*[\s\S]*?\*/|//[^\n]*|(?m:^[ \t]*\#[^\n]*))"
)
HEADER = re.compile(
    r"(?im)\b(?:def|function|[A-Za-z_$][\w$<>\[\].?]*)\s+(?P<name>[A-Za-z_$][\w$]*)"
    r"\s*\((?P<params>[^(){}\n]*)\)\s*(?:throws\s+[\w., ]+)?"
    r"(?=\s*(?::|\{|=>))"
)
CONTEXTS = {
    "credential_accessor": re.compile(r"(?:password|credential|api_?key|secret_?key)", re.I),
    "security_token": re.compile(r"(?:session.*token|token|nonce|password.*reset)", re.I),
    "authentication_token": re.compile(r"(?:reset.*token|session.*token|verification.*code|auth.*token)", re.I),
    "security_digest": re.compile(r"(?:security|integrity|signature|reset.*token|password)", re.I),
}


def direct_findings(language, code):
    # Preserve positions for the link to the original source line.
    regions = list(SYNTAX.finditer(code))
    clean = SYNTAX.sub(
        lambda match: re.sub(r"[^\n]", " ", match[0]) if match["comment"] else match[0], code
    )
    bare = SYNTAX.sub(lambda match: re.sub(r"[^\n]", " ", match[0]), code)
    headers = list(HEADER.finditer(bare))
    risks = {}
    for rule in RULES:
        if language not in rule.languages:
            continue
        for match in re.finditer(rule.pattern, clean):
            if any(region["literal"] and region.start() <= match.start() < region.end()
                   for region in regions):
                continue
            owner = next((h for h in reversed(headers) if h.end() <= match.start()), None)
            if owner is not None:
                body = bare[owner.end():match.start()]
                if language == "Python":
                    header_start = bare.rfind("\n", 0, owner.start()) + 1
                    line_start = bare.rfind("\n", 0, match.start()) + 1
                    indentation = len(bare[line_start:]) - len(bare[line_start:].lstrip(" \t"))
                    if line_start != header_start and indentation <= owner.start() - header_start:
                        owner = None
                elif "{" in body and body.count("{") <= body.count("}"):
                    owner = None
                elif body.lstrip().startswith("=>") and ";" in body:
                    owner = None
            if rule.parameter and (
                owner is None or match["value"] not in re.findall(r"\b\w+\b", owner["params"])
                or re.search(rf"\b{re.escape(match['value'])}\s*=(?!=)", clean[owner.end():match.start()])
            ):
                continue
            if rule.context == "child_process" and "child_process" not in clean:
                continue
            if rule.context in CONTEXTS and (owner is None or not CONTEXTS[rule.context].search(owner["name"])):
                continue
            line = code.count("\n", 0, match.start()) + 1
            evidence = code[match.start():match.end()].splitlines()[0].strip()
            risks[(rule.cwe, line)] = {
                "cwe": rule.cwe, "line": line, "evidence": evidence,
                "reason": rule.reason, "fix": rule.fix, "kaynak": "statik",
            }
    return list(risks.values())
