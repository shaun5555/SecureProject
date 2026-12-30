"""Kaynak -> hedef (taint) kontrolleri ve dogrudan tehlikeli API kullanimlari.

Kaynak kod calistirilmaz; Python icin AST, Java icin satir duzeyinde desenler kullanilir.
Dis girdi (HTTP istegi, input(), komut satiri) korumasiz bir isleme ulasirsa bulgu uretilir.
Bilinen temizleme islevleri ve izin listesi karsilastirmalari girdiyi temiz sayar.
"""
import ast
import re

TEXT = {
    "CWE-78": ("Dis girdi, isletim sistemi komutu calistiran bir cagriya ulasiyor.",
               "Kabugu kullanmayin; sabit programi ayri ve dogrulanmis argumanlarla cagirin."),
    "CWE-94": ("Dis girdi, kod olarak derlenen veya calistirilan bir ifadeye ulasiyor.",
               "Girdiyi kod olarak calistirmayin; izin verilen degerler listesiyle esleyin."),
    "CWE-22": ("Dis girdi, dosya yolu olarak dosya sistemi islemine ulasiyor.",
               "Yolu izinli bir kok dizine gore cozumleyip denetleyin veya sabit dosya adi eslemesi kullanin."),
    "CWE-434": ("Yuklenen dosya, kullanicinin verdigi adla ve tur denetimi yapilmadan kaydediliyor.",
                "Dosya turunu ve uzantisini denetleyin, adi secure_filename gibi bir islevle temizleyin."),
    "CWE-89": ("Dis girdi, sabit olmayan SQL metnine eklenerek sorguya ulasiyor.",
               "Sorguyu sabit tutun, degerleri ayri parametre olarak baglayin."),
    "CWE-79": ("Dis girdi, kacislanmadan HTML yanitina veya sablona ekleniyor.",
               "Degeri HTML baglamina uygun sekilde kacislayin veya otomatik kacislamali sablon kullanin."),
    "CWE-601": ("Dis girdi, dogrulanmadan yonlendirme adresi olarak kullaniliyor.",
                "Yalnizca izin verilen ic adreslere yonlendirin."),
    "CWE-918": ("Dis girdi, sunucunun istek gonderecegi adres olarak kullaniliyor.",
                "Hedef adresi izin listesiyle sinirlayin."),
    "CWE-90": ("Dis girdi, kacislanmadan LDAP sorgu filtresine ekleniyor.",
               "LDAP ozel karakterlerini kacislayin veya izin verilen degerlerle sinirlayin."),
    "CWE-643": ("Dis girdi, kacislanmadan XPath sorgusuna ekleniyor.",
                "Parametreli XPath kullanin veya girdiyi izin listesiyle dogrulayin."),
    "CWE-117": ("Dis girdi, temizlenmeden gunluk kaydina yaziliyor.",
                "Satir sonu gibi kontrol karakterlerini temizleyip gunluge oyle yazin."),
    "CWE-502": ("Guvenilmeyen veri, nesne olusturabilen bir serilestirme bicimiyle aciliyor.",
                "JSON gibi veri odakli bir bicim veya guvenli yukleyici kullanin."),
    "CWE-1333": ("Dis girdi, duzenli ifade deseni olarak kullaniliyor.",
                 "Kullanicidan desen almayin veya re.escape ile kacislayin."),
    "CWE-215": ("Uygulama hata ayiklama modu acik olarak calistiriliyor.",
                "Uretimde debug modunu kapatin."),
    "CWE-377": ("Gecici dosya adi guvensiz mktemp ile uretiliyor.",
                "tempfile.NamedTemporaryFile veya mkstemp kullanin."),
    "CWE-295": ("TLS sertifika veya ana makine dogrulamasi kapatiliyor.",
                "Sertifika dogrulamasini acik tutun."),
    "CWE-347": ("Belirtecin imzasi dogrulanmadan cozuluyor.",
                "Imza dogrulamasini acik tutun ve izin verilen algoritmalari belirtin."),
    "CWE-798": ("Kimlik bilgisi kaynak koda sabit deger olarak yazilmis.",
                "Kimlik bilgisini guvenli yapilandirmadan veya gizli anahtar deposundan yukleyin."),
    "CWE-328": ("Parola, hizli ve zayif bir ozet algoritmasiyla ozetleniyor.",
                "Parolalar icin bcrypt, scrypt, Argon2 veya PBKDF2 kullanin."),
    "CWE-329": ("Sifrelemede sabit bir baslangic vektoru (IV) kullaniliyor.",
                "Her sifreleme icin rastgele bir IV uretin."),
    "CWE-326": ("Anahtar uzunlugu guncel guvenlik icin yetersiz.",
                "En az 2048 bit RSA/DSA veya eliptik egri anahtari kullanin."),
    "CWE-760": ("Parola ozetinde sabit bir tuz (salt) kullaniliyor.",
                "Her parola icin rastgele tuz uretin."),
    "CWE-330": ("Guvenlik degeri genel amacli (tahmin edilebilir) rastgele sayi ureteciyle uretiliyor.",
                "secrets modulu veya SecureRandom kullanin."),
    "CWE-209": ("Hata ayrintilari (yigin izi) kullaniciya donduruluyor.",
                "Kullaniciya genel bir hata iletisi gosterin, ayrintiyi sunucu gunlugune yazin."),
}
RELATED = {"CWE-94": ["CWE-95"], "CWE-434": ["CWE-22"], "CWE-1333": ["CWE-730"],
           "CWE-215": ["CWE-489"], "CWE-798": ["CWE-259"], "CWE-328": ["CWE-327", "CWE-916"],
           "CWE-329": ["CWE-1204"], "CWE-330": ["CWE-338"], "CWE-22": ["CWE-73", "CWE-99"],
           "CWE-79": ["CWE-80"]}

REQUEST_OBJECTS = {"request", "self.request"}
REQUEST_ATTRS = {"args", "form", "values", "cookies", "headers", "files", "json", "data",
                 "GET", "POST", "COOKIES", "META", "FILES", "body", "query_params"}
SANITIZERS = {"escape", "html.escape", "markupsafe.escape", "cgi.escape", "bleach.clean",
              "secure_filename", "werkzeug.utils.secure_filename", "os.path.basename",
              "int", "float", "bool", "len", "shlex.quote", "pipes.quote", "quote",
              "urllib.parse.quote", "re.escape", "escape_filter_chars", "ldap.filter.escape_filter_chars",
              "filter_format", "hash", "uuid.uuid4", "str.isdigit"}
SECRET_NAME = re.compile(r"(?i)^(?:password|passwd|pwd|pass|secret|secret_key|api_?key|token|auth_?token|private_?key)$")
SECURITY_FUNC = re.compile(r"(?i)(session|token|nonce|secret|passw|otp|salt|csrf|api_?key|auth)")
PASSWORD_HINT = re.compile(r"(?i)passw|pwd")


def dotted(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = dotted(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    if isinstance(node, ast.Call):
        return dotted(node.func)
    return ""


def finding(cwe, node, lines):
    reason, fix = TEXT[cwe]
    item = {"cwe": cwe, "line": node.lineno, "evidence": lines[node.lineno - 1].strip(),
            "reason": reason, "fix": fix, "kaynak": "statik"}
    if cwe in RELATED:
        item["related_cwe"] = list(RELATED[cwe])
    return item


class Scope:
    def __init__(self, nodes, imports):
        self.nodes = nodes
        self.imports = imports
        self.tainted = set()
        self.validated = set()

    def qualified(self, name):
        base, _, rest = name.partition(".")
        origin = self.imports.get(base)
        if origin:
            return origin + ("." + rest if rest else "")
        return name

    def is_source(self, node):
        if isinstance(node, ast.Call):
            name = dotted(node.func)
            if name == "input" or name == "raw_input":
                return True
            if name.endswith(("get_json", "get_data")) and name.split(".")[0] in {"request", "self"}:
                return True
            if isinstance(node.func, ast.Attribute) and node.func.attr in {"get", "getlist"}:
                return self.is_source(node.func.value)
            return False
        if isinstance(node, ast.Attribute):
            if node.attr in REQUEST_ATTRS and dotted(node.value) in REQUEST_OBJECTS:
                return True
            return False
        if isinstance(node, ast.Subscript):
            if dotted(node.value) == "sys.argv":
                return True
            return self.is_source(node.value)
        return False

    def is_tainted(self, node):
        if node is None:
            return False
        if self.is_source(node):
            return True
        if isinstance(node, ast.Name):
            return node.id in self.tainted and node.id not in self.validated
        if isinstance(node, ast.Call):
            name = self.qualified(dotted(node.func))
            short = name.split(".")[-1]
            if name in SANITIZERS or short in {"escape", "secure_filename", "basename", "quote",
                                                 "escape_filter_chars", "isdigit", "isalnum"}:
                return False
            if isinstance(node.func, ast.Attribute) and self.is_tainted(node.func.value):
                return True
            return any(self.is_tainted(a) for a in node.args) or any(
                self.is_tainted(k.value) for k in node.keywords)
        if isinstance(node, ast.Constant):
            return False
        return any(self.is_tainted(child) for child in ast.iter_child_nodes(node)
                   if isinstance(child, ast.expr))

    def propagate(self):
        assigns = []
        for node in self.nodes:
            if isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                assigns.append((targets, node.value))
            elif isinstance(node, (ast.For, ast.AsyncFor)):
                assigns.append(([node.target], node.iter))
            elif isinstance(node, (ast.With, ast.AsyncWith)):
                for item in node.items:
                    if item.optional_vars is not None:
                        assigns.append(([item.optional_vars], item.context_expr))
            elif isinstance(node, ast.NamedExpr):
                assigns.append(([node.target], node.value))
        for _ in range(6):
            before = len(self.tainted)
            for targets, value in assigns:
                if value is not None and self.is_tainted(value):
                    for target in targets:
                        for name in ast.walk(target):
                            if isinstance(name, ast.Name):
                                self.tainted.add(name.id)
            if len(self.tainted) == before:
                break
        # Izin listesi ile karsilastirilan degerler dogrulanmis sayilir.
        for node in self.nodes:
            if isinstance(node, ast.Compare) and isinstance(node.left, ast.Name):
                if any(isinstance(op, (ast.In, ast.NotIn)) for op in node.ops):
                    self.validated.add(node.left.id)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                if node.func.attr in {"fullmatch", "match"} and node.args[1:2]:
                    arg = node.args[1]
                    if isinstance(arg, ast.Name):
                        self.validated.add(arg.id)
                if node.func.attr in {"isdigit", "isalnum", "isidentifier"} and isinstance(node.func.value, ast.Name):
                    self.validated.add(node.func.value.id)


def path_guarded(scope_nodes):
    for node in scope_nodes:
        if isinstance(node, ast.Call):
            name = dotted(node.func)
            if name.endswith(("is_relative_to", "commonpath", "safe_join", "commonprefix")):
                return True
            if name.endswith("startswith") and isinstance(node.func, ast.Attribute):
                inner = node.func.value
                if isinstance(inner, ast.Call) and dotted(inner.func).endswith(("realpath", "abspath", "resolve", "normpath")):
                    return True
                if isinstance(inner, ast.Name):
                    return True
    return False


def literal_value(node, consts):
    if isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)):
        return True
    if isinstance(node, ast.Name):
        return node.id in consts
    if isinstance(node, ast.BinOp):
        return literal_value(node.left, consts) and (
            literal_value(node.right, consts) or isinstance(node.right, (ast.Constant, ast.Attribute)))
    return False


def python_taint(code):
    try:
        tree = ast.parse(code)
    except SyntaxError:
        return []
    lines = code.splitlines()
    imports = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module:
            for item in node.names:
                imports[item.asname or item.name] = f"{node.module}.{item.name}"
        elif isinstance(node, ast.Import):
            for item in node.names:
                imports[item.asname or item.name] = item.name
    functions = [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
    top_nodes = []
    for statement in tree.body:
        if not isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            top_nodes.extend(ast.walk(statement))
    scopes = [(f, list(ast.walk(f))) for f in functions] + [(None, top_nodes)]
    out = {}

    def add(cwe, node):
        out.setdefault((cwe, node.lineno), finding(cwe, node, lines))

    for owner, nodes in scopes:
        scope = Scope(nodes, imports)
        scope.propagate()
        consts = {t.id for n in nodes if isinstance(n, ast.Assign) and literal_value(n.value, set())
                  for t in n.targets if isinstance(t, ast.Name)}
        guarded = path_guarded(nodes)
        fname = owner.name if owner else ""
        autoescape_off = any(isinstance(n, ast.Call) and dotted(n.func).endswith("Environment")
                             and not any(k.arg == "autoescape" for k in n.keywords) for n in nodes)
        for node in nodes:
            if isinstance(node, ast.Compare) and isinstance(node.left, ast.Name) and SECRET_NAME.match(node.left.id):
                if any(isinstance(c, ast.Constant) and isinstance(c.value, str) and len(c.value) >= 4
                       for c in node.comparators):
                    add("CWE-798", node)
            if isinstance(node, ast.Return) and isinstance(node.value, ast.Call):
                if dotted(node.value.func) in {"traceback.format_exc", "format_exc"}:
                    add("CWE-209", node)
            if not isinstance(node, ast.Call):
                continue
            name = scope.qualified(dotted(node.func))
            short = name.split(".")[-1]
            args = list(node.args)
            kw = {k.arg: k.value for k in node.keywords if k.arg}
            first = args[0] if args else None
            any_tainted = any(scope.is_tainted(a) for a in args) or any(scope.is_tainted(v) for v in kw.values())

            # Komut calistirma
            if (name in {"os.system", "os.popen", "commands.getoutput", "subprocess.getoutput",
                         "subprocess.getstatusoutput"} or name.startswith("os.exec") or name.startswith("os.spawn")
                    or (name.startswith("subprocess.") and short in {"call", "run", "Popen", "check_output", "check_call"})):
                if any_tainted:
                    add("CWE-78", node)
            # Kod calistirma
            elif name in {"eval", "exec", "compile", "execfile"} and first is not None and scope.is_tainted(first):
                add("CWE-94", node)
            # Serilestirme
            elif (name.split(".")[0] in {"pickle", "cPickle", "_pickle", "marshal", "dill", "shelve", "jsonpickle"}
                  and short in {"loads", "load", "decode", "open"}):
                if first is not None and not isinstance(first, ast.Constant):
                    add("CWE-502", node)
            elif name in {"yaml.load", "yaml.load_all", "yaml.unsafe_load", "yaml.full_load"}:
                loader = dotted(kw.get("Loader")) if "Loader" in kw else (dotted(args[1]) if len(args) > 1 else "")
                if short in {"unsafe_load", "full_load"} or not loader.endswith(("SafeLoader", "CSafeLoader", "BaseLoader")):
                    add("CWE-502", node)
            # SQL
            elif short in {"execute", "executemany", "executescript", "raw", "query"} and first is not None:
                if not isinstance(first, ast.Constant) and scope.is_tainted(first) and len(args) == 1:
                    add("CWE-89", node)
            # Yonlendirme
            elif short in {"redirect", "HttpResponseRedirect", "HttpResponsePermanentRedirect"} and first is not None:
                if scope.is_tainted(first):
                    add("CWE-601", node)
            # SSRF
            elif (name.startswith("requests.") and short in {"get", "post", "put", "delete", "head", "request", "patch"}
                  or short in {"urlopen", "urlretrieve"}):
                target = first if short != "request" else (args[1] if len(args) > 1 else kw.get("url"))
                if target is None:
                    target = kw.get("url")
                if target is not None and scope.is_tainted(target):
                    add("CWE-918", node)
            # LDAP
            elif short in {"search", "search_s", "search_st", "search_ext", "search_ext_s"} and (
                    "ldap" in code.lower()):
                if any_tainted:
                    add("CWE-90", node)
            # XPath
            elif short in {"xpath", "findall", "find", "iterfind", "XPath"} and first is not None:
                if scope.is_tainted(first) and not isinstance(first, ast.Name) or (
                        isinstance(first, ast.Name) and first.id in scope.tainted and first.id not in scope.validated
                        and any(isinstance(n, (ast.BinOp, ast.JoinedStr)) or (isinstance(n, ast.Call) and dotted(n.func).endswith("format"))
                                for n in nodes if isinstance(n, ast.expr))):
                    add("CWE-643", node)
            # Gunluk
            elif (isinstance(node.func, ast.Attribute) and short in {"info", "debug", "warning", "warn", "error", "critical", "exception", "log"}
                  and dotted(node.func.value).split(".")[-1] in {"logging", "logger", "log", "app.logger", "LOGGER"}):
                if any_tainted:
                    add("CWE-117", node)
            # Duzenli ifade
            elif name.startswith("re.") and short in {"compile", "search", "match", "fullmatch", "findall", "sub", "split"}:
                if first is not None and scope.is_tainted(first):
                    add("CWE-1333", node)
            # HTML yaniti / sablon
            elif short in {"make_response", "Response", "HttpResponse", "render_template_string"} and first is not None:
                if scope.is_tainted(first):
                    add("CWE-79", node)
            elif short == "render" and autoescape_off and any_tainted:
                add("CWE-79", node)
            # Dosya islemleri
            if (short in {"open", "send_file", "remove", "unlink", "rmtree", "rmdir", "mkdir", "makedirs",
                          "listdir", "extractall", "copyfile", "copy", "move", "rename", "chmod", "FileResponse"}
                    and name not in {"webbrowser.open", "tarfile.open", "zipfile.ZipFile"} and first is not None):
                if scope.is_tainted(first) and not guarded:
                    add("CWE-22", node)
            if short == "save" and isinstance(node.func, ast.Attribute) and first is not None:
                if scope.is_tainted(first) and not guarded:
                    add("CWE-434", node)
            # Dogrudan tehlikeli kullanimlar
            if short == "run" and isinstance(kw.get("debug"), ast.Constant) and kw["debug"].value is True:
                add("CWE-215", node)
            if name in {"tempfile.mktemp", "mktemp"}:
                add("CWE-377", node)
            if isinstance(kw.get("verify"), ast.Constant) and kw["verify"].value is False:
                add("CWE-347" if "jwt" in name else "CWE-295", node)
            if name in {"ssl._create_unverified_context"}:
                add("CWE-295", node)
            if "jwt" in name and short == "decode":
                options = kw.get("options")
                if isinstance(options, ast.Dict) and any(
                        isinstance(k, ast.Constant) and k.value == "verify_signature"
                        and isinstance(v, ast.Constant) and v.value is False
                        for k, v in zip(options.keys, options.values)):
                    add("CWE-347", node)
            for key in ("password", "passwd", "pwd", "secret", "api_key", "apikey", "token", "secret_key"):
                value = kw.get(key)
                if isinstance(value, ast.Constant) and isinstance(value.value, str) and len(value.value) >= 3:
                    add("CWE-798", node)
                    break
            if short in {"md5", "sha1"} and name.startswith(("hashlib", "md5", "sha1")) or name in {"hashlib.new"}:
                text = ast.unparse(node)
                if PASSWORD_HINT.search(text) or (owner is not None and PASSWORD_HINT.search(fname)):
                    add("CWE-328", node)
            if short in {"CBC", "CFB", "OFB", "CTR"} and first is not None and literal_value(first, consts):
                add("CWE-329", node)
            if short == "new" and name.split(".")[-2:-1] and name.split(".")[-2] in {"AES", "DES", "DES3", "Blowfish"} and len(args) >= 3:
                if literal_value(args[2], consts):
                    add("CWE-329", node)
            if short == "generate" and name.split(".")[-2:-1] and name.split(".")[-2] in {"RSA", "DSA"} and first is not None:
                if isinstance(first, ast.Constant) and isinstance(first.value, int) and first.value < 2048:
                    add("CWE-326", node)
            if (short in {"extract", "extractall"} and isinstance(node.func, ast.Attribute) and "filter" not in kw
                    and re.search(r"\b(?:tarfile|zipfile)\b", code)):
                add("CWE-22", node)
            if short == "pbkdf2_hmac" and len(args) >= 3 and literal_value(args[2], consts):
                add("CWE-760", node)
            if (name.startswith("random.") and short in {"random", "randint", "randrange", "choice", "choices",
                                                         "getrandbits", "sample", "uniform"}
                    and owner is not None and SECURITY_FUNC.search(fname)):
                add("CWE-330", node)
    # Modul duzeyinde gizli anahtar sabitleri
    for node in tree.body:
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            for target in node.targets:
                if isinstance(target, ast.Name) and SECRET_NAME.match(target.id) and len(node.value.value) >= 6:
                    out.setdefault(("CWE-798", node.lineno), finding("CWE-798", node, lines))
    return list(out.values())


# ---------------------------------------------------------------- Java (satir duzeyi)
JAVA_SOURCE = re.compile(r"\b(?:getParameter(?:Values|Map|Names)?|getHeader(?:s|Names)?|getCookies|getQueryString|"
                         r"getInputStream|getReader|getPathInfo|getRequestURI|readLine)\s*\(")
JAVA_ASSIGN = re.compile(r"(?:^|[\s(;])(?:[\w.<>\[\]]+\s+)?(\w+)\s*=(?!=)\s*([^;]+);")
JAVA_SINKS = (
    ("CWE-78", re.compile(r"\b(?:Runtime\.getRuntime\(\)|\w+)\.exec\s*\(([^;]*)\)|new\s+ProcessBuilder\s*\(([^;]*)\)")),
    ("CWE-89", re.compile(r"\.(?:executeQuery|executeUpdate|execute|addBatch|prepareStatement|prepareCall|"
                          r"queryForRowSet|queryForList|queryForObject|queryForMap|queryForLong|queryForInt)\s*\(([^;]*)"
                          r"|(?i:jdbc\w*|template\w*)\.(?:query|update|batchUpdate)\s*\(([^;]*)")),
    ("CWE-22", re.compile(r"new\s+(?:java\.io\.)?(?:File|FileInputStream|FileOutputStream|FileReader|FileWriter|"
                          r"RandomAccessFile)\s*\(([^;]*)\)|(?:Paths\.get|Path\.of)\s*\(([^;]*)\)")),
    ("CWE-79", re.compile(r"getWriter\(\)\s*\.\s*(?:print|println|write|printf|format)\s*\(([^;]*)")),
    ("CWE-90", re.compile(r"\.search\s*\(([^;]*)")),
    ("CWE-643", re.compile(r"\.(?:evaluate|compile)\s*\(([^;]*)")),
    ("CWE-501", re.compile(r"getSession\(\)\s*\.\s*(?:setAttribute|putValue)\s*\(([^;]*)")),
)
JAVA_SANITIZER = re.compile(r"(?:encodeFor\w+|escapeHtml\w*|htmlEscape|ESAPI|Encode\.for\w+|StringEscapeUtils|"
                            r"Integer\.parseInt|Long\.parseLong|sanitize|validate)", re.I)


def java_taint(code):
    lines = code.splitlines()
    clean_lines = [re.sub(r"//.*$", "", l) for l in lines]
    text = "\n".join(clean_lines)
    tainted = set()
    sanitized = set()
    for _ in range(6):
        before = len(tainted)
        for m in JAVA_ASSIGN.finditer(text):
            name, value = m.group(1), m.group(2)
            tokens = set(re.findall(r"\b\w+\b", value))
            if JAVA_SANITIZER.search(value):
                sanitized.add(name)
                continue
            if JAVA_SOURCE.search(value) or tokens & tainted:
                tainted.add(name)
        if len(tainted) == before:
            break
    tainted -= sanitized
    out = {}
    for number, line in enumerate(clean_lines, 1):
        for cwe, pattern in JAVA_SINKS:
            for m in pattern.finditer(line):
                arg = next((g for g in m.groups() if g), "")
                if JAVA_SANITIZER.search(arg):
                    continue
                tokens = set(re.findall(r"\b\w+\b", arg))
                if cwe == "CWE-89":
                    # Sabit sorgu ve bagli parametre kullanimi guvenli kabul edilir.
                    if "prepareStatement" in m.group(0) and not (tokens & tainted):
                        continue
                    if not (tokens & tainted or JAVA_SOURCE.search(arg)):
                        continue
                    if not re.search(r'"\s*\+|\+\s*"|String\.format|\.concat\(|\bsql\b|\bquery\b', arg, re.I) and not (tokens & tainted):
                        continue
                elif not (tokens & tainted or JAVA_SOURCE.search(arg)):
                    continue
                reason, fix = TEXT.get(cwe, ("Dis girdi, guvenlik acisindan hassas bir isleme korumasiz ulasiyor.",
                                             "Girdiyi dogrulayin ve hassas isleme ulasmadan once sinirlayin."))
                out.setdefault((cwe, number), {"cwe": cwe, "line": number, "evidence": lines[number - 1].strip(),
                                               "reason": reason, "fix": fix, "kaynak": "statik"})
    security_context = JAVA_SECURITY_CONTEXT.search(text)
    for number, line in enumerate(clean_lines, 1):
        for cwe, pattern, needs_context, reason, fix, related in JAVA_DIRECT:
            if needs_context and not security_context:
                continue
            if pattern.search(line):
                item = {"cwe": cwe, "line": number, "evidence": lines[number - 1].strip(),
                        "reason": reason, "fix": fix, "kaynak": "statik"}
                if related:
                    item["related_cwe"] = list(related)
                out.setdefault((cwe, number), item)
    return list(out.values())


# Kaynak akisi gerektirmeyen, dogrudan tehlikeli Java kullanimlari.
JAVA_SECURITY_CONTEXT = re.compile(r"(?i)(?:password|passwd|token|session|remember|secret|nonce|otp|cookie|"
                                   r"auth|credential|\bkey\b|salt)")
JAVA_DIRECT = (
    ("CWE-328", re.compile(r"""MessageDigest\.getInstance\(\s*"(?i:MD2|MD4|MD5|SHA-?1|SHA)"\s*[,)]"""), False,
     "Kirilmis ya da zayif bir ozet algoritmasi (MD5/SHA-1) kullaniliyor.",
     "SHA-256 veya daha guclu bir algoritma kullanin; parola icin PBKDF2, bcrypt ya da Argon2 tercih edin.",
     ("CWE-327",)),
    ("CWE-614", re.compile(r"\.setSecure\(\s*false\s*\)"), False,
     "Cerez Secure bayragi kapatilarak gonderiliyor; sifresiz baglantida aciga cikabilir.",
     "Cerezde setSecure(true) kullanin ve yalnizca HTTPS uzerinden gonderin.", ()),
    ("CWE-330", re.compile(r"\bnew\s+(?:java\.util\.)?Random\s*\([^)]*\)\s*\.\s*next\w*\s*\(|\bMath\.random\s*\("), True,
     "Guvenlik baglaminda ongorulebilir java.util.Random / Math.random kullaniliyor.",
     "Guvenlik amacli degerleri java.security.SecureRandom ile uretin.", ("CWE-338",)),
)


def taint_findings(language, code):
    if language == "Python":
        return python_taint(code)
    if language == "Java":
        return java_taint(code)
    return []
