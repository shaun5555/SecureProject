"""Local evidence for source-review patterns. No source is executed."""
import ast
import re
from typing import NamedTuple

from direct_checks import HEADER, SYNTAX


class Fact(NamedTuple):
    input: bool = False
    path: bool = False
    html: bool = False
    sql: bool = False
    literal: str | None = None
    escaped: bool = False
    safe_html: bool = False


TAG = re.compile(r"<[A-Za-z][A-Za-z0-9:_-]*(?:\s|>|/)")
QUERY = re.compile(r"\b(?:select|insert|update|delete|replace)\b", re.I)
SQL_METHODS = {"execute", "executemany", "executescript", "query", "executeQuery", "raw"}
LOG_METHODS = {"debug", "info", "warning", "warn", "error", "critical", "log"}
SECRET = re.compile(r"(?:password|passwd|passphrase|(?:access|refresh|session|auth)_?token|api_?key)", re.I)
TEXT_TAG = re.compile(r"<(div|span|p|section|h[1-6]|b|strong|small|label|mark|aside|article|summary|header)>", re.I)
RULE_TEXT = {
    "CWE-22": ("Harici dosya adi birlestirilen yoldan dosya okuma islemine ulasiyor.",
               "Cozumlenen yolu izinli kokle denetleyin veya sabit bir dosya adi eslemesi kullanin."),
    "CWE-79": ("Disaridan gelen metin, kacislanmadan HTML olarak yorumlanabilecek ciktiya ekleniyor.",
               "Degeri uygun HTML baglaminda kacislayin veya bir metin dugumu kullanin."),
    "CWE-89": ("Harici deger sabit olmayan SQL metnine katilarak sorgu cagrisina ulasiyor.",
               "Sorguyu sabit tutup degerleri ayri parametreler olarak baglayin."),
    "CWE-798": ("Kaynak kodda tanimli parola dogrudan veritabani baglantisina gonderiliyor.",
                "Parolayi guvenli calisma ortami yapilandirmasindan yukleyin."),
    "CWE-532": ("Hassas deger dogrudan gunluk kaydina ekleniyor.",
                "Parolayi, anahtari veya belirteci gunluk alanlarindan cikarin."),
}


def finding(cwe, line, source):
    reason, fix = RULE_TEXT[cwe]
    return {"cwe": cwe, "line": line, "evidence": source.strip(),
            "reason": reason, "fix": fix, "kaynak": "statik"}


def dotted(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return f"{dotted(node.value)}.{node.attr}"
    return ""


def combine(facts):
    return Fact(any(f.input for f in facts), any(f.path for f in facts),
                any(f.html for f in facts), any(f.sql for f in facts))


def raw_secret(node):
    if isinstance(node, ast.Name):
        return bool(SECRET.fullmatch(node.id))
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return raw_secret(node.left) or raw_secret(node.right)
    if isinstance(node, (ast.Tuple, ast.List)):
        return any(raw_secret(child) for child in node.elts)
    if isinstance(node, ast.JoinedStr):
        return any(raw_secret(child.value) for child in node.values if isinstance(child, ast.FormattedValue))
    return False


def python_facts(code):
    try:
        tree = ast.parse(code)
    except SyntaxError:
        return [], []
    lines = code.splitlines()
    imports = {}
    for statement in tree.body:
        if isinstance(statement, ast.ImportFrom):
            for item in statement.names:
                imports[item.asname or item.name] = f"{statement.module}.{item.name}"
        elif isinstance(statement, ast.Import):
            for item in statement.names:
                imports[item.asname or item.name] = item.name
    scopes = [(s, s.body) for s in ast.walk(tree) if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef))]
    # Check executable top-level input flows too.
    top = [s for s in tree.body if not isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))]
    scopes.append((None, top))
    findings, safe_scopes = [], []

    for owner, body in scopes:
        params = (owner.args.posonlyargs + owner.args.args + owner.args.kwonlyargs) if owner else []
        values = {arg.arg: Fact(input=True) for arg in params}
        protected_paths = set()
        resolved_paths = set()
        sql_calls = set()
        safe_sql = set()

        def safe_text_template(prefix, value, suffix):
            tag = TEXT_TAG.fullmatch(prefix or "")
            return bool(tag and value.escaped and
                        (suffix or "").lower() == f"</{tag[1].lower()}>")

        def fact(node):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                return Fact(html=bool(TAG.search(node.value)), sql=bool(QUERY.search(node.value)),
                            literal=node.value)
            if isinstance(node, ast.Name):
                return values.get(node.id, Fact())
            if isinstance(node, ast.Subscript):
                if dotted(node.value) in {"request.form", "request.args", "request.values", "sys.argv"}:
                    return Fact(input=True)
                return Fact()
            if isinstance(node, ast.JoinedStr):
                pieces = [fact(n.value if isinstance(n, ast.FormattedValue) else n) for n in node.values]
                combined = combine(pieces)
                if len(pieces) == 3 and safe_text_template(pieces[0].literal, pieces[1], pieces[2].literal):
                    return combined._replace(safe_html=True)
                return combined
            if isinstance(node, (ast.Tuple, ast.List)):
                return combine([fact(n) for n in node.elts])
            if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod, ast.Div)):
                left, right = fact(node.left), fact(node.right)
                if isinstance(node.op, ast.Div):
                    return Fact(input=right.input or (left.path and left.input), path=True)
                if isinstance(node.op, ast.Mod) and left.literal and left.literal.count("%s") == 1:
                    start, end = left.literal.split("%s", 1)
                    if safe_text_template(start, right, end):
                        return Fact(html=True, safe_html=True)
                return combine([left, right])
            if isinstance(node, ast.Call):
                name = dotted(node.func)
                base, _, tail = name.partition(".")
                origin = imports.get(base, "")
                qualified = origin + "." + tail if tail else origin
                if base not in values and qualified in {"html.escape", "markupsafe.escape"}:
                    return Fact(escaped=True)
                if name == "input" or name in {"request.form.get", "request.args.get", "request.values.get"}:
                    return Fact(input=True)
                if not isinstance(node.func, ast.Attribute):
                    if origin == "pathlib.Path" and node.args:
                        return fact(node.args[0])
                    return Fact()
                receiver = fact(node.func.value)
                args = [fact(n) for n in node.args] + [fact(k.value) for k in node.keywords]
                if name in {"os.path.join", "posixpath.join"}:
                    return Fact(input=any(arg.input for arg in args[1:]), path=True)
                if node.func.attr == "joinpath":
                    return Fact(input=(receiver.path and receiver.input) or any(arg.input for arg in args), path=True)
                if node.func.attr in {"resolve", "absolute", "strip", "lstrip", "rstrip"}:
                    return receiver
                if node.func.attr in {"format", "join"} and receiver.literal is not None:
                    if (node.func.attr == "format" and len(args) == 1 and receiver.literal.count("{}") == 1):
                        start, end = receiver.literal.split("{}", 1)
                        if safe_text_template(start, args[0], end):
                            return Fact(html=True, safe_html=True)
                    return combine([receiver, *args])
            return Fact()

        def guarded_path(statement):
            if not isinstance(statement, ast.If) or statement.orelse:
                return None
            if not statement.body or not isinstance(statement.body[-1], (ast.Raise, ast.Return)):
                return None
            test = statement.test
            if (isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not)
                    and isinstance(test.operand, ast.Call)
                    and isinstance(test.operand.func, ast.Attribute)
                    and test.operand.func.attr == "is_relative_to" and len(test.operand.args) == 1):
                return dotted(test.operand.func.value), dotted(test.operand.args[0])
            if (isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.ops[0], ast.NotIn)
                    and isinstance(test.comparators[0], ast.Attribute) and test.comparators[0].attr == "parents"):
                return dotted(test.comparators[0].value), dotted(test.left)
            return None

        for statement in body:
            guard = guarded_path(statement)
            if guard and all(name in resolved_paths for name in guard):
                protected_paths.add(guard[0])
                continue
            if not isinstance(statement, (ast.Assign, ast.AnnAssign, ast.Return, ast.Expr, ast.Import, ast.ImportFrom)):
                # Branches and loops require path-sensitive review. Leave them to the model.
                break
            for node in ast.walk(statement):
                if not isinstance(node, ast.Call):
                    continue
                op = dotted(node.func)
                if (isinstance(node.func, ast.Attribute) and node.func.attr in LOG_METHODS
                        and dotted(node.func.value) in {"log", "logger", "logging"}
                        and any(raw_secret(arg) for arg in node.args)):
                    findings.append(finding("CWE-532", node.lineno, lines[node.lineno-1]))
                if isinstance(node.func, ast.Attribute) and node.func.attr in SQL_METHODS:
                    sql_calls.add(node.lineno)
                    query = fact(node.args[0]) if node.args else Fact()
                    if query.sql and query.input:
                        findings.append(finding("CWE-89", node.lineno, lines[node.lineno-1]))
                    elif (node.func.attr in {"execute", "executemany"} and query.sql
                          and query.literal and len(node.args) == 2
                          and isinstance(node.args[1], (ast.Tuple, ast.List, ast.Dict, ast.Name))
                          and re.search(r"\?|%s|(?<!:):[A-Za-z_]\w*", query.literal)):
                        safe_sql.add(node.lineno)
                if isinstance(node.func, ast.Attribute) and node.func.attr in {"read_text", "read_bytes", "open"}:
                    path = node.func.value
                elif op == "open" and node.args:
                    path = node.args[0]
                else:
                    continue
                traced = fact(path)
                if traced.path and traced.input and dotted(path) not in protected_paths:
                    findings.append(finding("CWE-22", node.lineno, lines[node.lineno-1]))
            if isinstance(statement, ast.Return):
                value = fact(statement.value)
                if value.html and value.input:
                    findings.append(finding("CWE-79", statement.lineno, lines[statement.lineno-1]))
                elif owner and value.safe_html and not any(
                    isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                    and n.func.attr in {"write", "send", "render_template_string"}
                    for n in ast.walk(owner)
                ):
                    safe_scopes.append(("CWE-79", owner.lineno, owner.end_lineno))
                break
            if isinstance(statement, (ast.Assign, ast.AnnAssign)):
                targets = statement.targets if isinstance(statement, ast.Assign) else [statement.target]
                value = fact(statement.value)
                for target in targets:
                    if isinstance(target, ast.Name):
                        values[target.id] = value
                        protected_paths.discard(target.id)
                        resolved_paths.discard(target.id)
                        if (isinstance(statement.value, ast.Call)
                                and isinstance(statement.value.func, ast.Attribute)
                                and statement.value.func.attr == "resolve"):
                            resolved_paths.add(target.id)
                    else:
                        # An escaping write can mutate local state through an alias.
                        protected_paths.clear()
        if owner and safe_sql and safe_sql == sql_calls and all(
            not (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                 and n.func.attr in SQL_METHODS and n.lineno not in safe_sql)
            for n in ast.walk(owner)
        ):
            safe_scopes.append(("CWE-89", owner.lineno, owner.end_lineno))
    return findings, safe_scopes


HTML_JS = re.compile(r"\.innerHTML\s*=\s*([^;\n]+)|\.insertAdjacentHTML\(\s*['\"][^'\"]+['\"]\s*,\s*([^;\n]+)|\breturn\s+([^;\n]+)")
HTML_JAVA = re.compile(r"\.(?:write|print|printf|println)\(([^;\n]+)|\breturn\s+([^;\n]+)")
PATH_JS = re.compile(r"\b(?:readFile|readFileSync)\(\s*(?:path\.)?(?:join|resolve)\(\s*(?:['\"][^'\"]+['\"]|\w+)\s*,\s*(\w+)\s*\)")
PATH_JAVA = re.compile(r"\bFiles\.(?:readString|readAllBytes|newInputStream)\(\s*\w+\.resolve\(\s*(\w+)\s*\)(?:\.normalize\(\))?\s*\)")
ASSIGN = re.compile(r"(?<![\w.])(\w+)\s*=(?!=|>)\s*([^;\n]+)")
LOG = re.compile(r"\b(?:log|logger)\.(?:info|warn|warning|debug|error|log)\(([^;\n]+)")


def brace_scope_facts(language, code):
    if language not in {"JavaScript", "TypeScript", "Java"}:
        return []
    bare = SYNTAX.sub(lambda m: re.sub(r"[^\n]", " ", m[0]), code)
    clean = SYNTAX.sub(lambda m: re.sub(r"[^\n]", " ", m[0]) if m["comment"] else m[0], code)
    headers = list(HEADER.finditer(bare))
    lines = code.splitlines()
    output = []
    js = language != "Java"

    def local_inputs(start):
        owner = next((h for h in reversed(headers) if h.end() <= start), None)
        if owner is None:
            return set()
        body = bare[owner.end():start]
        if body.count("{") <= body.count("}") or re.search(r"\b(?:if|switch|for|while)\s*\(", body):
            return set()
        # Keep parameter names, not their declared Java types.
        args = {name[-1] for p in owner["params"].split(",")
                if (name := re.findall(r"\b[A-Za-z_$][\w$]*\b", p.split(":")[0]))}
        for change in ASSIGN.finditer(clean[owner.end():start]):
            var, expr = change.groups()
            base = expr.strip().split(".", 1)[0]
            if (re.fullmatch(r"process\.argv\[\d+\]", expr.strip()) or
                    (base in args and re.fullmatch(r"\w+(?:\.\w+)*\.value|\w+\.elements\.namedItem\(.*\)", expr.strip()))
                    or expr.strip() in args):
                args.add(var)
            else:
                args.discard(var)
        return args

    for m in (PATH_JS if js else PATH_JAVA).finditer(clean):
        if bare[m.start():m.start()+1].strip() and m[1] in local_inputs(m.start()):
            line = code.count("\n",0,m.start())+1
            output.append(finding("CWE-22",line,lines[line-1]))
    for m in (HTML_JS if js else HTML_JAVA).finditer(clean):
        group = m.lastindex
        expr=m[group]
        if not bare[m.start():m.start()+1].strip() or not TAG.search(expr) and (not js or group == 3):
            continue
        if re.search(r"\b(?:escapeHtml4|escapeHtml|sanitize|createTextNode)\s*\(", expr):
            continue
        expr_bare=bare[m.start(group):m.end(group)]
        calls = re.findall(r"\b(?:\w+\.)*\w+\s*(?=\()", expr_bare)
        if any(call.strip() != "String.format" for call in calls):
            continue
        external=set(re.findall(r"\b\w+\b",expr_bare)) & local_inputs(m.start())
        if external:
            line=code.count("\n",0,m.start())+1
            output.append(finding("CWE-79",line,lines[line-1]))
    for m in LOG.finditer(bare):
        expr = m[1]
        if re.search(r"\b\w+\s*\(", expr):
            continue
        external = set(re.findall(r"\b\w+\b", expr)) & local_inputs(m.start())
        context = clean[m.start():m.end()]
        if (any(SECRET.fullmatch(name) for name in external)
                or "token" in external and re.search(r"\b(?:session|login|auth)\b", context, re.I)):
            line=code.count("\n",0,m.start())+1
            output.append(finding("CWE-532",line,lines[line-1]))
    if not js and re.search(r"\bimport\s+javax\.sql\.DataSource\s*;",bare):
        password=re.search(r'\bString\s+(\w*[Pp]assword\w*)\s*=\s*"[^"\n]+"\s*;',clean)
        if password and bare[password.start():password.start()+1].strip():
            call=re.search(r"\.getConnection\(\s*\w+\s*,\s*"+re.escape(password[1])+r"\s*\)",bare[password.end():])
            if call:
                between=bare[password.end():password.end()+call.start()]
                if not re.search(r"[{}]|\b"+re.escape(password[1])+r"\s*=",between):
                    line=code.count("\n",0,password.end()+call.start())+1
                    output.append(finding("CWE-798",line,lines[line-1]))
    return output


def source_evidence(language, code):
    if language == "Python":
        return python_facts(code)
    return brace_scope_facts(language, code), []
