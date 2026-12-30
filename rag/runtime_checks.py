"""Source-only checks for arithmetic, resource lifetime, and explicit TLS settings."""
import ast
import re

from direct_checks import HEADER, SYNTAX

GUIDANCE = {
    "CWE-369": ("Dogrudan parametre bolme veya kalan isleminde kullaniliyor ve bu akista sifir denetimi gorunmuyor.",
                "Bolme oncesinde sifir degerini islemin sozlesmesine uygun bicimde ele alin."),
    "CWE-772": ("Acilan dosya kaynaginin bu akista acikca kapatildigi gorunmuyor.",
                "Kaynagi kapsam yoneticisi, try-with-resources veya finally ile kapatin."),
    "CWE-295": ("TLS sertifika dogrulamasi bu yapilandirmada acikca devre disi birakiliyor.",
                "Varsayilan sertifika dogrulamasini veya guvenilir kok yapilandirmasini kullanin."),
    "CWE-297": ("Ana makine dogrulayicisi her adi kosulsuz kabul ediyor.",
                "Varsayilan ana makine dogrulamasini etkin tutun."),
    "CWE-798": ("Kimlik bilgisi olarak kullanilan deger kaynakta sabit metin olarak saklaniyor.",
                "Kimlik bilgisini guvenli calisma ortami yapilandirmasindan yukleyin."),
}

def result(cwe, line, lines):
    reason, fix = GUIDANCE[cwe]
    return dict(cwe=cwe,line=line,evidence=lines[line-1].strip(),
                reason=reason,fix=fix,kaynak="statik")


def python_runtime(code):
    try:
        tree=ast.parse(code)
    except SyntaxError:
        return []
    lines=code.splitlines()
    output=[]
    imports={alias.asname or alias.name for node in tree.body if isinstance(node,ast.Import)
             for alias in node.names if alias.name=="ssl"}
    persistent={target.id for node in tree.body if isinstance(node,ast.Assign) and isinstance(node.value,ast.List)
                for target in node.targets if isinstance(target,ast.Name)}
    for owner in (n for n in ast.walk(tree) if isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef))):
        params={arg.arg for arg in owner.args.posonlyargs+owner.args.args+owner.args.kwonlyargs}
        numeric={arg.arg for arg in owner.args.posonlyargs+owner.args.args+owner.args.kwonlyargs
                 if isinstance(arg.annotation,ast.Name) and arg.annotation.id in {"int","float","complex"}}
        rebound=set()
        handles={}
        tls=set()
        all_calls=[n for n in ast.walk(owner) if isinstance(n,ast.Call)]
        closed={n.func.value.id for n in all_calls if isinstance(n.func,ast.Attribute)
                and n.func.attr in {"close","__exit__"} and isinstance(n.func.value,ast.Name)}
        for stmt in owner.body:
            if not isinstance(stmt,(ast.Assign,ast.AnnAssign,ast.Return,ast.Expr,ast.Import,ast.ImportFrom)):
                # No claims about bypassing guards hidden in branches.
                break
            value=getattr(stmt,"value",None)
            if isinstance(value,ast.BinOp) and isinstance(value.op,(ast.Div,ast.FloorDiv,ast.Mod)):
                string_format = (isinstance(value.op,ast.Mod) and isinstance(value.left,ast.Constant)
                                 and isinstance(value.left.value,str))
                if not string_format and isinstance(value.right,ast.Name) and value.right.id in params-rebound:
                    numeric_left = (isinstance(value.left,ast.Constant)
                                    and type(value.left.value) in {int,float,complex})
                    numeric_expression = (isinstance(value.left,ast.BinOp)
                                          and any(isinstance(n,ast.Constant) and type(n.value) in {int,float,complex}
                                                  for n in ast.walk(value.left)))
                    if (numeric_left or value.right.id in numeric or
                            isinstance(value.op,ast.FloorDiv) or isinstance(value.op,ast.Div) and numeric_expression):
                        output.append(result("CWE-369",value.lineno,lines))
            if isinstance(value,ast.Dict):
                for key,item in zip(value.keys,value.values):
                    if (isinstance(key,ast.Constant) and str(key.value).lower()=="authorization"
                            and isinstance(item,ast.Constant) and isinstance(item.value,str)
                            and re.fullmatch(r"Bearer [A-Za-z0-9._~-]{6,}",item.value,re.I)):
                        output.append(result("CWE-798",item.lineno,lines))
            if isinstance(value,ast.Call) and isinstance(value.func,ast.Attribute):
                if (value.func.attr=="append" and isinstance(value.func.value,ast.Name)
                        and value.func.value.id in persistent and len(value.args)==1
                        and isinstance(value.args[0],ast.Name)):
                    name=value.args[0].id
                    if name in handles and name not in closed:
                        output.append(result("CWE-772",handles[name],lines))
            if isinstance(stmt,(ast.Assign,ast.AnnAssign)):
                targets=stmt.targets if isinstance(stmt,ast.Assign) else [stmt.target]
                for target in targets:
                    if isinstance(target,ast.Name):
                        rebound.add(target.id)
                        tls.discard(target.id)
                        handles.pop(target.id,None)
                        if (isinstance(value,ast.Call) and isinstance(value.func,ast.Name)
                                and value.func.id=="open" and "open" not in params):
                            handles[target.id]=stmt.lineno
                        if (isinstance(value,ast.Call) and isinstance(value.func,ast.Attribute)
                                and isinstance(value.func.value,ast.Name) and value.func.value.id in imports
                                and value.func.attr in {"create_default_context","SSLContext"}):
                            tls.add(target.id)
                    if (isinstance(target,ast.Attribute) and target.attr=="verify_mode"
                            and isinstance(target.value,ast.Name) and target.value.id in tls
                            and isinstance(value,ast.Attribute) and value.attr=="CERT_NONE"
                            and isinstance(value.value,ast.Name) and value.value.id in imports):
                        output.append(result("CWE-295",stmt.lineno,lines))
    return output


def blank(piece):
    return re.sub(r"[^\n]"," ",piece)


def method_regions(bare):
    for head in HEADER.finditer(bare):
        brace=bare.find("{",head.end())
        if brace<0 or ";" in bare[head.end():brace]:
            continue
        depth=1
        for m in re.finditer(r"[{}]",bare[brace+1:]):
            depth += 1 if m[0]=="{" else -1
            if depth==0:
                yield head,brace+1,brace+1+m.start()
                break


JAVA_OPEN=re.compile(r"\b(?:var|BufferedReader|BufferedWriter)\s+(\w+)\s*=\s*Files\.(?:newBufferedReader|newBufferedWriter)\(")
JS_OPEN=re.compile(r"\b(?:const|let|var)\s+(\w+)\s*=\s*await\s+open\(")
JAVA_MATH=re.compile(r"\breturn\s+\w+\s*[/%]\s*(\w+)\s*;")
JS_MATH=re.compile(r"\breturn\s+BigInt\(\w+\)\s*[/%]\s*BigInt\((\w+)\)\s*;")
JS_CREDENTIAL=re.compile(r"\breturn\s*\{[^}]*\b(?:password|apiKey)\s*:\s*(['\"])[^'\"\r\n]+\1")
JAVA_TRUST=re.compile(r"\bvoid\s+checkServerTrusted\(\s*X509Certificate\[\]\s+\w+\s*,\s*String\s+\w+\s*\)\s*\{\s*\}")
JAVA_HOST=re.compile(r"\.setHostnameVerifier\(\s*\(\s*\w+\s*,\s*\w+\s*\)\s*->\s*true\s*\)\s*;")


def brace_runtime(language, code):
    if language not in {"Java","JavaScript","TypeScript"}:
        return []
    java=language=="Java"
    lines=code.splitlines()
    bare=SYNTAX.sub(lambda m:blank(m[0]),code)
    clean=SYNTAX.sub(lambda m:blank(m[0]) if m["comment"] else m[0],code)
    output=[]
    def add(cwe,idx):
        output.append(result(cwe,code.count("\n",0,idx)+1,lines))
    for head,start,end in method_regions(bare):
        body=bare[start:end]
        if re.search(r"\b(?:if|try|catch|finally|for|while|switch)\s*(?:\(|\{)",body):
            continue
        for m in (JAVA_MATH if java else JS_MATH).finditer(body):
            name=re.escape(m[1])
            param=(rf"\b(?:int|long|short|byte)\s+{name}\b" if java else rf"\b{name}\b")
            if re.search(param,head["params"]) and not re.search(rf"\b{name}\s*=(?!=)",body[:m.start()]):
                add("CWE-369",start+m.start())
        api_import = (re.search(r"\bimport\s+java\.nio\.file\.(?:Files|\*)\s*;",bare)
                      if java else re.search(r"""(?:from\s+|require\s*\(\s*)['"](?:node:)?fs/promises['"]""",clean))
        if not api_import:
            continue
        for m in (JAVA_OPEN if java else JS_OPEN).finditer(body):
            name=re.escape(m[1])
            tail=body[m.end():]
            used=re.search(rf"\b{name}\.(?:readLine|read|write|readFile|writeFile)\s*\(",tail)
            other_use=re.search(rf"\breturn\s+{name}\b(?!\s*\.)|\b{name}\s*=(?!=)|\b{name}\.close\s*\(|=\s*{name}\s*;",tail)
            # Passing the whole handle to another function may deliberately transfer ownership.
            transfers=re.search(rf"(?:\(|,)\s*{name}\s*(?=,|\))",tail)
            if used and not other_use and not transfers:
                add("CWE-772",start+m.start())
    if java:
        if re.search(r"\bimplements\s+X509TrustManager\b",bare):
            for match in JAVA_TRUST.finditer(bare):
                add("CWE-295",match.start())
        if re.search(r"\b(?:import\s+javax\.net\.ssl\.HttpsURLConnection|javax\.net\.ssl\.HttpsURLConnection)",bare):
            for match in JAVA_HOST.finditer(bare):
                add("CWE-297",match.start())
    else:
        for match in JS_CREDENTIAL.finditer(clean):
            if bare[match.start():match.start()+1].strip():
                add("CWE-798",match.start())
    return output


def runtime_findings(language, code):
    if language=="Python":
        return python_runtime(code)
    return brace_runtime(language,code)
