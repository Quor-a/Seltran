#!/usr/bin/env python3
"""Seltran S0 sync baseline: drift reconciliation (ukernel side, read-only).

Compares the ukernel mainline tree against the copy embedded in Seltran
(app/src/main/cpp/ukernel) by content hash, classifies every file, checks
that files #included by the mainline single TU are present in the copy
(sync blockers), and reconciles the JNI export surface three ways
(exports.map vs ukernel_jni.c definitions vs the Seltran copy).

Read-only: never writes into the Seltran tree, never builds/runs its code.
Emits a JSON manifest (the S0 sync checklist) and a human summary.
GPL-3.0-or-later.
"""
import argparse, hashlib, json, os, re, sys

SYNC_DIRS = ["src", "jni", "policies", "examples",
             "tools", "rust", "android-app", "upstream", "LICENSES"]
# Top-level files the Seltran copy carries; mainline must account for each.
TOP_FILES = ["ARCH-ROUTING.json", "CMakeLists.txt", "DISTRO-GPU-CLOSURE.json",
             "LICENSE", "LICENSE-SCOPE.md", "LICENSES.md", "Makefile",
             "README.md", "THIRD-PARTY-NOTICES.md", "UKL-FREEZE-MANIFEST.json",
             "build_android.sh", "build_jni_arm64.sh",
             "fuel-microbench-phase10.json", "fuel-microbench-phase5.json",
             "fuel-microbench-phase9.json", "profiles.json"]
SKIP_SUFFIX = (".o", ".so", ".a", ".pyc")
SKIP_DIRS = {"build", "__pycache__", ".git", "target"}


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def scan(root):
    out = {}
    for d in SYNC_DIRS:
        base = os.path.join(root, d)
        if not os.path.isdir(base):
            continue
        for dirpath, dirnames, filenames in os.walk(base):
            dirnames[:] = [x for x in dirnames if x not in SKIP_DIRS]
            for fn in sorted(filenames):
                if fn.endswith(SKIP_SUFFIX):
                    continue
                p = os.path.join(dirpath, fn)
                rel = os.path.relpath(p, root)
                out[rel] = {"sha256": sha256(p), "size": os.path.getsize(p)}
    for fn in TOP_FILES:
        p = os.path.join(root, fn)
        if os.path.isfile(p):
            out[fn] = {"sha256": sha256(p), "size": os.path.getsize(p)}
    return out


def classify(a, b):
    """same/differ/only_a/only_b rel-path lists for two scan dicts."""
    same, differ, only_a, only_b = [], [], [], []
    for rel in sorted(set(a) | set(b)):
        if rel not in b:
            only_a.append(rel)
        elif rel not in a:
            only_b.append(rel)
        elif a[rel]["sha256"] == b[rel]["sha256"]:
            same.append(rel)
        else:
            differ.append(rel)
    return same, differ, only_a, only_b


def jni_exports(root):
    """(exports.map globals, ukernel_jni.c definitions) as sets."""
    mapped, defined = set(), set()
    em = os.path.join(root, "jni", "exports.map")
    if os.path.isfile(em):
        text = open(em, encoding="utf-8", errors="replace").read()
        mapped = set(re.findall(r"(Java_[A-Za-z0-9_]+)\s*;", text))
    jc = os.path.join(root, "jni", "ukernel_jni.c")
    if os.path.isfile(jc):
        text = open(jc, encoding="utf-8", errors="replace").read()
        defined = set(re.findall(r"\b(Java_org_ukernel_[A-Za-z0-9_]+)\s*\(", text))
    return mapped, defined


def tu_includes(root):
    """Local #include "uk_*" of the mainline single TU src/ukernel.c."""
    p = os.path.join(root, "src", "ukernel.c")
    if not os.path.isfile(p):
        return set()
    text = open(p, encoding="utf-8", errors="replace").read()
    return set(re.findall(r'#include\s+"(uk_[A-Za-z0-9_]+\.(?:inc|h))"', text))


def elf_info(path):
    """Read-only ELF header facts (never executes the file)."""
    with open(path, "rb") as f:
        head = f.read(64)
    if len(head) < 20 or head[:4] != b"\x7fELF":
        return {"elf": False}
    ei_class, ei_data = head[4], head[5]
    endian = "<" if ei_data == 1 else ">"
    import struct
    e_type, e_machine = struct.unpack_from(endian + "HH", head, 16)
    return {"elf": True, "class": {1: 32, 2: 64}.get(ei_class, ei_class),
            "endian": "le" if ei_data == 1 else "be",
            "e_type": {1: "REL", 2: "EXEC", 3: "DYN", 4: "CORE"}.get(
                e_type, e_type),
            "e_machine": {40: "ARM", 62: "x86-64", 183: "AArch64"}.get(
                e_machine, e_machine)}


def scan_prebuilt(jnilibs_root):
    """Register prebuilt .so artifacts by hash; read-only, never run.

    The expected hash is unknowable until the S0 rebuild, so presence/
    identity is registered and only a missing libukernel.so is drift.
    """
    out = {}
    for dirpath, dirnames, filenames in os.walk(jnilibs_root):
        dirnames.sort()
        for fn in sorted(filenames):
            if not fn.endswith(".so"):
                continue
            p = os.path.join(dirpath, fn)
            rel = os.path.relpath(p, jnilibs_root)
            out[rel] = {"sha256": sha256(p), "size": os.path.getsize(p),
                        **elf_info(p)}
    return out


def _mask(text):
    """Blank comments/string/char literals, preserving offsets/newlines."""
    out, i, n = list(text), 0, len(text)
    while i < n:
        two = text[i:i + 2]
        if two == "//":
            j = text.find("\n", i)
            j = n if j < 0 else j
        elif two == "/*":
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
        elif text.startswith('"""', i):
            j = text.find('"""', i + 3)
            j = n if j < 0 else j + 3
        elif text[i] in "\"'":
            q, j = text[i], i + 1
            while j < n and text[j] != q and text[j] != "\n":
                j += 2 if text[j] == "\\" else 1
            j = min(n, j + 1)
        else:
            i += 1
            continue
        for k in range(i, j):
            if out[k] != "\n":
                out[k] = " "
        i = j
    return "".join(out)


def _balanced(text, start):
    """(inner, end_index) for the paren group opening at start."""
    depth = 0
    for i in range(start, len(text)):
        if text[i] == "(":
            depth += 1
        elif text[i] == ")":
            depth -= 1
            if depth == 0:
                return text[start + 1:i], i
    return text[start + 1:], len(text) - 1


def _angle_balanced(text, start):
    """(inner, end_index) for the <...> group opening at start."""
    depth = 0
    for i in range(start, len(text)):
        if text[i] == "<":
            depth += 1
        elif text[i] == ">" and text[i - 1] != "-":
            depth -= 1
            if depth == 0:
                return text[start + 1:i], i
    return text[start + 1:], len(text) - 1


def _type_spans(masked, kotlin=False):
    """[(body_start, body_end, name, kind, tparams, barrier)].

    Companion objects carry kind "companion" (name None when
    unnamed, rendering Outer$Companion in the chain, phase11;
    @JvmStatic natives drop the segment at the decl site).
    Body-less decls get no span. tparams maps class-level type
    parameter names to their bound text (None unbounded), from
    the <...> after the name plus a Kotlin where-clause (phase13);
    natives inside erase the parameter to its bound. barrier marks
    a type that does not inherit enclosing type parameters
    (phase14): Java static nested class and interface/enum/record
    (a class inside a Java interface/enum is implicitly static),
    Kotlin non-inner nested class and object/companion/enum
    class; Java non-static inner class (incl. inside a record)
    and Kotlin inner class inherit. Java local classes render
    with the javac counter (Outer$1L, second same-named local
    Outer$2L; a member of a local stays plain) and anonymous
    classes as Outer$1 (counter per enclosing type and simple
    name, phase15); both inherit enclosing tparams in instance
    context. A Java static context (static method/initializer/
    field) is a nameless "static" pseudo-span with barrier
    "static": enclosing tparams are blocked there (referencing
    them is a compile error, not the same-package class), while
    a local type declaring its own same-named parameter shadows
    the blocked outer one. Local interface/enum/record are
    implicitly static and block likewise. A Java enum constant
    with a class body is an "enumconst" span named by the counter
    it shares with anonymous classes directly in the enum, in
    source order (bodied constant E$1, anonymous class in a later
    constant's argument E$2, that constant's body E$3); constants
    without a body take no number (phase16).
    """
    decls = []
    for m in re.finditer(r"\bcompanion\s+object(?:\s+(\w+))?", masked):
        decls.append((m.start(), m.end(), m.group(1), "companion",
                      "object", ""))
    comp = [(s, e) for s, e, _, _, _, _ in decls]
    for m in re.finditer(
            r"\b(?P<mods>(?:(?:public|private|protected|static|final"
            r"|abstract|open|inner|internal|sealed|data|value"
            r"|annotation|expect|actual|fun)\s+)*)"
            r"(?P<kw>enum\s+class|class|object|interface|record|enum)"
            r"\s+(?P<name>\w+)", masked):
        if any(s <= m.start() < e for s, e in comp):
            continue
        decls.append((m.start(), m.end(), m.group("name"), "type",
                      re.sub(r"\s+", " ", m.group("kw")),
                      m.group("mods")))
    if not kotlin:
        # Anonymous classes: new Type(args) { ... } (phase15).
        for m in re.finditer(
                r"\bnew\s+(?:@[\w.]+\s+)?[\w.]+"
                r"(?:\s*<[^;{}()]*>)?\s*\(", masked):
            _, pend = _balanced(masked, m.end() - 1)
            j = pend + 1
            while j < len(masked) and masked[j].isspace():
                j += 1
            if j < len(masked) and masked[j] == "{":
                decls.append((m.start(), j, "", "anonymous",
                              "anonymous", ""))
        # Static contexts: static method/initializer/field spans
        # (phase15). Static nested types are barrier spans above.
        for m in re.finditer(r"\bstatic\b", masked):
            if re.match(r"\s*(?:import\b|class\b|interface\b"
                        r"|enum\b|record\b|@\s*interface\b)",
                        masked[m.end():]):
                continue
            i, pdepth, seen_eq, end = m.end(), 0, False, None
            while i < len(masked):
                c = masked[i]
                if c == "(":
                    pdepth += 1
                elif c == ")":
                    pdepth -= 1
                elif pdepth == 0 and c == "=" and \
                        masked[i + 1:i + 2] not in ("=", "<", ">") \
                        and masked[i - 1] not in "=<>!":
                    seen_eq = True
                elif pdepth == 0 and c == "{":
                    if not seen_eq:
                        depth = 0
                        for k in range(i, len(masked)):
                            if masked[k] == "{":
                                depth += 1
                            elif masked[k] == "}":
                                depth -= 1
                                if depth == 0:
                                    end = k
                                    break
                        end = len(masked) if end is None else end
                    else:
                        depth = 0
                        end = len(masked)
                        for k in range(i, len(masked)):
                            if masked[k] in "({[":
                                depth += 1
                            elif masked[k] in ")}]":
                                depth -= 1
                            elif masked[k] == ";" and depth == 0:
                                end = k
                                break
                    break
                elif pdepth == 0 and c in ";}":
                    end = i
                    break
                i += 1
            if end is not None:
                decls.append((m.start(), end, None, "static",
                              "static", ""))
        # Enum constant bodies (phase16): A(args) { ... } in the
        # constants list (up to the first member-level ';') is a
        # subclass span. The decl starts at the body brace so the
        # shared anonymous counter follows source order (an
        # anonymous class in the constant's argument numbers
        # before the constant body itself).
        def _const_body(a, b):
            j = a
            while True:
                while j < b and masked[j].isspace():
                    j += 1
                if j < b and masked[j] == "@":
                    am = re.match(r"@[\w.]+", masked[j:b])
                    j += am.end() if am else 1
                    while j < b and masked[j].isspace():
                        j += 1
                    if j < b and masked[j] == "(":
                        _, j = _balanced(masked, j)
                        j += 1
                    continue
                break
            nm = re.match(r"[A-Za-z_$][\w$]*", masked[j:b])
            if not nm or nm.group(0) in (
                    "static", "class", "interface", "enum",
                    "record", "public", "private", "protected",
                    "final", "abstract", "void", "native",
                    "synchronized", "transient", "volatile"):
                return
            j += nm.end()
            while j < b and masked[j].isspace():
                j += 1
            if j < b and masked[j] == "(":
                _, j = _balanced(masked, j)
                j += 1
                while j < b and masked[j].isspace():
                    j += 1
            if j < b and masked[j] == "{":
                decls.append((j, j, "", "enumconst",
                              "enumconst", ""))
        for _ds, d_end, _n, d_kind, d_kw, _m in list(decls):
            if d_kind != "type" or d_kw != "enum":
                continue
            body, depth = None, 0
            for i in range(d_end, len(masked)):
                c = masked[i]
                if c in "([":
                    depth += 1
                elif c in ")]":
                    depth -= 1
                elif depth == 0 and c == "{":
                    body = i
                    break
                elif depth == 0 and c == ";":
                    break
            if body is None:
                continue
            seg, i, depth = body + 1, body + 1, 0
            while i < len(masked):
                c = masked[i]
                if c in "([{":
                    depth += 1
                elif c in ")]}":
                    if depth == 0:
                        break
                    depth -= 1
                elif depth == 0 and c == ",":
                    _const_body(seg, i)
                    seg = i + 1
                elif depth == 0 and c == ";":
                    _const_body(seg, i)
                    seg = None
                    break
                i += 1
            if seg is not None:
                _const_body(seg, i)
    decls.sort(key=lambda d: d[0])
    # Brace depth before each position, for local-type detection.
    brace_depth = [0] * (len(masked) + 1)
    for i, c in enumerate(masked):
        brace_depth[i + 1] = brace_depth[i] + \
            (1 if c == "{" else -1 if c == "}" else 0)
    local_counters = {}
    spans = []
    span_kws = []
    for decl_start, decl_end, name, kind, kw, mods in decls:
        if kind == "static":
            spans.append((decl_start, decl_end, None, "static",
                          {}, "static"))
            span_kws.append(kw)
            continue
        depth, body = 0, None
        i = decl_end
        while i < min(len(masked), decl_end + 4000):
            c = masked[i]
            if c in "([":
                depth += 1
            elif c in ")]":
                depth -= 1
            elif depth == 0 and c == "{":
                body = i
                break
            elif depth == 0 and (c == ";" or re.match(
                    r"(?:class|object|interface|fun|enum|value|data"
                    r"|sealed|companion|typealias)\b", masked[i:])
                    or re.match(
                        r"\n[ \t]*(?:@|class\b|object\b|interface\b"
                        r"|enum\b|value\b|data\b|sealed\b|abstract\b"
                        r"|open\b|final\b|internal\b|public\b"
                        r"|private\b|protected\b|external\b|fun\b"
                        r"|val\b|var\b|typealias\b|companion\b)",
                        masked[i:])):
                # Body-less decl: do not steal the next decl's body
                # (nested attribution would shift one level).
                break
            i += 1
        if body is None:
            continue
        tparams = {}
        j = decl_end
        while j < body and masked[j].isspace():
            j += 1
        if j < body and masked[j] == "<":
            inner, j = _angle_balanced(masked, j)
            tparams = _parse_tparams(inner)
            j += 1
        wm = re.search(r"\bwhere\b", masked[j:body])
        if wm:
            for name2, bound in _parse_tparams(
                    masked[j + wm.end():body]).items():
                if bound:
                    tparams[name2] = bound
        depth, end = 0, len(masked)
        for i in range(body, len(masked)):
            if masked[i] == "{":
                depth += 1
            elif masked[i] == "}":
                depth -= 1
                if depth == 0:
                    end = i
                    break
        parent_kw, parent_body = None, None
        for (s, e, _n, _k, _tp, _b), pkw in zip(spans, span_kws):
            if _k != "static" and s < decl_start < e:
                parent_kw, parent_body = pkw, s
        # Local/anonymous naming (phase15): a type declared deeper
        # than the enclosing type's member level is local; javac
        # numbers it per enclosing type and simple name.
        if not kotlin and parent_body is not None and \
                (kind in ("anonymous", "enumconst")
                 or brace_depth[decl_start]
                 > brace_depth[parent_body] + 1):
            key = (parent_body, name)
            local_counters[key] = local_counters.get(key, 0) + 1
            name = str(local_counters[key]) + name
            if kind == "type":
                kind = "local"
        modset = set(mods.split())
        if kind == "local" and kw in ("interface", "record",
                                      "enum"):
            barrier = "static"
        elif kind == "companion" or kw in (
                "object", "interface", "record", "enum",
                "enum class", "enumconst"):
            barrier = True
        elif kotlin:
            barrier = "inner" not in modset
        else:
            barrier = "static" in modset or parent_kw in (
                "interface", "enum", "enum class")
        spans.append((body, end, name, kind, tparams, barrier))
        span_kws.append(kw)
    return spans


_KT_PRIM = {"Boolean": "Z", "Byte": "B", "UByte": "B", "Char": "C",
            "UChar": "C", "Short": "S", "UShort": "S", "Int": "I",
            "UInt": "I", "Long": "J", "ULong": "J", "Float": "F",
            "Double": "D"}
_KT_BOXED = {"Boolean": "java/lang/Boolean", "Byte": "java/lang/Byte",
             "Char": "java/lang/Character", "Short": "java/lang/Short",
             "Int": "java/lang/Integer", "Long": "java/lang/Long",
             "Float": "java/lang/Float", "Double": "java/lang/Double"}
_KT_KNOWN = {"String": "java/lang/String",
             "CharSequence": "java/lang/CharSequence",
             "Any": "java/lang/Object", "Number": "java/lang/Number",
             "Throwable": "java/lang/Throwable",
             "Exception": "java/lang/Exception",
             "List": "java/util/List", "MutableList": "java/util/List",
             "Collection": "java/util/Collection",
             "MutableCollection": "java/util/Collection",
             "Set": "java/util/Set", "MutableSet": "java/util/Set",
             "Map": "java/util/Map", "MutableMap": "java/util/Map",
             "Iterable": "java/lang/Iterable",
             "Comparable": "java/lang/Comparable",
             "Cloneable": "java/lang/Cloneable", "Pair": "kotlin/Pair",
             "Triple": "kotlin/Triple", "Unit": "kotlin/Unit",
             "ByteArray": "[B", "ShortArray": "[S", "IntArray": "[I",
             "LongArray": "[J", "FloatArray": "[F", "DoubleArray": "[D",
             "BooleanArray": "[Z", "CharArray": "[C",
             "UByteArray": "[B", "UShortArray": "[S", "UIntArray": "[I",
             "ULongArray": "[J"}
_JAVA_PRIM = {"boolean": "Z", "byte": "B", "char": "C", "short": "S",
              "int": "I", "long": "J", "float": "F", "double": "D",
              "void": "V"}
_JAVA_LANG = {"String", "Object", "Number", "Throwable", "Exception",
              "RuntimeException", "Class", "Enum", "CharSequence",
              "Iterable", "Comparable", "Boolean", "Byte", "Character",
              "Short", "Integer", "Long", "Float", "Double", "Void"}


def _qualified_desc(name, pkg, imports):
    """L...; descriptor for a (possibly qualified/nested) type name."""
    if "." not in name:
        if name in imports:
            name = imports[name]
        elif name in _JAVA_LANG:
            name = "java.lang." + name
        elif pkg:
            name = pkg + "." + name
    parts = name.split(".")
    # Uppercase segments after the first uppercase one are nested types.
    out, nested = [], False
    for seg in parts:
        if seg[:1].isupper():
            out.append(("$" if nested else "/") + seg)
            nested = True
        else:
            out.append("/" + seg)
    return "L" + "".join(out).lstrip("/") + ";"


def _strip_annotations(text):
    """Remove annotations incl. Kotlin use-site targets
    (@param:NonNull, @field:[A B]) and balanced argument lists
    (phase13); a use-site target left behind became the type."""
    out, i, n = [], 0, len(text)
    while i < n:
        if text[i] != "@":
            out.append(text[i])
            i += 1
            continue
        j = i + 1
        m = re.match(r"[\w.]+", text[j:])
        if not m:
            out.append(text[i])
            i += 1
            continue
        j += m.end()
        if j < n and text[j] == ":":
            # Use-site target: @param:Name or @param:[A B].
            j += 1
            while j < n and text[j].isspace():
                j += 1
            if j < n and text[j] == "[":
                depth = 0
                while j < n:
                    if text[j] == "[":
                        depth += 1
                    elif text[j] == "]":
                        depth -= 1
                        if depth == 0:
                            j += 1
                            break
                    j += 1
                i = j
                continue
            m = re.match(r"[\w.]+", text[j:])
            if m:
                j += m.end()
        while j < n and text[j].isspace():
            j += 1
        if j < n and text[j] == "(":
            _, j = _balanced(text, j)
            j += 1
        i = j
    return "".join(out)


def _descriptor(t, kotlin, pkg, imports, is_return=False,
                aliases=None, vclasses=None, _depth=0, tparams=None,
                _nullable=False):
    """JNI type descriptor for a Kotlin/Java type text (erasure)."""
    t = _strip_annotations(t)
    nullable = _nullable or t.strip().endswith("?")
    t = t.strip().rstrip("?").strip()
    if kotlin and "->" in t:
        # Function type, optionally suspend (extra Continuation
        # parameter in the JVM form -> Function{arity+1}) and/or
        # parenthesized as an extension receiver.
        core = t
        while core.startswith("(") and core.endswith(")"):
            depth, wraps = 0, True
            for i, c in enumerate(core):
                if c == "(":
                    depth += 1
                elif c == ")":
                    depth -= 1
                    if depth == 0 and i < len(core) - 1:
                        wraps = False
                        break
            if not wraps:
                break
            core = core[1:-1].strip()
        susp = core.startswith("suspend ")
        if susp:
            core = core[len("suspend "):].strip()
        head = core.split("->")[0].strip()
        arity = 0
        if head.startswith("(") and head.endswith(")"):
            inner = head[1:-1].strip()
            arity = 0 if not inner else len(_split_top(inner))
        return f"Lkotlin/jvm/functions/Function{arity + susp};"
    arrays = 0
    while t.endswith("[]"):
        arrays += 1
        t = t[:-2].strip()
    if t.endswith("..."):
        arrays += 1
        t = t[:-3].strip()
    base = re.split(r"[<(\s]", t)[0].rstrip("?")
    if kotlin and _depth < 8 and aliases and base in aliases:
        params, rhs = aliases[base]
        args = _split_top(t[t.find("<") + 1:t.rfind(">")]) \
            if "<" in t else []
        for prm, arg in zip(params, args):
            rhs = re.sub(r"\b" + re.escape(prm) + r"\b", arg, rhs)
        return "[" * arrays + _descriptor(
            rhs, kotlin, pkg, imports, is_return, aliases, vclasses,
            _depth + 1, tparams, nullable and not arrays)
    if kotlin and _depth < 8 and vclasses and base in vclasses:
        # Value class erases to its underlying type in the descriptor
        # (nullable form boxes to the wrapper class); the JVM method
        # name is hash-mangled (registered separately).
        underlying, qual = vclasses[base] \
            if isinstance(vclasses[base], tuple) \
            else (vclasses[base], None)
        if nullable and not arrays and qual:
            return _qualified_desc(qual, "", {})
        return "[" * arrays + _descriptor(
            underlying, kotlin, pkg, imports, is_return, aliases,
            vclasses, _depth + 1, tparams)
    if tparams and base in tparams and _depth < 8:
        bound = tparams[base]
        desc = _descriptor(bound, kotlin, pkg, imports,
                           aliases=aliases, vclasses=vclasses,
                           _depth=_depth + 1, tparams=tparams) \
            if bound else "Ljava/lang/Object;"
        return "[" * arrays + desc
    if kotlin:
        if base == "Unit":
            desc = "V" if is_return else "Lkotlin/Unit;"
        elif base in _KT_PRIM:
            desc = _KT_PRIM[base]
        elif base == "Array":
            inner = t[t.find("<") + 1:t.rfind(">")].strip() \
                if "<" in t else "Any"
            vc = _vc_of(inner, aliases or {}, vclasses or {})
            if inner in _KT_BOXED:
                elem = "L" + _KT_BOXED[inner] + ";"
            elif vc:
                # Array elements box value classes to the wrapper.
                qual = vclasses[vc][1] \
                    if isinstance(vclasses[vc], tuple) else None
                elem = _qualified_desc(qual, "", {}) if qual else \
                    _descriptor(inner, kotlin, pkg, imports,
                                aliases=aliases, vclasses=vclasses,
                                _depth=_depth + 1, tparams=tparams)
            else:
                elem = _descriptor(inner, kotlin, pkg, imports,
                                   aliases=aliases, vclasses=vclasses,
                                   _depth=_depth + 1, tparams=tparams)
            desc = "[" + elem
        elif base in _KT_KNOWN:
            v = _KT_KNOWN[base]
            desc = v if v.startswith("[") else "L" + v + ";"
        else:
            desc = _qualified_desc(base, pkg, imports)
    else:
        if base in _JAVA_PRIM:
            desc = _JAVA_PRIM[base]
        else:
            desc = _qualified_desc(base, pkg, imports)
    return "[" * arrays + desc


def _split_top(s):
    parts, depth, cur = [], 0, ""
    for c in s:
        if c in "<([{":
            depth += 1
        elif c in ">)]}":
            depth -= 1
        if c == "," and depth == 0:
            parts.append(cur)
            cur = ""
        else:
            cur += c
    if cur.strip():
        parts.append(cur)
    return [p.strip() for p in parts if p.strip()]


def _param_types(params, kotlin):
    types = []
    for p in _split_top(params):
        p = _strip_annotations(p).strip()
        if kotlin:
            p = re.sub(r"\b(?:vararg|val|var|noinline|crossinline)\b",
                       "", p).strip()
            t = p.split(":", 1)[1] if ":" in p else p
            t = re.split(r"(?<![<>=!+\-*/])=(?![=>])", t)[0].strip()
            types.append(t)
        else:
            p = re.sub(r"\bfinal\b", "", p).strip()
            toks = p.rsplit(None, 1)
            t = toks[0] if len(toks) == 2 else p
            if len(toks) == 2 and toks[1].endswith("[]"):
                t += "[]"
            types.append(t)
    return types


def _param_varargs(params, kotlin):
    if not kotlin:
        return [False] * len(_split_top(params))
    return [bool(re.search(r"\bvararg\b",
                            _strip_annotations(p)))
            for p in _split_top(params)]


def _param_descs(params, kotlin, pkg, imports, aliases=None,
                 vclasses=None, tparams=None):
    descs = []
    for p in _split_top(params):
        p = _strip_annotations(p).strip()
        if kotlin:
            vararg = bool(re.search(r"\bvararg\b", p))
            p = re.sub(r"\b(?:vararg|val|var|noinline|crossinline)\b",
                       "", p).strip()
            t = p.split(":", 1)[1] if ":" in p else p
            t = _split_top(t.replace("=", ",", 1))[0] if "=" in t else t
            # default value: cut at top-level '=' not part of '->'/'=='
            t = re.split(r"(?<![<>=!+\-*/])=(?![=>])", t)[0].strip()
            d = _descriptor(t, kotlin, pkg, imports,
                            aliases=aliases, vclasses=vclasses,
                            tparams=tparams)
            if vararg:
                # vararg value class is an array of wrapper objects
                # (boxed, no name mangling), not of the underlying
                # type; vararg of an array type nests one more level.
                cls = _vc_classify(t, aliases or {}, vclasses or {})
                if cls:
                    qual = vclasses[cls[0]][1] \
                        if isinstance(vclasses[cls[0]], tuple) else None
                    if qual:
                        d = "[" + _qualified_desc(qual, "", {})
                    else:
                        d = "[" + d
                else:
                    d = "[" + d
            descs.append(d)
        else:
            p = re.sub(r"\bfinal\b", "", p).strip()
            toks = p.rsplit(None, 1)
            t = toks[0] if len(toks) == 2 else p
            if len(toks) == 2 and toks[1].endswith("[]"):
                t += "[]"
            descs.append(_descriptor(t, kotlin, pkg, imports,
                                     aliases=aliases,
                                     vclasses=vclasses,
                                     tparams=tparams))
    return descs


def _chain_info(spans, pos):
    """[(name, kind)] enclosing pos, outermost first; an unnamed
    companion renders as "Companion" (its JVM nested class name)."""
    return [(name or "Companion", kind)
            for s, e, name, kind, _tp, _b in sorted(
                spans, key=lambda x: (x[0], x[1]))
            if s < pos < e and (name or kind == "companion")]


def _class_tparams_info(spans, pos):
    """(effective class type params, scope cut, static-blocked).

    Outer first so an inner declaration of the same name wins
    (phase13); a barrier type (phase14) resets the inherited
    params before its own are added, so its own params stay in
    scope for itself and its inner classes. cut is True when a
    barrier sits below the outermost enclosing type. A static
    context (phase15) blocks the params in scope there instead
    of resetting to a fresh type scope: referencing them is a
    compile error, and a later own declaration of the same name
    shadows the blocked outer one (dropped from blocked)."""
    out, cut, seen, blocked = {}, False, False, set()
    for s, e, _name, _kind, tp, barrier in sorted(
            spans, key=lambda x: (x[0], -x[1])):
        if s < pos < e:
            if barrier == "static":
                blocked |= set(out)
                out = {}
            elif barrier:
                if seen:
                    cut = True
                out, blocked = {}, set()
            seen = True
            out.update(tp)
    return out, cut, blocked - set(out)


def _class_tparams(spans, pos):
    return _class_tparams_info(spans, pos)[0]


def _chain_at(spans, pos):
    return [name for name, _ in _chain_info(spans, pos)]


def _effective(registry, chain):
    """Registry plus nested entries exposed unqualified inside owner."""
    eff = dict(registry)
    for i in range(len(chain)):
        prefix = ".".join(chain[:i + 1]) + "."
        for k, v in registry.items():
            if k.startswith(prefix) and "." not in k[len(prefix):]:
                eff[k[len(prefix):]] = v
    return eff


def _base_of(t):
    return re.split(r"[<(\s]", t.strip())[0].rstrip("?").rstrip("[]")


def _vc_of(t, aliases, vclasses, _depth=0):
    """Value-class key a type text denotes (through typealiases)."""
    if _depth > 8 or not t:
        return None
    base = _base_of(t)
    if base in vclasses:
        return base
    if base in aliases:
        params, rhs = aliases[base]
        args = _split_top(t[t.find("<") + 1:t.rfind(">")]) \
            if "<" in t else []
        for prm, arg in zip(params, args):
            rhs = re.sub(r"\b" + re.escape(prm) + r"\b", arg, rhs)
        return _vc_of(rhs, aliases, vclasses, _depth + 1)
    return None


def _vc_classify(t, aliases, vclasses, _depth=0):
    """(value-class key, boxed) for a type text, or None.

    Direct non-null value class erases to its underlying type and
    the JVM name is hash-mangled. Nullable value class and
    Array<value class> box to the wrapper class, a distinct JVM
    type, so no name mangling (phase9 caliber).
    """
    if _depth > 8 or not t:
        return None
    t = t.strip()
    if t.endswith("?"):
        vc = _vc_of(t[:-1], aliases, vclasses)
        return (vc, True) if vc else None
    if _base_of(t) == "Array" and "<" in t:
        inner = t[t.find("<") + 1:t.rfind(">")].strip()
        vc = _vc_of(inner, aliases, vclasses)
        return (vc, True) if vc else None
    base = _base_of(t)
    if base in aliases and base not in vclasses:
        params, rhs = aliases[base]
        args = _split_top(t[t.find("<") + 1:t.rfind(">")]) \
            if "<" in t else []
        for prm, arg in zip(params, args):
            rhs = re.sub(r"\b" + re.escape(prm) + r"\b", arg, rhs)
        return _vc_classify(rhs, aliases, vclasses, _depth + 1)
    vc = _vc_of(t, aliases, vclasses)
    return (vc, False) if vc else None


def _parse_tparams(inner):
    """Type parameter name -> bound text (None unbounded).

    Kotlin `T : Bound` (variance/reified stripped) and Java
    `T extends Bound & Other` (first bound is the erasure;
    `super` bounds erase to Object) (phase13)."""
    out = {}
    for part in _split_top(inner):
        part = _strip_annotations(part)
        part = re.sub(r"\b(?:reified|in|out)\b", "", part).strip()
        if ":" in part:
            name, bound = part.split(":", 1)
            out[name.strip()] = bound.strip() or None
        elif re.search(r"\bextends\b", part):
            name, bound = re.split(r"\bextends\b", part, maxsplit=1)
            out[name.strip()] = bound.split("&")[0].strip() or None
        elif re.search(r"\bsuper\b", part):
            out[re.split(r"\bsuper\b", part)[0].strip()] = None
        elif part:
            out[part.split()[0]] = None
    return out


def _default_params(params):
    names = []
    for p in _split_top(params):
        p = _strip_annotations(p).strip()
        if ":" not in p:
            continue
        name, rest = p.split(":", 1)
        if re.search(r"(?<![<>=!+\-*/])=(?![=>])", rest):
            names.append(re.sub(r"\b(?:vararg|val|var)\b", "",
                                name).strip())
    return names


def scan_host(java_root):
    """Register the Kotlin/Java host surface referencing ukernel.

    Read-only text scan: counts, per-file hash of ukernel-referencing
    sources, loadLibrary("ukernel") and external/native declarations
    with JNI symbols (overload long names, nested $ types, @JvmName,
    typealias expansion incl. nested aliases, @file:JvmName facade,
    suspend signature, value-class param/return/receiver and internal
    name-mangling registration, extension receiver and generic
    erasure, $default synthetic registration, cross-package
    alias/value-class without import as unresolved, @JvmOverloads
    synthetic signatures, boxed nullable/Array value class without
    mangling, function-type receiver, backtick names, star imports incl. nested-class star,
    vararg value-class boxing, @JvmOverloads non-trailing stop,
    star-import ambiguity, companion-object JNI type/@JvmStatic,
    Java semicolon/on-demand/static imports and ambiguity,
    generic method/class type-parameter bound erasure both
    languages, nested tparam scope barriers (Java static/
    interface/enum/record, Kotlin non-inner/object/companion),
    Java local/anonymous class counter naming and static-context
    tparam blocking, Java enum constant body subclass naming,
    spaced/annotated Java returns, Kotlin use-site
    annotation targets).
    Registration only; host code is Seltran-side, not sync drift,
    except a java tree with zero ukernel references (integration lost).
    """
    kt = java = 0
    refs, loaders, natives, detail = {}, [], [], []
    # Pre-pass: typealiases and value classes are visible package-wide
    # (nested ones inside their owner / qualified / via import), so
    # collect them before deriving signatures. Declared type names
    # distinguish a same-package class from an unimported alias.
    aliases_by_pkg, vclasses_by_pkg, declared_by_pkg = {}, {}, {}
    declared_paths_by_pkg = {}
    for dirpath, dirnames, filenames in os.walk(java_root):
        dirnames.sort()
        for fn in sorted(filenames):
            if not fn.endswith((".kt", ".java")):
                continue
            text = open(os.path.join(dirpath, fn), encoding="utf-8",
                        errors="replace").read()
            masked = _mask(text)
            pkg_m = re.search(r"^\s*package\s+([\w.]+)", masked, re.M)
            pkg = pkg_m.group(1) if pkg_m else ""
            spans = _type_spans(masked, fn.endswith(".kt"))
            for _, _, name, _kind, _tp, _b in spans:
                if name:
                    declared_by_pkg.setdefault(pkg, set()).add(name)
            for dm in re.finditer(
                    r"\b(?:(?:enum|value|data|sealed|annotation)\s+)?"
                    r"(?:class|object|interface|record|enum)\s+(\w+)",
                    masked):
                declared_by_pkg.setdefault(pkg, set()).add(dm.group(1))
                chain = _chain_at(spans, dm.start())
                declared_paths_by_pkg.setdefault(pkg, set()).add(
                    ".".join(chain + [dm.group(1)]))
            if not fn.endswith(".kt"):
                continue
            for am in re.finditer(
                    r"^\s*(?:public\s+|internal\s+|private\s+"
                    r"|protected\s+)?typealias\s+(\w+)"
                    r"(?:\s*<([^>]*)>)?\s*=\s*(.+?)\s*$",
                    masked, re.M):
                chain = _chain_at(spans, am.start())
                key = ".".join(chain + [am.group(1)])
                params = [re.split(r"[\s:]", x.strip())[-1]
                          for x in _split_top(am.group(2) or "")]
                aliases_by_pkg.setdefault(pkg, {})[key] = \
                    (params, am.group(3).strip())
            for vm in re.finditer(
                    r"\bvalue\s+class\s+(\w+)\s*\(\s*(?:val|var)"
                    r"\s+\w+\s*:\s*([^)]+)\)", masked):
                chain = _chain_at(spans, vm.start())
                key = ".".join(chain + [vm.group(1)])
                qual = (pkg + "." + key) if pkg else key
                vclasses_by_pkg.setdefault(pkg, {})[key] = \
                    (vm.group(2).strip(), qual)
    other_simple = {}
    for reg in (aliases_by_pkg, vclasses_by_pkg):
        for p, entries in reg.items():
            for key in entries:
                other_simple.setdefault(key.rsplit(".", 1)[-1],
                                        set()).add(p)
    for dirpath, dirnames, filenames in os.walk(java_root):
        dirnames.sort()
        for fn in sorted(filenames):
            if fn.endswith(".kt"):
                kt += 1
            elif fn.endswith(".java"):
                java += 1
            else:
                continue
            p = os.path.join(dirpath, fn)
            rel = os.path.relpath(p, java_root)
            text = open(p, encoding="utf-8", errors="replace").read()
            if "ukernel" in text.lower():
                refs[rel] = {"sha256": sha256(p),
                             "size": os.path.getsize(p)}
            if re.search(r'loadLibrary\(\s*"ukernel"', text):
                loaders.append(rel)
            masked = _mask(text)
            pkg_m = re.search(r"^\s*package\s+([\w.]+)", masked, re.M)
            pkg = pkg_m.group(1) if pkg_m else ""
            imports, star_pkgs = {}, []
            # Java imports end in ';' and may be static (phase12):
            # a static single import registers only when it names
            # a declared nested type, not a method/field member.
            for im in re.finditer(
                    r"^\s*import\s+(static\s+)?"
                    r"([\w]+(?:\.[\w]+)*)"
                    r"(\.\*)?(?:\s+as\s+(\w+))?\s*;?(?=\s|$)",
                    masked, re.M):
                if im.group(3):
                    star_pkgs.append(im.group(2))
                elif im.group(1):
                    qual = im.group(2)
                    parts = qual.split(".")
                    if any(".".join(parts[i:])
                           in declared_paths_by_pkg.get(
                               ".".join(parts[:i]), set())
                           for i in range(len(parts) - 1, 0, -1)):
                        imports[parts[-1]] = qual
                else:
                    imports[im.group(4)
                            or im.group(2).rsplit(".", 1)[-1]] = \
                        im.group(2)
            # Star imports expose the other package's top-level
            # aliases/value classes/classes by simple name; own
            # package and explicit imports win. Two star imports
            # exposing the same simple name for different qualified
            # types is ambiguity (phase11): the first candidate
            # still feeds the descriptor, but a decl using the name
            # registers it and derives no symbol.
            explicit_imports = dict(imports)
            star_candidates = {}

            def add_star(name, qual):
                if name in explicit_imports or name in \
                        declared_by_pkg.get(pkg, set()):
                    return
                star_candidates.setdefault(name, set()).add(qual)
                if name not in imports:
                    imports[name] = qual

            for sp in star_pkgs:
                for reg_by_pkg in (aliases_by_pkg, vclasses_by_pkg):
                    for key in reg_by_pkg.get(sp, {}):
                        if "." not in key:
                            add_star(key, sp + "." + key)
                # Top-level declarations only: a nested name is
                # not exposed by a package star import.
                for path in declared_paths_by_pkg.get(sp, set()):
                    if "." not in path:
                        add_star(path, sp + "." + path)
                # Class star import (import other.lib.Outer.*)
                # exposes one level of nested types by simple name;
                # deeper nesting stays unresolved. Own package and
                # explicit imports win.
                parts = sp.split(".")
                for i in range(len(parts) - 1, 0, -1):
                    ipkg = ".".join(parts[:i])
                    prefix = ".".join(parts[i:]) + "."
                    for reg_by_pkg in (aliases_by_pkg,
                                       vclasses_by_pkg):
                        for key in reg_by_pkg.get(ipkg, {}):
                            if key.startswith(prefix) and \
                                    "." not in key[len(prefix):]:
                                add_star(key[len(prefix):],
                                         ipkg + "." + key)
                    for path in declared_paths_by_pkg.get(ipkg, set()):
                        if path.startswith(prefix) and \
                                "." not in path[len(prefix):]:
                            add_star(path[len(prefix):],
                                     ipkg + "." + path)
            ambiguous_star = {k: sorted(v)
                              for k, v in star_candidates.items()
                              if len(v) > 1}
            kotlin = fn.endswith(".kt")
            spans = _type_spans(masked, kotlin)
            aliases, vclasses = {}, {}
            for reg, by_pkg in ((aliases, aliases_by_pkg),
                                (vclasses, vclasses_by_pkg)):
                reg.update(by_pkg.get(pkg, {}))
                for p2, entries in by_pkg.items():
                    for key, val in entries.items():
                        reg[(p2 + "." + key) if p2 else key] = val
                for simple, qual in imports.items():
                    parts = qual.split(".")
                    for i in range(len(parts) - 1, 0, -1):
                        ipkg = ".".join(parts[:i])
                        key = ".".join(parts[i:])
                        if key in by_pkg.get(ipkg, {}):
                            reg[simple] = by_pkg[ipkg][key]
                            break
            fj = re.search(r'@file:JvmName\(\s*"(\w+)"\s*\)', text) \
                if kotlin else None
            facade_jvm = fj.group(1) if fj else None
            decls = []
            if kotlin:
                for m in re.finditer(
                        r"\b(?:(?P<susp>suspend)\s+)?external\s+"
                        r"(?:(?P<susp2>suspend)\s+)?fun\s+", masked):
                    i = m.end()
                    tparams = {}
                    if i < len(masked) and masked[i] == "<":
                        depth, j = 0, i
                        while j < len(masked):
                            if masked[j] == "<":
                                depth += 1
                            elif masked[j] == ">":
                                depth -= 1
                                if depth == 0:
                                    break
                            j += 1
                        tparams = _parse_tparams(masked[i + 1:j])
                        i = j + 1
                        while i < len(masked) and masked[i].isspace():
                            i += 1
                    depth, pdepth, paren, in_bt = 0, 0, None, False
                    for j in range(i, min(len(masked), i + 500)):
                        c = masked[j]
                        if c == "`":
                            in_bt = not in_bt
                        elif in_bt:
                            pass
                        elif c == "<":
                            depth += 1
                        elif c == ">" and masked[j - 1] != "-":
                            depth -= 1
                        elif c == "(":
                            if depth == 0 and pdepth == 0 and \
                                    masked[i:j].strip() and \
                                    (masked[j - 1].isalnum()
                                     or masked[j - 1] in "_`>"):
                                paren = j
                                break
                            pdepth += 1
                        elif c == ")":
                            pdepth -= 1
                        elif c in "\n{" and depth == 0 and pdepth == 0:
                            break
                    if paren is None:
                        continue
                    head = masked[i:paren].strip()
                    depth, pdepth, dot, in_bt = 0, 0, None, False
                    for j, c in enumerate(head):
                        if c == "`":
                            in_bt = not in_bt
                        elif in_bt:
                            pass
                        elif c == "<":
                            depth += 1
                        elif c == ">" and head[j - 1] != "-":
                            depth -= 1
                        elif c == "(":
                            pdepth += 1
                        elif c == ")":
                            pdepth -= 1
                        elif c == "." and depth == 0 and pdepth == 0:
                            dot = j
                    if dot is not None:
                        recv, method = head[:dot].strip(), \
                            head[dot + 1:].strip()
                    else:
                        recv, method = None, head
                    backtick = len(method) >= 2 \
                        and method.startswith("`") \
                        and method.endswith("`")
                    if backtick:
                        method = method[1:-1]
                        if not method or "\n" in method:
                            continue
                    elif not re.fullmatch(r"[\w-]+", method):
                        continue
                    decls.append({
                        "start": m.start(), "paren": paren,
                        "method": method, "recv": recv,
                        "tparams": tparams, "ret": None,
                        "backtick": backtick,
                        "suspend": bool(m.group("susp")
                                        or m.group("susp2"))})
            else:
                # Java native scanner (phase13): the old regex
                # missed generic methods (<U extends X>), spaced
                # generic/array returns (List< String >, byte []),
                # annotated returns and synchronized-first order.
                for m in re.finditer(r"\bnative\b", masked):
                    i = m.end()
                    tparams = {}
                    while True:
                        while i < len(masked) and masked[i].isspace():
                            i += 1
                        sm = re.match(r"synchronized\b", masked[i:])
                        if sm:
                            i += sm.end()
                            continue
                        break
                    if i < len(masked) and masked[i] == "<":
                        inner, i = _angle_balanced(masked, i)
                        tparams = _parse_tparams(inner)
                        i += 1
                    paren, j = None, i
                    while j < min(len(masked), i + 500):
                        c = masked[j]
                        if c == "@":
                            am = re.match(r"@[\w.]+", masked[j:])
                            j += am.end() if am else 1
                            while j < len(masked) and \
                                    masked[j].isspace():
                                j += 1
                            if j < len(masked) and masked[j] == "(":
                                _, j = _balanced(masked, j)
                            j += 1
                            continue
                        if c == "(":
                            paren = j
                            break
                        if c in ";{}=":
                            break
                        j += 1
                    if paren is None:
                        continue
                    head = _strip_annotations(masked[i:paren])
                    head = re.sub(r"\bsynchronized\b", " ", head)
                    idents = list(re.finditer(r"[A-Za-z_$][\w$]*",
                                              head))
                    if len(idents) < 2:
                        continue
                    method = idents[-1].group(0)
                    ret = head[:idents[-1].start()].strip()
                    if not ret or method in ("class", "interface",
                                             "enum", "record",
                                             "native", "synchronized"):
                        continue
                    decls.append({
                        "start": m.start(), "paren": paren,
                        "method": method, "recv": None,
                        "tparams": tparams, "ret": ret,
                        "backtick": False, "suspend": False})
            for decl in sorted(decls, key=lambda d: d["start"]):
                method = decl["method"]
                natives.append(rel + ":" + method)
                params, pend = _balanced(masked, decl["paren"])
                if kotlin:
                    rm = re.match(r"\s*:\s*([^\n{=]+)", masked[pend + 1:])
                    ret = rm.group(1).strip() if rm else "Unit"
                else:
                    ret = decl["ret"]
                chain = _chain_at(spans, decl["start"])
                info = _chain_info(spans, decl["start"])
                companion = bool(info
                                 and info[-1][1] == "companion")
                top_level = not chain and kotlin
                if top_level:
                    stem = os.path.splitext(fn)[0]
                    chain = [facade_jvm
                             or stem[:1].upper() + stem[1:] + "Kt"]
                jvm_name, internal, jvm_overloads = None, False, False
                jvm_static = False
                if kotlin:
                    seg = text[max(0, decl["start"] - 400):
                               decl["start"]]
                    jm = list(re.finditer(
                        r'@JvmName\(\s*"(\w+)"\s*\)', seg))
                    if jm and re.fullmatch(
                            r"(?:\s|@\w+(?:\s*\([^)]*\))?"
                            r"|\b(?:public|private|internal|protected"
                            r"|open|final|abstract|suspend|override)\b)*",
                            seg[jm[-1].end():]):
                        jvm_name = jm[-1].group(1)
                    jom = list(re.finditer(r"@JvmOverloads\b", seg))
                    if jom and re.fullmatch(
                            r"(?:\s|@\w+(?:\s*\([^)]*\))?"
                            r"|\b(?:public|private|internal|protected"
                            r"|open|final|abstract|suspend|override)"
                            r"\b)*",
                            seg[jom[-1].end():]):
                        jvm_overloads = True
                    im = list(re.finditer(r"\binternal\b", seg))
                    if im and re.fullmatch(
                            r"(?:\s|@\w+(?:\s*\([^)]*\))?"
                            r"|\b(?:public|private|protected|open|final"
                            r"|abstract|suspend|override)\b)*",
                            seg[im[-1].end():]):
                        internal = True
                    jsm = list(re.finditer(r"@JvmStatic\b", seg))
                    if jsm and re.fullmatch(
                            r"(?:\s|@\w+(?:\s*\([^)]*\))?"
                            r"|\b(?:public|private|internal|protected"
                            r"|open|final|abstract|suspend|override)"
                            r"\b)*",
                            seg[jsm[-1].end():]):
                        jvm_static = True
                # Companion natives live on Outer$Companion (or the
                # named companion class); @JvmStatic also generates
                # the static form on the outer class, which is the
                # native's JNI type. Registry exposure keeps the
                # full chain either way.
                type_chain = chain[:-1] if companion and jvm_static \
                    and len(chain) > 1 else chain
                fqn = ".".join(x for x in
                               (pkg, "$".join(type_chain)) if x)
                eff_aliases = _effective(aliases, chain) \
                    if not top_level else aliases
                eff_vclasses = _effective(vclasses, chain) \
                    if not top_level else vclasses
                class_tparams, tparam_barrier, tparam_blocked = \
                    _class_tparams_info(spans, decl["start"])
                # Method type params shadow class ones (phase13).
                tparams = {**class_tparams, **decl["tparams"]}
                pdescs = []
                if decl["recv"]:
                    pdescs.append(_descriptor(
                        decl["recv"], kotlin, pkg, imports,
                        aliases=eff_aliases, vclasses=eff_vclasses,
                        tparams=tparams))
                pdescs += _param_descs(params, kotlin, pkg, imports,
                                       eff_aliases, eff_vclasses,
                                       tparams)
                suspend = decl["suspend"]
                if suspend:
                    # JVM form: Continuation param appended, return
                    # erased to Object.
                    pdescs = pdescs + ["Lkotlin/coroutines/"
                                       "Continuation;"]
                    sig = "(" + "".join(pdescs) + ")Ljava/lang/Object;"
                else:
                    sig = "(" + "".join(pdescs) + ")" + _descriptor(
                        ret, kotlin, pkg, imports, is_return=True,
                        aliases=eff_aliases, vclasses=eff_vclasses,
                        tparams=tparams)
                type_texts = ([decl["recv"]] if decl["recv"] else []) \
                    + _param_types(params, kotlin) + [ret]
                vc_params, vc_boxed_params = [], []
                vc_vararg_params = []
                if kotlin and eff_vclasses:
                    varargs = ([False] if decl["recv"] else []) \
                        + _param_varargs(params, kotlin)
                    for t, is_vararg in zip(type_texts[:-1], varargs):
                        cls = _vc_classify(t, eff_aliases,
                                           eff_vclasses)
                        if cls:
                            if is_vararg:
                                vc_vararg_params.append(cls[0])
                            (vc_boxed_params
                             if cls[1] or is_vararg
                             else vc_params).append(cls[0])
                vc_ret_cls = _vc_classify(ret, eff_aliases,
                                          eff_vclasses) \
                    if kotlin and eff_vclasses else None
                vc_return = vc_ret_cls[0] if vc_ret_cls else None
                vc_return_boxed = bool(vc_ret_cls and vc_ret_cls[1])
                unresolved = []
                if kotlin:
                    resolved = (set(eff_aliases) | set(eff_vclasses)
                                | set(tparams) | set(imports)
                                | set(_KT_PRIM) | set(_KT_KNOWN)
                                | _JAVA_LANG | {"Unit", "Array"}
                                | declared_by_pkg.get(pkg, set()))
                    for t in type_texts:
                        if _base_of(t) in eff_aliases \
                                or _base_of(t) in eff_vclasses:
                            continue
                        for tok in re.findall(r"[A-Z]\w*", t or ""):
                            if tok in other_simple \
                                    and tok not in resolved \
                                    and pkg not in other_simple[tok] \
                                    and tok not in unresolved:
                                unresolved.append(tok)
                ambiguous = {}
                if ambiguous_star:
                    for t in type_texts:
                        for tm in re.finditer(r"[A-Z]\w*", t or ""):
                            tok = tm.group(0)
                            if tok in ambiguous_star \
                                    and tok not in tparams \
                                    and (tm.start() == 0
                                         or t[tm.start() - 1] != "."):
                                ambiguous[tok] = \
                                    ambiguous_star[tok]
                defaults = _default_params(params) if kotlin else []
                overload_sigs = []
                overload_stopped_at = None
                overload_uncovered = []
                if jvm_overloads and kotlin:
                    # Overloads strip trailing defaults right to
                    # left and stop at the first required param;
                    # defaults before it get no synthetic overload.
                    parts0 = _split_top(params)
                    has_def = [bool(re.search(
                        r"(?<![<>=!+\-*/])=(?![=>])",
                        part.split(":", 1)[-1])) for part in parts0]
                    trailing0 = 0
                    for hd in reversed(has_def):
                        if hd:
                            trailing0 += 1
                        else:
                            break
                    if trailing0 < len(parts0):
                        stop = len(parts0) - trailing0 - 1
                        overload_stopped_at = re.sub(
                            r"\b(?:vararg|val|var)\b", "",
                            parts0[stop].split(":", 1)[0]).strip()
                        overload_uncovered = [
                            re.sub(r"\b(?:vararg|val|var)\b", "",
                                   parts0[k].split(":", 1)[0]).strip()
                            for k in range(stop) if has_def[k]]
                if jvm_overloads and defaults:
                    # Synthetic overloads drop trailing default
                    # params one by one; Kotlin-side stubs calling
                    # the native full form, no JNI export needed.
                    parts = _split_top(params)
                    trailing = 0
                    for part in reversed(parts):
                        if re.search(r"(?<![<>=!+\-*/])=(?![=>])",
                                     part.split(":", 1)[-1]):
                            trailing += 1
                        else:
                            break
                    recv_n = 1 if decl["recv"] else 0
                    base_descs = pdescs[:len(pdescs)
                                        - (1 if suspend else 0)]
                    ret_desc = sig[sig.rfind(")") + 1:]
                    for k in range(1, trailing + 1):
                        keep = base_descs[:len(base_descs) - k]
                        if suspend:
                            keep = keep + ["Lkotlin/coroutines/"
                                           "Continuation;"]
                        overload_sigs.append(
                            "(" + "".join(keep) + ")" + ret_desc)
                # Static-context blocked tparams actually named in
                # the signature (phase15): illegal Java, no symbol
                # is derived rather than erasing to bound/same-pkg.
                tparam_static_used = sorted(
                    name for name in tparam_blocked
                    if name not in decl["tparams"] and any(
                        re.search(r"(?<![\w.])" + re.escape(name)
                                  + r"(?![\w])", t or "")
                        for t in type_texts))
                detail.append({
                    "file": rel, "method": method, "type": fqn,
                    "type_kind": info[-1][1] if info else "top-level",
                    "tparam_static_blocked": sorted(tparam_blocked),
                    "tparam_static_used": tparam_static_used,
                    "jvm_name": jvm_name, "suspend": suspend,
                    "facade_jvm_name": facade_jvm if top_level
                    else None,
                    "extension_receiver": decl["recv"],
                    "generic": bool(tparams),
                    "type_params": sorted(tparams),
                    "class_type_params": sorted(class_tparams),
                    "tparam_scope_barrier": tparam_barrier,
                    "internal": internal,
                    "default_params": defaults,
                    # $default is a synthetic Kotlin stub calling the
                    # native full form; it needs no JNI export.
                    "default_synthetic_name":
                        (jvm_name or method) + "$default"
                        if defaults else None,
                    "value_class_params": vc_params,
                    "value_class_boxed_params": vc_boxed_params,
                    "value_class_return": vc_return,
                    "value_class_return_boxed": vc_return_boxed,
                    "jvm_overloads": jvm_overloads,
                    "jvm_overload_signatures": overload_sigs,
                    "jvm_overload_stopped_at": overload_stopped_at,
                    "jvm_overload_uncovered_defaults":
                        overload_uncovered,
                    "vararg_value_class_params": vc_vararg_params,
                    "backtick": decl.get("backtick", False),
                    "function_receiver": bool(
                        decl["recv"] and "->" in decl["recv"]),
                    "unresolved_types": unresolved,
                    "ambiguous_star_imports": ambiguous,
                    "companion": companion,
                    "jvm_static": jvm_static,
                    "language": "kotlin" if kotlin else "java",
                    # Public value-class / internal functions get a
                    # hash/module-mangled JVM name text cannot
                    # derive; @JvmName pins the name instead.
                    # Boxed (nullable/Array) value classes do not
                    # mangle; direct value class (incl. suspend
                    # return, conservative) and internal do.
                    "name_mangled_unknown": bool(
                        vc_params
                        or (vc_return and not vc_return_boxed)
                        or internal)
                    and not jvm_name,
                    "signature": sig,
                    "_params": "".join(pdescs)})
    # Overloaded natives (same type + effective name, distinct
    # signatures) must use the JNI long name; singles keep short.
    groups = {}
    for d in detail:
        key = (d["type"], d["jvm_name"] or d["method"])
        groups.setdefault(key, set()).add(d["signature"])
    for d in detail:
        eff = d["jvm_name"] or d["method"]
        d["overloaded"] = len(groups[(d["type"], eff)]) > 1
        params_desc = d.pop("_params")
        d["symbol"] = None if (d["name_mangled_unknown"]
                               or d["unresolved_types"]
                               or d["tparam_static_used"]
                               or d["ambiguous_star_imports"]) else \
            jni_symbol(d["type"], eff,
                       params_desc if d["overloaded"] else None)
    return {"root": os.path.abspath(java_root),
            "counts": {"kt": kt, "java": java, "ukernel_refs": len(refs),
                       "loaders": len(loaders), "natives": len(natives)},
            "ukernel_refs": refs, "loaders": sorted(loaders),
            "natives": sorted(natives),
            "natives_detail": sorted(detail,
                                     key=lambda d: (d["file"],
                                                    d["method"],
                                                    d["signature"])),
            "no_ukernel_ref": not refs}

def _jni_escape(s):
    out = []
    for c in s:
        if c == "_":
            out.append("_1")
        elif c == ";":
            out.append("_2")
        elif c == "[":
            out.append("_3")
        elif c == "/":
            out.append("_")
        elif c.isalnum():
            out.append(c)
        else:
            out.append("_0%04x" % ord(c))
    return "".join(out)


def jni_symbol(fqn, method, param_desc=None):
    """JNI name for a declared native; param_desc -> overload long name."""
    parts = [_jni_escape(x) for x in fqn.split(".") if x]
    parts.append(_jni_escape(method))
    sym = "Java_" + "_".join(parts)
    if param_desc is not None:
        sym += "__" + _jni_escape(param_desc)
    return sym


def scan_assets_runtime(assets_root, main_root):
    """assets/ukernel runtime assets vs mainline examples/+policies/.

    Curated subset: mainline files absent from assets and asset-only
    files (userspace/) are registered, not drift; a stale differing
    copy is drift (the app would ship old examples/policies).
    """
    def walk(root, subdirs=None):
        out = {}
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [x for x in dirnames if x not in SKIP_DIRS]
            for fn in sorted(filenames):
                p = os.path.join(dirpath, fn)
                rel = os.path.relpath(p, root)
                if subdirs and rel.split(os.sep)[0] not in subdirs:
                    continue
                out[rel] = {"sha256": sha256(p),
                            "size": os.path.getsize(p)}
        return out
    a = walk(assets_root)
    main = walk(main_root, ("examples", "policies"))
    same, differ, only_main, only_assets = classify(main, a)
    return {"root": os.path.abspath(assets_root),
            "counts": {"files": len(a), "same": len(same),
                       "differ": len(differ),
                       "missing_in_assets": len(only_main),
                       "extra_in_assets": len(only_assets)},
            "differ": differ, "missing_in_assets": only_main,
            "extra_in_assets": only_assets}


def scan_register(root):
    """Hash/size registration of a generated-asset dir (seltranshell)."""
    files = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for fn in sorted(filenames):
            p = os.path.join(dirpath, fn)
            files[os.path.relpath(p, root)] = {
                "sha256": sha256(p), "size": os.path.getsize(p)}
    return {"root": os.path.abspath(root),
            "counts": {"files": len(files),
                       "bytes": sum(v["size"] for v in files.values())},
            "files": files}


def scan_secpatch(sec_root):
    """Register assets/secpatch and verify its checksums.sha256.

    Read-only: every listed entry is re-hashed; mismatch/missing is
    integrity drift. Unlisted files are registered, not drift.
    """
    files, total = 0, 0
    for dirpath, dirnames, filenames in os.walk(sec_root):
        dirnames.sort()
        for fn in filenames:
            files += 1
            total += os.path.getsize(os.path.join(dirpath, fn))
    listed = ok = 0
    mismatch, missing = [], []
    csum = os.path.join(sec_root, "checksums.sha256")
    if os.path.isfile(csum):
        for line in open(csum, encoding="utf-8", errors="replace"):
            parts = line.split()
            if len(parts) != 2 or not re.fullmatch(r"[0-9a-f]{64}",
                                                   parts[0]):
                continue
            listed += 1
            rel = parts[1].lstrip("*")
            cand = [os.path.join(sec_root, rel),
                    os.path.join(sec_root, "patches", rel)]
            hit = next((c for c in cand if os.path.isfile(c)), None)
            if hit is None:
                missing.append(rel)
            elif sha256(hit) == parts[0]:
                ok += 1
            else:
                mismatch.append(rel)
    return {"root": os.path.abspath(sec_root),
            "counts": {"files": files, "bytes": total, "listed": listed,
                       "ok": ok, "mismatch": len(mismatch),
                       "missing": len(missing)},
            "mismatch": sorted(mismatch), "missing": sorted(missing)}


def reconcile(main_root, sel_root, assets_root=None, jnilibs_root=None,
              java_root=None, secpatch_root=None,
              assets_ukernel_root=None, seltranshell_root=None):
    main, sel = scan(main_root), scan(sel_root)
    same, differ, missing, extra = classify(main, sel)
    # Third copy: assets/ukernel-src should mirror the cpp copy; files
    # only in assets (e.g. forge/) are registered, not drift, mirroring
    # extra_in_seltran. Differ / cpp-only (missing in assets) is drift.
    assets = None
    if assets_root and os.path.isdir(assets_root):
        a_scan = scan(assets_root)
        # scan() only covers SYNC_DIRS/TOP_FILES; assets-only top dirs
        # (forge/) need a full walk to be registered at all.
        for dirpath, dirnames, filenames in os.walk(assets_root):
            dirnames[:] = [x for x in dirnames if x not in SKIP_DIRS]
            for fn in sorted(filenames):
                if fn.endswith(SKIP_SUFFIX):
                    continue
                p = os.path.join(dirpath, fn)
                rel = os.path.relpath(p, assets_root)
                if rel not in a_scan:
                    a_scan[rel] = {"sha256": sha256(p),
                                   "size": os.path.getsize(p)}
        a_same, a_differ, a_cpp_only, a_only = classify(sel, a_scan)
        assets = {"root": os.path.abspath(assets_root),
                  "counts": {"cpp": len(sel), "assets": len(a_scan),
                             "same": len(a_same), "differ": len(a_differ),
                             "missing_in_assets": len(a_cpp_only),
                             "extra_in_assets": len(a_only)},
                  "differ": a_differ, "missing_in_assets": a_cpp_only,
                  "extra_in_assets": a_only}
    # Sync blockers: TU includes absent from the Seltran copy. Copying
    # ukernel.c alone would not compile there until these land too.
    blockers = sorted(
        "src/" + inc for inc in tu_includes(main_root)
        if "src/" + inc not in sel)
    m_map, m_def = jni_exports(main_root)
    s_map, s_def = jni_exports(sel_root)
    jni = {
        "mainline_exports_map": sorted(m_map),
        "mainline_defined": sorted(m_def),
        "seltran_exports_map": sorted(s_map),
        "seltran_defined": sorted(s_def),
        "map_vs_defined_mainline": sorted(m_map ^ m_def),
        "exports_missing_in_seltran": sorted(m_map - s_map),
        "exports_extra_in_seltran": sorted(s_map - m_map),
        "defined_missing_in_seltran": sorted(m_def - s_def),
    }
    per_dir = {}
    for d in SYNC_DIRS + ["<top>"]:
        pref = "" if d == "<top>" else d + "/"

        def pick(rels, d=d, pref=pref):
            if d == "<top>":
                return [r for r in rels if "/" not in r]
            return [r for r in rels if r.startswith(pref)]
        per_dir[d] = {"same": len(pick(same)), "differ": len(pick(differ)),
                      "missing_in_seltran": len(pick(missing)),
                      "extra_in_seltran": len(pick(extra))}
    prebuilt = None
    if jnilibs_root and os.path.isdir(jnilibs_root):
        arts = scan_prebuilt(jnilibs_root)
        uk = {r: v for r, v in arts.items()
              if os.path.basename(r) == "libukernel.so"}
        prebuilt = {"root": os.path.abspath(jnilibs_root),
                    "counts": {"artifacts": len(arts),
                               "libukernel": len(uk)},
                    "libukernel_missing": not uk,
                    "artifacts": arts}
    host = scan_host(java_root) if java_root and os.path.isdir(
        java_root) else None
    secpatch = scan_secpatch(secpatch_root) if secpatch_root and \
        os.path.isdir(secpatch_root) else None
    # Host native declarations -> JNI symbols vs mainline exports.map.
    # org.ukernel.* declared without an export would UnsatisfiedLink:
    # drift. Exports with no host declaration are the known unwired
    # second form: registered. Other-package natives are other libs.
    jni_host = None
    if host:
        declared = sorted({d["symbol"] for d in host["natives_detail"]
                           if d["symbol"]})
        mangled = sorted(d["type"] + "." + d["method"]
                         for d in host["natives_detail"]
                         if d["name_mangled_unknown"])
        uk_decl = [s for s in declared
                   if s.startswith("Java_org_ukernel_")]
        jni_host = {
            "counts": {"declared": len(declared),
                       "ukernel_declared": len(uk_decl),
                       "matched": len([s for s in uk_decl
                                       if s in m_map]),
                       "other_lib": len(declared) - len(uk_decl),
                       "overloaded_decls": sum(
                           1 for d in host["natives_detail"]
                           if d["overloaded"]),
                       "nested_decls": sum(
                           1 for d in host["natives_detail"]
                           if "$" in d["type"]),
                       "jvmname_decls": sum(
                           1 for d in host["natives_detail"]
                           if d["jvm_name"]),
                       "suspend_decls": sum(
                           1 for d in host["natives_detail"]
                           if d["suspend"]),
                       "facade_jvmname_decls": sum(
                           1 for d in host["natives_detail"]
                           if d["facade_jvm_name"]),
                       "mangled_unknown_decls": len(mangled),
                       "extension_decls": sum(
                           1 for d in host["natives_detail"]
                           if d["extension_receiver"]),
                       "generic_decls": sum(
                           1 for d in host["natives_detail"]
                           if d["generic"]),
                       "internal_decls": sum(
                           1 for d in host["natives_detail"]
                           if d["internal"]),
                       "default_decls": sum(
                           1 for d in host["natives_detail"]
                           if d["default_params"]),
                       "value_class_return_decls": sum(
                           1 for d in host["natives_detail"]
                           if d["value_class_return"]),
                       "unresolved_decls": sum(
                           1 for d in host["natives_detail"]
                           if d["unresolved_types"]),
                       "jvm_overloads_decls": sum(
                           1 for d in host["natives_detail"]
                           if d["jvm_overloads"]),
                       "boxed_value_class_decls": sum(
                           1 for d in host["natives_detail"]
                           if d["value_class_boxed_params"]
                           or d["value_class_return_boxed"]),
                       "vararg_value_class_decls": sum(
                           1 for d in host["natives_detail"]
                           if d["vararg_value_class_params"]),
                       "jvm_overloads_nontrailing_decls": sum(
                           1 for d in host["natives_detail"]
                           if d["jvm_overload_uncovered_defaults"]),
                       "backtick_decls": sum(
                           1 for d in host["natives_detail"]
                           if d["backtick"]),
                       "function_receiver_decls": sum(
                           1 for d in host["natives_detail"]
                           if d["function_receiver"]),
                       "ambiguous_star_import_decls": sum(
                           1 for d in host["natives_detail"]
                           if d["ambiguous_star_imports"]),
                       "companion_decls": sum(
                           1 for d in host["natives_detail"]
                           if d["companion"]),
                       "jvm_static_decls": sum(
                           1 for d in host["natives_detail"]
                           if d["jvm_static"]),
                       "java_native_decls": sum(
                           1 for d in host["natives_detail"]
                           if d.get("language") == "java"),
                       "class_generic_decls": sum(
                           1 for d in host["natives_detail"]
                           if d.get("class_type_params")),
                       "tparam_barrier_decls": sum(
                           1 for d in host["natives_detail"]
                           if d.get("tparam_scope_barrier")),
                       "tparam_static_blocked_decls": sum(
                           1 for d in host["natives_detail"]
                           if d.get("tparam_static_blocked")),
                       "local_type_decls": sum(
                           1 for d in host["natives_detail"]
                           if d.get("type_kind") == "local"),
                       "anonymous_type_decls": sum(
                           1 for d in host["natives_detail"]
                           if d.get("type_kind") == "anonymous"),
                       "enum_const_decls": sum(
                           1 for d in host["natives_detail"]
                           if d.get("type_kind") == "enumconst")},
            "mangled_unknown": mangled,
            "unresolved": sorted(
                d["type"] + "." + d["method"]
                for d in host["natives_detail"]
                if d["unresolved_types"]),
            "ambiguous_star_imports": sorted(
                d["type"] + "." + d["method"]
                for d in host["natives_detail"]
                if d["ambiguous_star_imports"]),
            "declared": declared,
            "matched": sorted(s for s in uk_decl if s in m_map),
            "declared_missing_export": sorted(
                s for s in uk_decl if s not in m_map),
            "exports_without_host_decl": sorted(m_map - set(declared)),
        }
    assets_runtime = scan_assets_runtime(
        assets_ukernel_root, main_root) if assets_ukernel_root and \
        os.path.isdir(assets_ukernel_root) else None
    seltranshell = scan_register(seltranshell_root) if \
        seltranshell_root and os.path.isdir(seltranshell_root) else None
    manifest = {
        "schema": "seltran-s0-sync/16",
        "host": host,
        "jni_host": jni_host,
        "assets_runtime": assets_runtime,
        "seltranshell": seltranshell,
        "secpatch": secpatch,
        "prebuilt": prebuilt,
        "mainline_root": os.path.abspath(main_root),
        "seltran_ukernel_root": os.path.abspath(sel_root),
        "sync_dirs": SYNC_DIRS,
        "top_files": TOP_FILES,
        "per_dir": per_dir,
        "assets": assets,
        "counts": {"mainline": len(main), "seltran": len(sel),
                   "same": len(same), "differ": len(differ),
                   "missing_in_seltran": len(missing),
                   "extra_in_seltran": len(extra)},
        "same": same, "differ": differ,
        "missing_in_seltran": missing, "extra_in_seltran": extra,
        "tu_include_blockers": blockers,
        "jni": jni,
        "files": {rel: {"mainline": main.get(rel), "seltran": sel.get(rel)}
                  for rel in sorted(set(main) | set(sel))},
    }
    manifest["in_sync"] = not (differ or missing or blockers
                               or jni["exports_missing_in_seltran"]
                               or (assets and (assets["differ"]
                                               or assets["missing_in_assets"]))
                               or (prebuilt
                                   and prebuilt["libukernel_missing"])
                               or (host and host["no_ukernel_ref"])
                               or (secpatch and (secpatch["mismatch"]
                                                 or secpatch["missing"]))
                               or (jni_host and jni_host[
                                   "declared_missing_export"])
                               or (jni_host and any(
                                   x.startswith("org.ukernel.")
                                   for x in jni_host[
                                       "mangled_unknown"]))
                               or (jni_host and any(
                                   x.startswith("org.ukernel.")
                                   for x in jni_host["unresolved"]))
                               or (jni_host and any(
                                   x.startswith("org.ukernel.")
                                   for x in jni_host[
                                       "ambiguous_star_imports"]))
                               or (assets_runtime
                                   and assets_runtime["differ"]))
    return manifest


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    here = os.path.dirname(os.path.abspath(__file__))
    ap.add_argument("--mainline", default=os.path.dirname(here))
    ap.add_argument("--seltran", default=os.path.join(
        os.path.dirname(os.path.dirname(here)),
        "Seltran", "app", "src", "main", "cpp", "ukernel"))
    ap.add_argument("--assets", help="assets/ukernel-src third copy "
                    "(default: derived from --seltran when present)")
    ap.add_argument("--jnilibs", help="prebuilt jniLibs dir to register "
                    "by hash (default: derived from --seltran)")
    ap.add_argument("--java", help="Kotlin/Java host tree to register "
                    "(default: derived from --seltran)")
    ap.add_argument("--secpatch", help="assets/secpatch dir to verify "
                    "(default: derived from --seltran)")
    ap.add_argument("--assets-ukernel", help="assets/ukernel runtime "
                    "assets (default: derived from --seltran)")
    ap.add_argument("--seltranshell", help="assets/seltranshell dir to "
                    "register (default: derived from --seltran)")
    ap.add_argument("--out", help="write JSON manifest to this path")
    ap.add_argument("--check", action="store_true",
                    help="exit 1 when drift exists (for a future sync gate)")
    a = ap.parse_args(argv)
    if not os.path.isdir(a.seltran):
        print(f"seltran ukernel copy not found: {a.seltran}", file=sys.stderr)
        return 2
    assets = a.assets
    if assets is None:
        cand = os.path.join(os.path.dirname(os.path.dirname(
            os.path.abspath(a.seltran))), "assets", "ukernel-src")
        assets = cand if os.path.isdir(cand) else None
    jnilibs = a.jnilibs
    if jnilibs is None:
        cand = os.path.join(os.path.dirname(os.path.dirname(
            os.path.abspath(a.seltran))), "jniLibs")
        jnilibs = cand if os.path.isdir(cand) else None
    main_dir = os.path.dirname(os.path.dirname(
        os.path.abspath(a.seltran)))
    java = a.java
    if java is None:
        cand = os.path.join(main_dir, "java")
        java = cand if os.path.isdir(cand) else None
    secpatch = a.secpatch
    if secpatch is None:
        cand = os.path.join(main_dir, "assets", "secpatch")
        secpatch = cand if os.path.isdir(cand) else None
    assets_ukernel = a.assets_ukernel
    if assets_ukernel is None:
        cand = os.path.join(main_dir, "assets", "ukernel")
        assets_ukernel = cand if os.path.isdir(cand) else None
    seltranshell = a.seltranshell
    if seltranshell is None:
        cand = os.path.join(main_dir, "assets", "seltranshell")
        seltranshell = cand if os.path.isdir(cand) else None
    m = reconcile(a.mainline, a.seltran, assets, jnilibs, java, secpatch,
                  assets_ukernel, seltranshell)
    c = m["counts"]
    print(f"S0 drift: mainline={c['mainline']} seltran={c['seltran']} "
          f"same={c['same']} differ={c['differ']} "
          f"missing={c['missing_in_seltran']} extra={c['extra_in_seltran']}")
    for label, key in (("MISSING", "missing_in_seltran"),
                       ("BLOCKER(tu-include)", "tu_include_blockers"),
                       ("DIFFER", "differ"), ("EXTRA", "extra_in_seltran")):
        for rel in m[key]:
            print(f"  {label} {rel}")
    j = m["jni"]
    print(f"JNI exports: mainline map={len(j['mainline_exports_map'])} "
          f"defined={len(j['mainline_defined'])} "
          f"seltran map={len(j['seltran_exports_map'])} "
          f"missing_in_seltran={j['exports_missing_in_seltran']}")
    for d, pd in m["per_dir"].items():
        print(f"  dir {d}: same={pd['same']} differ={pd['differ']} "
              f"missing={pd['missing_in_seltran']} "
              f"extra={pd['extra_in_seltran']}")
    if m["assets"]:
        ac = m["assets"]["counts"]
        print(f"assets third copy: cpp={ac['cpp']} assets={ac['assets']} "
              f"same={ac['same']} differ={ac['differ']} "
              f"missing_in_assets={ac['missing_in_assets']} "
              f"extra_in_assets={m['assets']['extra_in_assets']}")
    if m["prebuilt"]:
        pc = m["prebuilt"]["counts"]
        print(f"prebuilt jniLibs: artifacts={pc['artifacts']} "
              f"libukernel={pc['libukernel']} "
              f"missing={m['prebuilt']['libukernel_missing']}")
        for rel, v in sorted(m["prebuilt"]["artifacts"].items()):
            if os.path.basename(rel) == "libukernel.so":
                print(f"  {rel} size={v['size']} sha256={v['sha256'][:16]}"
                      f" elf={v.get('e_type')}/{v.get('e_machine')}")
    if m["host"]:
        hc = m["host"]["counts"]
        print(f"host java tree: kt={hc['kt']} java={hc['java']} "
              f"ukernel_refs={hc['ukernel_refs']} loaders={hc['loaders']} "
              f"natives={hc['natives']}")
    if m["secpatch"]:
        sc = m["secpatch"]["counts"]
        print(f"secpatch: files={sc['files']} bytes={sc['bytes']} "
              f"listed={sc['listed']} ok={sc['ok']} "
              f"mismatch={sc['mismatch']} missing={sc['missing']}")
    if m["jni_host"]:
        jc = m["jni_host"]["counts"]
        print(f"jni host decls: declared={jc['declared']} "
              f"ukernel={jc['ukernel_declared']} matched={jc['matched']} "
              f"other_lib={jc['other_lib']} "
              f"missing_export={m['jni_host']['declared_missing_export']} "
              f"unwired_exports="
              f"{len(m['jni_host']['exports_without_host_decl'])}")
    if m["assets_runtime"]:
        ac = m["assets_runtime"]["counts"]
        print(f"assets/ukernel: files={ac['files']} same={ac['same']} "
              f"differ={ac['differ']} "
              f"missing_in_assets={ac['missing_in_assets']} "
              f"extra={ac['extra_in_assets']}")
        for rel in m["assets_runtime"]["differ"]:
            print(f"  ASSET-DIFFER {rel}")
    if m["seltranshell"]:
        sc = m["seltranshell"]["counts"]
        print(f"seltranshell assets: files={sc['files']} "
              f"bytes={sc['bytes']}")
    print("in_sync=" + ("yes" if m["in_sync"] else "no"))
    if a.out:
        with open(a.out, "w", encoding="utf-8") as f:
            json.dump(m, f, indent=1, sort_keys=True)
            f.write("\n")
        print(f"manifest: {a.out}")
    return 1 if (a.check and not m["in_sync"]) else 0


if __name__ == "__main__":
    sys.exit(main())
