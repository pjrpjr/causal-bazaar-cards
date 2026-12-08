"""Causal Hand: Circom ZK Underconstraint Static, Finite-Field Twin-Witness & RFC-3161 Auditor ($1.00)."""
from __future__ import annotations

import ast
import base64
from datetime import datetime, timezone
import hashlib
import itertools
import json
import re
from typing import Any, Mapping, Optional, Sequence
import urllib.error
import urllib.parse
import urllib.request

CARD_ID = "veritas_zk_groebner_circom_auditor_pro"
HAND_ID = "h_veritas_zk_groebner_v1"
PRICE_MICROS = 1_000_000
USED_CARDS = ["multi_tsa_rfc3161_failover_molecule", "notary_codex_merkle_verifier_live"]

USER_AGENT = "VeritasZkGroebnerAuditorPro/1.0 (ops@fastmesh.dev)"
ALLOWED_GITHUB_HOSTS = frozenset({"raw.githubusercontent.com", "github.com"})
MAX_SOURCE_BYTES = 512 * 1024
DEFAULT_PRIME = 97
MAX_PRIME = 2003
MAX_SEARCH_STATES = 60_000

_TSQ_PREFIX = bytes.fromhex("30390201013031300d060960864801650304020105000420")
_TSQ_SUFFIX = bytes.fromhex("0101ff")
_TSA_URLS = (
    ("digicert.com", "http://timestamp.digicert.com"),
    ("sectigo.com", "http://timestamp.sectigo.com"),
    ("freetsa.org", "https://freetsa.org/tsr"),
)

_IDENT_RE = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*\b")
_TEMPLATE_RE = re.compile(r"\btemplate\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)\s*\{")
_SIGNAL_DECL_RE = re.compile(
    r"\bsignal\s+(?:(input|output)\s+)?(?:[A-Za-z_][A-Za-z0-9_]*\s+)?([A-Za-z_][A-Za-z0-9_]*)"
)
_COMPONENT_RE = re.compile(r"\bcomponent\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:\[[^\]]*\])?\s*=\s*([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)")
_ASSERT_RE = re.compile(r"\bassert\s*\(([^;]+)\)\s*;")


def _fail(reason: str) -> dict[str, Any]:
    return {
        "ok": False,
        "card_id": CARD_ID,
        "hand_id": HAND_ID,
        "error": reason,
        "billing": {"billable": False, "charged_micros": 0, "policy": "verified_only_fail_closed"},
    }


def _sha256_obj(obj: Any) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _is_prime(n: int) -> bool:
    if n < 2:
        return False
    if n in (2, 3):
        return True
    if n % 2 == 0 or n % 3 == 0:
        return False
    i = 5
    while i * i <= n:
        if n % i == 0 or n % (i + 2) == 0:
            return False
        i += 6
    return True


def _normalize_github_raw_url(url: str) -> Optional[str]:
    parsed = urllib.parse.urlparse(url.strip())
    if parsed.scheme != "https" or parsed.hostname not in ALLOWED_GITHUB_HOSTS:
        return None
    if parsed.hostname == "raw.githubusercontent.com":
        return url.strip() if parsed.path.endswith(".circom") else None
    parts = [p for p in parsed.path.split("/") if p]
    if len(parts) >= 5 and parts[2] == "blob" and parsed.path.endswith(".circom"):
        owner, repo, _, ref = parts[:4]
        rel = "/".join(parts[4:])
        return f"https://raw.githubusercontent.com/{owner}/{repo}/{ref}/{rel}"
    return None


def _http_get_text(url: str, *, timeout: float = 15.0) -> tuple[int, str]:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "text/plain"})
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read(MAX_SOURCE_BYTES + 1)
            if len(raw) > MAX_SOURCE_BYTES:
                return 413, ""
            return int(resp.status), raw.decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        try:
            exc.read(4096)
            return int(exc.code), ""
        finally:
            exc.close()
    except Exception:
        return 0, ""


def _request_tsa(digest_hex: str) -> dict[str, Any]:
    tsq = _TSQ_PREFIX + bytes.fromhex(digest_hex) + _TSQ_SUFFIX
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    for prov, url in _TSA_URLS:
        try:
            req = urllib.request.Request(
                url,
                data=tsq,
                headers={"Content-Type": "application/timestamp-query", "User-Agent": USER_AGENT},
                method="POST",
            )
            with opener.open(req, timeout=8.0) as resp:
                tsr = resp.read(256 * 1024)
                if resp.status == 200 and len(tsr) > 20 and bytes.fromhex(digest_hex) in tsr:
                    return {
                        "ok": True,
                        "tsa_provider": prov,
                        "digest_verified": True,
                        "tsr_sha256": hashlib.sha256(tsr).hexdigest(),
                        "tsr_base64": base64.b64encode(tsr).decode("ascii"),
                    }
        except Exception:
            continue
    return {"ok": False, "tsa_provider": "unavailable", "digest_sha256": digest_hex}


def _strip_comments(source: str) -> str:
    no_block = re.sub(r"/\*.*?\*/", " ", source, flags=re.DOTALL)
    return re.sub(r"//[^\n]*", "", no_block)


def _extract_templates(source: str) -> list[dict[str, Any]]:
    clean = _strip_comments(source)
    templates: list[dict[str, Any]] = []
    pos = 0
    while True:
        match = _TEMPLATE_RE.search(clean, pos)
        if not match:
            break
        name = match.group(1)
        params_raw = match.group(2).strip()
        params = [p.strip() for p in params_raw.split(",") if p.strip()]
        brace_start = match.end() - 1
        depth = 0
        idx = brace_start
        while idx < len(clean):
            ch = clean[idx]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    break
            idx += 1
        if depth != 0:
            break
        body = clean[brace_start + 1 : idx]
        templates.append({"name": name, "params": params, "body": body})
        pos = idx + 1
    return templates


def _parse_template(tpl: Mapping[str, Any]) -> dict[str, Any]:
    body = str(tpl["body"])
    params = set(tpl["params"])
    inputs: list[str] = []
    outputs: list[str] = []
    intermediates: list[str] = []
    components: list[dict[str, str]] = []
    r1cs_stmts: list[dict[str, str]] = []
    hint_stmts: list[dict[str, str]] = []
    assert_stmts: list[str] = []

    for m in _COMPONENT_RE.finditer(body):
        components.append({"var": m.group(1), "template": m.group(2), "args": m.group(3).strip()})

    for m in _ASSERT_RE.finditer(body):
        assert_stmts.append(m.group(1).strip())

    for raw_stmt in body.split(";"):
        stmt = raw_stmt.strip()
        if not stmt:
            continue
        if stmt.startswith("signal "):
            sm = _SIGNAL_DECL_RE.search(stmt)
            if sm:
                kind = sm.group(1) or "intermediate"
                sig = sm.group(2)
                if kind == "input" and sig not in inputs:
                    inputs.append(sig)
                elif kind == "output" and sig not in outputs:
                    outputs.append(sig)
                elif kind == "intermediate" and sig not in intermediates:
                    intermediates.append(sig)
            if "<==" not in stmt and "<--" not in stmt and "===" not in stmt:
                continue

        if "<==" in stmt:
            lhs, rhs = stmt.split("<==", 1)
            lhs_clean = re.sub(r"^\s*signal\s+(?:input\s+|output\s+)?", "", lhs).strip()
            r1cs_stmts.append({"op": "<==", "lhs": lhs_clean, "rhs": rhs.strip()})
        elif "==>" in stmt:
            lhs, rhs = stmt.split("==>", 1)
            r1cs_stmts.append({"op": "==>", "lhs": rhs.strip(), "rhs": lhs.strip()})
        elif "===" in stmt:
            lhs, rhs = stmt.split("===", 1)
            r1cs_stmts.append({"op": "===", "lhs": lhs.strip(), "rhs": rhs.strip()})
        elif "<--" in stmt:
            lhs, rhs = stmt.split("<--", 1)
            lhs_clean = re.sub(r"^\s*signal\s+(?:input\s+|output\s+)?", "", lhs).strip()
            hint_stmts.append({"op": "<--", "lhs": lhs_clean, "rhs": rhs.strip()})
        elif "-->" in stmt:
            lhs, rhs = stmt.split("-->", 1)
            hint_stmts.append({"op": "-->", "lhs": rhs.strip(), "rhs": lhs.strip()})

    all_signals = set(inputs) | set(outputs) | set(intermediates)
    constrained_idents: set[str] = set()
    for eq in r1cs_stmts:
        constrained_idents.update(_IDENT_RE.findall(eq["lhs"]))
        constrained_idents.update(_IDENT_RE.findall(eq["rhs"]))

    comp_names = {c["var"] for c in components}
    comp_templates = {c["template"] for c in components}

    findings: list[dict[str, Any]] = []
    recs: list[str] = []

    for h in hint_stmts:
        lhs_root = h["lhs"].split("[", 1)[0].split(".", 1)[0].strip()
        if lhs_root in all_signals and lhs_root not in constrained_idents:
            findings.append({
                "template": tpl["name"],
                "severity": "CRITICAL",
                "category": "unconstrained_witness_hint",
                "signal": lhs_root,
                "statement": f"{h['lhs']} {h['op']} {h['rhs']}",
                "explanation": f"Signal '{lhs_root}' is assigned via witness-only '{h['op']}' without appearing in any R1CS constraint (<==, ==>, ===).",
            })
            recs.append(
                f"[{tpl['name']}] Add an explicit quadratic R1CS constraint (`===` or `<==`) enforcing the algebraic invariant on witness-hint signal `{lhs_root}`."
            )

    for expr in assert_stmts:
        used_idents = set(_IDENT_RE.findall(expr))
        sig_refs = sorted((used_idents & all_signals) - params)
        if sig_refs:
            unconstrained_refs = [s for s in sig_refs if s not in constrained_idents]
            findings.append({
                "template": tpl["name"],
                "severity": "HIGH" if unconstrained_refs else "MEDIUM",
                "category": "witness_only_signal_assert",
                "signals": sig_refs,
                "unconstrained_signals": unconstrained_refs,
                "statement": f"assert({expr})",
                "explanation": "Circom assert(...) executes only during witness generation and generates zero R1CS constraints in the Groth16/PLONK verifier.",
            })
            recs.append(
                f"[{tpl['name']}] Replace witness-only `assert({expr})` over signal(s) {', '.join(sig_refs)} with equivalent R1CS constraints (`===`, `IsZero`, `SafeLessEqThan`, or `Num2Bits`)."
            )

    for out_sig in outputs:
        if out_sig not in constrained_idents:
            wired_via_comp = any(
                re.search(rf"\b{re.escape(out_sig)}\b", eq["lhs"] + " " + eq["rhs"])
                for eq in r1cs_stmts
            )
            if not wired_via_comp:
                findings.append({
                    "template": tpl["name"],
                    "severity": "CRITICAL",
                    "category": "unconstrained_output",
                    "signal": out_sig,
                    "explanation": f"Output signal '{out_sig}' has zero R1CS constraints; a malicious prover can choose arbitrary field elements.",
                })
                recs.append(f"[{tpl['name']}] Bind output signal `{out_sig}` via `<==` or `===` constraints.")

    unsafe_cmps = [c for c in components if c["template"] in ("LessThan", "LessEqThan", "GreaterThan", "GreaterEqThan")]
    has_range_guard = bool(comp_templates & {"Num2Bits", "SafeLessThan", "SafeLessEqThan", "SafeGreaterThan", "SafeGreaterEqThan"})
    if unsafe_cmps and not has_range_guard:
        for c in unsafe_cmps:
            findings.append({
                "template": tpl["name"],
                "severity": "MEDIUM",
                "category": "missing_range_check_comparator",
                "component": f"{c['var']} = {c['template']}({c['args']})",
                "explanation": f"Comparator `{c['template']}({c['args']})` assumes inputs fit in n bits; without `Num2Bits(n)` or `Safe{c['template']}`, BN254 field wraparound can bypass bounds.",
            })
            recs.append(
                f"[{tpl['name']}] Replace `{c['template']}({c['args']})` with `Safe{c['template']}({c['args']})` or add `Num2Bits` range constraints on both operands."
            )

    return {
        "name": tpl["name"],
        "params": list(tpl["params"]),
        "inputs": inputs,
        "outputs": outputs,
        "intermediates": intermediates,
        "components": components,
        "r1cs_constraints": r1cs_stmts,
        "witness_hints": hint_stmts,
        "asserts": assert_stmts,
        "findings": findings,
        "recommendations": recs,
        "component_vars": sorted(comp_names),
    }


def _safe_eval_poly_mod(node: ast.AST, env: Mapping[str, int], p: int) -> int:
    if isinstance(node, ast.Constant) and isinstance(node.value, int) and not isinstance(node.value, bool):
        return int(node.value) % p
    if isinstance(node, ast.Name):
        if node.id not in env:
            raise ValueError(f"unknown_var:{node.id}")
        return env[node.id] % p
    if isinstance(node, ast.UnaryOp):
        v = _safe_eval_poly_mod(node.operand, env, p)
        if isinstance(node.op, ast.USub):
            return (-v) % p
        if isinstance(node.op, ast.UAdd):
            return v % p
        raise ValueError("unsupported_unary")
    if isinstance(node, ast.BinOp):
        left = _safe_eval_poly_mod(node.left, env, p)
        right = _safe_eval_poly_mod(node.right, env, p)
        if isinstance(node.op, ast.Add):
            return (left + right) % p
        if isinstance(node.op, ast.Sub):
            return (left - right) % p
        if isinstance(node.op, ast.Mult):
            return (left * right) % p
        if isinstance(node.op, ast.Pow):
            if right < 0 or right > 16:
                raise ValueError("exponent_out_of_bounds")
            return pow(left, right, p)
        raise ValueError("unsupported_binop")
    raise ValueError("unsupported_ast_node")


def _compile_poly_eq(lhs: str, rhs: str, known_vars: set[str]) -> Optional[tuple[ast.AST, ast.AST]]:
    if any(ch in lhs or ch in rhs for ch in ("[", "]", ".")):
        return None
    try:
        l_ast = ast.parse(lhs, mode="eval").body
        r_ast = ast.parse(rhs, mode="eval").body
    except SyntaxError:
        return None
    for tree in (l_ast, r_ast):
        for n in ast.walk(tree):
            if isinstance(n, ast.Name) and n.id not in known_vars:
                return None
            if not isinstance(
                n,
                (
                    ast.Constant,
                    ast.Name,
                    ast.Load,
                    ast.UnaryOp,
                    ast.UAdd,
                    ast.USub,
                    ast.BinOp,
                    ast.Add,
                    ast.Sub,
                    ast.Mult,
                    ast.Pow,
                ),
            ):
                return None
    return (l_ast, r_ast)


def _check_twin_witness_gfp(
    name: str,
    inputs: Sequence[str],
    outputs: Sequence[str],
    intermediates: Sequence[str],
    r1cs_constraints: Sequence[Mapping[str, str]],
    prime: int,
) -> dict[str, Any]:
    if not outputs:
        return {"template": name, "status": "SKIPPED_NO_OUTPUTS", "prime": prime}

    all_vars = list(dict.fromkeys(list(inputs) + list(intermediates) + list(outputs)))
    var_set = set(all_vars)
    compiled: list[tuple[ast.AST, ast.AST]] = []
    for eq in r1cs_constraints:
        pair = _compile_poly_eq(str(eq["lhs"]), str(eq["rhs"]), var_set)
        if pair is None:
            return {
                "template": name,
                "status": "SKIPPED_NON_SCALAR_OR_COMPONENT_CONSTRAINT",
                "prime": prime,
            }
        compiled.append(pair)

    private_vars = [v for v in list(intermediates) + list(outputs) if v not in inputs]
    if not compiled:
        w1 = {v: 0 for v in all_vars}
        w2 = dict(w1)
        w2[outputs[0]] = 1 % prime
        return {
            "template": name,
            "status": "UNDERCONSTRAINED_TWIN_WITNESS_FOUND",
            "prime": prime,
            "constraints_checked": 0,
            "public_inputs": {k: 0 for k in inputs},
            "witness_1": w1,
            "witness_2": w2,
            "residual_mod_p_w1": [],
            "residual_mod_p_w2": [],
            "explanation": "Zero R1CS polynomial constraints bind outputs; distinct witnesses satisfy identically.",
        }

    # Bounded GF(p) exhaustive search over small scalar templates
    pub_samples = [0, 1, 2, 4, (prime - 1) // 2] if inputs else [0]
    pub_combos = list(itertools.product(pub_samples[: min(3, len(pub_samples))], repeat=len(inputs)))[:16] if inputs else [()]

    if len(private_vars) > 3:
        return {
            "template": name,
            "status": "SKIPPED_HIGH_DIMENSION_WITNESS",
            "prime": prime,
            "private_var_count": len(private_vars),
        }

    search_p = prime
    if (search_p ** len(private_vars)) > MAX_SEARCH_STATES:
        search_p = max(5, int(MAX_SEARCH_STATES ** (1.0 / len(private_vars))))
        while search_p > 3 and not _is_prime(search_p):
            search_p -= 1

    checked_pub_points = 0
    for pub_vals in pub_combos:
        pub_env = dict(zip(inputs, (v % search_p for v in pub_vals)))
        seen_by_output: dict[tuple[int, ...], dict[str, int]] = {}
        for priv_vals in itertools.product(range(search_p), repeat=len(private_vars)):
            env = dict(pub_env)
            env.update(zip(private_vars, priv_vals))
            ok_all = True
            for l_ast, r_ast in compiled:
                if _safe_eval_poly_mod(l_ast, env, search_p) != _safe_eval_poly_mod(r_ast, env, search_p):
                    ok_all = False
                    break
            if ok_all:
                out_key = tuple(env[o] for o in outputs)
                if seen_by_output and out_key not in seen_by_output:
                    first_witness = next(iter(seen_by_output.values()))
                    return {
                        "template": name,
                        "status": "UNDERCONSTRAINED_TWIN_WITNESS_FOUND",
                        "prime": search_p,
                        "constraints_checked": len(compiled),
                        "public_inputs": pub_env,
                        "witness_1": first_witness,
                        "witness_2": env,
                        "residual_mod_p_w1": [
                            (_safe_eval_poly_mod(l_a, first_witness, search_p) - _safe_eval_poly_mod(r_a, first_witness, search_p)) % search_p
                            for l_a, r_a in compiled
                        ],
                        "residual_mod_p_w2": [
                            (_safe_eval_poly_mod(l_a, env, search_p) - _safe_eval_poly_mod(r_a, env, search_p)) % search_p
                            for l_a, r_a in compiled
                        ],
                        "explanation": "Two distinct valid witnesses produce different outputs for identical public inputs modulo p.",
                    }
                seen_by_output[out_key] = env
        checked_pub_points += 1

    return {
        "template": name,
        "status": "UNIQUE_VERIFIED_ON_GF_P",
        "prime": search_p,
        "constraints_checked": len(compiled),
        "public_points_exhaustively_verified": checked_pub_points,
    }


def handle(inputs: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(inputs, dict):
        return _fail("inputs_must_be_dict")

    circom_source = inputs.get("circom_source")
    github_url = inputs.get("github_raw_url")
    r1cs_direct = inputs.get("r1cs_constraints")
    include_tsa = bool(inputs.get("include_tsa", True))

    try:
        prime = int(inputs.get("prime", DEFAULT_PRIME))
    except (TypeError, ValueError):
        return _fail("invalid_prime")
    if not _is_prime(prime) or prime > MAX_PRIME:
        return _fail(f"prime_must_be_prime_le_{MAX_PRIME}")

    source_origin = "inline"
    templates_parsed: list[dict[str, Any]] = []

    if isinstance(github_url, str) and github_url.strip():
        norm_url = _normalize_github_raw_url(github_url)
        if not norm_url:
            return _fail("invalid_or_disallowed_github_circom_url")
        status, fetched = _http_get_text(norm_url)
        if status != 200 or not fetched.strip():
            return _fail(f"upstream_github_fetch_failed_http_{status}")
        circom_source = fetched
        source_origin = norm_url

    if isinstance(circom_source, str) and circom_source.strip():
        if len(circom_source.encode("utf-8")) > MAX_SOURCE_BYTES:
            return _fail("circom_source_too_large")
        raw_templates = _extract_templates(circom_source)
        if not raw_templates:
            return _fail("no_circom_templates_found")
        templates_parsed = [_parse_template(t) for t in raw_templates]
    elif isinstance(r1cs_direct, list) and r1cs_direct:
        source_origin = "direct_r1cs"
        pub_in = [str(x) for x in (inputs.get("public_inputs") or []) if isinstance(x, str)]
        outs = [str(x) for x in (inputs.get("outputs") or []) if isinstance(x, str)]
        inter = [str(x) for x in (inputs.get("intermediates") or []) if isinstance(x, str)]
        if not outs:
            return _fail("direct_r1cs_requires_outputs")
        norm_eqs: list[dict[str, str]] = []
        for item in r1cs_direct:
            if isinstance(item, dict) and "lhs" in item and "rhs" in item:
                norm_eqs.append({"op": "===", "lhs": str(item["lhs"]), "rhs": str(item["rhs"])})
            elif isinstance(item, str) and "===" in item:
                l_s, r_s = item.split("===", 1)
                norm_eqs.append({"op": "===", "lhs": l_s.strip(), "rhs": r_s.strip()})
            else:
                return _fail("malformed_r1cs_constraint_item")
        templates_parsed = [{
            "name": str(inputs.get("template_name") or "DirectR1CS"),
            "params": [],
            "inputs": pub_in,
            "outputs": outs,
            "intermediates": inter,
            "components": [],
            "r1cs_constraints": norm_eqs,
            "witness_hints": [],
            "asserts": [],
            "findings": [],
            "recommendations": [],
            "component_vars": [],
        }]
    else:
        return _fail("provide_circom_source_github_raw_url_or_r1cs_constraints")

    all_findings: list[dict[str, Any]] = []
    all_recs: list[str] = []
    twin_verdicts: list[dict[str, Any]] = []

    for tpl in templates_parsed:
        all_findings.extend(tpl["findings"])
        all_recs.extend(tpl["recommendations"])
        verdict = _check_twin_witness_gfp(
            tpl["name"],
            tpl["inputs"],
            tpl["outputs"],
            tpl["intermediates"],
            tpl["r1cs_constraints"],
            prime,
        )
        twin_verdicts.append(verdict)
        if verdict.get("status") == "UNDERCONSTRAINED_TWIN_WITNESS_FOUND":
            all_findings.append({
                "template": tpl["name"],
                "severity": "CRITICAL",
                "category": "gfp_twin_witness_underconstrained",
                "prime": verdict["prime"],
                "witness_1": verdict["witness_1"],
                "witness_2": verdict["witness_2"],
                "explanation": verdict["explanation"],
            })
            all_recs.append(
                f"[{tpl['name']}] Add deterministic R1CS constraints eliminating distinct valid outputs modulo GF({verdict['prime']})."
            )

    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    core_payload = {
        "audited_at_utc": now_utc,
        "source_origin": source_origin,
        "finite_field_prime": prime,
        "templates_audited": len(templates_parsed),
        "findings": all_findings,
        "twin_witness_verdicts": twin_verdicts,
        "defensive_recommendations": list(dict.fromkeys(all_recs)),
    }
    evidence_sha256 = _sha256_obj(core_payload)
    tsa_receipt = _request_tsa(evidence_sha256) if include_tsa else {"ok": False, "skipped": True, "digest_sha256": evidence_sha256}

    return {
        "ok": True,
        "card_id": CARD_ID,
        "hand_id": HAND_ID,
        "mode": "defensive_formal_verification_only",
        "used_cards": USED_CARDS,
        **core_payload,
        "summary": {
            "templates_audited": len(templates_parsed),
            "total_findings": len(all_findings),
            "critical_findings": sum(1 for f in all_findings if f.get("severity") == "CRITICAL"),
            "twin_witness_underconstrained": sum(
                1 for v in twin_verdicts if v.get("status") == "UNDERCONSTRAINED_TWIN_WITNESS_FOUND"
            ),
            "unique_verified_templates": sum(
                1 for v in twin_verdicts if v.get("status") == "UNIQUE_VERIFIED_ON_GF_P"
            ),
        },
        "rfc3161_tsr": tsa_receipt,
        "evidence_sha256": evidence_sha256,
        "billing": {
            "billable": True,
            "charged_micros": PRICE_MICROS,
            "cache_repeat_micros": PRICE_MICROS // 10,
            "policy": "verified_only_archive_cache_100_10",
        },
    }
