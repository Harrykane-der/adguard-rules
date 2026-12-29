#!/usr/bin/env python3
"""AdGuard DNS filter → sing-box headless-rule JSON 转换器（原型）。

目标：把 AdGuard DNS 规则"完整"转成 sing-box 无头规则的标准字段
（domain / domain_suffix / domain_regex / ip_cidr / query_type / port），
而不是官方 convert 只保留的 adguard_domain 子集。

语义基准：sing-box common/convertor/adguard/convertor.go + convertor_test.go
输出：{"version": 3, "rules": [<headless rule>...]}，可直接 sing-box rule-set compile。
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

WILDCARD = "*"

# sing-box 接受的 DNS 查询类型（option.DNSQueryType UnmarshalJSON 白名单）
DNS_TYPE_WHITELIST = {
    "A", "AAAA", "CNAME", "MX", "NS", "PTR", "SOA", "SRV", "TXT", "ANY",
    "CAA", "HTTPS", "SVCB", "NAPTR", "DS", "DNSKEY", "TLSA", "SSHFP",
    "IPSECKEY", "LOC", "HINFO", "CERT", "DNAME", "RP", "AFSDB", "URI",
    "OPENPGPKEY", "SMIMEA", "SPF", "TKEY", "TSIG", "IXFR", "AXFR", "OPT",
    "NSEC", "NSEC3", "NSEC3PARAM", "WKS", "NULL",
}

# 正则体长度上限与 Go regexp/syntax 重复次数上限
MAX_REGEX_LEN = 2048
MAX_REPEAT_COUNT = 1000
_REPEAT_RE = re.compile(r"\{(\d+)(?:,(\d*))?\}")


@dataclass
class Parsed:
    """一行 AdGuard 规则解析结果。"""
    core: str                    # 去锚点后的核心（域名 / 正则体 / IP）
    is_exclude: bool = False     # @@ 例外
    is_suffix: bool = False      # || 前缀（或 scheme:// 截断）
    is_start: bool = False       # | 前缀（域名开头锚定，非精确匹配）
    has_end: bool = False        # ^ 尾锚点（域名在此结束）
    is_substring: bool = False   # 无前缀但带 ^：AdGuard 子串匹配（如 example.net^）
    suffix_loose: bool = False   # ||x 无 ^：x 后不限（官方测试 ||example.edu 匹配 example.edu.cn）
    is_regexp: bool = False      # /regexp/
    is_important: bool = False   # $important
    is_ip: bool = False          # 纯 IP / IP-CIDR 行
    query_types: list = field(default_factory=list)   # $dnstype=A → "A"
    query_types_exclude: list = field(default_factory=list)  # $dnstype=~A → 排除
    ports: list = field(default_factory=list)         # example.com:8080 → [8080]
    source_ip_cidrs: list = field(default_factory=list)  # $client=1.1.1.0/24 → source_ip_cidr
    deny_allow: list = field(default_factory=list)    # $denyallow=a.com|b.com → 放行
    is_badfilter: bool = False   # $badfilter：禁用同文本的基础规则
    source: str = "adguard"      # 来源类别：adguard | hosts（auto 识别或显式指定）
    ignored_reason: str = ""     # 非空表示该行被丢弃


def _has_invalid_repeat(expr: str) -> bool:
    for m in _REPEAT_RE.finditer(expr):
        a = int(m.group(1))
        b = int(m.group(2)) if m.group(2) else 0
        if a > MAX_REPEAT_COUNT or b > MAX_REPEAT_COUNT:
            return True
    return False


# ---------------------------------------------------------------- 解析

def _is_domain_name(s: str) -> bool:
    return bool(re.fullmatch(r"[A-Za-z0-9._-]+", s)) and "." in s


def _parse_ip_cidr(line: str) -> Optional[str]:
    """解析 1.1.1.1、10.0.0. 前缀、1.1.1.0/24 CIDR，输出标准 CIDR 形式。"""
    explicit = None
    if "/" in line:
        base, _, pl = line.partition("/")
        if not re.fullmatch(r"\d{1,2}", pl) or not (0 <= int(pl) <= 32):
            return None
        explicit = int(pl)
        line = base
    is_prefix = line.endswith(".")
    if is_prefix:
        line = line[:-1]
    parts = line.split(".")
    if len(parts) > 4 or (len(parts) < 4 and not is_prefix and explicit is None):
        return None
    if not all(re.fullmatch(r"\d{1,3}", p) and int(p) <= 255 for p in parts):
        return None
    if explicit is not None:
        return f"{line}/{explicit}"
    if is_prefix:
        return f"{'.'.join(parts + ['0'] * (4 - len(parts)))}/{len(parts) * 8}"
    return line


def _parse_hosts(line: str) -> Optional[Parsed]:
    """hosts 行：接受 0.0.0.0 / :: / 127.0.0.0/8 回环（拦截语义等价），映射为精确域名。"""
    parts = line.split(None, 1)
    if len(parts) != 2:
        return None
    ip_part, rest = parts
    domain = rest.split("#", 1)[0].strip()
    if not _is_domain_name(domain):
        return None
    if ip_part in ("0.0.0.0", "::"):
        return Parsed(core=domain.lower(), source="hosts")
    try:
        loopback = ipaddress.ip_address(ip_part) in ipaddress.ip_network("127.0.0.0/8")
    except ValueError:
        loopback = False
    if loopback:
        return Parsed(core=domain.lower(), source="hosts")
    return Parsed(core="", ignored_reason=f"hosts 非拦截 IP 被忽略: {line}")


def _copy_modifiers(src: Parsed, dst: Parsed) -> None:
    """把 $ 修饰符解析结果搬到正在解析的规则上。"""
    dst.is_important = src.is_important
    dst.query_types = list(src.query_types)
    dst.query_types_exclude = list(src.query_types_exclude)
    dst.source_ip_cidrs = list(src.source_ip_cidrs)
    dst.deny_allow = list(src.deny_allow)
    dst.is_badfilter = src.is_badfilter


def _parse_modifiers(params: str) -> Optional[Parsed]:
    """解析 $ 修饰符串（不含 $）。返回 None 表示整行丢弃。"""
    p = Parsed(core="")
    for param in params.split(","):
        name, _, value = param.partition("=")
        if name == "important":
            p.is_important = True
        elif name == "dnstype":
            if not value:
                return None
            raw = [q.strip() for q in value.split("|") if q.strip()]
            negated = [q for q in raw if q.startswith("~")]
            positive = [q for q in raw if not q.startswith("~")]
            if negated and positive:
                raw = positive
            for q in raw:
                name_only = q.lstrip("~").upper()
                if name_only not in DNS_TYPE_WHITELIST:
                    return None
                if q.startswith("~"):
                    p.query_types_exclude.append(name_only)
                else:
                    p.query_types.append(name_only)
        elif name == "dnsrewrite":
            if value not in ("0.0.0.0", "::"):
                return None
        elif name == "denyallow":
            if not value:
                return None
            for d in value.split("|"):
                d = d.strip().lower()
                if not d or WILDCARD in d or not _is_domain_name(d):
                    return None
                p.deny_allow.append(d)
        elif name == "badfilter":
            p.is_badfilter = True
        elif name == "client":
            if not value:
                return None
            for c in value.split("|"):
                cidr = _parse_ip_cidr(c.strip())
                if cidr is None:
                    return None
                p.source_ip_cidrs.append(cidr)
        else:
            return None
    return p


def parse_line(raw: str) -> Optional[Parsed]:
    """解析一行 AdGuard 规则。None = 注释/空行；ignored_reason 非空 = 丢弃。"""
    line = raw.strip()
    if not line or line.startswith(("!", "#", "[")):
        return None

    ip = _parse_ip_cidr(line)
    if ip is not None:
        return Parsed(core=ip, is_ip=True)

    if _is_domain_name(line):
        return Parsed(core=line.lower())

    hosts = _parse_hosts(line)
    if hosts is not None:
        return hosts

    rule = line
    p = Parsed(core="")

    if rule.startswith("/"):
        m = re.fullmatch(r"(/.*/)(\$.*)?", rule)
        if m and m.group(2):
            mods = _parse_modifiers(m.group(2)[1:])
            if mods is None:
                return Parsed(core="", ignored_reason=f"不支持的修饰符: {line}")
            _copy_modifiers(mods, p)
            rule = m.group(1)
    elif "$" in rule:
        mods = _parse_modifiers(rule.split("$", 1)[1])
        if mods is None:
            return Parsed(core="", ignored_reason=f"不支持的修饰符: {line}")
        _copy_modifiers(mods, p)
        rule = rule.split("$", 1)[0]

    if rule.startswith("@@"):
        p.is_exclude = True
        rule = rule[2:]
    rule = rule.rstrip("|")
    if rule.startswith("||"):
        p.is_suffix = True
        rule = rule[2:]
    elif rule.startswith("|"):
        p.is_start = True
        rule = rule[1:]

    if rule.endswith("^"):
        rule = rule[:-1]
        p.has_end = True
        if not p.is_suffix and not p.is_start:
            p.is_substring = True
    elif p.is_suffix:
        p.suffix_loose = True

    if rule.startswith("/") and rule.endswith("/"):
        body = rule[1:-1]
        if len(body) > MAX_REGEX_LEN:
            return Parsed(core="", ignored_reason=f"正则超长丢弃（>{MAX_REGEX_LEN} 字符）: {line}")
        if _has_invalid_repeat(body):
            return Parsed(core="", ignored_reason=f"正则量词超限丢弃（>{MAX_REPEAT_COUNT}）: {line}")
        p.is_regexp = True
        p.core = body
        return p

    if "://" in rule:
        p.is_suffix = True
        rule = rule.split("://", 1)[1]
    if "/" in rule:
        return Parsed(core="", ignored_reason=f"路径规则丢弃: {line}")
    if any(c in rule for c in "?&"):
        return Parsed(core="", ignored_reason=f"query 规则丢弃: {line}")
    if any(c in rule for c in "[]()!#"):
        return Parsed(core="", ignored_reason=f"cosmetic/非法字符丢弃: {line}")
    if "~" in rule:
        return Parsed(core="", ignored_reason=f"~ 排除修饰符丢弃: {line}")

    if not p.is_suffix and not p.is_start and not p.is_substring and not p.is_exclude:
        ip2 = _parse_ip_cidr(rule)
        if ip2 is not None:
            p.is_ip = True
            p.core = ip2
            return p

    if ":" in rule:
        domain_part, _, port_part = rule.rpartition(":")
        if (_is_domain_name(domain_part) and re.fullmatch(r"\d+", port_part)
                and 1 <= int(port_part) <= 65535):
            p.core = domain_part.lower()
            p.ports = [int(port_part)]
            return p

    if not rule:
        return Parsed(core="", ignored_reason="空域名丢弃")
    check = rule.replace("*", "x")
    check = "r" + check if check.startswith((".", "-")) else check
    if not _is_domain_name(check):
        return Parsed(core="", ignored_reason=f"非法域名丢弃: {line}")

    p.core = rule.lower()
    return p


# ---------------------------------------------------------------- 分组/生成

def _regex_escape_domain(d: str) -> str:
    return "".join(".*" if c == WILDCARD else re.escape(c) for c in d)


def _to_regex(parsed: Parsed) -> str:
    core = parsed.core
    if parsed.is_regexp:
        return core
    if parsed.is_start:
        if parsed.has_end:
            return rf"^{_regex_escape_domain(core)}$"
        return rf"^{_regex_escape_domain(core)}"
    if parsed.is_substring:
        return rf"{_regex_escape_domain(core)}$"
    if parsed.suffix_loose:
        return rf"^(.+\.)?{_regex_escape_domain(core)}"
    if parsed.is_suffix and core.startswith("*."):
        return rf"^.+\.{_regex_escape_domain(core[2:])}$"
    body = _regex_escape_domain(core)
    if parsed.is_suffix:
        return rf"(^|\.){body}$"
    return rf"^{body}$"


def _rule_kind(p: Parsed) -> str:
    if p.is_ip:
        return "ip_cidr"
    if p.is_start and p.has_end and WILDCARD not in p.core:
        return "domain"
    if (p.is_regexp or p.is_start or p.is_substring or p.suffix_loose
            or WILDCARD in p.core or (p.is_suffix and p.core.startswith("*."))):
        return "domain_regex"
    if not p.is_suffix:
        return "domain"
    return "domain_suffix"


def _dedupe_subdomains(domains: set[str]) -> set[str]:
    domain_set = set(domains)
    kept = set()
    for d in domains:
        parts = d.split(".")
        covered = any(".".join(parts[i:]) in domain_set for i in range(1, len(parts)))
        if not covered:
            kept.add(d)
    return kept


def _rule_signature(p: Parsed) -> tuple:
    return (
        p.is_exclude, p.is_suffix, p.is_start, p.has_end, p.is_substring,
        p.suffix_loose, p.is_regexp, p.is_important, p.is_ip,
        p.core,
        tuple(sorted(p.query_types)), tuple(sorted(p.query_types_exclude)),
        tuple(sorted(p.ports)), tuple(sorted(p.source_ip_cidrs)),
        tuple(sorted(p.deny_allow)),
    )


def _mod_key(p: Parsed):
    qt = tuple(sorted(p.query_types))
    qtx = tuple(sorted(p.query_types_exclude))
    ports = tuple(sorted(p.ports))
    src = tuple(sorted(p.source_ip_cidrs))
    den = tuple(sorted(p.deny_allow))
    if qt or qtx or ports or src or den:
        return (qt, qtx, ports, src, den)
    return None


def build_rules(parsed_list: list[Parsed]) -> list[dict]:
    groups: dict[tuple, dict] = {}
    for p in parsed_list:
        gkey = (p.is_important, p.is_exclude, _rule_kind(p), _mod_key(p))
        g = groups.setdefault(gkey, {"kind": None, "values": []})
        g["kind"] = _rule_kind(p)
        g["values"].append(p)

    def make_rule(g: dict) -> dict:
        kind, values = g["kind"], g["values"]
        if kind == "domain_regex":
            r = {"domain_regex": sorted({_to_regex(v) for v in values})}
        elif kind == "ip_cidr":
            r = {"ip_cidr": sorted({v.core for v in values})}
        else:
            field_name = "domain" if kind == "domain" else "domain_suffix"
            values_set = {v.core for v in values}
            if field_name == "domain_suffix":
                values_set = _dedupe_subdomains(values_set)
            r = {field_name: sorted(values_set)}
        p = values[0]
        if p.query_types:
            r["query_type"] = sorted(p.query_types)
        if p.query_types_exclude:
            r = {"type": "logical", "mode": "and", "rules": [
                {"invert": True, "query_type": sorted(p.query_types_exclude)},
                r,
            ]}
        if p.ports:
            r["port"] = sorted(p.ports)
        if p.source_ip_cidrs:
            r["source_ip_cidr"] = sorted(p.source_ip_cidrs)
        if p.deny_allow:
            r = {"type": "logical", "mode": "and", "rules": [
                {"invert": True, "domain_suffix": sorted(p.deny_allow)},
                r,
            ]}
        return r

    def merged(gs: list[dict]) -> list[dict]:
        plain_fields: dict = {}
        logical_rules: list[dict] = []
        for g in gs:
            key = _mod_key(g["values"][0])
            rule = make_rule(g)
            if rule.get("type") == "logical":
                logical_rules.append(rule)
                continue
            for field_name, values in rule.items():
                plain_fields.setdefault(key, {}).setdefault(field_name, []).extend(values)
        out = [{k: sorted(set(v)) for k, v in d.items()}
               for d in plain_fields.values()]
        return out + logical_rules

    def wrap_or(gs: list[dict]) -> dict:
        rules = merged(gs)
        if len(rules) == 1:
            return rules[0]
        return {"type": "logical", "mode": "or", "rules": rules}

    plain, excl, imp, imp_excl = [], [], [], []
    for gkey, g in groups.items():
        is_imp, is_exc = gkey[0], gkey[1]
        (imp_excl if is_imp and is_exc else
         imp if is_imp else
         excl if is_exc else plain).append(g)

    never = {"domain": ["__singbox_never_match__"]}
    current: Optional[dict] = wrap_or(plain) if plain else None
    if excl:
        current = {"type": "logical", "mode": "and",
                   "rules": [{"invert": True, **wrap_or(excl)}, current or never]}
    if imp:
        current = {"type": "logical", "mode": "or",
                   "rules": [wrap_or(imp), current or never]}
    if imp_excl:
        current = {"type": "logical", "mode": "and",
                   "rules": [{"invert": True, **wrap_or(imp_excl)}, current or never]}
    return [current] if current else []


def convert(text: str, *, source: str = "auto") -> dict:
    if source not in ("adguard", "hosts", "auto"):
        raise ValueError(f"未知 source: {source}")
    parsed: list[Parsed] = []
    ignored: list[str] = []
    badfilter_keys: set = set()
    for raw in text.splitlines():
        p = parse_line(raw)
        if p is None:
            continue
        if p.ignored_reason:
            ignored.append(p.ignored_reason)
            continue
        if p.is_badfilter:
            badfilter_keys.add(_rule_signature(p))
            continue
        if source != "auto":
            p.source = source
        parsed.append(p)
    if badfilter_keys:
        kept = [p for p in parsed if _rule_signature(p) not in badfilter_keys]
        if len(kept) != len(parsed):
            parsed = kept
    rules = build_rules(parsed)
    return {"version": 3, "rules": rules, "_ignored": ignored}


_DOMAIN_FIELDS = ("domain", "domain_suffix", "domain_regex")


def _cond_key(rule: dict) -> str:
    cond = {k: v for k, v in rule.items() if k not in _DOMAIN_FIELDS}
    return json.dumps(cond, sort_keys=True, ensure_ascii=False)


def _domain_covered(domain: str, suffixes: set[str]) -> bool:
    parts = domain.split(".")
    return any(".".join(parts[i:]) in suffixes for i in range(len(parts)))


def _or_scopes(rules: list[dict]) -> list[list[dict]]:
    scopes = [rules]
    for r in rules:
        if r.get("type") == "logical" and r.get("mode") == "or" and not r.get("invert"):
            scopes.extend(_or_scopes(r.get("rules", [])))
    return scopes


def _collect_domain_sets(rules: list[dict], positive: dict[str, set[str]],
                         excluded: set[str]) -> None:
    for r in rules:
        if r.get("type") == "logical":
            if r.get("invert"):
                _collect_domain_sets(r.get("rules", []), {}, excluded)
            else:
                _collect_domain_sets(r.get("rules", []), positive, excluded)
            continue
        if r.get("invert"):
            for field in _DOMAIN_FIELDS:
                excluded.update(r.get(field, []))
            continue
        for s in r.get("domain_suffix", []):
            positive.setdefault(_cond_key(r), set()).add(s)


def prune_redundant_domains(rules: list[dict]) -> list[dict]:
    positive: dict[str, set[str]] = {}
    excluded: set[str] = set()
    _collect_domain_sets(rules, positive, excluded)

    for scope in _or_scopes(rules):
        for r in list(scope):
            if r.get("type") == "logical" or r.get("invert") or not r.get("domain"):
                continue
            sufs = positive.get(_cond_key(r))
            if not sufs:
                continue
            kept = [d for d in r["domain"]
                    if _domain_covered(d, excluded) or not _domain_covered(d, sufs)]
            if len(kept) == len(r["domain"]):
                continue
            if kept:
                r["domain"] = kept
            else:
                scope.remove(r)
    return rules


def _merge_dedupe_texts(texts: list[str]) -> str:
    seen: set[str] = set()
    out: list[str] = []
    for text in texts:
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped in seen:
                continue
            seen.add(stripped)
            out.append(stripped)
    return "\n".join(out) + ("\n" if out else "")


def convert_all(adguard_sources: list[tuple[str, str]],
                hosts_sources: list[tuple[str, str]]) -> dict:
    per_source: dict = {"adguard": {}, "hosts": {}}
    ignored: list[str] = []
    for name, text in adguard_sources:
        r = convert(text, source="adguard")
        per_source["adguard"][name] = r["rules"]
        ignored.extend(r["_ignored"])
    for name, text in hosts_sources:
        r = convert(text, source="hosts")
        per_source["hosts"][name] = r["rules"]
        ignored.extend(r["_ignored"])

    merged: dict = {}
    texts = [t for _, t in adguard_sources] + [t for _, t in hosts_sources]
    if texts:
        text = _merge_dedupe_texts(texts)
        rules = prune_redundant_domains(convert(text, source="auto")["rules"])
        if rules:
            merged["adguard"] = {"text": text, "rules": rules}
    return {"per_source": per_source, "merged": merged, "_ignored": ignored}


def write_output_tree(out_dir: Path, result: dict,
                      adguard_sources: list[tuple[str, str]],
                      hosts_sources: list[tuple[str, str]]) -> None:
    out = out_dir
    out.mkdir(parents=True, exist_ok=True)
    for kind, srcs in (("adguard", adguard_sources), ("hosts", hosts_sources)):
        for name, text in srcs:
            p = out / "sources" / kind / name
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"written: {p}", file=sys.stderr)
    for name, m in result["merged"].items():
        d = out / "merged" / name
        d.mkdir(parents=True, exist_ok=True)
        out_name = f"adblock_{name}"
        (d / f"{out_name}.txt").write_text(m["text"], encoding="utf-8")
        (d / f"{out_name}.json").write_text(
            json.dumps({"version": 3, "rules": m["rules"]},
                       indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8")
        print(f"written: {d / f'{out_name}.txt'} / {d / f'{out_name}.json'}", file=sys.stderr)


def _check_name_conflicts(adguard_sources: list[tuple[str, str]],
                          hosts_sources: list[tuple[str, str]]) -> list[str]:
    errors: list[str] = []
    for kind, srcs in (("adguard", adguard_sources), ("hosts", hosts_sources)):
        stems = [Path(n).stem for n, _ in srcs]
        dupes = sorted({s for s in stems if stems.count(s) > 1})
        if dupes:
            errors.append(f"{kind}: {dupes}")
    return errors


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--adguard", type=Path, action="append", default=[], metavar="FILE",
                    help="AdGuard 规则文件（可重复指定多个）")
    ap.add_argument("--hosts", type=Path, action="append", default=[], metavar="FILE",
                    help="hosts 文件（可重复指定多个）")
    ap.add_argument("-o", "--output-dir", type=Path, default=None,
                    help="输出目录：sources/ 原始文件、merged/ 合并去重")
    args = ap.parse_args()
    if not args.adguard and not args.hosts:
        ap.error("至少需要一个 --adguard 或 --hosts 输入文件")
    adguard_sources = [(p.name, p.read_text(encoding="utf-8-sig")) for p in args.adguard]
    hosts_sources = [(p.name, p.read_text(encoding="utf-8-sig")) for p in args.hosts]
    errors = _check_name_conflicts(adguard_sources, hosts_sources)
    if errors:
        ap.error(f"同类输入文件重名（sources/ 副本会互相覆盖）: {errors}（请改名）")
    result = convert_all(adguard_sources, hosts_sources)
    for reason in result["_ignored"]:
        print(f"# 丢弃: {reason}", file=sys.stderr)
    if args.output_dir:
        write_output_tree(args.output_dir, result, adguard_sources, hosts_sources)
    else:
        prod = next(iter(result["merged"].values()), None)
        if prod is None:
            print("# 无有效规则可输出（全部输入行均被忽略）", file=sys.stderr)
            return
        print(json.dumps({"version": 3, "rules": prod["rules"]}, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
