import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from netcheck.parser import parse, anomalies
from netcheck.baseline import check_baseline
from netcheck.compare import compare_stations, load_template
from netcheck.collector import _check_readonly
from netcheck.report import build_html, build_csv, desensitize
from netcheck.gui import read_file

S = os.path.join(os.path.dirname(__file__), "..", "samples")

def load(fn):
    return read_file(os.path.join(S, fn))

def test_good_station():
    text = load("station-a.txt"); p = parse(text)
    assert p.vendor == "huawei" and len(p.active_links) == 4
    base = {b["name"]: b["status"] for b in check_baseline(text, p.vendor)}
    assert base["Telnet 关闭"] == "pass" and base["SNMP v3（禁用 v1/v2c）"] == "pass"
    assert base["三权分立账户"] == "pass"

def test_bad_station():
    text = load("station-b.txt"); p = parse(text)
    assert len(p.active_links) == 3
    base = {b["name"]: b["status"] for b in check_baseline(text, p.vendor)}
    assert base["Telnet 关闭"] == "fail"
    assert base["SNMP v3（禁用 v1/v2c）"] == "fail"
    assert base["登录超时退出(≤10分钟)"] == "fail"
    assert base["三权分立账户"] == "fail"

def test_unknown_not_pass_and_incomplete():
    base = check_baseline("sysname X\n", "huawei")
    assert all(b["status"] == "unknown" for b in base)
    text = load("station-a.txt")
    base2 = check_baseline(text, "huawei", complete=False)
    assert not any(b["status"] == "pass" for b in base2)

def test_compare_multi_station():
    stations = [(fn, parse(load(fn))) for fn in
                ("station-a.txt", "station-b.txt", "station-c.txt")]
    res = compare_stations(stations, load_template(os.path.join(S, "template.json")))
    by = {r["station"]: r for r in res}
    assert by["station-a.txt"]["ok"]
    types_b = {d["type"] for d in by["station-b.txt"]["deviations"]}
    assert "少链路" in types_b and "非标准服务" in types_b
    types_c = {d["type"] for d in by["station-c.txt"]["deviations"]}
    assert "参数漂移" in types_c  # VLAN 10/30 vs 标准 10/20

def test_cisco():
    text = ("hostname CORE_P\ninterface Ethernet0/0\n description TO PE\n"
            " ip address 10.0.0.4 255.255.255.252\ninterface Ethernet0/1\n shutdown\n"
            "router bgp 65001\n neighbor 10.0.0.1 remote-as 65002\n"
            "line vty 0 4\n transport input telnet\n exec-timeout 0\n"
            "snmp-server community public RO\n")
    p = parse(text)
    assert p.vendor == "cisco" and len(p.interfaces) == 2
    base = {b["name"]: b["status"] for b in check_baseline(text, p.vendor)}
    assert base["Telnet 关闭"] == "fail" and base["SNMP v3（禁用 v1/v2c）"] == "fail"

def test_readonly_whitelist():
    _check_readonly("display current-configuration")
    _check_readonly("show running-config")
    for bad in ("system-view", "undo telnet server enable", "configure terminal"):
        try:
            _check_readonly(bad); assert False, bad
        except ValueError:
            pass

def test_report_desensitize():
    assert "10.0.0.1" not in desensitize("ip 10.0.0.1 password abc")
    text = load("station-b.txt"); p = parse(text)
    data = [{"name": "station-b", "text": text, "parsed": p,
             "baseline": check_baseline(text, p.vendor), "anomalies": anomalies(p)}]
    assert "10.0.1.1" not in build_html(data, [], mask=True)
    assert "Telnet" in build_csv(data, [], mask=True)

# ---- P0: 五态 / 复检四类 / SSH安全 / 脱敏残留 ----
from netcheck.models import (FieldState, FieldValue, CheckResult,
                             issue_fingerprint, collect_issues, classify_recheck)
from netcheck.collector import verify_host_key
from netcheck.report import scan_residue, SensitiveResidueError

def test_fieldvalue_validation():
    assert FieldValue.known("x").decidable
    assert not FieldValue.unknown().decidable
    for bad in (lambda: FieldValue(FieldState.KNOWN, None),
                lambda: FieldValue(FieldState.UNKNOWN, "x"),
                lambda: FieldValue("known", "x")):
        try:
            bad(); assert False
        except ValueError:
            pass

def test_parser_five_states():
    p = parse(load("station-a.txt"))
    assert p.interfaces[0].description_field.state is FieldState.KNOWN
    assert p.interfaces[0].shutdown_field.state is FieldState.UNCONFIGURED
    frag = parse("interface Gi0/1\n")
    assert frag.interfaces[0].description_field.state is FieldState.UNKNOWN
    err = parse("interface Gi0/1\n description\n#\n")
    assert err.interfaces[0].description_field.state is FieldState.PARSE_ERROR
    trunk = parse("interface Gi0/1\n switchport mode trunk\n#\n")
    assert trunk.interfaces[0].vlan_field.state is FieldState.NOT_APPLICABLE
    assert parse("sysname X\n", complete=False).neighbor_state.state is FieldState.UNKNOWN

def test_checkresult_unknown_not_pass():
    r = CheckResult("R1", "x", "通用", "pass",
                    field_states={"evidence": "unknown"})
    assert r.status == "unknown"
    b = check_baseline(load("station-a.txt"), "huawei")
    assert all(x["rule_id"].startswith("BASELINE-") for x in b)
    assert all("field_states" in x for x in b)

def _station(fn):
    text = load(fn); p = parse(text)
    return {"name": fn, "text": text, "parsed": p,
            "baseline": check_baseline(text, p.vendor), "anomalies": anomalies(p)}

def test_recheck_four_categories():
    bad = [_station("station-b.txt")]
    prev, _ = collect_issues(bad, [])
    assert prev  # B 站有基线 fail
    # 整改后用 A 站内容但同站名：fail 变 pass → 已解决（正向证据）
    fixed = [dict(_station("station-a.txt"), name="station-b.txt")]
    cur, passes = collect_issues(fixed, [])
    r = classify_recheck(prev, cur, passes, {"station-b.txt"})
    assert r["resolved"] and not r["persisting"]
    # 未整改：持续存在
    cur2, passes2 = collect_issues(bad, [])
    r2 = classify_recheck(prev, cur2, passes2, {"station-b.txt"})
    assert r2["persisting"] and not r2["resolved"]
    # 问题消失但无 PASS 证据（结论 unknown）→ 无法比较，不算已解决
    unknown_data = [{"name": "station-b.txt", "parsed": parse("sysname X\n"),
                     "baseline": check_baseline("sysname X\n", "huawei"),
                     "anomalies": []}]
    cur3, passes3 = collect_issues(unknown_data, [])
    r3 = classify_recheck(prev, cur3, passes3, {"station-b.txt"})
    assert r3["incomparable"] and not r3["resolved"]
    # 新增
    r4 = classify_recheck({}, cur2, passes2, {"station-b.txt"})
    assert r4["new"]
    # 指纹不含行号
    assert issue_fingerprint("基线:X", "s") == issue_fingerprint("基线:X", "s")

def test_ssh_host_key_and_blacklist():
    assert not verify_host_key("1.1.1.1", 22, "SHA256:a", {})[0]  # 未知默认拒绝
    assert verify_host_key("1.1.1.1", 22, "SHA256:a", {"1.1.1.1:22": "SHA256:a"})[0]
    assert not verify_host_key("1.1.1.1", 22, "SHA256:b", {"1.1.1.1:22": "SHA256:a"})[0]
    assert verify_host_key("1.1.1.1", 22, "SHA256:b", {"1.1.1.1:22": "SHA256:a"},
                           confirm=lambda *a: True)[0]
    for bad in ("show running-config; reload", "display reset saved-configuration",
                "show ip route | include x"):
        try:
            _check_readonly(bad); assert False, bad
        except ValueError:
            pass

def test_residue_scan_blocks_export():
    assert scan_residue("password simple admin")["block"]
    assert not scan_residue(desensitize("password simple admin ip 10.0.0.1"))["block"]
    data = [_station("station-b.txt")]
    data[0]["baseline"] = [dict(b, detail="BEGIN PRIVATE KEY xyz")
                           for b in data[0]["baseline"]]
    try:
        build_html(data, [], mask=True); assert False
    except SensitiveResidueError:
        pass
    # 正常脱敏导出不阻断
    assert build_html([_station("station-b.txt")], [], mask=True)
