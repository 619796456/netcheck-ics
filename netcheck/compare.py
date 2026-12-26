"""多站标准化比对：黄金模板 vs 一条线多站配置。
全站一致项（模板）：链路数、NTP/syslog/SNMPv3/SSH 等服务、VLAN 集合。
各站变量（不判偏离）：站名、接口 IP、对端地址。
输出每站偏离清单：少链路 / 多余非标准 / 参数漂移。
"""
import json

DEFAULT_TEMPLATE = {
    "expected_links": 4,
    "required_services": ["ssh", "snmp_v3", "syslog", "ntp"],
    "forbidden_services": ["telnet", "http", "snmp_community"],
    "expected_vlans": [],
    "require_description": True,
}


def load_template(path=None):
    if not path:
        return dict(DEFAULT_TEMPLATE)
    with open(path, encoding="utf-8") as f:
        tpl = dict(DEFAULT_TEMPLATE)
        tpl.update(json.load(f))
        return tpl


def compare_stations(stations, template=None):
    """stations: [(站名, Parsed)] -> [{station, deviations:[...], ok:bool}]"""
    tpl = template or DEFAULT_TEMPLATE
    results = []
    # 全站 VLAN 多数集，用于漂移判断
    vlan_sets = [set(p.vlans) for _, p in stations if p.vlans]
    majority_vlans = set()
    if vlan_sets:
        for v in set().union(*vlan_sets):
            if sum(v in s for s in vlan_sets) > len(vlan_sets) / 2:
                majority_vlans.add(v)
    for name, p in stations:
        dev = []
        links = p.active_links
        exp = tpl["expected_links"]
        if len(links) < exp:
            dev.append({"type": "少链路", "level": "优先",
                        "detail": f"标准 {exp} 条链路，实际 {len(links)} 条（{[i.name for i in links]}）"})
        elif len(links) > exp:
            dev.append({"type": "多余链路", "level": "建议",
                        "detail": f"标准 {exp} 条链路，实际 {len(links)} 条，核对多余接口"})
        for svc in tpl["required_services"]:
            if not p.services.get(svc):
                dev.append({"type": "缺标准服务", "level": "建议",
                            "detail": f"未检测到标准服务 {svc}"})
        for svc in tpl["forbidden_services"]:
            if p.services.get(svc):
                dev.append({"type": "非标准服务", "level": "优先",
                            "detail": f"开启了禁止服务 {svc}"})
        if tpl["require_description"]:
            for i in links:
                if not i.description:
                    dev.append({"type": "参数漂移", "level": "提示",
                                "detail": f"接口 {i.name} 无描述（标准要求写对端）"})
        exp_vlans = set(tpl["expected_vlans"]) or majority_vlans
        if exp_vlans and set(p.vlans) != exp_vlans:
            dev.append({"type": "参数漂移", "level": "建议",
                        "detail": f"VLAN {sorted(p.vlans)} 与标准 {sorted(exp_vlans)} 不一致"})
        if not p.complete:
            dev.append({"type": "采集不完整", "level": "优先",
                        "detail": "配置采集不完整，比对结论不可靠"})
        results.append({"station": name, "hostname": p.hostname, "vendor": p.vendor,
                        "links": len(links), "deviations": dev, "ok": not dev})
    return results
