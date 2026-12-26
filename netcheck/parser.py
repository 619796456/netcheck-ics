"""配置解析：华为 / H3C / 思科。只读解析文本，保留证据行号。"""
import re
from dataclasses import dataclass, field, asdict

from .models import FieldValue, FieldState


@dataclass
class Interface:
    name: str
    ip: str = ""
    description: str = ""
    shutdown: bool = False
    vlan: str = ""
    line: int = 0
    # 五态字段（P0，与旧字段并存兼容）
    description_field: object = None
    shutdown_field: object = None
    vlan_field: object = None
    _closed: bool = False
    _desc_line: int = 0
    _shutdown_line: int = 0
    _shutdown_explicit: bool = False
    _vlan_line: int = 0
    _trunk: bool = False
    _parse_errors: tuple = ()


@dataclass
class Neighbor:
    protocol: str
    peer: str
    detail: str = ""
    line: int = 0


@dataclass
class Parsed:
    vendor: str = "unknown"
    hostname: str = ""
    model: str = ""
    version: str = ""
    interfaces: list = field(default_factory=list)
    vlans: list = field(default_factory=list)
    routes: list = field(default_factory=list)
    neighbors: list = field(default_factory=list)
    acls: list = field(default_factory=list)
    services: dict = field(default_factory=dict)
    line_count: int = 0
    complete: bool = True  # 采集完整性：False 时不得判通过
    neighbor_state: object = None  # FieldValue：邻居采集状态五态

    def to_dict(self):
        d = {k: v for k, v in self.__dict__.items()
             if k not in ("interfaces", "neighbors", "neighbor_state")}
        d["interfaces"] = [
            {"name": i.name, "ip": i.ip, "description": i.description,
             "shutdown": i.shutdown, "vlan": i.vlan, "line": i.line,
             "description_field": i.description_field.to_dict() if i.description_field else None,
             "shutdown_field": i.shutdown_field.to_dict() if i.shutdown_field else None,
             "vlan_field": i.vlan_field.to_dict() if i.vlan_field else None}
            for i in self.interfaces]
        d["neighbors"] = [asdict(n) for n in self.neighbors]
        d["neighbor_state"] = self.neighbor_state.to_dict() if self.neighbor_state else None
        return d

    @property
    def active_links(self):
        """有 IP 且未 shutdown 的接口视为一条链路。"""
        return [i for i in self.interfaces if i.ip and not i.shutdown]


def detect_vendor(text):
    t = text.lower()
    score = {"huawei": 0, "h3c": 0, "cisco": 0}
    for kw in ("stelnet", "sysname", "info-center loghost", "snmp-agent", "ntp-service", "local-user", "display current-configuration", "vlan batch"):
        if kw in t: score["huawei"] += 2
    for kw in ("sysname", "local-user", "snmp-agent", "info-center", "comware", "display current-configuration"):
        if kw in t: score["h3c"] += 1
    if "comware" in t or "h3c" in t: score["h3c"] += 4
    if "huawei" in t or "vrp" in t: score["huawei"] += 4
    for kw in ("hostname", "show running-config", "transport input", "snmp-server", "router bgp", "router ospf", "line vty", "ip route"):
        if kw in t: score["cisco"] += 2
    best = max(score, key=score.get)
    return best if score[best] > 0 else "unknown"


def parse(text, vendor=None, complete=True):
    lines = text.splitlines()
    p = Parsed(vendor=vendor or detect_vendor(text), line_count=len(lines), complete=complete)
    cur = None
    for idx, raw in enumerate(lines, 1):
        s = raw.strip()
        low = s.lower()
        m = re.match(r"(?:sysname|hostname)\s+(\S+)", s, re.I)
        if m: p.hostname = m.group(1)
        m = re.search(r"(?:version|vrp|comware|ios)[^\n]*?(\d+\.\d+[\w.\-]*)", s, re.I)
        if m and not p.version and any(k in low for k in ("version", "vrp", "comware", "ios")):
            p.version = m.group(1)
        if s in ("#", "!") and cur is not None:
            cur._closed = True
            cur = None
        m = re.match(r"interface\s+(\S+)", s, re.I)
        if m:
            if cur is not None:
                cur._closed = True
            cur = Interface(name=m.group(1), line=idx)
            p.interfaces.append(cur)
            vm = re.search(r"vlan(?:if)?(\d+)", m.group(1), re.I)
            if vm: cur.vlan = vm.group(1); cur._vlan_line = idx
            continue
        if cur is not None:
            m = re.search(r"ip address\s+(\d+\.\d+\.\d+\.\d+)", s, re.I)
            if m: cur.ip = m.group(1)
            m = re.match(r"description\s+(.+)", s, re.I)
            if m: cur.description = m.group(1); cur._desc_line = idx
            elif low == "description":
                cur._parse_errors += (("description", idx),)
            if low in ("shutdown", "undo shutdown", "no shutdown"):
                cur.shutdown = low == "shutdown"
                cur._shutdown_explicit = True; cur._shutdown_line = idx
            if re.search(r"switchport mode trunk|port link-type trunk", low):
                cur._trunk = True
            m = re.search(r"(?:port default vlan|switchport access vlan)\s+(\d+)", s, re.I)
            if m: cur.vlan = m.group(1); cur._vlan_line = idx
            elif re.search(r"(?:port default vlan|switchport access vlan)\s+\S+", low):
                cur._parse_errors += (("vlan", idx),)
        m = re.match(r"vlan\s+(?:batch\s+)?([\d\s]+)$", s, re.I)
        if m:
            p.vlans += m.group(1).split()
        m = re.match(r"(?:ip route-static|ip route)\s+(\S+)\s+(\S+)\s+(\S+)", s, re.I)
        if m:
            p.routes.append({"dest": m.group(1), "mask": m.group(2), "next": m.group(3), "line": idx})
        m = re.search(r"peer\s+(\d+\.\d+\.\d+\.\d+)\s+as-number\s+(\d+)", s, re.I)
        if m: p.neighbors.append(Neighbor("BGP", m.group(1), f"AS{m.group(2)}", idx))
        m = re.search(r"neighbor\s+(\d+\.\d+\.\d+\.\d+)\s+remote-as\s+(\d+)", s, re.I)
        if m: p.neighbors.append(Neighbor("BGP", m.group(1), f"AS{m.group(2)}", idx))
        if re.match(r"(?:ospf|router ospf)\b", s, re.I):
            p.neighbors.append(Neighbor("OSPF", s, "", idx))
        if re.match(r"vrrp\b", s, re.I) or "vrrp vrid" in low:
            p.neighbors.append(Neighbor("VRRP", s, "", idx))
        m = re.match(r"(?:acl|ip access-list(?:\s+\w+)?)\s+(\S+)", s, re.I)
        if m: p.acls.append({"name": m.group(1), "line": idx})
    # 管理服务
    t = text.lower()
    p.services = {
        "telnet": bool(re.search(r"(?<!s)telnet server enable|protocol inbound (all|telnet)|transport input (all|telnet)", t)),
        "ssh": bool(re.search(r"stelnet server enable|protocol inbound ssh|transport input ssh|ip ssh", t)),
        "http": bool(re.search(r"http server enable|ip http server(?! secure)", t)),
        "https": bool(re.search(r"http secure-server enable|ip http secure-server", t)),
        "snmp_v3": bool(re.search(r"snmp(?:-agent|-server)?\s+(?:group|user).*v3|snmp-server group \S+ v3", t)),
        "snmp_community": bool(re.search(r"snmp(?:-agent)? community|snmp-server community", t)),
        "syslog": bool(re.search(r"info-center loghost|logging host|logging \d+\.\d+\.\d+\.\d+", t)),
        "ntp": bool(re.search(r"ntp-service|ntp server", t)),
    }
    p.vlans = sorted(set(p.vlans), key=lambda x: int(x) if x.isdigit() else 0)
    _finalize_fields(p)
    return p


def _finalize_fields(p):
    """给接口关键字段填五态；片段（块未闭合）→ UNKNOWN，不误判未配置。"""
    for i in p.interfaces:
        errs = dict(i._parse_errors)
        if i.description:
            i.description_field = FieldValue.known(i.description, i._desc_line)
        elif "description" in errs:
            i.description_field = FieldValue.parse_error(errs["description"])
        elif i._closed:
            i.description_field = FieldValue.unconfigured("接口块完整且无 description")
        else:
            i.description_field = FieldValue.unknown("接口块未闭合，可能是配置片段")
        if i._shutdown_explicit:
            i.shutdown_field = FieldValue.known(i.shutdown, i._shutdown_line)
        elif i._closed:
            i.shutdown_field = FieldValue.unconfigured("块完整且无 shutdown 命令（默认启用）")
        else:
            i.shutdown_field = FieldValue.unknown("块未闭合，shutdown 状态未知")
        if i.vlan:
            i.vlan_field = FieldValue.known(i.vlan, i._vlan_line)
        elif "vlan" in errs:
            i.vlan_field = FieldValue.parse_error(errs["vlan"])
        elif i._trunk:
            i.vlan_field = FieldValue.not_applicable("trunk 口无 access VLAN")
        elif i._closed:
            i.vlan_field = FieldValue.unconfigured("块完整且无 access VLAN")
        else:
            i.vlan_field = FieldValue.unknown("块未闭合，VLAN 未知")
    if p.neighbors:
        p.neighbor_state = FieldValue.known(len(p.neighbors))
    elif p.complete:
        p.neighbor_state = FieldValue.unconfigured("采集完整且无邻居")
    else:
        p.neighbor_state = FieldValue.unknown("采集不完整，邻居状态未知")


def anomalies(p):
    out = []
    for i in p.interfaces:
        if i.shutdown:
            out.append({"level": "提示", "title": f"接口 {i.name} 已 shutdown", "line": i.line,
                        "detail": "确认是否应启用；标准化链路不应 shutdown。"})
        elif i.ip and not i.description:
            out.append({"level": "建议", "title": f"接口 {i.name} 无描述", "line": i.line,
                        "detail": "建议写明对端站名/链路用途，便于巡检。"})
    ips = {}
    for i in p.interfaces:
        if i.ip:
            if i.ip in ips:
                out.append({"level": "优先", "title": f"IP 重复 {i.ip}", "line": i.line,
                            "detail": f"与接口 {ips[i.ip]} 地址相同。"})
            ips[i.ip] = i.name
    if p.services.get("telnet"):
        out.append({"level": "优先", "title": "Telnet 明文管理开启", "line": 0,
                    "detail": "工控网应关闭 Telnet，仅用 SSH。"})
    if p.services.get("http"):
        out.append({"level": "优先", "title": "HTTP 明文管理开启", "line": 0,
                    "detail": "应关闭 HTTP。"})
    return out
