"""在线只读采集：SSH 逐台登录，命令白名单（display/show），凭据不落盘。
工控安全：不扫网段、不自动降级 Telnet、不执行任何配置命令；
主机密钥不静默信任（known_hosts 清单 + 指纹确认回调，默认拒绝未知）；
危险词黑名单发送前拦截；连接/命令超时。
"""
import base64
import hashlib
import json
import os
import re

READONLY_COMMANDS = {
    "huawei": ["display current-configuration", "display interface brief",
               "display bgp peer", "display ospf peer brief"],
    "h3c": ["display current-configuration", "display interface brief",
            "display bgp peer", "display ospf peer"],
    "cisco": ["show running-config", "show ip interface brief",
              "show ip bgp summary", "show ip ospf neighbor"],
}

DANGEROUS = re.compile(
    r"\b(configure|system-view|write|reload|reboot|clear|delete|erase|"
    r"undo|shutdown|format|reset|save|commit|set|no)\b", re.I)


def _check_readonly(cmd):
    c = cmd.strip().lower()
    if DANGEROUS.search(c):
        raise ValueError(f"危险命令已拦截: {cmd}")
    if not (c.startswith("display ") or c.startswith("show ")):
        raise ValueError(f"非只读命令已拒绝: {cmd}")
    if any(ch in c for ch in ";|&`$><\n"):
        raise ValueError(f"命令含非法字符已拒绝: {cmd}")


def fingerprint_sha256(key):
    digest = hashlib.sha256(key.asbytes()).digest()
    return "SHA256:" + base64.b64encode(digest).decode().rstrip("=")


def load_known_hosts(path):
    if not path or not os.path.exists(path):
        return {}
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    return data if isinstance(data, dict) else {}


def save_known_host(path, host, port, fingerprint):
    data = load_known_hosts(path)
    data[f"{host}:{port}"] = fingerprint
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)


def verify_host_key(host, port, fingerprint, known_hosts=None, confirm=None):
    """清单匹配放行；未知/变更默认拒绝，仅 confirm 回调返回 True 才放行。"""
    known = (known_hosts or {}).get(f"{host}:{port}")
    if known and known == fingerprint:
        return True, "指纹与清单一致"
    kind = "指纹变更（可能换板/重装，也可能中间人）" if known else "首次连接，未知主机"
    if confirm is not None and confirm(host, port, fingerprint, known):
        return True, f"{kind}，已人工确认"
    return False, f"{kind}，已拒绝连接（指纹 {fingerprint}）"


def collect_via_ssh(host, username, password, vendor="huawei", port=22,
                    timeout=15, known_hosts=None, known_hosts_path=None,
                    confirm_host_key=None):
    """返回 (配置文本, complete)。主机密钥未确认 → 抛错不采集。"""
    try:
        import paramiko
    except ImportError:
        raise RuntimeError("未安装 paramiko，无法在线采集；离线导入不受影响")
    cmds = READONLY_COMMANDS.get(vendor, READONLY_COMMANDS["huawei"])
    for c in cmds:
        _check_readonly(c)
    if known_hosts is None:
        known_hosts = load_known_hosts(known_hosts_path)

    class _Policy(paramiko.MissingHostKeyPolicy):
        def missing_host_key(self, client, hostname, key):
            fp = fingerprint_sha256(key)
            ok, reason = verify_host_key(host, port, fp, known_hosts,
                                         confirm_host_key)
            if not ok:
                raise paramiko.SSHException(reason)
            if known_hosts_path:
                save_known_host(known_hosts_path, host, port, fp)

    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(_Policy())  # 不用 AutoAddPolicy 静默信任
    parts, complete = [], True
    try:
        client.connect(host, port=port, username=username, password=password,
                       timeout=timeout, banner_timeout=timeout,
                       auth_timeout=timeout,
                       look_for_keys=False, allow_agent=False)
        transport = client.get_transport()
        if transport is not None:
            fp = fingerprint_sha256(transport.get_remote_server_key())
            ok, reason = verify_host_key(host, port, fp, known_hosts,
                                         confirm_host_key)
            if not ok:
                raise RuntimeError(reason)
        for cmd in cmds:
            try:
                _, stdout, _ = client.exec_command(cmd, timeout=timeout)
                out = stdout.read().decode("utf-8", "replace")
                parts.append(f"! === {cmd} ===\n{out}")
            except Exception:
                complete = False
    finally:
        client.close()
        password = None
    return "\n".join(parts), complete
