#!/usr/bin/env python3
"""入口：无参数启动 GUI；--cli 文件... 命令行分析输出 JSON。"""
import json
import sys

from netcheck.parser import parse, anomalies
from netcheck.baseline import check_baseline
from netcheck.compare import compare_stations, load_template
from netcheck.gui import read_file


def cli(paths):
    stations, data = [], []
    for path in paths:
        text = read_file(path)
        p = parse(text)
        stations.append((path, p))
        data.append({"file": path, "hostname": p.hostname, "vendor": p.vendor,
                     "links": len(p.active_links),
                     "baseline": check_baseline(text, p.vendor),
                     "anomalies": anomalies(p)})
    print(json.dumps({"stations": data,
                      "compare": compare_stations(stations, load_template("samples/template.json"))},
                     ensure_ascii=False, indent=2))


if __name__ == "__main__":
    if len(sys.argv) > 2 and sys.argv[1] == "--cli":
        cli(sys.argv[2:])
    else:
        from netcheck.gui import run_gui
        run_gui()
