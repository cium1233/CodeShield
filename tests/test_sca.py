# -*- coding: utf-8 -*-
"""SCA 依赖比对与增量缓存的最小测试验证（不依赖 rules.json）。"""
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import sca
import scan_cache


def main():
    d = tempfile.mkdtemp()
    with open(os.path.join(d, "requirements.txt"), "w", encoding="utf-8") as f:
        # 旧版应命中；新版不命中；无精确版本不臆断
        f.write("requests==2.28.1\nurllib3==1.26.0\nflask==2.3.3\nclick>=8.0\n")

    deps = sca.collect_dependencies(d)
    assert "requests" in deps and "urllib3" in deps, "依赖未被解析"
    hits = {h["dep"]["name"]: h["vuln"]["fixed"] for h in sca.match_vulns(deps)}
    assert "requests" in hits, "旧版 requests 应命中漏洞"
    assert "urllib3" in hits, "旧版 urllib3 应命中漏洞"
    assert "flask" not in hits, "新版 flask 不应命中"
    findings = sca.run_sca(d)
    assert any(f["vuln"] == "依赖漏洞" for f in findings), "未产出依赖漏洞 finding"
    print(f"[OK] SCA 命中 {len(findings)} 条依赖漏洞: {[f['label'] for f in findings]}")

    # 增量缓存：未变复用，改动/签名变化失效
    cache = {"schema": scan_cache.SCHEMA, "projects": {}}
    fp = {"m": 1, "s": 10}
    scan_cache.store(cache, d, "a.py", fp, "sig-x", [{"vuln": "x"}])
    assert scan_cache.lookup(cache, d, "a.py", fp, "sig-x") == [{"vuln": "x"}], "未命中缓存"
    assert scan_cache.lookup(cache, d, "a.py", {"m": 2, "s": 10}, "sig-x") is None, "指纹变化应失效"
    assert scan_cache.lookup(cache, d, "a.py", fp, "sig-y") is None, "规则签名变化应失效"
    print("[OK] 增量缓存：命中复用、指纹/签名变化正确失效")

    print("[OK] SCA 与缓存测试通过")


if __name__ == "__main__":
    main()
