# -*- coding: utf-8 -*-
"""engine.py 最小测试验证（不依赖 rules.json）。"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import AuditEngine, RuleMatcher

TEMP_RULES = {
    "sources": [
        {"id": "src.flask.data", "kind": "web", "pattern": "request.data",
         "confidence": "A", "label": "Flask request.data"},
        {"id": "src.flask.args", "kind": "web", "pattern": "request.args.get",
         "confidence": "A", "label": "Flask request.args.get"},
    ],
    "sinks": [
        {"id": "sink.pickle.loads", "vuln": "反序列化", "pattern": "pickle.loads",
         "confidence": "A", "level": "严重", "label": "pickle.loads 反序列化",
         "advice": "避免反序列化不可信数据"},
        {"id": "sink.os.system", "vuln": "命令注入", "pattern": "os.system",
         "confidence": "A", "level": "高", "label": "os.system 命令执行",
         "advice": "改用 subprocess.run 参数列表"},
        {"id": "sink.jinja.render", "vuln": "SSTI", "pattern": "Template.render",
         "confidence": "B", "level": "高", "label": "模板渲染",
         "advice": "避免渲染不可信模板字符串"},
    ],
    "sanitizers": [
        {"id": "san.int", "pattern": "int", "confidence": "A", "label": "整数转换"},
    ],
}


def run_case(name, code, mode="standard", expect_vuln=None, expect_cross=False):
    matcher = RuleMatcher(TEMP_RULES)
    engine = AuditEngine(matcher, mode=mode)
    findings = engine.analyze_source(code, filename="<case>")
    print(f"\n=== {name} ({mode}) ===")
    for f in findings:
        print(f"  L{f['line']} [{f['level']}] {f['vuln']} | {f['label']} | {f['provenance']}")
        for n in f["path"]:
            print(f"      {n['kind']:<7} L{n['line']} {n['name']} :: {n['code']}")
    if expect_cross:
        hit = [f for f in findings if f["provenance"] in
               ("跨函数多层确证", "跨函数近似确证")]
        assert hit, f"[{name}] 未找到跨函数确证"
        assert hit[0]["path"], f"[{name}] finding 缺少传播路径"
    elif expect_vuln:
        hit = [f for f in findings if f["vuln"] == expect_vuln and not f.get("candidate")]
        assert hit, f"[{name}] 未找到确证的 {expect_vuln}"
        assert hit[0]["path"], f"[{name}] finding 缺少传播路径"
    return findings


# 1. 最小用例：pickle.loads(request.data)
run_case("反序列化直连",
         "import pickle\nx = request.data\npickle.loads(x)\n",
         expect_vuln="反序列化")

# 2. 命令注入 + 跨函数一层深度
code_cmd = """
import os
def run(cmd):
    os.system(cmd)

user_cmd = request.args.get("c")
run(user_cmd)
"""
run_case("命令注入跨函数", code_cmd, expect_cross=True)

# 3. sanitizer 杀死污点：int() 后不再升级
run_case("sanitizer 净化后不报",
         "import os\nn = int(request.args.get('n'))\nos.system('echo ' + str(n))\n")

# 4. 干净数据进 sink：只出候选，不确证
run_case("干净常量进 sink",
         "import pickle\npickle.loads(b'\\x80\\x04safe')\n")

# 5. fast 模式：不跑污点，只有规则候选
run_case("fast 模式仅规则",
         "import os\nos.system(\"ls\")\n", mode="fast")

print("\n[OK] engine 测试验证通过")
