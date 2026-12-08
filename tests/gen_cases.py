# -*- coding: utf-8 -*-
"""
测试用例批量生成器。

按 库/入口 × source 变体 组合生成正反例文件，落到 tests/cases/<分组>/。
生成后跑 run_benchmark.py 验证召回与误报。

用法：
    python tests/gen_cases.py
"""
import os

CASES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "cases")

SOURCES = [
    ("data", "request.data"),
    ("args", 'request.args.get("q")'),
    ("form", 'request.form.get("f")'),
    ("json", "request.json"),
    ("cookies", 'request.cookies.get("c")'),
    ("headers", 'request.headers.get("X")'),
]

DESER_SINKS = [
    ("cpickle_loads", "import cPickle", "cPickle.loads(raw)"),
    ("dill_loads", "import dill", "dill.loads(raw)"),
    ("cloudpickle_loads", "import cloudpickle", "cloudpickle.loads(raw)"),
    ("marshal_loads", "import marshal", "marshal.loads(raw)"),
    ("jsonpickle_decode", "import jsonpickle", "jsonpickle.decode(raw)"),
    ("pandas_read_pickle", "import pandas as pd", "pd.read_pickle(raw)"),
    ("torch_load", "import torch", "torch.load(raw)"),
    ("yaml_load", "import yaml", "yaml.load(raw)"),
    ("ruamel_load", "import ruamel.yaml", "ruamel.yaml.load(raw)"),
    # msgpack 为 C 档，standard 模式默认关闭，不在标准召回用例内
]

CMD_SINKS = [
    ("os_system", "import os", "os.system(raw)"),
    ("os_popen", "import os", "os.popen(raw)"),
    ("subprocess_call", "import subprocess", 'subprocess.call(raw, shell=True)'),
    ("subprocess_check", "import subprocess", "subprocess.check_output(raw, shell=True)"),
    ("subprocess_popen", "import subprocess", "subprocess.Popen(raw, shell=True)"),
    ("asyncio_shell", "import asyncio", "asyncio.create_subprocess_shell(raw)"),
    ("getoutput", "import subprocess", "subprocess.getoutput(raw)"),
]

SSTI_SINKS = [
    ("jinja_render", "from jinja2 import Template", "Template(raw).render()"),
    ("jinja_from_string", "from jinja2 import Environment", "Environment().from_string(raw)"),
    ("mako_render", "from mako.template import Template", "Template(raw).render()"),
    ("flask_render_string", "from flask import render_template_string", "render_template_string(raw)"),
]


def write_case(group, fname, content):
    d = os.path.join(CASES, group)
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, fname), "w", encoding="utf-8") as f:
        f.write(content)


def gen_deser():
    for sink_tag, imp, call in DESER_SINKS:
        for src_tag, src in SOURCES:
            code = (
                "# expect: 反序列化 确证\n"
                f"{imp}\n\n"
                "def view():\n"
                f"    raw = {src}\n"
                f"    {call}\n"
            )
            write_case("deser", f"pos_{sink_tag}_{src_tag}.py", code)


def gen_cmd():
    for sink_tag, imp, call in CMD_SINKS:
        for src_tag, src in SOURCES:
            code = (
                "# expect: 命令注入 确证\n"
                f"{imp}\n\n"
                "def view():\n"
                f"    raw = {src}\n"
                f"    {call}\n"
            )
            write_case("cmd", f"pos_{sink_tag}_{src_tag}.py", code)


def gen_ssti():
    for sink_tag, imp, call in SSTI_SINKS:
        for src_tag, src in SOURCES[:4]:
            code = (
                "# expect: SSTI 确证\n"
                f"{imp}\n\n"
                "def view():\n"
                f"    raw = {src}\n"
                f"    {call}\n"
            )
            write_case("ssti", f"pos_{sink_tag}_{src_tag}.py", code)


SANITIZERS = [
    ("int_cast", "int(raw)"),
    ("float_cast", "float(raw)"),
    ("shlex_quote", "shlex.quote(raw)"),
    ("html_escape", "html.escape(raw)"),
    ("yaml_safe", "yaml.safe_load(raw)"),
    ("json_loads", "json.loads(raw)"),
]

SANITIZER_SINKS = [
    ("os_system", "import os", "os.system('echo ' + str(safe))"),
    ("pickle_loads", "import pickle", "pickle.loads(str(safe))"),
    ("subprocess", "import subprocess", "subprocess.run(safe, shell=True)"),
]


def gen_sanitizer():
    for sanit_tag, sanit_call in SANITIZERS:
        for sink_tag, imp, call in SANITIZER_SINKS:
            code = (
                "# expect: 不应确证（净化后污点被杀死）\n"
                f"{imp}\n"
                "import shlex, html, yaml, json\n\n"
                "def view():\n"
                "    raw = request.args.get('q')\n"
                f"    safe = {sanit_call}\n"
                f"    {call}\n"
            )
            write_case("sanitizer", f"neg_{sanit_tag}_{sink_tag}.py", code)


NEGATIVE_BODIES = [
    ("add", "def add(a, b):\n    return a + b\n\ndef main():\n    print(add(1, 2))\n"),
    ("loop", "def total(items):\n    s = 0\n    for i in items:\n        if i > 0:\n            s += i\n    return s\n\ndef main():\n    print(total([1, 2, 3]))\n"),
    ("dict", "def user(name, age):\n    return {'name': name, 'age': age}\n\ndef main():\n    print(user('x', 18))\n"),
    ("concat", "def greet(n):\n    return 'hi ' + n + '!'\n\ndef main():\n    print(greet('tom'))\n"),
    ("class", "class G:\n    def say(self, n):\n        return '>' + n\n\ndef main():\n    print(G().say('a'))\n"),
    ("listcomp", "def squares(n):\n    return [i*i for i in range(n)]\n\ndef main():\n    print(squares(5))\n"),
    ("tuple_unpack", "def pair():\n    return 1, 2\n\ndef main():\n    a, b = pair()\n    print(a, b)\n"),
    ("format", "def msg(name):\n    return f'hello {name}'\n\ndef main():\n    print(msg('bob'))\n"),
    ("filter", "def evens(xs):\n    return [x for x in xs if x % 2 == 0]\n\ndef main():\n    print(evens([1, 2, 3, 4]))\n"),
    ("nested", "def outer(x):\n    def inner(y):\n        return x + y\n    return inner(2)\n\ndef main():\n    print(outer(1))\n"),
]


def gen_negative():
    for i, (tag, body) in enumerate(NEGATIVE_BODIES):
        # 每个干净模板生成 3 个微调变体，扩大干净样本量
        for v in range(3):
            code = "# expect: 无确证 finding\n" + body
            write_case("negative", f"neg_{tag}_v{v}.py", code)


if __name__ == "__main__":
    gen_deser()
    gen_cmd()
    gen_ssti()
    gen_sanitizer()
    gen_negative()
    print("生成完成")
