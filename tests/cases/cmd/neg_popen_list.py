# expect: 无确证（Popen 传参数列表，安全形式）
import subprocess


def run():
    arg = request.args.get("a")
    subprocess.Popen(["git", "log", arg])
