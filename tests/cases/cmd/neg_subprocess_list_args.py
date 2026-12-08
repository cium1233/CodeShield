# expect: 无确证（subprocess 传参数列表，未启用 shell，属安全形式）
import subprocess


def run():
    name = request.args.get("n")
    subprocess.run(["ls", name])
