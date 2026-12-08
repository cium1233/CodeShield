# expect: 无确证（显式 shell=False，命令不经过 /bin/sh 解析）
import subprocess


def run():
    name = request.args.get("n")
    subprocess.run(name, shell=False)
