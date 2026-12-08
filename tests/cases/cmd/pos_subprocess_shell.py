# expect: 命令注入 确证
import subprocess

def view():
    name = request.args.get("name")
    subprocess.run(f"echo {name}", shell=True)
