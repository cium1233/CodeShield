# expect: 命令注入 确证
import subprocess

def view():
    n = request.args.get("n")
    subprocess.check_output(f"whoami {n}", shell=True)
