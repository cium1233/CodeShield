# expect: 命令注入 确证
import subprocess

def view():
    d = request.args.get("d")
    subprocess.getoutput("date " + d)
