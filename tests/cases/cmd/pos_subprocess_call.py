# expect: 命令注入 确证
import subprocess

def view():
    u = request.form.get("u")
    subprocess.call("ping " + u, shell=True)
