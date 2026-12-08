# expect: 不应确证（html.escape 转义）
import html
import os

def view():
    u = request.args.get("u")
    e = html.escape(u)
    os.system("echo " + e)
