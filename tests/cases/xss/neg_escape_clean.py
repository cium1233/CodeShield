# expect: 无确证（escape 转义后输出，属防护写法）
from markupsafe import escape
from flask import Response

def view():
    name = request.args.get("name")
    return Response("<h1>Hello " + escape(name) + "</h1>")
