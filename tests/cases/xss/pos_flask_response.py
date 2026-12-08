# expect: XSS 确证
from flask import Response

def view():
    name = request.args.get("name")
    return Response("<h1>Hello " + name + "</h1>")
