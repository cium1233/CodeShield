# expect: SSTI 确证
from flask import render_template_string

def view():
    name = request.args.get("name")
    return render_template_string("Hello " + name)
