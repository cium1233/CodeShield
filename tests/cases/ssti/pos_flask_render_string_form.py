# expect: SSTI 确证
from flask import render_template_string

def view():
    raw = request.form.get("f")
    render_template_string(raw)
