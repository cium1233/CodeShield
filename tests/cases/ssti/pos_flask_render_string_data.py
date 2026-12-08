# expect: SSTI 确证
from flask import render_template_string

def view():
    raw = request.data
    render_template_string(raw)
