# expect: SSTI 确证
from jinja2 import Environment

def view():
    raw = request.form.get("f")
    Environment().from_string(raw)
