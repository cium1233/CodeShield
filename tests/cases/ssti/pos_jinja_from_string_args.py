# expect: SSTI 确证
from jinja2 import Environment

def view():
    raw = request.args.get("q")
    Environment().from_string(raw)
