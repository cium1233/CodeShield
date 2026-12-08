# expect: SSTI 确证
from jinja2 import Environment

def view():
    raw = request.json
    Environment().from_string(raw)
