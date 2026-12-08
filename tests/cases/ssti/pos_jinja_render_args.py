# expect: SSTI 确证
from jinja2 import Template

def view():
    raw = request.args.get("q")
    Template(raw).render()
