# expect: SSTI 确证
from jinja2 import Template

def view():
    t = request.args.get("t")
    Template(t).render()
