# expect: SSTI 确证
from mako.template import Template

def view():
    raw = request.args.get("q")
    Template(raw).render()
