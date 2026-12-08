# expect: SSTI 确证
from mako.template import Template

def view():
    raw = request.form.get("f")
    Template(raw).render()
