# expect: SSTI 确证
from jinja2 import Template

def view():
    raw = request.form.get("f")
    Template(raw).render()
