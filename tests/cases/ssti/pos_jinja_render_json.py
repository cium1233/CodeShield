# expect: SSTI 确证
from jinja2 import Template

def view():
    raw = request.json
    Template(raw).render()
