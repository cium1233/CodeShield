# expect: SSTI 确证
from mako.template import Template

def view():
    raw = request.data
    Template(raw).render()
