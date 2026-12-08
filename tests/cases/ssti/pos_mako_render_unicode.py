# expect: SSTI 确证
from mako.template import Template

def view():
    t = request.form.get("t")
    Template(t).render_unicode()
