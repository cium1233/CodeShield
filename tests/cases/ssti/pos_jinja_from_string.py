# expect: SSTI 确证
from jinja2 import Environment

def view():
    tpl = request.args.get("t")
    env = Environment()
    env.from_string(tpl)
