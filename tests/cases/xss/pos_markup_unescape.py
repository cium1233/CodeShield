# expect: XSS 规则命中（Markup 关闭转义）
from markupsafe import Markup

def view():
    name = request.args.get("name")
    return Markup("<b>" + name + "</b>")
