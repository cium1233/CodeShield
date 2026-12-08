# expect: 反序列化 确证
import ruamel.yaml

def view():
    raw = request.cookies.get("c")
    ruamel.yaml.load(raw)
