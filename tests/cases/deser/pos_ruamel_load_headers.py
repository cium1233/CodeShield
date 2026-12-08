# expect: 反序列化 确证
import ruamel.yaml

def view():
    raw = request.headers.get("X")
    ruamel.yaml.load(raw)
