# expect: 反序列化 确证
import ruamel.yaml

def view():
    raw = request.json
    ruamel.yaml.load(raw)
