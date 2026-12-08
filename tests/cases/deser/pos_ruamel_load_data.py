# expect: 反序列化 确证
import ruamel.yaml

def view():
    raw = request.data
    ruamel.yaml.load(raw)
