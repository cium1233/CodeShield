# expect: 反序列化 确证
import yaml

def view():
    cfg = request.form.get("cfg")
    yaml.load(cfg)
