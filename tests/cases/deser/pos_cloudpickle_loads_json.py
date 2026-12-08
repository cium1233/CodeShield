# expect: 反序列化 确证
import cloudpickle

def view():
    raw = request.json
    cloudpickle.loads(raw)
