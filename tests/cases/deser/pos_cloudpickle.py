# expect: 反序列化 确证
import cloudpickle

def view():
    raw = request.data
    cloudpickle.loads(raw)
