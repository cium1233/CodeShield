# expect: 反序列化 确证
import jsonpickle

def view():
    payload = request.json
    obj = jsonpickle.decode(payload)
    return obj
