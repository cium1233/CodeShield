# expect: 反序列化 确证
import jsonpickle

def view():
    raw = request.data
    jsonpickle.decode(raw)
