# expect: 反序列化 确证
import cPickle

def view():
    raw = request.headers.get("X")
    cPickle.loads(raw)
