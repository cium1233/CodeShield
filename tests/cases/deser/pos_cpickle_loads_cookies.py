# expect: 反序列化 确证
import cPickle

def view():
    raw = request.cookies.get("c")
    cPickle.loads(raw)
