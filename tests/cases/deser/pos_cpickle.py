# expect: 反序列化 确证
import cPickle

def view():
    raw = request.body
    cPickle.loads(raw)
