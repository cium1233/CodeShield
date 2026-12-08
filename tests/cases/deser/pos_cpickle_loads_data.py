# expect: 反序列化 确证
import cPickle

def view():
    raw = request.data
    cPickle.loads(raw)
