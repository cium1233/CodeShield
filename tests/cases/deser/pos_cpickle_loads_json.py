# expect: 反序列化 确证
import cPickle

def view():
    raw = request.json
    cPickle.loads(raw)
