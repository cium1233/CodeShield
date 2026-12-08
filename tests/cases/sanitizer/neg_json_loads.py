# expect: 不应确证（json.loads 安全加载）
import json
import pickle

def view():
    raw = request.data
    data = json.loads(raw)
    pickle.loads(str(data))
