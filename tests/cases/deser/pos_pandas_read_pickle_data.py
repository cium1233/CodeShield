# expect: 反序列化 确证
import pandas as pd

def view():
    raw = request.data
    pd.read_pickle(raw)
