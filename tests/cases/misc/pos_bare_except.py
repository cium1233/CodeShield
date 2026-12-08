# expect: 代码健壮性 规则命中
def read_file(path):
    try:
        with open(path) as f:
            return f.read()
    except:
        return ""
