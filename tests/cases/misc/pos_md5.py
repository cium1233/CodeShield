# expect: 弱哈希 规则命中
import hashlib

def hash_pw(s):
    return hashlib.md5(s.encode()).hexdigest()
