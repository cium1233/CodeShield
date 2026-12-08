# expect: 弱哈希 规则命中
import hashlib

def checksum(data):
    return hashlib.sha1(data).hexdigest()
