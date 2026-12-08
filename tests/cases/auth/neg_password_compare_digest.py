# expect: 无确证（hmac.compare_digest 恒定时间比较）
import hmac

def verify(password, candidate):
    if hmac.compare_digest(password, candidate):
        return True
    return False
