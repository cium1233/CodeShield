# expect: 无确证（bcrypt 校验口令）
import bcrypt

def verify(candidate, hashed):
    if bcrypt.checkpw(candidate.encode(), hashed):
        return True
    return False
