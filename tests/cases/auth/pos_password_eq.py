# expect: 认证会话缺陷 确证
def verify(password, candidate):
    if password == candidate:
        return True
    return False
