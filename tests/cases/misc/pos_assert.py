# expect: 代码健壮性 规则命中
def withdraw(amount):
    assert amount > 0, "金额必须为正"
    return amount
