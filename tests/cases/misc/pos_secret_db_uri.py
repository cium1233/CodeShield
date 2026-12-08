# expect: 硬编码凭证 规则命中
def config():
    db_uri = "mongodb://appuser:SecretPass123@mongo.internal:27017/appdb"
    return db_uri
