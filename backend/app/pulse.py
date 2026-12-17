import redis
import time

cache = redis.Redis(host="redis", socket_timeout=1, socket_connect_timeout=1)
deadline = 0


def beat(key):
    global deadline
    if time.monotonic() < deadline:
        return
    deadline = time.monotonic() + 10
    try:
        cache.set("pulse:" + key, 1, ex=60)
    except redis.RedisError:
        pass
