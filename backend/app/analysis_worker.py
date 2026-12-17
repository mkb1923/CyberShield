import time
import redis
from .db import connect
from .insights import analyze
from .operations import publish

if __name__ == "__main__":
    db = connect()
    cache = redis.Redis(host="redis", socket_timeout=1, socket_connect_timeout=1)
    from .pulse import beat

    while True:
        beat("insights")
        from .hook import deliver

        deliver(db, cache)
        if analyze(db):
            publish(cache)
        else:
            time.sleep(3)
