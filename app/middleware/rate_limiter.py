import time
from upstash_redis import Redis
from app.config import settings

_redis_client: Redis | None = None

#Instead of creating a new connection on every request, it checks whether _redis_client already exists.
def get_redis_client() -> Redis:
    global _redis_client

    if _redis_client is None:
        _redis_client = Redis(url=settings.upstash_redis_url, token=settings.upstash_redis_token)

    return _redis_client

class RateLimiter:
    def __init__(self, max_requests: int, window_seconds: int = 60):
        self.max_requests = max_requests
        self.window_seconds = window_seconds

    def is_allowed(self, key: str) -> tuple[bool, int, int]:
        client = get_redis_client()

        now = time.time() #The exact current timestamp
        window_start = now - self.window_seconds 

        pipe = client.pipeline()
        pipe.zremrangebyscore(key, 0, window_start) #Deletes all request entries older than window_start. Expired requests are cleaned up immediately.
        pipe.zadd(key, {str(now): now}) #Records the current request timestamp in the set.
        pipe.zcard(key) # Counts the total number of remaining items in the set
        pipe.expire(key, self.window_seconds) # Sets a time-to-live (TTL) on the entire key so idle keys don't clutter Redis memory forever.
        results = pipe.exec() # Sends the batch to Redis

        request_count: int = results[2] 
        remaining = max(0, self.max_requests - request_count)
        allowed = request_count <= self.max_requests

        return allowed, remaining, request_count
    
# Creates a unique key per IP and route
# Use case: Stop an attacker on a single IP from guessing passwords 1,000 times a minute on the /login route.
def is_allowed_ip(ip: str, route: str, limit: int, window_seconds: int) -> tuple[bool, int, int]:
    limiter = RateLimiter(max_requests=limit, window_seconds=window_seconds)
    key = f"rate_limit:ip:{ip}:{route}"
    return limiter.is_allowed(key)

# Creates a user-specific key
# Use case: John has a logged-in account. Even if John switches from Wi-Fi to mobile data (changing his IP), his user account still can't exceed 20 queries a minute.
def is_allowed_user( user_id: str, limit: int = 20, window_seconds: int = 60) -> tuple[bool, int, int]:
    limiter = RateLimiter(max_requests=limit, window_seconds=window_seconds)
    key = f"rate_limit:user:{user_id}"
    return limiter.is_allowed(key)

# ===================================================================================================
# User Request Arrives
#        │
#        ▼
# Generate Redis Key (e.g., "rate_limit:user:42")
#        │
#        ▼
# Redis Pipeline:
#   1. Drop entries older than (now - 60s)
#   2. Add current timestamp
#   3. Count remaining entries
#   4. Reset TTL
#        │
#        ▼
# Is count <= limit?
#  ├── Yes ──> allowed = True  ──> Process RAG query
#  └── No  ──> allowed = False ──> Return HTTP 429 (Too Many Requests)