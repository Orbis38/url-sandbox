"""Host ports for live (VNC) sessions, leased atomically in Redis.

Each port is a key `vnc_port:<port>` holding the owning task id, created with SET NX and an
expiry, so two workers can never take the same port and a crashed worker's lease ends by
itself. Capacity is explicit: when every port (or the configured session limit) is taken,
the caller gets NoVncPort instead of a port that is already in use.
"""
from os import environ
from redis import Redis
from shared.settings import json_settings

PORT_RANGE = range(6080, 6101)
KEY = 'vnc_port:{}'

# release only a lease the caller still owns
_RELEASE = """
if redis.call('get', KEYS[1]) == ARGV[1] then
    return redis.call('del', KEYS[1])
end
return 0
"""

_CLIENT = None


class NoVncPort(RuntimeError):
    pass


def client():
    global _CLIENT
    if _CLIENT is None:
        _CLIENT = Redis.from_url(json_settings[environ.get('project_env', 'docker')]['redis_settings'])
    return _CLIENT


def settings():
    return json_settings[environ.get('project_env', 'docker')]


def lease_seconds(parsed=None):
    '''
    a lease outlives the longest possible session (initial analysis plus absolute lifetime)
    '''
    config = settings()
    analyzer = int((parsed or {}).get('analyzer_timeout', 120) or 120)
    return analyzer + 90 + int(config.get('interactive_max_lifetime', 1800)) + 120


def leased_ports(redis=None):
    redis = redis or client()
    taken = {}
    for port in PORT_RANGE:
        owner = redis.get(KEY.format(port))
        if owner:
            taken[port] = owner.decode() if isinstance(owner, bytes) else owner
    return taken


# count and take in one atomic step: concurrent workers can exceed neither the session
# limit nor share a port. ARGV: task, ttl, limit, then the candidate ports.
# ARGV: task, ttl, limit, then every port of the range; KEYS-free so it also runs on mocks.
# A port prefixed with '-' is published by Docker without a lease: never handed out.
_ACQUIRE = """
local used = 0
for i = 4, #ARGV do
    local port = string.gsub(ARGV[i], '^-', '')
    if redis.call('exists', 'vnc_port:' .. port) == 1 then used = used + 1 end
end
if used >= tonumber(ARGV[3]) then return -1 end
for i = 4, #ARGV do
    if string.sub(ARGV[i], 1, 1) ~= '-' then
        if redis.call('set', 'vnc_port:' .. ARGV[i], ARGV[1], 'NX', 'EX', tonumber(ARGV[2])) then
            return tonumber(ARGV[i])
        end
    end
end
return 0
"""


def acquire(task, ttl, bound_ports=(), redis=None):
    '''
    lease a free port for task, counting and taking in one atomic step (concurrent workers
    can exceed neither the session limit nor share a port). bound_ports are host ports
    Docker already publishes; they are skipped.
    '''
    redis = redis or client()
    limit = int(settings().get('max_concurrent_vnc', 5))
    ports = [('-{}' if port in bound_ports else '{}').format(port) for port in PORT_RANGE]
    result = int(redis.eval(_ACQUIRE, 0, task, int(ttl), limit, *ports))
    if result == -1:
        raise NoVncPort(f'All {limit} live sessions are in use; try again when one ends')
    if result == 0:
        raise NoVncPort('No free host port for a live session')
    return result


def release(port, task, redis=None):
    if not port or not task:
        return False
    try:
        redis = redis or client()
        return bool(redis.eval(_RELEASE, 1, KEY.format(int(port)), task))
    except Exception:
        return False


def release_task(task, redis=None):
    '''
    release whatever port this task holds (used when its container is gone)
    '''
    try:
        redis = redis or client()
        for port, owner in leased_ports(redis).items():
            if owner == task:
                release(port, task, redis)
    except Exception:
        pass
