__V__ = "2020.V.02.39"

import sys
from os import environ
from pathlib import Path
from urllib.parse import quote

defaultdb = {
    "dbname": "urlsandbox",
    "reportscoll": "reports",
    "filescoll": "files",
    "userscoll": "users",
    "alllogscoll": "alllogs",
    "taskfileslogscoll": "taskfileslogs",
    "taskdblogscoll": "taskdblogs",
    "artifactscoll": "artifacts",
    "loglinescoll": "task_log_lines"
}

# Application (least-privilege) MongoDB account: readWrite on the urlsandbox database only.
MONGO_APP_USER = environ.get('URL_SANDBOX_MONGO_USER', 'urlsandbox_app')


def read_secret(name, default_file):
    '''
    a service credential: from an environment variable, else from a private file mounted by
    Compose (scripts/init_secrets.py creates them). Never hard-coded in source; when missing
    the connection simply fails authentication.
    '''
    value = environ.get(name)
    if value:
        return value.strip()
    filename = environ.get(name + '_FILE', default_file)
    try:
        return Path(filename).read_text().strip()
    except OSError:
        print(f'[settings] {name} is not configured ({filename} unreadable); '
              'run scripts/init_secrets.py on the host', file=sys.stderr, flush=True)
        return ''


MONGO_APP_PASSWORD = read_secret('URL_SANDBOX_MONGO_PASSWORD', '/run/secrets/mongo_app_password')
REDIS_PASSWORD = read_secret('URL_SANDBOX_REDIS_PASSWORD', '/run/secrets/redis_password')

_MONGO_AUTH = '{}:{}@'.format(quote(MONGO_APP_USER, safe=''), quote(MONGO_APP_PASSWORD, safe=''))
_REDIS_URL = 'redis://:{}@url-sandbox_redis:6379/0'.format(quote(REDIS_PASSWORD, safe=''))

json_settings = {
    "docker": {
        "mongo_settings_host": "mongodb",
        "mongo_settings": f"mongodb://{_MONGO_AUTH}mongodb:27017/?authSource={defaultdb['dbname']}",
        "redis_settings": _REDIS_URL,
        "celery_settings": {
            "celery_broker_url": _REDIS_URL,
            "celery_result_backend": _REDIS_URL,
            "name": "tasks"
        },
        "url_timeout": 10,
        "analyzer_timeout": 60,
        "web_mongo": [{
            "ALIAS": "default",
            "DB": defaultdb["dbname"],
            "HOST": f"mongodb://{_MONGO_AUTH}mongodb:27017/{defaultdb['dbname']}?authSource={defaultdb['dbname']}"
        }],
        "logs_folder": "/tmp/urlsandbox/logs/",
        "output_folder": "/tmp/urlsandbox/output/",
        "db_folder": "/tmp/urlsandbox/dbs/",
        "docker_volume_output": "url-sandbox_output",
        "retention_days": 60,
        # live (VNC) sessions running at the same time, across all users
        "max_concurrent_vnc": 5,
        # absolute lifetime of a live session, whatever the activity on it (seconds)
        "interactive_max_lifetime": 1800,
        # admission limits, checked before a task is queued
        "max_active_tasks_per_user": 5,
        "max_active_tasks_total": 25,
        # a task still queued after this long lost its broker message: it is cancelled (seconds)
        "queued_task_expiry": 6 * 3600,
        # what the sandbox browser presents without Tor: the clock and languages of where its
        # traffic leaves (this installation). With Tor the exit country varies: UTC, English.
        "browser_locale": {
            "timezone": environ.get('URL_SANDBOX_TIMEZONE', 'Europe/Rome'),
            "language": environ.get('URL_SANDBOX_LANGUAGE', 'it-IT'),
        },
        "browser_locale_tor": {"timezone": "UTC", "language": "en-US"},
        # resources of each disposable sandbox container
        "box_limits": {
            "mem_limit": "2g",
            "memswap_limit": "2g",
            "shm_size": "512m",
            "pids_limit": 512,
            "nano_cpus": 2_000_000_000
        },
        "task_logs": {
            "box_output": "/output/",
            "sniffer_logs": "-sniffer.logs",
            "analyzer_logs": "-analyzer.logs",
        },
        "worker": {
            "task_time_limit": 300,
            "name": "analyze_url",
            "queue": "analyze_url_queue"
        }
    }
}

meta_users_settings = {
    'db_alias': 'default',
    'collection': defaultdb["userscoll"],
    'strict': False
}
