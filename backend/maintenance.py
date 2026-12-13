"""Periodic housekeeping. Never retries jobs; stops a running sandbox only past its maximum lifetime."""
import json
import re
from datetime import datetime, timedelta, timezone
from os import environ, path
from time import sleep, monotonic
from docker import from_env
from shared.mongodbconn import CLIENT
from shared.settings import defaultdb, json_settings
from shared.retention import cleanup_expired_analyses
from shared.safefs import read_task_json, write_task_json
from shared import vncports

BOX_NAME = re.compile(r'^url-sandbox_box_([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$')


def _box_task(container):
    match = BOX_NAME.fullmatch(container.name)
    if not match or container.attrs.get('Config', {}).get('Image') != 'url-sandbox-box':
        return None
    return match.group(1)


def _end_session(output_folder, task):
    '''
    mark the live session of a removed box as ended and free its port lease. The folder was
    written by the sandbox: the metadata is read without following links and replaced
    atomically, so a planted symlink is never written through.
    '''
    task_dir = path.join(output_folder, task)
    metadata = read_task_json(task_dir, 'vnc_session.json', max_size=16 * 1024)
    if isinstance(metadata, dict):
        metadata['status'] = 'ended'
        metadata.pop('vnc_token', None)
        try:
            write_task_json(task_dir, 'vnc_session.json', metadata)
        except OSError:
            pass
    vncports.release_task(task)


def _parse_time(value):
    if not value or value.startswith('0001-'):
        return None
    # Docker reports nanoseconds; datetime takes microseconds
    value = re.sub(r'(\.\d{6})\d+', r'\1', value.replace('Z', '+00:00'))
    return datetime.fromisoformat(value)


def cleanup_finished_containers(client, output_folder, now=None):
    now = datetime.now(timezone.utc) if now is None else now
    removed = 0
    for state in ('exited', 'created'):
        for container in client.containers.list(all=True, filters={'status': state, 'name': 'url-sandbox_box_'}):
            task = _box_task(container)
            if not task:
                continue
            info = container.attrs.get('State', {})
            # an exited box counts from its end; one stuck in Created (failed start) from creation
            reference = _parse_time(info.get('FinishedAt')) if state == 'exited' else _parse_time(container.attrs.get('Created'))
            if reference is None or (now - reference).total_seconds() < 30:
                continue
            container.remove()  # Never force-remove a live container.
            removed += 1
            _end_session(output_folder, task)
    return removed


def stop_overdue_boxes(client, output_folder, now=None):
    '''
    a running box older than any analysis plus the absolute live-session lifetime is stopped
    (the box enforces that lifetime itself; this is the backstop for one that does not)
    '''
    now = datetime.now(timezone.utc) if now is None else now
    settings = json_settings[environ.get('project_env', 'docker')]
    limit = settings['worker']['task_time_limit'] + settings.get('interactive_max_lifetime', 1800) + 300
    stopped = 0
    for container in client.containers.list(filters={'status': 'running', 'name': 'url-sandbox_box_'}):
        task = _box_task(container)
        started = _parse_time(container.attrs.get('State', {}).get('StartedAt'))
        if task and started and (now - started).total_seconds() > limit:
            container.stop(timeout=10)
            stopped += 1
    return stopped


def mark_interrupted_tasks(now=None):
    now = datetime.utcnow() if now is None else now
    settings = json_settings[environ.get('project_env', 'docker')]
    cutoff = now - timedelta(seconds=settings['worker']['task_time_limit'] + 60)
    collection = CLIENT[defaultdb['dbname']][defaultdb['taskdblogscoll']]
    result = collection.update_many({'end': None, '$or': [
        {'status': 'running', 'started_at': {'$lt': cutoff}},
        {'status': {'$exists': False}, 'has_logs': True, 'start': {'$lt': cutoff}},
    ]}, {'$set': {'status': 'interrupted', 'end': now,
                  'error': 'Worker execution ended without completion; no automatic retry'}})
    # A task still queued long after any real queue could have drained (its broker message
    # was lost) would otherwise count against its owner's admission limit for ever. The
    # worker never runs a task that is no longer queued, so this cannot race a late start.
    queued_cutoff = now - timedelta(seconds=int(settings.get('queued_task_expiry', 6 * 3600)))
    expired = collection.update_many(
        {'end': None, 'status': 'queued', 'start': {'$lt': queued_cutoff}},
        {'$set': {'status': 'cancelled', 'end': now,
                  'error': 'Never started: the queued job was lost; submit the analysis again'}})
    return result.modified_count + expired.modified_count


def main():
    settings = json_settings[environ['project_env']]
    client = from_env()
    next_retention = 0
    while True:
        try:
            stopped = stop_overdue_boxes(client, settings['output_folder'])
            removed = cleanup_finished_containers(client, settings['output_folder'])
            interrupted = mark_interrupted_tasks()
            if monotonic() >= next_retention:
                cleanup_expired_analyses(settings.get('retention_days', 60))
                next_retention = monotonic() + 3600
            if removed or interrupted or stopped:
                print(f'Housekeeping: stopped {stopped} overdue boxes; removed {removed} stopped boxes; '
                      f'marked {interrupted} interrupted tasks', flush=True)
        except Exception as error:
            print(f'Housekeeping error: {error}', flush=True)
        sleep(60)


if __name__ == '__main__':
    main()
