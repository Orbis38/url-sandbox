"""Regression tests for the S1-S6, R4, R7, R9 hardening and the report/queue performance work."""
import json
import os
from datetime import datetime, timedelta
from pathlib import Path
from uuid import uuid4

import pytest

from conftest import logged_in
from assessment_helpers import ROOT


def add_task(db, user, **extra):
    task = str(uuid4())
    db.taskdblogs.insert_one(dict({'task': task, 'owner_id': str(user.id), 'start': datetime.utcnow(),
                                   'end': None, 'logs': [], 'status': 'queued'}, **extra))
    return task


# --- S1: files written by a sandbox are never followed through links ------------------------

def test_safefs_refuses_links_and_special_files(tmp_path):
    from shared.safefs import read_task_bytes, read_task_json, write_task_json, UnsafeFile, task_file_size
    secret = tmp_path / 'secret'
    secret.write_text('SESSION-KEY')
    task_dir = tmp_path / 'task'
    task_dir.mkdir()
    (task_dir / 'session.mp4').symlink_to(secret)
    with pytest.raises(OSError):
        read_task_bytes(str(task_dir), 'session.mp4')
    assert task_file_size(str(task_dir), 'session.mp4') is None
    os.mkfifo(task_dir / 'fifo')
    with pytest.raises(UnsafeFile):
        read_task_bytes(str(task_dir), 'fifo')  # never blocks on a FIFO
    with pytest.raises(UnsafeFile):
        read_task_bytes(str(task_dir), '../secret')
    # writing replaces a planted link instead of writing through it
    (task_dir / 'vnc_session.json').symlink_to(secret)
    write_task_json(str(task_dir), 'vnc_session.json', {'status': 'ended'})
    assert secret.read_text() == 'SESSION-KEY'
    assert read_task_json(str(task_dir), 'vnc_session.json') == {'status': 'ended'}


def test_video_symlink_planted_by_a_sandbox_is_not_served(env, tmp_path):
    web, db, alice, _, _ = env
    task = add_task(db, alice)
    secret = tmp_path / 'flask_session_key'
    secret.write_text('SESSION-KEY')
    (tmp_path / task).mkdir()
    (tmp_path / task / 'session.mp4').symlink_to(secret)
    response = logged_in(web, alice).get(f'/api/v1/tasks/{task}/video')
    assert response.status_code == 404 and b'SESSION-KEY' not in response.data


def test_video_supports_byte_ranges(env, tmp_path):
    web, db, alice, _, _ = env
    task = add_task(db, alice)
    (tmp_path / task).mkdir()
    (tmp_path / task / 'session.mp4').write_bytes(b'0123456789' * 200)
    response = logged_in(web, alice).get(f'/api/v1/tasks/{task}/video', headers={'Range': 'bytes=10-19'})
    assert response.status_code == 206 and response.data == b'0123456789'


def test_report_reads_sandbox_files_without_following_links(env, tmp_path, monkeypatch):
    web, db, alice, _, _ = env
    task = add_task(db, alice)
    secret = tmp_path / 'docker-config.json'
    secret.write_text(json.dumps({'auths': {'registry': {'auth': 'REGISTRY-CREDENTIAL'}}}))
    (tmp_path / task).mkdir()
    (tmp_path / task / (task + '-analyzer.logs')).symlink_to(secret)
    parsed = {'task': task, 'owner_id': str(alice.id), 'buffer': 'https://example.com',
              'locations': dict(web.json_settings['docker']['task_logs'], box_output=str(tmp_path))}
    from backend.qbreport import make_report
    monkeypatch.chdir(ROOT / 'backend')
    make_report(parsed)
    raw = web.get_it_fs('urlsandbox', {'task': task, 'contentType': 'application/json'})
    assert b'REGISTRY-CREDENTIAL' not in raw


# --- S3: only bounded, typed commands reach a sandbox ---------------------------------------

@pytest.mark.parametrize('payload', [None, [], {'action': 'shutdown'}, {'action': 'click', 'x': 'a'},
                                     {'action': 'click', 'x': 10 ** 9, 'y': 0}, {'action': 'scroll', 'amount': True}])
def test_live_commands_are_validated(env, payload):
    web, db, alice, _, _ = env
    task = add_task(db, alice)
    response = logged_in(web, alice).post('/live_interact/' + task, json=payload)
    assert response.status_code == 400


def test_live_command_keeps_only_known_fields(env):
    web = env[0]
    assert web.live_command({'action': 'click', 'x': 5, 'y': 6, 'evil': 'x'}) == \
        {'action': 'click', 'x': 5, 'y': 6, 'is_full': False}


# --- S4: security headers and CSP ----------------------------------------------------------

def test_security_headers_and_nonce(env):
    web, db, alice, _, _ = env
    response = logged_in(web, alice).get('/queue/')
    policy = response.headers['Content-Security-Policy']
    assert "frame-ancestors 'self'" in policy and "object-src 'none'" in policy
    assert "'unsafe-inline'" not in policy.split('script-src')[1].split(';')[0]
    nonce = policy.split("'nonce-")[1].split("'")[0]
    assert f'nonce="{nonce}"' in response.data.decode()
    assert response.headers['X-Frame-Options'] == 'SAMEORIGIN'
    assert response.headers['X-Content-Type-Options'] == 'nosniff'


# --- S5 / R9: login ----------------------------------------------------------------------

@pytest.mark.parametrize('target,expected', [
    ('https://attacker.example/', None), ('//attacker.example', None), ('/\\attacker.example', None),
    ('javascript:alert(1)', None), ('/queue/', '/queue/'), ('/report/x?y=1', '/report/x?y=1')])
def test_login_next_is_local_only(env, target, expected):
    assert env[0].safe_next(target) == expected


def test_unknown_user_and_wrong_password_look_alike(env, monkeypatch):
    web, db, alice, _, _ = env
    calls = []
    original = web.BCRYPT.check_password_hash
    monkeypatch.setattr(web.BCRYPT, 'check_password_hash', lambda *a: calls.append(a) or original(*a))
    with web.APP.test_request_context(method='POST', data={'login': 'nobody', 'password': 'x'}):
        form = web.LoginForm(web.request.form)
        assert not form.validate() and 'Invalid username or password' in form.login.errors
    assert calls  # bcrypt ran although the account does not exist


# --- S6 / R4: submission ------------------------------------------------------------------

def test_client_cannot_choose_proxy_or_arbitrary_useragent(env):
    web, db, alice, _, dispatched = env
    logged_in(web, alice).post('/api/v1/analyze', json={
        'url': 'https://example.com', 'proxy': 'socks5://attacker:1080', 'useragent': '<x>'})
    sent = dispatched[-1]['args'][0]
    assert 'proxy' not in sent and sent['useragent'] == 'Chrome'


def test_admission_limits_unfinished_tasks_per_user(env, monkeypatch):
    web, db, alice, bob, dispatched = env
    monkeypatch.setitem(web.json_settings['docker'], 'max_active_tasks_per_user', 2)
    client = logged_in(web, alice)
    codes = [client.post('/api/v1/analyze', json={'url': 'https://example.com'}).status_code for _ in range(3)]
    assert codes == [201, 201, 429] and len(dispatched) == 2
    # another user is not affected
    assert logged_in(web, bob).post('/api/v1/analyze', json={'url': 'https://example.com'}).status_code == 201


# --- performance: report body, queue KPIs, session horizon --------------------------------

def test_report_body_is_sliced_without_a_parser(env):
    web = env[0]
    html = b'<html><head><title>t</title></head><body class="x">A &lt;/body&gt; B</body></html>'
    assert web.report_body(html) == 'A &lt;/body&gt; B'


def test_queue_kpis_count_every_task_not_only_the_listed_ones(env):
    web, db, alice, _, _ = env
    for _ in range(105):
        add_task(db, alice, status='completed', end=datetime.utcnow())
    add_task(db, alice)
    data = logged_in(web, alice).post('/queue/', json={}).json
    assert len(data['tasks']) == 100
    assert data['kpis']['total'] == 106 and data['kpis']['completed'] == 105 and data['kpis']['queued'] == 1


def test_old_interactive_tasks_skip_session_probes(env, monkeypatch):
    web, db, alice, _, _ = env
    old = datetime.utcnow() - timedelta(days=1)
    add_task(db, alice, status='completed', end=old, start=old, interactive=True)
    monkeypatch.setattr(web, 'read_vnc_session', lambda *a: pytest.fail('probed an old session'))
    rows = logged_in(web, alice).post('/queue/', json={}).json['tasks']
    assert rows[0]['vnc'] == 'inactive'


def test_report_reads_the_analysis_file_once(env, tmp_path, monkeypatch):
    web, db, alice, _, _ = env
    from tinydb import TinyDB
    import backend.qbreport as qbreport
    task = add_task(db, alice)
    database = TinyDB(str(tmp_path / task / (task + '-analyzer.logs')), create_dirs=True)
    extracted = database.table('extracted_table')
    for row in [{'dns_records': [{'A': '192.0.2.1'}]}, {'Response_Headers': {'a': 'b'}},
                {'extracted_links': [{'link': '/x', 'text': 'x'}]}, {'ai_heuristics': {'page_title': 'T'}}]:
        extracted.insert(row)
    database.table('analyzer_table').insert({'type': 'Sent', 'headers': {}, 'url': 'https://example.com'})
    database.close()
    reads = []
    original = qbreport.read_task_bytes
    monkeypatch.setattr(qbreport, 'read_task_bytes', lambda *a, **k: reads.append(a[1]) or original(*a, **k))
    monkeypatch.chdir(ROOT / 'backend')
    qbreport.make_report({'task': task, 'owner_id': str(alice.id), 'buffer': 'https://example.com',
                          'locations': dict(web.json_settings['docker']['task_logs'], box_output=str(tmp_path))})
    assert reads.count(task + '-analyzer.logs') == 1
    html = web.get_it_fs('urlsandbox', {'task': task, 'contentType': 'text/html'}).decode()
    for header in ('DNS Records', 'Response Headers', 'Extracted links', 'Security &amp; Phishing Heuristics', 'Browser'):
        assert header in html
    assert 'onclick' not in html and '<script' not in web.report_body(html)


# --- R4 / R6: housekeeping backstops ----------------------------------------------------------

def test_housekeeping_stops_overdue_boxes_and_reaps_created_ones(env, tmp_path, monkeypatch):
    from datetime import timezone
    from types import SimpleNamespace
    import backend.maintenance as maintenance
    now = datetime.now(timezone.utc)
    released, stopped, removed = [], [], []
    monkeypatch.setattr(maintenance.vncports, 'release_task', released.append)
    old, young, stuck = (str(uuid4()) for _ in range(3))

    def box(task, **state):
        return SimpleNamespace(name='url-sandbox_box_' + task,
                               attrs={'Config': {'Image': 'url-sandbox-box'}, 'State': state,
                                      'Created': (now - timedelta(minutes=5)).isoformat()},
                               stop=lambda timeout: stopped.append(task), remove=lambda: removed.append(task))
    running = [box(old, StartedAt=(now - timedelta(hours=2)).isoformat()),
               box(young, StartedAt=(now - timedelta(minutes=1)).isoformat())]
    created = [box(stuck, FinishedAt='0001-01-01T00:00:00Z')]
    (tmp_path / stuck).mkdir()
    (tmp_path / stuck / 'vnc_session.json').write_text(json.dumps({'status': 'active', 'vnc_token': 't' * 43}))

    def listing(all=False, filters=None):
        return {'running': running, 'created': created}.get(filters['status'], [])
    client = SimpleNamespace(containers=SimpleNamespace(list=listing))
    assert maintenance.stop_overdue_boxes(client, str(tmp_path), now) == 1 and stopped == [old]
    assert maintenance.cleanup_finished_containers(client, str(tmp_path), now) == 1
    assert removed == [stuck] and released == [stuck]
    metadata = json.loads((tmp_path / stuck / 'vnc_session.json').read_text())
    assert metadata['status'] == 'ended' and 'vnc_token' not in metadata


def test_lost_queued_tasks_stop_counting_against_admission(env, monkeypatch):
    from backend.maintenance import mark_interrupted_tasks
    web, db, alice, _, _ = env
    monkeypatch.setitem(web.json_settings['docker'], 'max_active_tasks_per_user', 1)
    now = datetime.utcnow()
    lost = add_task(db, alice, start=now - timedelta(hours=7))
    assert logged_in(web, alice).post('/api/v1/analyze', json={'url': 'https://example.com'}).status_code == 429
    assert mark_interrupted_tasks(now) == 1
    assert db.taskdblogs.find_one({'task': lost})['status'] == 'cancelled'
    assert logged_in(web, alice).post('/api/v1/analyze', json={'url': 'https://example.com'}).status_code == 201
