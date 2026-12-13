"""page_unavailable: a target that served no page (down, HTTP error, takedown notice)."""
import json
import sys
from datetime import datetime
from pathlib import Path
from uuid import uuid4

import pytest
from gridfs import GridFS

from conftest import logged_in
from shared.reachability import availability, with_availability

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'box'))
from heuristics import takedown_notice, assess  # noqa: E402


@pytest.mark.parametrize('record,heuristics,kind', [
    ({'reachable': False, 'page_loaded': False, 'kind': 'dns', 'reason': 'the domain could not be resolved'}, {}, 'dns'),
    ({'reachable': True, 'page_loaded': True, 'http_status': 404}, {}, 'http_error'),
    ({'reachable': True, 'page_loaded': True, 'http_status': 503}, {}, 'http_error'),
    ({'reachable': True, 'page_loaded': True, 'http_status': 200}, {'takedown_notice': 'account suspended'}, 'takedown_page'),
])
def test_unavailable_pages(record, heuristics, kind):
    info = availability(record, heuristics)
    assert info['available'] is False and info['kind'] == kind and info['reason']


@pytest.mark.parametrize('record', [{'reachable': True, 'page_loaded': True, 'http_status': 200},
                                    {'reachable': True, 'page_loaded': True, 'http_status': 302},
                                    {'reachable': True, 'page_loaded': True}, None])
def test_available_pages(record):
    assert availability(record)['available'] is True


def test_flag_and_indicator_are_added_once():
    summary = {'reachability': {'page_loaded': True, 'http_status': 410}, 'threat_indicators': ['x']}
    with_availability(with_availability(summary))
    assert summary['page_unavailable'] is True and summary['availability']['http_status'] == 410
    assert summary['threat_indicators'] == ['x', 'page_unavailable']


@pytest.mark.parametrize('title,text,label', [
    ('Account Suspended', 'This Account has been suspended. Contact your hosting provider.', 'account suspended'),
    ('', 'This website has been suspended by the administrator', 'site suspended'),
    ('Suspected phishing site | Cloudflare', 'Warning: Suspected Phishing Site Ahead!', 'phishing warning'),
    ('', 'This site was removed for violating our Terms of Service', 'removed for abuse'),
    ('Site not found · GitHub Pages', '', 'site not found'),
    ('', 'This deployment is temporarily paused', 'deployment disabled')])
def test_takedown_pages_are_recognised(title, text, label):
    assert takedown_notice(title, text) == label


@pytest.mark.parametrize('title,text', [
    ('Shop', 'Your order was not found. Try again.'), ('News', 'Police suspended the search for the missing hiker'),
    ('Help', 'If your account is suspended, contact support'), ('Blog', 'How to report a phishing site')])
def test_ordinary_pages_are_not_takedowns(title, text):
    assert takedown_notice(title, text) is None


def test_assess_reports_the_takedown():
    result = assess('https://x.example/', 'https://x.example/', 'Account Suspended',
                    {'body_sample': 'This account has been suspended.'})
    assert result['takedown_notice'] == 'account suspended' and 'hosting_takedown_page' in result['threat_indicators']


# --- API ------------------------------------------------------------------------------------

def task_with_summary(db, user, status, summary, error=''):
    task = str(uuid4())
    db.taskdblogs.insert_one({'task': task, 'owner_id': str(user.id), 'start': datetime.utcnow(),
                              'end': datetime.utcnow(), 'logs': [], 'status': status, 'error': error,
                              'buffer': 'https://gone.example'})
    GridFS(db).put(json.dumps(summary).encode(), task=task, content_type='application/json; type=ai_summary')
    return task


def test_summary_of_an_unreachable_target_is_served_with_the_flag(env):
    web, db, alice, _, _ = env
    task = task_with_summary(db, alice, 'failed', {
        'task_id': 'x', 'threat_indicators': [],
        'reachability': {'reachable': False, 'page_loaded': False, 'kind': 'dns',
                         'reason': 'the domain could not be resolved'}},
        error='The site could not be reached: The domain could not be resolved.')
    response = logged_in(web, alice).get(f'/api/v1/tasks/{task}/summary?include_screenshot=false')
    assert response.status_code == 200
    body = response.json
    assert body['page_unavailable'] is True and body['availability']['kind'] == 'dns'
    assert body['status'] == 'failed' and 'page_unavailable' in body['threat_indicators']
    report = logged_in(web, alice).get('/report/' + task).data.decode()
    assert 'Page available' in report and 'the domain could not be resolved' in report


def test_completed_analysis_of_an_http_error_page_is_flagged(env):
    web, db, alice, _, _ = env
    task = task_with_summary(db, alice, 'completed', {
        'task_id': 'x', 'threat_indicators': [], 'reachability': {'reachable': True, 'page_loaded': True, 'http_status': 404}})
    body = logged_in(web, alice).get(f'/api/v1/tasks/{task}/summary?include_screenshot=false').json
    assert body['page_unavailable'] is True and body['availability']['reason'] == 'the site answered HTTP 404'


def test_available_page_and_older_summaries_are_not_flagged(env):
    web, db, alice, _, _ = env
    task = task_with_summary(db, alice, 'completed', {'task_id': 'x', 'threat_indicators': []})
    body = logged_in(web, alice).get(f'/api/v1/tasks/{task}/summary?include_screenshot=false').json
    assert body['page_unavailable'] is False and body['threat_indicators'] == []


def test_other_failures_keep_the_error_answer(env):
    web, db, alice, _, _ = env
    task = task_with_summary(db, alice, 'interrupted', {'reachability': {'page_loaded': False}}, error='worker died')
    assert logged_in(web, alice).get(f'/api/v1/tasks/{task}/summary').status_code == 422
