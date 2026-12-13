'''
    __G__ = "(G)bd249ce4"
    web interface
'''

import re
import secrets
from os import environ, path
from uuid import UUID, uuid4
from datetime import timedelta, datetime
from json import dumps, loads
from urllib.parse import urlsplit
from bson.objectid import ObjectId
from flask import Flask, flash, g, jsonify, redirect, request, session, url_for, send_file, Response
from wtforms.widgets import ListWidget, CheckboxInput
from wtforms import form, fields, validators, SelectMultipleField
from flask_admin import AdminIndexView, Admin, expose, BaseView
from flask_admin.menu import MenuLink
from flask_admin.babel import gettext
from flask_login import LoginManager, current_user, login_user, logout_user
from flask_bcrypt import Bcrypt
from flask_wtf.csrf import CSRFProtect
from pymongo import ASCENDING
from pymongo.errors import DuplicateKeyError
from redis import Redis
from celery import Celery
from bs4 import BeautifulSoup
from validator_collection import validators as url_validators
from werkzeug.exceptions import HTTPException, default_exceptions
from shared.settings import defaultdb, json_settings
from shared.logger import ignore_exception
from shared.mongodbconn import CLIENT, get_it_fs, ensure_indexes, put_artifact, get_artifact, open_artifact, get_task_logs
from shared.artifacts import ARTIFACT_NAMES, table_field, preview_jpeg
from shared.apikeys import create_api_key, authenticate_api_key, revoke_api_key
from shared.security import load_session_secret, login_attempt, validate_timeouts
from shared.lifecycle import task_status, TERMINAL
from shared.reachability import explain as explain_reachability, with_availability
from shared.safefs import read_task_json, is_task_socket, task_file_size, open_task_file
from shared import vncports

SWITCHES = [
    ('use_proxy', 'use Tor'),
    ('no_redirect', 'no redirect'),
    ('take_screenshot', 'capture screenshot'),
    ('take_full_screenshot', 'full screenshot'),
    ('sniffer_on', 'turn sniffer on'),
    ('interactive', 'interactive mode'),
    ('record_vnc', 'record VNC video'),
    ('block_cookies', 'block cookie popups')
]

SWITCHES_MAPPED = {
    # the sandbox's own browser (Chromium on Linux) without any override: the most coherent
    # identity. The sandbox replaces the versions below with the real engine version.
    'Chrome': 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
    'Chrome (Windows)': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
    'Chrome (macOS)': 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
    'Chrome (Linux)': 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
    'Edge': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0',
    'Firefox': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0',
    'Safari (macOS)': 'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7_1) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15',
    'Safari (iPhone)': 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1',
    'Chrome (Android)': 'Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.6778.135 Mobile Safari/537.36',
    'Googlebot (Desktop)': 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)',
    'Googlebot (Smartphone)': 'Mozilla/5.0 (Linux; Android 6.0.1; Nexus 5X Build/MMB29P) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.6778.135 Mobile Safari/537.36 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)'
}

USERAGENTS = [
    ('Chrome', 'Chrome on Linux (the sandbox itself, most coherent - Default)'),
    ('Chrome (Windows)', 'Google Chrome (Windows 10/11)'),
    ('Chrome (macOS)', 'Google Chrome (macOS)'),
    ('Edge', 'Microsoft Edge (Windows 10/11)'),
    ('Firefox', 'Mozilla Firefox (Windows)'),
    ('Safari (macOS)', 'Apple Safari (macOS)'),
    ('Safari (iPhone)', 'Apple Safari (iPhone / iOS Mobile)'),
    ('Chrome (Android)', 'Google Chrome (Android Mobile)'),
    ('Googlebot (Desktop)', 'Googlebot Crawler (Desktop)'),
    ('Googlebot (Smartphone)', 'Googlebot Crawler (Smartphone)')
]

APP = Flask(__name__)
APP.secret_key = load_session_secret()
APP.config['MAX_CONTENT_LENGTH'] = 1024 * 1024
APP.config['SESSION_COOKIE_SAMESITE'] = "Lax"
ANALYZER_TIMEOUT = json_settings[environ["project_env"]]["analyzer_timeout"]
URL_TIMEOUT = json_settings[environ["project_env"]]["url_timeout"]
RD = Redis.from_url(json_settings[environ["project_env"]]["redis_settings"])
CELERY = Celery(json_settings[environ["project_env"]]["celery_settings"]["name"],
                broker=json_settings[environ["project_env"]]["celery_settings"]["celery_broker_url"],
                backend=json_settings[environ["project_env"]]["celery_settings"]["celery_result_backend"])

ensure_indexes()
BCRYPT = Bcrypt(APP)
DUMMY_PASSWORD_HASH = BCRYPT.generate_password_hash(secrets.token_urlsafe(16)).decode('utf-8')
LOGIN_MANAGER = LoginManager()
LOGIN_MANAGER.init_app(APP)
CSRF = CSRFProtect()
CSRF.init_app(APP)

# Retention runs in the maintenance service (hourly) and at worker startup. Not here: the
# website mounts the sandbox output read-only and runs several processes, so it would delete
# database records whose folders it cannot remove, once per process.

APP.jinja_env.add_extension('jinja2.ext.loopcontrols')


@LOGIN_MANAGER.user_loader
def load_user(user_id):
    '''
    load user
    '''
    return User.objects(id=user_id).first()


def users_collection():
    return CLIENT[defaultdb['dbname']][defaultdb['userscoll']]


class UserQuery:
    '''
    the part of the former MongoEngine query API this application uses
    '''
    def __init__(self, filters):
        self.filters = {}
        for key, value in filters.items():
            if key == 'id':
                try:
                    value = value if isinstance(value, ObjectId) else ObjectId(str(value))
                except Exception:
                    value = None  # an invalid id matches nothing
                key = '_id'
            self.filters[key] = value

    def first(self):
        if None in self.filters.values():
            return None
        found = users_collection().find_one(self.filters)
        return User.from_document(found) if found else None

    def __bool__(self):
        return self.first() is not None


class User:
    '''
    an account, stored in the users collection as {_id, login, password (bcrypt)} (the
    layout the former MongoEngine model used, so existing accounts are unchanged)
    '''
    def __init__(self, login=None, password=None, id=None):
        self.login = login
        self.password = password
        self.id = id

    @classmethod
    def from_document(cls, document):
        return cls(login=document.get('login'), password=document.get('password'), id=document['_id'])

    @classmethod
    def objects(cls, **filters):
        return UserQuery(filters)

    def __getitem__(self, key):
        return getattr(self, key)

    def __setitem__(self, key, value):
        setattr(self, key, value)

    def delete(self):
        if self.id is not None:
            users_collection().delete_one({'_id': self.id})

    def save(self):
        fields = {'login': self.login, 'password': self.password}
        if self.id is None:
            self.id = users_collection().insert_one(fields).inserted_id
        else:
            users_collection().update_one({'_id': self.id}, {'$set': fields})
        return self

    @property
    def is_authenticated(self):
        return True

    @property
    def is_active(self):
        return True

    @property
    def is_anonymous(self):
        return False

    def get_id(self):
        return str(self.id)

    def __str__(self):
        return self.login or ''


class LoginForm(form.Form):
    '''
    login form (username and password)
    '''
    login = fields.StringField(validators=[validators.InputRequired(), validators.Length(max=80)], render_kw={"placeholder": "Username", "autocomplete": "off"})
    password = fields.PasswordField(validators=[validators.InputRequired()], render_kw={"placeholder": "Password", "autocomplete": "off"})

    def validate_login(self, field):
        '''
        log in
        '''
        if not self.password.data:
            raise validators.ValidationError('Password required')
        user = self.get_user()  # fix AttributeError: 'NoneType' object has no attribute 'password'
        # bcrypt runs whether or not the account exists, so response time does not reveal it
        stored = user.password if user is not None else DUMMY_PASSWORD_HASH
        if not BCRYPT.check_password_hash(stored, self.password.data) or user is None:
            raise validators.ValidationError('Invalid username or password')

    def get_user(self):
        '''
        get log in
        '''
        return User.objects(login=self.login.data).first()


class RegistrationForm(form.Form):
    '''
    register form (username and password)
    '''
    login = fields.StringField(validators=[validators.Length(max=80)], render_kw={"placeholder": "Username"})
    password = fields.PasswordField(render_kw={"placeholder": "Password"})

    def validate_login(self, field):
        '''
        get log in
        '''
        if User.objects(login=self.login.data):
            raise validators.ValidationError('Duplicate username')


def safe_next(target):
    '''
    only a path on this site: no scheme, no host, no protocol-relative or backslash tricks
    '''
    if not target or not isinstance(target, str):
        return None
    target = target.strip()
    if any(ord(c) < 32 for c in target) or '\\' in target:
        return None
    parts = urlsplit(target)
    if parts.scheme or parts.netloc or not target.startswith('/') or target.startswith('//'):
        return None
    return target


class CustomAdminIndexView(AdminIndexView):
    '''
    Custom login view
    '''
    def is_visible(self):
        '''
        hidden from the sidebar menu, index redirects to the task queue
        '''
        return False

    @expose('/')
    def index(self):
        '''
        main route
        '''
        if not current_user.is_authenticated:
            return redirect(url_for('.login_view'))
        # land on the live task queue, mirroring the UrlProbe dashboard flow
        return redirect('/queue/')

    @expose('/login/', methods=['POST', 'GET'])
    def login_view(self):
        '''
        login route
        '''
        temp_form = LoginForm(request.form)
        if request.method == 'POST':
            attempts = CLIENT[defaultdb['dbname']]['login_attempts']
            allowed, retry_after, account_bucket = login_attempt(
                attempts, temp_form.login.data or '', request.remote_addr or 'unknown')
            if not allowed:
                flash(f'Too many login attempts. Try again in {retry_after} seconds.', 'error')
                self._template_args.update(form=temp_form, active='Login', intro='', link='')
                response = APP.make_response(super(CustomAdminIndexView, self).index())
                response.status_code = 429
                response.headers['Retry-After'] = str(retry_after)
                return response
        if request.method == 'POST' and temp_form.validate():
            user = temp_form.get_user()
            if user is not None:
                login_user(user)
                attempts.delete_one({'_id': account_bucket})

        if current_user.is_authenticated:
            session["navs"] = []
            return redirect(safe_next(request.args.get('next')) or url_for('.index'))

        self._template_args['form'] = temp_form
        self._template_args['active'] = "Login"
        self._template_args['intro'] = ""
        self._template_args['link'] = '<p>Register? <a href="{}">Click here</a></p>'.format(url_for('.register_view'))
        return super(CustomAdminIndexView, self).index()

    @expose('/register/', methods=('GET', 'POST'))
    def register_view(self):
        '''
        register route
        '''
        temp_form = RegistrationForm(request.form)
        if request.method == 'POST' and temp_form.validate():
            user = User()
            temp_form.populate_obj(user)
            if len(user["password"]) > 0 and len(user["login"]) > 0:
                user["password"] = BCRYPT.generate_password_hash(user["password"]).decode('utf-8')
                try:
                    user.save()
                except DuplicateKeyError:
                    flash('Duplicate username', 'error')
                    return redirect(url_for('.register_view'))
                login_user(user)
                session["navs"] = []
                return redirect(url_for('.index'))

        self._template_args['form'] = temp_form
        self._template_args['active'] = "Register"
        self._template_args['intro'] = ""
        self._template_args['link'] = '*Please do not enter a used username or password<p><p>Login? <a href="{}">Click here</a></p>'.format(url_for('.login_view'))
        return super(CustomAdminIndexView, self).index()

    @expose('/logout/')
    def logout_view(self):
        '''
        logout route
        '''
        logout_user()
        session["navs"] = []
        return redirect(url_for('.index'))

    @expose('/toggled', methods=('GET', 'POST'))
    def is_toggled(self):
        '''
        toggled route (this will keep track of toggled items)
        '''
        with ignore_exception(Exception):
            if current_user.is_authenticated:
                json_content = request.get_json(silent=True)
                for key, value in json_content.items():
                    if value == "false":
                        session["navs"].remove(key)
                    else:
                        session["navs"].append(key)
        return jsonify("Done")

    def is_visible(self):
        '''
        Do not show items in the sidebar
        '''
        return False


class MultiCheckboxField(SelectMultipleField):
    '''
    this class will be used for mulit checckbox
    '''
    widget = ListWidget(prefix_label=False)
    option_widget = CheckboxInput()


class BufferForm(form.Form):
    '''
    needs more check
    '''
    choices = MultiCheckboxField('Assigned', choices=SWITCHES, default=['use_proxy', 'take_screenshot', 'block_cookies'])
    buffer = fields.TextAreaField(render_kw={"class": "buffer"})
    useragents = fields.SelectField('useragents', choices=USERAGENTS, default="Chrome")
    urltimeout = fields.SelectField('urltimeout', choices=[(5, '5 sec URL timeout'), (10, '10 sec URL timeout'), (30, '30 sec URL timeout'), (60, '1 min URL timeout')], default=(URL_TIMEOUT), coerce=int)
    analyzertimeout = fields.SelectField('analyzertimeout', choices=[(30, '30 sec analyzing timeout'), (60, '1 min analyzing timeout'), (120, '2 mins analyzing timeout')], default=(ANALYZER_TIMEOUT), coerce=int)
    interactivetimeout = fields.SelectField('interactivetimeout', choices=[(300, '5 min interactive timeout'), (600, '10 min interactive timeout'), (900, '15 min interactive timeout')], default=300, coerce=int)
    submit = fields.SubmitField('Analyze', render_kw={"class": "up-btn up-btn-primary up-btn-lg"})
    submitandwait = fields.SubmitField('Analyze & Wait', render_kw={"class": "up-btn up-btn-secondary up-btn-lg"})
    __order = ('buffer', 'choices', 'useragents', 'urltimeout', 'analyzertimeout', 'interactivetimeout', 'submit', 'submitandwait')

    def __iter__(self):
        temp_fields = list(super(BufferForm, self).__iter__())
        def get_field(fid): return next((f for f in temp_fields if f.id == fid))
        return (get_field(fid) for fid in self.__order)


class CustomViewBufferForm(BaseView):
    '''
    upload buffer main form
    '''
    def is_visible(self):
        '''
        hidden from the sidebar menu, reachable via the New Analysis buttons
        '''
        return False

    @expose('/', methods=['POST', 'GET'])
    def index(self):
        '''
        main route
        '''
        # GET gets no formdata so the default switches (Tor, screenshot, cookies) show as on
        temp_form = BufferForm(request.form if request.method == 'POST' else None)
        if request.method == 'POST':
            if not temp_form.validate():
                flash('Invalid analysis options.', 'error')
                return self.render('upload.html', header='New Analysis', form=temp_form, switches_details='',
                                   recent=get_queue_tasks(limit=3)), 400
            target, scheme_fallback = normalize_target(temp_form.buffer.data)
            if target != "":
                good_url = False
                try:
                    url_validators.url(target)
                    good_url = True
                except BaseException:
                    pass
                if good_url:
                    task = str(uuid4())
                    result = {}
                    for item in SWITCHES:
                        result.update({item[0]: False})
                    for item in request.form.getlist("choices"):
                        result.update({item: True})
                    result["buffer"] = target
                    result["scheme_fallback"] = scheme_fallback
                    result["task"] = task
                    result["owner_id"] = str(current_user.get_id())
                    result["analyzer_timeout"] = temp_form.analyzertimeout.data
                    result["url_timeout"] = temp_form.urltimeout.data
                    result["interactive_timeout"] = temp_form.interactivetimeout.data
                    result["useragent"] = temp_form.useragents.data
                    result["useragent_mapped"] = SWITCHES_MAPPED[temp_form.useragents.data]
                    refused = admission_refusal(result["owner_id"])
                    if refused:
                        flash(refused, 'error')
                        return self.render('upload.html', header='New Analysis', form=temp_form, switches_details='',
                                           recent=get_queue_tasks(limit=3)), 429
                    enqueue_owned_task(result)
                    if request.form.get('submitandwait') == 'Analyze & Wait':
                        # open the task's report page; it waits and reloads when the task ends
                        return redirect('/report/' + task)
                    # plain submit — jump straight to the live task queue
                    flash(gettext('Analysis queued'), 'success')
                    return redirect('/queue/')
                else:
                    flash(gettext("Invalid URL"), 'error')
            else:
                flash(gettext("Something wrong"), 'error')
        return self.render("upload.html", header="New Analysis", form=temp_form, switches_details="",
                           recent=get_queue_tasks(limit=3))

    def is_accessible(self):
        '''
        is accessible
        '''
        return current_user.is_authenticated

    def inaccessible_callback(self, name, **kwargs):
        '''
        if not accessible then go to login
        '''
        return redirect(url_for('admin.login_view', next=request.url))


def _relative_time(dt):
    '''
    humanize a UTC datetime as a short "x ago" string
    '''
    if not dt:
        return "—"
    delta = datetime.utcnow() - dt
    secs = int(delta.total_seconds())
    if secs < 0:
        secs = 0
    if secs < 60:
        return "just now"
    if secs < 3600:
        return "{}m ago".format(secs // 60)
    if secs < 86400:
        return "{}h ago".format(secs // 3600)
    return "{}d ago".format(secs // 86400)


def _format_duration(start, end):
    '''
    format elapsed time between start and end (or now while running)
    '''
    if not start:
        return "—"
    ref = end or datetime.utcnow()
    secs = int((ref - start).total_seconds())
    if secs < 0:
        secs = 0
    if secs < 60:
        return "{}s".format(secs)
    return "{}m {:02d}s".format(secs // 60, secs % 60)


STATUS_LABELS = {
    'queued': 'Queued', 'running': 'Running', 'completed': 'Completed', 'failed': 'Failed',
    'timed_out': 'Timed out', 'interrupted': 'Interrupted', 'cancelled': 'Cancelled'
}
PROBLEM_STATES = {'failed', 'timed_out', 'interrupted', 'cancelled'}


SCHEME_PATTERN = re.compile(r'^[a-z][a-z0-9+.-]*://', re.IGNORECASE)


def normalize_target(raw):
    '''
    accept targets typed without a scheme: assume https:// and flag it, so the
    sandbox may fall back to http:// when the https attempt fails
    '''
    url = (raw or '').strip()
    if url and not SCHEME_PATTERN.match(url):
        return 'https://' + url.lstrip('/'), True
    return url, False


def split_target(target):
    '''
    split a target URL into host and the rest, scheme dropped, for compact display
    '''
    target = str(target or '')
    with ignore_exception(Exception):
        parts = urlsplit(target if '://' in target else '//' + target)
        if parts.netloc:
            rest = parts.path + ('?' + parts.query if parts.query else '')
            return parts.netloc, rest
    return target, ''


VNC_LABELS = {'active': 'Active', 'starting': 'Starting', 'inactive': 'Inactive', 'none': 'Not requested'}


def socket_listening(socket_path):
    '''
    is a sandbox still serving this control socket? The file outlives a box that was removed
    from outside (run.sh restart, docker rm -f), so only an accepted connection counts. The box
    drops an empty connection at once and it does not reset the session's idle timer.
    '''
    import socket
    probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    probe.settimeout(0.5)
    try:
        probe.connect(socket_path)
        return True
    except OSError:
        return False
    finally:
        probe.close()


def task_output_dir(task_id):
    return path.join(json_settings[environ["project_env"]]["output_folder"], task_id)


def read_vnc_session(task_id):
    '''
    live-session files the box writes into the task's output folder: saved metadata and
    whether its control socket still answers. The box runs hostile pages, so these files are
    read without following links (shared/safefs.py) and their content is validated.
    '''
    output_dir = task_output_dir(task_id)
    saved = read_task_json(output_dir, "vnc_session.json", max_size=16 * 1024, default={})
    if not isinstance(saved, dict):
        saved = {}
    if saved:
        port = saved.get("vnc_port")
        saved["vnc_port"] = port if isinstance(port, int) and port in vncports.PORT_RANGE else None
        token = saved.get("vnc_token")
        saved["vnc_token"] = token if isinstance(token, str) and re.fullmatch(r'[A-Za-z0-9_-]{20,128}', token) else None
    socket_alive = (saved.get("status") != "ended" and is_task_socket(output_dir, "control.sock")
                    and socket_listening(path.join(output_dir, "control.sock")))
    return saved, socket_alive, socket_alive, output_dir


def session_video_size(output_dir):
    '''
    size of a recorded session video worth offering, else 0
    '''
    size = task_file_size(output_dir, "session.mp4")
    return size if size and size > 1000 else 0


def session_horizon():
    '''
    no live session can outlive this: queue wait aside, the initial analysis (bounded by the
    worker time limit) plus the absolute session lifetime, with a margin
    '''
    config = json_settings[environ["project_env"]]
    return timedelta(seconds=config["worker"]["task_time_limit"] + config.get("interactive_max_lifetime", 1800) + 300)


def vnc_state(task_id, interactive, status, started_at=None):
    '''
    none (not requested), starting (requested, session not up yet), active, inactive (ended)
    '''
    if not interactive:
        return 'none'
    if status not in ('queued', 'running') and started_at and datetime.utcnow() - started_at > session_horizon():
        return 'inactive'  # far too old to be live: no file read, no socket probe
    saved, socket_alive, active, _ = read_vnc_session(task_id)
    if active:
        return 'active'
    if status in ('queued', 'running') and not saved and not socket_alive:
        return 'starting'
    return 'inactive'


def get_queue_tasks(limit=100):
    '''
    live task queue built from the task lifecycle collection (taskdblogs).
    end is None while a task is queued/running, set once it completes.
    '''
    tasks = []
    owner_id = request_owner_id()
    if not owner_id:
        return tasks
    with ignore_exception(Exception):
        cursor = CLIENT[defaultdb["dbname"]][defaultdb["taskdblogscoll"]].find(
            {"owner_id": owner_id}, {'task': 1, 'buffer': 1, 'domain': 1, 'type': 1, 'interactive': 1,
                                     'start': 1, 'started_at': 1, 'end': 1, 'status': 1, 'has_logs': 1,
                                     'logs': {'$slice': 1}}
        ).sort([("start", -1)]).limit(limit)
        for item in cursor:
            start = item.get("start")
            end = item.get("end")
            logs = item.get("logs") or []
            status = task_status(item)
            target = item.get("buffer", "") or item.get("domain", "") or "—"
            host, rest = split_target(target)
            tasks.append({
                "task": item.get("task", ""),
                "short": item.get("task", "")[:8],
                "target": target,
                "host": host,
                "rest": rest,
                "type": "File" if item.get("type") == "file" else "URL",
                "status": status,
                "status_label": STATUS_LABELS.get(status, status.replace('_', ' ').capitalize()),
                "vnc": vnc_state(item.get("task", ""), item.get("interactive"), status,
                                 item.get("started_at") or start),
                "submitted": _relative_time(start),
                "duration": _format_duration(start, end),
            })
    return tasks


# task_status() of shared/lifecycle.py, computed by MongoDB for every document
_STATE_EXPRESSION = {'$cond': [
    {'$in': ['$status', sorted(TERMINAL | {'running', 'queued'})]}, '$status',
    {'$cond': [{'$ifNull': ['$end', False]}, 'completed',
               {'$cond': [{'$or': [{'$eq': ['$has_logs', True]},
                                   {'$gt': [{'$size': {'$ifNull': ['$logs', []]}}, 0]}]},
                          'running', 'queued']}]}]}


def count_states(match):
    '''
    {state: count} for the tasks matching match, in one aggregation
    '''
    counts = {}
    with ignore_exception(Exception):
        for row in CLIENT[defaultdb["dbname"]][defaultdb["taskdblogscoll"]].aggregate([
                {'$match': match}, {'$group': {'_id': _STATE_EXPRESSION, 'n': {'$sum': 1}}}]):
            counts[row['_id']] = row['n']
    return counts


def get_queue_kpis(tasks=None):
    '''
    summary counters for the queue KPI row, over all of the user's tasks
    '''
    owner_id = request_owner_id()
    counts = count_states({'owner_id': owner_id}) if owner_id else {}
    return {
        "total": sum(counts.values()),
        "running": counts.get("running", 0),
        "queued": counts.get("queued", 0),
        "completed": sum(n for state, n in counts.items() if state in TERMINAL),
        "failed": sum(n for state, n in counts.items() if state in PROBLEM_STATES),
    }


class CustomQueueView(BaseView):
    '''
    live task queue view (auto-refreshing)
    '''
    extra_js = ['/static/queue.js']

    @expose('/', methods=['GET', 'POST'])
    def index(self):
        '''
        GET renders the queue shell, POST returns the current queue as JSON
        '''
        if request.method == 'POST':
            tasks = get_queue_tasks()
            return jsonify({"tasks": tasks, "kpis": get_queue_kpis(tasks)})
        tasks = get_queue_tasks()
        return self.render("queue.html", tasks=tasks, kpis=get_queue_kpis(tasks))

    def is_accessible(self):
        '''
        is accessible
        '''
        return current_user.is_authenticated

    def inaccessible_callback(self, name, **kwargs):
        '''
        if not accessible then go to login
        '''
        return redirect(url_for('admin.login_view', next=request.url))


def _as_text(value):
    '''
    certificate fields arrive as strings, lists of strings or lists of single-key dicts
    '''
    if isinstance(value, (list, tuple)):
        items = [list(x.values())[0] if isinstance(x, dict) and x else x for x in value]
        return ', '.join(str(x) for x in items if x not in (None, ''))
    return str(value or '')


_BODY_OPEN = re.compile(rb'<body[^>]*>', re.IGNORECASE)


def report_body(html):
    '''
    the inner <body> of a stored report. Reports come from backend/template.html, whose
    content is escaped by Jinja, so the literal tags only appear once: slicing replaces a
    full BeautifulSoup parse on every report view.
    '''
    if isinstance(html, str):
        html = html.encode('utf-8')
    opening = _BODY_OPEN.search(html)
    closing = html.lower().rfind(b'</body>')
    if opening and closing > opening.end():
        return html[opening.end():closing].decode('utf-8', 'ignore')
    found = BeautifulSoup(html, 'html.parser').find('body')
    return found.decode_contents() if found else html.decode('utf-8', 'ignore')


def load_report_summary(task_id):
    '''
    the structured summary qbreport stores next to the HTML report (empty dict if absent)
    '''
    with ignore_exception(Exception):
        raw = get_it_fs(defaultdb["dbname"], {"task": task_id, "contentType": "application/json; type=ai_summary"})
        if raw:
            return loads(raw.decode('utf-8', 'ignore') if isinstance(raw, bytes) else raw)
    return {}


def report_run_details(task_id):
    '''
    header and side-rail facts for the report page: status, timing, options, summary
    '''
    doc = CLIENT[defaultdb["dbname"]][defaultdb["taskdblogscoll"]].find_one(
        {"task": task_id, "owner_id": request_owner_id()}, {"logs": 0}) or {}
    status = task_status(doc) if doc else 'completed'
    start, end = doc.get("start"), doc.get("end")
    summary = load_report_summary(task_id)
    if summary:
        with_availability(summary)
    url_info = summary.get("url_analysis", {}) or {}
    page = summary.get("page_content", {}) or {}
    cert = summary.get("ssl_certificate", {}) or {}
    target = doc.get("buffer") or url_info.get("submitted_url") or doc.get("domain") or task_id
    return {
        "status": status,
        "status_label": STATUS_LABELS.get(status, status),
        "target": target,
        "started": start.strftime('%d %b %Y, %H:%M UTC') if start else '',
        "duration": _format_duration(start, end) if start else '',
        "elapsed_seconds": max(0, int(((end or datetime.utcnow()) - start).total_seconds())) if start else 0,
        "error": doc.get("error") if status in PROBLEM_STATES else '',
        "has_summary": bool(summary),
        "final_url": url_info.get("final_url") or '',
        "redirected": bool(url_info.get("redirected")),
        "final_domain": url_info.get("final_domain") or '',
        "page_title": page.get("page_title") or '',
        "cert_issuer": _as_text(cert.get("issuer")),
        "cert_until": _as_text(cert.get("valid_until")),
        "cert_expired": bool(cert.get("expired")),
        "dns_count": len(summary.get("dns_records") or []),
        "indicators": [str(x).replace('_', ' ') for x in (summary.get("threat_indicators") or [])],
        "options": [(label, bool(doc.get(key))) for key, label in REPORT_OPTION_LABELS],
        "useragent": doc.get("useragent") or '',
        "timeouts": [doc.get("url_timeout"), doc.get("analyzer_timeout")],
        "proxy": bool(doc.get("use_proxy")),
        "unreachable": explain_reachability(summary.get("reachability")),
        "availability": summary.get("availability") or {},
        "unreachable_detail": (summary.get("reachability") or {}).get("detail", ''),
        "retry": retry_without_tor(doc),
    }


def _choice(value, field, fallback):
    allowed = [value for value, _ in BufferForm.__dict__[field].kwargs['choices']]
    return value if value in allowed else fallback


def retry_without_tor(doc):
    '''
    the same analysis as a New Analysis form submission, minus Tor (the analyst decides:
    without Tor the target sees the sandbox's public IP)
    '''
    if not doc or not doc.get("use_proxy"):
        return None
    target = doc.get("buffer") or ''
    if doc.get("scheme_fallback") and target.startswith('https://'):
        target = target[len('https://'):]  # keep the https-then-http behaviour of the original
    return {
        "buffer": target,
        "choices": [key for key, _ in SWITCHES if key != 'use_proxy' and doc.get(key)],
        "useragents": doc.get("useragent") if doc.get("useragent") in SWITCHES_MAPPED else 'Chrome',
        "urltimeout": _choice(doc.get("url_timeout"), 'urltimeout', URL_TIMEOUT),
        "analyzertimeout": _choice(doc.get("analyzer_timeout"), 'analyzertimeout', ANALYZER_TIMEOUT),
        "interactivetimeout": _choice(doc.get("interactive_timeout"), 'interactivetimeout', 300),
    }


REPORT_OPTION_LABELS = [
    ('take_screenshot', 'Viewport screenshot'),
    ('take_full_screenshot', 'Full-page screenshot'),
    ('sniffer_on', 'Packet capture'),
    ('block_cookies', 'Cookie banners dismissed'),
    ('interactive', 'Live browser session'),
    ('record_vnc', 'Session recording'),
]


class CustomReportView(BaseView):
    '''
    per-task report viewer (HTML and JSON), reached from the task queue
    '''
    def is_visible(self):
        '''
        hidden from the sidebar, opened from a queue row
        '''
        return False

    def is_accessible(self):
        return current_user.is_authenticated

    def inaccessible_callback(self, name, **kwargs):
        return redirect(url_for('admin.login_view', next=request.url))

    @expose('/')
    def index(self):
        return redirect('/queue/')

    @expose('/<task_id>')
    def view(self, task_id):
        '''
        render the stored HTML report body inside the themed layout
        '''
        body = ""
        with ignore_exception(Exception):
            item = get_it_fs(defaultdb["dbname"], {"task": task_id, 'contentType': 'text/html'})
            if item:
                body = report_body(item)
        return self.render("report.html", task_id=task_id, report_body=body, run=report_run_details(task_id))

    @expose('/<task_id>/json')
    def view_json(self, task_id):
        '''
        return the stored JSON report as a downloadable/inline document
        '''
        item = None
        with ignore_exception(Exception):
            item = get_it_fs(defaultdb["dbname"], {"task": task_id, 'contentType': 'application/json'})
        if not item:
            return jsonify(error="No JSON report for this task"), 404
        if isinstance(item, bytes):
            item = item.decode('utf-8', 'ignore')
        return APP.response_class(item, mimetype='application/json')


class CustomTaskLogView(BaseView):
    '''
    per-task log viewer, reached from the task queue
    '''
    def is_visible(self):
        return False

    def is_accessible(self):
        return current_user.is_authenticated

    def inaccessible_callback(self, name, **kwargs):
        return redirect(url_for('admin.login_view', next=request.url))

    @expose('/')
    def index(self):
        return redirect('/queue/')

    @expose('/<task_id>')
    def view(self, task_id):
        '''
        show the log lines captured for a single task
        '''
        target = task_id
        logs = []
        with ignore_exception(Exception):
            item = CLIENT[defaultdb["dbname"]][defaultdb["taskdblogscoll"]].find_one({"task": task_id})
            if item:
                target = item.get("buffer") or item.get("domain") or task_id
                logs = get_task_logs(defaultdb['dbname'], task_id, request_owner_id(), item.get('logs') or [])
        return self.render("tasklog.html", task_id=task_id, target=target, logs=logs)


def find_and_srot(database, collection, key, var):
    '''
    hmm finding by time is weird?
    '''
    temp_list = []
    if key == "time":
        items = list(CLIENT[database][collection].find().sort([('_id', -1)]).limit(1))
    else:
        items = list(CLIENT[database][collection].find({key: {"$gt": var}}).sort([(key, ASCENDING)]))
    for item in items:
        temp_list.append("{} {}".format(item["time"].isoformat(), item["message"]))
    if len(temp_list) > 0:
        return "\n".join(temp_list), str(items[-1]["_id"])
    return "", 0


def get_last_logs(json):
    '''
    get last item from logs
    '''
    owner_id = request_owner_id()
    if not owner_id:
        return {'id': 0, 'logs': ''}
    cursor = json.get('id', 0)
    initial = cursor in (0, '0', 'legacy')
    query = {'owner_id': owner_id}
    if not initial:
        try:
            query['_id'] = {'$gt': ObjectId(cursor)}
        except Exception:
            raise ValueError('Invalid log cursor')
    collection = CLIENT[defaultdb['dbname']][defaultdb['loglinescoll']]
    records = list(collection.find(query, {'message': 1}).sort('_id', -1 if initial else 1).limit(201))
    more = len(records) > 200 and not initial
    if initial:
        records = list(reversed(records[:200]))
    else:
        records = records[:200]
    if records:
        return {'id': str(records[-1]['_id']), 'logs': '\n'.join(row['message'] for row in records),
                'reset': cursor in (0, '0'), 'has_more': more}
    if cursor in (0, '0'):
        # A bounded snapshot preserves access to old embedded logs, once per page.
        docs = list(CLIENT[defaultdb['dbname']][defaultdb['taskdblogscoll']].find(
            {'owner_id': owner_id}, {'task': 1, 'start': 1, 'logs': {'$slice': -20}}).sort('start', -1).limit(10))
        lines = [line for doc in reversed(docs) for line in (doc.get('logs') or [])][-200:]
        return {'id': 'legacy', 'logs': '\n'.join(lines), 'reset': True, 'has_more': False}
    return {'id': cursor, 'logs': '', 'reset': False, 'has_more': False}


class CustomLogsView(BaseView):
    '''
    logs view
    '''
    extra_js = ['/static/activelogs.js']

    @expose('/', methods=['GET', 'POST'])
    def index(self):
        '''
        main entry
        '''
        if request.method == 'GET':
            return self.render("activelogs.html")
        elif request.method == 'POST':
            if request.json:
                json_content = request.get_json(silent=True)
                try:
                    return jsonify(get_last_logs(json_content))
                except (ValueError, AttributeError):
                    return jsonify(error='Invalid log cursor'), 400
        return jsonify({"Error": "Something wrong"})

    def is_accessible(self):
        '''
        is accessible
        '''
        return current_user.is_authenticated

    def inaccessible_callback(self, name, **kwargs):
        '''
        if not accessible then go to login
        '''
        return redirect(url_for('admin.login_view', next=request.url))


class CheckTask(BaseView):
    '''
    check task view (This acts as api)
    '''
    @expose('/', methods=['POST', 'GET'])
    def index(self):
        '''
        check task route
        '''
        if request.method == 'POST':
            if request.json:
                json_content = request.get_json(silent=True)
                task_id = json_content.get('task') if isinstance(json_content, dict) else None
                item = owned_task(task_id)
                if not item:
                    return jsonify(error="Task not found"), 404
                if item:
                    if item["end"]:
                        item = get_it_fs(defaultdb["dbname"], {"task": json_content["task"], 'contentType': 'text/html'})
                        if item:
                            return report_body(item)
                        return "Something wrong"
            return ""
        return self.render("activelogs.html")

    def is_visible(self):
        '''
        not visable in the bar (just an api)
        '''
        return False

    def is_accessible(self):
        '''
        is accessible
        '''
        return current_user.is_authenticated

    def inaccessible_callback(self, name, **kwargs):
        '''
        if not accessible then go to login
        '''
        return redirect(url_for('admin.login_view', next=request.url))


def update_gridfs_report(task_id, new_screenshot_base64, new_full_screenshot_base64=None):
    try:
        from base64 import b64decode
        payload = b64decode(new_screenshot_base64, validate=True)
        put_artifact(defaultdb['dbname'], task_id, 'normal_image', payload, 'image/png')
        try:
            put_artifact(defaultdb['dbname'], task_id, 'ai_image_jpeg', preview_jpeg(payload), 'image/jpeg')
        except Exception:
            pass
        if new_full_screenshot_base64:
            put_artifact(defaultdb['dbname'], task_id, 'full_image',
                         b64decode(new_full_screenshot_base64, validate=True), 'image/png')
        # New reports already reference these endpoints; do not parse/rewrite HTML.
        collection = CLIENT[defaultdb['dbname']][defaultdb['reportscoll']]
        report = collection.find_one({'task': task_id, 'type': 'text/html'},
                                     {'file': 1, 'artifact_references': 1})
        if report and not report.get('artifact_references'):
            # Convert an old inline report once, then future updates only replace binaries.
            html = get_it_fs(defaultdb['dbname'], {'_id': report['file']})
            soup = BeautifulSoup(html, 'html.parser')
            for css, kind in [('table-Screenshot', 'normal_image'), ('table-Full_Screenshot', 'full_image')]:
                table = soup.find('tbody', class_=css)
                image = table.find('img', class_='fullsize') if table else None
                if image and (kind == 'normal_image' or new_full_screenshot_base64):
                    image['src'] = f'/api/v1/tasks/{task_id}/images/{kind}'
            from gridfs import GridFS
            fs = GridFS(CLIENT[defaultdb['dbname']])
            file_id = fs.put(str(soup).encode(), task=task_id, content_type='text/html')
            collection.update_one({'_id': report['_id']}, {'$set': {
                'file': file_id, 'artifact_references': True}})
            fs.delete(report['file'])
    except Exception as e:
        print(f"Error updating GridFS report: {e}", flush=True)


LIVE_ACTIONS = ('click', 'scroll', 'close', 'screenshot')
# a full-page PNG (16000 px max) in base64, plus the viewport one, fits comfortably
LIVE_RESPONSE_LIMIT = 96 * 1024 * 1024
LIVE_SOCKET_TIMEOUT = 30


def live_command(payload):
    '''
    the only commands forwarded to a sandbox, with bounded, typed arguments
    '''
    if not isinstance(payload, dict) or payload.get('action') not in LIVE_ACTIONS:
        raise ValueError('action must be one of: ' + ', '.join(LIVE_ACTIONS))
    command = {'action': payload['action']}

    def number(name, low, high):
        value = payload.get(name, 0)
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not low <= value <= high:
            raise ValueError(f'{name} must be a number between {low} and {high}')
        return int(value)

    if command['action'] == 'click':
        command.update(x=number('x', 0, 20000), y=number('y', 0, 20000), is_full=bool(payload.get('is_full')))
    elif command['action'] == 'scroll':
        command['amount'] = number('amount', -100000, 100000)
    if payload.get('screenshot'):
        command['screenshot'] = True
    return command


def ask_sandbox(socket_path, command):
    '''
    one request/answer over the task's control socket, bounded in time and size
    '''
    import socket
    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    client.settimeout(LIVE_SOCKET_TIMEOUT)
    try:
        client.connect(socket_path)
        client.sendall(dumps(command).encode('utf-8'))
        chunks, size = [], 0
        while True:
            chunk = client.recv(65536)
            if not chunk:
                break
            size += len(chunk)
            if size > LIVE_RESPONSE_LIMIT:
                raise ValueError('Sandbox answer too large')
            chunks.append(chunk)
    finally:
        client.close()
    answer = loads(b''.join(chunks).decode('utf-8'))
    if not isinstance(answer, dict):
        raise ValueError('Invalid sandbox answer')
    return answer


@APP.route('/live_interact/<task_id>', methods=['POST'])
@CSRF.exempt
def live_interact(task_id):
    if not check_api_auth():
        return jsonify(error="Unauthorized"), 401
    try:
        command = live_command(request.get_json(silent=True))
    except ValueError as error:
        return jsonify(error=str(error)), 400

    output_dir = task_output_dir(task_id)
    if not is_task_socket(output_dir, "control.sock"):
        return jsonify(error="Session not active or socket not found"), 404
    try:
        res = ask_sandbox(path.join(output_dir, "control.sock"), command)
    except Exception as error:
        APP.logger.warning('live_interact %s: %s', task_id, error)
        return jsonify(error="The live session did not answer"), 502
    if res.get('status') != 'ok':
        return jsonify(error='The live session refused the command'), 502

    new_screenshot = res.get('screenshot')
    if isinstance(new_screenshot, str) and new_screenshot:
        full = res.get('full_screenshot')
        update_gridfs_report(task_id, new_screenshot, full if isinstance(full, str) else None)

    if command['action'] == 'close':
        # The box itself records the end of the session in vnc_session.json; this service
        # never writes into a sandbox's folder. It only frees the session's port lease, which
        # it can do for this task alone.
        saved = read_task_json(output_dir, "vnc_session.json", max_size=16 * 1024, default={}) or {}
        port = saved.get("vnc_port") if isinstance(saved, dict) else None
        if isinstance(port, int):
            vncports.release(port, task_id)

    answer = {'status': 'ok'}
    if 'message' in res and isinstance(res['message'], str):
        answer['message'] = res['message'][:200]
    for key in ('screenshot', 'full_screenshot'):
        if isinstance(res.get(key), str):
            answer[key] = res[key]
    return jsonify(answer)


@APP.route('/live_interact/<task_id>/status', methods=['GET'])
@CSRF.exempt
def live_interact_status(task_id):
    if not check_api_auth():
        return jsonify(error="Unauthorized"), 401

    saved, _, is_active, output_dir = read_vnc_session(task_id)
    has_video = (not is_active) and bool(session_video_size(output_dir))

    data = {
        "task": task_id,
        "active": is_active,
        "status": "active" if is_active else "ended",
        "vnc_port": saved.get("vnc_port"),
        "vnc_token": saved.get("vnc_token") if is_active else None,
        "record_vnc": bool(saved.get("record_vnc", False)),
        "has_video": has_video,
        "video_url": f"/api/v1/tasks/{task_id}/video" if has_video else None
    }

    response = jsonify(data)
    response.headers['Cache-Control'] = 'no-store'
    return response


@APP.route('/api/v1/tasks/<task_id>/video', methods=['GET'])
@CSRF.exempt
def get_task_video(task_id):
    if not check_api_auth():
        return jsonify(error="Unauthorized"), 401
    try:
        # opened without following links: a sandbox cannot point this at another file
        handle = open_task_file(task_output_dir(task_id), "session.mp4")
    except OSError:
        return jsonify(error="No video recording found for this task"), 404
    try:
        # /proc/self/fd/N reopens the very file just validated (not the name, which the
        # sandbox could swap), and lets Werkzeug serve byte ranges for seeking
        return send_file('/proc/self/fd/{}'.format(handle.fileno()), mimetype='video/mp4',
                         conditional=True, etag=False, max_age=0)
    finally:
        handle.close()


def api_key_collection():
    return CLIENT[defaultdb['dbname']]['api_keys']


def request_owner_id():
    if hasattr(g, 'owner_id'):
        return g.owner_id
    auth_header = request.headers.get("Authorization", "")
    api_key_header = request.headers.get("X-API-Key", "")
    if 'X-API-Key' in request.headers or 'Authorization' in request.headers:
        token = api_key_header.strip() if api_key_header else (
            auth_header[7:].strip() if auth_header.startswith('Bearer ') else '')
        owner_id = authenticate_api_key(api_key_collection(), token)
        if owner_id and not User.objects(id=owner_id).first():
            owner_id = None
    else:
        owner_id = str(current_user.get_id()) if current_user.is_authenticated else None
    g.owner_id = owner_id
    return owner_id


def check_api_auth():
    return request_owner_id() is not None


def owned_task(task_id):
    owner_id = request_owner_id()
    if not owner_id or not isinstance(task_id, str):
        return None
    try:
        if str(UUID(task_id)) != task_id:
            return None
    except (ValueError, AttributeError):
        return None
    if getattr(g, 'task_doc', {}).get('task') == task_id:
        return g.task_doc
    item = CLIENT[defaultdb['dbname']][defaultdb['taskdblogscoll']].find_one(
        {'task': task_id, 'owner_id': owner_id},
        {'task': 1, 'owner_id': 1, 'start': 1, 'end': 1, 'buffer': 1, 'domain': 1,
         'has_logs': 1, 'status': 1, 'error': 1, 'logs': {'$slice': 1}})
    if item:
        g.task_doc = item
    return item


def admission_refusal(owner_id):
    '''
    why a new task cannot be queued now (too many unfinished tasks for this user, or in
    total), else None. Counted before the insert: concurrent submissions can overshoot by
    the number of simultaneous requests, never more.
    '''
    config = json_settings[environ['project_env']]
    collection = CLIENT[defaultdb['dbname']][defaultdb['taskdblogscoll']]
    unfinished = {'end': None, 'status': {'$in': ['queued', 'running']}}
    per_user = int(config.get('max_active_tasks_per_user', 5))
    if collection.count_documents(dict(unfinished, owner_id=owner_id), limit=per_user) >= per_user:
        return f'You already have {per_user} analyses queued or running; wait for one to finish.'
    total = int(config.get('max_active_tasks_total', 25))
    if collection.count_documents(unfinished, limit=total) >= total:
        return 'The sandbox is at capacity; try again in a minute.'
    return None


def enqueue_owned_task(result):
    # Persist ownership before dispatch: status/authorization must work while queued.
    tasks = CLIENT[defaultdb['dbname']][defaultdb['taskdblogscoll']]
    tasks.insert_one(dict(result, start=datetime.utcnow(), end=None, logs=[], status='queued'))
    try:
        return CELERY.send_task(json_settings[environ['project_env']]['worker']['name'],
                                args=[result], task_id=result['task'],
                                queue=json_settings[environ['project_env']]['worker']['queue'])
    except Exception:
        tasks.update_one({'task': result['task'], 'owner_id': result['owner_id']},
                         {'$set': {'dispatch_failed': True, 'status': 'failed',
                                   'end': datetime.utcnow(), 'error': 'Queue dispatch failed'}})
        raise


@APP.before_request
def enforce_task_ownership():
    task_id = (request.view_args or {}).get('task_id')
    if task_id is None:
        return None
    if not check_api_auth():
        return jsonify(error='Unauthorized'), 401
    if not owned_task(task_id):
        return jsonify(error='Task not found'), 404


class ApiKeysView(BaseView):
    def is_accessible(self):
        return current_user.is_authenticated

    def inaccessible_callback(self, name, **kwargs):
        return redirect(url_for('admin.login_view', next=request.url))

    @expose('/', methods=['GET', 'POST'])
    def index(self):
        owner_id = str(current_user.get_id())
        new_token = None
        if request.method == 'POST':
            action = request.form.get('action')
            if action == 'create':
                try:
                    new_token = create_api_key(api_key_collection(), owner_id,
                                               request.form.get('label', ''))
                except ValueError as exc:
                    flash(str(exc), 'error')
            elif action == 'revoke':
                try:
                    key_id = ObjectId(request.form.get('key_id', ''))
                except Exception:
                    return jsonify(error='Key not found'), 404
                if not revoke_api_key(api_key_collection(), owner_id, key_id):
                    return jsonify(error='Key not found'), 404
                flash('API key revoked.', 'success')
                return redirect(url_for('.index'))
            else:
                return jsonify(error='Invalid action'), 400
        keys = list(api_key_collection().find({'owner_id': owner_id}, {'digest': 0})
                    .sort('created_at', -1))
        response = APP.make_response(self.render('api_keys.html', keys=keys, new_token=new_token))
        response.headers['Cache-Control'] = 'no-store'
        response.headers['Referrer-Policy'] = 'no-referrer'
        return response


@APP.route('/api/v1/analyze', methods=['POST'])
@CSRF.exempt
def api_analyze():
    if not check_api_auth():
        return jsonify(error="Unauthorized. Provide valid X-API-Key or Bearer token."), 401

    data = request.get_json(silent=True) or {}
    if not isinstance(data, dict):
        return jsonify(error='Expected a JSON object'), 400
    try:
        timeouts = validate_timeouts(data)
    except ValueError as error:
        return jsonify(error=str(error)), 400
    if not isinstance(data.get('url', data.get('buffer', '')), str):
        return jsonify(error='URL must be a string'), 400
    url, scheme_fallback = normalize_target(data.get("url") or data.get("buffer") or "")
    if not url:
        return jsonify(error="Missing required 'url' parameter."), 400

    try:
        url_validators.url(url)
    except Exception:
        return jsonify(error="Invalid URL format."), 400

    task_id = str(uuid4())
    result = {
        "task": task_id,
        "owner_id": request_owner_id(),
        "buffer": url,
        "scheme_fallback": scheme_fallback,
        "use_proxy": bool(data.get("use_tor", data.get("use_proxy", True))),
        "no_redirect": bool(data.get("no_redirect", False)),
        "take_screenshot": bool(data.get("take_screenshot", data.get("take_full_screenshot", True))),
        "take_full_screenshot": bool(data.get("take_full_screenshot", False)),
        "sniffer_on": bool(data.get("sniffer_on", False)),
        "interactive": bool(data.get("interactive", False)),
        "record_vnc": bool(data.get("record_vnc", False)),
        "block_cookies": bool(data.get("block_cookies", True)),
        **timeouts,
        # only a known profile name is stored; anything else falls back to the default
        "useragent": data.get("useragent") if data.get("useragent") in SWITCHES_MAPPED else "Chrome",
        "useragent_mapped": SWITCHES_MAPPED.get(data.get("useragent"), SWITCHES_MAPPED['Chrome'])
    }
    refused = admission_refusal(result['owner_id'])
    if refused:
        response = jsonify(error=refused)
        response.headers['Retry-After'] = '60'
        return response, 429

    enqueue_owned_task(result)

    return jsonify({
        "status": "queued",
        "task_id": task_id,
        "target_url": url,
        "use_tor": result["use_proxy"],
        "use_proxy": result["use_proxy"],
        "created_at": datetime.utcnow().isoformat() + "Z"
    }), 201


@APP.route('/api/v1/tasks/<task_id>', methods=['GET'])
@CSRF.exempt
def api_task_status(task_id):
    if not check_api_auth():
        return jsonify(error="Unauthorized."), 401

    item = owned_task(task_id)
    if not item:
        return jsonify(error=f"Task '{task_id}' not found."), 404

    start = item.get("start")
    end = item.get("end")
    logs = item.get("logs") or []

    status = task_status(item)

    response = jsonify({
        "task_id": task_id,
        "target_url": item.get("buffer", ""),
        "status": status,
        "error": item.get('error'),
        "submitted_at": start.isoformat() + "Z" if start else None,
        "completed_at": end.isoformat() + "Z" if end else None,
        "duration": _format_duration(start, end)
    })
    # polled by the report page while a task runs: a cached answer would keep it waiting
    response.headers['Cache-Control'] = 'no-store'
    return response, 200


@APP.route('/api/v1/tasks/<task_id>/summary', methods=['GET'])
@CSRF.exempt
def api_task_summary(task_id):
    if not check_api_auth():
        return jsonify(error="Unauthorized."), 401

    task_doc = owned_task(task_id)
    if not task_doc:
        return jsonify(error=f"Task '{task_id}' not found."), 404

    state = task_status(task_doc)
    if state in TERMINAL and state != 'completed':
        # A target that could not be loaded is a finding (phishing pages are taken down
        # quickly), not a broken analysis: its summary is served, flagged page_unavailable.
        stored = load_report_summary(task_id) if state == 'failed' else {}
        if stored and with_availability(stored)['page_unavailable']:
            stored.update(status=state, error=task_doc.get('error') or '')
            return summary_response(task_id, stored)
        return jsonify(task_id=task_id, status=state,
                       error=task_doc.get('error') or 'Analysis did not complete successfully'), 422

    if not task_doc.get("end"):
        return jsonify({
            "task_id": task_id,
            "status": "running" if task_doc.get('has_logs') or task_doc.get("logs") else "queued",
            "message": "Analysis is still in progress. Check back shortly."
        }), 202

    import json
    ai_raw = get_it_fs(defaultdb["dbname"], {"task": task_id, "contentType": "application/json; type=ai_summary"})
    if ai_raw:
        if isinstance(ai_raw, bytes):
            ai_raw = ai_raw.decode('utf-8', 'ignore')
        summary = json.loads(ai_raw)
        return summary_response(task_id, with_availability(summary))

    raw_analyzer = get_it_fs(defaultdb["dbname"], {"task": task_id, "contentType": "application/json"})
    if not raw_analyzer:
        return jsonify(error="Analysis output not found for this task."), 404

    try:
        if isinstance(raw_analyzer, bytes):
            raw_analyzer = raw_analyzer.decode('utf-8', 'ignore')
        parsed_analyzer = json.loads(raw_analyzer)
        heuristics = table_field(parsed_analyzer, 'extracted_table', 'ai_heuristics', {})
        cert = table_field(parsed_analyzer, 'extracted_table', 'Certificate', {})
        dns = table_field(parsed_analyzer, 'extracted_table', 'dns_records', [])

        fallback_summary = {
            "task_id": task_id,
            "status": "completed",
            "url_analysis": {
                "submitted_url": task_doc.get("buffer", ""),
                "final_url": heuristics.get("final_url", task_doc.get("buffer", "")),
                "initial_domain": task_doc.get("domain", ""),
                "final_domain": heuristics.get("final_domain", task_doc.get("domain", "")),
                "redirected": heuristics.get("redirected", False),
                "is_punycode_homograph": heuristics.get("is_punycode", False)
            },
            "page_content": {
                "page_title": heuristics.get("page_title", ""),
                "has_password_field": heuristics.get("has_password_field", False),
                "password_field_count": heuristics.get("password_field_count", 0),
                "has_credential_inputs": heuristics.get("has_credential_inputs", False),
                "has_credit_card_inputs": heuristics.get("has_credit_card_inputs", False),
                "form_action_targets": heuristics.get("form_actions", []),
                "detected_brands": heuristics.get("detected_brands", []),
                "brand_domain_mismatch": heuristics.get("brand_domain_mismatch", False),
                "takedown_notice": heuristics.get("takedown_notice")
            },
            "ssl_certificate": {
                "issuer": cert.get("Issuer", ""),
                "subject": cert.get("Subjects", ""),
                "valid_from": cert.get("Valid From", ""),
                "valid_until": cert.get("Valid Until", ""),
                "expired": cert.get("Expired", False)
            },
            "dns_records": dns,
            "threat_indicators": heuristics.get("threat_indicators", []),
            "reachability": table_field(parsed_analyzer, 'extracted_table', 'reachability'),
            "screenshot_url": f"/api/v1/tasks/{task_id}/screenshot"
        }
        return summary_response(task_id, with_availability(fallback_summary), parsed_analyzer)
    except Exception as ex:
        APP.logger.warning('summary %s: %s', task_id, ex)
        return jsonify(error="Error compiling summary."), 500


@APP.route('/api/v1/tasks/<task_id>/screenshot', methods=['GET'])
@CSRF.exempt
def api_task_screenshot(task_id):
    if not check_api_auth():
        return jsonify(error="Unauthorized."), 401

    for kind in ('ai_image_jpeg', 'normal_image'):
        artifact = open_artifact(defaultdb['dbname'], task_id, kind)
        if artifact:
            return image_response(task_id, kind, artifact)
    image = task_image(task_id)
    if image:
        payload, mime = image
        return Response(payload, mimetype=mime)
    return jsonify(error=f"Screenshot not found for task '{task_id}'."), 404


def task_image(task_id, kind=None, analysis=None):
    kinds = (kind,) if kind else ('ai_image_jpeg', 'normal_image')
    for selected in kinds:
        image = get_artifact(defaultdb['dbname'], task_id, selected)
        if image:
            return image
    # Compatibility for existing inline reports; no filesystem path from JSON is opened.
    if analysis is None:
        import json
        raw = get_it_fs(defaultdb['dbname'], {'task': task_id, 'contentType': 'application/json'})
        if not raw:
            return None
        analysis = json.loads(raw)
    from binascii import unhexlify
    for selected in kinds:
        table = 'network_table' if selected == 'circular_layout' else 'screenshot_table'
        value = table_field(analysis, table, selected)
        if isinstance(value, str) and value:
            return unhexlify(value.encode()), ARTIFACT_NAMES[selected][1]
    return None


def summary_response(task_id, summary, analysis=None):
    if request.args.get('include_screenshot', 'true').lower() in ('false', '0', 'no'):
        summary.pop('screenshot_base64', None)
    else:
        current = get_artifact(defaultdb['dbname'], task_id, 'ai_image_jpeg') or get_artifact(defaultdb['dbname'], task_id, 'normal_image')
        if current or not summary.get('screenshot_base64'):
            from base64 import b64encode
            image = current or task_image(task_id, analysis=analysis)
            summary['screenshot_base64'] = (
                f'data:{image[1]};base64,{b64encode(image[0]).decode()}' if image else '')
    return jsonify(summary), 200


def image_response(task_id, kind, artifact=None):
    artifact = artifact or open_artifact(defaultdb['dbname'], task_id, kind)
    if artifact:
        file, metadata = artifact
        def chunks():
            while True:
                chunk = file.read(64 * 1024)
                if not chunk:
                    break
                yield chunk
        response = Response(chunks(), mimetype=metadata['content_type'])
        response.content_length = file.length
        response.set_etag(metadata['sha256'])
        response.headers['Cache-Control'] = 'private, no-cache'
        return response.make_conditional(request)
    image = task_image(task_id, kind)
    if image:
        return Response(image[0], mimetype=image[1])
    return jsonify(error='Image not found'), 404


@APP.route('/api/v1/tasks/<task_id>/images/<kind>', methods=['GET'])
@CSRF.exempt
def api_task_image(task_id, kind):
    if kind not in ARTIFACT_NAMES:
        return jsonify(error='Image not found'), 404
    return image_response(task_id, kind)


class CustomMenuLink(MenuLink):
    '''
    items will the header top left
    '''

    def is_accessible(self):
        '''
        is accessible
        '''
        return current_user.is_authenticated

    def inaccessible_callback(self, name, **kwargs):
        '''
        if not accessible then go to login
        '''
        return redirect(url_for('admin.login_view', next=request.url))


ADMIN = Admin(APP, "UrlProbe", index_view=CustomAdminIndexView(url='/'), base_template='base.html', template_mode='bootstrap3')
ADMIN.add_link(CustomMenuLink(name='Logout', category='', url="/logout", icon_type='glyph', icon_value='glyphicon glyphicon-log-out'))
ADMIN.add_view(CustomViewBufferForm(name="New Analysis", endpoint='url', menu_icon_type='glyph', menu_icon_value='glyphicon-plus'))
ADMIN.add_view(CustomQueueView(name="Task Queue", endpoint='queue', menu_icon_type='glyph', menu_icon_value='glyphicon-tasks', category='Monitor'))
ADMIN.add_view(CustomLogsView(name="Active Logs", endpoint='activelogs', menu_icon_type='glyph', menu_icon_value='glyphicon-flash', category='Monitor'))
ADMIN.add_view(ApiKeysView(name='API Keys', endpoint='apikeys', menu_icon_type='glyph', menu_icon_value='glyphicon-lock', category='Account'))
# Report / logs are reached from a task row in the queue, not from the sidebar.
ADMIN.add_view(CustomReportView(name='Report', endpoint='report'))
ADMIN.add_view(CustomTaskLogView(name='Task Log', endpoint='tasklog'))
ADMIN.add_view(CheckTask('Task', endpoint='task', menu_icon_type='glyph', menu_icon_value='glyphicon-user'))


APP.permanent_session_lifetime = timedelta(minutes=60)


@APP.before_request
def before_request():
    '''
    needed session fields
    '''
    session.permanent = True
    session.modified = True
    g.csp_nonce = secrets.token_urlsafe(18)


@APP.context_processor
def inject_csp_nonce():
    return {'csp_nonce': lambda: getattr(g, 'csp_nonce', '')}


def content_security_policy():
    '''
    scripts only from this site or carrying this response's nonce: inline scripts and
    on* attributes inside stored report HTML never run. Live sessions are framed from the
    VNC ports of this same host.
    '''
    host = urlsplit('//' + (request.host or 'localhost')).hostname or 'localhost'
    if ':' in host:
        host = '[' + host + ']'
    return '; '.join([
        "default-src 'self'",
        "script-src 'self' 'nonce-{}'".format(getattr(g, 'csp_nonce', '')),
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
        "font-src 'self' data: https://fonts.gstatic.com",
        "img-src 'self' data: blob:",
        "media-src 'self' blob:",
        "connect-src 'self'",
        "frame-src http://{0}:* https://{0}:*".format(host),
        "object-src 'none'",
        "base-uri 'self'",
        "form-action 'self'",
        "frame-ancestors 'self'",
    ])


@APP.after_request
def security_headers(response):
    response.headers.setdefault('Content-Security-Policy', content_security_policy())
    response.headers.setdefault('X-Frame-Options', 'SAMEORIGIN')
    response.headers.setdefault('X-Content-Type-Options', 'nosniff')
    response.headers.setdefault('Referrer-Policy', 'same-origin')
    response.headers.setdefault('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=()')
    if request.is_secure:
        response.headers.setdefault('Strict-Transport-Security', 'max-age=31536000')
    return response


def handle_all_errors(error):
    code = 500
    if isinstance(error, HTTPException):
        code = error.code
    return jsonify(error='Error', code=code), code


for exc in default_exceptions:
    APP.register_error_handler(exc, handle_all_errors)
