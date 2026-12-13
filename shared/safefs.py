"""Files inside a task's output folder are written by the sandbox, which runs hostile pages.

They are never trusted: a sandbox could replace any of them with a symlink (to a secret, to
code) or with a FIFO/device. Every service opens them through these helpers, which refuse
anything but a regular file directly inside the task folder and never follow a link.
"""
import json
import os
import stat
from tempfile import NamedTemporaryFile

_NOFOLLOW = getattr(os, 'O_NOFOLLOW', 0)
_NONBLOCK = getattr(os, 'O_NONBLOCK', 0)


class UnsafeFile(OSError):
    pass


def _check_name(name):
    if not name or name in ('.', '..') or '/' in name or '\0' in name:
        raise UnsafeFile(f'Invalid task file name: {name!r}')


def _check_dir(task_dir):
    info = os.lstat(task_dir)
    if not stat.S_ISDIR(info.st_mode):
        raise UnsafeFile('Task folder is not a directory')


def open_task_file(task_dir, name, max_size=None):
    '''
    open task_dir/name for reading (binary), refusing links, special files and, when
    max_size is given, files bigger than that. Returns a file object.
    '''
    _check_name(name)
    _check_dir(task_dir)
    descriptor = os.open(os.path.join(task_dir, name), os.O_RDONLY | _NOFOLLOW | _NONBLOCK)
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            raise UnsafeFile('Not a regular file')
        if max_size is not None and info.st_size > max_size:
            raise UnsafeFile('File too large')
        # back to blocking reads for a regular file
        if _NONBLOCK:
            os.set_blocking(descriptor, True)
        return os.fdopen(descriptor, 'rb')
    except BaseException:
        os.close(descriptor)
        raise


def read_task_bytes(task_dir, name, max_size=None):
    with open_task_file(task_dir, name, max_size) as handle:
        return handle.read()


def read_task_json(task_dir, name, max_size=1024 * 1024, default=None):
    '''
    parsed JSON of a small task file, or default when absent/unsafe/invalid
    '''
    try:
        return json.loads(read_task_bytes(task_dir, name, max_size).decode('utf-8'))
    except (OSError, ValueError):
        return default


def task_file_size(task_dir, name):
    '''
    size of a regular, non-link task file, else None
    '''
    try:
        _check_name(name)
        _check_dir(task_dir)
        info = os.lstat(os.path.join(task_dir, name))
    except OSError:
        return None
    return info.st_size if stat.S_ISREG(info.st_mode) else None


def is_task_socket(task_dir, name):
    '''
    a real UNIX socket (not a link to one elsewhere) inside the task folder
    '''
    try:
        _check_name(name)
        _check_dir(task_dir)
        return stat.S_ISSOCK(os.lstat(os.path.join(task_dir, name)).st_mode)
    except OSError:
        return False


def write_task_json(task_dir, name, data):
    '''
    replace task_dir/name atomically. os.replace swaps the directory entry itself, so a
    link planted at that name is replaced, never followed.
    '''
    _check_name(name)
    _check_dir(task_dir)
    temporary = None
    try:
        with NamedTemporaryFile('w', dir=task_dir, delete=False, prefix='.tmp-') as output:
            temporary = output.name
            json.dump(data, output)
        os.replace(temporary, os.path.join(task_dir, name))
        temporary = None
    finally:
        if temporary:
            try:
                os.unlink(temporary)
            except OSError:
                pass
