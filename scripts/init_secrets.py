"""Create the installation's private secrets once; never print their values.

.secrets/ (mode 0700, excluded from Git and from Docker build contexts) holds:
  flask-session.key       Flask session signing key                  0600
  redis-password          Redis requirepass                          0600
  mongo-root-password     MongoDB administration account              0644 (*)
  mongo-app-password      MongoDB application account (readWrite)     0644 (*)

(*) read inside the mongo container by its unprivileged `mongodb` user; the 0700 folder
keeps them private on the host. Existing files are never replaced.
"""
import os
from pathlib import Path
from secrets import token_urlsafe

FOLDER = Path(__file__).resolve().parents[1] / '.secrets'
SECRETS = [
    ('flask-session.key', 64, 0o600),
    ('redis-password', 32, 0o600),
    ('mongo-root-password', 32, 0o644),
    ('mongo-app-password', 32, 0o644),
]


def ensure(filename, length, mode):
    # Compose bind-mounts these paths; if one was missing Docker created an empty directory in its place.
    if filename.is_dir():
        if any(filename.iterdir()):
            raise SystemExit(f'{filename} is a non-empty directory; move it away and run this script again')
        filename.rmdir()
        print(f'Removed the empty directory Docker created in place of {filename.name}')
    try:
        descriptor = os.open(filename, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    except FileExistsError:
        filename.chmod(mode)
        print(f'Existing {filename.name} retained')
        return False
    with os.fdopen(descriptor, 'w') as output:
        output.write(token_urlsafe(length) + '\n')
    filename.chmod(mode)  # umask may have narrowed it
    print(f'Private {filename.name} created')
    return True


def main(only=None):
    FOLDER.mkdir(exist_ok=True)
    FOLDER.chmod(0o700)
    created = []
    for name, length, mode in SECRETS:
        if only is None or name in only:
            if ensure(FOLDER / name, length, mode):
                created.append(name)
    return created


if __name__ == '__main__':
    main()
