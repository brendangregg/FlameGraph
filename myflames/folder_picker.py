"""Native directory chooser (stdlib, Python 3.7+).

Public API: choose_directory() -> {'path': <absolute existing directory> | None,
'cancelled': bool}. The function takes no arguments: the helper executable, the
script and the starting location are all fixed constants, never caller input.

Wire contract:
  result.path      absolute path of an existing directory, or None when the
                   user cancelled the dialog.
  result.cancelled True exactly when the user cancelled (path is then None).

Failures raise ValueError with a message that tells the caller to offer a
manual-entry fallback instead. ValueError is raised when another chooser is
already open (a process-global nonblocking lock), the platform is unsupported,
the helper cannot be launched, the helper times out (120 s; subprocess.run
kills and waits the child before raising TimeoutExpired), the helper exits
non-zero, or the returned path contains ASCII control characters, is relative
or does not name an existing directory. Spaces, unicode and quotes in a valid
path are preserved; only the trailing newline terminator is stripped.

No directory is created, nothing is written, and no backup is started here.
This module only asks the user to pick an existing directory.

Windows choosers (this one, file_picker, connection_import, slowlog_api) and
File Explorer (sftp_api) run with chooser_environment(): the desktop app gives
the backend an isolated USERPROFILE, and shell folders such as the Desktop,
FolderBrowserDialog's root, expand %USERPROFILE%, so a chooser started with
the isolated one fails ("Unable to retrieve the root folder"). The real
profile comes from MYFLAMES_USER_PROFILE, and only when it is a plain local
drive path (real_user_profile).
"""
import ntpath
import os
import string
import subprocess
import sys
import threading

from . import secret_store

TIMEOUT = 120
PROMPT = 'Choose a directory for myflames'
_MANUAL_FALLBACK = ' Type the directory path manually instead.'

_MACOS_OSASCRIPT = '/usr/bin/osascript'
_MACOS_SCRIPT = '''activate
try
    set chosenFolder to choose folder with prompt "Choose a directory for myflames"
    return POSIX path of chosenFolder
on error errorMessage number errorNumber
    if errorNumber is -128 then
        return ""
    end if
    error errorMessage number errorNumber
end try
'''

_WINDOWS_SCRIPT = """$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding = [System.Text.Encoding]::UTF8
Add-Type -AssemblyName System.Windows.Forms
$dialog = New-Object System.Windows.Forms.FolderBrowserDialog
$dialog.Description = 'Choose a directory for myflames'
$selected = $null
if ($dialog.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
    $selected = $dialog.SelectedPath
}
$dialog.Dispose()
if ($selected -ne $null) {
    Write-Output $selected
}
"""
_WINDOWS_FLAGS = ('-NoProfile', '-NonInteractive', '-STA', '-Command')

_ZENITY = 'zenity'
_ZENITY_ARGS = ('--file-selection', '--directory', '--title=' + PROMPT)

# One dialog per process; a second caller while a dialog is up gets ValueError.
_DIALOG_LOCK = threading.Lock()

#: The real profile folder, named by the desktop app (apps/desktop/main.cjs)
#: because the backend's own USERPROFILE is its isolated home.
USER_PROFILE_ENV = 'MYFLAMES_USER_PROFILE'


def real_user_profile(environ=None):
    """The user's real profile folder from MYFLAMES_USER_PROFILE, or None.

    Only a plain local drive path is used (C:\\Users\\name): never a UNC
    share (\\\\server\\share), where a chooser browsing the profile would send
    the user's credentials to that host, nor a \\\\?\\ or \\\\.\\ device path, a
    relative path or text with control characters.
    """
    environ = os.environ if environ is None else environ
    value = environ.get(USER_PROFILE_ENV)
    if not isinstance(value, str) or not value:
        return None
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in value):
        return None
    if value[:2].replace('/', '\\') == '\\\\':
        return None  # A UNC share, or a \\?\ or \\.\ device path.
    drive = ntpath.splitdrive(value)[0]
    if len(drive) != 2 or drive[1] != ':' or drive[0] not in string.ascii_letters or not ntpath.isabs(value):
        return None
    return value


def chooser_environment(environ=None):
    """The environment of a Windows chooser or File Explorer window: this
    process's environment with USERPROFILE set to real_user_profile() when
    there is one, else unchanged (a CLI or development run already has the
    real USERPROFILE). HOME and every other variable stay as they are, and
    nothing else (database clients, ssh) ever gets this environment."""
    env = dict(os.environ if environ is None else environ)
    profile = real_user_profile(env)
    if profile is not None:
        env['USERPROFILE'] = profile
    return env


def choose_directory():
    """Show the native directory chooser and return {'path', 'cancelled'}.

    Raises ValueError when the chooser cannot produce a usable path; the
    message always points at the manual-entry fallback.
    """
    if not _DIALOG_LOCK.acquire(blocking=False):
        raise ValueError('A directory chooser is already open.' + _MANUAL_FALLBACK)
    try:
        raw = _launch(sys.platform)
    finally:
        _DIALOG_LOCK.release()
    if raw is None:
        return {'path': None, 'cancelled': True}
    return {'path': _validate(raw), 'cancelled': False}


def _launch(platform):
    if platform == 'darwin':
        return _run_macos()
    if platform == 'win32':
        return _run_windows()
    if platform.startswith('linux'):
        return _run_linux()
    raise ValueError('unsupported platform (%s): no native directory chooser '
                     'is available.%s' % (platform, _MANUAL_FALLBACK))


def _run_macos():
    return _run_dialog([_MACOS_OSASCRIPT], input_text=_MACOS_SCRIPT)


def _run_windows():
    system_root = os.environ.get('SystemRoot') or os.environ.get('SYSTEMROOT') or r'C:\Windows'
    powershell = os.path.join(system_root, 'System32', 'WindowsPowerShell',
                              'v1.0', 'powershell.exe')
    return _run_dialog([powershell] + list(_WINDOWS_FLAGS) + [_WINDOWS_SCRIPT],
                       env=chooser_environment())


def _run_linux():
    # zenity cancels with exit code 1 and empty stdout.
    return _run_dialog([_ZENITY] + list(_ZENITY_ARGS), cancel_codes=(1,))


def _run_dialog(argv, input_text=None, cancel_codes=(), env=None):
    try:
        proc = subprocess.run(argv, input=input_text, capture_output=True,
                              text=True, encoding='utf-8', errors='strict',
                              timeout=TIMEOUT, env=env)
    except subprocess.TimeoutExpired:
        raise ValueError('The directory chooser timed out after %d s.%s'
                         % (TIMEOUT, _MANUAL_FALLBACK))
    except OSError as exc:
        raise ValueError('Could not start the directory chooser (%s: %s).%s'
                         % (argv[0], exc, _MANUAL_FALLBACK))
    except UnicodeError:
        raise ValueError('The directory chooser returned an unreadable path.' + _MANUAL_FALLBACK)
    if proc.returncode in cancel_codes and not (proc.stdout or '').strip():
        return None
    if proc.returncode != 0:
        detail = (proc.stderr or '').strip()
        message = 'The directory chooser exited with status %s' % proc.returncode
        if detail:
            message += ': %s' % detail[:200]
        raise ValueError(message + '.' + _MANUAL_FALLBACK)
    output = proc.stdout or ''
    if output.endswith('\r\n'):
        output = output[:-2]
    elif output.endswith('\n'):
        output = output[:-1]
    if not output:
        return None
    return output


def _validate(raw):
    for char in raw:
        code = ord(char)
        if code < 0x20 or code == 0x7F:
            raise ValueError('The directory chooser returned a path containing '
                             'control characters.%s' % _MANUAL_FALLBACK)
    if not os.path.isabs(raw):
        raise ValueError('The directory chooser returned a relative path: %s.%s'
                         % (raw, _MANUAL_FALLBACK))
    secret_store.check_public_path(os.path.realpath(raw))
    if not os.path.isdir(raw):
        raise ValueError('The directory chooser returned a directory that does '
                         'not exist: %s.%s' % (raw, _MANUAL_FALLBACK))
    return raw
