'use strict';
const path = require('node:path');

// Linux install identity comes from the running app, never a build marker.
// This classification is not authorization to replace the AppImage: the
// updater must recheck the target and its permissions immediately before use.
function installKind({ platform, env, isPackaged, fs, execPath = process.execPath }) {
  if (platform !== 'linux') return null;
  if (!isPackaged) return 'dev';
  const appImage = env.APPIMAGE;
  if (typeof appImage === 'string' && path.posix.isAbsolute(appImage) && appImage.endsWith('.AppImage')) {
    try {
      if (fs.statSync(appImage).isFile() && typeof env.APPDIR === 'string' &&
          path.posix.isAbsolute(env.APPDIR) && fs.statSync(env.APPDIR).isDirectory() &&
          path.posix.dirname(fs.realpathSync(execPath)) === fs.realpathSync(env.APPDIR)) return 'appimage';
    } catch { /* Missing or unreadable AppImage: use package update notices. */ }
  }
  return 'package';
}

module.exports = { installKind };
