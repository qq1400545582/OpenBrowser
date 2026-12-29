'use strict';

/**
 * 密码中心（Password Center）：跨环境统一查看各浏览器环境已保存的账号密码记录。
 *
 * 数据来源：每个环境独立 profile 的 `Default/Login Data`（Chromium 密码管理器 SQLite 库）。
 * 只做只读扫描（node:sqlite DatabaseSync readOnly），不修改浏览器数据库。
 *
 * 安全边界：
 * - 密码字段（password_value）由 Chromium 以环境独立的 os_crypt 密钥加密，本模块
 *   **不解密也不导出密码明文**；查看/编辑/删除密码请通过该环境窗口内的
 *   chrome://password-manager 页面（内核自带入口 password_manage）。
 * - 扫描结果（网址 + 用户名 + 保存时间）仅在本地设置页间传递，不写日志、不上云。
 */

const fs = require('fs');
const os = require('os');
const path = require('path');
const fsp = require('fs/promises');
const { DatabaseSync } = require('node:sqlite');

const CHROME_EPOCH_OFFSET_US = 11644473600000000; // 1601-01-01 → 1970-01-01，微秒

function chromeTimeToIso(value) {
  let iso = '';
  try {
    const us = BigInt(String(value).replace(/\D/g, '') || '0');
    if (us <= 0n) return '';
    const ms = Number((us - BigInt(CHROME_EPOCH_OFFSET_US)) / 1000n); // 微秒 → 毫秒（丢弃亚毫秒精度）
    if (!Number.isFinite(ms) || ms <= 0) return '';
    iso = new Date(ms).toISOString();
  } catch (_) {
    return '';
  }
  return iso;
}

function hostOf(originUrl) {
  try {
    return new URL(String(originUrl)).host || String(originUrl || '');
  } catch (_) {
    return String(originUrl || '');
  }
}

/**
 * 打开单个环境的 Login Data 并读取账号记录。
 * 只读打开；浏览器运行中/WAL 未合并时可能 SQLITE_BUSY，此时标记 locked 由调用方提示重试。
 */
async function scanProfileLoginData(profile, rootPath) {
  const base = path.join(rootPath, 'Default');
  const loginDataPath = path.join(base, 'Login Data');
  const result = {
    id: String(profile?.id || ''),
    name: String(profile?.name || ''),
    number: Number.isFinite(Number(profile?.number)) ? Number(profile.number) : null,
    available: false,
    locked: false,
    total: 0,
    logins: [],
    error: '',
  };
  let stat = null;
  try {
    stat = await fsp.stat(loginDataPath);
  } catch (_) {
    return result; // 环境从未保存过密码（或已按数据保留策略清理）
  }
  if (!stat.isFile()) return result;

  // 环境运行中 Chromium 会独占锁定 Login Data（SQLITE_BUSY）。
  // 解决：把 Login Data + -wal + -shm 复制到临时目录后只读打开副本，随时可读、零写入。
  let snapshotDir = null;
  try {
    snapshotDir = await fsp.mkdtemp(path.join(os.tmpdir(), 'ob-password-center-'));
    for (const suffix of ['', '-wal', '-shm']) {
      const src = loginDataPath + suffix;
      if (fs.existsSync(src)) {
        await fsp.copyFile(src, path.join(snapshotDir, 'Login Data' + suffix)).catch(() => {});
      }
    }
  } catch (error) {
    await fsp.rm(snapshotDir, { recursive: true, force: true }).catch(() => {});
    snapshotDir = null;
    result.error = String(error?.message || error);
    return result;
  }

  const snapshotPath = path.join(snapshotDir, 'Login Data');
  let db = null;
  try {
    db = new DatabaseSync(snapshotPath, { readOnly: true });
    const table = db
      .prepare("SELECT name FROM sqlite_master WHERE type='table' AND name='logins'")
      .get();
    if (!table) return result;
    const rows = db
      .prepare(
        // date_created 是 Chrome 纪元微秒（~1.3e16），超出 JS Number 安全范围，必须以文本读取后用 BigInt 换算
        'SELECT origin_url, username_value, CAST(date_created AS TEXT) AS date_created_text, blacklisted_by_user FROM logins ORDER BY date_created DESC'
      )
      .all();
    for (const row of rows) {
      if (row.blacklisted_by_user) continue; // 用户选择"永不保存"的站点
      const origin = String(row.origin_url || '');
      if (!origin) continue;
      result.logins.push({
        origin,
        host: hostOf(origin),
        username: String(row.username_value || ''),
        savedAt: chromeTimeToIso(row.date_created_text),
      });
    }
    result.available = true;
    result.total = result.logins.length;
  } catch (error) {
    const code = String(error?.code || '');
    if (code.includes('BUSY') || code.includes('LOCKED') || /locked|busy/i.test(String(error?.message))) {
      result.locked = true; // 环境正在运行，稍后重试
    } else {
      result.error = String(error?.message || error);
    }
  } finally {
    try {
      db?.close();
    } catch (_) {}
    if (snapshotDir) await fsp.rm(snapshotDir, { recursive: true, force: true }).catch(() => {});
  }
  return result;
}

/** 扫描所有环境。rootFor(profileId) 返回该环境的 profile 数据目录。 */
async function scanPasswordCenter(profiles, rootFor) {
  const list = Array.isArray(profiles) ? profiles : [];
  const environments = [];
  for (const profile of list) {
    const rootPath = String(rootFor(profile?.id) || '');
    if (!rootPath || !fs.existsSync(rootPath)) continue;
    environments.push(await scanProfileLoginData(profile, rootPath));
  }
  environments.sort((a, b) => {
    const na = a.number == null ? Infinity : a.number;
    const nb = b.number == null ? Infinity : b.number;
    return na - nb || String(a.id).localeCompare(String(b.id));
  });
  return {
    scannedAt: new Date().toISOString(),
    environments,
    totalLogins: environments.reduce((sum, env) => sum + env.total, 0),
  };
}

module.exports = { scanPasswordCenter, scanProfileLoginData, chromeTimeToIso, hostOf };
