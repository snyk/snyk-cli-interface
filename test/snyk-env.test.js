'use strict';

const { describe, test } = require('node:test');
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');

const { cleanSnykEnv } = require('../snyk-env');

const PROXY_NAMES = ['HTTP_PROXY', 'HTTPS_PROXY', 'NO_PROXY'];

describe('cleanSnykEnv default and removeSnykVars', () => {
  const systemEnv = { SNYK_SYSTEM_HTTP_PROXY: 'corp', SNYK_SYSTEM_OPENSSL_CONF: '/corp.cnf' };
  const rows = [
    { name: 'removes SNYK_TOKEN', env: { PATH: '/usr/bin', SNYK_TOKEN: 'v' }, expected: { PATH: '/usr/bin' } },
    { name: 'removes lowercase snyk_token', env: { snyk_token: 'v' }, expected: {} },
    { name: 'removes mixed-case Snyk_Token', env: { Snyk_Token: 'v' }, expected: {} },
    { name: 'keeps proxies and OPENSSL_CONF as the caller had them',
      env: { HTTP_PROXY: 'a', http_proxy: 'b', NO_PROXY: 'c', OPENSSL_CONF: 'd', SNYK_SYSTEM_HTTP_PROXY: 'x' },
      expected: { HTTP_PROXY: 'a', http_proxy: 'b', NO_PROXY: 'c', OPENSSL_CONF: 'd' } },
    { name: 'keeps names that only contain SNYK', env: { MY_SNYK_THING: 'x', XSNYK_TOKEN: 'x' },
      expected: { MY_SNYK_THING: 'x', XSNYK_TOKEN: 'x' } },
    { name: 'removeSnykVars: false keeps SNYK_* and restores nothing', options: { removeSnykVars: false },
      env: { PATH: '/usr/bin', HTTP_PROXY: 'a', SNYK_TOKEN: 't', snyk_token: 't', SNYK_SYSTEM_HTTP_PROXY: 'corp' },
      expected: { PATH: '/usr/bin', HTTP_PROXY: 'a', SNYK_TOKEN: 't', snyk_token: 't', SNYK_SYSTEM_HTTP_PROXY: 'corp' } },
  ];

  for (const row of rows) {
    test(row.name, () => {
      assert.deepEqual(cleanSnykEnv(row.env, systemEnv, row.options), row.expected);
    });
  }
});

describe('restoreProxy', () => {
  const rows = [
    { name: 'writes the saved value when the target is absent',
      env: {}, systemEnv: { SNYK_SYSTEM_HTTP_PROXY: 'corp' }, expected: { HTTP_PROXY: 'corp' } },
    { name: 'writes an empty saved value as "" over an existing target',
      env: { HTTP_PROXY: 'internal' }, systemEnv: { SNYK_SYSTEM_HTTP_PROXY: '' }, expected: { HTTP_PROXY: '' } },
    { name: 'writes an empty saved value as "" when the target is absent',
      env: {}, systemEnv: { SNYK_SYSTEM_HTTP_PROXY: '' }, expected: { HTTP_PROXY: '' } },
    { name: 'leaves an uppercase target alone when the saved value is undefined',
      env: { HTTP_PROXY: 'internal' }, systemEnv: {}, expected: { HTTP_PROXY: 'internal' } },
    { name: 'adds nothing when the saved value is undefined and the target is absent',
      env: {}, systemEnv: {}, expected: {} },
    { name: 'reads the saved value from systemEnv, not env',
      env: { HTTP_PROXY: 'internal', SNYK_SYSTEM_HTTP_PROXY: 'env-value' },
      systemEnv: { SNYK_SYSTEM_HTTP_PROXY: 'corp' },
      expected: { HTTP_PROXY: 'corp', SNYK_SYSTEM_HTTP_PROXY: 'env-value' } },
    { name: 'ignores a lowercase snyk_system_ key',
      env: { HTTP_PROXY: 'a' }, systemEnv: { snyk_system_http_proxy: 'corp' }, expected: { HTTP_PROXY: 'a' } },
    { name: 'does not touch OPENSSL_CONF',
      env: { OPENSSL_CONF: 'internal' }, systemEnv: { SNYK_SYSTEM_OPENSSL_CONF: '/corp.cnf' }, expected: { OPENSSL_CONF: 'internal' } },
  ];

  for (const name of PROXY_NAMES) {
    const lower = name.toLowerCase();
    const systemKey = `SNYK_SYSTEM_${name}`;
    rows.push(
      { name: `${name}: restored, lowercase ${lower} left alone`,
        env: { [name]: 'internal', [lower]: 'a' }, systemEnv: { [systemKey]: 'corp' },
        expected: { [name]: 'corp', [lower]: 'a' } },
    );
  }

  for (const row of rows) {
    test(row.name, () => {
      assert.deepEqual(cleanSnykEnv(row.env, row.systemEnv, { restoreProxy: true, removeSnykVars: false }), row.expected);
    });
  }
});

describe('restoreOpenSSLConf', () => {
  const rows = [
    { name: 'writes the saved value when the target is absent',
      env: {}, systemEnv: { SNYK_SYSTEM_OPENSSL_CONF: '/corp.cnf' }, expected: { OPENSSL_CONF: '/corp.cnf' } },
    { name: 'overwrites an existing OPENSSL_CONF',
      env: { OPENSSL_CONF: 'internal' }, systemEnv: { SNYK_SYSTEM_OPENSSL_CONF: '/corp.cnf' },
      expected: { OPENSSL_CONF: '/corp.cnf' } },
    { name: 'writes an empty saved value as ""',
      env: { OPENSSL_CONF: 'internal' }, systemEnv: { SNYK_SYSTEM_OPENSSL_CONF: '' }, expected: { OPENSSL_CONF: '' } },
    { name: 'leaves OPENSSL_CONF alone when the saved value is undefined',
      env: { OPENSSL_CONF: 'internal' }, systemEnv: {}, expected: { OPENSSL_CONF: 'internal' } },
    { name: 'leaves a lowercase openssl_conf alone',
      env: { openssl_conf: 'x' }, systemEnv: { SNYK_SYSTEM_OPENSSL_CONF: '/corp.cnf' },
      expected: { openssl_conf: 'x', OPENSSL_CONF: '/corp.cnf' } },
    { name: 'does not restore proxies',
      env: { HTTP_PROXY: 'a' }, systemEnv: { SNYK_SYSTEM_HTTP_PROXY: 'corp' }, expected: { HTTP_PROXY: 'a' } },
  ];

  for (const row of rows) {
    test(row.name, () => {
      assert.deepEqual(cleanSnykEnv(row.env, row.systemEnv, { restoreOpenSSLConf: true, removeSnykVars: false }), row.expected);
    });
  }
});

describe('restoreProxy sub-options', () => {
  const rows = [
    { name: 'lowercase gets the restored value, not the caller value', restoreProxy: { lowercase: true },
      env: { HTTP_PROXY: 'internal', http_proxy: 'old' }, systemEnv: { SNYK_SYSTEM_HTTP_PROXY: 'corp' },
      expected: { HTTP_PROXY: 'corp', http_proxy: 'corp' } },
    { name: 'empty saved value is written to both casings', restoreProxy: { lowercase: true },
      env: { HTTPS_PROXY: 'internal' }, systemEnv: { SNYK_SYSTEM_HTTPS_PROXY: '' },
      expected: { HTTPS_PROXY: '', https_proxy: '' } },
    { name: 'lowercase: false writes uppercase only and leaves an existing lowercase alone', restoreProxy: { lowercase: false },
      env: { http_proxy: 'old' }, systemEnv: { SNYK_SYSTEM_HTTP_PROXY: 'corp' },
      expected: { HTTP_PROXY: 'corp', http_proxy: 'old' } },
    { name: 'mixed-case name is left alone', restoreProxy: { lowercase: true },
      env: { Http_Proxy: 'b', HTTP_PROXY: 'internal' }, systemEnv: { SNYK_SYSTEM_HTTP_PROXY: 'corp' },
      expected: { Http_Proxy: 'b', HTTP_PROXY: 'corp', http_proxy: 'corp' } },
    { name: 'uppercase and saved both undefined: existing lowercase left alone', restoreProxy: { lowercase: true },
      env: { http_proxy: 'a' }, systemEnv: {}, expected: { http_proxy: 'a' } },
    { name: 'lowercase adds nothing when saved and target are both absent', restoreProxy: { lowercase: true },
      env: {}, systemEnv: {}, expected: {} },
    { name: 'lowercase copies an existing uppercase value when saved is undefined', restoreProxy: { lowercase: true },
      env: { HTTP_PROXY: 'own' }, systemEnv: {}, expected: { HTTP_PROXY: 'own', http_proxy: 'own' } },
    { name: 'lowercase and removeIfEmpty with saved "" remove an existing lowercase variable too', restoreProxy: { lowercase: true, removeIfEmpty: true },
      env: { HTTP_PROXY: 'internal', http_proxy: 'user' }, systemEnv: { SNYK_SYSTEM_HTTP_PROXY: '' },
      expected: {} },
    { name: 'removeIfEmpty without lowercase leaves an existing lowercase variable alone', restoreProxy: { removeIfEmpty: true },
      env: { HTTP_PROXY: 'internal', http_proxy: 'user' }, systemEnv: { SNYK_SYSTEM_HTTP_PROXY: '' },
      expected: { http_proxy: 'user' } },
    { name: 'removeIfEmpty with saved "" and target absent adds nothing', restoreProxy: { removeIfEmpty: true },
      env: {}, systemEnv: { SNYK_SYSTEM_HTTP_PROXY: '' }, expected: {} },
    { name: 'removeIfEmpty writes a non-empty saved value as usual', restoreProxy: { removeIfEmpty: true },
      env: { HTTP_PROXY: 'internal' }, systemEnv: { SNYK_SYSTEM_HTTP_PROXY: 'corp' }, expected: { HTTP_PROXY: 'corp' } },
    { name: 'removeIfEmpty leaves other casings alone', restoreProxy: { removeIfEmpty: true },
      env: { http_proxy: 'x' }, systemEnv: { SNYK_SYSTEM_HTTP_PROXY: '' }, expected: { http_proxy: 'x' } },
    { name: 'removeIfEmpty with saved undefined leaves the target alone', restoreProxy: { removeIfEmpty: true },
      env: { HTTP_PROXY: 'internal' }, systemEnv: {}, expected: { HTTP_PROXY: 'internal' } },
    { name: 'removeIfEmpty: false writes "" over an existing target', restoreProxy: { removeIfEmpty: false },
      env: { HTTP_PROXY: 'internal' }, systemEnv: { SNYK_SYSTEM_HTTP_PROXY: '' }, expected: { HTTP_PROXY: '' } },
    { name: 'lowercase and removeIfEmpty with saved "" write neither casing', restoreProxy: { lowercase: true, removeIfEmpty: true },
      env: { HTTP_PROXY: 'internal' }, systemEnv: { SNYK_SYSTEM_HTTP_PROXY: '' }, expected: {} },
  ];

  for (const name of PROXY_NAMES) {
    rows.push({ name: `copies restored ${name} to its lowercase name`, restoreProxy: { lowercase: true },
      env: { [name]: 'internal' }, systemEnv: { [`SNYK_SYSTEM_${name}`]: 'corp' },
      expected: { [name]: 'corp', [name.toLowerCase()]: 'corp' } });
    rows.push({ name: `removeIfEmpty deletes ${name} when saved is ""`, restoreProxy: { removeIfEmpty: true },
      env: { [name]: 'internal' }, systemEnv: { [`SNYK_SYSTEM_${name}`]: '' }, expected: {} });
  }

  for (const row of rows) {
    test(row.name, () => {
      assert.deepEqual(
        cleanSnykEnv(row.env, row.systemEnv || {}, { restoreProxy: row.restoreProxy, removeSnykVars: false }),
        row.expected,
      );
    });
  }
});

describe('go-bridge options', () => {
  test('restores HTTP_PROXY and OPENSSL_CONF and keeps SNYK_*', () => {
    const env = { HTTP_PROXY: 'internal', OPENSSL_CONF: 'internal', SNYK_TOKEN: 't' };
    const systemEnv = { SNYK_SYSTEM_HTTP_PROXY: 'corp', SNYK_SYSTEM_OPENSSL_CONF: '/corp.cnf' };
    assert.deepEqual(cleanSnykEnv(env, systemEnv, { restoreProxy: true, restoreOpenSSLConf: true, removeSnykVars: false }),
      { HTTP_PROXY: 'corp', OPENSSL_CONF: '/corp.cnf', SNYK_TOKEN: 't' });
  });
});

describe('inputs', () => {
  test('cleanSnykEnv returns new objects and mutates neither input', () => {
    const env = { PATH: '/usr/bin', SNYK_TOKEN: 't', Http_Proxy: 'a', HTTP_PROXY: 'b', OPENSSL_CONF: 'c' };
    const systemEnv = { SNYK_SYSTEM_HTTP_PROXY: 'corp', SNYK_SYSTEM_OPENSSL_CONF: '/corp.cnf' };
    const envBefore = { ...env };
    const systemEnvBefore = { ...systemEnv };
    const options = { restoreProxy: { lowercase: true }, restoreOpenSSLConf: true };

    const result = cleanSnykEnv(env, systemEnv, { ...options, removeSnykVars: false });
    const cleaned = cleanSnykEnv(env, systemEnv, options);

    assert.notEqual(result, env);
    assert.notEqual(cleaned, env);
    assert.deepEqual(env, envBefore);
    assert.deepEqual(systemEnv, systemEnvBefore);
  });
});

// Runs a real child process: it must see the restored uppercase proxy and no SNYK_* variables.
// Copy the real env so the child can start on Windows (SystemRoot, PATH, ...),
// then drop every proxy and SNYK_* key so the result does not depend on the machine.
function envWithoutProxyOrSnykVars() {
  const env = { ...process.env };
  for (const key of Object.keys(env)) {
    if (/^(HTTP_PROXY|HTTPS_PROXY|NO_PROXY)$/i.test(key) || /^SNYK_/i.test(key)) {
      delete env[key];
    }
  }
  return env;
}

test('child process receives the user\'s proxy and no SNYK_* variables (real spawn)', () => {
  const env = envWithoutProxyOrSnykVars();

  // What the Go CLI hands the TS CLI.
  env.HTTP_PROXY = 'http://127.0.0.1:1234';
  env.HTTPS_PROXY = 'http://127.0.0.1:1234';
  env.SNYK_SYSTEM_HTTP_PROXY = 'http://user-proxy:3128';
  env.SNYK_SYSTEM_HTTPS_PROXY = 'http://user-proxy:3128';
  env.SNYK_SYSTEM_NO_PROXY = 'localhost';
  env.SNYK_TOKEN = 'test-token-1';
  env.snyk_oauth_token = 'test-oauth-1';

  const childEnv = cleanSnykEnv(env, env, { restoreProxy: true });
  const script = 'process.stdout.write(JSON.stringify(process.env))';
  const result = spawnSync(process.execPath, ['-e', script], { env: childEnv, encoding: 'utf8', timeout: 30000 });

  assert.equal(result.status, 0, result.stderr || String(result.error));

  const childVars = JSON.parse(result.stdout);
  assert.equal(childVars.HTTP_PROXY, 'http://user-proxy:3128');
  for (const key of Object.keys(childVars)) {
    assert.doesNotMatch(key, /^SNYK_/i);
  }
  assert.doesNotMatch(result.stdout, /127\.0\.0\.1:1234|test-token-1|test-oauth-1/);
});

// Off Windows, names are case-sensitive: HTTP_PROXY is restored and Http_Proxy keeps the caller value.
test('mixed-case proxy name: HTTP_PROXY is restored and Http_Proxy is kept (real spawn)', () => {
  const env = envWithoutProxyOrSnykVars();
  env.HTTP_PROXY = 'http://127.0.0.1:1234';
  env.Http_Proxy = 'http://mixed-case-proxy:3128';
  env.SNYK_SYSTEM_HTTP_PROXY = 'http://user-proxy:3128';
  env.SNYK_TOKEN = 'test-token-1';

  const childEnv = cleanSnykEnv(env, env, { restoreProxy: true });
  const script = 'process.stdout.write(JSON.stringify(process.env))';
  const result = spawnSync(process.execPath, ['-e', script], { env: childEnv, encoding: 'utf8', timeout: 30000 });

  assert.equal(result.status, 0, result.stderr || String(result.error));

  const childVars = JSON.parse(result.stdout);
  if (process.platform !== 'win32') {
    assert.equal(childVars.HTTP_PROXY, 'http://user-proxy:3128');
    assert.equal(childVars.Http_Proxy, 'http://mixed-case-proxy:3128');
  } else {
    // Windows env names are case-insensitive, so one of the two values survives under the mixed-case name.
    const proxyValues = Object.entries(childVars)
      .filter(([key]) => /^http_proxy$/i.test(key))
      .map(([, value]) => value);
    const expected = ['http://user-proxy:3128', 'http://mixed-case-proxy:3128'];
    assert.ok(proxyValues.some((value) => expected.includes(value)), `no expected value, got ${JSON.stringify(proxyValues)}`);
    for (const value of proxyValues) {
      assert.ok(expected.includes(value), value);
    }
  }
  for (const key of Object.keys(childVars)) {
    assert.doesNotMatch(key, /^SNYK_/i);
  }
  assert.doesNotMatch(result.stdout, /127\.0\.0\.1:1234|test-token-1/);
});

describe('SNYK_INTERNAL_KEEP_SNYK_ENV gate', () => {
  const GATE = 'SNYK_INTERNAL_KEEP_SNYK_ENV';
  const env = { PATH: '/usr/bin', SNYK_TOKEN: 't', snyk_oauth_token: 'o', HTTP_PROXY: 'internal', OPENSSL_CONF: 'internal' };
  const rows = [
    { name: 'keeps SNYK_* when the gate is "1"', systemEnv: { [GATE]: '1' }, expected: env },
    { name: 'removes SNYK_* when the gate is unset', systemEnv: {}, expected: { PATH: '/usr/bin', HTTP_PROXY: 'internal', OPENSSL_CONF: 'internal' } },
    { name: 'removes SNYK_* when the gate is "0"', systemEnv: { [GATE]: '0' }, expected: { PATH: '/usr/bin', HTTP_PROXY: 'internal', OPENSSL_CONF: 'internal' } },
    { name: 'removes SNYK_* when the gate is "true"', systemEnv: { [GATE]: 'true' }, expected: { PATH: '/usr/bin', HTTP_PROXY: 'internal', OPENSSL_CONF: 'internal' } },
    { name: 'removes SNYK_* when the gate is " 1"', systemEnv: { [GATE]: ' 1' }, expected: { PATH: '/usr/bin', HTTP_PROXY: 'internal', OPENSSL_CONF: 'internal' } },
    { name: 'removes SNYK_* when the gate is ""', systemEnv: { [GATE]: '' }, expected: { PATH: '/usr/bin', HTTP_PROXY: 'internal', OPENSSL_CONF: 'internal' } },
    { name: 'ignores a lowercase gate name', systemEnv: { snyk_internal_keep_snyk_env: '1' }, expected: { PATH: '/usr/bin', HTTP_PROXY: 'internal', OPENSSL_CONF: 'internal' } },
    { name: 'ignores a gate that is only in env, not in systemEnv', env: { ...env, [GATE]: '1' }, systemEnv: {},
      expected: { PATH: '/usr/bin', HTTP_PROXY: 'internal', OPENSSL_CONF: 'internal' } },
    { name: 'removeSnykVars: false keeps SNYK_* with the gate off', systemEnv: {}, options: { removeSnykVars: false }, expected: env },
    { name: 'removeSnykVars: false keeps SNYK_* with the gate on', systemEnv: { [GATE]: '1' }, options: { removeSnykVars: false }, expected: env },
  ];

  for (const row of rows) {
    test(row.name, () => {
      assert.deepEqual(cleanSnykEnv(row.env || env, row.systemEnv, row.options), row.expected);
    });
  }

  for (const gate of ['1', undefined]) {
    const systemEnv = {
      SNYK_SYSTEM_HTTP_PROXY: 'corp', SNYK_SYSTEM_HTTPS_PROXY: '', SNYK_SYSTEM_OPENSSL_CONF: '/corp.cnf',
      ...(gate && { [GATE]: gate }),
    };
    const input = { HTTP_PROXY: 'internal', HTTPS_PROXY: 'internal', OPENSSL_CONF: 'internal', SNYK_TOKEN: 't', ...systemEnv };
    const restored = { HTTP_PROXY: 'corp', HTTPS_PROXY: '', http_proxy: 'corp', https_proxy: '', OPENSSL_CONF: '/corp.cnf' };

    test(`restores proxy and OpenSSL settings, losing and duplicating nothing, with the gate ${gate ? 'on' : 'off'}`, () => {
      const result = cleanSnykEnv(input, systemEnv, { restoreProxy: { lowercase: true }, restoreOpenSSLConf: true });
      const expected = gate ? { ...input, ...restored } : restored;
      assert.deepEqual(result, expected);
    });

    test(`removeIfEmpty drops an empty saved proxy with the gate ${gate ? 'on' : 'off'}`, () => {
      const result = cleanSnykEnv(input, systemEnv, { restoreProxy: { removeIfEmpty: true } });
      assert.equal(result.HTTP_PROXY, 'corp');
      assert.equal('HTTPS_PROXY' in result, false);
      assert.equal('SNYK_TOKEN' in result, Boolean(gate));
    });
  }

  for (const gate of ['1', undefined]) {
    test(`child process environment with the gate ${gate ? 'on' : 'off'} (real spawn)`, () => {
      const base = envWithoutProxyOrSnykVars();
      Object.assign(base, {
        HTTP_PROXY: 'http://127.0.0.1:1234',
        SNYK_SYSTEM_HTTP_PROXY: 'http://user-proxy:3128',
        SNYK_TOKEN: 'test-token-1',
        snyk_oauth_token: 'test-oauth-1',
      });
      if (gate) {
        base[GATE] = gate;
      }

      const childEnv = cleanSnykEnv(base, base, { restoreProxy: true });
      const script = 'process.stdout.write(JSON.stringify(process.env))';
      const result = spawnSync(process.execPath, ['-e', script], { env: childEnv, encoding: 'utf8', timeout: 30000 });

      assert.equal(result.status, 0, result.stderr || String(result.error));
      const childVars = JSON.parse(result.stdout);
      assert.equal(childVars.HTTP_PROXY, 'http://user-proxy:3128');
      if (gate) {
        assert.equal(childVars.SNYK_TOKEN, 'test-token-1');
        assert.equal(childVars.snyk_oauth_token, 'test-oauth-1');
      } else {
        for (const key of Object.keys(childVars)) {
          assert.doesNotMatch(key, /^SNYK_/i);
        }
      }
    });
  }
});
