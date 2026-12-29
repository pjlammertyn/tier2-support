import fs from 'node:fs';
import path from 'node:path';
import { defineConfig, loadEnv } from 'vite';

function resolveBackendFromConsoleConfig(
  repoRoot: string,
  env: Record<string, string>,
): string | undefined {
  const cfgRel =
    process.env.TIER2_CONSOLE_CONFIG ||
    process.env.TIER2_CONFIG ||
    env.TIER2_CONSOLE_CONFIG ||
    env.TIER2_CONFIG;
  if (!cfgRel) return undefined;

  const cfgPath = path.resolve(repoRoot, cfgRel);
  const server: Record<string, string> = {};
  if (fs.existsSync(cfgPath)) {
    let section = '';
    for (const rawLine of fs.readFileSync(cfgPath, 'utf8').split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line || line.startsWith('#')) continue;
      if (line.startsWith('[')) {
        const end = line.indexOf(']');
        section = end > 0 ? line.slice(1, end).trim() : '';
        continue;
      }
      if (section !== 'server') continue;
      const m = line.match(/^([a-z0-9_]+)\s*=\s*(?:"([^"]*)"|'([^']*)')/);
      if (m) {
        server[m[1]] = m[2] ?? m[3] ?? '';
      }
    }
  }

  const pick = (key: string, envKey: string, fallback: string): string => {
    if (process.env[envKey] !== undefined) return process.env[envKey] as string;
    if (env[envKey] !== undefined) return env[envKey];
    if (server[key] !== undefined) return server[key];
    return fallback;
  };

  const listenHttps = pick('listen_https', 'TIER2_SERVER_LISTEN_HTTPS', '127.0.0.1:8443');
  const tlsCertPath = pick('tls_cert_path', 'TIER2_SERVER_TLS_CERT_PATH', '');
  const tlsKeyPath = pick('tls_key_path', 'TIER2_SERVER_TLS_KEY_PATH', '');

  const portMatch = listenHttps.match(/:(\d+)$/);
  const port = portMatch ? portMatch[1] : '8443';
  const hasTLS = Boolean(
    tlsCertPath &&
      tlsKeyPath &&
      fs.existsSync(path.resolve(repoRoot, tlsCertPath)) &&
      fs.existsSync(path.resolve(repoRoot, tlsKeyPath)),
  );
  return `${hasTLS ? 'https' : 'http'}://127.0.0.1:${port}`;
}

export default defineConfig(({ mode }) => {
  const repoRoot = path.resolve(__dirname, '..');
  const rootEnv = loadEnv(mode, repoRoot, '');
  const webEnv = loadEnv(mode, __dirname, '');
  const backend =
    process.env.TIER2_DEV_BACKEND ||
    webEnv.TIER2_DEV_BACKEND ||
    rootEnv.TIER2_DEV_BACKEND ||
    resolveBackendFromConsoleConfig(repoRoot, { ...rootEnv, ...webEnv }) ||
    'http://127.0.0.1:8443';
  const wsBackend = backend.replace(/^http/, 'ws');
  const secure = !backend.startsWith('https://localhost') && !backend.startsWith('https://127.0.0.1');

  return {
    build: {
      outDir: 'dist',
      emptyOutDir: true,
      target: 'es2022',
    },
    server: {
      proxy: {
        '/api': {
          target: backend,
          ws: true,
          secure,
          changeOrigin: true,
          timeout: 300_000,
          proxyTimeout: 300_000,
          configure: (proxy) => {
            proxy.on('error', (err, _req, res) => {
              console.error('[vite proxy /api error]', err.message);
              if (res && 'writeHead' in res && !res.headersSent && !res.writableEnded) {
                res.writeHead(502, { 'Content-Type': 'application/json' });
                res.end(
                  JSON.stringify({
                    error: 'ERR_DEV_PROXY',
                    message: `Dev proxy could not reach Console backend: ${err.message}`,
                  }),
                );
              }
            });
          },
        },
        '/auth': { target: backend, secure, changeOrigin: true },
        '/viewer': { target: backend, ws: true, secure, changeOrigin: true },
        '/ws': {
          target: wsBackend,
          ws: true,
          secure,
        },
      },
    },
  };
});
