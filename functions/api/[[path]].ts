/**
 * Cloudflare Pages Function: proxies /api/* same-origin to the coordinator API.
 * Keeps HttpOnly; Secure; SameSite=Strict cookies and strict CSP (connect-src 'self') working
 * without CORS or cross-site cookie issues.
 *
 * Environment variables in Cloudflare Pages:
 *   - API_ORIGIN: Render API URL (e.g. https://vault-api.onrender.com, no trailing slash)
 *   - PROXY_SHARED_SECRET: matching secret from Render so API trusts X-Vault-Client-IP
 */

interface Env {
  API_ORIGIN: string;
  PROXY_SHARED_SECRET?: string;
}

interface EventContext {
  request: Request;
  env: Env;
  params: { path?: string | string[] };
}

export async function onRequest(context: EventContext): Promise<Response> {
  const { request, env, params } = context;
  const apiOrigin = env.API_ORIGIN?.replace(/\/+$/, '');
  if (!apiOrigin) {
    return new Response(JSON.stringify({ error: 'API_ORIGIN is not configured' }), {
      status: 500,
      headers: { 'Content-Type': 'application/json' }
    });
  }

  const reqUrl = new URL(request.url);
  const pathPart = Array.isArray(params.path) ? params.path.join('/') : (params.path ?? '');
  const targetUrl = `${apiOrigin}/${pathPart}${reqUrl.search}`;

  const headers = new Headers(request.headers);
  headers.delete('host');
  // Strip any client-supplied forwarding or proxy-auth headers to prevent IP spoofing
  headers.delete('x-forwarded-for');
  headers.delete('x-real-ip');
  headers.delete('x-vault-client-ip');
  headers.delete('x-vault-proxy-secret');
  headers.set('X-Forwarded-Proto', reqUrl.protocol.replace(':', ''));

  const cfClientIp = request.headers.get('cf-connecting-ip');
  if (env.PROXY_SHARED_SECRET && cfClientIp) {
    headers.set('X-Vault-Proxy-Secret', env.PROXY_SHARED_SECRET);
    headers.set('X-Vault-Client-IP', cfClientIp);
  }

  const hasBody = request.method !== 'GET' && request.method !== 'HEAD';
  const upstream = await fetch(targetUrl, {
    method: request.method,
    headers,
    body: hasBody ? request.body : undefined,
    redirect: 'manual'
  });

  const responseHeaders = new Headers(upstream.headers);
  return new Response(upstream.body, {
    status: upstream.status,
    statusText: upstream.statusText,
    headers: responseHeaders
  });
}
