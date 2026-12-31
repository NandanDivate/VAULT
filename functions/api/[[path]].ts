/**
 * Cloudflare Pages Function: proxies /api/* same-origin to the coordinator API.
 * Keeps HttpOnly; Secure; SameSite=Strict cookies and strict CSP (connect-src 'self') working
 * without CORS or cross-site cookie issues.
 *
 * Set the API_ORIGIN environment variable in Cloudflare Pages (e.g. https://vault-api.onrender.com).
 */

interface Env {
  API_ORIGIN: string;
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
  headers.set('X-Forwarded-Proto', reqUrl.protocol.replace(':', ''));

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
