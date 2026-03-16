import { NextResponse } from 'next/server';
import crypto from 'crypto'; // 仅用于生成 nonce，nonce 可使用 Web Crypto 替代，但此处保留不影响（nonce 生成不涉及加密操作）
import { generateCsrfToken } from './app/lib/security';

export async function middleware(request) {
  // 注意：generateCsrfToken 现在是异步函数，必须使用 await
  const { token, signature } = await generateCsrfToken();

  // 生成 CSP nonce（使用 Web Crypto API 更安全，但 crypto.randomBytes 在 Edge 中不可用）
  // 这里改用 Web Crypto API 生成随机数
  const nonceArray = new Uint8Array(16);
  crypto.getRandomValues(nonceArray); // 使用 Web Crypto 的 getRandomValues
  const nonce = btoa(String.fromCharCode(...nonceArray)); // 转换为 base64

  const cspHeader = `
    default-src 'self';
    script-src 'self' 'nonce-${nonce}' 'strict-dynamic' https: http:;
    style-src 'self' 'unsafe-inline';
    img-src 'self' blob: data:;
    font-src 'self';
    object-src 'none';
    base-uri 'self';
    form-action 'self';
    frame-ancestors 'none';
    block-all-mixed-content;
    upgrade-insecure-requests;
  `;

  const requestHeaders = new Headers(request.headers);
  requestHeaders.set('Content-Security-Policy', cspHeader.replace(/\s{2,}/g, ' ').trim());

  const response = NextResponse.next({
    request: { headers: requestHeaders },
  });

  response.headers.set('x-csrf-token', token);
  response.headers.set('x-csrf-signature', signature);

  return response;
}

export const config = {
  matcher: ['/((?!api|_next/static|_next/image|favicon.ico).*)'],
};