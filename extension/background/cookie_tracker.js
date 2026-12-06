export function setupCookieTracker(bridgeClient) {
  if (!chrome.cookies || !chrome.cookies.onChanged) return;

  chrome.cookies.onChanged.addListener((changeInfo) => {
    const { cookie, removed } = changeInfo;
    if (removed || !cookie) return;

    const name = cookie.name || '';
    const low = name.toLowerCase();
    const trackedNames = new Set([
      'cf_clearance',
      'session',
      'gzctf_token',
      'xsrf-token',
      'jwt_access_token',
      'jwt_refresh_token',
    ]);
    if (trackedNames.has(low) || low.includes('session')) {
      if (bridgeClient && bridgeClient.connected) {
        bridgeClient.sendCookieSync({
          domain: cookie.domain,
          name: cookie.name,
          value: cookie.value,
          path: cookie.path,
          secure: cookie.secure,
          httpOnly: cookie.httpOnly,
        });
      }
    }
  });
}
