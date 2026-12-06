import { BridgeClient } from './bridge_client.js';
import { setupCookieTracker } from './cookie_tracker.js';

const KEEPALIVE_ALARM = 'ctf-bridge-v4-keepalive';

const bridge = new BridgeClient();
const readyPromise = bridge.init();
setupCookieTracker(bridge);

if (chrome.alarms) {
  chrome.alarms.create(KEEPALIVE_ALARM, { periodInMinutes: 0.4 });
  chrome.alarms.onAlarm.addListener((alarm) => {
    if (alarm.name === KEEPALIVE_ALARM) {
      readyPromise.then(() => {
        if (!bridge.connected && bridge.token) {
          bridge.connect();
        }
      });
    }
  });
}

chrome.runtime.onMessage.addListener((request, _sender, sendResponse) => {
  readyPromise.then(async () => {
    if (request.action === 'GET_STATUS') {
      sendResponse({
        connected: bridge.connected,
        port: bridge.port,
        tokenSet: Boolean(bridge.token),
        allowedHosts: bridge.allowedHostsRaw,
        requestCount: bridge.requestCount,
        lastError: bridge.lastError,
        protocolVersion: 4,
      });
    } else if (request.action === 'RECONNECT') {
      bridge.disconnect(false);
      await bridge.loadBundledConfig();
      bridge.connect();
      sendResponse({ status: 'reconnecting' });
    } else if (request.action === 'SAVE_SETTINGS') {
      await bridge.updateSettings({
        token: request.token,
        port: request.port,
        allowedHosts: request.allowedHosts,
      });
      sendResponse({ status: 'ok' });
    }
  });
  return true;
});
