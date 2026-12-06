document.addEventListener('DOMContentLoaded', () => {
  const statusEl = document.getElementById('status-indicator');
  const portDisplayEl = document.getElementById('port-display');
  const countEl = document.getElementById('req-count');
  const tokenStateEl = document.getElementById('token-state');
  const errorEl = document.getElementById('error-banner');
  const portInput = document.getElementById('port-input');
  const tokenInput = document.getElementById('token-input');
  const hostsInput = document.getElementById('hosts-input');
  const saveBtn = document.getElementById('btn-save');
  const refreshBtn = document.getElementById('btn-refresh');
  let initializedInputs = false;

  function updateUI() {
    chrome.runtime.sendMessage({ action: 'GET_STATUS' }, (response) => {
      if (chrome.runtime.lastError || !response) return;
      if (response.connected) {
        statusEl.textContent = 'CONNECTED (v4)';
        statusEl.className = 'status connected';
      } else {
        statusEl.textContent = 'DISCONNECTED';
        statusEl.className = 'status disconnected';
      }
      portDisplayEl.textContent = `127.0.0.1:${response.port || 18765}`;
      countEl.textContent = String(response.requestCount || 0);
      tokenStateEl.textContent = response.tokenSet ? 'Configured' : 'Not set';

      if (response.lastError && !response.connected) {
        errorEl.textContent = response.lastError;
        errorEl.style.display = 'block';
      } else {
        errorEl.style.display = 'none';
      }

      if (!initializedInputs) {
        portInput.value = String(response.port || 18765);
        hostsInput.value = response.allowedHosts || '';
        initializedInputs = true;
      }
    });
  }

  saveBtn.addEventListener('click', () => {
    const payload = {
      action: 'SAVE_SETTINGS',
      port: Number(portInput.value) || 18765,
      allowedHosts: hostsInput.value.trim(),
    };
    const tok = tokenInput.value.trim();
    if (tok) {
      payload.token = tok;
    }
    chrome.runtime.sendMessage(payload, () => {
      tokenInput.value = '';
      setTimeout(updateUI, 400);
    });
  });

  refreshBtn.addEventListener('click', () => {
    chrome.runtime.sendMessage({ action: 'RECONNECT' }, () => {
      setTimeout(updateUI, 400);
    });
  });

  updateUI();
  setInterval(updateUI, 1000);
});
