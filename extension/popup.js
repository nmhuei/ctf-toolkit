const btn = document.getElementById('toggle');
const label = document.getElementById('label');

function render(state) {
  const connected = Boolean(state && state.connected);
  const paused = Boolean(state && state.paused);
  const connecting = Boolean(state && state.connecting);

  if (connected) {
    document.body.dataset.state = 'on';
    label.textContent = 'Connected';
    btn.title = 'Click to disconnect';
  } else if (connecting && !paused) {
    document.body.dataset.state = 'connecting';
    label.textContent = 'Connecting...';
    btn.title = 'Connecting to local bridge';
  } else if (paused) {
    document.body.dataset.state = 'off';
    label.textContent = 'Off';
    btn.title = 'Click to turn on';
  } else {
    document.body.dataset.state = 'offline';
    label.textContent = 'Offline';
    btn.title = 'Bridge offline — click to turn off';
  }
}

function queryStatus() {
  chrome.runtime.sendMessage({ type: 'bridge:status' }, (resp) => {
    if (chrome.runtime.lastError) return;
    if (resp) render(resp);
  });
}

btn.addEventListener('click', () => {
  chrome.runtime.sendMessage({ type: 'bridge:toggle' }, (resp) => {
    if (chrome.runtime.lastError) return;
    if (resp) render(resp);
  });
});

chrome.runtime.onMessage.addListener((msg) => {
  if (msg && msg.type === 'bridge:state') {
    render(msg);
  }
});

queryStatus();
