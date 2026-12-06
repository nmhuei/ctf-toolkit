# CTF Operations Bridge Extension (Rust v4 Binary Protocol)

Manifest V3 browser extension that connects to the local `ctf bridge start` daemon (`ws://127.0.0.1:18765/ws`) using the `CTFB` v4 binary framed protocol and forwards authenticated `fetch()` requests through your active browser session.

## Setup (30 seconds)

1. Start the local bridge daemon:
   ```bash
   ctf bridge start
   ```
2. Open Chrome / Chromium / Brave / Edge at `chrome://extensions/`.
3. Enable **Developer mode** (top-right).
4. Click **Load unpacked** and select this `extension/` directory.
5. Click the **CTF Operations Bridge** icon in the toolbar, paste the token from `~/.config/ctf_toolkit/bridge.token`, optionally set **Allowed Hosts** (e.g. `ctf.bi0s.in`), and click **Lưu & Kết nối**.
6. Verify green badge **ON** and run `ctf bridge status`.
