"""Proves the assembly pipeline (scene clip + voice -> fitted, concatenated, probed MP4) against MOCK providers.
It does NOT prove fal.ai or Azure quality: no real keys are connected."""
import json, os, subprocess, sys, tempfile, threading
from http.server import BaseHTTPRequestHandler, HTTPServer
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
T = tempfile.mkdtemp()
subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-f", "lavfi", "-i", "testsrc2=size=540x960:rate=24:duration=5", "-pix_fmt", "yuv420p", f"{T}/clip.mp4"], check=True)
subprocess.run(["espeak-ng", "-v", "ar", "-w", f"{T}/v.wav", "مرحبا بكم في هذا الفيديو التجريبي عن الماء"], check=True)
subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-i", f"{T}/v.wav", f"{T}/v.mp3"], check=True)
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _send(self, body, ct="application/json"):
        self.send_response(200); self.send_header("content-type", ct); self.end_headers(); self.wfile.write(body)
    def do_POST(self):
        n = int(self.headers.get("content-length", 0)); self.rfile.read(n)
        if "cognitiveservices" in self.path: return self._send(open(f"{T}/v.mp3", "rb").read(), "audio/mpeg")
        kind = "flux" if "flux" in self.path else "kling"
        self._send(json.dumps({"request_id": "r", "status_url": f"http://127.0.0.1:8777/s/{kind}", "response_url": f"http://127.0.0.1:8777/r/{kind}"}).encode())
    def do_GET(self):
        if self.path.startswith("/s/"): return self._send(b'{"status":"COMPLETED"}')
        if self.path == "/r/flux": return self._send(b'{"images":[{"url":"http://127.0.0.1:8777/img"}]}')
        if self.path == "/r/kling": return self._send(b'{"video":{"url":"http://127.0.0.1:8777/clip.mp4"}}')
        if self.path == "/clip.mp4": return self._send(open(f"{T}/clip.mp4", "rb").read(), "video/mp4")
        self._send(b"x")
srv = HTTPServer(("127.0.0.1", 8777), H); threading.Thread(target=srv.serve_forever, daemon=True).start()
os.environ.update(FAL_KEY="mock", AZURE_SPEECH_KEY="mock", MADAR_FAL_BASE="http://127.0.0.1:8777", MADAR_AZURE_TTS_BASE="http://127.0.0.1:8777")
import madar_gen
print("caps:", madar_gen.capabilities()["ready"])
info = madar_gen.assemble([{"visual": "a cartoon cat drinks water", "narration": "x"}, {"visual": "the cat smiles", "narration": "y"}], f"{T}/out.mp4", "2D cartoon")
print(info)
print(subprocess.run(["ffprobe", "-v", "error", "-show_entries", "stream=codec_type,width,height", "-of", "csv=p=0", f"{T}/out.mp4"], capture_output=True, text=True).stdout)
