"""Real generation connectors: cartoon scenes (image -> animated clip) and a natural Egyptian Arabic voice.
Keys come only from server environment variables. Nothing here fakes a result: when a provider is not
connected, `capabilities()` says exactly what is missing and callers must not deliver a substitute as generated video."""
import json, os, subprocess, tempfile, time
from typing import Optional
import httpx

FAL_BASE = os.environ.get("MADAR_FAL_BASE", "https://queue.fal.run")
FAL_IMAGE_MODEL = os.environ.get("MADAR_FAL_IMAGE_MODEL", "fal-ai/flux/schnell")
FAL_VIDEO_MODEL = os.environ.get("MADAR_FAL_VIDEO_MODEL", "fal-ai/kling-video/v1.6/standard/image-to-video")
AZURE_VOICES = {"female": "ar-EG-SalmaNeural", "male": "ar-EG-ShakirNeural"}


def azure_base() -> str:
    return os.environ.get("MADAR_AZURE_TTS_BASE") or f"https://{os.environ.get('AZURE_SPEECH_REGION', '')}.tts.speech.microsoft.com"


def capabilities() -> dict:
    fal = bool(os.environ.get("FAL_KEY"))
    tts = bool(os.environ.get("AZURE_SPEECH_KEY") and (os.environ.get("AZURE_SPEECH_REGION") or os.environ.get("MADAR_AZURE_TTS_BASE")))
    needs = []
    if not fal:
        needs.append({"variable": "FAL_KEY", "for": "cartoon image and animated-clip generation (fal.ai)", "where": "fal.ai dashboard > Keys"})
    if not tts:
        needs.append({"variable": "AZURE_SPEECH_KEY + AZURE_SPEECH_REGION", "for": "natural Egyptian Arabic voice (ar-EG Salma/Shakir)", "where": "Azure portal > Speech service > Keys and Endpoint"})
    return {"image_video_generation": fal, "egyptian_voice": tts, "ready": fal and tts, "needs": needs}


def _fal_run(client: httpx.Client, model: str, payload: dict, timeout: int = 420) -> dict:
    h = {"Authorization": "Key " + os.environ["FAL_KEY"], "Content-Type": "application/json"}
    r = client.post(f"{FAL_BASE}/{model}", headers=h, json=payload)
    r.raise_for_status()
    q = r.json()
    if "status_url" not in q:
        return q
    end = time.time() + timeout
    while time.time() < end:
        st = client.get(q["status_url"], headers=h).json()
        if st.get("status") == "COMPLETED":
            res = client.get(q["response_url"], headers=h)
            res.raise_for_status()
            return res.json()
        if st.get("status") in ("FAILED", "ERROR"):
            raise RuntimeError("generation failed: " + str(st)[:200])
        time.sleep(3)
    raise RuntimeError("generation timed out")


def generate_scene_clip(client: httpx.Client, visual: str, style: str, out_mp4: str, seconds: int = 5) -> None:
    """Cartoon still first (consistent style prompt), then animate it into a real moving clip."""
    prompt = f"{style}. {visual}. vertical 9:16, consistent character design, clean cartoon, no text"
    img = _fal_run(client, FAL_IMAGE_MODEL, {"prompt": prompt, "image_size": "portrait_16_9", "num_images": 1})
    image_url = img["images"][0]["url"]
    vid = _fal_run(client, FAL_VIDEO_MODEL, {"prompt": visual + ", gentle character animation, cartoon", "image_url": image_url, "duration": str(seconds)})
    data = client.get(vid["video"]["url"]).content
    with open(out_mp4, "wb") as f:
        f.write(data)


def egyptian_tts(client: httpx.Client, text: str, out_mp3: str, voice: str = "female") -> None:
    name = AZURE_VOICES.get(voice, AZURE_VOICES["female"])
    safe = text.replace("&", "و").replace("<", " ").replace(">", " ")
    ssml = f"<speak version='1.0' xml:lang='ar-EG'><voice name='{name}'><prosody rate='-3%'>{safe}</prosody></voice></speak>"
    r = client.post(azure_base() + "/cognitiveservices/v1", content=ssml.encode(),
                    headers={"Ocp-Apim-Subscription-Key": os.environ["AZURE_SPEECH_KEY"], "Content-Type": "application/ssml+xml",
                             "X-Microsoft-OutputFormat": "audio-24khz-96kbitrate-mono-mp3", "User-Agent": "madar-ai"})
    r.raise_for_status()
    if len(r.content) < 2000:
        raise RuntimeError("voice provider returned an empty clip")
    with open(out_mp3, "wb") as f:
        f.write(r.content)


def _probe(path: str) -> float:
    out = subprocess.run(["ffprobe", "-v", "error", "-show_entries", "format=duration", "-of", "csv=p=0", path], capture_output=True, text=True)
    return float(out.stdout.strip() or 0)


def assemble(scenes: list[dict], out_path: str, style: str, voice: str = "female", width: int = 540, height: int = 960) -> dict:
    """scenes: [{visual, narration}]. Each clip is fit to its narration length, voice laid on top, concatenated, probed."""
    with tempfile.TemporaryDirectory() as td, httpx.Client(timeout=120, follow_redirects=True) as client:
        parts = []
        for i, sc in enumerate(scenes):
            clip, mp3, seg = (os.path.join(td, f"{i}.mp4"), os.path.join(td, f"{i}.mp3"), os.path.join(td, f"seg{i}.mp4"))
            egyptian_tts(client, sc["narration"], mp3, voice)
            vd = _probe(mp3) + 0.4
            generate_scene_clip(client, sc["visual"], style, clip, 5 if vd <= 5 else 10)
            subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-stream_loop", "-1", "-i", clip, "-i", mp3, "-t", f"{vd:.2f}",
                            "-vf", f"scale={width}:{height}:force_original_aspect_ratio=increase,crop={width}:{height},fade=t=in:d=0.2",
                            "-af", "apad", "-c:v", "libx264", "-preset", "veryfast", "-crf", "23", "-c:a", "aac", "-shortest", seg], check=True)
            parts.append(seg)
        lst = os.path.join(td, "list.txt")
        open(lst, "w").write("".join(f"file '{p}'\n" for p in parts))
        subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-f", "concat", "-safe", "0", "-i", lst, "-c", "copy", out_path], check=True)
    dur = _probe(out_path)
    vol = subprocess.run(["ffmpeg", "-i", out_path, "-af", "volumedetect", "-f", "null", "-"], capture_output=True, text=True).stderr
    mean = next((float(l.split("mean_volume:")[1].split()[0]) for l in vol.splitlines() if "mean_volume" in l), None)
    if dur < 3 or mean is None or mean < -45:
        raise RuntimeError("final video failed its own check (too short or silent)")
    return {"duration": round(dur, 1), "width": width, "height": height, "scenes": len(scenes), "audio_mean_db": mean,
            "voice_engine": "azure ar-EG neural", "kind": "generated_cartoon"}
