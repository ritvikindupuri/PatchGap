"""Record docs/demo.mp4 as one continuous 1080p browser recording: CLI session, then the dashboard."""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "demo.mp4"
PORT = 8471
BASE = f"http://127.0.0.1:{PORT}/"

CURSOR_SCRIPT = r"""
(() => {
  if (window.__dvCursorInstalled) return;
  window.__dvCursorInstalled = true;
  const install = () => {
    if (!document.documentElement || document.getElementById('dv-demo-cursor')) return;
    const style = document.createElement('style');
    style.textContent = [
      '#dv-demo-cursor{position:fixed;left:0;top:0;width:22px;height:24px;pointer-events:none;z-index:2147483647;',
      'transform:translate(-100px,-100px);filter:drop-shadow(0 1px 2px rgba(0,0,0,.35));will-change:transform}',
      '.dv-demo-ripple{position:fixed;width:14px;height:14px;margin:-7px 0 0 -7px;border-radius:9999px;pointer-events:none;',
      'z-index:2147483646;border:2px solid rgba(53,87,232,.9);background:rgba(53,87,232,.15);',
      'animation:dvRipple .5s ease-out forwards}',
      '@keyframes dvRipple{from{transform:scale(.5);opacity:.95}to{transform:scale(3.4);opacity:0}}'
    ].join('');
    (document.head || document.documentElement).appendChild(style);
    const cur = document.createElement('div');
    cur.id = 'dv-demo-cursor';
    cur.innerHTML = '<svg width="22" height="24" viewBox="0 0 22 24" xmlns="http://www.w3.org/2000/svg"><path d="M2 1.5 L2 19 L6.6 14.9 L9.6 21.6 L12.6 20.3 L9.6 13.7 L15.8 13.7 Z" fill="#111827" stroke="#ffffff" stroke-width="1.4" stroke-linejoin="round"/></svg>';
    document.documentElement.appendChild(cur);
    window.addEventListener('mousemove', (e) => {
      cur.style.transform = 'translate(' + e.clientX + 'px,' + e.clientY + 'px)';
    }, true);
    window.addEventListener('mousedown', (e) => {
      const r = document.createElement('div');
      r.className = 'dv-demo-ripple';
      r.style.left = e.clientX + 'px';
      r.style.top = e.clientY + 'px';
      document.documentElement.appendChild(r);
      setTimeout(() => r.remove(), 600);
      cur.style.scale = '0.88';
      setTimeout(() => { cur.style.scale = '1'; }, 140);
    }, true);
  };
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', install);
  install();
})();
"""


class Driver:
    """Moves a visible synthetic cursor smoothly and clicks like a real user."""

    def __init__(self, pg):
        self.pg = pg
        self.x, self.y = 960.0, 640.0
        pg.mouse.move(self.x, self.y)

    def pause(self, secs: float) -> None:
        self.pg.wait_for_timeout(int(secs * 1000))

    def glide_to(self, locator, steps: int = 30) -> tuple[float, float]:
        locator.scroll_into_view_if_needed()
        box = locator.bounding_box()
        tx, ty = box["x"] + box["width"] / 2, box["y"] + box["height"] / 2
        sx, sy = self.x, self.y
        dur = steps * 0.02
        t0 = time.monotonic()
        while True:
            t = min(1.0, (time.monotonic() - t0) / dur)
            e = t * t * (3 - 2 * t)
            self.pg.mouse.move(sx + (tx - sx) * e, sy + (ty - sy) * e)
            if t >= 1.0:
                break
            self.pg.wait_for_timeout(14)
        self.x, self.y = tx, ty
        self.pause(0.25)
        return tx, ty

    def click(self, locator, steps: int = 30) -> None:
        self.glide_to(locator, steps=steps)
        self.pg.mouse.down()
        self.pg.wait_for_timeout(90)
        self.pg.mouse.up()
        self.pause(0.2)



TERM = r"""<!doctype html><html><head><meta charset="utf-8"><style>
body{margin:0;background:#f7f8fb;color:#1f2937;font-family:'JetBrains Mono',monospace;height:100vh;display:flex;flex-direction:column}
#h{font:600 24px Inter,sans-serif;color:#111827;padding:44px 64px 20px}
#w{flex:1;margin:0 64px 56px;background:#ffffff;border:1px solid #d9dee8;box-shadow:0 8px 24px rgba(17,24,39,.06);border-radius:12px;display:flex;flex-direction:column;overflow:hidden}
#b{height:44px;border-bottom:1px solid #e5e8ef;background:#f2f4f8;display:flex;align-items:center;padding:0 20px;gap:10px;color:#5b6475;font-size:15px}
#b i{width:12px;height:12px;border-radius:50%;background:#cfd5e1}
#t{flex:1;padding:24px 28px;font-size:18px;line-height:1.5;white-space:pre-wrap;overflow:hidden}
.c{color:#0f766e;font-weight:700}.g{color:#0f766e}.r{color:#b91c1c}.u{color:#2b47d9}
#k{display:inline-block;width:10px;height:20px;background:#3557e8;vertical-align:middle;animation:bl 1s steps(1) infinite}
@keyframes bl{50%{opacity:0}}
</style></head><body><div id="h"></div><div id="w"><div id="b"><i></i><i></i><i></i><span style="margin-left:12px">patchgap — terminal</span></div><div id="t"></div></div>
<script>
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
window.run=async(title,cmd,out,hold)=>{
  document.getElementById('h').textContent=title;const t=document.getElementById('t');t.innerHTML='';
  const c=document.createElement('span');c.className='c';c.textContent='$ ';t.appendChild(c);
  const k=document.createElement('span');k.id='k';t.appendChild(k);
  for(const ch of cmd){c.textContent+=ch;await sleep(28)}
  await sleep(350);
  for(const line of out.split('\n')){const s=document.createElement('div');
    s.className=/validated|VERIFIED|100.0%|gemini-api|openai-api|Closed/.test(line)?'g':/uncovered|FAILED/.test(line)?'r':/-> tool/.test(line)?'u':'';
    s.textContent=line||' ';t.insertBefore(s,k);t.scrollTop=t.scrollHeight;await sleep(35)}
  await sleep(hold)};
</script></body></html>"""


def cli(env, *args):
    p = subprocess.run([sys.executable, "-m", "patchgap", *args], cwd=ROOT, env=env, capture_output=True, text=True, timeout=600)
    if p.returncode:
        raise RuntimeError(p.stderr)
    return p.stdout.strip()


def main():
    work = Path(tempfile.mkdtemp(prefix="pg_demo_"))
    env = dict(os.environ, PATCHGAP_HOME=str(work / "home"))
    ask = "Summarize CVE-2021-44228 and whether its rules passed validation."
    live_gemini = bool(os.environ.get("GEMINI_API_KEY"))
    steps = [
        ("CLI · Load the sample workspace", "patchgap demo", cli(env, "demo"), 4500),
        ("CLI · Findings merged across scanners", "patchgap findings --scanner snyk --limit 8", cli(env, "findings", "--scanner", "snyk", "--limit", "8"), 3500),
        ("CLI · Inspect a patch gap", "patchgap gap CVE-2021-44228", cli(env, "gap", "CVE-2021-44228"), 5000),
        ("CLI · Benchmark the detection rules", "patchgap bench --runs 3", cli(env, "bench", "--runs", "3"), 3500),
        ("CLI · Ask the built-in assistant", f'patchgap agent --ask "{ask}"', cli(env, "agent", "--ask", ask), 5000),
    ]
    if live_gemini and not steps[-1][2].startswith("[gemini-api"):
        raise RuntimeError("The CLI assistant did not answer with Gemini: " + steps[-1][2][:200])
    cli(env, "demo")
    srv = subprocess.Popen([sys.executable, "-m", "patchgap", "ui", "--port", str(PORT)], cwd=ROOT, env=env, stdout=subprocess.DEVNULL)
    time.sleep(2.5)
    try:
        with sync_playwright() as p:
            chrome = shutil.which("google-chrome") or shutil.which("chromium")
            b = p.chromium.launch(executable_path=chrome, headless=True, args=["--no-sandbox"])
            ctx = b.new_context(viewport={"width": 1920, "height": 1080}, record_video_dir=str(work / "vid"),
                                record_video_size={"width": 1920, "height": 1080})
            ctx.add_init_script(CURSOR_SCRIPT)
            pg = ctx.new_page()
            pg.set_content(TERM)
            for s in steps:
                pg.evaluate("a => window.run(...a)", list(s))
            pg.goto(BASE + "#gaps", wait_until="networkidle")
            pg.evaluate(CURSOR_SCRIPT)
            d = Driver(pg)
            d.pause(1.5)
            charts = pg.get_by_test_id("gap-charts")
            d.glide_to(charts.get_by_text("Detection coverage")); d.pause(1.2)
            d.glide_to(charts.get_by_text("Gaps by priority")); d.pause(1.0)
            d.glide_to(charts.get_by_text("Upcoming deadlines")); d.pause(1.2)
            d.click(pg.get_by_role("button", name="Validate", exact=True)); d.pause(1.6)
            d.click(pg.get_by_role("button", name="Replay logs")); d.pause(1.6)
            d.click(pg.locator('tr[data-cve="CVE-2021-44228"]')); d.pause(1.8)
            d.click(pg.get_by_role("button", name="Sentinel KQL").first); d.pause(1.6)
            d.click(pg.get_by_role("button", name="Splunk SPL").first); d.pause(1.4)
            d.click(pg.get_by_role("button", name="Controls (4)")); d.pause(0.8)
            d.click(pg.get_by_text("WAF virtual patch")); d.pause(1.4)
            d.click(pg.get_by_role("button", name="Accept").first); d.pause(1.2)
            d.click(pg.get_by_role("button", name="Past activity (3)")); d.pause(1.0)
            d.click(pg.get_by_text("203.0.113.17").first); d.pause(1.6)
            d.click(pg.get_by_role("button", name="All gaps")); d.pause(0.8)
            d.click(pg.get_by_role("button", name="No detection")); d.pause(1.2)
            d.click(pg.locator('tr[data-cve="CVE-2022-37434"]')); d.pause(1.8)
            d.click(pg.get_by_role("button", name="All gaps")); d.pause(0.6)
            d.click(pg.get_by_role("button", name="Run rescan")); d.pause(1.6)
            d.click(pg.get_by_role("button", name="Closed (4)")); d.pause(1.8)
            d.click(pg.locator("aside nav button", has_text="Findings")); d.pause(1.6)
            snyk_bar = pg.locator("main button[aria-pressed]", has_text="Snyk")
            d.click(snyk_bar); d.pause(1.4)
            d.click(snyk_bar); d.pause(0.8)
            d.click(pg.locator("tbody tr").first); d.pause(1.8)
            d.click(pg.locator("aside nav button", has_text="Integrations")); d.pause(2.0)
            d.click(pg.get_by_role("button", name="Benchmark", exact=True)); d.pause(0.6)
            d.click(pg.get_by_role("button", name="Run benchmark")); pg.wait_for_selector("text=Templates passing"); d.pause(1.8)
            d.click(pg.locator("aside nav button", has_text="Assistant")); d.pause(0.8)
            d.click(pg.get_by_role("button", name="Which patch gap should we handle first, and why?"))
            pg.wait_for_selector("text=Tool calls", timeout=600000); d.pause(3.0)
            if live_gemini and not pg.get_by_text("gemini-api ·").count():
                raise RuntimeError("The dashboard assistant did not answer with Gemini")
            d.click(pg.locator("main button:has(span.mono)").first); d.pause(2.0)
            video = pg.video
            ctx.close()
            webm = Path(video.path())
            b.close()
        subprocess.run(["ffmpeg", "-y", "-i", str(webm), "-vf", "scale=1920:1080,fps=30,format=yuv420p", "-c:v", "libx264",
                        "-preset", "medium", "-crf", "20", "-movflags", "+faststart", str(OUT)],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        print("wrote", OUT)
    finally:
        srv.terminate()
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    main()
