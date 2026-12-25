/* Takes every picture in docs/img from the real project. Run it after a change:

     cd tools/media && npm install && npx playwright install chromium && npm run shoot

   Needs ffmpeg for the recording. Pictures are cropped, never edited. */
const { chromium } = require('playwright');
const { execFileSync } = require('child_process');
const fs = require('fs'), os = require('os'), path = require('path');
const ROOT = path.resolve(__dirname, '../..'), IMG = path.join(ROOT, 'docs/img'), OUT = path.join(ROOT, 'out/site');
const page = n => 'file://' + path.join(OUT, n + '.html');
const SIZES = [['', 900, 15], ['-mobile', 390, 12]];   // GitHub shows a README about 830 pixels wide, phones about 350
const THEMES = { light: { background: '#ffffff', foreground: '#15203d', cursor: '#15203d' }, dark: { background: '#17213a', foreground: '#e7edfa', cursor: '#e7edfa' } };

async function open(browser, url, width, theme, height = 900) {
  const p = await browser.newPage({ viewport: { width, height }, deviceScaleFactor: 2, colorScheme: theme });
  await p.goto(url); await p.evaluate(() => document.fonts.ready); return p;
}
/* Crop from the top of one element to the bottom of another. */
async function crop(p, from, to, file, pad = [16, 16]) {
  const [top, bottom] = await p.evaluate(([a, b]) => { const r = s => document.querySelector(s).getBoundingClientRect(); return [r(a).top + scrollY, r(b).bottom + scrollY]; }, [from, to]);
  const y = Math.max(0, Math.floor(top - pad[0]));
  await p.screenshot({ path: path.join(IMG, file), fullPage: true, clip: { x: 0, y, width: p.viewportSize().width, height: Math.ceil(bottom + pad[1]) - y } });
}
async function stills(browser, suffix, width, theme) {
  const shot = async (name, url, from, to, before = '', pad) => { const p = await open(browser, page(url), width, theme); if (before) await p.addStyleTag({ content: before }); await crop(p, from, to, `${name}${suffix}-${theme}.png`, pad); await p.close(); };
  await shot('calls', 'cases/2026-11-10', 'h1', '.lanes');
  await shot('bill', 'cases/2026-11-10', 'details', 'details', '', [16, 10]);
  await shot('marks', 'cases/2026-10-01', '#marks', '#marks ~ .scroll');
  await shot('how-it-works', 'index', '.flow', '.flow');
}
/* The main flow: run the command, open the report, scroll through it. */
async function demo(browser, suffix, width, size, theme) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nettrace-')), height = width > 600 ? 560 : 640, frames = [];
  const shot = async (p, seconds) => { const f = path.join(dir, `${frames.length}.png`); await p.screenshot({ path: f }); frames.push([f, seconds]); };
  const t = await open(browser, 'file://' + path.join(__dirname, 'terminal.html'), width, theme, height);
  const { cols, rows } = await t.evaluate(async ([size, colors, w, h]) => {
    const font = '"IBM Plex Mono"'; document.body.style.setProperty('--bg', colors.background); await document.fonts.load(`500 ${size}px ${font}`);
    const probe = document.createElement('span'); probe.style.cssText = `font:500 ${size}px ${font};position:absolute`; probe.textContent = 'x'.repeat(100); document.body.append(probe);
    const cols = Math.floor((w - 34) / (probe.getBoundingClientRect().width / 100)), rows = Math.floor((h - 36) / Math.ceil(size * 1.6)); probe.remove();
    window.term = new Terminal({ cols, rows, fontSize: size, fontWeight: 500, fontFamily: font, lineHeight: 1.2, theme: colors, scrollback: 0 }); term.open(document.getElementById('t')); return { cols, rows };
  }, [size, THEMES[theme], width, height]);
  const log = JSON.parse(execFileSync('python3', [path.join(__dirname, 'terminal.py'), cols, rows, 'clear', 'python3 -m nettrace analyse --brief cases/2026-11-10'], { cwd: ROOT, maxBuffer: 1e8 }));
  const first = log.findIndex(x => x[1].includes('INFECTED'));   // before this, the command is complete
  if (first < 1) throw new Error('demo: the command printed no verdict');
  for (let i = 0; i < log.length; i++) {
    await t.evaluate(x => new Promise(r => term.write(x, r)), log[i][1]);
    if (i === first - 1) await shot(t, 1.2);
    if (i === log.length - 1) await shot(t, 4);
  }
  await t.close();
  const p = await open(browser, page('cases/2026-11-10'), width, theme, height);
  await shot(p, 2.5);
  for (const [to, seconds] of [['#calls', 3.5], ['#bill', 4], ['#marks', 3.5]]) {
    const [a, b] = await p.evaluate(s => [scrollY, document.querySelector(s).getBoundingClientRect().top + scrollY - 14], to);
    for (const k of [.12, .5, .88]) { await p.evaluate(y => scrollTo(0, y), a + (b - a) * k); await shot(p, .07); }
    await p.evaluate(y => scrollTo(0, y), b); await shot(p, seconds);
  }
  await p.close();
  const list = path.join(dir, 'list.txt');
  fs.writeFileSync(list, frames.map(([f, s]) => `file '${f}'\nduration ${s}\n`).join('') + `file '${frames.at(-1)[0]}'\n`);
  execFileSync('ffmpeg', ['-y', '-loglevel', 'error', '-f', 'concat', '-safe', '0', '-i', list, '-vf', 'split[a][b];[a]palettegen=max_colors=96:stats_mode=full[p];[b][p]paletteuse=dither=none:diff_mode=rectangle', '-fps_mode', 'vfr', path.join(IMG, `demo${suffix}-${theme}.gif`)]);
  fs.rmSync(dir, { recursive: true });
}
/* The card that appears when someone shares the link: the same chart, larger. */
async function social(browser) {
  const p = await browser.newPage({ viewport: { width: 1280, height: 640 }, colorScheme: 'light' });
  await p.goto(page('index')); await p.evaluate(() => document.fonts.ready);
  await p.evaluate(() => { const keep = [document.querySelector('h1'), document.querySelector('.lanes')], m = document.querySelector('main'); m.replaceChildren(...keep);
    keep[0].insertAdjacentHTML('afterend', '<p>nettrace finds the infected computer in a network recording.</p>'); });
  await p.addStyleTag({ content: `main{max-width:none;padding:44px 64px} h1{max-width:none;font-size:74px;margin:0} p{font-size:31px;max-width:none;margin:14px 0 0} .lanes{margin-top:30px}
    .lane{font-size:26px;grid-template-columns:400px 1fr;padding:11px 20px;min-height:64px} .lane .sum{display:none} .track{height:34px} .axis{font-size:22px} .axis .track{height:28px} .lane:nth-child(n+6){display:none}` });
  await p.screenshot({ path: path.join(IMG, 'social-preview.png') }); await p.close();
}
(async () => {
  fs.mkdirSync(IMG, { recursive: true });
  execFileSync('python3', ['-m', 'nettrace', 'site'], { cwd: ROOT });
  const browser = await chromium.launch(), jobs = [social(browser)];
  for (const theme of Object.keys(THEMES)) for (const [suffix, width, size] of SIZES) jobs.push(stills(browser, suffix, width, theme), demo(browser, suffix, width, size, theme));
  await Promise.all(jobs);
  await browser.close();
})().catch(e => { console.error(e); process.exit(1); });
