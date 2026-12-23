/* Runs practice answers in closed-off workers inside the browser.
   Bash is a simulated shell with pretend files, Python is real Python compiled for browsers.
   Neither can see the files on this computer or use the network. */
(function (root) {
  const CF = root.CF, LIB = 'js/lib/run/', loads = {}, workers = {};
  const load = (n) => loads[n] = loads[n] || new Promise((ok, bad) => { const s = document.createElement('script'); s.src = LIB + n + '.js'; s.onload = ok; s.onerror = () => { delete loads[n]; bad(new Error('A part of the app is missing: ' + LIB + n + '.js. Unzip the whole folder again.')); }; document.head.append(s); });

  /* the worker code: these functions are turned into text and run inside the worker */
  function bashMain() {
    const lock = () => { ['fetch', 'XMLHttpRequest', 'WebSocket', 'EventSource', 'importScripts'].forEach(k => { try { self[k] = undefined; } catch (e) { /* already locked */ } }); }; lock();
    self.onmessage = async ({ data: { id, code, files, commands } }) => {
      try {
        const custom = Object.entries(commands || {}).map(([name, outs]) => self.JB.defineCommand(name, async (args) => {
          const key = args.join(' '), hit = outs.find(o => new RegExp(o[0]).test(key));
          return hit ? { stdout: hit[1], stderr: '', exitCode: 0 } : { stdout: '', stderr: `${name}: this practice shell does not know the options "${key}"\n`, exitCode: 64 };
        }));
        const sh = new self.JB.Bash({ files, cwd: '/home/analyst', env: { HOME: '/home/analyst', USER: 'analyst', PWD: '/home/analyst', LANG: 'C' }, customCommands: custom, executionLimits: { maxCommandCount: 20000, maxLoopIterations: 20000 } });
        const r = await sh.exec(code.replace(/(^|[|;&(\n]\s*)sudo\s+(?!-)/g, '$1')); const left = {};
        for (const p of await sh.fs.getAllPaths()) if (/^\/(home|tmp|var|etc)\//.test(p)) { const st = await sh.fs.stat(p); left[p] = { mode: (st.mode & 0o777).toString(8), dir: st.isDirectory, text: st.isDirectory ? null : String(await sh.fs.readFile(p)) }; }
        self.postMessage({ id, out: r.stdout, err: r.stderr, code: r.exitCode, files: left });
      } catch (e) { self.postMessage({ id, out: '', err: String(e && e.message || e), code: 1, files: {} }); }
    };
    self.postMessage({ ready: true });
  }
  async function pyMain(b64) {
    const bytes = (s) => Uint8Array.from(atob(s), c => c.charCodeAt(0)), std = bytes(b64.std), wasm = bytes(b64.wasm);
    self.fetch = async (u) => { u = String(u); if (/lock\.json/.test(u)) return new Response(b64.lock); const b = /\.wasm/.test(u) ? wasm : /stdlib/.test(u) ? std : null; if (!b) throw new Error('No network here'); return new Response(b, { headers: { 'Content-Type': /\.wasm/.test(u) ? 'application/wasm' : 'application/zip' } }); };
    self.importScripts = () => { throw new Error('No network here'); };
    const py = await self.loadPyodide({ indexURL: 'https://local.invalid/', lockFileURL: 'https://local.invalid/lock.json', stdLibURL: 'https://local.invalid/python_stdlib.zip' });
    ['XMLHttpRequest', 'WebSocket', 'EventSource'].forEach(k => { try { self[k] = undefined; } catch (e) { /* already locked */ } });
    py.runPython(`
import sys, io, os, shutil, traceback, json
def _cf_run(code, files, argv):
    os.chdir('/'); shutil.rmtree('/home/analyst', ignore_errors=True); os.makedirs('/home/analyst'); os.chdir('/home/analyst')
    for p, t in json.loads(files).items():
        os.makedirs(os.path.dirname(p) or '.', exist_ok=True); open(p, 'w', encoding='utf-8', newline='').write(t)
    out, old, argv0 = io.StringIO(), (sys.stdout, sys.stderr), sys.argv
    sys.stdout, sys.stderr, sys.argv = out, out, ['answer.py'] + json.loads(argv); err = ''; ns = {'__name__': '__main__'}
    try:
        exec(compile(code, 'answer.py', 'exec'), ns)
    except SystemExit: pass
    except BaseException as e:
        lines = traceback.extract_tb(e.__traceback__); n = next((f.lineno for f in reversed(lines) if f.filename == 'answer.py'), getattr(e, 'lineno', None))
        err = f'{type(e).__name__}: {e}' + (f' (line {n})' if n and 'line' not in str(e) else '')
    finally: sys.stdout, sys.stderr = old; sys.argv = argv0
    left = {}
    for d, _, fs in os.walk('/home/analyst'):
        for f in fs:
            try: left[os.path.join(d, f)] = {'text': open(os.path.join(d, f), encoding='utf-8').read()}
            except Exception: pass
    return json.dumps({'out': out.getvalue(), 'err': err, 'files': left})
`);
    const run = py.globals.get('_cf_run');
    self.onmessage = ({ data: { id, code, files, argv } }) => { let r; try { r = JSON.parse(run(code, JSON.stringify(files), JSON.stringify(argv || []))); } catch (e) { r = { out: '', err: String(e.message || e), files: {} }; } self.postMessage({ id, ...r }); };
    self.postMessage({ ready: true });
  }
  const url = (parts) => URL.createObjectURL(new Blob(parts, { type: 'text/javascript' }));

  function start(lang) {
    if (workers[lang]) return workers[lang];
    const p = (async () => {
      await load(lang); const R = root.CF_RUN; let src;
      if (lang === 'bash') src = [R.bash, `\n(${bashMain})();`];
      else src = [R.pyAsm, '\n', R.py, `\nonmessage=e=>{onmessage=null;(${pyMain})(e.data).catch(x=>postMessage({fail:String(x&&x.message||x)}))};`];
      const w = new Worker(url(src));
      await new Promise((ok, bad) => { w.onmessage = ({ data }) => data.ready ? ok() : bad(new Error(data.fail)); w.onerror = e => bad(new Error(e.message || 'The practice engine could not start.')); if (lang === 'python') w.postMessage({ lock: R.pyLock, std: R.pyStd, wasm: R.pyWasm }); });
      return w;
    })();
    workers[lang] = p; p.catch(() => { delete workers[lang]; }); return p;
  }
  let n = 0, chain = Promise.resolve();
  function one(lang, job) {
    return start(lang).then(w => new Promise((ok) => {
      const id = ++n, t = setTimeout(() => { w.terminate(); delete workers[lang]; ok({ out: '', err: 'Stopped after 8 seconds. Is there a loop that never ends?', files: {}, stopped: true }); }, 8000);
      w.onmessage = ({ data }) => { if (data.id === id) { clearTimeout(t); ok(data); } }; w.postMessage({ id, ...job });
    }));
  }
  /* one at a time, so answers never mix */
  CF.runCode = (lang, job) => { const r = chain.then(() => one(lang, job)); chain = r.catch(() => {}); return r; };
  CF.warmUp = (lang) => start(lang);
})(globalThis);
