"""Sondeo: la web publicada pide app.js versionado y carga los servicios en un navegador real."""
import json, re, subprocess, requests
out = {}
h = requests.get("https://pulsoit.galgo-node.win/", headers={"User-Agent": "Mozilla/5.0 Chrome/131"}, timeout=20)
out["index_code"] = h.status_code
out["assets"] = re.findall(r'(?:src|href)="((?:app\.js|styles\.css)[^"]*)"', h.text)
js = """
const {chromium}=require('playwright');(async()=>{const b=await chromium.launch();const p=await b.newPage();const errs=[];
p.on('pageerror',e=>errs.push(e.message));
await p.goto('https://pulsoit.galgo-node.win/',{waitUntil:'networkidle'});
await p.waitForSelector('#cloud [id^=svc-]',{timeout:20000}).catch(()=>{});
const r={cards:await p.$$eval('#cloud [id^=svc-]',d=>d.length),checks:await p.$$eval('#checks [id^=svc-]',d=>d.length),
 alerts:await p.$$eval('#alerts li',d=>d.length),overall:await p.textContent('#overall'),updated:await p.textContent('#updated'),errs};
console.log(JSON.stringify(r));await b.close()})()"""
open("/tmp/t.js", "w").write(js)
r = subprocess.run(["node", "/tmp/t.js"], capture_output=True, text=True, cwd="/tmp")
out["browser"] = r.stdout.strip() or r.stderr[-800:]
json.dump(out, open("probe/results-live.json", "w"), ensure_ascii=False, indent=1)
