// A line-of-business web application stand-in for the isolated browser
// tests (rbi-compat.spec.mjs, #110): one control per behaviour office
// applications rely on — typing, shortcuts, JavaScript dialogs, popups and
// new tabs, printing, file upload (single, multiple, drag and drop) and
// download (small and large). What reaches it is kept and served back on
// /log and /uploads, so a test checks the application's side, not pixels.
import http from 'node:http';

const PAGE = `<!doctype html><html lang="fr"><head><meta charset="utf-8"><title>Compta (test)</title>
<style>body{font:15px sans-serif;margin:16px}section{border:1px solid #ccc;padding:8px;margin:6px 0}
#drop{border:2px dashed #888;padding:18px;text-align:center}#log{background:#f4f4f4;white-space:pre-wrap;min-height:60px}</style></head>
<body><h2>Logiciel de comptabilité (test)</h2>
<section>Saisie : <input id="t" size="40" autocomplete="off"> <textarea id="ta" rows="2" cols="30"></textarea></section>
<section><button id="alert" onclick="alert('Écriture enregistrée')">Alerte</button>
<button id="confirm" onclick="log('confirm: '+confirm('Supprimer la facture ?'))">Confirmer</button>
<button id="prompt" onclick="log('prompt: '+prompt('Numéro de dossier ?','2026-'))">Question</button></section>
<section><button id="popup" onclick="window.open('/popup','fiche','width=600,height=400')">Fiche client (popup)</button>
<a id="tab" href="/tab" target="_blank">Grand livre (nouvel onglet)</a>
<button id="print" onclick="window.print()">Imprimer</button></section>
<section>Pièce : <input id="file" type="file" onchange="send(this.files)">
Plusieurs : <input id="files" type="file" multiple onchange="send(this.files)">
<div id="drop">Déposer un fichier ici</div></section>
<section><a id="small" href="/download/export.csv">Export CSV</a> · <a id="big" href="/download/archive.bin">Archive</a></section>
<div id="log"></div>
<script>
function log(m){document.getElementById('log').textContent+=m+'\\n';fetch('/log',{method:'POST',body:m})}
document.addEventListener('keydown',e=>{if((e.ctrlKey||e.metaKey)&&e.key==='s'){e.preventDefault();log('raccourci Ctrl+S')}});
document.getElementById('t').addEventListener('change',e=>log('saisie: '+e.target.value));
async function send(files){for(const f of files){const r=await fetch('/upload?name='+encodeURIComponent(f.name),{method:'POST',body:f});log('envoyé '+f.name+' : '+(await r.text()))}}
const d=document.getElementById('drop');d.ondragover=e=>e.preventDefault();d.ondrop=e=>{e.preventDefault();log('déposé');send(e.dataTransfer.files)};
</script></body></html>`;

// Byte i of the large download is i % 256: a test checks it end to end.
export const BIG_PATTERN = (i) => i % 256;

export async function startFakeLob({ port, bigMb = 100 }) {
  const state = { log: [], uploads: [] };
  const reply = (res, code, body, type = 'text/html; charset=utf-8', extra = {}) => {
    const data = Buffer.from(body);
    res.writeHead(code, { 'Content-Type': type, 'Content-Length': data.length, ...extra });
    res.end(data);
  };
  const server = http.createServer((req, res) => {
    const url = new URL(req.url, 'http://lob');
    if (req.method === 'POST' && url.pathname === '/log') {
      const parts = [];
      req.on('data', (c) => parts.push(c));
      req.on('end', () => { state.log.push(Buffer.concat(parts).toString('utf8')); reply(res, 200, 'ok', 'text/plain'); });
      return;
    }
    if (req.method === 'POST' && url.pathname === '/upload') {
      let total = 0;
      req.on('data', (c) => { total += c.length; });
      req.on('end', () => { state.uploads.push(`${url.searchParams.get('name')} ${total}`); reply(res, 200, `${total} octets`, 'text/plain; charset=utf-8'); });
      return;
    }
    switch (url.pathname) {
      case '/': return reply(res, 200, PAGE);
      case '/popup': return reply(res, 200, "<h3>Fiche client Dupont</h3><button onclick='window.close()'>Fermer</button>");
      case '/tab': return reply(res, 200, '<h3>Grand livre 2026</h3><p>Compte 411000</p>');
      case '/log': return reply(res, 200, state.log.join('\n'), 'text/plain; charset=utf-8');
      case '/uploads': return reply(res, 200, state.uploads.join('\n'), 'text/plain; charset=utf-8');
      case '/download/export.csv':
        return reply(res, 200, 'compte;libellé;montant\n411000;Dupont;1200,00\n', 'text/csv; charset=utf-8',
          { 'Content-Disposition': 'attachment; filename="export.csv"' });
      case '/download/archive.bin': {
        const size = bigMb * 1024 * 1024;
        res.writeHead(200, { 'Content-Type': 'application/octet-stream', 'Content-Length': size,
          'Content-Disposition': 'attachment; filename="archive.bin"' });
        const chunk = Buffer.alloc(1 << 20);
        for (let i = 0; i < chunk.length; i++) chunk[i] = BIG_PATTERN(i);
        let sent = 0;
        const pump = () => {
          while (sent < size) {
            sent += chunk.length;
            if (!res.write(chunk)) return res.once('drain', pump);
          }
          res.end();
        };
        return pump();
      }
      default: return reply(res, 404, 'not found', 'text/plain');
    }
  });
  await new Promise((resolve) => server.listen(port, '0.0.0.0', resolve));
  return {
    log: () => state.log,
    uploads: () => state.uploads,
    close: () => new Promise((resolve) => server.close(resolve))
  };
}
