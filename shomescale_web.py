"""shomescale web dashboard - serves HTML + JSON API.

Security model (see docs/dashboard-security.md):
  * Binds 127.0.0.1 by default. Binding a non-loopback address requires
    allow_public=True *and* a token (token auth is then mandatory).
  * Token auth: "Authorization: Bearer <token>" for API clients, or
    GET /login?token=<token> to obtain an HttpOnly/SameSite=Strict session
    cookie for browsers.
  * TLS is terminated at a documented reverse-proxy boundary; the app
    itself serves plain HTTP only.
  * All responses carry CSP / nosniff / anti-framing / no-store headers.
  * The page renders dynamic peer/ACL data exclusively via DOM APIs and
    textContent -- there is no innerHTML sink, so peer names cannot inject
    markup (stored XSS).
"""

import hashlib
import hmac
import json
import logging
import os
import secrets
import time
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import shared
import shomescale_auth as auth
import shomescale_audit as audit_mod

logger = logging.getLogger("shomescale-web")

DEFAULT_WEB_HOST = "127.0.0.1"
SESSION_TTL_SECONDS = 7 * 24 * 3600
COOKIE_NAME = "shomescale_session"

# P2-11: /login throttle. Reuses the coordination-side AuthRateLimiter
# pattern: sliding window of failures per source address; once over the
# limit the token is NOT compared at all and the client gets 429 until
# old failures expire.
LOGIN_MAX_FAILS = 10
LOGIN_WINDOW_SECONDS = 300

# Token accepted from the environment so operators need not put secrets in
# shell history / argv.
TOKEN_ENV_VAR = shared.WEB_TOKEN_ENV_VAR

SECURITY_HEADERS = {
    # No inline script/style: assets are separate files loaded from origin only.
    "Content-Security-Policy": (
        "default-src 'none'; script-src 'self'; style-src 'self'; "
        "connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; "
        "form-action 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}

DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>shomescale</title>
<link rel="stylesheet" href="/style.css">
<script src="/app.js" defer></script>
</head><body>
<div class="header"><h1>shomescale</h1><p>WireGuard Mesh VPN &mdash; auto-refreshes every 3s</p></div>
<div id="loading" class="center-note">Loading...</div>
<div id="content" class="hidden">
<div class="stats">
<div class="stat-card total"><div class="label">Total Peers</div><div class="value" id="totalPeers">&mdash;</div></div>
<div class="stat-card online"><div class="label">Online</div><div class="value" id="onlinePeers">&mdash;</div></div>
<div class="stat-card offline"><div class="label">Offline</div><div class="value" id="offlinePeers">&mdash;</div></div>
<div class="stat-card uptime"><div class="label">Uptime</div><div class="value" id="uptime">&mdash;</div></div>
<div class="stat-card rules"><div class="label">Isolations</div><div class="value" id="ruleCount">&mdash;</div></div>
</div>
<div class="tabs">
<button class="tab-btn active" data-tab="peers" type="button">Peer List</button>
<button class="tab-btn" data-tab="graph" type="button">ACL Topology</button>
<button class="tab-btn" data-tab="acls" type="button">ACL Groups</button>
<button class="tab-btn" data-tab="audit" type="button">Audit</button>
</div>
<div id="tab-peers" class="tab-panel active">
<table><thead><tr><th>Status</th><th>Name</th><th>UUID</th><th>IP</th><th>Endpoint</th><th>Last Hello</th></tr></thead><tbody id="peerTable"></tbody></table>
</div>
<div id="tab-graph" class="tab-panel">
<div class="legend">
<div class="legend-item"><div class="legend-line allowed"></div> Allowed WG tunnel (both directions)</div>
<div class="legend-item"><div class="legend-line blocked"></div> Blocked by ACL (symmetric)</div>
</div>
<div id="graph-container"><svg id="graphSvg"></svg></div>
</div>
<div id="tab-acls" class="tab-panel">
<div id="aclContent"></div>
</div>
<div id="tab-audit" class="tab-panel">
<div id="auditChain" class="chain-note"></div>
<table><thead><tr><th>Time</th><th>Actor</th><th>Action</th><th>Target</th><th>Details</th></tr></thead><tbody id="auditTable"></tbody></table>
<div id="auditDiffs"></div>
</div>
</div>
<div class="footer">shomescale &middot; WireGuard Mesh VPN</div>
</body></html>"""

DASHBOARD_CSS = """:root{--bg:#0d1117;--card:#161b22;--border:#30363d;--text:#c9d1d9;--muted:#8b949e;--green:#238636;--red:#da3633;--accent:#58a6ff;--gold:#d29922}
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;background:var(--bg);color:var(--text);padding:20px}
.hidden{display:none}
.center-note{text-align:center;padding:40px;color:#8b949e}
.header{text-align:center;padding:30px 0 10px}
.header h1{font-size:2.4em;color:var(--accent);margin-bottom:4px}
.header p{color:var(--muted)}
.stats{display:flex;gap:16px;justify-content:center;flex-wrap:wrap;margin:20px 0}
.stat-card{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:16px 28px;text-align:center;min-width:140px}
.stat-card .value{font-size:2em;font-weight:bold;margin:4px 0}
.stat-card .label{color:var(--muted);font-size:.85em}
.stat-card.online .value{color:var(--green)}
.stat-card.offline .value{color:var(--red)}
.stat-card.total .value{color:var(--accent)}
.stat-card.uptime .value{color:var(--muted);font-size:1.4em}
.stat-card.rules .value{color:var(--gold)}
table{width:100%;border-collapse:collapse;margin-top:10px;background:var(--card);border-radius:12px;overflow:hidden}
th,td{padding:10px 14px;text-align:left;border-bottom:1px solid var(--border)}
th{background:#1c2128;color:var(--muted);font-weight:600;font-size:.85em;text-transform:uppercase}
tr:hover{background:#1c2128}
.status-dot{display:inline-block;width:10px;height:10px;border-radius:50%;margin-right:6px;vertical-align:middle}
.status-dot.online{background:var(--green)}
.status-dot.offline{background:var(--red)}
.mono{font-family:'SF Mono',Consolas,monospace;font-size:.9em}
.mono-sm{font-family:'SF Mono',Consolas,monospace;font-size:.85em}
.mono-xs{font-family:'SF Mono',Consolas,monospace;font-size:.75em;color:#8b949e}
.ago{color:var(--muted);font-size:.85em}
.muted{color:var(--muted)}
.footer{text-align:center;margin-top:20px;color:var(--muted);font-size:.8em}
.tabs{display:flex;gap:4px;justify-content:center;margin:10px 0}
.tab-btn{background:var(--card);color:var(--muted);border:1px solid var(--border);border-radius:8px;padding:8px 20px;cursor:pointer;font-size:.95em}
.tab-btn.active{background:var(--accent);color:#fff;border-color:var(--accent)}
.tab-panel{display:none}
.tab-panel.active{display:block}
#graph-container{width:100%;overflow:auto;background:var(--card);border-radius:12px;border:1px solid var(--border);display:flex;justify-content:center;padding:20px}
#graph-container svg text{font-family:'SF Mono',Consolas,monospace;font-size:11px}
#graph-container svg{max-width:100%}
.legend{display:flex;gap:20px;justify-content:center;padding:10px 0;font-size:.85em;color:var(--muted)}
.legend-item{display:flex;align-items:center;gap:6px}
.legend-line{width:24px;height:2px}
.legend-line.allowed{background:var(--green);height:3px}
.legend-line.blocked{background:var(--red);height:2px;border-top:2px dashed var(--red)}
.acl-group{display:inline-flex;align-items:center;gap:6px;margin-bottom:8px}
.acl-members{display:flex;flex-wrap:wrap;gap:4px}
.acl-chip{background:var(--border);border-radius:6px;padding:2px 8px;font-size:12px;color:var(--accent)}
.acl-chip.active{background:#1f6feb;color:#fff}
.acl-chip.dim{opacity:.3}
.acl-divider{text-align:center;margin:8px 0;font-size:1.5em;color:var(--red)}
.acl-rule-header{color:var(--muted);font-size:.85em;margin-bottom:6px;text-transform:uppercase;letter-spacing:1px}
.iso-card{border:1px solid var(--border);border-radius:8px;padding:12px;margin:8px 0;background:var(--card)}
.iso-row{display:flex;flex-wrap:wrap;align-items:center;gap:12px}
.iso-side-label{font-size:12px;color:var(--muted);margin-bottom:4px}
.chain-note{margin:8px 0;padding:10px 14px;border-radius:8px;border:1px solid var(--border);background:var(--card)}
.chain-ok{color:var(--green)}
.chain-bad{color:var(--red);font-weight:bold}
.diff-card{border:1px solid var(--border);border-radius:8px;padding:12px;margin:8px 0;background:var(--card)}
.diff-pre{font-family:'SF Mono',Consolas,monospace;font-size:.8em;white-space:pre-wrap;word-break:break-all;background:#0d1117;border-radius:6px;padding:10px;margin:6px 0;overflow:auto;max-height:320px}
.dline-add{color:var(--green)}
.dline-del{color:var(--red)}
.dline-hunk{color:var(--gold)}
.audit-seq{color:var(--muted);font-size:.8em}
"""

# NOTE: this file is served with CSP `script-src 'self'` and must never use
# innerHTML (or any other HTML sink). All dynamic values go through
# textContent / setAttribute so peer-controlled strings cannot execute.
DASHBOARD_JS = """"use strict";
function fmtU(s){if(!s||s<0)return'--';var d=Math.floor(s/86400),h=Math.floor(s%86400/3600),m=Math.floor(s%3600/60);if(d>0)return d+'d '+h+'h '+m+'m';if(h>0)return h+'h '+m+'m';return m+'m'}
function ago(t){if(!t)return'--';var d=Math.round(Date.now()/1000-t);if(d<5)return'just now';if(d<60)return d+'s ago';if(d<3600)return Math.floor(d/60)+'m ago';return Math.floor(d/3600)+'h ago'}
function pluralN(n,label){return n+' '+(n===1?label:label+'s')}
function el(tag,cls,text){var e=document.createElement(tag);if(cls)e.className=cls;if(text!==undefined&&text!==null)e.textContent=String(text);return e}
function showTab(n){document.querySelectorAll('.tab-panel').forEach(function(e){e.classList.remove('active')});document.querySelectorAll('.tab-btn').forEach(function(e){e.classList.remove('active')});var panel=document.getElementById('tab-'+n);if(panel)panel.classList.add('active');var btn=document.querySelector('.tab-btn[data-tab="'+n+'"]');if(btn)btn.classList.add('active')}
function addPeerRow(tb,p){var tr=document.createElement('tr');var tdS=document.createElement('td');var dot=el('span','status-dot '+(p.online?'online':'offline'));tdS.appendChild(dot);tdS.appendChild(document.createTextNode(p.online?'Online':'Offline'));tr.appendChild(tdS);
var tdN=document.createElement('td');tdN.appendChild(el('strong',null,p.name));tr.appendChild(tdN);
tr.appendChild(Object.assign(document.createElement('td'),{className:'mono-xs'})).appendChild(document.createTextNode(String(p.uuid||'').substring(0,8)));
tr.appendChild(Object.assign(document.createElement('td'),{className:'mono'})).appendChild(document.createTextNode(p.internal_ip||''));
tr.appendChild(Object.assign(document.createElement('td'),{className:'mono-sm'})).appendChild(document.createTextNode(p.endpoint||'N/A'));
tr.appendChild(el('td','ago',ago(p.last_hello)));
tb.appendChild(tr)}
function renderAcls(rules,container){container.textContent='';if(!rules)return;var g=rules.groups||{};var isolations=rules.isolations||[];
var groupNames=Object.keys(g).filter(function(k){return k!=='all'});
if(groupNames.length===0&&isolations.length===0){container.appendChild(el('p','muted','No isolation rules \\u2014 full mesh allowed'));return}
buildGroups(g,groupNames,container);
for(var i=0;i<isolations.length;i++)buildIsolation(i+1,isolations[i],container)}
function buildGroups(g,names,container){container.appendChild(el('div','acl-rule-header','Groups'));for(var n of names){var row=el('div','acl-group');row.appendChild(el('span','acl-chip active',n));var members=el('div','acl-members');for(var m of (g[n]||[]))members.appendChild(el('span','acl-chip',m));row.appendChild(members);container.appendChild(row)}
if(Object.keys(g).length===0)container.appendChild(el('span','acl-chip dim','* (all peers)'))}
function buildIsolation(idx,iso,container){var card=el('div','iso-card');card.appendChild(el('div','acl-rule-header','Isolation '+(idx<10?'0'+idx:idx)));
var row=el('div','iso-row');
var sideA=el('div');sideA.appendChild(el('div','iso-side-label',iso.group_a||'Group A'));var memA=el('div','acl-members');for(var a of (iso.members_a||[]))memA.appendChild(el('span','acl-chip active',a));sideA.appendChild(memA);row.appendChild(sideA);
row.appendChild(el('div','acl-divider','\\u2A01'));
var sideB=el('div');sideB.appendChild(el('div','iso-side-label',iso.group_b||'Group B'));var memB=el('div','acl-members');for(var b of (iso.members_b||[]))memB.appendChild(el('span','acl-chip active',b));sideB.appendChild(memB);row.appendChild(sideB);
card.appendChild(row);container.appendChild(card)}
function drawGraph(data,svg){var ns='http://www.w3.org/2000/svg';var nodes=data.nodes||[],edges=data.edges||[];var n=nodes.length;while(svg.firstChild)svg.removeChild(svg.firstChild);
if(n<2){var t=document.createElementNS(ns,'text');t.setAttribute('x','50%');t.setAttribute('y','50%');t.setAttribute('text-anchor','middle');t.setAttribute('fill','#8b949e');t.textContent='Need 2+ peers for topology view';svg.appendChild(t);return}
var r=140+Math.max(0,n-4)*30;var cx=r+60,cy=r+60;var W=2*cx,H=2*cy;svg.setAttribute('width',W);svg.setAttribute('height',H);svg.setAttribute('viewBox','0 0 '+W+' '+H);
var pos={};var aStep=2*Math.PI/n;for(var i=0;i<n;i++){var a=i*aStep-Math.PI/2;pos[nodes[i]._k]=[cx+r*Math.cos(a),cy+r*Math.sin(a)]}
for(var idx=0;idx<edges.length;idx++){var e=edges[idx];var f=pos[e.from],t2=pos[e.to];if(!f||!t2)continue;var dx=t2[0]-f[0],dy=t2[1]-f[1],len=Math.sqrt(dx*dx+dy*dy);if(len<1)len=1;var nx=dx/len,ny=dy/len;var x1=f[0]+nx*30,y1=f[1]+ny*30;var x2=t2[0]-nx*40,y2=t2[1]-ny*40;var color=e.allowed?'#238636':'#da3633';
var line=document.createElementNS(ns,'line');line.setAttribute('x1',x1);line.setAttribute('y1',y1);line.setAttribute('x2',x2);line.setAttribute('y2',y2);line.setAttribute('stroke',color);line.setAttribute('stroke-width',e.allowed?'2':'1.5');line.setAttribute('opacity','0.6');if(!e.allowed)line.setAttribute('stroke-dasharray','4 4');svg.appendChild(line);
if(e.allowed){var angle=Math.atan2(y2-f[1],x2-f[0]);var ax1=x2-8*Math.cos(angle-0.4),ay1=y2-8*Math.sin(angle-0.4);var ax2=x2-8*Math.cos(angle+0.4),ay2=y2-8*Math.sin(angle+0.4);var poly=document.createElementNS(ns,'polygon');poly.setAttribute('points',x2+','+y2+' '+ax1+','+ay1+' '+ax2+','+ay2);poly.setAttribute('fill',color);poly.setAttribute('opacity','0.6');svg.appendChild(poly)}}
for(var i2=0;i2<n;i2++){var p=nodes[i2];var k=p._k;var x=pos[k][0],y=pos[k][1];var col=p.online?'#58a6ff':'#484f58';var circ=document.createElementNS(ns,'circle');circ.setAttribute('cx',x);circ.setAttribute('cy',y);circ.setAttribute('r',24);circ.setAttribute('fill',col);circ.setAttribute('stroke',p.online?'#1f6feb':'#30363d');circ.setAttribute('stroke-width','2');svg.appendChild(circ);
var txt=document.createElementNS(ns,'text');txt.setAttribute('x',x);txt.setAttribute('y',y+4);txt.setAttribute('text-anchor','middle');txt.setAttribute('fill','#e6edf3');txt.setAttribute('font-size','9');txt.setAttribute('font-family','SF Mono,Consolas,monospace');txt.textContent=String(p.name||'').replace(/-wg$/,'').replace('pi-cluster','pi-');svg.appendChild(txt)}
var info=document.createElementNS(ns,'text');info.setAttribute('x',cx);info.setAttribute('y',H-10);info.setAttribute('text-anchor','middle');info.setAttribute('fill','#8b949e');info.setAttribute('font-size','11');var al=edges.filter(function(ed){return ed.allowed}).length;var bl=edges.filter(function(ed){return !ed.allowed}).length;info.textContent='Edges: '+al+' allowed, '+bl+' blocked (symmetric)';svg.appendChild(info)}
function auditLineCls(t){if(t.charAt(0)==='+')return'dline-add';if(t.charAt(0)==='-')return'dline-del';if(t.charAt(0)==='@')return'dline-hunk';return''}
function addAuditRow(tb,ev){var tr=document.createElement('tr');
tr.appendChild(el('td','mono-xs',String(ev.ts||'').replace('T',' ').substring(0,19)));
var actor=ev.actor||{};tr.appendChild(el('td','mono-xs',(actor.type||'?')+' / '+String(actor.id||'').substring(0,12)));
tr.appendChild(el('td',null,ev.action));
var tgt=ev.target||{};tr.appendChild(el('td','mono-xs',(tgt.type||'?')+' / '+String(tgt.id||'').substring(0,12)));
var det='';var d=ev.details;if(d&&typeof d==='object'){det=JSON.stringify(d)}else if(typeof d==='string'){det=d}
if(ev.policy_version!==null&&ev.policy_version!==undefined)det=(det?det+' ':'')+'pv'+ev.policy_version;
tr.appendChild(el('td','mono-xs',det));
tb.appendChild(tr)}
function renderDiffCard(ev,container){if(!ev||!ev.diff)return;
var card=el('div','diff-card');
card.appendChild(el('div','acl-rule-header','Policy diff — event '+(ev.seq||'')+' (verbatim before/after)'));
var before=String(ev.diff.before||''),after=String(ev.diff.after||'');
var bl=before.split('\n'),al=after.split('\n');
card.appendChild(el('div','iso-side-label','BEFORE'));
var preB=el('pre','diff-pre');container2=card;
for(var i=0;i<bl.length;i++){var gone=i>=al.length||bl[i]!==al[i];var span=el('span',gone?'dline-del':'',bl[i]+'\n');preB.appendChild(span)}
card.appendChild(preB);
card.appendChild(el('div','iso-side-label','AFTER'));
var preA=el('pre','diff-pre');
for(var j=0;j<al.length;j++){var added=j>=bl.length||al[j]!==bl[j];var span2=el('span',added?'dline-add':'',al[j]+'\n');preA.appendChild(span2)}
card.appendChild(preA);
container.appendChild(card)}
async function refreshAudit(){var chain=document.getElementById('auditChain');
try{var vr=await fetch('/api/audit/verify',{credentials:'same-origin'});
if(vr.status===404){chain.textContent='Audit log not available on this server';return}
var vd=await vr.json();chain.textContent='';
if(vd.ok){chain.appendChild(el('span','chain-ok','Audit chain VERIFIED — '+vd.head_seq+' events, head '+String(vd.head_hash||'').substring(0,12)+'\\u2026'))}
else{chain.appendChild(el('span','chain-bad','AUDIT CHAIN BROKEN — '+(vd.problems||[]).join('; ')))}
var ar=await fetch('/api/audit?limit=200',{credentials:'same-origin'});var ad=await ar.json();
var tb=document.getElementById('auditTable');tb.textContent='';
var evs=ad.events||[];
for(var i=evs.length-1;i>=0;i--){addAuditRow(tb,evs[i])}
if(!evs.length)tb.appendChild(el('tr')).appendChild(el('td','muted','No configuration changes recorded yet'));
var diffs=document.getElementById('auditDiffs');diffs.textContent='';
var shown=0;
for(var k=evs.length-1;k>=0&&shown<10;k--){if(evs[k].diff){renderDiffCard(evs[k],diffs);shown++}}
}catch(e){chain.textContent='Audit fetch failed'}}
async function refresh(){try{var sr=await fetch('/api/status',{credentials:'same-origin'}),sd=await sr.json();var tr=await fetch('/api/topology',{credentials:'same-origin'}),td=await tr.json();document.getElementById('loading').classList.add('hidden');document.getElementById('content').classList.remove('hidden');document.getElementById('totalPeers').textContent=sd.total_peers;document.getElementById('onlinePeers').textContent=sd.online;document.getElementById('offlinePeers').textContent=sd.offline;document.getElementById('uptime').textContent=fmtU(sd.uptime);var rules=td.rules||{};document.getElementById('ruleCount').textContent=pluralN((rules.isolations||[]).length,'isolation');
var tb=document.getElementById('peerTable');tb.textContent='';for(var p of sd.peers)addPeerRow(tb,p);
drawGraph(td,document.getElementById('graphSvg'));
renderAcls(td.rules,document.getElementById('aclContent'));
refreshAudit();
}catch(e){console.error('refresh failed',e);document.getElementById('loading').textContent='Connection lost. Retrying...'}}
document.addEventListener('DOMContentLoaded',function(){document.querySelectorAll('.tab-btn').forEach(function(b){b.addEventListener('click',function(){showTab(b.getAttribute('data-tab'))})});refresh();setInterval(refresh,3000)});
"""


# ---------------------------------------------------------------------------
# Auth helpers
# ---------------------------------------------------------------------------

def is_loopback(host):
    """True for addresses that only accept local connections."""
    return host in ("127.0.0.1", "localhost", "::1") or host.startswith("127.")


def _session_mac(token, expiry):
    return hmac.new(token.encode(), str(expiry).encode(),
                    hashlib.sha256).hexdigest()


def make_session_cookie(token):
    expiry = int(time.time()) + SESSION_TTL_SECONDS
    return f"{expiry}.{_session_mac(token, expiry)}"


def session_cookie_valid(token, value):
    if not token or not value:
        return False
    try:
        expiry_s, mac = value.rsplit(".", 1)
        expiry = int(expiry_s)
    except (ValueError, AttributeError):
        return False
    if expiry < time.time():
        return False
    return hmac.compare_digest(mac, _session_mac(token, expiry))


def bearer_authorized(token, auth_header):
    if not token or not auth_header:
        return False
    parts = auth_header.split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        return False
    # Compare as bytes: compare_digest rejects non-ASCII str inputs.
    return hmac.compare_digest(parts[1].encode("utf-8", "surrogateescape"),
                               token.encode())


# ---------------------------------------------------------------------------
# HTTP handler
# ---------------------------------------------------------------------------

class DashboardHandler(BaseHTTPRequestHandler):
    store = None
    token = None          # None => auth disabled (loopback-only deployments)
    login_limiter = None  # AuthRateLimiter for /login (set by make_server)
    audit = None          # shomescale_audit.AuditLog or None (R2.7)
    server_version = "shomescale"

    # -- plumbing ----------------------------------------------------------

    def _security_headers(self):
        for k, v in SECURITY_HEADERS.items():
            self.send_header(k, v)

    def _send(self, code, body, content_type, extra_headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self._security_headers()
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _send_json(self, code, data, extra_headers=None):
        self._send(code, json.dumps(data, indent=2), "application/json",
                   extra_headers)

    def _send_html(self, code, html):
        self._send(code, html, "text/html; charset=utf-8")

    def _send_401(self, www_authenticate='Bearer realm="shomescale-dashboard"'):
        self._send_json(
            401, {"error": "Unauthorized"},
            {"WWW-Authenticate": www_authenticate},
        )

    def _cookie(self):
        raw = self.headers.get("Cookie")
        if not raw:
            return None
        try:
            c = SimpleCookie()
            c.load(raw)
            m = c.get(COOKIE_NAME)
            return m.value if m else None
        except Exception:
            return None

    def _authorized(self):
        if not self.token:
            return True  # loopback, auth disabled by design
        if bearer_authorized(self.token, self.headers.get("Authorization")):
            return True
        return session_cookie_valid(self.token, self._cookie())

    # -- routes ------------------------------------------------------------

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/login":
            self._handle_login(parsed.query)
            return

        if not self._authorized():
            self._send_401()
            return

        if path == "/api/status":
            self._send_json(200, self.store.get_status())
        elif path == "/api/topology":
            self._send_json(200, self.store.get_topology())
        elif path == "/api/audit":
            self._handle_audit_events(parse_qs(parsed.query))
        elif path == "/api/audit/verify":
            self._handle_audit_verify()
        elif path == "/":
            self._send_html(200, DASHBOARD_HTML)
        elif path == "/app.js":
            self._send(200, DASHBOARD_JS, "application/javascript; charset=utf-8")
        elif path == "/style.css":
            self._send(200, DASHBOARD_CSS, "text/css; charset=utf-8")
        else:
            self._send_json(404, {"error": "Not found"})

    def do_HEAD(self):
        self.do_GET()

    # -- audit (R2.7, READ-ONLY) -------------------------------------------
    # No mutation endpoints, ever: the audit surface is GET-only by
    # construction (there is no do_POST on this handler), and the event
    # bytes are served verbatim from the verified chain.

    def _handle_audit_events(self, query):
        if self.audit is None:
            self._send_json(404, {"error": "audit log not available"})
            return
        try:
            limit = int((query.get("limit") or ["200"])[0])
        except ValueError:
            limit = 200
        limit = max(1, min(limit, 1000))
        action = (query.get("action") or [None])[0]
        since = audit_mod.resolve_time((query.get("since") or [None])[0])
        until = audit_mod.resolve_time((query.get("until") or [None])[0])
        events = []
        for ev in self.audit.iter_events():
            if action and ev.get("action") != action:
                continue
            try:
                ts = audit_mod.iso_to_epoch(ev.get("ts", ""))
            except audit_mod.AuditError:
                ts = None
            if ts is not None and ((since is not None and ts < since)
                                   or (until is not None and ts > until)):
                continue
            events.append(ev)
        self._send_json(200, {"events": events[-limit:], "total": len(events)})

    def _handle_audit_verify(self):
        if self.audit is None:
            self._send_json(404, {"error": "audit log not available"})
            return
        res = self.audit.verify()
        self._send_json(200, res.to_dict())

    def _handle_login(self, query):
        """Exchange the dashboard token for an HttpOnly session cookie.

        Only token holders can authenticate; wrong token => 401 and no
        cookie (unauthorized-access test covers this).

        P2-11: failed logins are throttled per source address
        (LOGIN_MAX_FAILS per sliding LOGIN_WINDOW_SECONDS window). While
        throttled the token is never compared and the reply is 429 +
        Retry-After, so a dashboard exposed with --web-allow-public is
        not brute-forceable forever. Behind a reverse proxy every client
        shares the proxy's source address - ALSO enable proxy-side rate
        limiting (docs/dashboard-security.md §2).
        """
        source = self.client_address[0] if self.client_address else "?"
        limiter = self.login_limiter
        if limiter is not None:
            try:
                limiter.check(source)
            except auth.AuthError:
                logger.warning("Dashboard /login throttled for %s", source)
                self._send_json(429, {"error": "Too many failed logins"},
                                {"Retry-After": str(LOGIN_WINDOW_SECONDS)})
                return
        supplied = (parse_qs(query).get("token") or [""])[0]
        if not self.token or not secrets.compare_digest(
                supplied.encode("utf-8", "surrogateescape"),
                self.token.encode()):
            if limiter is not None:
                limiter.fail(source)
            self._send_401()
            return
        if limiter is not None:
            # F-3 invariant: a success DECAYS (prunes only out-of-window
            # stamps), never clears — a legit admin behind a shared NAT
            # must not launder an attacker's in-window guessing history.
            limiter.decay(source)
        cookie = (
            f"{COOKIE_NAME}={make_session_cookie(self.token)}; "
            "Path=/; HttpOnly; SameSite=Strict; Max-Age="
            + str(SESSION_TTL_SECONDS)
        )
        self._send_json(200, {"ok": True}, {"Set-Cookie": cookie})

    def log_message(self, fmt, *args):
        pass


# ---------------------------------------------------------------------------
# Server bootstrap
# ---------------------------------------------------------------------------

def make_server(store, port=shared.DEFAULT_WEB_PORT, host=DEFAULT_WEB_HOST,
                allow_public=False, token=None, audit=None):
    """Build (but do not run) the dashboard HTTPServer.

    Raises ValueError for insecure configurations:
      * non-loopback bind without allow_public=True
      * non-loopback bind without a token (auth would be impossible)
    """
    if not is_loopback(host):
        if not allow_public:
            raise ValueError(
                f"refusing to bind dashboard to public address {host}: "
                "pass --web-allow-public to expose it explicitly"
            )
        if not token:
            raise ValueError(
                "dashboard bound to non-loopback address requires a token: "
                f"set ${TOKEN_ENV_VAR} or pass --web-token"
            )

    handler = type("BoundDashboardHandler", (DashboardHandler,),
                   {"store": store, "token": token, "audit": audit,
                    "login_limiter": auth.AuthRateLimiter(
                        LOGIN_MAX_FAILS, LOGIN_WINDOW_SECONDS)})
    srv = ThreadingHTTPServer((host, port), handler)
    srv.daemon_threads = True
    bound_host, bound_port = srv.server_address[0], srv.server_address[1]
    if is_loopback(bound_host):
        logger.info("Web dashboard listening on http://%s:%d (loopback only)",
                    bound_host, bound_port)
    else:
        logger.warning(
            "Web dashboard listening on http://%s:%d - PUBLIC bind with "
            "token auth. TLS must be provided by a reverse proxy "
            "(see docs/dashboard-security.md).", bound_host, bound_port)
    return srv


def run_web_server(store, port=shared.DEFAULT_WEB_PORT, host=DEFAULT_WEB_HOST,
                   allow_public=False, token=None, audit=None):
    if token is None:
        token = os.environ.get(TOKEN_ENV_VAR) or None
    srv = make_server(store, port=port, host=host,
                      allow_public=allow_public, token=token, audit=audit)
    try:
        srv.serve_forever()
    finally:
        srv.server_close()
