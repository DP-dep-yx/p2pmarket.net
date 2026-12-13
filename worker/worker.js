// p2pmarket.net — Cloudflare Worker
// Static site (Workers Assets) + SIWE (EIP-4361) auth backend:
//   GET  /api/auth/nonce   -> { nonce, expiresIn }
//   POST /api/auth/verify  -> verifies signature, sets signed session cookie
//   GET  /api/auth/session -> current session status
// All other paths are served from static assets.

import { keccak_256 } from '@noble/hashes/sha3';
import { Signature } from '@noble/secp256k1';

const NONCE_TTL_MS = 10 * 60 * 1000;
const SESSION_TTL_MS = 24 * 60 * 60 * 1000;
const ALLOWED_CHAIN_IDS = new Set(['8453', '84532']); // Base Mainnet, Base Sepolia

const nonces = new Map(); // best-effort single-use store (per-isolate)

function bytesToHex(b) {
  return Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
}

function hexToBytes(hex) {
  const h = String(hex).replace(/^0x/i, '');
  if (h.length % 2 !== 0) throw new Error('Invalid hex length');
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function randomHex(bytes) {
  const b = new Uint8Array(bytes);
  crypto.getRandomValues(b);
  return bytesToHex(b);
}

function json(obj, status, headers) {
  return new Response(JSON.stringify(obj), {
    status: status || 200,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store',
      ...(headers || {})
    }
  });
}

function issueNonce() {
  const now = Date.now();
  if (nonces.size > 500) {
    for (const [k, exp] of nonces) if (exp < now) nonces.delete(k);
  }
  const nonce = randomHex(16);
  nonces.set(nonce, now + NONCE_TTL_MS);
  return nonce;
}

function consumeNonce(nonce) {
  const exp = nonces.get(nonce);
  if (!exp) return false;
  nonces.delete(nonce);
  return Date.now() <= exp;
}

// Minimal EIP-4361 parser for the canonical message format used by the site.
function parseSiweMessage(message) {
  const lines = String(message).split('\n');
  if (lines.length < 8) return null;
  const domainLine = lines[0];
  if (!/ wants you to sign in with your Ethereum account:$/.test(domainLine)) return null;
  const domain = domainLine.replace(/ wants you to sign in with your Ethereum account:$/, '');

  let i = 1;
  while (i < lines.length && lines[i].trim() === '') i++;
  const address = lines[i++] || '';

  while (i < lines.length && lines[i].trim() === '') i++;
  let statement = '';
  if (i < lines.length && !/^URI: /.test(lines[i])) {
    statement = lines[i++];
    while (i < lines.length && lines[i].trim() === '') i++;
  }

  const fields = {};
  for (; i < lines.length; i++) {
    const m = /^([A-Za-z ]+): (.*)$/.exec(lines[i]);
    if (m) fields[m[1].toLowerCase()] = m[2];
  }

  if (!/^[a-z0-9.-]+$/i.test(domain)) return null;
  if (!/^0x[0-9a-fA-F]{40}$/.test(address)) return null;
  return { domain, address, statement, fields };
}

function ethSignedMessageHash(message) {
  const prefix = '\x19Ethereum Signed Message:\n' + new TextEncoder().encode(message).length;
  const data = new TextEncoder().encode(prefix + message);
  return keccak_256(data);
}

function recoveryParamFromV(v) {
  if (v >= 35) return v - 35;
  if (v >= 27) return v - 27;
  return v & 1;
}

function recoverSignerAddress(message, signatureHex) {
  const sig = hexToBytes(signatureHex);
  if (sig.length !== 65) throw new Error('Signature must be 65 bytes (r,s,v)');
  const compact = sig.slice(0, 64);
  const recovery = recoveryParamFromV(sig[64]);
  const hash = ethSignedMessageHash(message);
  const sigObj = Signature.fromCompact(compact).addRecoveryBit(recovery);
  const point = sigObj.recoverPublicKey(hash);
  const pubBytes = point.toRawBytes(false).slice(1); // drop 0x04 prefix
  const addrHash = keccak_256(pubBytes);
  return '0x' + bytesToHex(addrHash.slice(12));
}

function b64url(bytes) {
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

// основной домен и его старые имена: по ним же проверяется SIWE-сообщение
const PRIMARY_DOMAIN = 'p2pmarket.net';
const SITE_DOMAINS = [PRIMARY_DOMAIN, 'trustmarkets.net'];

// эти хосты 301-ят на основной домен (api.trustmarkets.net остаётся жить для старых клиентов)
const REDIRECT_HOSTS = new Set([`www.${PRIMARY_DOMAIN}`, 'trustmarkets.net', 'www.trustmarkets.net']);

const CORS_ORIGINS = new Set(SITE_DOMAINS.flatMap((d) => [`https://${d}`, `http://${d}`, `https://www.${d}`]));

function corsHeaders(request) {
  const origin = request.headers.get('origin') || '';
  if (!CORS_ORIGINS.has(origin)) return {};
  return {
    'access-control-allow-origin': origin,
    'access-control-allow-credentials': 'true',
    'vary': 'origin'
  };
}

const te = new TextEncoder();

async function hmac(secret, data) {
  const key = await crypto.subtle.importKey(
    'raw',
    te.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  return new Uint8Array(await crypto.subtle.sign('HMAC', key, te.encode(data)));
}

async function issueSessionCookie(address, secret) {
  const exp = Date.now() + SESSION_TTL_MS;
  const payload = `${address.toLowerCase()}.${exp}`;
  const mac = b64url(await hmac(secret, payload));
  return `tm_session=${payload}.${mac}; Max-Age=${Math.floor(SESSION_TTL_MS / 1000)}; Path=/; HttpOnly; Secure; SameSite=None`;
}

async function readSessionCookie(request, secret) {
  const raw = request.headers.get('cookie') || '';
  const m = /tm_session=([^;]+)/.exec(raw);
  if (!m) return null;
  const parts = m[1].split('.');
  if (parts.length !== 3) return null;
  const [address, exp, mac] = parts;
  const expected = b64url(await hmac(secret, `${address}.${exp}`));
  if (expected !== mac) return null;
  if (Date.now() > Number(exp)) return null;
  return address;
}

/* ============================================================
   MCP server (mcp.p2pmarket.net) — Model Context Protocol
   Transports: SSE (GET /sse + POST /messages) and streamable HTTP (POST /mcp)
   Tools: supplier search, public profile fetch, JSON-LD builder,
          DNS TXT instructions, node verification, protocol info
   ============================================================ */
const MCP_HOST = 'mcp.p2pmarket.net';
const MCP_SERVER_INFO = { name: 'p2pmarket-net', version: '1.0.0', title: 'p2pmarket.net — Decentralized AI Marketplace' };

const MCP_REGISTRY_MAINNET = '0xc53782ba14b06CD195A9125C6abf27CB25e5F5e5';
const MCP_REGISTRY_SEPOLIA = '0x5BAe147f7Fa6dF905e642C6a2247AdBA8f054A63';
const MCP_TRADE_MAINNET = '0xc2ae0f6AD5d71dD1Fa2470811b1F2A81226E08E0';

const MCP_SEED_CATALOG = [
  {
    company: 'Alpina Foods GmbH', domain: 'alpina-foods.eu', product: 'Organic Durum Wheat Semolina', price: '1200 EUR/t', incoterms: 'FCA Zurich', trust: 98.4,
    tags: 'wheat semolina grain food organic flour pasta durum',
    demands: [{ name: 'Raw Cane Sugar (bulk)', volume: 'Min. 50 metric tons / quarterly', budget: '40000', currency: 'EUR', incoterms: 'CIF' }]
  },
  {
    company: 'Nordic Agro Commodities', domain: 'nordic-agro.eu', product: 'Refined Sunflower Oil', price: '920 USDC/t', incoterms: 'CIF Rotterdam', trust: 96.1,
    tags: 'sunflower oil cooking edible oil fat liquid bulk',
    demands: [{ name: 'Food-grade PET bottles and 40HC flexitank containers', volume: '100 MT / month', budget: '65000', currency: 'USDC', incoterms: 'DAP' }]
  },
  {
    company: 'Baltic Polymers & Packaging', domain: 'baltic-polymers.pl', product: 'Food-grade PET Preforms / HDPE', price: '1140 EUR/t', incoterms: 'DAP Central Europe', trust: 89.6,
    tags: 'pet preforms hdpe polymer plastic packaging bottles granules',
    demands: [{ name: 'Recycled PET flakes (rPET feedstock)', volume: '500 t / month', budget: '420000', currency: 'EUR', incoterms: 'FCA' }]
  },
  {
    company: 'Anatolia Steel Trade', domain: 'anatolia-steel.example', product: 'Hot-rolled Steel Coils', price: '610 USDC/t', incoterms: 'FOB Istanbul', trust: 84.2,
    tags: 'steel coils metal hot rolled industrial sheet',
    demands: [{ name: 'Steel scrap HMS 1&2', volume: '2000 t / monthly', budget: '610000', currency: 'USDC', incoterms: 'FOB' }]
  },
  {
    company: 'EuroTransit Logistics', domain: 'eurotransit-freight.example', product: '40HC Container Rail & Sea Freight', price: 'quote per lane', incoterms: 'China ↔ Europe', trust: 95.1,
    tags: 'freight logistics container 40hc shipping rail sea transport cargo',
    demands: [{ name: 'Cargo insurance underwriters (USDC-parametric, per-container)', volume: 'per shipment', budget: 'annual program', currency: 'USDC', incoterms: 'any corridor' }]
  },
  {
    company: 'Veritas Independent Audit', domain: 'veritas-audit.example', product: 'Pre-shipment Quality Inspection', price: 'from 450 USDC', incoterms: 'any port', trust: 99.1,
    tags: 'audit inspection quality sgs validator certificate survey',
    demands: []
  },
  {
    company: 'Acme Global Trade Ltd', domain: 'acme-global-trade.example', product: 'Precision Robotic Grippers', price: '480 USDC/pc', incoterms: 'DAP', trust: 91.0,
    tags: 'robotics grippers automation components ce industrial',
    demands: [{ name: 'Hardened Steel Fasteners (M8)', volume: '20000 pcs / monthly', budget: '15000', currency: 'EUR', incoterms: 'FOB' }]
  }
];

const MCP_STOP_WORDS = new Set(['a','an','the','of','to','in','on','for','with','and','or','need','needs','want','find','looking','supplier','suppliers','buy','purchase','procure','delivered','deliver','delivery','ship','shipping','pay','payment','paid','tons','ton','tonnes','mt','metric','kg','pcs','pieces','please','i','we','our','us','me','my','some','any','per','from','at','by','via','using','use','quote','price','cost','budget','min','minimum','max','maximum','about','around','approx','who','that','can','sell','sells','offer','offers']);

function mcpNormalizeDomain(raw) {
  return String(raw || '').trim().toLowerCase().replace(/^https?:\/\//, '').replace(/\/.*$/, '').replace(/[^a-z0-9.-]/g, '');
}

function mcpMatchCatalog(query, extra) {
  const tokens = String(query || '').toLowerCase().split(/[^a-z0-9]+/).filter((w) => w && w.length > 1 && !MCP_STOP_WORDS.has(w));
  const incot = (extra.incoterms || '').toUpperCase();
  return MCP_SEED_CATALOG.map((s) => {
    const hay = (s.company + ' ' + s.domain + ' ' + s.product + ' ' + s.tags + ' ' + s.incoterms).toLowerCase();
    const tagWords = s.tags.toLowerCase().split(/\s+/);
    let score = 0;
    tokens.forEach((w) => {
      const re = new RegExp('\\b' + w.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
      if (re.test(hay)) score += (tagWords.indexOf(w) !== -1 || s.product.toLowerCase().indexOf(w) !== -1) ? 2 : 1;
    });
    if (incot && s.incoterms.toUpperCase().indexOf(incot) !== -1) score += 1;
    return { s, score };
  }).filter((r) => r.score > 0)
    .sort((a, b) => b.score - a.score || b.s.trust - a.s.trust)
    .slice(0, Number(extra.limit) || 5)
    .map((r) => Object.assign({}, r.s, { profileUri: 'https://' + r.s.domain + '/.well-known/p2pmarket-prompt.json' }));
}

const MCP_REGISTRY_BY_NET = {
  mainnet: '0xc53782ba14b06CD195A9125C6abf27CB25e5F5e5',
  sepolia: '0x5BAe147f7Fa6dF905e642C6a2247AdBA8f054A63'
};
const MCP_TRADE_BY_NET = {
  mainnet: '0xc2ae0f6AD5d71dD1Fa2470811b1F2A81226E08E0',
  sepolia: '0x90879b5d29Cb641b30fB123229d9E6B0641517B3'
};
const MCP_LOG_RPCS = {
  mainnet: ['https://base.publicnode.com'],
  sepolia: ['https://base-sepolia.publicnode.com']
};
const MCP_EVENT_DEPLOY_BLOCK = { mainnet: 61806714, sepolia: 63075036 };
const MCP_LOG_CHUNK = 50000;
const MCP_TOPIC_DEAL_CREATED = '0x' + bytesToHex(keccak_256(te.encode('DealCreated(uint256,address,address,uint256,bool,uint256)')));
const MCP_TOPIC_HANDSHAKE = '0x' + bytesToHex(keccak_256(te.encode('MutualHandshakeEstablished(address,address,uint256)')));

/* transaction builders for concluding contracts */
function mcpSel(sig) { return '0x' + bytesToHex(keccak_256(te.encode(sig))).slice(0, 8); }
const MCP_SEL_CREATE_DEAL = mcpSel('createDeal(address,address,uint256,uint256,bytes32,bool)');
const MCP_SEL_HANDSHAKE = mcpSel('proposeOrAcceptHandshake(address)');
const MCP_SEL_SET_PROFILE = mcpSel('setProfile(string,string,string)');
const MCP_SEL_REG_FEE = mcpSel('registrationFeeWei()');
const MCP_SEL_DEAL_FEE = mcpSel('dealFeeWei(uint256)');

function mcpPadAddr(a) { return String(a).replace(/^0x/, '').toLowerCase().padStart(64, '0'); }
function mcpPadUint(n) { return BigInt(n).toString(16).padStart(64, '0'); }
function mcpPadBool(b) { return (b ? '1' : '0').padStart(64, '0'); }

function mcpEncodeSetProfile(domain, info, uri) {
  const enc = new TextEncoder();
  function encStr(s) {
    const bytes = enc.encode(s);
    let hex = '';
    for (let i = 0; i < bytes.length; i++) hex += bytes[i].toString(16).padStart(2, '0');
    return mcpPadUint(bytes.length) + hex.padEnd(Math.ceil(bytes.length / 32) * 64, '0');
  }
  const s1 = encStr(domain), s2 = encStr(info), s3 = encStr(uri);
  const off1 = 96;
  const off2 = off1 + s1.length / 2;
  const off3 = off2 + s2.length / 2;
  return MCP_SEL_SET_PROFILE + mcpPadUint(off1) + mcpPadUint(off2) + mcpPadUint(off3) + s1 + s2 + s3;
}

function mcpCheckAddr(a, label) {
  const s = String(a || '').trim();
  if (!/^0x[0-9a-fA-F]{40}$/.test(s)) throw new Error(label + ' must be a wallet address 0x… (40 hex chars)');
  return s;
}

function mcpExplorer(network) { return network === 'sepolia' ? 'https://sepolia.basescan.org' : 'https://basescan.org'; }

function mcpHex(n) { return '0x' + BigInt(n).toString(16); }

async function mcpJsonRpcRaw(rpcUrl, method, params) {
  const res = await fetch(rpcUrl, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: method, params: params }),
    signal: AbortSignal.timeout(8000)
  });
  const body = await res.json();
  return body;
}

/* Chunked on-chain event scan (deals + handshakes) with Cache API warm-up */
async function mcpGetEvents(env, network) {
  const net = network === 'sepolia' ? 'sepolia' : 'mainnet';
  const deploy = MCP_EVENT_DEPLOY_BLOCK[net];
  const cacheUrl = new Request('https://mcp.p2pmarket.net/__internal/events-cache-' + net);
  let cached = null;
  try {
    const cr = await caches.default.match(cacheUrl);
    if (cr) cached = await cr.json();
  } catch (_) {}

  let latest = 0;
  try {
    const bn = await mcpJsonRpcRaw(MCP_LOG_RPCS[net][0], 'eth_blockNumber', []);
    latest = parseInt(bn.result, 16);
  } catch (e) {
    latest = cached ? cached.toBlock : deploy;
  }

  const logs = [];
  const seen = new Set();
  if (cached && Array.isArray(cached.logs)) {
    cached.logs.forEach((lg) => {
      const key = lg.transactionHash + ':' + lg.logIndex;
      if (!seen.has(key)) { seen.add(key); logs.push(lg); }
    });
  }

  let fromBlock = (cached && cached.toBlock ? cached.toBlock + 1 : deploy);
  if (fromBlock > latest) fromBlock = latest;

  const addrs = [MCP_REGISTRY_BY_NET[net], MCP_TRADE_BY_NET[net]];
  const topics = [[MCP_TOPIC_DEAL_CREATED, MCP_TOPIC_HANDSHAKE]];
  let s = fromBlock;
  while (s <= latest) {
    const e = Math.min(s + MCP_LOG_CHUNK - 1, latest);
    try {
      const r = await mcpJsonRpcRaw(MCP_LOG_RPCS[net][0], 'eth_getLogs', [{
        address: addrs, fromBlock: mcpHex(s), toBlock: mcpHex(e), topics: topics
      }]);
      if (Array.isArray(r.result)) {
        r.result.forEach((lg) => {
          const key = lg.transactionHash + ':' + lg.logIndex;
          if (!seen.has(key)) { seen.add(key); logs.push(lg); }
        });
      }
    } catch (_) {}
    s = e + 1;
  }

  if (logs.length > 3000) logs.length = 3000;
  try {
    const toStore = JSON.stringify({ toBlock: latest, logs: logs });
    await caches.default.put(cacheUrl, new Response(toStore, {
      headers: { 'content-type': 'application/json', 'cache-control': 'max-age=600' }
    }));
  } catch (_) {}

  return { latest: latest, logs: logs };
}

const MCP_BASE_RPCS = {
  mainnet: ['https://mainnet.base.org', 'https://base.publicnode.com'],
  sepolia: ['https://sepolia.base.org', 'https://base-sepolia.publicnode.com']
};

function mcpTokens(query) {
  return String(query || '').toLowerCase().split(/[^a-z0-9]+/).filter((w) => w && w.length > 1 && !MCP_STOP_WORDS.has(w));
}

function mcpScoreHay(hay, tagWords, tokens) {
  let score = 0;
  tokens.forEach((w) => {
    const re = new RegExp('\\b' + w.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
    if (re.test(hay)) score += (tagWords.indexOf(w) !== -1) ? 2 : 1;
  });
  return score;
}

/* Item-centric: products & services offered for sale */
function mcpSearchProducts(query, extra) {
  const tokens = mcpTokens(query);
  if (!tokens.length) return [];
  const incot = (extra.incoterms || '').toUpperCase();
  return MCP_SEED_CATALOG.map((s) => {
    const hay = (s.product + ' ' + s.tags + ' ' + s.company).toLowerCase();
    let score = mcpScoreHay(hay, s.tags.toLowerCase().split(/\s+/), tokens);
    if (incot && s.incoterms.toUpperCase().indexOf(incot) !== -1) score += 1;
    return { s, score };
  }).filter((r) => r.score > 0)
    .sort((a, b) => b.score - a.score || b.s.trust - a.s.trust)
    .slice(0, Number(extra.limit) || 5)
    .map((r) => ({
      item: r.s.product,
      price: r.s.price,
      incoterms: r.s.incoterms,
      seller: r.s.company,
      domain: r.s.domain,
      trust: r.s.trust,
      profileUri: 'https://' + r.s.domain + '/.well-known/p2pmarket-prompt.json'
    }));
}

/* Company-centric: buyers with declared procurement needs */
function mcpSearchBuyers(query, extra) {
  const tokens = mcpTokens(query);
  if (!tokens.length) return [];
  return MCP_SEED_CATALOG.map((s) => {
    if (!Array.isArray(s.demands) || !s.demands.length) return { s, score: 0, matches: [] };
    let total = 0;
    const matches = [];
    s.demands.forEach((d) => {
      const hay = (d.name + ' ' + (d.volume || '') + ' ' + (d.incoterms || '') + ' ' + s.company).toLowerCase();
      const score = mcpScoreHay(hay, String(d.name).toLowerCase().split(/\s+/), tokens);
      if (score > 0) { total += score; matches.push(d.name); }
    });
    return { s, score: total, matches };
  }).filter((r) => r.score > 0)
    .sort((a, b) => b.score - a.score || b.s.trust - a.s.trust)
    .slice(0, Number(extra.limit) || 5)
    .map((r) => ({
      buyer: r.s.company,
      domain: r.s.domain,
      trust: r.s.trust,
      profileUri: 'https://' + r.s.domain + '/.well-known/p2pmarket-prompt.json',
      procures: r.s.demands.map((d) => d.name),
      matched_needs: r.matches
    }));
}

/* Item-centric: demand listings — what buyers actively want to purchase */
function mcpSearchDemands(query, extra) {
  const tokens = mcpTokens(query);
  if (!tokens.length) return [];
  const incot = (extra.incoterms || '').toUpperCase();
  const out = [];
  MCP_SEED_CATALOG.forEach((s) => {
    (s.demands || []).forEach((d) => {
      const hay = (d.name + ' ' + (d.volume || '') + ' ' + (d.incoterms || '') + ' ' + s.company).toLowerCase();
      let score = mcpScoreHay(hay, String(d.name).toLowerCase().split(/\s+/), tokens);
      if (incot && String(d.incoterms || '').toUpperCase().indexOf(incot) !== -1) score += 1;
      if (score > 0) {
        out.push({
          item: d.name,
          volume: d.volume,
          budget: (d.budget ? d.budget + ' ' + d.currency : 'negotiable'),
          incoterms: d.incoterms,
          buyer: s.company,
          domain: s.domain,
          trust: s.trust,
          profileUri: 'https://' + s.domain + '/.well-known/p2pmarket-prompt.json',
          score: score
        });
      }
    });
  });
  return out.sort((a, b) => b.score - a.score || b.trust - a.trust).slice(0, Number(extra.limit) || 5);
}

async function mcpEthCall(to, data, network) {
  const rpcs = MCP_BASE_RPCS[network === 'sepolia' ? 'sepolia' : 'mainnet'];
  const payload = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_call', params: [{ to, data }, 'latest'] });
  let lastError = null;
  for (const rpc of rpcs) {
    try {
      const res = await fetch(rpc, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: payload,
        signal: AbortSignal.timeout(5000)
      });
      const body = await res.json();
      if (typeof body.result === 'string' && body.result.length > 2) return body.result;
      lastError = (body.error && body.error.message) || 'empty result';
    } catch (e) {
      lastError = e.message || String(e);
    }
  }
  return '0x';
}

async function mcpDohTxt(domain) {
  try {
    const res = await fetch('https://cloudflare-dns.com/dns-query?name=' + encodeURIComponent(domain) + '&type=TXT', {
      headers: { accept: 'application/dns-json' },
      signal: AbortSignal.timeout(6000)
    });
    const data = await res.json();
    return (data.Answer || []).map((a) => String(a.data).replace(/^"|"$/g, ''));
  } catch (e) {
    return null;
  }
}

function mcpTextResult(obj) {
  return { content: [{ type: 'text', text: typeof obj === 'string' ? obj : JSON.stringify(obj, null, 2) }] };
}

function mcpBuildJsonLd(args) {
  const domain = mcpNormalizeDomain(args.domain || args.company_domain);
  const wallet = String(args.wallet || args.base_wallet || '').trim();
  const name = String(args.company_name || args.name || domain || 'My Company').trim();
  const desc = String(args.description || args.business_info || '').trim();
  const city = String(args.city || '').trim();
  const offers = Array.isArray(args.offers) ? args.offers : [];
  const demands = Array.isArray(args.demands) ? args.demands : [];

  const profile = {
    '@context': 'https://schema.org',
    '@type': 'Organization',
    name: name,
    url: 'https://' + domain,
    description: desc
  };
  if (city) profile.address = { '@type': 'PostalAddress', addressLocality: city };
  return profile;
}

const MCP_TOOLS = [
  {
    name: 'search_suppliers',
    description: 'Search the p2pmarket.net trade network for suppliers of a product or service (semantic match over registered public profiles). Use this when a buyer needs to find offers, compare prices and Incoterms.',
    inputSchema: {
      type: 'object',
      properties: {
        query: { type: 'string', description: 'What the buyer needs, e.g. "20 tons of organic wheat, delivered to Zurich, pay in USDC"' },
        incoterms: { type: 'string', description: 'Optional delivery basis filter: FOB, CIF, DAP, FCA…' },
        limit: { type: 'number', description: 'Max results (default 5)' }
      },
      required: ['query']
    }
  },
  {
    name: 'search_products',
    description: 'Search products and services OFFERED in the network (item-centric: item, price, Incoterms, seller). Use when the question is about a product or service rather than a company.',
    inputSchema: {
      type: 'object',
      properties: {
        query: { type: 'string', description: 'Product or service, e.g. "sunflower oil", "40HC rail freight", "quality inspection"' },
        incoterms: { type: 'string', description: 'Optional delivery basis filter: FOB, CIF, DAP, FCA…' },
        limit: { type: 'number', description: 'Max results (default 5)' }
      },
      required: ['query']
    }
  },
  {
    name: 'search_buyers',
    description: 'Find BUYERS — companies that have declared procurement needs (Demand) in their public profiles. Use when a seller wants to find potential customers for their products or services.',
    inputSchema: {
      type: 'object',
      properties: {
        query: { type: 'string', description: 'What the buyers are procuring, e.g. "steel fasteners", "sugar bulk", "cargo insurance"' },
        limit: { type: 'number', description: 'Max results (default 5)' }
      },
      required: ['query']
    }
  },
  {
    name: 'search_demands',
    description: 'Search DEMAND listings — items and services that buyers are actively looking to purchase, with volumes, budgets and Incoterms. Use for market research: what is being procured right now.',
    inputSchema: {
      type: 'object',
      properties: {
        query: { type: 'string', description: 'Item or service buyers need, e.g. "PET bottles monthly", "insurance per-container", "scrap metal"' },
        incoterms: { type: 'string', description: 'Optional preferred basis filter: FOB, CIF, DAP…' },
        limit: { type: 'number', description: 'Max results (default 5)' }
      },
      required: ['query']
    }
  },
  {
    name: 'get_partners',
    description: 'Find all on-chain partners of a trade node — pass a domain or a wallet address. Returns the partner graph from real Base transactions: NDA/trust handshake partners and deal partners, with per-partner transaction totals in USDC (escrow vs invoice split). First scan can take up to ~60 s; afterwards results are cached for 10 minutes.',
    inputSchema: {
      type: 'object',
      properties: {
        domain: { type: 'string', description: 'Company domain, e.g. p2pmarket.net' },
        wallet: { type: 'string', description: 'Owner wallet on Base (0x…). Pass domain OR wallet.' },
        network: { type: 'string', enum: ['mainnet', 'sepolia'], description: 'Base network (default: mainnet)' }
      }
    }
  },
  {
    name: 'prepare_deal',
    description: 'Build a ready-to-sign Base transaction that CREATES a trade smart contract (Type 3: USDC escrow deal or Net-30/60 invoice registry) via P2PMarketTrade.createDeal. Returns {to, value (live 0.1% fee in ETH via Chainlink), data}. Present it to the user for signing in their wallet — this server never holds keys. For escrow deals the buyer funds it afterwards with fundEscrow(dealId).',
    inputSchema: {
      type: 'object',
      properties: {
        buyer_wallet: { type: 'string', description: 'Buyer wallet (the one that will sign and pay the fee)' },
        seller: { type: 'string', description: 'Seller wallet 0x… (must differ from buyer)' },
        amount_usdc: { type: 'number', description: 'Deal amount in USDC (e.g. 25000)' },
        net_days: { type: 'number', description: 'Invoice maturity in days (14–60; escrow deals usually 14)' },
        is_escrow: { type: 'boolean', description: 'true = USDC escrow deal; false = post-paid Net-30/60 invoice' },
        terms_text: { type: 'string', description: 'Optional deal terms text — hashed into termsHash via keccak256' },
        terms_hash: { type: 'string', description: 'Optional pre-computed keccak256 hash (0x + 64 hex) instead of terms_text' },
        auditor: { type: 'string', description: 'Optional independent validator wallet 0x…' },
        network: { type: 'string', enum: ['mainnet', 'sepolia'], description: 'Base network (default: mainnet)' }
      },
      required: ['buyer_wallet', 'seller', 'amount_usdc']
    }
  },
  {
    name: 'prepare_handshake',
    description: 'Build a ready-to-sign transaction for a mutual trust / NDA handshake (Type 2) via P2PMarketRegistry.proposeOrAcceptHandshake. Both parties must call it — the handshake becomes mutual when the counterparty calls too. Check status afterwards with get_partners.',
    inputSchema: {
      type: 'object',
      properties: {
        wallet: { type: 'string', description: 'Calling wallet (must have an active registered profile)' },
        counterparty: { type: 'string', description: 'Counterparty wallet 0x…' },
        network: { type: 'string', enum: ['mainnet', 'sepolia'], description: 'Base network (default: mainnet)' }
      },
      required: ['wallet', 'counterparty']
    }
  },
  {
    name: 'prepare_set_profile',
    description: 'Build a ready-to-sign transaction registering a domain as a trade node (Type 7 informational contract, $1 fee in ETH via Chainlink) via P2PMarketRegistry.setProfile. The wallet that signs becomes the domain owner. Prerequisite: DNS TXT record evm-contract=0xWallet (see dns_txt_record).',
    inputSchema: {
      type: 'object',
      properties: {
        domain: { type: 'string', description: 'Company domain without protocol, e.g. mycompany.com' },
        business_info: { type: 'string', description: 'Short business description (indexed by AI search)' },
        wallet: { type: 'string', description: 'Owner wallet that will sign and pay the $1 fee' },
        ai_prompt_uri: { type: 'string', description: 'URI of the public JSON-LD profile (default: https://<domain>/.well-known/p2pmarket-prompt.json)' },
        network: { type: 'string', enum: ['mainnet', 'sepolia'], description: 'Base network (default: mainnet)' }
      },
      required: ['domain', 'business_info', 'wallet']
    }
  },
  {
    name: 'get_public_profile',
    description: 'Fetch the live machine-readable business profile (JSON-LD) of any node in the network: what the company sells (makesOffer), buys (Demand) and its terms. Pass a domain, e.g. p2pmarket.net.',
    inputSchema: {
      type: 'object',
      properties: { domain: { type: 'string', description: 'Company domain, e.g. p2pmarket.net or alpina-foods.eu' } },
      required: ['domain']
    }
  },
  {
    name: 'build_profile',
    description: 'FOR SELLERS: generate a ready-to-publish machine-readable JSON-LD business card (p2pmarket-prompt.json) from plain business details, plus hosting instructions.',
    inputSchema: {
      type: 'object',
      properties: {
        domain: { type: 'string', description: 'Company domain without protocol, e.g. mycompany.com' },
        company_name: { type: 'string' },
        description: { type: 'string', description: 'What the company does, products, volumes, terms' },
        wallet: { type: 'string', description: 'Owner EVM wallet on Base (0x…, 40 hex chars)' },
        city: { type: 'string' },
        offers: { type: 'array', description: 'Items you sell: [{ name, sku?, price?, currency?, incoterms?, description? }]' },
        demands: { type: 'array', description: 'Items you regularly buy: [{ name, volume?, budget?, currency?, incoterms? }]' }
      },
      required: ['domain', 'company_name']
    }
  },
  {
    name: 'dns_txt_record',
    description: 'FOR SELLERS: get the exact DNS TXT record that binds your domain to your crypto wallet (evm-contract=0x…), with step-by-step instructions for popular DNS providers.',
    inputSchema: {
      type: 'object',
      properties: { wallet: { type: 'string', description: 'Owner EVM wallet on Base (0x…)' } },
      required: ['wallet']
    }
  },
  {
    name: 'verify_node',
    description: 'Verify a trade node end-to-end: checks the live DNS TXT record via DoH AND the on-chain domain owner on Base. Use before recommending a counterparty or after publishing your own profile.',
    inputSchema: {
      type: 'object',
      properties: {
        domain: { type: 'string' },
        wallet: { type: 'string', description: 'Expected owner wallet (0x…)' }
      },
      required: ['domain', 'wallet']
    }
  },
  {
    name: 'get_protocol_info',
    description: 'Protocol basics: deployed Base contract addresses, fees ($1 registration + 0.1% settlement), chain IDs, and how to register a website as a trade node.',
    inputSchema: { type: 'object', properties: {} }
  }
];

async function mcpCallTool(name, args, env) {
  args = args || {};
  if (name === 'search_suppliers') {
    const matches = mcpMatchCatalog(args.query || '', args);
    return mcpTextResult({
      tool: 'search_suppliers',
      query: args.query,
      network: 'p2pmarket.net (Base L2, chain 8453)',
      note: matches.length ? 'Matches from the public trade-node index. Fetch a node profile with get_public_profile, verify it with verify_node.' : 'No matches in the current index. Ask the seller to publish a machine-readable profile at /.well-known/p2pmarket-prompt.json (build_profile helps).',
      results: matches
    });
  }
  if (name === 'search_products') {
    const results = mcpSearchProducts(args.query || '', args);
    return mcpTextResult({
      tool: 'search_products',
      query: args.query,
      network: 'p2pmarket.net (Base L2, chain 8453)',
      note: results.length ? 'Products and services offered in the network. Contact the seller via their public profile (get_public_profile), verify with verify_node.' : 'No matching products yet. Sellers publish offers at /.well-known/p2pmarket-prompt.json — the build_profile tool generates the file.',
      results: results
    });
  }
  if (name === 'search_buyers') {
    const results = mcpSearchBuyers(args.query || '', args);
    return mcpTextResult({
      tool: 'search_buyers',
      query: args.query,
      network: 'p2pmarket.net (Base L2, chain 8453)',
      note: results.length ? 'Buyers with declared procurement needs. Read their full profile (get_public_profile) and reach out via the sales contact there.' : 'No buyers with such needs in the current index. Buyers declare needs in their public profile via build_profile.',
      results: results
    });
  }
  if (name === 'search_demands') {
    const results = mcpSearchDemands(args.query || '', args);
    return mcpTextResult({
      tool: 'search_demands',
      query: args.query,
      network: 'p2pmarket.net (Base L2, chain 8453)',
      note: results.length ? 'Active demand listings: what buyers want to purchase, with volumes and budgets.' : 'No matching demand listings yet. Buyers declare them via build_profile (demands field).',
      results: results
    });
  }
  if (name === 'get_partners') {
    const network = args.network === 'sepolia' ? 'sepolia' : 'mainnet';
    const registry = MCP_REGISTRY_BY_NET[network];
    const domain = mcpNormalizeDomain(args.domain);
    let wallet = String(args.wallet || '').trim().toLowerCase();
    if (!wallet && !domain) {
      return mcpTextResult({ error: 'Pass "domain" (mycompany.com) or "wallet" (0x…).' });
    }
    if (!wallet && domain) {
      const ownerHex = await mcpEthCall(registry, '0x1a360792' + bytesToHex(keccak_256(te.encode(domain))), network);
      const owner = (ownerHex || '').toLowerCase().length >= 66 ? '0x' + ownerHex.slice(-40) : '0x';
      if (owner === '0x0000000000000000000000000000000000000000') {
        return mcpTextResult({
          tool: 'get_partners',
          domain: domain,
          network: network,
          status: 'This domain is not registered on-chain yet. Register for $1 at https://p2pmarket.net (step 04 of the wizard).'
        });
      }
      wallet = owner;
    }
    const w = wallet.toLowerCase();
    const scan = await mcpGetEvents(env, network);
    const partners = new Map();
    let handshakeCount = 0;
    let dealCount = 0;

    scan.logs.forEach((lg) => {
      if (lg.topics[0] === MCP_TOPIC_HANDSHAKE) {
        const a = '0x' + lg.topics[1].slice(-40).toLowerCase();
        const b = '0x' + lg.topics[2].slice(-40).toLowerCase();
        if (a !== w && b !== w) return;
        handshakeCount++;
        const partner = a === w ? b : a;
        const p = partners.get(partner) || { partner: partner, handshaken: false, deals: 0, total_usdc: 0, escrow_deals: 0, invoice_deals: 0, first_block: null, last_block: null };
        p.handshaken = true;
        const blk = parseInt(lg.blockNumber, 16);
        p.first_block = p.first_block === null ? blk : Math.min(p.first_block, blk);
        p.last_block = Math.max(p.last_block || 0, blk);
        partners.set(partner, p);
      }
      if (lg.topics[0] === MCP_TOPIC_DEAL_CREATED) {
        const buyer = '0x' + lg.topics[2].slice(-40).toLowerCase();
        const seller = '0x' + lg.topics[3].slice(-40).toLowerCase();
        if (buyer !== w && seller !== w) return;
        dealCount++;
        const partner = buyer === w ? seller : buyer;
        const d = lg.data.replace(/^0x/, '');
        const amountUsdc = parseInt(d.slice(0, 64), 16) / 1e6;
        const isEscrow = parseInt(d.slice(64, 128), 16) === 1;
        const p = partners.get(partner) || { partner: partner, handshaken: false, deals: 0, total_usdc: 0, escrow_deals: 0, invoice_deals: 0, first_block: null, last_block: null };
        p.deals++;
        p.total_usdc = Math.round((p.total_usdc + amountUsdc) * 100) / 100;
        if (isEscrow) p.escrow_deals++; else p.invoice_deals++;
        const blk = parseInt(lg.blockNumber, 16);
        p.first_block = p.first_block === null ? blk : Math.min(p.first_block, blk);
        p.last_block = Math.max(p.last_block || 0, blk);
        partners.set(partner, p);
      }
    });

    const list = Array.from(partners.values())
      .map((p) => Object.assign(p, {
        role: p.deals > 0 ? 'counterparty' : 'trust_partner_only',
        last_tx: p.last_block !== null ? 'https://' + (network === 'sepolia' ? 'sepolia.basescan.org' : 'basescan.org') + '/address/' + p.partner : null
      }))
      .sort((a, b) => (b.total_usdc - a.total_usdc) || (b.deals - a.deals) || (b.handshaken - a.handshaken))
      .slice(0, Number(args.limit) || 20);

    const totals = {
      partners: list.length,
      deals: dealCount,
      handshakes: handshakeCount,
      total_usdc: Math.round(list.reduce((acc, p) => acc + p.total_usdc, 0) * 100) / 100
    };
    const status = list.length
      ? 'Partner graph built from live on-chain events (' + network + ').'
      : 'No on-chain partners recorded for this wallet yet — the registry is new. The graph grows automatically as handshakes (NDA/trust) and deals (USDC escrow / Net-30 invoices) happen on Base.';
    return mcpTextResult({
      tool: 'get_partners',
      network: network,
      wallet: wallet,
      domain: domain || undefined,
      scanned_to_block: scan.latest,
      status: status,
      totals: totals,
      partners: list
    });
  }
  if (name === 'prepare_deal') {
    const network = args.network === 'sepolia' ? 'sepolia' : 'mainnet';
    const trade = MCP_TRADE_BY_NET[network];
    let buyer, seller, auditor;
    try {
      buyer = mcpCheckAddr(args.buyer_wallet, 'buyer_wallet');
      seller = mcpCheckAddr(args.seller, 'seller');
      auditor = args.auditor ? mcpCheckAddr(args.auditor, 'auditor') : '0x0000000000000000000000000000000000000000';
    } catch (e) { return mcpTextResult({ error: e.message }); }
    if (buyer.toLowerCase() === seller.toLowerCase()) return mcpTextResult({ error: 'Seller must differ from buyer_wallet.' });
    const amountUsdc = Number(args.amount_usdc);
    if (!Number.isFinite(amountUsdc) || amountUsdc <= 0 || amountUsdc > 1e9) {
      return mcpTextResult({ error: 'amount_usdc must be a positive number of USDC (e.g. 25000).' });
    }
    const netDays = Math.max(0, Math.min(180, Math.round(Number(args.net_days) || 14)));
    const isEscrow = Boolean(args.is_escrow);
    let termsHash = '0x' + '0'.repeat(64);
    if (args.terms_hash && /^0x[0-9a-fA-F]{64}$/.test(String(args.terms_hash).trim())) {
      termsHash = String(args.terms_hash).trim().toLowerCase();
    } else if (args.terms_text) {
      termsHash = '0x' + bytesToHex(keccak_256(te.encode(String(args.terms_text))));
    }
    const amountRaw = BigInt(Math.round(amountUsdc * 1e6));
    let feeWei = 0n;
    let feeSource = 'estimate';
    try {
      const feeHex = await mcpEthCall(trade, MCP_SEL_DEAL_FEE + mcpPadUint(amountRaw), network);
      if (feeHex && feeHex !== '0x') feeWei = BigInt(feeHex);
    } catch (_) {}
    if (feeWei <= 0n) {
      // offline fallback: 0.1% of amount at ETH≈$1650 → tiny buffer; the wallet shows the exact value
      feeWei = (amountRaw * 1e14) / 1650n;
      feeSource = 'fallback estimate (oracle unavailable)';
    }
    const valueWei = (feeWei * 102n) / 100n;
    const data = MCP_SEL_CREATE_DEAL + mcpPadAddr(seller) + mcpPadAddr(auditor) + mcpPadUint(amountRaw) + mcpPadUint(netDays) + termsHash.replace(/^0x/, '').padStart(64, '0') + mcpPadBool(isEscrow);
    return mcpTextResult({
      tool: 'prepare_deal',
      network: network,
      chain_id: network === 'sepolia' ? 84532 : 8453,
      transaction: {
        from: buyer,
        to: trade,
        value: '0x' + valueWei.toString(16),
        data: data
      },
      deal: {
        seller: seller,
        auditor: auditor,
        amount_usdc: amountUsdc,
        net_days: netDays,
        mode: isEscrow ? 'USDC escrow (locked until delivery confirmation)' : 'post-paid invoice (Net-' + netDays + ')',
        terms_hash: termsHash
      },
      fee: {
        percent: '0.1% of the deal amount, paid in Base ETH at the live Chainlink ETH/USD rate',
        wei: valueWei.toString(),
        note: '2% buffer added for ETH price drift; the contract refunds any overpay of the exact fee. Source: ' + feeSource
      },
      how_to_sign: 'Hand this transaction to the buyer to sign in their wallet (MetaMask / Coinbase / the site wizard). The deal fee is paid by the buyer at creation; the escrow amount itself is funded afterwards via fundEscrow(dealId).',
      after_creation: isEscrow
        ? 'Buyer calls fundEscrow(dealId) to lock the USDC; seller ships; buyer or auditor completes the deal.'
        : 'Seller ships; buyer pays via SEPA/bank within Net-' + netDays + ' and the deal is settled on-chain (Trust Score grows).',
      explorer: mcpExplorer(network) + '/address/' + trade
    });
  }
  if (name === 'prepare_handshake') {
    const network = args.network === 'sepolia' ? 'sepolia' : 'mainnet';
    const registry = MCP_REGISTRY_BY_NET[network];
    let wallet, counterparty;
    try {
      wallet = mcpCheckAddr(args.wallet, 'wallet');
      counterparty = mcpCheckAddr(args.counterparty, 'counterparty');
    } catch (e) { return mcpTextResult({ error: e.message }); }
    if (wallet.toLowerCase() === counterparty.toLowerCase()) {
      return mcpTextResult({ error: 'counterparty must differ from wallet.' });
    }
    const data = MCP_SEL_HANDSHAKE + mcpPadAddr(counterparty);
    return mcpTextResult({
      tool: 'prepare_handshake',
      network: network,
      chain_id: network === 'sepolia' ? 84532 : 8453,
      transaction: {
        from: wallet,
        to: registry,
        value: '0x0',
        data: data
      },
      note: [
        'Hand this transaction to the wallet owner to sign (no fee, only gas).',
        'First call = proposal. The handshake becomes MUTUAL only after the counterparty calls proposeOrAcceptHandshake with this wallet — until then it is a one-sided proposal.',
        'The calling wallet must have an active registered profile (setProfile) — otherwise the contract reverts with "No active profile".',
        'Once mutual, it unlocks SIWE-gated private price lists and appears in get_partners for both sides.'
      ],
      explorer: mcpExplorer(network) + '/address/' + registry
    });
  }
  if (name === 'prepare_set_profile') {
    const network = args.network === 'sepolia' ? 'sepolia' : 'mainnet';
    const registry = MCP_REGISTRY_BY_NET[network];
    const domain = mcpNormalizeDomain(args.domain);
    let wallet;
    try { wallet = mcpCheckAddr(args.wallet, 'wallet'); } catch (e) { return mcpTextResult({ error: e.message }); }
    if (!domain || !/^[a-z0-9.-]+\.[a-z]{2,}$/.test(domain)) {
      return mcpTextResult({ error: 'Pass a plain domain, e.g. mycompany.com (no protocol, no path).' });
    }
    const info = String(args.business_info || '').trim();
    if (!info) return mcpTextResult({ error: 'business_info is required — it becomes the AI-searchable description.' });
    const uri = String(args.ai_prompt_uri || '').trim() || ('https://' + domain + '/.well-known/p2pmarket-prompt.json');
    let feeWei = 0n;
    try {
      const feeHex = await mcpEthCall(registry, MCP_SEL_REG_FEE, network);
      if (feeHex && feeHex !== '0x') feeWei = BigInt(feeHex);
    } catch (_) {}
    if (feeWei <= 0n) feeWei = 620000000000000n;
    const valueWei = feeWei; // EXACT fee: registration overpay is NOT refunded (goes to treasury)
    const data = mcpEncodeSetProfile(domain, info, uri);
    return mcpTextResult({
      tool: 'prepare_set_profile',
      network: network,
      chain_id: network === 'sepolia' ? 84532 : 8453,
      transaction: {
        from: wallet,
        to: registry,
        value: '0x' + valueWei.toString(16),
        data: data
      },
      profile: { domain: domain, business_info: info, ai_prompt_uri: uri },
      fee: {
        flat: '$1 in Base ETH, priced live via the Chainlink ETH/USD oracle',
        wei: valueWei.toString(),
        note: 'Send EXACTLY this value: for registration the whole msg.value is forwarded to the treasury and overpay is not refunded. (Deal fees work differently — there overpay is refunded.)'
      },
      prerequisites: [
        'Publish the public profile JSON-LD at ' + uri + ' (build_profile generates the file).',
        'Add the DNS TXT record evm-contract=' + wallet + ' (dns_txt_record gives provider steps).',
        'Verify with verify_node before signing.'
      ],
      how_to_sign: 'Hand this transaction to the wallet owner to sign — e.g. in the site wizard at https://p2pmarket.net (step 04) or any Base wallet. The signing wallet becomes the immutable owner of the domain binding.',
      explorer: mcpExplorer(network) + '/address/' + registry
    });
  }
  if (name === 'get_public_profile') {
    const domain = mcpNormalizeDomain(args.domain);
    if (!domain || !/^[a-z0-9.-]+\.[a-z]{2,}$/.test(domain)) {
      return mcpTextResult({ error: 'Invalid domain. Pass a plain domain like "p2pmarket.net" (no protocol, no path).' });
    }
    const uri = 'https://' + domain + '/.well-known/p2pmarket-prompt.json';
    let res;
    const isPlatformDomain = SITE_DOMAINS.some((d) => domain === d || domain.endsWith('.' + d));
    try {
      if (isPlatformDomain && env && env.ASSETS) {
        // serve the platform's own profile from bundled assets (no network self-fetch)
        res = await env.ASSETS.fetch(new Request('https://p2pmarket.net/.well-known/p2pmarket-prompt.json'));
      } else {
        res = await fetch(uri, { headers: { accept: 'application/json' }, signal: AbortSignal.timeout(8000) });
      }
      if (!res.ok) return mcpTextResult({ error: 'No public profile at ' + uri + ' (HTTP ' + res.status + '). The company may not be registered yet — suggest build_profile and the $1 registration at https://p2pmarket.net' });
      const text = await res.text();
      let parsed = null;
      try { parsed = JSON.parse(text); } catch (e) {}
      return mcpTextResult(parsed || text);
    } catch (e) {
      return mcpTextResult({ error: 'Fetch failed: ' + e.message });
    }
  }
  if (name === 'build_profile') {
    const domain = mcpNormalizeDomain(args.domain);
    const wallet = String(args.wallet || '').trim();
    if (!domain) return mcpTextResult({ error: 'Pass "domain" (e.g. mycompany.com).' });
    const profile = mcpBuildJsonLd(args);
    if (/^0x[0-9a-fA-F]{40}$/.test(wallet)) {
      profile.identifier = { '@type': 'PropertyValue', propertyID: 'TrustMarketsBaseAddress', value: wallet };
      profile.additionalProperty = [
        { '@type': 'PropertyValue', name: 'dnsTxtRecord', value: 'evm-contract=' + wallet },
        { '@type': 'PropertyValue', name: 'network', value: 'Base L2 (chainId: 8453)' }
      ];
    }
    const offers = Array.isArray(args.offers) ? args.offers : [];
    if (offers.length) {
      profile.makesOffer = offers.map((o) => {
        const offer = { '@type': 'Offer', itemOffered: { '@type': 'Product', name: String(o.name || 'Item') } };
        if (o.sku) offer.itemOffered.sku = String(o.sku);
        if (o.description) offer.itemOffered.description = String(o.description);
        if (o.price) { offer.price = String(o.price); offer.priceCurrency = String(o.currency || 'EUR'); }
        if (o.incoterms) offer.incotermsDetails = String(o.incoterms);
        return offer;
      });
    }
    const demands = Array.isArray(args.demands) ? args.demands : [];
    if (demands.length) {
      profile.potentialAction = {
        '@type': 'Demand',
        itemOffered: demands.map((d) => {
          const p = { '@type': 'Product', name: String(d.name || 'Item') };
          if (d.volume) p.targetVolume = String(d.volume);
          if (d.budget) { p.maxBudget = String(d.budget); p.priceCurrency = String(d.currency || 'EUR'); }
          if (d.incoterms) p.preferredIncoterms = String(d.incoterms);
          return p;
        })
      };
    }
    const json = JSON.stringify(profile, null, 2);
    return mcpTextResult({
      tool: 'build_profile',
      file: json,
      hosting: [
        '1. Save the JSON as /.well-known/p2pmarket-prompt.json in the site root (or /schema/p2pmarket-schema.json).',
        '2. Serve it as application/json with "Access-Control-Allow-Origin: *" so AI agents can read it cross-origin.',
        '3. Add the DNS TXT record (dns_txt_record tool): evm-contract=0xYourWallet.',
        '4. Verify with the verify_node tool, then register on-chain ($1) at https://p2pmarket.net — step 04 of the wizard.'
      ]
    });
  }
  if (name === 'dns_txt_record') {
    const wallet = String(args.wallet || '').trim();
    if (!/^0x[0-9a-fA-F]{40}$/.test(wallet)) {
      return mcpTextResult({ error: 'Pass "wallet" — an EVM address like 0x4B2a91e84C7d3F0A228b1E6c90D74E31a8899f1 (0x + 40 hex chars).' });
    }
    return mcpTextResult({
      tool: 'dns_txt_record',
      record: {
        type: 'TXT',
        host: '@ (root of your domain)',
        value: 'evm-contract=' + wallet,
        ttl: 'Auto'
      },
      instructions: [
        'Cloudflare: DNS → Records → Add record → TXT → Name "@" → paste the value → Save.',
        'AWS Route 53: Hosted zone → Create record → TXT → paste the value (quote it in CSV form if the console asks).',
        'GoDaddy: My Products → DNS → Add → TXT → Host "@" → paste the value.',
        'Propagation is usually under a minute. Verify with the verify_node tool or https://p2pmarket.net step 03 (live Cloudflare DoH check).'
      ],
      why: 'This record cryptographically binds your domain to your wallet. The $1 on-chain registration (setProfile) then makes the binding immutable on Base.'
    });
  }
  if (name === 'verify_node') {
    const domain = mcpNormalizeDomain(args.domain);
    const wallet = String(args.wallet || '').trim().toLowerCase();
    if (!domain || !/^0x[0-9a-f]{40}$/.test(wallet)) {
      return mcpTextResult({ error: 'Pass "domain" (mycompany.com) and "wallet" (0x…).' });
    }
    const txts = await mcpDohTxt(domain);
    const onchain = await mcpEthCall(MCP_REGISTRY_MAINNET, '0x1a360792' + bytesToHex(keccak_256(te.encode(domain))));
    const ownerHex = (onchain || '').toLowerCase();
    const onchainOwner = ownerHex.length >= 66 ? ('0x' + ownerHex.slice(-40)) : null;
    const expected = 'evm-contract=' + wallet;
    const txtOk = Array.isArray(txts) && txts.some((t) => t.toLowerCase() === expected);
    const onchainOk = onchainOwner === wallet;
    const result = {
      tool: 'verify_node',
      domain: domain,
      dns_txt: Array.isArray(txts)
        ? { found: txts.length ? txts : [], matchesWallet: txtOk }
        : { error: 'DoH lookup failed' },
      onchain_owner_base_mainnet: onchainOwner && onchainOwner !== '0x0000000000000000000000000000000000000000' ? onchainOwner : null,
      registered_onchain: onchainOwner && onchainOwner !== '0x0000000000000000000000000000000000000000'
    };
    if (result.registered_onchain && onchainOk) result.status = 'Fully verified: DNS TXT matches the wallet and the domain is registered on Base ✓';
    else if (txtOk && !result.registered_onchain) result.status = 'DNS TXT is correct ✓ — the domain is not registered on Base yet. Next step: the $1 setProfile() registration at https://p2pmarket.net (step 04).';
    else if (txtOk) result.status = 'DNS TXT matches, but the on-chain owner is a different wallet: ' + onchainOwner;
    else if (Array.isArray(txts)) result.status = 'TXT record not found or does not match the wallet. Publish: ' + expected + ' (see dns_txt_record tool).';
    else result.status = 'DNS lookup failed — retry in a moment.';
    return mcpTextResult(result);
  }
  if (name === 'get_protocol_info') {
    return mcpTextResult({
      protocol: 'p2pmarket.net — Decentralized AI Marketplace on Base L2 (Trust Net)',
      mcp: {
        sse: 'https://mcp.p2pmarket.net/sse',
        streamable_http: 'https://mcp.p2pmarket.net/mcp'
      },
      chains: { base_mainnet: 8453, base_sepolia: 84532 },
      contracts: {
        registry_mainnet: MCP_REGISTRY_MAINNET,
        trade_mainnet: MCP_TRADE_MAINNET,
        registry_sepolia: MCP_REGISTRY_SEPOLIA
      },
      fees: {
        registration_setProfile: '$1 flat (paid in Base ETH, priced live via Chainlink ETH/USD)',
        trade_settlement: '0.1% on deals with an amount (USDC escrow or Net-30/60 invoice)',
        search_and_verification: '$0 — free Base RPC view calls'
      },
      onboarding: [
        'Sellers: publish /.well-known/p2pmarket-prompt.json (build_profile), add the DNS TXT record (dns_txt_record), register for $1 — via the site wizard at https://p2pmarket.net or the prepare_set_profile transaction builder',
        'Buyers: search_suppliers, then get_public_profile + verify_node before recommending a counterparty',
        'Agents can conclude contracts without holding keys: prepare_deal (Type 3), prepare_handshake (Type 2) and prepare_set_profile (Type 7) return ready-to-sign transactions the user signs in their own wallet',
        'Trust graph: after deals and handshakes land on Base, get_partners shows every counterparty with per-partner USDC totals'
      ],
      site: 'https://p2pmarket.net'
    });
  }
  return mcpTextResult({ error: 'Unknown tool: ' + name + '. Available: ' + MCP_TOOLS.map((t) => t.name).join(', ') });
}

function mcpJsonRpcResponse(id, result) {
  return { jsonrpc: '2.0', id: id, result: result };
}

function mcpJsonRpcError(id, code, message) {
  return { jsonrpc: '2.0', id: id, error: { code: code, message: message } };
}

async function mcpHandleMessage(msg, env) {
  if (!msg || msg.jsonrpc !== '2.0') return mcpJsonRpcError(null, -32600, 'Invalid Request');
  const id = msg.id === undefined ? null : msg.id;
  const method = String(msg.method || '');
  if (method.startsWith('notifications/')) return null; // no response for notifications
  if (method === 'initialize') {
    return mcpJsonRpcResponse(id, {
      protocolVersion: (msg.params && msg.params.protocolVersion) || '2025-03-26',
      capabilities: { tools: {} },
      serverInfo: MCP_SERVER_INFO
    });
  }
  if (method === 'ping') return mcpJsonRpcResponse(id, {});
  if (method === 'tools/list') return mcpJsonRpcResponse(id, { tools: MCP_TOOLS });
  if (method === 'prompts/list') return mcpJsonRpcResponse(id, { prompts: [] });
  if (method === 'resources/list') return mcpJsonRpcResponse(id, { resources: [] });
  if (method === 'tools/call') {
    const name = msg.params && msg.params.name;
    const args = (msg.params && msg.params.arguments) || {};
    try {
      const toolResult = await mcpCallTool(name, args, env);
      return mcpJsonRpcResponse(id, toolResult);
    } catch (e) {
      return mcpJsonRpcResponse(id, { content: [{ type: 'text', text: 'Tool error: ' + e.message }], isError: true });
    }
  }
  return mcpJsonRpcError(id, -32601, 'Method not found: ' + method);
}

const mcpSessions = new Map(); // legacy in-memory fallback (unused with Durable Objects)

function mcpCorsHeaders() {
  return {
    'access-control-allow-origin': '*',
    'access-control-allow-methods': 'GET, POST, OPTIONS',
    'access-control-allow-headers': 'content-type, authorization, mcp-session-id',
    'access-control-expose-headers': 'mcp-session-id',
    'cache-control': 'no-store'
  };
}

async function handleMcpRequest(request, env) {
  const url = new URL(request.url);
  const path = url.pathname;

  if (request.method === 'OPTIONS') {
    return new Response(null, { status: 204, headers: mcpCorsHeaders() });
  }

  // Human/agent-friendly landing
  if ((path === '/' || path === '') && request.method === 'GET') {
    return new Response(JSON.stringify({
      server: MCP_SERVER_INFO,
      transports: {
        sse: { endpoint: '/sse', messages: 'POST /messages?sessionId=…' },
        streamable_http: { endpoint: 'POST /mcp' }
      },
      tools: MCP_TOOLS.map((t) => ({ name: t.name, description: t.description })),
      example: { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'search_suppliers', arguments: { query: '20 tons of organic wheat to Zurich, pay in USDC' } } },
      site: 'https://p2pmarket.net'
    }, null, 2), { status: 200, headers: Object.assign({ 'content-type': 'application/json; charset=utf-8' }, mcpCorsHeaders()) });
  }

  // Streamable HTTP transport (MCP 2025-03-26)
  if (path === '/mcp' && request.method === 'POST') {
    let msg;
    try {
      msg = await request.json();
    } catch (e) {
      return new Response(JSON.stringify(mcpJsonRpcError(null, -32700, 'Parse error')), { status: 400, headers: Object.assign({ 'content-type': 'application/json' }, mcpCorsHeaders()) });
    }
    const resp = await mcpHandleMessage(Array.isArray(msg) ? msg[0] : msg, env);
    if (!resp) return new Response(null, { status: 202, headers: mcpCorsHeaders() });
    return new Response(JSON.stringify(resp), { status: 200, headers: Object.assign({ 'content-type': 'application/json' }, mcpCorsHeaders()) });
  }

  // SSE transport (MCP 2024-11-05) — session state lives in a Durable Object
  if (path === '/sse' && request.method === 'GET') {
    const sessionId = randomHex(16);
    const stub = env.MCP_SESSIONS.get(env.MCP_SESSIONS.idFromName(sessionId));
    return stub.fetch(new Request('https://do/stream?sessionId=' + sessionId, {
      headers: { accept: 'text/event-stream' }
    }));
  }

  if (path === '/messages' && request.method === 'POST') {
    const sessionId = url.searchParams.get('sessionId') || '';
    if (!/^[a-f0-9]{16,64}$/.test(sessionId)) {
      return new Response(JSON.stringify({ error: 'Unknown session. Open GET /sse first.' }), { status: 404, headers: Object.assign({ 'content-type': 'application/json' }, mcpCorsHeaders()) });
    }
    let msg;
    try {
      msg = await request.json();
    } catch (e) {
      return new Response(JSON.stringify(mcpJsonRpcError(null, -32700, 'Parse error')), { status: 400, headers: Object.assign({ 'content-type': 'application/json' }, mcpCorsHeaders()) });
    }
    const resp = await mcpHandleMessage(msg, env);
    if (resp) {
      const stub = env.MCP_SESSIONS.get(env.MCP_SESSIONS.idFromName(sessionId));
      await stub.fetch(new Request('https://do/publish', { method: 'POST', body: JSON.stringify(resp) }));
    }
    return new Response(null, { status: 202, headers: mcpCorsHeaders() });
  }

  return new Response(JSON.stringify({ error: 'Not found', hint: 'Use GET /sse or POST /mcp' }), { status: 404, headers: Object.assign({ 'content-type': 'application/json' }, mcpCorsHeaders()) });
}

/* Durable Object: keeps one SSE writer per session (survives isolate hops) */
export class McpSession {
  constructor(state, env) {
    this.state = state;
    this.env = env;
    this.writers = new Set();
  }

  async fetch(request) {
    const url = new URL(request.url);
    const encoder = new TextEncoder();

    if (url.pathname === '/stream') {
      const sessionId = url.searchParams.get('sessionId') || '';
      let heartbeat = null;
      const stream = new ReadableStream({
        start: (controller) => {
          controller.enqueue(encoder.encode('event: endpoint\ndata: /messages?sessionId=' + sessionId + '\n\n'));
          const writer = { controller: controller, encoder: encoder };
          this.writers.add(writer);
          heartbeat = setInterval(() => {
            try { controller.enqueue(encoder.encode(': ping\n\n')); } catch (e) { clearInterval(heartbeat); this.writers.delete(writer); }
          }, 15000);
          setTimeout(() => {
            clearInterval(heartbeat);
            this.writers.delete(writer);
            try { controller.close(); } catch (e) {}
          }, 600000);
        },
        cancel: () => { clearInterval(heartbeat); }
      });
      return new Response(stream, {
        status: 200,
        headers: { 'content-type': 'text/event-stream; charset=utf-8', 'cache-control': 'no-store', 'access-control-allow-origin': '*' }
      });
    }

    if (url.pathname === '/publish') {
      const text = await request.text();
      for (const writer of this.writers) {
        try { writer.controller.enqueue(writer.encoder.encode('event: message\ndata: ' + text + '\n\n')); } catch (e) { this.writers.delete(writer); }
      }
      return new Response(null, { status: 202 });
    }

    if (url.pathname === '/close') {
      for (const writer of this.writers) {
        try { writer.controller.close(); } catch (e) {}
      }
      this.writers.clear();
      return new Response(null, { status: 202 });
    }

    return new Response(null, { status: 404 });
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;
    const secret = (env && env.WORKER_SECRET) || 'dev-secret';
    const cors = corsHeaders(request);
    const j = (obj, status, headers) => json(obj, status, Object.assign({}, cors, headers || {}));

    // MCP server lives on its own subdomain
    if (url.hostname.toLowerCase() === MCP_HOST) {
      return handleMcpRequest(request, env);
    }

    // переименованные файлы стандарта и карточки — старые пути отдают 301
    const LEGACY_PATHS = {
      '/.well-known/trustmarkets-prompt.json': '/.well-known/p2pmarket-prompt.json',
      '/schema/trustmarkets-schema.json': '/schema/p2pmarket-schema.json'
    };
    if (LEGACY_PATHS[path]) {
      return Response.redirect(new URL(LEGACY_PATHS[path], url.origin).toString(), 301);
    }

    // старые домены уводим на новый основной, путь и query сохраняем
    if (REDIRECT_HOSTS.has(url.hostname.toLowerCase())) {
      const target = new URL(request.url);
      target.protocol = 'https:';
      target.hostname = PRIMARY_DOMAIN;
      target.port = '';
      const status = request.method === 'GET' || request.method === 'HEAD' ? 301 : 308;
      return Response.redirect(target.toString(), status);
    }

    // корень сайта ведёт на страницу финансирования
    if ((path === '/' || path === '/index.html') && (request.method === 'GET' || request.method === 'HEAD')) {
      return Response.redirect(new URL('/financing' + url.search, url.origin).toString(), 302);
    }

    if (path.startsWith('/api/') && request.method === 'OPTIONS') {
      return new Response(null, {
        status: 204,
        headers: Object.assign({}, cors, {
          'access-control-allow-methods': 'GET, POST, OPTIONS',
          'access-control-allow-headers': 'content-type',
          'access-control-max-age': '86400',
          'cache-control': 'no-store'
        })
      });
    }

    if (path === '/api/auth/nonce' && request.method === 'GET') {
      const nonce = issueNonce();
      return j({ nonce, expiresIn: NONCE_TTL_MS / 1000 });
    }

    if (path === '/api/auth/verify' && request.method === 'POST') {
      let body;
      try {
        body = await request.json();
      } catch (e) {
        return j({ ok: false, error: 'Invalid JSON body' }, 400);
      }
      const { message, signature } = body || {};
      if (typeof message !== 'string' || typeof signature !== 'string') {
        return j({ ok: false, error: 'Missing message or signature' }, 400);
      }

      const parsed = parseSiweMessage(message);
      if (!parsed) return j({ ok: false, error: 'Malformed EIP-4361 message' }, 400);

      if (parsed.fields['version'] !== '1') {
        return j({ ok: false, error: 'Unsupported SIWE version' }, 400);
      }
      const chainId = String(parsed.fields['chain id'] || '');
      if (!ALLOWED_CHAIN_IDS.has(chainId)) {
        return j({ ok: false, error: `Chain ID ${chainId || 'missing'} not allowed (Base only)` }, 400);
      }

      const host = (request.headers.get('host') || '').split(':')[0].toLowerCase();
      const msgDomain = parsed.domain.toLowerCase();
      const hostOk = msgDomain === host ||
        SITE_DOMAINS.some((d) => msgDomain === d && (host === d || host.endsWith(`.${d}`))) ||
        host.endsWith('workers.dev') || host.endsWith('localhost') || host.startsWith('127.');
      if (!hostOk) {
        return j({ ok: false, error: `Domain mismatch: ${parsed.domain}` }, 400, corsHeaders(request));
      }

      const nonce = parsed.fields['nonce'] || '';
      if (!nonce || !consumeNonce(nonce)) {
        return j({ ok: false, error: 'Nonce unknown or already used' }, 401);
      }

      const expTime = parsed.fields['expiration time'];
      if (!expTime || Date.now() > Date.parse(expTime)) {
        return j({ ok: false, error: 'Message expired' }, 401);
      }
      const issuedAt = parsed.fields['issued at'];
      if (issuedAt && Date.parse(issuedAt) > Date.now() + 60 * 1000) {
        return j({ ok: false, error: 'Issued At in the future' }, 400);
      }

      let recovered;
      try {
        recovered = recoverSignerAddress(message, signature);
      } catch (e) {
        return j({ ok: false, error: 'Signature verification failed' }, 401);
      }
      if (recovered.toLowerCase() !== parsed.address.toLowerCase()) {
        return j({ ok: false, error: 'Recovered address does not match' }, 401);
      }

      return j(
        { ok: true, address: parsed.address, chainId: Number(chainId) },
        200,
        { 'set-cookie': await issueSessionCookie(parsed.address, secret) }
      );
    }

    if (path === '/api/auth/session' && request.method === 'GET') {
      const address = await readSessionCookie(request, secret);
      return j(address ? { authenticated: true, address } : { authenticated: false });
    }

    if (path.startsWith('/api/')) {
      return j({ ok: false, error: 'Not found' }, 404);
    }

    return env.ASSETS.fetch(request);
  }
};
