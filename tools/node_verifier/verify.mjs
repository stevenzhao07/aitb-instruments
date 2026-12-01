#!/usr/bin/env node
/**
 * uibc-conformance 的第二实现（Node/JS，只读，不复制参考实现代码）
 *
 * 目的：不追求"和参考实现一样聪明"，只回答一个问题——
 *   在**能从归档字节自行推导**的那部分规则上，另一套代码能不能独立得出同样的
 *   accept / refuse 极性。得不出同样极性的地方，就是"规范没把规则说到可实现"的清单。
 *
 * 用法：
 *   node verify.mjs <case_dir>            # 单个案例
 *   node verify.mjs --suite <corpus_dir>  # 全量比对 expected.json
 */
import { createHash, createPublicKey, verify as edVerify } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const sha256buf = (b) => createHash('sha256').update(b).digest('hex');
const sha256file = (p) => sha256buf(fs.readFileSync(p));
const readJson = (p) => JSON.parse(fs.readFileSync(p, 'utf8'));

const isHex64 = (s) => typeof s === 'string' && /^[0-9a-f]{64}$/.test(s);
// 严格 base64：除字母表与补齐外，还要求"重编码等于原串"——长度合法但填充位
// 非零的串（如 aGVsbG9= 与 aGVsbG8= 解出同一串字节）在多数解码器里被静默接受，
// 只有重编码比对能抓到。加这一条之前，case 66 在 Node 侧被判成 INCONCLUSIVE。
const isB64Strict = (s) => typeof s === 'string' && s.length % 4 === 0
  && /^[A-Za-z0-9+/]+={0,2}$/.test(s)
  && Buffer.from(s, 'base64').toString('base64') === s;

const realDate = (s) => {
  if (typeof s !== 'string' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(s)) return false;
  const [y, m, d] = s.slice(0, 10).split('-').map(Number);
  const hh = +s.slice(11, 13), mm = +s.slice(14, 16), ss = +s.slice(17, 19);
  if (hh > 23 || mm > 59 || ss > 59) return false;
  const t = new Date(Date.UTC(y, m - 1, d));
  return t.getUTCFullYear() === y && t.getUTCMonth() === m - 1 && t.getUTCDate() === d;
};

const sortDeep = (o) => Array.isArray(o) ? o.map(sortDeep)
  : (o && typeof o === 'object') ? Object.fromEntries(Object.keys(o).sort().map((k) => [k, sortDeep(o[k])])) : o;
const canon = (o) => JSON.stringify(sortDeep(o));            // 既有：用于回执链标定
const jcs = (o) => JSON.stringify(sortDeep(o));              // RFC 8785：键排序 + 紧凑 + ECMAScript 数字
const sha256jcs = (o) => sha256buf(Buffer.from(jcs(o), 'utf8'));

// RFC6962 族：叶子=sha256(0x00||bytes)，节点=sha256(0x01||L||R)（由语料标定得出，归档未写明）
const leafOf = (buf) => sha256buf(Buffer.concat([Buffer.from([0]), buf]));
const nodeUp = (l, r) => sha256buf(Buffer.concat([Buffer.from([1]), Buffer.from(l, 'hex'), Buffer.from(r, 'hex')]));

function merkleRoot(leaves) {
  if (!leaves.length) return null;
  let level = [...leaves];
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2) {
      if (i + 1 === level.length) { next.push(level[i]); continue; }
      next.push(nodeUp(level[i], level[i + 1]));
    }
    level = next;
  }
  return level[0];
}

function findB64(o, out = [], kp = '$') {
  if (Array.isArray(o)) o.forEach((v, i) => findB64(v, out, `${kp}[${i}]`));
  else if (o && typeof o === 'object') {
    for (const [k, v] of Object.entries(o)) {
      if (k.endsWith('_b64') && typeof v === 'string') out.push({ kp: `${kp}.${k}`, val: v });
      findB64(v, out, `${kp}.${k}`);
    }
  }
  return out;
}

const WHITELIST = new Set([
  'identity.json', 'manifest.json', 'lifecycle.json', 'signatures/seal.json',
  'evidence/index.json', 'evidence/chain.json', 'evidence/merkle.json',
  'evidence/anchors.json', 'evidence/policies.json', 'evidence/checkpoint.json',
]);

function checkCase(dir) {
  const checks = [];
  const add = (id, ok, why) => checks.push({ id, result: ok ? 'PASS' : 'FAIL', why });

  const body = {}; let missing = false; const badF = [];
  for (const f of ['identity.json', 'manifest.json', 'lifecycle.json', 'evidence/index.json']) {
    try { body[f] = readJson(path.join(dir, f)); } catch { missing = true; badF.push(f); }
  }
  if (missing) { add('N0', false, `必需文件缺失或不是合法 JSON: ${badF.join(',')}`); return verdict(checks); }

  const identity = body['identity.json'], manifest = body['manifest.json'];
  const lifecycle = body['lifecycle.json'], index = body['evidence/index.json'];
  const entries = Array.isArray(index.entries) ? index.entries : [];

  let n1 = true; const w1 = [];
  for (const e of entries) {
    if (typeof e.path !== 'string' || e.path.includes('..') || e.path.startsWith('/')) { n1 = false; w1.push(`路径越界 ${e.path}`); continue; }
    const p = path.join(dir, 'evidence', e.path);
    if (!fs.existsSync(p)) { n1 = false; w1.push(`声明了不存在的文件 ${e.path}`); continue; }
    if (sha256file(p) !== e.content_hash) { n1 = false; w1.push(`哈希不符 ${e.path}`); }
  }
  const filesDir = path.join(dir, 'evidence', 'files');
  if (fs.existsSync(filesDir)) {
    const declared = new Set(entries.map((e) => path.basename(e.path || '')));
    for (const f of fs.readdirSync(filesDir)) {
      if (fs.statSync(path.join(filesDir, f)).isFile() && !declared.has(f)) { n1 = false; w1.push(`未声明文件 ${f}`); }
    }
  }
  if (manifest.evidence_count !== entries.length) { n1 = false; w1.push(`evidence_count=${manifest.evidence_count} 索引=${entries.length}`); }
  add('N1', n1, w1.join('; ') || 'ok');

  let n2 = true; const w2 = [];
  const ids = new Set(), names = new Set();
  for (const e of entries) {
    if (!realDate(e.created_at)) { n2 = false; w2.push(`时间非 Z 真实日期 ${e.created_at}`); }
    if (ids.has(e.evidence_id)) { n2 = false; w2.push(`重复 evidence_id ${e.evidence_id}`); }
    ids.add(e.evidence_id);
    const base = path.basename(e.path || '');
    if (names.has(base)) { n2 = false; w2.push(`重复声明 ${base}`); }
    names.add(base);
    if (typeof e.content_hash === 'string' && !/^[0-9a-f]{64}$/.test(e.content_hash)) { n2 = false; w2.push('哈希非小写64位'); }
  }
  add('N2', n2, w2.join('; ') || 'ok');

  const evAgents = new Set((lifecycle.events || []).map((x) => x.agent_id));
  const n3 = (evAgents.size <= 1) && identity.agent_id === manifest.agent_id
    && (evAgents.size === 0 || evAgents.has(identity.agent_id));
  add('N3', n3, n3 ? 'ok' : `identity=${identity.agent_id} manifest=${manifest.agent_id} events=${[...evAgents]}`);

  const evs = lifecycle.events || [];
  let n4 = evs.length > 0; const w4 = [];
  if (!n4) w4.push('空生命周期');
  else {
    if (evs[0].event_type !== 'REGISTER' || evs[0].previous_event !== null) { n4 = false; w4.push('首条不是无前驱 REGISTER'); }
    if (!realDate(evs[0].timestamp)) { n4 = false; w4.push(`首个事件时间不真实 ${evs[0].timestamp}`); }
    const seen = new Set();
    for (let i = 1; i < evs.length; i++) {
      if (evs[i].previous_event !== evs[i - 1].event_id) { n4 = false; w4.push(`第${i + 1}条前驱不接`); }
      if (seen.has(evs[i].event_id)) { n4 = false; w4.push('重复 event_id'); }
      seen.add(evs[i - 1].event_id);
      if (!realDate(evs[i].timestamp)) { n4 = false; w4.push(`事件时间不真实 ${evs[i].timestamp}`); }
      if (realDate(evs[i].timestamp) && realDate(evs[i - 1].timestamp) && evs[i].timestamp < evs[i - 1].timestamp) { n4 = false; w4.push('时间倒流'); }
    }
  }
  add('N4', n4, w4.join('; ') || 'ok');

  let n5 = true; const w5 = [];
  const sealPath = path.join(dir, 'signatures', 'seal.json');
  if (fs.existsSync(sealPath)) {
    let seal = {};
    try { seal = readJson(sealPath); } catch { n5 = false; w5.push('封签文件不是合法 JSON'); }
    if (seal.signature && !isB64Strict(seal.signature)) { n5 = false; w5.push('封签 base64 不合法'); }
  }
  for (const f of ['identity.json', 'manifest.json', 'lifecycle.json', 'evidence/index.json']) {
    try {
      const j = readJson(path.join(dir, f));
      for (const { kp, val } of findB64(j)) if (!isB64Strict(val)) { n5 = false; w5.push(`${f} ${kp} base64 不合法`); }
    } catch { /* N0 已处理 */ }
  }
  add('N5', n5, w5.join('; ') || 'ok');

  let n6 = true; const w6 = [];
  const mkPath = path.join(dir, 'evidence', 'merkle.json');
  if (fs.existsSync(mkPath)) {
    let mk = null;
    try { mk = readJson(mkPath); } catch { n6 = false; w6.push('merkle 不是合法 JSON'); }
    if (mk) {
      const leaves = entries.map((e) => leafOf(fs.readFileSync(path.join(dir, 'evidence', e.path))));
      if (merkleRoot(leaves) !== mk.root) { n6 = false; w6.push('根重算不符'); }
      if (mk.size !== leaves.length) { n6 = false; w6.push(`size=${mk.size} 叶子=${leaves.length}`); }
      for (const pr of (mk.proofs || [])) {
        const i = pr.index;
        if (!Number.isInteger(i) || i < 0 || i >= leaves.length) { n6 = false; w6.push(`proof 索引越界 ${i}`); continue; }
        let h = leaves[i], idx = i, width = leaves.length;
        for (const sib of pr.proof) {
          h = (idx % 2 === 0 && idx + 1 < width) ? nodeUp(h, sib) : nodeUp(sib, h);
          idx = Math.floor(idx / 2); width = Math.ceil(width / 2);
        }
        if (h !== mk.root) { n6 = false; w6.push(`proof 推不出根 index=${i}`); }
      }
      const anPath = path.join(dir, 'evidence', '__never__'); // 移到 N6 之外单独判
      if (false) {
        let an = null;
        try { an = readJson(anPath); } catch { n6 = false; w6.push('锚定不是合法 JSON'); }
        for (const a of (an?.anchors || [])) {
          if (!isHex64(a.leaf_hash)) { n6 = false; w6.push('leaf_hash 非摘要'); }
          if (a.root !== mk.root) { n6 = false; w6.push('锚定 root 与树不符'); }
          if (!realDate(a.anchored_at)) { n6 = false; w6.push(`锚定时间不真实 ${a.anchored_at}`); }
          if (!leaves.includes(a.leaf_hash)) { n6 = false; w6.push('锚定 leaf 不在树中'); }
        }
      }
    }
  }
  add('N6', n6, w6.join('; ') || 'ok');

  let n7 = true; const w7 = [];
  const chPath = path.join(dir, 'evidence', 'chain.json');
  if (fs.existsSync(chPath)) {
    let ch = null;
    try { ch = readJson(chPath); } catch { n7 = false; w7.push('链文件不是合法 JSON'); }
    const rs = ch?.receipts || [];
    if (rs.length && rs[0].previous_receipt_hash !== '0'.repeat(64)) { n7 = false; w7.push('首发前驱不是全零'); }
    for (let i = 1; i < rs.length; i++) {
      const want = sha256buf(Buffer.from(canon(rs[i - 1].envelope), 'utf8'));
      if (rs[i].previous_receipt_hash !== want) { n7 = false; w7.push(`第${i + 1}条回执前驱不符`); }
    }
  }
  add('N7', n7, w7.join('; ') || 'ok');

  let n8 = true; const w8 = [];
  const walk = (d, rel = '') => {
    for (const f of fs.readdirSync(d)) {
      const abs = path.join(d, f); const r = rel ? `${rel}/${f}` : f;
      if (fs.statSync(abs).isDirectory()) { walk(abs, r); continue; }
      if (f.startsWith('.')) continue;
      if (WHITELIST.has(r) || r.startsWith('evidence/files/') || r.startsWith('evidence/policies/')) continue;
      n8 = false; w8.push(`未声明文件 ${r}`);
    }
  };
  try { walk(dir); } catch { /* ignore */ }
  add('N8', n8, w8.join('; ') || 'ok');

  let n9 = true; const w9 = [];
  const poPath = path.join(dir, 'evidence', 'policies.json');
  if (fs.existsSync(poPath)) {
    let po = null;
    try { po = readJson(poPath); } catch { n9 = false; w9.push('策略文件不是合法 JSON'); }
    for (const it of (po?.policies || [])) {
      if (typeof it.digest !== 'string' || !/^sha256:[0-9a-f]{64}$/.test(it.digest)) { n9 = false; w9.push(`摘要格式不合法 ${it.digest}`); continue; }
      const p = path.join(dir, it.path);
      if (!fs.existsSync(p)) { n9 = false; w9.push(`摘要指向不存在的文件 ${it.path}`); continue; }
      if ('sha256:' + sha256file(p) !== it.digest) { n9 = false; w9.push(`策略件被改过 ${it.path}`); }
    }
  }
  add('N9', n9, w9.join('; ') || 'ok');

  let n11 = true; const w11 = [];
  const anPath2 = path.join(dir, 'evidence', 'anchors.json');
  if (fs.existsSync(anPath2)) {
    let an = null;
    try { an = readJson(anPath2); } catch { n11 = false; w11.push('锚定不是合法 JSON'); }
    const leaves = entries.map((e) => leafOf(fs.readFileSync(path.join(dir, 'evidence', e.path))));
    const root = merkleRoot(leaves);
    for (const a of (an?.anchors || [])) {
      if (!isHex64(a.leaf_hash)) { n11 = false; w11.push('leaf_hash 非摘要'); }
      if (!realDate(a.anchored_at)) { n11 = false; w11.push(`锚定时间不真实 ${a.anchored_at}`); }
      if (root && a.root !== root) { n11 = false; w11.push('锚定 root 与重算不符'); }
      if (leaves.length && isHex64(a.leaf_hash) && !leaves.includes(a.leaf_hash)) { n11 = false; w11.push('锚定 leaf 不在树中'); }
      for (const sib of (a.proof || [])) if (!isHex64(sib)) { n11 = false; w11.push('锚定证明元素非摘要'); }
      if (Number.isInteger(a.index) && leaves.length && Array.isArray(a.proof)) {
        let h = a.leaf_hash, idx = a.index, width = a.size || leaves.length;
        for (const sib of a.proof) {
          h = (idx % 2 === 0 && idx + 1 < width) ? nodeUp(h, sib) : nodeUp(sib, h);
          idx = Math.floor(idx / 2); width = Math.ceil(width / 2);
        }
        if (root && h !== root) { n11 = false; w11.push('锚定证明推不出根'); }
      }
    }
  }
  add('N11', n11, w11.join('; ') || 'ok');

  let n12 = true; const w12 = [];
  for (const f of ['identity.json', 'manifest.json', 'lifecycle.json', 'evidence/index.json', 'signatures/seal.json']) {
    const fp = path.join(dir, f);
    if (!fs.existsSync(fp)) continue;
    const txt = fs.readFileSync(fp, 'utf8');
    for (const m of txt.matchAll(/\{[^{}]*\}/g)) {
      const keys = [...m[0].matchAll(/"((?:[^"\\]|\\.)*)"\s*:/g)].map((x) => x[1]);
      const dup = keys.filter((k, i) => keys.indexOf(k) !== i);
      if (dup.length) { n12 = false; w12.push(`${f} 重复成员名 ${[...new Set(dup)].join(',')}`); }
    }
  }
  add('N12', n12, w12.join('; ') || 'ok');

  let n14 = true; const w14 = [];
  const walkDigest = (o, kp = 'manifest') => {
    if (Array.isArray(o)) return o.forEach((v, i) => walkDigest(v, `${kp}[${i}]`));
    if (o && typeof o === 'object') return Object.entries(o).forEach(([k, v]) => {
      if (typeof v === 'string' && /digest/i.test(k) && v && !isHex64(v.replace(/^sha256:/, ''))) { n14 = false; w14.push(`${kp}.${k} 不是摘要`); }
      walkDigest(v, `${kp}.${k}`);
    });
  };
  walkDigest(manifest);
  add('N14', n14, w14.join('; ') || 'ok');

  // N15 证据根（v0.1：sha256(JCS(sorted(content_hashes)))；root_algorithm=merkle-aer1* 时走 Merkle）
  let n15 = true; const w15 = [];
  if (typeof manifest.evidence_root === 'string') {
    const hashes = entries.map((e) => e.content_hash).filter((x) => typeof x === 'string');
    const alg = String(manifest.root_algorithm || '').trim().toLowerCase();
    const computed = alg.startsWith('merkle-aer1')
      ? merkleRoot([...hashes].sort().map((h) => leafOf(Buffer.from(h, 'hex'))))
      : sha256jcs([...hashes].sort());
    if (computed !== manifest.evidence_root) { n15 = false; w15.push(`证据根重算不符 ${computed} != ${manifest.evidence_root}`); }
  }
  add('N15', n15, w15.join('; ') || 'ok');

  // N16 索引元数据摘要（S7）：sha256: + sha256(JCS(按 path 排序的 path/type/note/action_digest))
  let n16 = true; const w16 = [];
  if (typeof manifest.evidence_index_digest === 'string') {
    const meta = entries.map((e) => ({ path: String(e.path ?? ''), type: e.type ?? null, note: e.note ?? null, action_digest: e.action_digest ?? null }))
      .sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
    const computed = 'sha256:' + sha256jcs(meta);
    if (computed !== manifest.evidence_index_digest) { n16 = false; w16.push('索引元数据被改过'); }
  }
  add('N16', n16, w16.join('; ') || 'ok');

  // N17 闭包（S10）：manifest.closure 必须六项齐全，每项为 64 位小写十六进制摘要
  let n17 = true; const w17 = [];
  if (manifest.closure !== undefined) {
    const need = ['model_weights', 'tokenizer', 'chat_template', 'engine_build', 'decoding', 'numeric_env'];
    const cl = manifest.closure && typeof manifest.closure === 'object' ? manifest.closure : {};
    const miss = need.filter((k) => !(k in cl));
    if (miss.length) { n17 = false; w17.push(`闭包缺项 ${miss.join(',')}`); }
    for (const k of need) if (k in cl && !/^[0-9a-f]{64}$/.test(String(cl[k]))) { n17 = false; w17.push(`闭包 ${k} 不是摘要`); }
  }
  add('N17', n17, w17.join('; ') || 'ok');

  // N18 检查点头（S8）：sha256: + sha256(JCS({lifecycle_head, evidence_root, evidence_index_digest, evidence_count}))
  let n18 = true; const w18 = [];
  if (typeof manifest.checkpoint_head === 'string') {
    const evs2 = lifecycle.events || [];
    const lastEv = evs2.length ? evs2[evs2.length - 1] : null;
    const lh = 'sha256:' + sha256jcs({ count: evs2.length,
      last_sequence_number: lastEv ? (lastEv.sequence_number ?? null) : null,
      last_event_digest: lastEv ? sha256jcs(lastEv) : null });
    const hashes = entries.map((e) => e.content_hash).filter((x) => typeof x === 'string');
    const alg = String(manifest.root_algorithm || '').trim().toLowerCase();
    const root = alg.startsWith('merkle-aer1')
      ? merkleRoot([...hashes].sort().map((h) => leafOf(Buffer.from(h, 'hex'))))
      : sha256jcs([...hashes].sort());
    const meta = entries.map((e) => ({ path: String(e.path ?? ''), type: e.type ?? null, note: e.note ?? null, action_digest: e.action_digest ?? null }))
      .sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
    const imd = 'sha256:' + sha256jcs(meta);
    const ck = 'sha256:' + sha256jcs({ lifecycle_head: lh, evidence_root: root, evidence_index_digest: imd, evidence_count: entries.length });
    if (ck !== manifest.checkpoint_head) { n18 = false; w18.push('检查点头与重算不符（日志被截断/状态失步）'); }
  }
  add('N18', n18, w18.join('; ') || 'ok');

  // N19 Ed25519 封签：消息 = JCS({identity, manifest, lifecycle})，公钥取自 seal.public_key
  let n19 = true; const w19 = [];
  if (fs.existsSync(sealPath)) {
    let seal = {};
    try { seal = readJson(sealPath); } catch { n19 = false; w19.push('封签不是合法 JSON'); }
    if (String(seal.algorithm || '') === 'Ed25519' && typeof seal.public_key === 'string') {
      try {
        const raw = Buffer.from(seal.public_key, 'base64');
        const key = createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: raw.toString('base64url') }, format: 'jwk' });
        const msg = Buffer.from(jcs({ identity, lifecycle, manifest }), 'utf8');
        const sig = Buffer.from(String(seal.signature || ''), 'base64');
        if (!edVerify(null, msg, key, sig)) { n19 = false; w19.push('Ed25519 签名验不过'); }
      } catch (e) { n19 = false; w19.push(`Ed25519 验证异常 ${String(e).slice(0, 60)}`); }
    }
  }
  add('N19', n19, w19.join('; ') || 'ok');

  const n10 = realDate(identity.created_at) && realDate(manifest.created_at);
  add('N10', n10, n10 ? 'ok' : `identity.created_at=${identity.created_at} manifest.created_at=${manifest.created_at}`);

  return verdict(checks);
}

function verdict(checks) {
  const bad = checks.filter((c) => c.result === 'FAIL');
  return { result: bad.length ? 'FAIL' : 'INCONCLUSIVE', checks };
}

function main() {
  const a = process.argv.slice(2);
  if (a[0] === '--suite') {
    const corpus = a[1];
    const expected = readJson(path.join(corpus, 'expected.json')).cases;
    const rows = [];
    for (const c of expected) {
      const v = checkCase(path.join(corpus, c.path));
      const want = c.expect === 'accept' ? 'INCONCLUSIVE' : 'FAIL';
      rows.push({ id: c.id, attack: c.attack, want, got: v.result, agree: v.result === want,
        why: v.checks.filter((x) => x.result === 'FAIL').map((x) => `${x.id}:${x.why}`).join(' | ') });
    }
    const agree = rows.filter((r) => r.agree).length;
    const miss = rows.filter((r) => !r.agree && r.want === 'FAIL');
    const falseReject = rows.filter((r) => !r.agree && r.want === 'INCONCLUSIVE');
    console.log(`# 极性一致 ${agree}/${rows.length}｜该拒没拒 ${miss.length}｜误拒正确包 ${falseReject.length}`);
    for (const r of miss) console.log(`- 漏判 ${r.id} ${r.attack} (${r.why || '检查族覆盖不到'})`);
    for (const r of falseReject) console.log(`- 误拒 ${r.id} ${r.attack} (${r.why})`);
    fs.writeFileSync(path.join(corpus, 'node-second-implementation.json'),
      JSON.stringify({ agree, total: rows.length, rows }, null, 1));
    process.exit(agree === rows.length ? 0 : 1);
  }
  console.log(JSON.stringify(checkCase(a[0]), null, 1));
}

main();
