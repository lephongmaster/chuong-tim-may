'use strict';
/* Chuông Tìm Máy: bấm nút, máy kia (đã cài Bark) reo mức Critical Alert, to hết cỡ. */
(() => {
const SRV = 'https://api.day.app', GAP = window.__GAP || 32e3, MAX = 20, IDLE = window.__IDLE || 12e4, STORE = 'https://apps.apple.com/app/id1403753865', FIND = 'https://www.icloud.com/find';
const $ = s => document.querySelector(s), app = $('#app'), flood = $('#flood'), sheet = $('#sheet');
const esc = s => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const UA = navigator.userAgent, ios = /iPhone|iPad|iPod/.test(UA) || (/Macintosh/.test(UA) && navigator.maxTouchPoints > 1);
const alt = ios && /FxiOS|CriOS|EdgiOS|OPiOS|OPT\/|Brave|DuckDuckGo/.test(UA), inapp = ios && (/FBAN|FBAV|Zalo|Line\/|Instagram/i.test(UA) || !/Safari\//.test(UA)) && !alt;
const full = navigator.standalone === true || matchMedia('(display-mode: standalone)').matches;

/* ---- két: mã của máy kia luôn được mã hóa, chỉ mở bằng Face ID hoặc mã khóa 6 số ----
   Khóa dữ liệu ngẫu nhiên D mã hóa {mã, tên}. D được bọc hai lần:
   - bằng mã khóa: PBKDF2 600.000 vòng, rồi trộn với một khóa HMAC không lấy ra được, chỉ nằm trong máy này;
   - bằng Face ID: khóa do passkey sinh ra (WebAuthn PRF), nếu máy có hỗ trợ. */
const C = crypto.subtle, rnd = n => crypto.getRandomValues(new Uint8Array(n)), T8 = new TextEncoder();
const b64 = a => btoa(String.fromCharCode(...new Uint8Array(a))), un = t => Uint8Array.from(atob(t), c => c.charCodeAt(0));
const VK = 'ctm.ket', ITER = 6e5;
let V = null, M = null, D = null, seen = Date.now();   // V: két đang khóa, M: {k, n} khi đã mở, D: khóa dữ liệu khi đã mở
try { V = JSON.parse(localStorage.getItem(VK) || 'null'); if (V && !(V.v === 2 && V.d && V.p)) V = null; } catch {}
const keep = () => { localStorage.setItem(VK, JSON.stringify(V)); };
const idb = (mode, f) => new Promise((ok, no) => { const o = indexedDB.open('ctm', 1); o.onupgradeneeded = () => o.result.createObjectStore('k'); o.onerror = () => no(o.error); o.onsuccess = () => { const t = o.result.transaction('k', mode), r = f(t.objectStore('k')); t.oncomplete = () => { ok(r?.result); o.result.close(); }; t.onerror = t.onabort = () => no(t.error); }; });
const devKey = async make => { let k = await idb('readonly', s => s.get('may')); if (!k && make) { k = await C.generateKey({ name: 'HMAC', hash: 'SHA-256' }, false, ['sign']); await idb('readwrite', s => s.put(k, 'may')); } if (!k) throw new Error('mat-khoa-may'); return k; };
const aes = raw => C.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);
const seal = async (key, data) => { const iv = rnd(12); return b64(iv) + '.' + b64(await C.encrypt({ name: 'AES-GCM', iv }, key, data)); };
const unseal = async (key, t) => { const [iv, c] = t.split('.').map(un); return new Uint8Array(await C.decrypt({ name: 'AES-GCM', iv }, key, c)); };
const pinKey = async (pin, salt, make) => { const b = await C.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: ITER }, await C.importKey('raw', T8.encode(pin), 'PBKDF2', false, ['deriveBits']), 256); return aes(await C.sign('HMAC', await devKey(make), b)); };
const good = m => m && typeof m.k === 'string' && /^[\w-]{6,64}$/.test(m.k) ? { k: m.k, n: String(m.n || 'iPhone kia').slice(0, 30) } : null;
const putData = async () => { V.d = await seal(await aes(D), T8.encode(JSON.stringify(M))); keep(); };
const putPin = async pin => { const salt = rnd(16); V.p = { s: b64(salt), w: await seal(await pinKey(pin, salt, true), D) }; V.f = 0; V.u = 0; keep(); };
const create = async (m, pin) => { D = rnd(32); M = good(m); V = { v: 2, f: 0, u: 0 }; V.d = await seal(await aes(D), T8.encode(JSON.stringify(M))); await putPin(pin); navigator.storage?.persist?.(); };
const openWith = async d => { M = good(JSON.parse(new TextDecoder().decode(await unseal(await aes(d), V.d)))); if (!M) throw new Error('ket-hong'); D = d; V.f = 0; V.u = 0; keep(); seen = Date.now(); };
const WAIT = [0, 0, 0, 0, 0, 60, 60, 300, 300, 900], waitFor = f => (f < WAIT.length ? WAIT[f] : 3600) * 1e3;
/* sai 5 lần thì bắt đợi 1 phút, rồi tăng dần tới 1 giờ; không tự xóa, để lúc gấp vẫn còn đường vào */
const tryPin = async pin => {
  if (Date.now() < V.u) return false;
  V.f++; V.u = Date.now() + waitFor(V.f); keep();                              // ghi trước khi thử: tắt app giữa chừng không được thêm lượt
  let d; try { d = await unseal(await pinKey(pin, un(V.p.s)), V.p.w); } catch (e) { if (e.message === 'mat-khoa-may') throw e; return false; }
  await openWith(d); return true;
};
const canFace = async () => { try { return !!(window.PublicKeyCredential && await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable()); } catch { return false; } };
const prfKey = async r => aes(await C.digest('SHA-256', new Uint8Array([...T8.encode('ctm-face'), ...new Uint8Array(r)])));
const faceAsk = async (id, salt) => { const c = await navigator.credentials.get({ publicKey: { challenge: rnd(32), timeout: 60e3, userVerification: 'required', allowCredentials: [{ type: 'public-key', id, transports: ['internal'] }], extensions: { prf: { eval: { first: salt } } } } }); return c.getClientExtensionResults().prf?.results?.first; };
const faceOn = async () => {
  const salt = rnd(32), c = await navigator.credentials.create({ publicKey: { challenge: rnd(32), rp: { name: 'Chuông Tìm Máy' }, user: { id: rnd(16), name: 'Chuông Tìm Máy', displayName: 'Chuông Tìm Máy' }, pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }], timeout: 60e3, authenticatorSelection: { authenticatorAttachment: 'platform', residentKey: 'preferred', userVerification: 'required' }, extensions: { prf: { eval: { first: salt } } } } });
  const x = c.getClientExtensionResults().prf, r = x?.results?.first || (x?.enabled ? await faceAsk(c.rawId, salt) : null);
  if (!r) throw new Error('khong-prf');
  V.b = { i: b64(c.rawId), s: b64(salt), w: await seal(await prfKey(r), D) }; keep();
};
const faceOpen = async () => { const r = await faceAsk(un(V.b.i), un(V.b.s)); if (!r) throw new Error('khong-prf'); await openWith(await unseal(await prfKey(r), V.b.w)); };
const lockUp = () => { M = null; D = null; };
const wipe = async () => { lockUp(); V = null; localStorage.removeItem(VK); try { await idb('readwrite', s => s.clear()); } catch {} };
/* chỉ nhận mã của máy chủ Bark chính: mã QR lạ không lái được chuông đi nơi khác */
const parse = t => {
  t = String(t || '').trim();
  const u = /^https:\/\/api\.day\.app\/([\w-]{6,64})(?:[\/?#\s]|$)/.exec(t);
  if (u && u[1] !== 'push') return { k: u[1] };
  return /^[\w-]{20,64}$/.test(t) ? { k: t } : null;
};

/* ---- hình ---- */
const I = (d, x = '') => `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" ${x}>${d}</svg>`;
const ic = {
  gear: I('<path d="M4 7h9M17 7h3M4 17h3M11 17h9"/><circle cx="15" cy="7" r="2.2"/><circle cx="9" cy="17" r="2.2"/>'),
  share: I('<path d="M12 15V3.5M8 7l4-4 4 4M7 11H5.5v9.5h13V11H17"/>'),
  plus: I('<rect x="4" y="4" width="16" height="16" rx="4.5"/><path d="M12 8.5v7M8.5 12h7"/>'),
  qr: I('<path d="M4 8V5.5A1.5 1.5 0 0 1 5.5 4H8M16 4h2.5A1.5 1.5 0 0 1 20 5.5V8M20 16v2.5a1.5 1.5 0 0 1-1.5 1.5H16M8 20H5.5A1.5 1.5 0 0 1 4 18.5V16M4 12h16"/>'),
  off: I('<path d="M3 3l18 18M8.5 15.5a5 5 0 0 1 6.4-.5M5 12a10 10 0 0 1 4.6-2.7M12 8.8A10 10 0 0 1 19 12M2 8.6A15 15 0 0 1 6.8 5.700M10.5 4.900A15 15 0 0 1 22 8.6"/><path d="M12 19.5h.01" stroke-width="3"/>'),
  radar: I('<circle cx="12" cy="12" r="8.5"/><circle cx="12" cy="12" r="2.6" fill="currentColor"/><path d="M12 12L18 6"/>'),
  off2: I('<rect x="7" y="2.5" width="10" height="19" rx="2.8"/><path d="M12 8v4M12 15.5h.01" stroke-width="2.4"/>'),
  ear: I('<path d="M4 15v-3a8 8 0 0 1 16 0v3"/><rect x="3" y="14" width="5" height="7" rx="2"/><rect x="16" y="14" width="5" height="7" rx="2"/>'),
  watch: I('<rect x="6.5" y="6.5" width="11" height="11" rx="3.5"/><path d="M9 6.5L9.7 3h4.600l.7 3.5M9 17.5l.7 3.5h4.600l.7-3.5M12 10v2.200l1.5 1"/>'),
  map: I('<path d="M12 21.5c4.6-4.9 7-8.6 7-11.7a7 7 0 1 0-14 0c0 3.1 2.4 6.8 7 11.7z"/><circle cx="12" cy="9.8" r="2.4" fill="currentColor"/>'),
  help: I('<path d="M8.7 9.2a3.4 3.4 0 1 1 5 3c-1.1.6-1.7 1.2-1.7 2.5"/><path d="M12 18.8h.01" stroke-width="3"/>'),
  lock: I('<rect x="5" y="10.5" width="14" height="10" rx="3"/><path d="M8 10.5V8a4 4 0 0 1 8 0v2.5"/>'),
  face: I('<path d="M4 8V6a2 2 0 0 1 2-2h2M16 4h2a2 2 0 0 1 2 2v2M20 16v2a2 2 0 0 1-2 2h-2M8 20H6a2 2 0 0 1-2-2v-2M9 9.5v1M15 9.5v1M12 9.5v3h-1M9 15.5a4.5 4.5 0 0 0 6 0"/>'),
  del: I('<path d="M9 5h9a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H9l-6-7z"/><path d="M12 9.5l5 5M17 9.5l-5 5"/>'),
  phone: I('<rect x="7" y="2.5" width="10" height="19" rx="2.8"/><path d="M10.8 5h2.4"/>'),
};
const glyph = 'M150 92c-24 0-40 18-40 43v26c0 9-5 15-11 21-4 4-1 11 5 11h92c6 0 9-7 5-11-6-6-11-12-11-21v-26c0-25-16-43-40-43z';
const bellSvg = `<svg viewBox="86 70 128 156" aria-hidden="true" fill="currentColor"><g class="clap"><circle cx="150" cy="207" r="13.5"/></g><g class="glyph"><circle cx="150" cy="89" r="9"/><path d="${glyph}"/></g></svg>`;
/* Bạn điện thoại: một thân, hai tay xoay ở vai, bốn khuôn mặt (ngủ, la, cười, che mắt) đổi theo trạng thái */
const guy = `<svg class="guy" viewBox="-130 -262 260 282" aria-hidden="true"><ellipse class="gs" cy="5" rx="80" ry="11"/>
<g class="gj"><g class="gt"><path class="ink" d="M-32-10v15M32-10v15"/><g class="arm l"><path class="ink" d="M-62-104c-17 13-21 30-15 45"/></g><g class="arm r"><path class="ink" d="M62-104c17 13 21 30 15 45"/></g>
<rect class="bz" x="-68" y="-236" width="136" height="230" rx="36"/><rect class="sc" x="-57" y="-225" width="114" height="208" rx="27"/><rect class="bz" x="-18" y="-217" width="36" height="10" rx="5"/>
<g class="f fs"><path class="ln" d="M-36-136q11 10 22 0M14-136q11 10 22 0M-9-104q9 7 18 0"/><circle class="ck2" cx="-39" cy="-114" r="9"/><circle class="ck2" cx="39" cy="-114" r="9"/></g>
<g class="f fr"><circle class="bz" cx="-25" cy="-144" r="13"/><circle class="bz" cx="25" cy="-144" r="13"/><circle cx="-21" cy="-149" r="4.5" fill="#fff"/><circle cx="29" cy="-149" r="4.5" fill="#fff"/><g class="mo"><ellipse class="bz" cy="-94" rx="23" ry="27"/><path d="M-15-82q15-13 30 0-6 13-15 13t-15-13z" fill="#ff6a55"/></g></g>
<g class="f ft"><path class="ln" d="M-37-138q12-15 24 0M13-138q12-15 24 0"/><path class="bz" d="M-24-116h48q-3 30-24 30t-24-30z"/><path d="M-12-92q12-9 24 0-5 6-12 6t-12-6z" fill="#ff6a55"/><circle class="ck2" cx="-41" cy="-116" r="9"/><circle class="ck2" cx="41" cy="-116" r="9"/></g></g></g>
<g class="zz"><text x="66" y="-206" font-size="20">z</text><text x="82" y="-222" font-size="27">z</text><text x="102" y="-240" font-size="36">Z</text></g></svg>`;
const phone = (x, y, w, inner, r = 0) => { const h = w * 2.04; return `<g transform="translate(${x} ${y}) rotate(${r} ${w / 2} ${h / 2})"><rect width="${w}" height="${h}" rx="${w * .17}" fill="#063a25" stroke="var(--soft)" stroke-opacity=".45" stroke-width="1.5"/><rect x="${w * .045}" y="${w * .045}" width="${w * .91}" height="${h - w * .09}" rx="${w * .13}" fill="#fff"/><rect x="${w * .36}" y="${w * .09}" width="${w * .28}" height="${w * .075}" rx="${w * .04}" fill="#063a25"/>${inner}</g>`; };
const T = (x, y, s, t, f = '#063a25', w = 600, a = 'start') => `<text x="${x}" y="${y}" font-size="${s}" font-weight="${w}" fill="${f}" text-anchor="${a}" font-family="GS,system-ui,sans-serif">${t}</text>`;
const mini = (x, y, s) => `<g transform="translate(${x} ${y}) scale(${s / 100})"><rect width="100" height="100" rx="23" fill="#17b765"/><path d="M9 97.500a42 42 0 0 1 82 0Q86 100 77 100H23Q14 100 9 97.500z" fill="#067a3e"/><rect x="29" y="17" width="42" height="60" rx="11" fill="#063a25"/><rect x="32.5" y="20.5" width="35" height="53" rx="8" fill="#fff"/><circle cx="43" cy="40" r="4" fill="#063a25"/><circle cx="57" cy="40" r="4" fill="#063a25"/><ellipse cx="50" cy="56" rx="7" ry="8" fill="#063a25"/><path d="M22 27q-9 13 0 26M78 27q9 13 0 26" fill="none" stroke="#ffd21f" stroke-width="5.5" stroke-linecap="round"/></g>`;
const qrArt = (x, y, s) => { let o = '', n = 11, c = s / n, seed = 7; const f = (a, b) => o += `<rect x="${x + a * c}" y="${y + b * c}" width="${c * 3}" height="${c * 3}" rx="${c * .6}" fill="none" stroke="#063a25" stroke-width="${c * .8}"/><rect x="${x + (a + 1) * c}" y="${y + (b + 1) * c}" width="${c}" height="${c}" fill="#063a25"/>`; f(0, 0); f(8, 0); f(0, 8); for (let i = 0; i < n; i++) for (let j = 0; j < n; j++) { seed = (seed * 73 + 41) % 997; if ((i < 4 && j < 4) || (i > 6 && j < 4) || (i < 4 && j > 6)) continue; if (seed % 2) o += `<rect x="${x + i * c}" y="${y + j * c}" width="${c * 1.02}" height="${c * 1.02}" fill="#063a25"/>`; } return o; };
const artInstall = () => `<svg viewBox="0 0 340 300" role="img" aria-label="Chọn Thêm vào Màn hình chính trong bảng Chia sẻ">${phone(100, 10, 140, `
  <rect x="6.3" y="118" width="127.4" height="161" rx="18" fill="#e3f3e8"/><rect x="58" y="125" width="24" height="4" rx="2" fill="#c0dccb"/>
  <rect x="14" y="138" width="112" height="30" rx="9" fill="#fff"/>${T(23, 157, 10, 'Sao chép', '#55766a', 500)}
  <rect x="14" y="174" width="112" height="34" rx="9" fill="#ffd21f"/>${T(20, 194, 8.4, 'Thêm vào Màn hình chính', '#063a25', 700)}
  <rect x="14" y="214" width="112" height="30" rx="9" fill="#fff"/>${T(23, 233, 10, 'Thêm dấu trang', '#55766a', 500)}
  <rect x="20" y="40" width="100" height="9" rx="4.5" fill="#e3f3e8"/><rect x="20" y="58" width="72" height="9" rx="4.5" fill="#e3f3e8"/>`)}
  <g class="pl"><rect x="240" y="22" width="92" height="106" rx="24" fill="#063a25" opacity=".12"/>${mini(255, 32, 62)}${T(286, 114, 11.5, 'Chuông', 'currentColor', 700, 'middle')}</g>
  <g class="fing"><circle cx="229" cy="214" r="17" fill="#e2571b" opacity=".28"/><circle cx="229" cy="214" r="9.5" fill="#e2571b"/></g></svg>`;
const artScan = () => `<svg viewBox="0 0 340 300" role="img" aria-label="Máy này quét mã QR trong app Bark trên máy kia">${phone(22, 26, 124, `${T(62, 46, 11, 'Bark', '#063a25', 700, 'middle')}<rect x="17" y="60" width="90" height="90" rx="12" fill="#fff" stroke="#cfe6d7" stroke-width="2"/>${qrArt(27, 70, 70)}<rect x="17" y="164" width="90" height="8" rx="4" fill="#e3f3e8"/><rect x="29" y="180" width="66" height="8" rx="4" fill="#e3f3e8"/>`, -5)}
  ${phone(192, 26, 124, `<rect x="5.6" y="5.6" width="112.8" height="241.8" rx="16" fill="#063a25"/><rect x="19" y="72" width="86" height="86" rx="16" fill="#fff"/>${qrArt(30, 83, 64)}<rect x="17" y="70" width="90" height="90" rx="18" fill="none" stroke="#ffd21f" stroke-width="5"/><g class="beam"><rect x="24" y="80" width="76" height="4" rx="2" fill="#e2571b"/></g><rect x="29" y="196" width="66" height="8" rx="4" fill="#fff" opacity=".35"/>`, 5)}
  ${T(78, 294, 14, 'Máy kia', 'currentColor', 700, 'middle')}${T(262, 294, 14, 'Máy này', 'currentColor', 700, 'middle')}</svg>`;

/* ---- gửi lệnh reo ---- */
let blind = false;                                  // máy chủ không cho đọc câu trả lời: vẫn gửi, chỉ không xác nhận được
const post = async (p) => {
  const url = SRV + '/push', opt = { method: 'POST', body: new URLSearchParams({ device_key: M.k, ...p }), cache: 'no-store', credentials: 'omit' };
  const ac = new AbortController(), t = setTimeout(() => ac.abort(), 12e3); opt.signal = ac.signal;
  try {
    if (blind) { await fetch(url, { ...opt, mode: 'no-cors' }); return { ok: 1, blind: 1 }; }
    const r = await fetch(url, opt); let j = {}; try { j = await r.json(); } catch {}
    if (r.ok && (j.code === undefined || j.code === 200)) return { ok: 1 };
    const msg = String(j.message || '');
    return { ok: 0, dead: r.status === 400 || r.status === 404 || /device token|Unregistered|BadDeviceToken|device key/i.test(msg), msg };
  } catch (e) {
    if (navigator.onLine === false) return { ok: 0, off: 1 };
    if (e.name === 'AbortError') return { ok: 0, net: 1 };
    try { await fetch(SRV + '/ping', { mode: 'no-cors', cache: 'no-store' }); blind = true; return { ok: 1, blind: 1 }; } catch { return { ok: 0, net: 1 }; }
  } finally { clearTimeout(t); }
};
const ringOnce = id => post({ title: 'ĐANG TÌM CHIẾC iPHONE NÀY', body: 'Máy kia đang bấm chuông tìm máy này.', level: 'critical', volume: '10', sound: (['horn','alarm','electronic','fanfare','bell'].includes(localStorage.getItem('ctm.sound')) ? localStorage.getItem('ctm.sound') : 'horn'), call: '1', group: 'chuong-tim-may', isArchive: '0', id });

/* ---- màn chính ---- */
let R = null, lock = null, note = null, first = false;
const mmss = ms => { const s = Math.max(0, Math.floor(ms / 1e3)); return Math.floor(s / 60) + ':' + String(s % 60).padStart(2, '0'); };
const MAP = ios ? 'findmy://devices' : FIND;        // app Tìm của Apple; máy khác thì mở trang icloud.com/find
const home = () => {
  app.innerHTML = `<section class="v home idle"><div class="top"><div class="who"><small></small><h1 id="nm"></h1></div><button class="ic" id="gear" aria-label="Cài đặt">${ic.gear}</button></div>
  <div class="stage" aria-hidden="true"><div class="waves"><i></i><i></i><i></i><i></i></div><span class="sun"></span><span class="cloud a"></span><span class="cloud b"></span><span class="fly x">${bellSvg}</span><span class="fly y">${bellSvg}</span>${guy}</div>
  <div class="hill"><div id="panel"></div></div><div class="conf" aria-hidden="true"></div></section>`;
  idle(); $('#gear').onclick = () => busy ? null : need(settings);
};
const mode = m => { const v = $('.home'); v.classList.remove('idle', 'ring', 'done'); v.classList.add(m); };
const links = extra => `<div class="lk"><a class="txt" href="${MAP}" rel="noopener"${ios ? '' : ' target="_blank"'}>Xem bản đồ</a>${extra}</div>`;
const who = t => { $('.who small').textContent = t || (M ? 'Bấm để tìm' : 'Đang khóa'); $('#nm').textContent = M ? M.n : 'Chuông Tìm Máy'; };
const say = (b, s) => { const e = $('#say'), h = `<b>${b}</b>${s ? `<span>${s}</span>` : ''}`; if (e && e.dataset.h !== h) { e.dataset.h = h; e.innerHTML = h; } };
const idle = () => {
  mode('idle'); who();
  $('#panel').innerHTML = `<div class="btns"><div class="sb"><button id="help" aria-label="Bấm rồi mà không nghe thấy">${ic.help}</button><span>Trợ giúp</span></div><button class="bell" id="bell" aria-label="Bấm cho máy kia reo"><span class="halo"></span>${bellSvg}</button><div class="sb"><a id="map" href="${MAP}" rel="noopener"${ios ? '' : ' target="_blank"'} aria-label="Xem bản đồ trong app Tìm của Apple">${ic.map}</a><span>Bản đồ</span></div></div><div class="say" id="say" role="status" aria-live="polite"></div>`;
  $('#bell').onclick = () => R || busy ? null : need(start); $('#help').onclick = help;
  if (note) say(...note); else if (first) say('Thử một lần nhé', 'Gạt máy kia sang im lặng, khóa màn hình, rồi bấm chuông.'); else if (M) say('Bấm là reo', 'Reo to cả khi im lặng hay khóa máy. Máy kia chỉ cần có mạng.'); else say('Bấm là reo', V.b ? 'Nhìn vào máy để mở khóa, chuông reo ngay sau đó.' : 'Nhập mã khóa 6 số, chuông reo ngay sau đó.');
};
const wake = async on => { try { if (on) lock = await navigator.wakeLock?.request('screen'); else { await lock?.release(); lock = null; } } catch {} };
const spot = el => { const b = el.getBoundingClientRect(); flood.style.setProperty('--x', b.left + b.width / 2 + 'px'); flood.style.setProperty('--y', b.top + b.height / 2 + 'px'); };
const theme = c => document.querySelectorAll('meta[name=theme-color]').forEach((m, i) => { m.dataset.c ||= m.content; m.content = c || m.dataset.c; });

const start = () => {
  note = null; R = { t0: Date.now(), n: 0, ok: 0, next: 0, busy: false, st: null, last: 0 };
  spot($('.stage')); flood.className = 'on'; theme('#ffd21f'); mode('ring'); who('Đang tìm');
  $('#panel').innerHTML = `<div class="say" id="say" role="status" aria-live="polite"></div><button class="big w" id="ok">Tìm thấy rồi</button>${links('<button class="txt" id="later">Dừng, tìm sau</button>')}`; say('Đang gọi…', '');
  $('#ok').onclick = () => stop(true); $('#later').onclick = () => stop(false);
  wake(true); tick(); R.iv = setInterval(tick, 250);
};
const tick = async () => {
  const r = R; if (!r) return; const now = Date.now();
  if (r.st) paint(r, now);
  if (r.busy || now < r.next) return;
  if (r.n >= MAX) { note = ['Đã gọi hơn 10 phút', 'Bấm nút để gọi tiếp.']; return stop(false, true); }
  r.busy = true; const id = 'ctm-' + now.toString(36), a = await ringOnce(id); r.busy = false; if (R !== r) { if (a.ok && r.found) post({ id, delete: '1' }); return; }
  r.st = a;
  if (a.ok) { r.n++; r.ok++; r.last = Date.now(); r.ids = (r.ids || []).concat(id).slice(-3); r.next = r.last + GAP; }
  else if (a.dead) { stop(false, true); return dead(); }
  else r.next = Date.now() + 4000;
  paint(r, Date.now());
};
const paint = (r, now) => {
  const a = r.st;
  if (a.ok) say(`<i class="time">${mmss(now - r.t0)}</i>`, now - r.t0 < 45e3 ? 'Đã gọi, lắng nghe nhé. Giữ màn hình này mở để chuông reo liên tục.' : 'Chưa nghe gì? Có thể máy kia đang mất mạng. Có mạng lại là chuông tự reo.');
  else if (a.off) say('Máy này chưa có mạng', 'Bật Wi-Fi hoặc 4G, chuông tự gọi lại ngay.');
  else say('Chưa gửi được chuông', 'Đang tự thử lại. Cần gấp thì dùng app Tìm của Apple.');
};
const stop = (found, quiet) => {
  const r = R; if (!r) return; R = null; clearInterval(r.iv); wake(false); r.found = found;
  if (found) { (r.ids || []).forEach(id => post({ id, delete: '1' })); first = false; return done(Date.now() - r.t0, r.ok); }
  if (!quiet) note = r.ok ? ['Đã dừng', 'Chuông vừa gửi còn đợi: trong 24 giờ, máy kia có mạng lại là reo.'] : null;
  flood.classList.remove('on'); theme(); idle(); setTimeout(() => { if (!R && note) { note = null; if ($('.idle')) idle(); } }, 12e3);
};
const done = (ms, rang) => {
  flood.className = ''; void flood.offsetWidth; flood.className = 'ok'; requestAnimationFrame(() => flood.classList.add('on')); theme('#12b45f'); mode('done'); who('Máy về rồi');
  $('#panel').innerHTML = `<div class="say big1"><b>Tìm thấy rồi!</b><span>${rang ? `Tìm trong ${mmss(ms)}. Chuông trên máy kia tự tắt trong 30 giây.` : 'Mừng quá, máy về rồi.'}</span></div><button class="big a" id="back">Xong</button>`;
  const c = $('.conf'); c.innerHTML = '<i></i>'.repeat(36); [...c.children].forEach((e, i) => { const r = Math.random; e.style.setProperty('--x', r() * 100 + '%'); e.style.setProperty('--d', r() * 1.1 + 's'); e.style.setProperty('--t', 2.2 + r() * 1.6 + 's'); e.style.setProperty('--w', (r() * 2 - 1) * 60 + 'px'); e.style.setProperty('--r', 360 + r() * 720 + 'deg'); e.className = 'k' + i % 4; });
  $('#back').onclick = () => { flood.classList.remove('on'); theme(); idle(); };
};
/* rời app quá 2 phút thì khóa lại */
document.addEventListener('visibilitychange', () => {
  if (document.hidden) { seen = Date.now(); return; }
  if (R) { wake(true); tick(); } else if (M && V && Date.now() - seen > IDLE) { lockUp(); close(); if ($('.home')) { flood.classList.remove('on'); theme(); home(); } }
});

/* ---- mở khóa ---- */
let busy = false;
const need = async cb => {
  if (M) return cb();
  if (V.b && Date.now() >= V.u) { busy = true; try { await faceOpen(); busy = false; return cb(); } catch {} busy = false; }
  pad({ t: 'Mã khóa của app', s: 'Đủ 6 số là mở.', face: !!V.b, forgot: true, go: async pin => { try { return await tryPin(pin) ? null : wrong(); } catch { return 'Khóa trong máy này đã mất. Bấm Quên mã khóa để ghép lại.'; } }, ok: cb });
};
const wrong = () => { const w = V.u - Date.now(); return w > 0 ? { wait: V.u } : V.f >= 3 ? `Chưa đúng. Sai ${5 - V.f} lần nữa là phải đợi 1 phút.` : 'Chưa đúng, nhập lại nhé.'; };
const pad = o => {
  document.querySelector('.pad')?.remove();
  const e = document.createElement('div'); e.className = 'pad'; let p = '', lock = false, iv;
  e.innerHTML = `<div class="ph">${guy}<h2>${o.t}</h2><p class="pm" role="status" aria-live="polite">${o.s}</p><div class="pd" aria-hidden="true">${'<i></i>'.repeat(6)}</div></div>
  <div class="pk">${[1, 2, 3, 4, 5, 6, 7, 8, 9].map(n => `<button data-n="${n}">${n}</button>`).join('')}${o.face ? `<button data-f aria-label="Mở bằng Face ID">${ic.face}</button>` : '<span></span>'}<button data-n="0">0</button><button data-d aria-label="Xóa một số">${ic.del}</button></div>
  <div class="pf">${o.forgot ? '<button class="txt" data-q>Quên mã khóa?</button>' : ''}${o.back ? '<button class="txt" data-x>Quay lại</button>' : o.forgot ? '<button class="txt" data-x>Đóng</button>' : ''}</div>`;
  document.body.append(e);
  const msg = t => { e.querySelector('.pm').textContent = t; }, dots = () => e.querySelectorAll('.pd i').forEach((d, i) => d.classList.toggle('on', i < p.length));
  const end = () => { clearInterval(iv); removeEventListener('keydown', key); e.classList.add('off'); setTimeout(() => e.remove(), 260); };
  const hold = u => { lock = true; e.classList.add('hold'); const f = () => { const w = u - Date.now(); if (w <= 0) { clearInterval(iv); lock = false; e.classList.remove('hold'); return msg('Nhập lại được rồi.'); } msg(`Sai nhiều lần. Đợi ${mmss(w + 999)} rồi thử lại.`); }; f(); iv = setInterval(f, 500); };
  const add = async n => {
    if (lock || p.length > 5) return; p += n; dots(); if (p.length < 6) return;
    lock = true; e.classList.add('wait'); const r = await o.go(p); e.classList.remove('wait'); lock = false;
    if (!r) { end(); return o.ok(p); }
    p = ''; e.classList.remove('bad'); void e.offsetWidth; e.classList.add('bad'); dots(); if (r.wait) hold(r.wait); else msg(r);
  };
  const key = x => { if (/^\d$/.test(x.key)) add(x.key); else if (x.key === 'Backspace') { p = p.slice(0, -1); dots(); } else if (x.key === 'Escape' && (o.back || o.forgot)) { end(); o.back?.(); } };
  addEventListener('keydown', key);
  e.onclick = async x => {
    const b = x.target.closest('button'); if (!b) return; const d = b.dataset;
    if (d.n) add(d.n); else if ('d' in d) { if (!lock) { p = p.slice(0, -1); dots(); } }
    else if ('f' in d) { if (lock) return; try { await faceOpen(); end(); o.ok(); } catch { msg('Chưa mở được bằng Face ID, nhập mã nhé.'); } }
    else if ('q' in d) { end(); forgot(); } else if ('x' in d) { end(); o.back?.(); }
  };
  if (o.forgot && V.u > Date.now()) hold(V.u);
};
const weak = p => /^(\d)\1{5}$/.test(p) || '01234567890'.includes(p) || '09876543210'.includes(p) || /^(\d\d)\1\1$/.test(p) || /^(\d{3})\1$/.test(p) || /^(\d)\1(\d)\2(\d)\3$/.test(p);
const newPin = (done, back) => pad({ t: 'Đặt mã khóa 6 số', s: 'Có mã này mới bấm chuông được.', back, go: async p => weak(p) ? 'Mã này dễ đoán quá, chọn số khác nhé.' : null, ok: a => pad({ t: 'Nhập lại mã khóa', s: 'Nhập lại đúng 6 số vừa rồi.', back: () => newPin(done, back), go: async p => p === a ? null : 'Chưa khớp với lần đầu, nhập lại nhé.', ok: done }) });
const forgot = () => {
  open(`<h2>Quên mã khóa</h2><p class="hint">Không ai mở lại được mã cũ, kể cả người làm app. Cách vào lại: xóa dữ liệu trên máy này, rồi cầm máy kia quét lại mã. Máy kia đang lạc thì dùng app Tìm của Apple.</p>
  <a class="big a" href="${FIND}" target="_blank" rel="noopener">Mở trang Tìm của Apple</a><button class="big b" id="wp">Xóa và ghép lại từ đầu</button><button class="txt" id="x">Đóng</button>`);
  $('#x').onclick = close; $('#wp').onclick = async () => { await wipe(); close(); pair(); };
};
const offerFace = async next => {
  let ok = await canFace(); try { const c = await PublicKeyCredential.getClientCapabilities?.(); if (c && c['extension:prf'] === false) ok = false; } catch {}
  if (!ok) return next();
  app.innerHTML = `<section class="v set"><h1>Mở khóa bằng Face ID?</h1><div class="art fart">${ic.face}</div><p class="hint">Lúc gấp chỉ cần bấm nút chuông và nhìn vào máy, khỏi nhập số. Mã khóa 6 số vẫn dùng được khi cần.</p><p class="err" role="alert" hidden></p><div class="foot"><button class="big a" id="fy">${ic.face} Bật Face ID</button><button class="txt" id="fn">Để sau</button></div></section>`;
  $('#fn').onclick = next; $('#fy').onclick = async () => { try { await faceOn(); next(); } catch (e) { const m = $('.err'); m.hidden = false; m.textContent = e.message === 'khong-prf' ? 'Máy này chưa mở được bằng Face ID trong app web. Dùng mã khóa 6 số nhé.' : 'Chưa bật được. Bấm lại, hoặc để sau.'; if (e.message === 'khong-prf') $('#fy').hidden = true; } };
};

/* ---- bảng kéo lên ---- */
const open = html => {
  sheet.className = ''; sheet.hidden = false; sheet.innerHTML = `<div class="dim"></div><div class="box" role="dialog" aria-modal="true"><div class="grab"></div>${html}</div>`;
  sheet.querySelector('.dim').onclick = close; const b = sheet.querySelector('.box'); let y0 = null, dy = 0;
  b.ontouchstart = e => { y0 = b.scrollTop <= 0 ? e.touches[0].clientY : null; dy = 0; };
  b.ontouchmove = e => { if (y0 === null) return; dy = e.touches[0].clientY - y0; if (dy > 0) { b.style.animation = 'none'; b.style.transform = `translateY(${dy}px)`; } };
  b.ontouchend = () => { if (dy > 90) { close(); } else { b.style.transition = 'transform .25s'; b.style.transform = ''; } };
};
const close = () => { if (sheet.hidden) return; const b = sheet.querySelector('.box'); b.style.transform = ''; b.style.transition = ''; sheet.classList.add('off'); setTimeout(() => { sheet.hidden = true; sheet.innerHTML = ''; }, 290); };
document.addEventListener('keydown', e => { if (e.key === 'Escape') close(); });
const row = (i, b, p) => `<div class="row"><span class="g">${i}</span><div><b>${b}</b><p>${p}</p></div></div>`;
const help = () => {
  open(`<h2>Không nghe thấy chuông?</h2>
  ${row(ic.off, 'Máy kia mất mạng hoặc bật máy bay', 'Chuông đợi sẵn. Trong 24 giờ, máy có mạng lại là tự reo.')}
  ${row(ic.ear, 'Đang nối tai nghe hay loa Bluetooth', 'Tiếng có thể phát ra ở đó. Nghe thử gần tai nghe, loa, xe.')}
  ${row(ic.watch, 'Có đeo Apple Watch ghép với máy kia', 'Thông báo có thể chuyển sang đồng hồ thay vì reo trên máy.')}
  ${row(ic.radar, 'Vẫn chưa ra', 'App Tìm của Apple xem được vị trí và phát âm thanh, miễn phí.')}
  <a class="big a" href="${FIND}" target="_blank" rel="noopener">Mở trang Tìm của Apple</a><button class="big b" id="x">Đóng</button>`); $('#x').onclick = close;
};
const dead = () => {
  open(`<h2>Mã của ${esc(M.n)} không còn dùng được</h2><p class="hint">Có thể Bark trên máy kia đã bị gỡ hoặc đổi mã. Mở Bark trên máy đó rồi quét lại. Máy đang lạc thì dùng app Tìm của Apple.</p>
  <button class="big a" id="re">${ic.qr} Quét lại mã</button><a class="big b" href="${FIND}" target="_blank" rel="noopener">Mở trang Tìm của Apple</a>`); $('#re').onclick = () => { close(); pair(); };
};
const li = (id, i, t, x = '') => `<button class="li" id="${id}"><span class="g">${i}</span><b>${t}</b><em>${x}</em></button>`;
const settings = async () => {
  const f = await canFace();
  open(`<h2>Cài đặt</h2><label class="hint" for="nn">Tên máy kia</label><input type="text" id="nn" maxlength="30" autocomplete="off" value="${esc(M.n)}"><label class="hint" for="snd">Âm khi máy này bấm tìm</label><select id="snd" style="display:block;width:100%;padding:12px;border:1px solid #36644f;border-radius:14px;background:#103c2b;color:#fff;margin:8px 0 16px;font:inherit"><option value="horn">Còi (horn)</option><option value="alarm">Báo động (alarm)</option><option value="electronic">Điện tử (electronic)</option><option value="fanfare">Kèn (fanfare)</option><option value="bell">Chuông (bell)</option></select>
  <div class="ls">${li('re', ic.qr, 'Quét lại mã máy kia')}${li('pc', ic.lock, 'Đổi mã khóa')}${f ? li('fc', ic.face, 'Mở bằng Face ID', V.b ? 'Đang bật' : 'Đang tắt') : ''}${li('st', ic.off2, 'Mất hẳn một máy')}</div>
  ${ios ? `<a class="txt mid1" href="${STORE}" target="_blank" rel="noopener">Cài Bark cho máy này</a>` : ''}<button class="big a" id="sv">Xong</button>`);
  const snd = $('#snd'); snd.value = ['horn','alarm','electronic','fanfare','bell'].includes(localStorage.getItem('ctm.sound')) ? localStorage.getItem('ctm.sound') : 'horn'; snd.onchange = () => localStorage.setItem('ctm.sound', snd.value); const nameIt = async () => { const n = $('#nn').value.trim() || 'iPhone kia'; if (M && n !== M.n) { M.n = n; await putData(); who(); } };
  $('#sv').onclick = async () => { await nameIt(); close(); }; $('#sheet .dim').onclick = async () => { await nameIt(); close(); };
  $('#re').onclick = () => { close(); pair(); }; $('#pc').onclick = () => { close(); newPin(async p => { await putPin(p); toast('Đã đổi mã khóa'); }, () => {}); }; $('#st').onclick = stolen;
  if ($('#fc')) $('#fc').onclick = async () => { const e = $('#fc em'); if (V.b) { delete V.b; keep(); e.textContent = 'Đang tắt'; } else try { await faceOn(); e.textContent = 'Đang bật'; } catch { e.textContent = 'Chưa bật được'; } };
};
const stolen = () => {
  open(`<h2>Mất hẳn một máy</h2><p class="hint">Làm trên chiếc còn lại. Xong là máy bị mất không gọi được máy này nữa.</p><ol class="steps">
  <li><span>Mở app <b>Bark</b> trên máy này, vào <b>Server List</b>, chạm dòng <b>api.day.app</b>.</span></li>
  <li><span>Chọn <b>Reset or Restore Key</b>, để trống ô chữ rồi bấm nút xác nhận.</span></li>
  <li><span>Vào trang Tìm của Apple, chọn máy bị mất, báo mất để khóa máy đó lại.</span></li></ol>
  <a class="big a" href="${FIND}" target="_blank" rel="noopener">Mở trang Tìm của Apple</a><button class="txt" id="x">Đóng</button>`); $('#x').onclick = close;
};
const toast = t => { const e = document.createElement('div'); e.className = 'toast'; e.role = 'status'; e.textContent = t; document.body.append(e); setTimeout(() => e.remove(), 2600); };

/* ---- cài lần đầu ---- */
const dots = n => `<div class="dots" aria-hidden="true">${[0, 1, 2, 3].map(i => `<i class="${i === n ? 'on' : ''}"></i>`).join('')}</div>`;
const install = () => {
  if (inapp) app.innerHTML = `<section class="v set"><h1>Mở trang này bằng Safari</h1><div class="art">${artInstall()}</div><p class="hint">Trang đang mở bên trong một app khác nên chưa cài được. Bấm nút dưới, rồi dán vào thanh địa chỉ của Safari.</p><div class="foot"><button class="big a" id="cp">Chép địa chỉ</button></div></section>`;
  else if (ios) app.innerHTML = `<section class="v set">${dots(0)}<h1>Đưa nút chuông ra màn hình chính</h1><div class="art">${artInstall()}</div><ol class="steps">
    <li><span>Bấm nút <b>Chia sẻ</b> ${ic.share} ${alt ? 'trong thanh địa chỉ.' : 'của Safari. Không thấy thì bấm dấu ba chấm trước.'}</span></li>
    <li><span>Kéo xuống, chọn <b>Thêm vào Màn hình chính</b>. Chưa thấy thì bấm <b>Xem thêm</b>.</span></li>
    <li><span>Bấm <b>Thêm</b>, rồi mở icon <b>Chuông Tìm Máy</b> vừa hiện ra.</span></li></ol>
    <p class="hint">Ghép máy làm bên trong icon đó, trình duyệt không giữ mã.</p></section>`;
  else return pair();
  if ($('#cp')) $('#cp').onclick = async e => { try { await navigator.clipboard.writeText(location.href.split('#')[0]); e.target.textContent = 'Đã chép'; } catch { e.target.textContent = location.href.split('#')[0]; } };
};
const pair = err => {
  app.innerHTML = `<section class="v set">${dots(1)}<h1>Ghép với máy kia</h1><div class="art">${artScan()}</div><ol class="steps">
  <li><span>Trên máy kia, cài app <b>Bark</b> rồi mở lên. Hỏi quyền thì bấm <b>Cho phép</b> hết.</span></li>
  <li><span>Trong Bark, bấm mũi tên cạnh nút <b>Copy</b>, chọn <b>Show QR Code</b>.</span></li>
  <li><span>Trên máy này, bấm nút dưới và soi vào mã đó.</span></li></ol>
  <p class="err" role="alert" ${err ? '' : 'hidden'}>${err || ''}</p>
  <div class="foot"><button class="big a" id="sc">${ic.qr} Quét mã trên máy kia</button><button class="txt" id="ps">${V ? 'Quay lại' : 'Không quét được? Dán mã'}</button></div></section>`;
  $('#sc').onclick = scan; $('#ps').onclick = () => V ? home() : paste();
};
const paste = () => {
  open(`<h2>Dán mã của máy kia</h2><p class="hint">Trong Bark trên máy kia, bấm mũi tên cạnh Copy, chọn Copy Address and Key, chuyển sang máy này rồi dán vào đây. Mã này như chìa khóa: dán xong nhớ xóa tin nhắn đã gửi.</p><input type="text" id="kv" autocomplete="off" autocapitalize="off" spellcheck="false" placeholder="https://api.day.app/…" aria-label="Mã của máy kia"><p class="err" id="ke" role="alert" hidden>Chưa đúng mã Bark. Chép lại cả dòng bắt đầu bằng https nhé.</p><button class="big a" id="kk">Tiếp tục</button>`);
  $('#kk').onclick = () => { const p = parse($('#kv').value); if (!p) return $('#ke').hidden = false; close(); naming(p); };
};
let jsq = null;
const reader = () => jsq ||= new Promise((ok, no) => { const s = document.createElement('script'); s.src = 'jsqr.js'; s.onload = () => ok(window.jsQR); s.onerror = () => { jsq = null; no(new Error('jsqr')); }; document.head.append(s); });
const scan = async () => {
  const box = document.createElement('div'); box.className = 'scan'; box.innerHTML = `<video playsinline muted autoplay></video><div class="fr"></div><p class="cap">Đưa mã QR của Bark vào khung</p><div class="foot"><button class="big w" id="sx">Hủy</button></div>`;
  document.body.append(box); const vid = box.querySelector('video'); let on = true, st = null;
  const end = () => { on = false; st?.getTracks().forEach(t => t.stop()); box.remove(); }; box.querySelector('#sx').onclick = end;
  try {
    const [q] = await Promise.all([reader(), (async () => { st = await navigator.mediaDevices.getUserMedia({ video: { facingMode: 'environment', width: { ideal: 1280 } }, audio: false }); if (!on) return st.getTracks().forEach(t => t.stop()); vid.srcObject = st; await vid.play(); })()]);
    const c = document.createElement('canvas'), g = c.getContext('2d', { willReadFrequently: true });
    const look = () => {
      if (!on) return;
      if (vid.videoWidth) { const s = Math.min(vid.videoWidth, vid.videoHeight), k = Math.min(1, 640 / s); c.width = Math.round(vid.videoWidth * k); c.height = Math.round(vid.videoHeight * k); g.drawImage(vid, 0, 0, c.width, c.height); const r = q(g.getImageData(0, 0, c.width, c.height).data, c.width, c.height, { inversionAttempts: 'dontInvert' });
        if (r?.data) { const p = parse(r.data); if (p) { box.classList.add('hit'); on = false; return setTimeout(() => { end(); naming(p); }, 380); } box.querySelector('.cap').textContent = 'Đây chưa phải mã của Bark. Mở Bark, chọn Show QR Code.'; } }
      setTimeout(look, 130);
    }; look();
  } catch (e) { end(); pair(e.name === 'NotAllowedError' ? 'Chưa mở được camera. Bấm lại và chọn Cho phép, hoặc dán mã.' : 'Máy này chưa mở được camera. Bấm Dán mã để ghép nhé.'); }
};
const naming = p => {
  app.innerHTML = `<section class="v set">${dots(2)}<h1>Đặt tên cho máy kia</h1><p class="hint">Để nhìn là biết đang tìm máy nào.</p><input type="text" id="nn" maxlength="30" autocomplete="off" placeholder="iPhone của…" aria-label="Tên máy kia" value="${esc(M?.n || '')}">
  <div class="chips">${['iPhone của ba', 'iPhone của mẹ', 'iPhone của vợ', 'iPhone của con', 'iPhone thứ hai'].map(t => `<button>${t}</button>`).join('')}</div><div class="foot"><button class="big a" id="ok2">Xong, qua nút bấm chuông</button></div></section>`;
  document.querySelectorAll('.chips button').forEach(b => b.onclick = () => { $('#nn').value = b.textContent; });
  $('#ok2').onclick = async () => {
    const m = { k: p.k, n: $('#nn').value.trim() || 'iPhone kia' }; first = true;
    if (V && D) { M = good(m); await putData(); return home(); }                                   // ghép lại khi đang mở khóa: giữ mã khóa cũ
    newPin(async pin => { try { await create(m, pin); } catch { return pair('Trình duyệt này không cất được dữ liệu. Tắt chế độ riêng tư rồi thử lại.'); } offerFace(home); }, () => {});
  };
};

if (self !== top) { document.body.textContent = ''; return; }                                     // không chạy khi bị nhúng trong trang khác
V ? home() : full || !ios ? pair() : install();
if ('serviceWorker' in navigator && location.protocol === 'https:' || location.hostname === 'localhost') navigator.serviceWorker?.register('sw.js').catch(() => {});
})();
