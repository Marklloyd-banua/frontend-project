
const buf2hex = buf => [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');
const ab2b64 = ab => btoa(String.fromCharCode(...new Uint8Array(ab)));
const b642ab = b64 => Uint8Array.from(atob(b64), c => c.charCodeAt(0));
const hexToUint8 = hex => {
  if (hex.length % 2) hex = '0' + hex;
  const arr = new Uint8Array(hex.length / 2);
  for (let i = 0; i < hex.length; i += 2) arr[i / 2] = parseInt(hex.substr(i, 2), 16);
  return arr;
};

async function sha256Hex(msg) {
  let data;
  if (typeof msg === 'string') data = new TextEncoder().encode(msg);
  else data = new TextEncoder().encode(JSON.stringify(msg));
  const hash = await crypto.subtle.digest('SHA-256', data);
  return buf2hex(hash);
}


const KEY_STORAGE = 'mini_keys';

async function generateKeyPair() {
  const kp = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const pub = await crypto.subtle.exportKey('raw', kp.publicKey);
  const priv = await crypto.subtle.exportKey('pkcs8', kp.privateKey);
  const kv = { private: ab2b64(priv), public: ab2b64(pub) };
  localStorage.setItem(KEY_STORAGE, JSON.stringify(kv));
  return kv;
}

async function getStoredKeys() {
  const raw = localStorage.getItem(KEY_STORAGE);
  if (!raw) return null;
  try {
    const obj = JSON.parse(raw);
    if (obj.private && obj.public) return obj;
  } catch (e) { return null; }
}

async function loadKeyPairFromStorage() {
  const s = await getStoredKeys();
  if (!s) return null;
  const pubAb = b642ab(s.public).buffer;
  const privAb = b642ab(s.private).buffer;
  const pubKey = await crypto.subtle.importKey('raw', pubAb, { name: 'ECDSA', namedCurve: 'P-256' }, true, ['verify']);
  const privKey = await crypto.subtle.importKey('pkcs8', privAb, { name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign']);
  return { publicKey: pubKey, privateKey: privKey, publicB64: s.public, privateB64: s.private };
}

async function publicKeyToAddress(publicB64) {
  const pubAb = b642ab(publicB64).buffer;
  const hash = await crypto.subtle.digest('SHA-256', pubAb);
  return buf2hex(hash).slice(0, 40);
}


class Transaction {
  constructor(from, to, amount, fee = 0, signature = null) {
    this.from = from;
    this.to = to;
    this.amount = Number(amount);
    this.fee = Number(fee);
    this.signature = signature;
    this.timestamp = Date.now();
  }
}

class Block {
  constructor(index, previousHash = '0', timestamp = null, transactions = [], nonce = 0) {
    this.index = index;
    this.previousHash = previousHash;
    this.timestamp = timestamp || Date.now();
    this.transactions = transactions;
    this.nonce = nonce;
    this.hash = null;
  }

  async computeHash() {
    const payload = `${this.index}|${this.previousHash}|${this.timestamp}|${JSON.stringify(this.transactions)}|${this.nonce}`;
    return await sha256Hex(payload);
  }
}

class Blockchain {
  constructor() {
    this.chain = [];
    this.mempool = [];
  }

  async init() {
    const saved = localStorage.getItem('mini_chain');
    if (saved) {
      const obj = JSON.parse(saved);
      this.chain = obj.chain || [];
      this.mempool = obj.mempool || [];
    } else {
      const genesis = new Block(0, '0', Date.now(), [{ from: 'SYSTEM', to: 'genesis', amount: 0, fee: 0 }], 0);
      genesis.hash = await genesis.computeHash();
      this.chain = [genesis];
      this.persist();
    }
  }

  persist() {
    localStorage.setItem('mini_chain', JSON.stringify({ chain: this.chain, mempool: this.mempool }));
  }

  latest() { return this.chain[this.chain.length - 1]; }

  async addBlock(block) {
    const prev = this.latest();
    if (block.previousHash !== prev.hash) throw new Error('Previous hash mismatch');
    block.hash = await block.computeHash();
    this.chain.push(block);
    const included = new Set(block.transactions.map(t => JSON.stringify(t)));
    this.mempool = this.mempool.filter(t => !included.has(JSON.stringify(t)));
    this.persist();
  }

  addToMempool(tx) {
    this.mempool.push(tx);
    this.persist();
  }

  clearMempool() {
    this.mempool = [];
    this.persist();
  }

  async validate() {
    for (let i = 1; i < this.chain.length; i++) {
      const block = this.chain[i];
      const prev = this.chain[i - 1];
      if (block.previousHash !== prev.hash) return false;
      const checkHash = await new Block(block.index, block.previousHash, block.timestamp, block.transactions, block.nonce).computeHash();
      if (checkHash !== block.hash) return false;
    }
    return true;
  }

  balancesMap() {
    const map = new Map();
    const add = (addr, amt) => map.set(addr, (map.get(addr) || 0) + amt);
    for (const blk of this.chain) {
      for (const tx of blk.transactions) {
        if (tx.from !== 'SYSTEM') add(tx.from, -tx.amount - (tx.fee || 0));
        add(tx.to, tx.amount);
      }
    }
    return map;
  }
}


async function signTransaction(txObj, privateKey) {
  const msgHex = await sha256Hex({ from: txObj.from, to: txObj.to, amount: txObj.amount, fee: txObj.fee, timestamp: txObj.timestamp });
  const sig = await crypto.subtle.sign({ name: 'ECDSA', hash: { name: 'SHA-256' } }, privateKey, hexToUint8(msgHex));
  return ab2b64(sig);
}

// ---------- UI ----------
const UI = {
  address: document.getElementById('address'),
  pubkey: document.getElementById('pubkey'),
  genKey: document.getElementById('genKey'),
  importKey: document.getElementById('importKey'),
  to: document.getElementById('to'),
  amount: document.getElementById('amount'),
  fee: document.getElementById('fee'),
  createTx: document.getElementById('createTx'),
  mempoolView: document.getElementById('mempoolView'),
  mpCount: document.getElementById('mpCount'),
  mempoolCount: document.getElementById('mempoolCount'),
  chainView: document.getElementById('chainView'),
  height: document.getElementById('height'),
  difficulty: document.getElementById('difficulty'),
  mine: document.getElementById('mine'),
  reward: document.getElementById('reward'),
  minerAddress: document.getElementById('minerAddress'),
  mineResult: document.getElementById('mineResult'),
  validate: document.getElementById('validate'),
  exportChain: document.getElementById('exportChain'),
  importChain: document.getElementById('importChain'),
  reset: document.getElementById('reset'),
  clearMempool: document.getElementById('clearMempool'),
  computeBalance: document.getElementById('computeBalance'),
  balanceAddr: document.getElementById('balanceAddr'),
  balanceResult: document.getElementById('balanceResult'),
  chainValid: document.getElementById('chainValid'),
};

const chain = new Blockchain();


async function renderWallet() {
  const s = await getStoredKeys();
  if (!s) {
    UI.address.textContent = '—';
    UI.pubkey.textContent = '—';
    return;
  }
  const addr = await publicKeyToAddress(s.public);
  UI.address.textContent = addr;
  UI.pubkey.textContent = s.public;
  if (!UI.minerAddress.value) UI.minerAddress.value = addr;
}

async function renderMempool() {
  UI.mempoolView.innerHTML = '';
  UI.mpCount.textContent = chain.mempool.length;
  UI.mempoolCount.textContent = chain.mempool.length;
  for (const tx of chain.mempool.slice().reverse()) {
    const div = document.createElement('div');
    div.className = 'tx';
    div.innerHTML = `<div><strong>${tx.from}</strong> → <strong>${tx.to}</strong></div>
      <div class="muted small">amt: ${tx.amount} fee: ${tx.fee}</div>`;
    UI.mempoolView.appendChild(div);
  }
}

async function renderChain() {
  UI.chainView.innerHTML = '';
  const blocks = chain.chain.slice().reverse();
  UI.height.textContent = chain.chain.length - 1;
  for (const b of blocks) {
    const blockDiv = document.createElement('div');
    blockDiv.className = 'block';
    blockDiv.innerHTML = `<div><strong>Block #${b.index}</strong> - <span class="muted small">${new Date(b.timestamp).toLocaleString()}</span></div>
      <div class="muted small">hash: ${b.hash.slice(0, 24)}...</div>`;
    for (const tx of b.transactions) {
      const txDiv = document.createElement('div');
      txDiv.className = 'tx';
      txDiv.innerHTML = `<div><strong>${tx.from}</strong> → <strong>${tx.to}</strong> (${tx.amount})</div>`;
      blockDiv.appendChild(txDiv);
    }
    UI.chainView.appendChild(blockDiv);
  }
  const valid = await chain.validate();
  UI.chainValid.textContent = valid ? 'YES' : 'NO';
  UI.chainValid.style.color = valid ? 'var(--good)' : '#ff6b6b';
}


async function initAll() {
  await chain.init();
  await renderWallet();
  await renderMempool();
  await renderChain();
}

UI.genKey.onclick = async () => {
  await generateKeyPair();
  await renderWallet();
  alert('Wallet generated and saved.');
};

UI.importKey.onclick = async () => {
  const json = prompt('Paste private key JSON or base64:');
  if (!json) return;
  try {
    let obj = json.trim().startsWith('{') ? JSON.parse(json) : { private: json.trim(), public: null };
    if (!obj.public) obj.public = prompt('Paste public key base64:');
    localStorage.setItem(KEY_STORAGE, JSON.stringify(obj));
    await renderWallet();
    alert('Imported keys.');
  } catch (e) { alert('Import failed: ' + e.message); }
};

UI.createTx.onclick = async () => {
  const s = await loadKeyPairFromStorage();
  if (!s) return alert('No wallet found.');
  const fromAddr = await publicKeyToAddress(s.publicB64);
  const to = UI.to.value.trim();
  if (!to) return alert('Enter recipient address.');
  const amt = Number(UI.amount.value);
  const fee = Number(UI.fee.value);
  const tx = new Transaction(fromAddr, to, amt, fee);
  tx.signature = await signTransaction(tx, s.privateKey);
  chain.addToMempool(tx);
  await renderMempool();
};

UI.clearMempool.onclick = async () => {
  if (confirm('Clear mempool?')) {
    chain.clearMempool();
    await renderMempool();
  }
};

UI.mine.onclick = async () => {
  if (chain.mempool.length === 0) return UI.mineResult.textContent = 'Mempool empty.';
  const diff = Math.max(1, Number(UI.difficulty.value));
  const reward = Number(UI.reward.value);
  const miner = UI.minerAddress.value || (await publicKeyToAddress((await getStoredKeys()).public));
  UI.mineResult.textContent = 'Mining... please wait.';
  const coinbase = new Transaction('SYSTEM', miner, reward);
  const txs = [coinbase, ...chain.mempool];
  const block = new Block(chain.chain.length, chain.latest().hash, Date.now(), txs, 0);
  const target = '0'.repeat(diff);
  while (true) {
    const hash = await block.computeHash();
    if (hash.startsWith(target)) {
      block.hash = hash;
      break;
    }
    block.nonce++;
    if (block.nonce % 5000 === 0) await new Promise(r => setTimeout(r, 10));
  }
  await chain.addBlock(block);
  UI.mineResult.textContent = `Mined block #${block.index} (${block.hash.slice(0, 16)}...)`;
  await renderMempool();
  await renderChain();
};

UI.validate.onclick = async () => {
  alert('Chain valid: ' + await chain.validate());
  await renderChain();
};

UI.exportChain.onclick = () => {
  const json = JSON.stringify({ chain: chain.chain, mempool: chain.mempool }, null, 2);
  const blob = new Blob([json], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url; a.download = 'mini_chain.json'; a.click();
  URL.revokeObjectURL(url);
};

UI.importChain.onclick = async () => {
  const txt = prompt('Paste chain JSON:');
  if (!txt) return;
  try {
    const obj = JSON.parse(txt);
    chain.chain = obj.chain; chain.mempool = obj.mempool || [];
    chain.persist();
    await renderChain();
    await renderMempool();
    alert('Chain imported.');
  } catch (e) { alert('Import failed.'); }
};

UI.reset.onclick = async () => {
  if (!confirm('Reset all data?')) return;
  localStorage.clear();
  await chain.init();
  await renderWallet();
  await renderMempool();
  await renderChain();
};

UI.computeBalance.onclick = async () => {
  const addr = UI.balanceAddr.value || (await publicKeyToAddress((await getStoredKeys()).public));
  const bal = (chain.balancesMap().get(addr) || 0).toFixed(8);
  UI.balanceResult.textContent = bal;
};


initAll();
