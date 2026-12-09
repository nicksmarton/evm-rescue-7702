#!/usr/bin/env node
// EIP-7702 sponsored rescue of a compromised EOA, on any EVM chain that supports EIP-7702.
//
// One atomic transaction per batch:
//   1. The COMPROMISED key signs an EIP-7702 authorization that points its account at RescueDelegate.
//   2. The CLEAN "rescuer" wallet sends a type-4 transaction carrying that authorization and calling
//      execute([...transfers...]) on the compromised address. The rescuer pays all gas.
//   3. Every transfer in the batch runs inside that same transaction (stopOnFail = true), so a batch
//      either fully succeeds or fully reverts. No ETH is ever sent to the compromised wallet.
// Later batches reuse the delegation that batch 1 installed (no new authorization needed).
//
// Configuration comes from environment variables only (see .env.example). Never paste keys or seed
// phrases into chat, a file, or a commit.
//   Required:
//     RPC_URL               JSON-RPC endpoint of the chain
//     CHAIN_ID              chain id of that RPC (checked against the RPC before anything is sent)
//     COMPROMISED_ADDRESS   the compromised wallet
//   Keys (env only; set one of each pair):
//     COMPROMISED_PK / COMPROMISED_MNEMONIC   the compromised wallet's key, or its 12/24-word seed phrase.
//                         The key is derived locally (BIP-39/44) and never printed. The script scans
//                         m/44'/60'/0'/0/{0..N} for the index that matches COMPROMISED_ADDRESS
//                         (N = COMPROMISED_SCAN, default 20).
//     COMPROMISED_PATH / COMPROMISED_PASSPHRASE   (optional) explicit derivation path / BIP-39 passphrase
//     RESCUER_PK / RESCUER_MNEMONIC   the NEW, clean wallet that pays gas and receives assets.
//                         Must be a DIFFERENT seed from the compromised wallet.
//     RESCUER_ADDRESS / RESCUER_PATH / RESCUER_PASSPHRASE   (optional) for rescuer derivation
//   Optional:
//     RESCUE_TO             destination for assets; defaults to the rescuer address
//     BLOCKED_ADDRESSES     comma-separated addresses that must never be the rescuer or destination
//                           (e.g. a known attacker address)
//     MULTICALL3            Multicall3 contract for batched ownership checks; without it checks run one by one
//     EXPLORER_URL          block explorer base URL, used only for printing tx links
//     ASSETS                path to the asset list (default ./assets.json)
//     BATCH_SIZE            transfers per transaction (default 400)
//     START_BATCH           resume from this batch index (0-based)
//
// Usage:
//   node script/rescue.mjs derive                  # check the seed phrase derives the compromised address
//   node script/rescue.mjs inventory               # re-verify what the compromised wallet still holds
//   node script/rescue.mjs deploy                  # deploy RescueDelegate (rescuer pays)
//   node script/rescue.mjs plan <delegateAddr>     # build + simulate every batch, write rescue-plan.json
//   node script/rescue.mjs run  <delegateAddr>     # send the sponsored transactions, batch by batch
//
// assets.json entries (generic token standards only):
//   {"type":"erc721","address":"0x...","tokenIds":["1","2"]}
//   {"type":"erc1155","address":"0x...","tokenIds":["1"]}
//   {"type":"erc20","address":"0x...","symbol":"X"}
//   {"type":"call","to":"0x...","data":"0x...","value":"0"}   // any custom call, e.g. unstake/withdraw first
//   {"type":"native"}                                        // sweep leftover native coin, always last

import { createPublicClient, createWalletClient, http, encodeFunctionData, parseAbi, formatEther, getAddress, isAddress, concat, defineChain } from 'viem';
import { privateKeyToAccount, mnemonicToAccount } from 'viem/accounts';
import { validateMnemonic } from '@scure/bip39';
import { wordlist as bip39English } from '@scure/bip39/wordlists/english';
import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = join(__dirname, '..');

function need(name) { const v = process.env[name]; if (!v) { console.error(`Missing env var ${name} (see .env.example)`); process.exit(2); } return v; }
function addr(name, v) { if (!isAddress(v)) { console.error(`${name} is not a valid address`); process.exit(2); } return getAddress(v); }

// Chain settings are only needed by commands that talk to the RPC (derive is offline).
let RPC_URL, CHAIN_ID, EXPLORER_URL, chain;
function initChain() {
  if (chain) return;
  RPC_URL = need('RPC_URL');
  CHAIN_ID = Number(need('CHAIN_ID'));
  if (!Number.isInteger(CHAIN_ID) || CHAIN_ID <= 0) { console.error('CHAIN_ID must be a positive integer'); process.exit(2); }
  EXPLORER_URL = (process.env.EXPLORER_URL || '').replace(/\/$/, '');
  chain = defineChain({
    id: CHAIN_ID, name: `chain-${CHAIN_ID}`,
    nativeCurrency: { name: 'Ether', symbol: 'ETH', decimals: 18 },
    rpcUrls: { default: { http: [RPC_URL] } },
    ...(MULTICALL3 ? { contracts: { multicall3: { address: MULTICALL3 } } } : {}),
  });
}
const BATCH_SIZE = Number(process.env.BATCH_SIZE || 400);
const START_BATCH = Number(process.env.START_BATCH || 0);
const COMPROMISED_ADDRESS = addr('COMPROMISED_ADDRESS', need('COMPROMISED_ADDRESS'));
const BLOCKED = (process.env.BLOCKED_ADDRESSES || '').split(',').map(s => s.trim()).filter(Boolean).map(a => addr('BLOCKED_ADDRESSES', a).toLowerCase());
const MULTICALL3 = process.env.MULTICALL3 ? addr('MULTICALL3', process.env.MULTICALL3) : null;

const txLink = hash => EXPLORER_URL ? `  ${EXPLORER_URL}/tx/${hash}` : '';

const erc20Abi = parseAbi(['function balanceOf(address) view returns (uint256)', 'function decimals() view returns (uint8)', 'function symbol() view returns (string)', 'function transfer(address to, uint256 amount) returns (bool)']);
const erc721Abi = parseAbi(['function ownerOf(uint256) view returns (address)', 'function transferFrom(address from, address to, uint256 tokenId)']);
const erc1155Abi = parseAbi(['function balanceOf(address, uint256) view returns (uint256)', 'function safeTransferFrom(address from, address to, uint256 id, uint256 amount, bytes data)']);
const delegateAbi = parseAbi(['struct Call { address to; uint256 value; bytes data; }', 'function execute(Call[] calls, bool stopOnFail) payable', 'function RESCUER() view returns (address)', 'function sweepToken(address token, address to)']);

let _pub;
const pub = new Proxy({}, { get(_, k) { initChain(); _pub ||= createPublicClient({ chain, transport: http(), batch: { multicall: { wait: 16 } } }); const v = _pub[k]; return typeof v === 'function' ? v.bind(_pub) : v; } });

// Derive an account from a BIP-39 mnemonic. If `expected` is set, scan standard paths for the match;
// otherwise use `explicitPath` (or the default first account) and return whatever it derives.
// Validates word count, wordlist membership (by position) and checksum. Never logs the phrase.
function deriveFromMnemonic(raw, { expected, explicitPath, passphrase, scan = 20, label }) {
  const mnemonic = raw.trim().toLowerCase().split(/\s+/).join(' ');
  const n = mnemonic.split(' ').length;
  if (![12, 15, 18, 21, 24].includes(n)) { console.error(`${label} has ${n} words; expected 12, 15, 18, 21 or 24`); process.exit(2); }
  const unknown = mnemonic.split(' ').map((w, i) => [i + 1, w]).filter(([, w]) => !bip39English.includes(w));
  if (unknown.length) { console.error(`${label}: word${unknown.length > 1 ? 's' : ''} not in the BIP-39 English list at position${unknown.length > 1 ? 's' : ''} ${unknown.map(([i]) => i).join(', ')} (check spelling)`); process.exit(2); }
  if (!validateMnemonic(mnemonic, bip39English)) { console.error(`${label}: checksum failed. All words are valid but the phrase is not; a word is probably wrong or out of order.`); process.exit(2); }
  const mk = path => { try { return mnemonicToAccount(mnemonic, { path, passphrase }); } catch (e) { console.error(`${label} rejected: ${e.shortMessage || e.message}`); process.exit(2); } };
  if (!expected) { const path = explicitPath || "m/44'/60'/0'/0/0"; return { account: mk(path), via: `${label} at ${path}` }; }
  const paths = explicitPath
    ? [explicitPath]
    : Array.from({ length: Number(scan) + 1 }, (_, i) => `m/44'/60'/0'/0/${i}`).concat(Array.from({ length: 4 }, (_, i) => `m/44'/60'/${i + 1}'/0/0`));
  const tried = [];
  for (const path of paths) { const a = mk(path); tried.push(`${path} -> ${a.address}`); if (a.address.toLowerCase() === expected.toLowerCase()) return { account: a, via: `${label} at ${path}` }; }
  console.error(`No derivation path produced ${expected}. Tried:`);
  tried.forEach(t => console.error('  ' + t));
  console.error(`If the wallet used a BIP-39 passphrase set ${label.replace('_MNEMONIC', '_PASSPHRASE')}; for a deeper account index raise ${label.replace('_MNEMONIC', '_SCAN')}; or set ${label.replace('_MNEMONIC', '_PATH')} explicitly.`);
  process.exit(2);
}
const normPhrase = s => (s || '').trim().toLowerCase().split(/\s+/).join(' ');

// Load the compromised account from COMPROMISED_PK, or derive it from COMPROMISED_MNEMONIC.
// Never logs the key or the phrase; only the derived address and path.
function loadCompromisedAccount() {
  if (process.env.COMPROMISED_PK) {
    const a = privateKeyToAccount(process.env.COMPROMISED_PK);
    if (a.address.toLowerCase() !== COMPROMISED_ADDRESS.toLowerCase()) { console.error(`COMPROMISED_PK derives ${a.address}, expected ${COMPROMISED_ADDRESS}`); process.exit(2); }
    return { account: a, via: 'COMPROMISED_PK' };
  }
  const raw = process.env.COMPROMISED_MNEMONIC;
  if (!raw) { console.error('Set COMPROMISED_PK or COMPROMISED_MNEMONIC'); process.exit(2); }
  return deriveFromMnemonic(raw, { expected: COMPROMISED_ADDRESS, explicitPath: process.env.COMPROMISED_PATH, passphrase: process.env.COMPROMISED_PASSPHRASE || undefined, scan: process.env.COMPROMISED_SCAN || 20, label: 'COMPROMISED_MNEMONIC' });
}

// Load the clean rescuer account from RESCUER_PK (private key) or RESCUER_MNEMONIC (seed phrase).
// With a mnemonic and no RESCUER_ADDRESS, it uses the first account (m/44'/60'/0'/0/0) and prints the
// address so you can confirm it is the wallet you funded. Refuses the compromised seed.
function loadRescuerAccount() {
  if (process.env.RESCUER_PK) return { account: privateKeyToAccount(process.env.RESCUER_PK), via: 'RESCUER_PK' };
  const raw = process.env.RESCUER_MNEMONIC;
  if (!raw) { console.error('Set RESCUER_PK (private key) or RESCUER_MNEMONIC (seed phrase) for the clean rescuer wallet'); process.exit(2); }
  if (process.env.COMPROMISED_MNEMONIC && normPhrase(process.env.COMPROMISED_MNEMONIC) === normPhrase(raw)) {
    console.error('RESCUER_MNEMONIC is the SAME seed as COMPROMISED_MNEMONIC. The rescuer must be a brand-new wallet on a DIFFERENT seed; the hacked seed is burned and every account on it is compromised.'); process.exit(2);
  }
  return deriveFromMnemonic(raw, { expected: process.env.RESCUER_ADDRESS, explicitPath: process.env.RESCUER_PATH, passphrase: process.env.RESCUER_PASSPHRASE || undefined, scan: process.env.RESCUER_SCAN || 20, label: 'RESCUER_MNEMONIC' });
}

const ASSETS_PATH = process.env.ASSETS || join(ROOT, 'assets.json');
const KNOWN_TYPES = new Set(['erc721', 'erc1155', 'erc20', 'call', 'native']);
function loadAssets() {
  if (!existsSync(ASSETS_PATH)) { console.error(`${ASSETS_PATH} not found (set ASSETS to your asset list)`); process.exit(2); }
  const assets = JSON.parse(readFileSync(ASSETS_PATH, 'utf8'));
  const unknown = [...new Set(assets.map(a => a.type).filter(t => !KNOWN_TYPES.has(t)))];
  if (unknown.length) { console.error(`unsupported asset type(s): ${unknown.join(', ')} (supported: ${[...KNOWN_TYPES].join(', ')})`); process.exit(2); }
  return assets;
}
function artifact() { const a = JSON.parse(readFileSync(join(ROOT, 'out/RescueDelegate.sol/RescueDelegate.json'), 'utf8')); return { abi: a.abi, bytecode: a.bytecode.object }; }

async function hasMulticall() { if (!MULTICALL3) return false; const c = await pub.getCode({ address: MULTICALL3 }); return !!c && c !== '0x'; }

// Re-verify ownership/balances on-chain and return only what is actually still held.
async function verifiedCalls(dest, { quiet = false } = {}) {
  const assets = loadAssets();
  const mc = await hasMulticall();
  const calls = []; const skipped = [];
  const erc721 = assets.filter(a => a.type === 'erc721');
  // batch ownerOf checks
  const ownerChecks = erc721.flatMap(a => a.tokenIds.map(id => ({ address: getAddress(a.address), abi: erc721Abi, functionName: 'ownerOf', args: [BigInt(id)], _id: id })));
  const owners = [];
  const CH = 500;
  for (let i = 0; i < ownerChecks.length; i += CH) {
    const slice = ownerChecks.slice(i, i + CH);
    const res = mc
      ? await pub.multicall({ contracts: slice, allowFailure: true })
      : await Promise.all(slice.map(c => pub.readContract(c).then(result => ({ status: 'success', result })).catch(error => ({ status: 'failure', error }))));
    owners.push(...res);
    if (!quiet) process.stdout.write(`\r  verified ${Math.min(i + CH, ownerChecks.length)}/${ownerChecks.length} NFTs`);
  }
  if (!quiet && ownerChecks.length) process.stdout.write('\n');
  ownerChecks.forEach((c, i) => {
    const r = owners[i];
    if (r.status === 'success' && r.result.toLowerCase() === COMPROMISED_ADDRESS.toLowerCase()) {
      calls.push({ to: c.address, value: 0n, data: encodeFunctionData({ abi: erc721Abi, functionName: 'transferFrom', args: [COMPROMISED_ADDRESS, dest, BigInt(c._id)] }), label: `erc721 ${c.address} #${c._id}` });
    } else skipped.push(`erc721 ${c.address} #${c._id}: ${r.status === 'success' ? 'owner ' + r.result : 'ownerOf reverted'}`);
  });
  for (const a of assets) {
    if (a.type === 'erc1155') {
      for (const id of a.tokenIds) {
        const bal = await pub.readContract({ address: a.address, abi: erc1155Abi, functionName: 'balanceOf', args: [COMPROMISED_ADDRESS, BigInt(id)] }).catch(() => 0n);
        if (bal > 0n) calls.push({ to: getAddress(a.address), value: 0n, data: encodeFunctionData({ abi: erc1155Abi, functionName: 'safeTransferFrom', args: [COMPROMISED_ADDRESS, dest, BigInt(id), bal, '0x'] }), label: `erc1155 ${a.address} #${id} x${bal}` });
        else skipped.push(`erc1155 ${a.address} #${id}: zero balance`);
      }
    } else if (a.type === 'erc20') {
      const bal = await pub.readContract({ address: a.address, abi: erc20Abi, functionName: 'balanceOf', args: [COMPROMISED_ADDRESS] }).catch(() => 0n);
      if (bal > 0n) calls.push({ to: getAddress(a.address), value: 0n, data: encodeFunctionData({ abi: erc20Abi, functionName: 'transfer', args: [dest, bal] }), label: `erc20 ${a.symbol || ''} ${a.address} raw ${bal}` });
      else skipped.push(`erc20 ${a.address}: zero balance`);
    } else if (a.type === 'call') {
      calls.push({ to: getAddress(a.to), value: BigInt(a.value || 0), data: a.data, label: `raw call ${a.to}` });
    }
  }
  if (assets.some(a => a.type === 'native')) {
    const bal = await pub.getBalance({ address: COMPROMISED_ADDRESS });
    if (bal > 0n) calls.push({ to: dest, value: bal, data: '0x', label: `native ${formatEther(bal)}` });
  }
  return { calls, skipped };
}

async function checkRpcChain() {
  const id = await pub.getChainId();
  if (id !== CHAIN_ID) { console.error(`RPC chain id ${id}, expected CHAIN_ID=${CHAIN_ID}`); process.exit(2); }
  return id;
}

async function inventory() {
  initChain();
  await checkRpcChain();
  const bal = await pub.getBalance({ address: COMPROMISED_ADDRESS });
  const nonce = await pub.getTransactionCount({ address: COMPROMISED_ADDRESS });
  const code = await pub.getCode({ address: COMPROMISED_ADDRESS });
  console.log(`compromised ${COMPROMISED_ADDRESS}`);
  console.log(`  native ${formatEther(bal)}  nonce ${nonce}  code ${code && code !== '0x' ? code : '(none, plain EOA)'}`);
  const { calls, skipped } = await verifiedCalls(COMPROMISED_ADDRESS, {});
  console.log(`  still held: ${calls.length} transferable items; ${skipped.length} entries no longer held`);
  skipped.slice(0, 20).forEach(s => console.log('   -', s));
  if (skipped.length > 20) console.log(`   ... ${skipped.length - 20} more`);
}

async function deploy() {
  initChain();
  await checkRpcChain();
  const { account: rescuer } = loadRescuerAccount();
  const wallet = createWalletClient({ account: rescuer, chain, transport: http() });
  const { abi, bytecode } = artifact();
  console.log(`deploying RescueDelegate with RESCUER=${rescuer.address} (this wallet pays gas)`);
  const hash = await wallet.deployContract({ abi, bytecode, args: [rescuer.address] });
  console.log(`tx ${hash}`);
  const rcpt = await pub.waitForTransactionReceipt({ hash });
  console.log(`delegate deployed at ${rcpt.contractAddress}  status=${rcpt.status}`);
  console.log(`next: node script/rescue.mjs plan ${rcpt.contractAddress}`);
}

async function planOrRun(delegate, send) {
  initChain();
  if (!isAddress(delegate)) { console.error('delegate address required: plan <delegate> | run <delegate>'); process.exit(2); }
  delegate = getAddress(delegate);
  const { account: compromised, via } = loadCompromisedAccount();
  console.log(`compromised key loaded via ${via}`);
  const { account: rescuer } = loadRescuerAccount();
  const dest = getAddress(process.env.RESCUE_TO || rescuer.address);
  for (const [name, a] of [['rescuer', rescuer.address], ['destination', dest]]) {
    if (a.toLowerCase() === COMPROMISED_ADDRESS.toLowerCase()) { console.error(`refusing: ${name} is the compromised wallet`); process.exit(2); }
    if (BLOCKED.includes(a.toLowerCase())) { console.error(`refusing: ${name} is in BLOCKED_ADDRESSES`); process.exit(2); }
  }
  const chainId = await checkRpcChain();
  const onchainRescuer = await pub.readContract({ address: delegate, abi: delegateAbi, functionName: 'RESCUER' });
  if (onchainRescuer.toLowerCase() !== rescuer.address.toLowerCase()) { console.error(`delegate RESCUER is ${onchainRescuer}, but the rescuer key is ${rescuer.address}`); process.exit(2); }

  console.log(`rescuer ${rescuer.address}  destination ${dest}  delegate ${delegate}`);
  console.log(`rescuer native balance ${formatEther(await pub.getBalance({ address: rescuer.address }))} (pays all gas)`);
  const { calls, skipped } = await verifiedCalls(dest, {});
  console.log(`${calls.length} transfers to make, ${skipped.length} asset entries skipped (no longer held)`);
  if (calls.length === 0) { console.error('nothing to rescue'); process.exit(1); }
  const batches = []; for (let i = 0; i < calls.length; i += BATCH_SIZE) batches.push(calls.slice(i, i + BATCH_SIZE));
  console.log(`${batches.length} batches of up to ${BATCH_SIZE}`);

  const wallet = createWalletClient({ account: rescuer, chain, transport: http() });
  const expectedCode = concat(['0xef0100', delegate]).toLowerCase();
  const plan = { chainId, delegate, rescuer: rescuer.address, destination: dest, batchSize: BATCH_SIZE, batches: [], skipped, createdAt: new Date().toISOString() };

  const encodeBatch = chunk => encodeFunctionData({ abi: delegateAbi, functionName: 'execute', args: [chunk.map(c => ({ to: c.to, value: c.value, data: c.data })), true] });
  const simulate = (chunk, authorizationList) => pub.estimateGas({ account: rescuer, to: compromised.address, data: encodeBatch(chunk), authorizationList });
  // When a batch fails simulation, bisect it to isolate the reverting transfer(s) and drop them.
  async function bisect(chunk, authorizationList, bad) {
    if (chunk.length === 1) { bad.push(chunk[0].label); return []; }
    const mid = chunk.length >> 1;
    const parts = [chunk.slice(0, mid), chunk.slice(mid)];
    const kept = [];
    for (const p of parts) {
      try { await simulate(p, authorizationList); kept.push(...p); }
      catch { kept.push(...await bisect(p, authorizationList, bad)); }
    }
    return kept;
  }
  const dropped = [];

  for (let b = START_BATCH; b < batches.length; b++) {
    let chunk = batches[b];
    // Only attach an authorization while the delegation is not yet installed.
    const code = (await pub.getCode({ address: compromised.address })) || '0x';
    let authorizationList;
    if (code.toLowerCase() !== expectedCode) {
      if (code !== '0x') console.warn(`WARNING: compromised account already has code ${code} (someone else delegated it). Our authorization will replace it.`);
      const nonce = await pub.getTransactionCount({ address: compromised.address });
      const authorization = await compromised.signAuthorization({ contractAddress: delegate, chainId, nonce });
      authorizationList = [authorization];
      console.log(`batch ${b}: attaching authorization (compromised nonce ${nonce})`);
    }
    let gas;
    try {
      gas = await simulate(chunk, authorizationList);
    } catch (e) {
      console.warn(`batch ${b}: simulation failed (${e.shortMessage || e.message}); bisecting to find the reverting transfer(s)...`);
      const bad = [];
      chunk = await bisect(chunk, authorizationList, bad);
      bad.forEach(l => console.warn(`  dropping ${l}`));
      dropped.push(...bad);
      if (chunk.length === 0) { console.warn(`batch ${b}: nothing left after dropping failures, skipping`); plan.batches.push({ index: b, count: 0, status: 'all-dropped', dropped: bad }); continue; }
      gas = await simulate(chunk, authorizationList);
    }
    console.log(`batch ${b}: ${chunk.length} transfers, simulation OK, gas ${gas}`);
    const data = encodeBatch(chunk);
    plan.batches.push({ index: b, count: chunk.length, gas: gas.toString(), labels: chunk.map(c => c.label) });
    plan.dropped = dropped;
    if (!send) continue;
    const hash = await wallet.sendTransaction({ to: compromised.address, data, authorizationList, gas: (gas * 12n) / 10n });
    console.log(`batch ${b}: sent ${hash}`);
    const rcpt = await pub.waitForTransactionReceipt({ hash, timeout: 600_000, pollingInterval: 1_000 });
    console.log(`batch ${b}: status=${rcpt.status} block=${rcpt.blockNumber} gasUsed=${rcpt.gasUsed}${txLink(hash)}`);
    plan.batches[plan.batches.length - 1].tx = hash; plan.batches[plan.batches.length - 1].status = rcpt.status;
    writeFileSync(join(ROOT, 'rescue-plan.json'), JSON.stringify(plan, null, 2));
    if (rcpt.status !== 'success') { console.error('batch reverted on-chain; stopping. Re-run with START_BATCH=' + b + ' after fixing assets.json'); process.exit(1); }
  }
  writeFileSync(join(ROOT, 'rescue-plan.json'), JSON.stringify(plan, null, 2));
  console.log(send ? 'all batches sent. wrote rescue-plan.json' : 'plan only, nothing sent. wrote rescue-plan.json. Run "run <delegate>" to execute.');
}

const [cmd, arg] = process.argv.slice(2).filter(a => !a.startsWith('--'));
if (cmd === 'derive') {
  const { account, via } = loadCompromisedAccount();
  console.log(`OK: ${via} derives ${account.address}`);
  if (process.env.RESCUER_PK || process.env.RESCUER_MNEMONIC) {
    const { account: r, via: rv } = loadRescuerAccount();
    console.log(`rescuer: ${rv} derives ${r.address}`);
    console.log(`  -> fund THIS address with gas; assets go here unless RESCUE_TO is set. If it is not the wallet you funded, set RESCUER_ADDRESS to it (or RESCUER_PATH).`);
  }
}
else if (cmd === 'inventory') await inventory();
else if (cmd === 'deploy') await deploy();
else if (cmd === 'plan') await planOrRun(arg, false);
else if (cmd === 'run') await planOrRun(arg, true);
else { console.log('usage: derive | inventory | deploy | plan <delegate> | run <delegate>'); process.exit(2); }
