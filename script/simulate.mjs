#!/usr/bin/env node
// Key-free simulation of the batched rescue on the LIVE chain via eth_simulateV1. Nothing is sent.
//
// State overrides: the compromised account gets the EIP-7702 designation (0xef0100 || scratch delegate),
// the RescueDelegate runtime code is placed at a scratch address, and the stand-in RESCUER in that
// code's immutable slot is set to RESCUER_ADDRESS. Each batch calls execute([...], stopOnFail=true)
// from the rescuer, so every batch is simulated atomically, exactly as "run" would send it.
//
// usage: node script/simulate.mjs [batchSize]
// Required env: RPC_URL, COMPROMISED_ADDRESS, RESCUER_ADDRESS, RESCUE_TO, SIM_DELEGATE_ADDRESS
//   SIM_DELEGATE_ADDRESS  any unused scratch address to hold the delegate code during the simulation
// Optional env: ASSETS (default ./assets.json), BATCH_SIZE (default 400)

import { createPublicClient, http, encodeFunctionData, decodeEventLog, parseAbi, concat, formatEther, getAddress, isAddress } from 'viem';
import { readFileSync, existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = join(__dirname, '..');

function need(name) { const v = process.env[name]; if (!v) { console.error(`Missing env var ${name} (see .env.example)`); process.exit(2); } return v; }
function addr(name, v) { if (!isAddress(v)) { console.error(`${name} is not a valid address`); process.exit(2); } return getAddress(v); }

const RPC_URL = need('RPC_URL');
const COMPROMISED = addr('COMPROMISED_ADDRESS', need('COMPROMISED_ADDRESS'));
const RESCUER = addr('RESCUER_ADDRESS', need('RESCUER_ADDRESS'));
const DEST = addr('RESCUE_TO', need('RESCUE_TO'));
const DELEGATE = addr('SIM_DELEGATE_ADDRESS', need('SIM_DELEGATE_ADDRESS'));
const batchSize = Number(process.argv[2] || process.env.BATCH_SIZE || 400);

const pub = createPublicClient({ transport: http(RPC_URL) });

const erc20Abi = parseAbi(['function balanceOf(address) view returns (uint256)', 'function transfer(address,uint256) returns (bool)']);
const erc721Abi = parseAbi(['function transferFrom(address,address,uint256)']);
const erc1155Abi = parseAbi(['function balanceOf(address,uint256) view returns (uint256)', 'function safeTransferFrom(address,address,uint256,uint256,bytes)']);
const delegateAbi = parseAbi(['struct Call { address to; uint256 value; bytes data; }', 'function execute(Call[] calls, bool stopOnFail) payable', 'event Executed(uint256 index, address to, bool ok)']);
const eventsAbi = parseAbi(['event Transfer(address indexed from, address indexed to, uint256 value)', 'event Executed(uint256 index, address to, bool ok)']);

// Delegate runtime with RESCUER patched into its immutable slots.
const art = JSON.parse(readFileSync(join(ROOT, 'out/RescueDelegate.sol/RescueDelegate.json'), 'utf8'));
let runtime = art.deployedBytecode.object.slice(2);
for (const refs of Object.values(art.deployedBytecode.immutableReferences || {})) for (const r of refs) {
  runtime = runtime.slice(0, r.start * 2) + RESCUER.slice(2).toLowerCase().padStart(64, '0') + runtime.slice((r.start + r.length) * 2);
}

const ASSETS_PATH = process.env.ASSETS || join(ROOT, 'assets.json');
if (!existsSync(ASSETS_PATH)) { console.error(`${ASSETS_PATH} not found (set ASSETS to your asset list)`); process.exit(2); }
const assets = JSON.parse(readFileSync(ASSETS_PATH, 'utf8'));

const calls = [];
for (const a of assets) {
  if (a.type === 'erc721') for (const id of a.tokenIds) calls.push({ to: getAddress(a.address), value: 0n, data: encodeFunctionData({ abi: erc721Abi, functionName: 'transferFrom', args: [COMPROMISED, DEST, BigInt(id)] }), label: `erc721 ${a.address} #${id}` });
  else if (a.type === 'erc1155') for (const id of a.tokenIds) {
    const bal = await pub.readContract({ address: a.address, abi: erc1155Abi, functionName: 'balanceOf', args: [COMPROMISED, BigInt(id)] }).catch(() => 0n);
    if (bal > 0n) calls.push({ to: getAddress(a.address), value: 0n, data: encodeFunctionData({ abi: erc1155Abi, functionName: 'safeTransferFrom', args: [COMPROMISED, DEST, BigInt(id), bal, '0x'] }), label: `erc1155 ${a.address} #${id} x${bal}` });
  }
  else if (a.type === 'erc20') {
    const bal = await pub.readContract({ address: a.address, abi: erc20Abi, functionName: 'balanceOf', args: [COMPROMISED] }).catch(() => 0n);
    if (bal > 0n) calls.push({ to: getAddress(a.address), value: 0n, data: encodeFunctionData({ abi: erc20Abi, functionName: 'transfer', args: [DEST, bal] }), label: `erc20 ${a.symbol || ''} ${a.address}` });
  }
  else if (a.type === 'call') calls.push({ to: getAddress(a.to), value: BigInt(a.value || 0), data: a.data, label: `raw call ${a.to}` });
  else if (a.type === 'native') { const bal = await pub.getBalance({ address: COMPROMISED }); if (bal > 0n) calls.push({ to: DEST, value: bal, data: '0x', label: `native ${formatEther(bal)}` }); }
}
console.log(`total calls ${calls.length}, batch size ${batchSize}, batches ${Math.ceil(calls.length / batchSize)}`);

const overrides = {
  [COMPROMISED]: { code: concat(['0xef0100', DELEGATE]) },
  [DELEGATE]: { code: '0x' + runtime },
  [RESCUER]: { balance: '0x' + (10n ** 18n).toString(16) },
};

let failedBatches = 0, totalGas = 0n;
for (let b = 0; b * batchSize < calls.length; b++) {
  const chunk = calls.slice(b * batchSize, (b + 1) * batchSize);
  const data = encodeFunctionData({ abi: delegateAbi, functionName: 'execute', args: [chunk.map(c => ({ to: c.to, value: c.value, data: c.data })), true] });
  const res = await pub.request({ method: 'eth_simulateV1', params: [{
    validation: false, traceTransfers: true,
    blockStateCalls: [{ stateOverrides: overrides, calls: [{ from: RESCUER, to: COMPROMISED, data, gas: '0x1E84800' }] }],
  }, 'latest'] });
  const call = res[0].calls[0];
  const ok = call.status === '0x1';
  const gas = BigInt(call.gasUsed); totalGas += gas;
  if (!ok) failedBatches++;
  console.log(`batch ${b}: ${chunk.length} calls, ${ok ? 'SUCCESS' : 'REVERT'}  gasUsed ${gas}`);
  if (!ok) { console.log('  error', JSON.stringify(call.error)); continue; }
  for (const log of call.logs || []) {
    try {
      const ev = decodeEventLog({ abi: eventsAbi, data: log.data, topics: log.topics });
      if (ev.eventName === 'Executed' && !ev.args.ok) console.log(`  Executed #${ev.args.index} failed: ${chunk[Number(ev.args.index)]?.label}`);
    } catch {}
  }
}
console.log(`simulated ${Math.ceil(calls.length / batchSize)} batches, failed ${failedBatches}, total gas ${totalGas}`);
process.exit(failedBatches ? 1 : 0);
