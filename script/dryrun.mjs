#!/usr/bin/env node
// Key-free dry run of the rescue on a LOCAL anvil fork. Nothing is sent to a live network.
// Start the fork first, pointing it at your own RPC:
//   anvil --fork-url "$RPC_URL" --hardfork prague --port 8545
// Then set the env vars (see .env.example) and run:
//   node script/dryrun.mjs [batchSize]   (default 400)
//
// It deploys RescueDelegate, writes the EIP-7702 designation (0xef0100 || delegate) directly into
// the compromised account with anvil_setCode, impersonates the rescuer, and runs every batch with
// stopOnFail=false so each failing transfer is reported instead of aborting. No real private keys needed.
//
// Required env: COMPROMISED_ADDRESS, RESCUER_ADDRESS, RESCUE_TO (all addresses; no defaults)
// Optional env: ANVIL_RPC_URL (default http://127.0.0.1:8545), ASSETS (default ./assets.json)

import { createPublicClient, createWalletClient, http, encodeFunctionData, parseAbi, decodeEventLog, formatEther, getAddress, isAddress, concat, defineChain } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = join(__dirname, '..');

function need(name) { const v = process.env[name]; if (!v) { console.error(`Missing env var ${name} (see .env.example)`); process.exit(2); } return v; }
function addr(name, v) { if (!isAddress(v)) { console.error(`${name} is not a valid address`); process.exit(2); } return getAddress(v); }

const COMPROMISED = addr('COMPROMISED_ADDRESS', need('COMPROMISED_ADDRESS'));
const RESCUER = addr('RESCUER_ADDRESS', need('RESCUER_ADDRESS'));
const DEST = addr('RESCUE_TO', need('RESCUE_TO'));
// Anvil's default test key (account #0). Public, well-known, for LOCAL anvil forks only; never fund it.
const DEPLOYER_PK = '0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80';

const ANVIL_RPC_URL = process.env.ANVIL_RPC_URL || 'http://127.0.0.1:8545';
const probe = createPublicClient({ transport: http(ANVIL_RPC_URL) });
const chainId = await probe.getChainId();
const chain = defineChain({ id: chainId, name: 'anvil-fork', nativeCurrency: { name: 'Ether', symbol: 'ETH', decimals: 18 }, rpcUrls: { default: { http: [ANVIL_RPC_URL] } } });
const pub = createPublicClient({ chain, transport: http() });
const deployer = privateKeyToAccount(DEPLOYER_PK);
const wallet = createWalletClient({ account: deployer, chain, transport: http() });

const erc20Abi = parseAbi(['function balanceOf(address) view returns (uint256)', 'function transfer(address,uint256) returns (bool)']);
const erc721Abi = parseAbi(['function transferFrom(address,address,uint256)']);
const erc1155Abi = parseAbi(['function balanceOf(address,uint256) view returns (uint256)', 'function safeTransferFrom(address,address,uint256,uint256,bytes)']);
const delegateAbi = parseAbi(['struct Call { address to; uint256 value; bytes data; }', 'function execute(Call[] calls, bool stopOnFail) payable', 'event Executed(uint256 index, address to, bool ok)']);

const batchSize = Number(process.argv[2] || process.env.BATCH_SIZE || 400);
const ASSETS_PATH = process.env.ASSETS || join(ROOT, 'assets.json');
if (!existsSync(ASSETS_PATH)) { console.error(`${ASSETS_PATH} not found (set ASSETS to your asset list)`); process.exit(2); }
const assets = JSON.parse(readFileSync(ASSETS_PATH, 'utf8'));
const art = JSON.parse(readFileSync(join(ROOT, 'out/RescueDelegate.sol/RescueDelegate.json'), 'utf8'));

// 1. deploy delegate on the fork
const dh = await wallet.deployContract({ abi: art.abi, bytecode: art.bytecode.object, args: [RESCUER] });
const drc = await pub.waitForTransactionReceipt({ hash: dh });
const delegate = drc.contractAddress;
console.log('delegate (fork)', delegate);

// 2. write the 7702 designation into the compromised EOA and fund the rescuer
await pub.request({ method: 'anvil_setCode', params: [COMPROMISED, concat(['0xef0100', delegate])] });
await pub.request({ method: 'anvil_setBalance', params: [RESCUER, '0x56BC75E2D63100000'] });
await pub.request({ method: 'anvil_impersonateAccount', params: [RESCUER] });

// 3. build calls
const calls = [];
for (const a of assets) {
  if (a.type === 'erc721') for (const id of a.tokenIds) calls.push({ to: getAddress(a.address), value: 0n, data: encodeFunctionData({ abi: erc721Abi, functionName: 'transferFrom', args: [COMPROMISED, DEST, BigInt(id)] }), label: `erc721 ${a.address} #${id}` });
  else if (a.type === 'erc1155') for (const id of a.tokenIds) {
    const bal = await pub.readContract({ address: a.address, abi: erc1155Abi, functionName: 'balanceOf', args: [COMPROMISED, BigInt(id)] }).catch(() => 0n);
    if (bal > 0n) calls.push({ to: getAddress(a.address), value: 0n, data: encodeFunctionData({ abi: erc1155Abi, functionName: 'safeTransferFrom', args: [COMPROMISED, DEST, BigInt(id), bal, '0x'] }), label: `erc1155 ${a.address} #${id} x${bal}` });
  }
  else if (a.type === 'erc20') {
    const bal = await pub.readContract({ address: a.address, abi: erc20Abi, functionName: 'balanceOf', args: [COMPROMISED] }).catch(() => 0n);
    if (bal > 0n) calls.push({ to: getAddress(a.address), value: 0n, data: encodeFunctionData({ abi: erc20Abi, functionName: 'transfer', args: [DEST, bal] }), label: `erc20 ${a.symbol || ''} ${a.address} ${bal}` });
  }
  else if (a.type === 'call') calls.push({ to: getAddress(a.to), value: BigInt(a.value || 0), data: a.data, label: `raw call ${a.to}` });
  else if (a.type === 'native') { const bal = await pub.getBalance({ address: COMPROMISED }); if (bal > 0n) calls.push({ to: DEST, value: bal, data: '0x', label: `native ${formatEther(bal)}` }); }
}
console.log(`total calls ${calls.length}, batch size ${batchSize}, batches ${Math.ceil(calls.length / batchSize)}`);

// 4. run batches, impersonated, stopOnFail=false; collect failures and gas
const failures = []; let totalGas = 0n; const report = [];
for (let b = 0; b * batchSize < calls.length; b++) {
  const chunk = calls.slice(b * batchSize, (b + 1) * batchSize);
  const data = encodeFunctionData({ abi: delegateAbi, functionName: 'execute', args: [chunk.map(c => ({ to: c.to, value: c.value, data: c.data })), false] });
  const hash = await pub.request({ method: 'eth_sendTransaction', params: [{ from: RESCUER, to: COMPROMISED, data, gas: '0x1E84800' }] }); // 32M cap
  const rc = await pub.waitForTransactionReceipt({ hash, timeout: 1_800_000, pollingInterval: 2_000 });
  let ok = 0, bad = 0;
  for (const log of rc.logs) {
    if (log.address.toLowerCase() !== COMPROMISED.toLowerCase()) continue;
    try { const ev = decodeEventLog({ abi: delegateAbi, data: log.data, topics: log.topics }); if (ev.eventName === 'Executed') { if (ev.args.ok) ok++; else { bad++; failures.push(chunk[Number(ev.args.index)].label); } } } catch {}
  }
  totalGas += rc.gasUsed;
  report.push({ batch: b, calls: chunk.length, ok, failed: bad, gasUsed: rc.gasUsed.toString(), status: rc.status });
  console.log(`batch ${b}: ${chunk.length} calls, ok ${ok}, failed ${bad}, gasUsed ${rc.gasUsed}, status ${rc.status}`);
  writeFileSync(join(ROOT, 'dryrun-report.json'), JSON.stringify({ delegate, batchSize, calls: calls.length, report, failures, totalGas: totalGas.toString(), partial: true }, null, 2));
}
console.log(`total gas ${totalGas}`);
console.log(`failures: ${failures.length}`);
failures.slice(0, 40).forEach(f => console.log('  FAIL', f));
writeFileSync(join(ROOT, 'dryrun-report.json'), JSON.stringify({ delegate, batchSize, calls: calls.length, report, failures, totalGas: totalGas.toString() }, null, 2));
console.log('wrote dryrun-report.json');
