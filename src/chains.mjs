/**
 * BNB Chain network registry and pure-JS ABI / EIP-155 helpers (zero heavy dependencies).
 */

export const BNB_CHAINS = Object.freeze({
  bsc: {
    key: 'bsc',
    name: 'BNB Smart Chain Mainnet',
    chainId: 56,
    chainIdHex: '0x38',
    symbol: 'BNB',
    rpcUrls: [
      'https://bsc-dataseed.binance.org/',
      'https://bsc-dataseed1.defibit.io/',
      'https://bsc-rpc.publicnode.com',
    ],
    wsUrls: [
      'wss://bsc-rpc.publicnode.com',
    ],
    explorer: 'https://bscscan.com',
  },
  opbnb: {
    key: 'opbnb',
    name: 'opBNB Mainnet',
    chainId: 204,
    chainIdHex: '0xcc',
    symbol: 'BNB',
    rpcUrls: [
      'https://opbnb-mainnet-rpc.bnbchain.org',
      'https://opbnb-rpc.publicnode.com',
    ],
    wsUrls: [
      'wss://opbnb-rpc.publicnode.com',
    ],
    explorer: 'https://opbnbscan.com',
  },
  'bsc-testnet': {
    key: 'bsc-testnet',
    name: 'BNB Smart Chain Testnet',
    chainId: 97,
    chainIdHex: '0x61',
    symbol: 'tBNB',
    rpcUrls: [
      'https://data-seed-prebsc-1-s1.bnbchain.org:8545',
      'https://bsc-testnet-rpc.publicnode.com',
    ],
    wsUrls: [
      'wss://bsc-testnet-rpc.publicnode.com',
    ],
    explorer: 'https://testnet.bscscan.com',
  },
});

/** Common BEP-20 tokens & popular DEX routers on BSC Mainnet for private allowance audits. */
export const BSC_AUDIT_TARGETS = Object.freeze({
  tokens: [
    { symbol: 'USDT', decimals: 18, address: '0x55d398326f99059fF775485246999027B3197955' },
    { symbol: 'USDC', decimals: 18, address: '0x8AC76a51cc950d9822D68b83fE1Ad97B32Cd580d' },
    { symbol: 'WBNB', decimals: 18, address: '0xbb4CdB9CBd36B01bD1cBaEBF2De08d9173bc095c' },
    { symbol: 'CAKE', decimals: 18, address: '0x0E09FaBB73Bd3Ade0a17ECC321fD13a19e81cE82' },
  ],
  spenders: [
    { label: 'PancakeSwap V2 Router', address: '0x10ED43C718714eb63d5aA57B78B54704E256024E' },
    { label: 'PancakeSwap Smart Router V3', address: '0x13f4EA83D0bd40E75C8222255bc855a974568Dd4' },
    { label: '1inch Aggregation Router v5', address: '0x1111111254EEB25477B68fb85Ed929f73A960582' },
  ],
  samplePublicAddress: '0x8894E0a0c962CB723c1976a4421c95949bE2D4E3', // Binance Hot Wallet (public)
});

export function getChain(chainKey = 'bsc') {
  const key = String(chainKey || 'bsc').toLowerCase();
  const chain = BNB_CHAINS[key];
  if (!chain) {
    throw new Error(`Unsupported BNB chain "${chainKey}". Valid keys: ${Object.keys(BNB_CHAINS).join(', ')}`);
  }
  return chain;
}

export function isValidEvmAddress(addr) {
  return typeof addr === 'string' && /^0x[0-9a-fA-F]{40}$/.test(addr);
}

export function padAddress32(addr) {
  if (!isValidEvmAddress(addr)) {
    throw new Error(`Invalid EVM address: ${addr}`);
  }
  return addr.slice(2).toLowerCase().padStart(64, '0');
}

export function encodeUint256(val) {
  const bi = BigInt(val);
  if (bi < 0n) throw new Error('uint256 cannot be negative');
  return bi.toString(16).padStart(64, '0');
}

/** ERC-20 / BEP-20 allowance(address owner, address spender) -> selector 0xdd62ed3e */
export function encodeAllowanceCall(owner, spender) {
  return `0xdd62ed3e${padAddress32(owner)}${padAddress32(spender)}`;
}

/** ERC-20 / BEP-20 approve(address spender, uint256 amount) -> selector 0x095ea7b3 (amount=0 revokes!) */
export function encodeApproveRevokeCall(spender) {
  return `0x095ea7b3${padAddress32(spender)}${encodeUint256(0n)}`;
}

/**
 * Build an UNSIGNED EIP-155 BEP-20 revocation transaction payload (zero private-key exposure).
 * Ready for hardware wallet / MetaMask / offline signer.
 */
export function buildUnsignedRevokeTx({ chainKey = 'bsc', tokenAddress, spenderAddress, fromAddress, nonceHex = '0x0', gasPriceHex = '0x3b9aca00' }) {
  const chain = getChain(chainKey);
  if (!isValidEvmAddress(tokenAddress)) throw new Error(`Invalid token address: ${tokenAddress}`);
  if (!isValidEvmAddress(spenderAddress)) throw new Error(`Invalid spender address: ${spenderAddress}`);
  if (fromAddress && !isValidEvmAddress(fromAddress)) throw new Error(`Invalid from address: ${fromAddress}`);
  return {
    type: 'eip155-unsigned-revoke',
    chainId: chain.chainId,
    chainIdHex: chain.chainIdHex,
    network: chain.name,
    from: fromAddress || null,
    to: tokenAddress,
    value: '0x0',
    gas: '0xea60', // 60,000 gas
    gasPrice: gasPriceHex,
    nonce: nonceHex,
    data: encodeApproveRevokeCall(spenderAddress),
    privateKeyRequired: false,
    note: 'Sign offline or in hardware wallet, then broadcast over Nym via bnb_private_broadcast_raw.',
  };
}

export function formatWeiToBnb(hexWei, decimals = 6) {
  if (!hexWei || hexWei === '0x') return '0';
  const wei = BigInt(hexWei);
  const whole = wei / 10n ** 18n;
  const frac = (wei % 10n ** 18n).toString().padStart(18, '0').slice(0, decimals);
  return `${whole.toString()}.${frac}`;
}
