import { isIP } from 'node:net';
import { lookup } from 'node:dns/promises';

export type NetworkSafetyCode =
  | 'INVALID_HOST'
  | 'DNS_RESOLUTION_FAILED'
  | 'NO_ADDRESSES'
  | 'NON_PUBLIC_IP'
  | 'MIXED_PUBLIC_AND_PRIVATE_IPS';

export type NetworkSafetyResult =
  | { safe: true; hostname: string; addresses: string[] }
  | { safe: false; code: NetworkSafetyCode };

type Resolver = (
  hostname: string,
) => Promise<Array<{ address: string; family: number }>>;

function ipv4ToNumber(address: string): number | null {
  const parts = address.split('.').map(Number);

  if (
    parts.length !== 4 ||
    parts.some(p => !Number.isInteger(p) || p < 0 || p > 255)
  ) return null;

  return parts.reduce((value, part) => value * 256 + part, 0);
}

function inIPv4Range(address: string, network: string, prefix: number): boolean {
  const ip = ipv4ToNumber(address);
  const base = ipv4ToNumber(network);

  if (ip === null || base === null) return true;

  const shift = 32 - prefix;
  return Math.floor(ip / 2 ** shift) === Math.floor(base / 2 ** shift);
}

function isUnsafeIPv4(address: string): boolean {
  const blockedRanges: Array<[string, number]> = [
    ['0.0.0.0', 8],
    ['10.0.0.0', 8],
    ['100.64.0.0', 10],
    ['127.0.0.0', 8],
    ['169.254.0.0', 16],
    ['172.16.0.0', 12],
    ['192.0.0.0', 24],
    ['192.0.2.0', 24],
    ['192.88.99.0', 24],
    ['192.168.0.0', 16],
    ['198.18.0.0', 15],
    ['198.51.100.0', 24],
    ['203.0.113.0', 24],
    ['224.0.0.0', 4],
    ['240.0.0.0', 4],
  ];

  return blockedRanges.some(([network, prefix]) =>
    inIPv4Range(address, network, prefix),
  );
}

function ipv6ToBigInt(address: string): bigint | null {
  const ip = address.toLowerCase().split('%')[0] ?? '';

  if (ip.includes('.')) return null;

  const halves = ip.split('::');
  if (halves.length > 2) return null;

  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length === 2 && halves[1]
    ? halves[1].split(':')
    : [];

  const missing = 8 - left.length - right.length;

  if (
    (halves.length === 1 && missing !== 0) ||
    (halves.length === 2 && missing < 1)
  ) return null;

  const groups = [
    ...left,
    ...Array(missing).fill('0'),
    ...right,
  ];

  if (
    groups.length !== 8 ||
    groups.some(group => !/^[0-9a-f]{1,4}$/u.test(group))
  ) return null;

  return groups.reduce(
    (value, group) => (value << 16n) | BigInt(`0x${group}`),
    0n,
  );
}

function inIPv6Range(
  address: bigint,
  network: bigint,
  prefix: number,
): boolean {
  const shift = BigInt(128 - prefix);
  return (address >> shift) === (network >> shift);
}

function isUnsafeIPv6(address: string): boolean {
  const ip = address.toLowerCase().split('%')[0] ?? '';
  const value = ipv6ToBigInt(ip);

  if (value === null) return true;

  const globalUnicast = inIPv6Range(value, 0x20000000000000000000000000000000n, 3);

  if (!globalUnicast) return true;

  const blockedRanges: Array<[string, number]> = [
    ['2001::', 23],
    ['2001:db8::', 32],
    ['2002::', 16],
    ['3fff::', 20],
    ['64:ff9b::', 96],
    ['64:ff9b:1::', 48],
  ];

  return blockedRanges.some(([network, prefix]) => {
    const base = ipv6ToBigInt(network);
    return base !== null && inIPv6Range(value, base, prefix);
  });
}

export function isPublicIPAddress(address: string): boolean {
  const normalized = address.split('%')[0] ?? '';
  const family = isIP(normalized);

  if (family === 4) return !isUnsafeIPv4(normalized);
  if (family === 6) return !isUnsafeIPv6(normalized);

  return false;
}

export async function validateResolvedHost(
  hostname: string,
  resolver: Resolver = async host =>
    lookup(host, { all: true, verbatim: true }),
): Promise<NetworkSafetyResult> {
  const normalized = hostname.trim().toLowerCase().replace(/\.$/u, '');

  if (
    !normalized ||
    normalized.includes('*') ||
    normalized.includes('/') ||
    isIP(normalized) !== 0
  ) {
    return { safe: false, code: 'INVALID_HOST' };
  }

  let addresses: Array<{ address: string; family: number }>;

  try {
    addresses = await resolver(normalized);
  } catch {
    return { safe: false, code: 'DNS_RESOLUTION_FAILED' };
  }

  if (addresses.length === 0) {
    return { safe: false, code: 'NO_ADDRESSES' };
  }

  const publicAddresses = addresses.filter(({ address, family }) =>
    isIP(address) === family && isPublicIPAddress(address),
  );

  if (publicAddresses.length === 0) {
    return { safe: false, code: 'NON_PUBLIC_IP' };
  }

  if (publicAddresses.length !== addresses.length) {
    return {
      safe: false,
      code: 'MIXED_PUBLIC_AND_PRIVATE_IPS',
    };
  }

  return {
    safe: true,
    hostname: normalized,
    addresses: publicAddresses.map(({ address }) => address),
  };
}
