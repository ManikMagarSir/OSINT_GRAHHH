export type ScanInputType = 'domain' | 'email' | 'username' | 'phone' | 'ip';

export interface DetectedInput {
  type: ScanInputType;
  value: string;
}

const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
const DOMAIN_LABEL_REGEX = /^(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$/;
const USERNAME_REGEX = /^[a-zA-Z0-9._-]{1,64}$/;
const IPV4_REGEX = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
const IPV6_REGEX = /^[0-9a-f:]{2,45}$/i;

export function isValidIpv4(value: string): boolean {
  const m = value.match(IPV4_REGEX);
  if (!m) return false;
  return m.slice(1).every((n) => {
    const num = Number.parseInt(n, 10);
    return num >= 0 && num <= 255 && String(num) === n;
  });
}

export function isValidIpv6(value: string): boolean {
  const normalized = value.toLowerCase().replace(/^\[|\]$/g, '');
  if (!normalized.includes(':') || !IPV6_REGEX.test(normalized)) return false;
  const parts = normalized.split('::');
  if (parts.length > 2) return false;
  const groups = normalized.split(':').filter((g) => g.length > 0);
  if (parts.length === 1 && groups.length !== 8) return false;
  if (parts.length === 2 && groups.length > 7) return false;
  return groups.every((g) => /^[0-9a-f]{1,4}$/.test(g));
}

export function isIpLiteral(value: string): boolean {
  const lower = value.toLowerCase().replace(/^\[|\]$/g, '');
  return isValidIpv4(lower) || isValidIpv6(lower);
}

export function isPrivateIpLiteral(value: string): boolean {
  const lower = value.toLowerCase().replace(/^\[|\]$/g, '');
  if (
    lower === 'localhost' ||
    lower.endsWith('.localhost') ||
    lower === '::1' ||
    lower === '::' ||
    lower === '0.0.0.0'
  ) {
    return true;
  }
  if (lower.startsWith('::ffff:')) {
    return isPrivateIpLiteral(lower.slice('::ffff:'.length));
  }
  if (lower.startsWith('fe80:') || lower.startsWith('fc') || lower.startsWith('fd') || lower.startsWith('ff')) {
    return true;
  }
  const ipv4 = lower.match(IPV4_REGEX);
  if (!ipv4) return false;
  const octets = ipv4.slice(1).map((n) => Number.parseInt(n, 10));
  if (octets.some((n) => n < 0 || n > 255)) return true;
  const [a, b] = octets;
  return (
    a === 0 ||
    a === 10 ||
    a === 127 ||
    a >= 224 ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 198 && (b === 18 || b === 19)) ||
    (a === 100 && b >= 64 && b <= 127)
  );
}

/**
 * Normalize a phone string to canonical compact digits (with leading "+" if present).
 */
export function normalizePhoneInput(raw: string, allowAuto = false): string | null {
  const trimmed = raw.trim().replace(/^tel:/i, '').trim();
  if (!trimmed || trimmed.includes('@')) return null;
  if (IPV4_REGEX.test(trimmed)) return null;

  const hasPlus = trimmed.startsWith('+');
  const hasSeparators = /[\s()-]/.test(trimmed);
  if (!/^[+\d\s().-]+$/.test(trimmed)) return null;

  const digits = trimmed.replace(/\D/g, '');
  if (digits.length < 7 || digits.length > 15) return null;

  if (allowAuto) {
    // Auto-detect requires explicit +, phone separators, or 10-15 digits (not short numeric handles).
    if (!hasPlus && !hasSeparators && digits.length < 10) return null;
    if (!hasPlus && trimmed.includes('.')) return null;
  }

  return hasPlus ? `+${digits}` : digits;
}

/**
 * Strip URL scheme, credentials, path, query, and port when someone pastes a URL
 * into the single scan bar (e.g. "https://example.com/about" -> "example.com").
 */
function extractHostIfUrl(raw: string): string | null {
  if (!/^https?:\/\//i.test(raw)) return null;
  try {
    const parsed = new URL(raw);
    return parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
  } catch {
    return null;
  }
}

export function detectScanInput(rawInput: string, forcedType?: ScanInputType): DetectedInput {
  const trimmed = rawInput.trim();
  if (!trimmed) {
    throw new Error('Enter a domain, IP address, email, username, or phone number.');
  }
  if (trimmed.length > 254) {
    throw new Error('Input is too long.');
  }

  const fromUrl = extractHostIfUrl(trimmed);

  if (forcedType === 'ip') {
    const candidate = (fromUrl ?? trimmed).toLowerCase().replace(/^\[|\]$/g, '');
    if (!isIpLiteral(candidate)) {
      throw new Error('Enter a valid public IPv4 or IPv6 address (for example, 8.8.8.8).');
    }
    if (isPrivateIpLiteral(candidate)) {
      throw new Error('Private, loopback, or reserved IP addresses cannot be scanned.');
    }
    return { type: 'ip', value: candidate };
  }

  // Forced type path (user manually clicked type override).
  if (forcedType === 'email') {
    const email = trimmed.toLowerCase();
    if (!EMAIL_REGEX.test(email)) {
      throw new Error('Enter a valid email address like user@example.com.');
    }
    const domain = email.split('@')[1];
    if (isPrivateIpLiteral(domain)) {
      throw new Error('Private or loopback email domains cannot be scanned.');
    }
    return { type: 'email', value: email };
  }

  if (forcedType === 'domain') {
    const candidate = (fromUrl ?? trimmed).toLowerCase().replace(/\.+$/, '');
    if (isPrivateIpLiteral(candidate)) {
      throw new Error('Private, loopback, or local addresses cannot be scanned.');
    }
    if (isIpLiteral(candidate)) {
      throw new Error('IP addresses should be scanned using Public IP mode or Auto-detect.');
    }
    if (!DOMAIN_LABEL_REGEX.test(candidate)) {
      throw new Error('Enter a valid domain like example.com.');
    }
    return { type: 'domain', value: candidate };
  }

  if (forcedType === 'phone') {
    const phone = normalizePhoneInput(trimmed, false);
    if (!phone) {
      throw new Error('Enter a valid phone number (7–15 digits, e.g. +14155552671).');
    }
    return { type: 'phone', value: phone };
  }

  if (forcedType === 'username') {
    const handle = trimmed.replace(/^@+/, '');
    if (!USERNAME_REGEX.test(handle)) {
      throw new Error('Usernames may contain letters, numbers, dots, underscores, and hyphens (max 64 chars).');
    }
    return { type: 'username', value: handle };
  }

  // Auto-detect order: email -> URL/IP/domain -> bare IP -> bare domain -> phone -> username.
  if (trimmed.includes('@') && !trimmed.startsWith('@') && EMAIL_REGEX.test(trimmed.toLowerCase())) {
    const email = trimmed.toLowerCase();
    const domain = email.split('@')[1];
    if (isPrivateIpLiteral(domain)) {
      throw new Error('Private or loopback email domains cannot be scanned.');
    }
    return { type: 'email', value: email };
  }

  if (fromUrl) {
    if (isPrivateIpLiteral(fromUrl)) {
      throw new Error('Private, loopback, or local addresses cannot be scanned.');
    }
    if (isIpLiteral(fromUrl)) {
      return { type: 'ip', value: fromUrl };
    }
    if (DOMAIN_LABEL_REGEX.test(fromUrl)) {
      return { type: 'domain', value: fromUrl };
    }
  }

  const lower = trimmed.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
  if (isIpLiteral(lower)) {
    if (isPrivateIpLiteral(lower)) {
      throw new Error('Private, loopback, or reserved IP addresses cannot be scanned.');
    }
    return { type: 'ip', value: lower };
  }

  if (!trimmed.startsWith('@') && lower.includes('.') && !lower.includes(' ')) {
    if (isPrivateIpLiteral(lower)) {
      throw new Error('Private, loopback, or local addresses cannot be scanned.');
    }
    if (DOMAIN_LABEL_REGEX.test(lower)) {
      return { type: 'domain', value: lower };
    }
  }

  const autoPhone = normalizePhoneInput(trimmed, true);
  if (autoPhone) {
    return { type: 'phone', value: autoPhone };
  }

  const handle = trimmed.replace(/^@+/, '');
  if (lower === 'localhost' || isPrivateIpLiteral(lower)) {
    throw new Error('Private, loopback, or local addresses cannot be scanned.');
  }
  if (USERNAME_REGEX.test(handle)) {
    return { type: 'username', value: handle };
  }

  throw new Error(
    'Could not recognize input. Enter a domain (example.com), IP (8.8.8.8), email, username, or phone (+14155552671).',
  );
}

export function tryDetectScanInput(rawInput: string, forcedType?: ScanInputType): DetectedInput | null {
  try {
    return detectScanInput(rawInput, forcedType);
  } catch {
    return null;
  }
}
