export type ScanInputType = 'domain' | 'email' | 'username';

export interface DetectedInput {
  type: ScanInputType;
  value: string;
}

const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
const DOMAIN_LABEL_REGEX = /^(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$/;
const USERNAME_REGEX = /^[a-zA-Z0-9._-]{1,64}$/;
const IPV4_REGEX = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

export function isPrivateIpLiteral(value: string): boolean {
  const lower = value.toLowerCase().replace(/^\[|\]$/g, '');
  if (lower === 'localhost' || lower.endsWith('.localhost') || lower === '::1') return true;
  if (lower.startsWith('fe80:') || lower.startsWith('fc') || lower.startsWith('fd')) return true;
  const ipv4 = lower.match(IPV4_REGEX);
  if (!ipv4) return false;
  const octets = ipv4.slice(1).map((n) => Number.parseInt(n, 10));
  if (octets.some((n) => n < 0 || n > 255)) return true;
  const [a, b] = octets;
  return (
    a === 0 ||
    a === 10 ||
    a === 127 ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 100 && b >= 64 && b <= 127)
  );
}

/**
 * Strip URL scheme, credentials, path, query, and port when someone pastes a URL
 * into the single scan bar (e.g. "https://example.com/about" -> "example.com").
 */
function extractHostIfUrl(raw: string): string | null {
  if (!/^https?:\/\//i.test(raw)) return null;
  try {
    const parsed = new URL(raw);
    return parsed.hostname.toLowerCase().replace(/\.+$/, '');
  } catch {
    return null;
  }
}

export function detectScanInput(rawInput: string, forcedType?: ScanInputType): DetectedInput {
  const trimmed = rawInput.trim();
  if (!trimmed) {
    throw new Error('Enter a domain, email address, or username.');
  }
  if (trimmed.length > 254) {
    throw new Error('Input is too long.');
  }

  const fromUrl = extractHostIfUrl(trimmed);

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
    if (!DOMAIN_LABEL_REGEX.test(candidate)) {
      throw new Error('Enter a valid domain like example.com.');
    }
    return { type: 'domain', value: candidate };
  }

  if (forcedType === 'username') {
    const handle = trimmed.replace(/^@+/, '');
    if (!USERNAME_REGEX.test(handle)) {
      throw new Error('Usernames may contain letters, numbers, dots, underscores, and hyphens (max 64 chars).');
    }
    return { type: 'username', value: handle };
  }

  // Auto-detect order: email -> URL/domain -> username.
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
    if (DOMAIN_LABEL_REGEX.test(fromUrl)) {
      return { type: 'domain', value: fromUrl };
    }
  }

  const lower = trimmed.toLowerCase().replace(/\.+$/, '');
  if (!trimmed.startsWith('@') && lower.includes('.') && !lower.includes(' ')) {
    if (isPrivateIpLiteral(lower)) {
      throw new Error('Private, loopback, or local addresses cannot be scanned.');
    }
    if (DOMAIN_LABEL_REGEX.test(lower)) {
      return { type: 'domain', value: lower };
    }
  }

  const handle = trimmed.replace(/^@+/, '');
  if (lower === 'localhost' || isPrivateIpLiteral(lower)) {
    throw new Error('Private, loopback, or local addresses cannot be scanned.');
  }
  if (USERNAME_REGEX.test(handle)) {
    return { type: 'username', value: handle };
  }

  throw new Error('Could not recognize input. Enter a domain (example.com), email (you@example.com), or username.');
}

export function tryDetectScanInput(rawInput: string, forcedType?: ScanInputType): DetectedInput | null {
  try {
    return detectScanInput(rawInput, forcedType);
  } catch {
    return null;
  }
}
