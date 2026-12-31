import type { RankedScanFinding } from '../api';
import type { ScanInputType } from '../shared/detect';

export interface HumanFindingSummary {
  title: string;
  category:
    | 'Data Leaks'
    | 'Old & Deleted Pages'
    | 'Public Accounts'
    | 'Website Trust & Safety'
    | 'Phone & Location'
    | 'Server & Hosting';
  urgencyLabel: 'Watch out' | 'Worth a peek' | 'Small tip' | 'Good to know';
  urgencyTone: 'danger' | 'warning' | 'info' | 'neutral';
  plainSummary: string;
  actionAdvice: string;
  isTechSetting: boolean;
  technicalCode: string;
}

export interface HumanReportCounts {
  needsAttention: number;
  worthChecking: number;
  goodToKnow: number;
  handled: number;
  total: number;
  headline: string;
  subtitle: string;
}

export const FRIENDLY_TARGET_LABELS: Record<ScanInputType, string> = {
  domain: 'Website',
  email: 'Email address',
  username: 'Username',
  phone: 'Phone number',
  ip: 'Server IP',
};

export const FRIENDLY_TARGET_PLACEHOLDERS: Record<ScanInputType | 'auto', string> = {
  auto: 'Email, @username, phone, or site…',
  domain: 'Type any website, like example.com',
  email: 'Type an email, like alex@example.com',
  username: 'Type a username, like octocat',
  phone: 'Phone with code, like +14155552671',
  ip: 'Public server IP, like 8.8.8.8',
};

export const FRIENDLY_STATUS_LABELS: Record<string, string> = {
  open: 'To check',
  accepted: 'Looks fine to me',
  fixed: 'Sorted out',
  unknown: 'Could not reach',
  unconfirmed: 'Unconfirmed',
};

const TYPE_CATALOG: Record<string, Omit<HumanFindingSummary, 'technicalCode'>> = {
  breach_record_exposed: {
    title: 'Popped up in an old data leak',
    category: 'Data Leaks',
    urgencyLabel: 'Watch out',
    urgencyTone: 'danger',
    plainSummary: 'This email or website appeared in a known public data breach list.',
    actionAdvice: 'If this is yours or a friend’s email, change that password right away and turn on two-step sign-in.',
    isTechSetting: false,
  },
  email_breach_none: {
    title: 'No leaked passwords found in public breach lists',
    category: 'Data Leaks',
    urgencyLabel: 'Good to know',
    urgencyTone: 'neutral',
    plainSummary: 'Good news — this email did not match any public breach datasets we checked.',
    actionAdvice: 'Still keep unique passwords and two-factor sign-in turned on for important accounts.',
    isTechSetting: false,
  },
  email_breach_unknown: {
    title: 'Could not reach the breach check service right now',
    category: 'Data Leaks',
    urgencyLabel: 'Small tip',
    urgencyTone: 'info',
    plainSummary: 'The public breach lookup timed out or asked to slow down during this check.',
    actionAdvice: 'Try checking again in a minute if you want to verify past data leaks.',
    isTechSetting: false,
  },
  paste_leak_mention: {
    title: 'Mentioned on a public text-sharing site',
    category: 'Data Leaks',
    urgencyLabel: 'Watch out',
    urgencyTone: 'danger',
    plainSummary: 'People sometimes dump leaked lists, notes, or private snippets onto public paste sites.',
    actionAdvice: 'Open the link carefully to see why it appeared and request removal if personal details are showing.',
    isTechSetting: false,
  },
  wayback_leaked_file: {
    title: 'Old sensitive file still sitting in web archives',
    category: 'Old & Deleted Pages',
    urgencyLabel: 'Watch out',
    urgencyTone: 'danger',
    plainSummary: 'A backup, config file, or private-looking link from the past was saved by the Internet Archive.',
    actionAdvice: 'Make sure that file is deleted from the live website and change any passwords or keys inside it.',
    isTechSetting: false,
  },
  wayback_archived_page: {
    title: 'Older copy of this page saved online',
    category: 'Old & Deleted Pages',
    urgencyLabel: 'Good to know',
    urgencyTone: 'neutral',
    plainSummary: 'Anyone can view older snapshots of this page in the Internet Archive Time Machine.',
    actionAdvice: 'Peek at the old snapshots to see if outdated contact info or old posts are still viewable.',
    isTechSetting: false,
  },
  wayback_check_unknown: {
    title: 'Time Machine archive did not respond in time',
    category: 'Old & Deleted Pages',
    urgencyLabel: 'Small tip',
    urgencyTone: 'info',
    plainSummary: 'The Internet Archive was busy during this quick check.',
    actionAdvice: 'Try the Time Machine tab in a minute to load old snapshots directly.',
    isTechSetting: false,
  },
  domain_site_profile: {
    title: 'Public website preview & title',
    category: 'Website Trust & Safety',
    urgencyLabel: 'Good to know',
    urgencyTone: 'neutral',
    plainSummary: 'This is the headline and preview anyone sees when opening this website.',
    actionAdvice: 'Check if the title and description match who claims to run the site.',
    isTechSetting: false,
  },
  domain_favicon_hash: {
    title: 'Website logo fingerprint',
    category: 'Website Trust & Safety',
    urgencyLabel: 'Good to know',
    urgencyTone: 'neutral',
    plainSummary: 'The small browser tab icon can reveal other websites using the same logo or template.',
    actionAdvice: 'Helpful for spotting lookalike or sister sites connected to this brand.',
    isTechSetting: false,
  },
  tls_san_domains: {
    title: 'Other websites sharing the same security lock',
    category: 'Website Trust & Safety',
    urgencyLabel: 'Good to know',
    urgencyTone: 'neutral',
    plainSummary: 'Related websites or subdomains are often listed together on the same HTTPS lock certificate.',
    actionAdvice: 'Useful for seeing what sister websites are hosted alongside this one.',
    isTechSetting: false,
  },
  bimi_record: {
    title: 'Official verified email brand logo (BIMI)',
    category: 'Website Trust & Safety',
    urgencyLabel: 'Good to know',
    urgencyTone: 'neutral',
    plainSummary: 'This domain sets an official logo so email apps can show who really sent a message.',
    actionAdvice: 'A good sign that the site cares about preventing fake lookalike emails.',
    isTechSetting: true,
  },
  bimi_missing: {
    title: 'No verified brand logo set for emails (BIMI)',
    category: 'Website Trust & Safety',
    urgencyLabel: 'Good to know',
    urgencyTone: 'neutral',
    plainSummary: 'Most sites do not set up an official BIMI brand logo in email inboxes—completely normal.',
    actionAdvice: 'Optional brand enhancement for companies that send lots of newsletters or receipts.',
    isTechSetting: true,
  },
  email_gravatar_public: {
    title: 'Public Gravatar photo or name linked to this email',
    category: 'Public Accounts',
    urgencyLabel: 'Worth a peek',
    urgencyTone: 'warning',
    plainSummary: 'Anyone who knows this email can see the linked Gravatar avatar, display name, or bio.',
    actionAdvice: 'Open the card to see what name or photo shows up—or hide it on Gravatar if it is yours.',
    isTechSetting: false,
  },
  email_gravatar_none: {
    title: 'No public Gravatar profile tied to this email',
    category: 'Public Accounts',
    urgencyLabel: 'Good to know',
    urgencyTone: 'neutral',
    plainSummary: 'No public avatar or bio popped up on Gravatar for this address.',
    actionAdvice: 'Nothing to do here.',
    isTechSetting: false,
  },
  email_gravatar_unknown: {
    title: 'Could not reach the Gravatar photo check right now',
    category: 'Public Accounts',
    urgencyLabel: 'Small tip',
    urgencyTone: 'info',
    plainSummary: 'The public avatar check timed out during this lookup.',
    actionAdvice: 'Try checking again in a moment.',
    isTechSetting: false,
  },
  email_role_address: {
    title: 'Shared inbox address (not a personal mailbox)',
    category: 'Public Accounts',
    urgencyLabel: 'Good to know',
    urgencyTone: 'neutral',
    plainSummary: 'Addresses like info@ or support@ usually go to a whole team rather than one person.',
    actionAdvice: 'Keep in mind multiple people at that company might read messages sent here.',
    isTechSetting: false,
  },
  email_exposed: {
    title: 'Email address listed publicly online',
    category: 'Data Leaks',
    urgencyLabel: 'Worth a peek',
    urgencyTone: 'warning',
    plainSummary: 'This email address showed up directly on a public web page or document.',
    actionAdvice: 'Make sure that email is meant to be public, since spammers scrape public addresses.',
    isTechSetting: false,
  },
  subdomain_exposed: {
    title: 'Hidden or extra web section discovered',
    category: 'Website Trust & Safety',
    urgencyLabel: 'Worth a peek',
    urgencyTone: 'warning',
    plainSummary: 'Another address under this website (like a portal or staging page) was spotted publicly.',
    actionAdvice: 'Check if it is supposed to be public or an old test page left behind.',
    isTechSetting: false,
  },
  domain_registered: {
    title: 'Website registration record',
    category: 'Website Trust & Safety',
    urgencyLabel: 'Good to know',
    urgencyTone: 'neutral',
    plainSummary: 'Shows basic public registration details for who manages this website name.',
    actionAdvice: 'Handy for checking how long a site has existed.',
    isTechSetting: true,
  },
  username_profile_found: {
    title: 'Public profile found using this username',
    category: 'Public Accounts',
    urgencyLabel: 'Good to know',
    urgencyTone: 'neutral',
    plainSummary: 'An active public account with this exact handle showed up on this site.',
    actionAdvice: 'Click the link or Highlights card to check if it belongs to the same person.',
    isTechSetting: false,
  },
  username_no_matches: {
    title: 'Did not spot this username on major public sites',
    category: 'Public Accounts',
    urgencyLabel: 'Good to know',
    urgencyTone: 'neutral',
    plainSummary: 'None of the checked social or developer platforms had a public page for this exact name.',
    actionAdvice: 'They may use a slightly different spelling, numbers, or keep accounts private.',
    isTechSetting: false,
  },
  username_check_unknown: {
    title: 'One site did not answer our username check',
    category: 'Public Accounts',
    urgencyLabel: 'Small tip',
    urgencyTone: 'info',
    plainSummary: 'A platform temporarily blocked or slowed down automated profile lookups.',
    actionAdvice: 'Check that site directly in your browser if you want to be sure.',
    isTechSetting: true,
  },
  phone_invalid: {
    title: 'Phone number format looks incomplete',
    category: 'Phone & Location',
    urgencyLabel: 'Small tip',
    urgencyTone: 'info',
    plainSummary: 'This number did not match a complete international phone format.',
    actionAdvice: 'Include the country code (like +1 for US/Canada) and try again.',
    isTechSetting: false,
  },
  phone_region_intel: {
    title: 'Phone country & area code info',
    category: 'Phone & Location',
    urgencyLabel: 'Good to know',
    urgencyTone: 'neutral',
    plainSummary: 'Shows the country and region that match this phone number format.',
    actionAdvice: 'Handy for spotting whether an unknown caller is local or calling from overseas.',
    isTechSetting: false,
  },
  phone_web_mention: {
    title: 'Phone number posted on public web pages',
    category: 'Phone & Location',
    urgencyLabel: 'Worth a peek',
    urgencyTone: 'warning',
    plainSummary: 'Public websites, business listings, or directories mention this phone number.',
    actionAdvice: 'Check the pages to see who is linked to this number or ask sites to remove your own number.',
    isTechSetting: false,
  },
  phone_search_unknown: {
    title: 'Public web phone search timed out',
    category: 'Phone & Location',
    urgencyLabel: 'Small tip',
    urgencyTone: 'info',
    plainSummary: 'Public search indexes took too long to answer right now.',
    actionAdvice: 'Try checking again in a moment.',
    isTechSetting: false,
  },
  phone_caller_id_unverified: {
    title: 'Private caller name is not publicly listed',
    category: 'Phone & Location',
    urgencyLabel: 'Good to know',
    urgencyTone: 'neutral',
    plainSummary: 'Free public web tools cannot read private telecom carrier subscriber databases.',
    actionAdvice: 'If the number is spam, block it on your phone or search the public web links above.',
    isTechSetting: false,
  },
  ip_profile_intel: {
    title: 'Internet provider & city location',
    category: 'Server & Hosting',
    urgencyLabel: 'Good to know',
    urgencyTone: 'neutral',
    plainSummary: 'Shows which company (like Google, Amazon, or a home ISP) owns this address and its approximate region.',
    actionAdvice: 'Useful for checking what company hosts a site or where a connection comes from.',
    isTechSetting: false,
  },
  ip_lookup_unknown: {
    title: 'Provider lookup did not answer right now',
    category: 'Server & Hosting',
    urgencyLabel: 'Small tip',
    urgencyTone: 'info',
    plainSummary: 'Public registry lookups for this server address timed out.',
    actionAdvice: 'Try checking again in a minute.',
    isTechSetting: false,
  },
  ip_shodan_unknown: {
    title: 'Public server index did not respond right now',
    category: 'Server & Hosting',
    urgencyLabel: 'Small tip',
    urgencyTone: 'info',
    plainSummary: 'The public port index could not be reached during this check.',
    actionAdvice: 'Try again shortly.',
    isTechSetting: true,
  },
  ip_open_ports: {
    title: 'Open network services visible from the internet',
    category: 'Server & Hosting',
    urgencyLabel: 'Worth a peek',
    urgencyTone: 'warning',
    plainSummary: 'Public scanners see specific server connections responding at this address.',
    actionAdvice: 'If this is your server, close any services you do not need open to strangers.',
    isTechSetting: true,
  },
  ip_known_cve: {
    title: 'Server software may need security updates',
    category: 'Server & Hosting',
    urgencyLabel: 'Watch out',
    urgencyTone: 'danger',
    plainSummary: 'Public indexes spotted software versions on this server that have known security fixes available.',
    actionAdvice: 'Let the site or server owner know so they can install updates.',
    isTechSetting: true,
  },
  dns_a: {
    title: 'Website main server address (IPv4)',
    category: 'Server & Hosting',
    urgencyLabel: 'Good to know',
    urgencyTone: 'neutral',
    plainSummary: 'The numeric internet address where this website lives.',
    actionAdvice: 'No action needed.',
    isTechSetting: true,
  },
  dns_aaaa: {
    title: 'Website modern server address (IPv6)',
    category: 'Server & Hosting',
    urgencyLabel: 'Good to know',
    urgencyTone: 'neutral',
    plainSummary: 'The newer-style internet address used by this website.',
    actionAdvice: 'No action needed.',
    isTechSetting: true,
  },
  dns_ns: {
    title: 'Website domain host (Nameserver)',
    category: 'Server & Hosting',
    urgencyLabel: 'Good to know',
    urgencyTone: 'neutral',
    plainSummary: 'Shows which company manages this website’s address settings.',
    actionAdvice: 'No action needed.',
    isTechSetting: true,
  },
  dns_mx: {
    title: 'Company handling email for this domain',
    category: 'Website Trust & Safety',
    urgencyLabel: 'Good to know',
    urgencyTone: 'neutral',
    plainSummary: 'Shows which email service receives mail sent to @this-website.',
    actionAdvice: 'Can tell you if the site uses Google Workspace, Microsoft, or another provider.',
    isTechSetting: true,
  },
  dns_wildcard_detected: {
    title: 'Catch-all web addresses turned on',
    category: 'Website Trust & Safety',
    urgencyLabel: 'Small tip',
    urgencyTone: 'info',
    plainSummary: 'Any made-up address before this domain still routes to the site.',
    actionAdvice: 'Site owners sometimes turn this off to keep unused addresses tidy.',
    isTechSetting: true,
  },
  dns_no_wildcard: {
    title: 'No catch-all subdomain trick active',
    category: 'Website Trust & Safety',
    urgencyLabel: 'Good to know',
    urgencyTone: 'neutral',
    plainSummary: 'Only real sub-pages on this domain respond.',
    actionAdvice: 'Nothing to do.',
    isTechSetting: true,
  },
  spf_missing: {
    title: 'Missing anti-spoofing rule for outgoing email (SPF)',
    category: 'Website Trust & Safety',
    urgencyLabel: 'Worth a peek',
    urgencyTone: 'warning',
    plainSummary: 'Scammers may find it easier to send fake emails pretending to be from this website.',
    actionAdvice: 'Site owners can add a simple SPF record with their email provider.',
    isTechSetting: true,
  },
  spf_multiple: {
    title: 'Conflicting outgoing email rules (multiple SPF records)',
    category: 'Website Trust & Safety',
    urgencyLabel: 'Worth a peek',
    urgencyTone: 'warning',
    plainSummary: 'There are two SPF records instead of one, which confuses spam filters.',
    actionAdvice: 'Site owners should combine them into a single SPF record.',
    isTechSetting: true,
  },
  spf_permissive: {
    title: 'Weak anti-spoofing email rule (SPF)',
    category: 'Website Trust & Safety',
    urgencyLabel: 'Watch out',
    urgencyTone: 'danger',
    plainSummary: 'The domain’s email rule is set too loosely, which helps spoofed emails slip through.',
    actionAdvice: 'Tighten the domain SPF rule so unauthorized senders are rejected.',
    isTechSetting: true,
  },
  spf_neutral: {
    title: 'Soft email spoofing rule (SPF)',
    category: 'Website Trust & Safety',
    urgencyLabel: 'Small tip',
    urgencyTone: 'info',
    plainSummary: 'The site uses a lenient SPF rule instead of flagging unauthorized senders.',
    actionAdvice: 'Site owners can tighten it once all real senders are listed.',
    isTechSetting: true,
  },
  spf_policy: {
    title: 'Email sender protection is turned on (SPF)',
    category: 'Website Trust & Safety',
    urgencyLabel: 'Good to know',
    urgencyTone: 'neutral',
    plainSummary: 'This website tells inbox providers which servers are allowed to send email for it.',
    actionAdvice: 'Good sign—nothing to fix.',
    isTechSetting: true,
  },
  dmarc_missing: {
    title: 'No fake-email blocking policy (DMARC)',
    category: 'Website Trust & Safety',
    urgencyLabel: 'Worth a peek',
    urgencyTone: 'warning',
    plainSummary: 'Without DMARC, scammers can more easily impersonate this website’s email address.',
    actionAdvice: 'Be extra careful with emails claiming to be from this site unless verified.',
    isTechSetting: true,
  },
  dmarc_monitor_only: {
    title: 'Fake-email blocking is in test mode only',
    category: 'Website Trust & Safety',
    urgencyLabel: 'Worth a peek',
    urgencyTone: 'warning',
    plainSummary: 'The domain monitors suspicious lookalike emails but does not block them yet.',
    actionAdvice: 'Site owners can switch DMARC from monitor mode to quarantine or reject.',
    isTechSetting: true,
  },
  dmarc_invalid: {
    title: 'Broken fake-email policy (DMARC)',
    category: 'Website Trust & Safety',
    urgencyLabel: 'Worth a peek',
    urgencyTone: 'warning',
    plainSummary: 'The site has a DMARC entry, but its syntax looks invalid so inboxes ignore it.',
    actionAdvice: 'Site owners should fix the formatting in their DNS settings.',
    isTechSetting: true,
  },
  dmarc_policy: {
    title: 'Fake-email blocking policy is active (DMARC)',
    category: 'Website Trust & Safety',
    urgencyLabel: 'Good to know',
    urgencyTone: 'neutral',
    plainSummary: 'This site actively tells email apps to reject fake messages using its name.',
    actionAdvice: 'Good sign—nothing to fix.',
    isTechSetting: true,
  },
  dkim_not_found: {
    title: 'Could not spot an email digital stamp (DKIM)',
    category: 'Website Trust & Safety',
    urgencyLabel: 'Small tip',
    urgencyTone: 'info',
    plainSummary: 'No common email signature key was visible under standard names.',
    actionAdvice: 'May simply use a custom provider name.',
    isTechSetting: true,
  },
  dkim_selector: {
    title: 'Email digital signature stamp found (DKIM)',
    category: 'Website Trust & Safety',
    urgencyLabel: 'Good to know',
    urgencyTone: 'neutral',
    plainSummary: 'The site uses cryptographic stamps so inboxes can confirm emails are real.',
    actionAdvice: 'Good sign—nothing to fix.',
    isTechSetting: true,
  },
  dkim_revoked: {
    title: 'Retired email signature key still listed',
    category: 'Website Trust & Safety',
    urgencyLabel: 'Good to know',
    urgencyTone: 'neutral',
    plainSummary: 'An older email signing key was marked inactive.',
    actionAdvice: 'Normal when a site rotates old email keys.',
    isTechSetting: true,
  },
  caa_missing: {
    title: 'No restriction on who can issue HTTPS certificates',
    category: 'Website Trust & Safety',
    urgencyLabel: 'Small tip',
    urgencyTone: 'info',
    plainSummary: 'This website hasn’t listed a specific company allowed to issue its lock certificates.',
    actionAdvice: 'Optional hardening tip for website owners.',
    isTechSetting: true,
  },
  caa_record: {
    title: 'Allowed HTTPS certificate issuer is locked in (CAA)',
    category: 'Website Trust & Safety',
    urgencyLabel: 'Good to know',
    urgencyTone: 'neutral',
    plainSummary: 'Only approved certificate companies can issue HTTPS locks for this site.',
    actionAdvice: 'Good sign—nothing to fix.',
    isTechSetting: true,
  },
  dnssec_enabled: {
    title: 'Domain tamper lock (DNSSEC) is active',
    category: 'Website Trust & Safety',
    urgencyLabel: 'Good to know',
    urgencyTone: 'neutral',
    plainSummary: 'This domain cryptographically signs its address records so they cannot be spoofed in transit.',
    actionAdvice: 'Good sign—nothing to fix.',
    isTechSetting: true,
  },
  dnssec_missing: {
    title: 'Domain tamper lock (DNSSEC) is not turned on',
    category: 'Website Trust & Safety',
    urgencyLabel: 'Small tip',
    urgencyTone: 'info',
    plainSummary: 'Extra DNS verification isn’t enabled on this domain.',
    actionAdvice: 'Optional protection website owners can toggle in their domain registrar.',
    isTechSetting: true,
  },
  dnssec_unknown: {
    title: 'Could not check domain tamper lock (DNSSEC)',
    category: 'Website Trust & Safety',
    urgencyLabel: 'Small tip',
    urgencyTone: 'info',
    plainSummary: 'The DNSSEC check did not return a clear answer right now.',
    actionAdvice: 'No action needed.',
    isTechSetting: true,
  },
  tls_unreachable: {
    title: 'Could not check HTTPS lock connection',
    category: 'Website Trust & Safety',
    urgencyLabel: 'Worth a peek',
    urgencyTone: 'warning',
    plainSummary: 'The website did not answer on encrypted port 443 during this lookup.',
    actionAdvice: 'Make sure the site works over https:// in your browser before entering info.',
    isTechSetting: true,
  },
  tls_legacy_protocol: {
    title: 'Website accepts outdated encryption standards',
    category: 'Website Trust & Safety',
    urgencyLabel: 'Watch out',
    urgencyTone: 'danger',
    plainSummary: 'The server still allows old TLS versions that modern browsers consider weak.',
    actionAdvice: 'Site owners should upgrade to TLS 1.2 or 1.3 only.',
    isTechSetting: true,
  },
  tls_protocol: {
    title: 'Modern HTTPS lock encryption active',
    category: 'Website Trust & Safety',
    urgencyLabel: 'Good to know',
    urgencyTone: 'neutral',
    plainSummary: 'Your browser connection to this site uses up-to-date encryption.',
    actionAdvice: 'Good sign—nothing to fix.',
    isTechSetting: true,
  },
  tls_expired: {
    title: 'Website security lock certificate is expired',
    category: 'Website Trust & Safety',
    urgencyLabel: 'Watch out',
    urgencyTone: 'danger',
    plainSummary: 'Browsers will show a big security warning because this site’s HTTPS certificate expired.',
    actionAdvice: 'Avoid entering passwords or payment info until the owner renews it.',
    isTechSetting: false,
  },
  tls_expiring_soon: {
    title: 'Website security lock certificate expires soon',
    category: 'Website Trust & Safety',
    urgencyLabel: 'Worth a peek',
    urgencyTone: 'warning',
    plainSummary: 'The site’s HTTPS certificate needs renewal shortly.',
    actionAdvice: 'Site owners should make sure auto-renewal is turned on.',
    isTechSetting: true,
  },
  tls_certificate: {
    title: 'Valid HTTPS security certificate',
    category: 'Website Trust & Safety',
    urgencyLabel: 'Good to know',
    urgencyTone: 'neutral',
    plainSummary: 'This website’s padlock certificate is valid and currently in date.',
    actionAdvice: 'Good sign—nothing to fix.',
    isTechSetting: true,
  },
  tls_cert_untrusted: {
    title: 'Website security certificate is not trusted',
    category: 'Website Trust & Safety',
    urgencyLabel: 'Watch out',
    urgencyTone: 'danger',
    plainSummary: 'The HTTPS padlock is self-signed or does not match the site’s name.',
    actionAdvice: 'Be very cautious—browsers will warn visitors about a potential imposter.',
    isTechSetting: false,
  },
  http_unreachable: {
    title: 'Website did not respond to page check',
    category: 'Website Trust & Safety',
    urgencyLabel: 'Small tip',
    urgencyTone: 'info',
    plainSummary: 'Could not load HTTP headers from the site right now.',
    actionAdvice: 'Try opening the link manually if you expect a website there.',
    isTechSetting: true,
  },
  http_hsts_missing: {
    title: 'Website does not force locked HTTPS every time (HSTS)',
    category: 'Website Trust & Safety',
    urgencyLabel: 'Worth a peek',
    urgencyTone: 'warning',
    plainSummary: 'Browsers aren’t forced to always use the encrypted lock connection on repeat visits.',
    actionAdvice: 'Web admins can add an HSTS header to prevent downgrade tricks.',
    isTechSetting: true,
  },
  http_hsts_short: {
    title: 'Website HTTPS enforcement timer is short',
    category: 'Website Trust & Safety',
    urgencyLabel: 'Small tip',
    urgencyTone: 'info',
    plainSummary: 'The site uses HSTS, though for shorter than the recommended year.',
    actionAdvice: 'Optional hardening tweak for the site owner.',
    isTechSetting: true,
  },
  http_hsts_present: {
    title: 'Website always enforces locked HTTPS (HSTS)',
    category: 'Website Trust & Safety',
    urgencyLabel: 'Good to know',
    urgencyTone: 'neutral',
    plainSummary: 'Browsers automatically upgrade every visit to an encrypted padlock connection.',
    actionAdvice: 'Good sign—nothing to fix.',
    isTechSetting: true,
  },
  http_csp_missing: {
    title: 'Missing script-blocking shield on website (CSP)',
    category: 'Website Trust & Safety',
    urgencyLabel: 'Worth a peek',
    urgencyTone: 'warning',
    plainSummary: 'The site doesn’t declare a strict Content Security Policy limiting outside scripts.',
    actionAdvice: 'Site owners can add CSP rules to reduce script injection risks.',
    isTechSetting: true,
  },
  http_csp_weak: {
    title: 'Website script-blocking shield is permissive',
    category: 'Website Trust & Safety',
    urgencyLabel: 'Worth a peek',
    urgencyTone: 'warning',
    plainSummary: 'The site sets a Content Security Policy, though it allows broad inline or third-party scripts.',
    actionAdvice: 'Site owners can tighten CSP rules over time.',
    isTechSetting: true,
  },
  http_csp_present: {
    title: 'Script-blocking website shield active (CSP)',
    category: 'Website Trust & Safety',
    urgencyLabel: 'Good to know',
    urgencyTone: 'neutral',
    plainSummary: 'The site actively restricts where scripts and embeds can load from.',
    actionAdvice: 'Good sign—nothing to fix.',
    isTechSetting: true,
  },
  http_xcto_missing: {
    title: 'Browser file-type lock is not set',
    category: 'Website Trust & Safety',
    urgencyLabel: 'Small tip',
    urgencyTone: 'info',
    plainSummary: 'The server doesn’t include X-Content-Type-Options: nosniff.',
    actionAdvice: 'Minor website hygiene header for the site owner.',
    isTechSetting: true,
  },
  http_frame_protection_missing: {
    title: 'Site allows embedding inside other pages',
    category: 'Website Trust & Safety',
    urgencyLabel: 'Small tip',
    urgencyTone: 'info',
    plainSummary: 'Other websites could display this page inside an invisible frame.',
    actionAdvice: 'Site owners can restrict framing if pages handle logins or forms.',
    isTechSetting: true,
  },
  http_referrer_policy_missing: {
    title: 'Link-click privacy header not set',
    category: 'Website Trust & Safety',
    urgencyLabel: 'Small tip',
    urgencyTone: 'info',
    plainSummary: 'The site uses your browser’s default sharing when you click out to another website.',
    actionAdvice: 'Minor privacy setting for website owners.',
    isTechSetting: true,
  },
  http_referrer_policy_weak: {
    title: 'Link-click privacy header shares full page URLs',
    category: 'Website Trust & Safety',
    urgencyLabel: 'Small tip',
    urgencyTone: 'info',
    plainSummary: 'Clicking external links from this site may pass along the full page path.',
    actionAdvice: 'Site owners can switch to strict-origin-when-cross-origin.',
    isTechSetting: true,
  },
  http_permissions_policy_missing: {
    title: 'Camera/mic permission header not specified',
    category: 'Website Trust & Safety',
    urgencyLabel: 'Small tip',
    urgencyTone: 'info',
    plainSummary: 'The site leaves browser feature permissions at default settings.',
    actionAdvice: 'Minor hardening header for website owners.',
    isTechSetting: true,
  },
  http_cookie_insecure: {
    title: 'Website cookie missing strict security flags',
    category: 'Website Trust & Safety',
    urgencyLabel: 'Worth a peek',
    urgencyTone: 'warning',
    plainSummary: 'A browser cookie set by this site is missing Secure or HttpOnly flags.',
    actionAdvice: 'Site developers should add Secure and HttpOnly flags to session cookies.',
    isTechSetting: true,
  },
  security_txt_missing: {
    title: 'No public security contact file listed',
    category: 'Website Trust & Safety',
    urgencyLabel: 'Good to know',
    urgencyTone: 'neutral',
    plainSummary: 'The site doesn’t publish a /.well-known/security.txt contact page for researchers.',
    actionAdvice: 'Optional—helpful if someone needs to report a bug to the site.',
    isTechSetting: true,
  },
  security_txt_incomplete: {
    title: 'Security contact file is missing required fields',
    category: 'Website Trust & Safety',
    urgencyLabel: 'Small tip',
    urgencyTone: 'info',
    plainSummary: 'A security.txt file exists, though standard Contact or Expires fields are missing.',
    actionAdvice: 'Site owners can update /.well-known/security.txt.',
    isTechSetting: true,
  },
  security_txt_expired: {
    title: 'Security contact file needs a date refresh',
    category: 'Website Trust & Safety',
    urgencyLabel: 'Small tip',
    urgencyTone: 'info',
    plainSummary: 'The expiration date on the site’s security.txt contact file has passed.',
    actionAdvice: 'Site owners can bump the Expires date in security.txt.',
    isTechSetting: true,
  },
  security_txt_present: {
    title: 'Public security contact file published',
    category: 'Website Trust & Safety',
    urgencyLabel: 'Good to know',
    urgencyTone: 'neutral',
    plainSummary: 'This site publishes a clear way for people to report security issues.',
    actionAdvice: 'Good sign—nothing to fix.',
    isTechSetting: true,
  },
};

function titleizeSnakeCase(raw: string): string {
  return raw
    .replaceAll('_', ' ')
    .replace(/\b\w/g, (m) => m.toUpperCase());
}

export function describeFindingForHumans(finding: RankedScanFinding): HumanFindingSummary {
  const mapped = TYPE_CATALOG[finding.type];
  if (mapped) {
    return {
      ...mapped,
      technicalCode: finding.type,
    };
  }

  const lowerType = finding.type.toLowerCase();
  let category: HumanFindingSummary['category'] = 'Website Trust & Safety';
  let isTechSetting = false;
  if (lowerType.includes('breach') || lowerType.includes('leak') || lowerType.includes('paste')) {
    category = 'Data Leaks';
  } else if (lowerType.includes('wayback') || lowerType.includes('archive')) {
    category = 'Old & Deleted Pages';
  } else if (lowerType.includes('phone')) {
    category = 'Phone & Location';
  } else if (lowerType.includes('ip_') || lowerType.includes('asn') || lowerType.includes('rdap') || lowerType.includes('dns_')) {
    category = 'Server & Hosting';
    isTechSetting = lowerType.startsWith('dns_') || lowerType.startsWith('http_');
  } else if (
    lowerType.includes('username') ||
    lowerType.includes('profile') ||
    lowerType.includes('gravatar')
  ) {
    category = 'Public Accounts';
  } else if (
    lowerType.startsWith('http_') ||
    lowerType.startsWith('tls_') ||
    lowerType.startsWith('spf_') ||
    lowerType.startsWith('dmarc_') ||
    lowerType.startsWith('dkim_') ||
    lowerType.startsWith('bimi_') ||
    lowerType.startsWith('dnssec_') ||
    lowerType.startsWith('caa_') ||
    lowerType.startsWith('security_txt_')
  ) {
    isTechSetting = true;
  }

  let urgencyLabel: HumanFindingSummary['urgencyLabel'] = 'Good to know';
  let urgencyTone: HumanFindingSummary['urgencyTone'] = 'neutral';
  if (finding.severity === 'critical' || finding.severity === 'high') {
    urgencyLabel = 'Watch out';
    urgencyTone = 'danger';
  } else if (finding.severity === 'medium') {
    urgencyLabel = 'Worth a peek';
    urgencyTone = 'warning';
  } else if (finding.severity === 'low') {
    urgencyLabel = 'Small tip';
    urgencyTone = 'info';
  }

  return {
    title: titleizeSnakeCase(finding.type),
    category,
    urgencyLabel,
    urgencyTone,
    plainSummary: finding.evidence || `Publicly listed as "${finding.value}".`,
    actionAdvice: finding.fixStep,
    isTechSetting,
    technicalCode: finding.type,
  };
}

export function summarizeReportForHumans(findings: RankedScanFinding[]): HumanReportCounts {
  let needsAttention = 0;
  let worthChecking = 0;
  let goodToKnow = 0;
  let handled = 0;

  for (const f of findings) {
    if (f.status === 'fixed' || f.status === 'accepted') {
      handled += 1;
      continue;
    }
    if (f.severity === 'critical' || f.severity === 'high') {
      needsAttention += 1;
    } else if (f.severity === 'medium' || f.severity === 'low') {
      worthChecking += 1;
    } else {
      goodToKnow += 1;
    }
  }

  let headline = 'All clear — nothing weird spotted';
  let subtitle = 'Only normal public details showed up in this lookup.';
  if (needsAttention > 0) {
    headline = `Heads up — ${needsAttention} important thing${needsAttention === 1 ? '' : 's'} to check`;
    subtitle = 'We spotted leaked records, sensitive old files, or alerts you should take a look at right away.';
  } else if (worthChecking > 0) {
    headline = `Mostly chill — ${worthChecking} small thing${worthChecking === 1 ? '' : 's'} worth a peek`;
    subtitle = 'Nothing alarming turned up, though a few public settings or listings are worth checking.';
  } else if (findings.length > 0) {
    headline = `Found ${findings.length} public clue${findings.length === 1 ? '' : 's'} online`;
    subtitle = 'No urgent warnings—just normal public info anyone on the internet can see.';
  }

  return {
    needsAttention,
    worthChecking,
    goodToKnow,
    handled,
    total: findings.length,
    headline,
    subtitle,
  };
}

export function friendlyStatusLabel(status: string): string {
  return FRIENDLY_STATUS_LABELS[status] ?? status;
}

export function friendlyTargetTypeLabel(type: ScanInputType): string {
  return FRIENDLY_TARGET_LABELS[type] ?? type;
}
