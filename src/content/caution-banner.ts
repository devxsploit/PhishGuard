/**
 * Minimal, dismissible Shadow DOM caution pill shown only when an unblocked
 * page exhibits Suspicious indicators alongside a credential input or insecure HTTP auth.
 */

const BANNER_HOST_ID = 'phishguard-caution-banner-host';

export function showInlineCautionBanner(payload: {
  score: number;
  reason: string;
  hostname: string;
}): void {
  if (typeof document === 'undefined' || !document.body) return;
  if (document.getElementById(BANNER_HOST_ID)) return;

  const host = document.createElement('div');
  host.id = BANNER_HOST_ID;
  host.setAttribute('data-phishguard-extension', 'true');
  host.style.cssText =
    'position:fixed;top:14px;right:14px;z-index:2147483647;max-width:340px;font-family:Inter,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;';

  const shadow = host.attachShadow({ mode: 'closed' });

  const container = document.createElement('div');
  container.style.cssText = [
    'background:#111114',
    'color:#FAFAFA',
    'border:1px solid rgba(245,158,11,0.35)',
    'border-radius:10px',
    'padding:10px 12px',
    'box-shadow:0 12px 28px rgba(0,0,0,0.45)',
    'font-size:12px',
    'line-height:1.45',
    'display:flex',
    'align-items:flex-start',
    'gap:10px',
  ].join(';');

  const dot = document.createElement('span');
  dot.style.cssText =
    'width:7px;height:7px;border-radius:50%;background:#F59E0B;margin-top:5px;flex-shrink:0;';

  const textWrap = document.createElement('div');
  textWrap.style.cssText = 'flex:1;min-width:0;';

  const title = document.createElement('div');
  title.style.cssText = 'font-weight:600;color:#FAFAFA;font-size:12px;';
  title.textContent = `Verify ${payload.hostname} (${payload.score}/100)`;

  const body = document.createElement('div');
  body.style.cssText = 'color:#A1A1AA;font-size:11.5px;margin-top:2px;';
  body.textContent = payload.reason;

  textWrap.appendChild(title);
  textWrap.appendChild(body);

  const closeBtn = document.createElement('button');
  closeBtn.type = 'button';
  closeBtn.textContent = '×';
  closeBtn.setAttribute('aria-label', 'Dismiss caution');
  closeBtn.style.cssText =
    'background:transparent;color:#71717A;border:none;font-size:16px;line-height:1;cursor:pointer;padding:0 2px;';
  closeBtn.addEventListener('click', () => host.remove());

  container.appendChild(dot);
  container.appendChild(textWrap);
  container.appendChild(closeBtn);
  shadow.appendChild(container);
  document.body.appendChild(host);
}
