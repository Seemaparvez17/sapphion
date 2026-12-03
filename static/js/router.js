// Hash-based routing: #/page[/id]?source=...&filters...  - filters live in the URL, so Back restores them.
export function current() {
  const h = location.hash.slice(1) || '/overview';
  const [path, qs] = h.split('?');
  const parts = path.split('/').filter(Boolean);
  return { page: parts[0] || 'overview', id: parts[1] != null ? decodeURIComponent(parts[1]) : null,
           params: Object.fromEntries(new URLSearchParams(qs || '')) };
}
export function source() { return current().params.source || 'live'; }
export function href(page, params = {}, id = null) {
  const p = { source: source(), ...params };
  for (const k of Object.keys(p)) if (p[k] === '' || p[k] == null) delete p[k];
  return '#/' + page + (id != null ? '/' + encodeURIComponent(id) : '') + '?' + new URLSearchParams(p);
}
export function go(page, params = {}, id = null) { location.hash = href(page, params, id).slice(1); }
