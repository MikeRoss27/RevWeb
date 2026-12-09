export function load() {
  return fetch('/api/v2/items?page=1');
}
