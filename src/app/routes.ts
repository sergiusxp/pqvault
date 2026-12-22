export const pages = [
  'home',
  'encrypt',
  'decrypt',
  'keys',
  'verify',
  'signatures',
  'docs',
  'security',
  'about',
] as const;
export type Page = (typeof pages)[number];
const slugs: Record<Page, string> = {
  home: '',
  encrypt: 'encrypt',
  decrypt: 'decrypt',
  keys: 'key-generator',
  verify: 'verify',
  signatures: 'signatures',
  docs: 'docs',
  security: 'security',
  about: 'about',
};
export function pageUrl(page: Page) {
  return `/en/${slugs[page]}`;
}
export function resolvePage(path: string): Page | undefined {
  return pages.find(
    (page) => pageUrl(page) === path || (path === '/' && page === 'home'),
  );
}
