export const locales = ['en', 'it', 'es', 'uk', 'cs', 'ru'] as const;
export type Locale = (typeof locales)[number];
export const localeNames: Record<Locale, string> = {
  en: 'English',
  it: 'Italiano',
  es: 'Español',
  uk: 'Українська',
  cs: 'Čeština',
  ru: 'Русский',
};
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
const slugs: Record<Locale, Record<Page, string>> = {
  en: {
    home: '',
    encrypt: 'encrypt',
    decrypt: 'decrypt',
    keys: 'key-generator',
    verify: 'verify',
    signatures: 'signatures',
    docs: 'docs',
    security: 'security',
    about: 'about',
  },
  it: {
    home: '',
    encrypt: 'cifra-file',
    decrypt: 'decifra-file',
    keys: 'genera-chiavi',
    verify: 'verifica-file',
    signatures: 'firme-digitali',
    docs: 'documentazione',
    security: 'sicurezza',
    about: 'informazioni',
  },
  es: {
    home: '',
    encrypt: 'cifrar-archivos',
    decrypt: 'descifrar-archivos',
    keys: 'generar-claves',
    verify: 'verificar-archivos',
    signatures: 'firmas-digitales',
    docs: 'documentacion',
    security: 'seguridad',
    about: 'acerca-de',
  },
  uk: {
    home: '',
    encrypt: 'encrypt',
    decrypt: 'decrypt',
    keys: 'key-generator',
    verify: 'verify',
    signatures: 'signatures',
    docs: 'docs',
    security: 'security',
    about: 'about',
  },
  cs: {
    home: '',
    encrypt: 'sifrovani-souboru',
    decrypt: 'desifrovani-souboru',
    keys: 'generator-klicu',
    verify: 'overeni-souboru',
    signatures: 'digitalni-podpisy',
    docs: 'dokumentace',
    security: 'bezpecnost',
    about: 'o-projektu',
  },
  ru: {
    home: '',
    encrypt: 'encrypt',
    decrypt: 'decrypt',
    keys: 'key-generator',
    verify: 'verify',
    signatures: 'signatures',
    docs: 'docs',
    security: 'security',
    about: 'about',
  },
};
export function isLocale(value: string): value is Locale {
  return locales.some((locale) => locale === value);
}
export function localeFromPath(path: string): Locale {
  const candidate = path.split('/')[1] ?? '';
  return isLocale(candidate) ? candidate : 'en';
}
export function pageUrl(page: Page, locale: Locale = 'en') {
  return `/${locale}/${slugs[locale][page]}`;
}
export function resolvePage(path: string): Page | undefined {
  if (resolveGuide(path)) return 'docs';
  const locale = localeFromPath(path);
  return pages.find(
    (page) =>
      pageUrl(page, locale) === path || (path === '/' && page === 'home'),
  );
}
export function guideUrl(id: GuideId, locale: Locale) {
  return `${pageUrl('docs', locale)}/${id}`;
}
export function resolveGuide(path: string): GuideId | undefined {
  const locale = localeFromPath(path);
  return guideIds.find((id) => guideUrl(id, locale) === path);
}
import { guideIds } from '../content/guides';
import type { GuideId } from '../content/guides';
