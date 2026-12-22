import { describe, expect, it } from 'vitest';
import { catalogs } from './index';
import {
  locales,
  pages,
  pageUrl,
  resolvePage,
  localeFromPath,
} from '../app/routes';
function flatten(value: object, prefix = ''): Record<string, string> {
  const result: Record<string, string> = {};
  for (const [key, raw] of Object.entries(value)) {
    const item: unknown = raw;
    const path = prefix ? `${prefix}.${key}` : key;
    if (typeof item === 'string') result[path] = item;
    else if (item && typeof item === 'object')
      Object.assign(result, flatten(item, path));
    else throw new Error('Invalid catalog value');
  }
  return result;
}
describe('six-language completeness and stable URLs', () => {
  for (const locale of locales)
    it(`has complete nonempty ${locale} text and correct routes`, () => {
      const reference = flatten(catalogs.en),
        translated = flatten(catalogs[locale]);
      expect(Object.keys(translated).sort()).toEqual(
        Object.keys(reference).sort(),
      );
      for (const [key, value] of Object.entries(translated)) {
        expect(value.trim().length, key).toBeGreaterThan(0);
        expect(value.match(/{{[^}]+}}/g) ?? []).toEqual(
          reference[key]?.match(/{{[^}]+}}/g) ?? [],
        );
      }
      for (const page of pages) {
        const url = pageUrl(page, locale);
        expect(resolvePage(url)).toBe(page);
        expect(localeFromPath(url)).toBe(locale);
      }
    });
  it('does not silently reinterpret unknown slugs', () => {
    expect(resolvePage('/it/encrypt')).toBeUndefined();
    expect(resolvePage('/xx/security')).toBeUndefined();
    expect(resolvePage('/')).toBe('home');
  });
});
