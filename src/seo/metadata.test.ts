import { describe, expect, it } from 'vitest';
import { metadata, origin } from './metadata';
import { staticModel, render } from '../prerender';
import { locales, guideUrl } from '../app/routes';
import { guides } from '../content/guides';
import i18n from '../i18n';

describe('static locale SEO and education', () => {
  it('has 150 unique self-canonical routes, reciprocal alternatives and 96 localized guides', () => {
    const model = staticModel();
    expect(new Set(model.routes).size).toBe(150);
    expect(Object.keys(model.documents)).toHaveLength(96);
    const titles = new Set<string>();
    for (const path of model.routes) {
      const meta = metadata(path);
      if (!meta) throw new Error('Missing metadata');
      expect(meta.canonical).toBe(origin + path);
      expect(meta.alternates).toHaveLength(6);
      expect(meta.description.length).toBeGreaterThan(30);
      titles.add(meta.title);
      for (const alternate of meta.alternates) {
        expect(
          metadata(alternate.url.slice(origin.length))?.alternates.some(
            (item) => item.url === meta.canonical,
          ),
        ).toBe(true);
      }
    }
    expect(titles.size).toBe(150);
    expect(metadata('/')?.canonical).toBe(origin + '/en/');
    expect(metadata('/missing')).toBeUndefined();
  });
  for (const locale of locales)
    it(`prerenders ${locale} guide text without scripts or user inputs`, async () => {
      const html = await render(guideUrl('browser-encryption', locale));
      expect(html).toContain(guides[locale]['browser-encryption'][0]);
      expect(html).not.toContain('<input');
      expect(html).toContain('2026-12-22');
      await i18n.changeLanguage('en');
    });
});
