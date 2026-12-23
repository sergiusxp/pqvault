import { catalogs } from '../i18n';
import {
  locales,
  localeFromPath,
  pageUrl,
  resolvePage,
  guideUrl,
  resolveGuide,
} from '../app/routes';
export const origin = 'https://pqvault.sergiomeloni.com';
export function metadata(path: string) {
  const locale = localeFromPath(path),
    page = resolvePage(path),
    guide = resolveGuide(path);
  const catalog = catalogs[locale];
  if (!page) return undefined;
  const canonicalPath = guide ? guideUrl(guide, locale) : pageUrl(page, locale);
  const title = `${guide ? guides[locale][guide][0] : page === 'home' ? catalog.hero : catalog.nav[page]} | PQVault`;
  const description = guide
    ? guides[locale][guide][1].slice(0, 180)
    : `${catalog.nav[page]}. ${catalog.intro}`;
  const alternates = locales.map((language) => ({
    language,
    url: origin + (guide ? guideUrl(guide, language) : pageUrl(page, language)),
  }));
  const graph: object[] = [
    {
      '@type': 'WebSite',
      name: 'PQVault',
      url: origin + '/',
      inLanguage: locale,
    },
    {
      '@type': 'SoftwareApplication',
      name: 'PQVault',
      applicationCategory: 'SecurityApplication',
      operatingSystem: 'Web Browser',
      softwareVersion: '0.1.0-alpha',
      codeRepository: 'https://github.com/sergiusxp/pqvault',
      url: origin + pageUrl('home', locale),
      description: catalog.experimental,
      offers: { '@type': 'Offer', price: '0', priceCurrency: 'USD' },
    },
    {
      '@type': 'BreadcrumbList',
      itemListElement: [
        {
          '@type': 'ListItem',
          position: 1,
          name: 'PQVault',
          item: origin + pageUrl('home', locale),
        },
        {
          '@type': 'ListItem',
          position: 2,
          name: guide ? guides[locale][guide][0] : catalog.nav[page],
          item: origin + canonicalPath,
        },
      ],
    },
  ];
  if (guide)
    graph.push({
      '@type': 'Article',
      headline: guides[locale][guide][0],
      description,
      inLanguage: locale,
      dateModified: '2026-12-22',
      url: origin + canonicalPath,
      creativeWorkStatus: 'AI-assisted draft; editorial review pending',
    });
  return {
    locale,
    title,
    description,
    canonical: origin + canonicalPath,
    alternates,
    jsonld: { '@context': 'https://schema.org', '@graph': graph },
  };
}
import { guides } from '../content/guides';
