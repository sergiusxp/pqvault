import { renderToStaticMarkup } from 'react-dom/server';
import { App } from './app/App';
import i18n from './i18n';
import { localeFromPath } from './app/routes';
import { locales, pages, pageUrl, guideUrl } from './app/routes';
import { guideIds, guides, guideReference } from './content/guides';
import { catalogs } from './i18n';
import { metadata, origin } from './seo/metadata';
export async function render(path: string) {
  await i18n.changeLanguage(localeFromPath(path));
  return renderToStaticMarkup(<App initialPath={path} />);
}
export function staticModel() {
  const routes = locales.flatMap((locale) => [
    ...pages.map((page) => pageUrl(page, locale)),
    ...guideIds.map((id) => guideUrl(id, locale)),
  ]);
  const metadataByPath: Record<
    string,
    NonNullable<ReturnType<typeof metadata>>
  > = {};
  for (const path of ['/', ...routes]) {
    const meta = metadata(path);
    if (!meta) throw new Error('Missing metadata');
    metadataByPath[path] = meta;
  }
  const documents: Record<string, string> = {};
  for (const locale of locales)
    for (const id of guideIds) {
      const [title, explanation, example] = guides[locale][id],
        reference = guideReference(id);
      documents[`docs/${locale}/${id}.md`] =
        `# ${title}\n\n${explanation}\n\n## ${catalogs[locale].example}\n\n${example}\n\n${reference.name}: ${reference.url}\n\n${origin + pageUrl('docs', locale)}\n\n2026-12-22 · ${catalogs[locale].byline}\n`;
    }
  return { routes, metadataByPath, documents, origin };
}
export type StaticModel = ReturnType<typeof staticModel>;
