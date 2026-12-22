import i18next from 'i18next';
import { initReactI18next } from 'react-i18next';
import en from './locales/en.json';
import it from './locales/it.json';
import es from './locales/es.json';
import uk from './locales/uk.json';
import cs from './locales/cs.json';
import ru from './locales/ru.json';
import { localeFromPath } from '../app/routes';

export const catalogs = { en, it, es, uk, cs, ru };

await i18next.use(initReactI18next).init({
  resources: {
    en: { translation: en },
    it: { translation: it },
    es: { translation: es },
    uk: { translation: uk },
    cs: { translation: cs },
    ru: { translation: ru },
  },
  lng: localeFromPath(typeof window === 'undefined' ? '/' : location.pathname),
  fallbackLng: 'en',
  interpolation: { escapeValue: false },
});
export default i18next;
