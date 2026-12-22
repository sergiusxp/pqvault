import en from '../i18n/locales/en.json';

export function App() {
  return (
    <main>
      <p className="stage">{en.preview.stage}</p>
      <h1>{en.product.name}</h1>
      <p>{en.product.tagline}</p>
      <p role="status">{en.preview.notice}</p>
    </main>
  );
}
