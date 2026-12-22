import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { App } from './App';

describe('architecture preview', () => {
  it('discloses that cryptographic operations are unavailable', () => {
    const markup = renderToStaticMarkup(<App />);

    expect(markup).toContain('<h1>PQVault</h1>');
    expect(markup).toContain('role="status"');
    expect(markup).toContain(
      'Cryptographic operations are not implemented. Do not use this preview to protect files or keys.',
    );
    expect(markup).not.toContain('<input');
    expect(markup).not.toContain('<form');
  });
});
