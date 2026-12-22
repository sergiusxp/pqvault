import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { App } from './App';
import { safeDownloadName } from '../services/broker';

describe('local experimental UI', () => {
  it('renders honest privacy and release limits without external resources', () => {
    const markup = renderToStaticMarkup(<App initialPath="/en/" />);
    expect(markup).toContain('Experimental, unaudited');
    expect(markup).toContain('/en/encrypt');
    expect(markup).not.toContain('https://');
    expect(markup).not.toContain('dangerouslySetInnerHTML');
  });
  it('offers uncontrolled passwords without serializing secrets', () => {
    const markup = renderToStaticMarkup(<App initialPath="/en/encrypt" />);
    expect(markup).toContain('type="password"');
    expect(markup.match(/<input[^>]*type="password"[^>]*>/)?.[0]).not.toMatch(
      /\svalue=/,
    );
    expect(markup).toContain('64 MiB');
  });
  it('sanitizes path and reserved output names', () => {
    expect(safeDownloadName('../x\\file.html')).not.toContain('/');
    expect(safeDownloadName('CON')).toBe('pqvault-output.bin');
    expect(safeDownloadName('hello\u0000.bin')).toBe('hello_.bin');
  });
});
