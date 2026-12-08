import React from 'react';
import ReactDOM from 'react-dom/client';
import { App } from './App';
import './index.css';

/**
 * The console is a single, deliberate dark theme.
 *
 * A security operations surface is looked at for long stretches, and the
 * previous light/dark switch produced half-themed pages (the shell was dark
 * while cards fell back to white). Forcing one theme keeps every surface
 * consistent; the `dark` class is applied before the first paint so there is
 * no flash of an unstyled page.
 */
function applyTheme(): void {
  document.documentElement.classList.add('dark');
  document.documentElement.style.colorScheme = 'dark';
}

applyTheme();

const container = document.getElementById('root');
if (!container) {
  throw new Error('Root element #root was not found in index.html');
}

ReactDOM.createRoot(container).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>,
);
