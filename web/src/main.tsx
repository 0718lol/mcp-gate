import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { initAuthToken } from './api';
import { App } from './App';
import './styles.css';

initAuthToken();

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <App />
  </StrictMode>
);
