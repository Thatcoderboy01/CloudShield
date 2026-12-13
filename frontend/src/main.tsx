import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter } from "react-router-dom";
import App from "./app/App";
import { GatewayIntegrationProvider } from "./hooks/GatewayIntegration";
import { PreferencesProvider } from "./hooks/Preferences";
import "./index.css";

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <BrowserRouter>
      <PreferencesProvider>
        <GatewayIntegrationProvider>
          <App />
        </GatewayIntegrationProvider>
      </PreferencesProvider>
    </BrowserRouter>
  </StrictMode>,
);
