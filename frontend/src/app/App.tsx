import { lazy } from "react";
import { MotionConfig } from "framer-motion";
import { Route, Routes } from "react-router-dom";
import { AppShell } from "../components/layout/AppShell";
import { usePreferences } from "../hooks/Preferences";

const CommandCenterPage = lazy(() => import("../pages/CommandCenterPage"));
const SecurityPage = lazy(() => import("../pages/SecurityPage"));
const RoutesPage = lazy(() => import("../pages/RoutesPage"));
const PerformancePage = lazy(() => import("../pages/PerformancePage"));
const InfrastructurePage = lazy(() => import("../pages/InfrastructurePage"));
const SettingsPage = lazy(() => import("../pages/SettingsPage"));
const NotFoundPage = lazy(() => import("../pages/NotFoundPage"));

export default function App() {
  const { reducedMotion } = usePreferences();
  return (
    <MotionConfig reducedMotion={reducedMotion ? "always" : "never"}>
      <Routes>
        <Route element={<AppShell />}>
          <Route index element={<CommandCenterPage />} />
          <Route path="security" element={<SecurityPage />} />
          <Route path="routes" element={<RoutesPage />} />
          <Route path="performance" element={<PerformancePage />} />
          <Route path="infrastructure" element={<InfrastructurePage />} />
          <Route path="settings" element={<SettingsPage />} />
          <Route path="*" element={<NotFoundPage />} />
        </Route>
      </Routes>
    </MotionConfig>
  );
}
