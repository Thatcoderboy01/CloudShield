import { AnimatePresence, motion } from "framer-motion";
import { ChevronsLeft, ChevronsRight, Menu, RefreshCw, X } from "lucide-react";
import { Suspense, useEffect, useRef, useState } from "react";
import { NavLink, Outlet, useLocation } from "react-router-dom";
import { navigation } from "../../app/navigation";
import { useGateway } from "../../hooks/GatewayIntegration";
import { usePreferences } from "../../hooks/Preferences";
import { cn } from "../../lib/cn";
import { describeConnection } from "../../lib/connection";
import { fmtClock } from "../../lib/format";
import { Chip, Skeleton } from "../ui/Primitives";
import { LogoMark } from "./Logo";

const EASE = [0.22, 1, 0.36, 1] as const;

function NavList({ collapsed, onNavigate }: { collapsed: boolean; onNavigate?: () => void }) {
  return (
    <nav aria-label="Primary" className="flex flex-col gap-1">
      {navigation.map((item) => (
        <NavLink
          key={item.to}
          to={item.to}
          end={item.end}
          onClick={onNavigate}
          title={collapsed ? item.label : undefined}
          className={({ isActive }) =>
            cn(
              "group relative flex h-10 items-center gap-3 rounded-lg px-3 text-[13.5px] font-medium transition-colors",
              isActive ? "bg-blue-500/12 text-fg-1" : "text-fg-2 hover:bg-panel-2/70 hover:text-fg-1",
            )
          }
        >
          {({ isActive }) => (
            <>
              {isActive && (
                <motion.span layoutId="nav-active" transition={{ duration: 0.35, ease: EASE }}
                  className="absolute inset-y-1.5 left-0 w-[3px] rounded-full bg-blue-400" />
              )}
              <item.icon size={18} strokeWidth={1.8} className={cn("shrink-0", isActive ? "text-blue-300" : "text-fg-3 group-hover:text-fg-2")} />
              {!collapsed && <span className="truncate">{item.label}</span>}
            </>
          )}
        </NavLink>
      ))}
    </nav>
  );
}

function Brand({ collapsed }: { collapsed?: boolean }) {
  return (
    <div className="flex items-center gap-2.5">
      <LogoMark />
      {!collapsed && (
        <div className="leading-tight">
          <p className="text-[15px] font-semibold tracking-[-0.01em] text-fg-1">CloudShield</p>
          <p className="text-[11.5px] text-fg-3">API Gateway Console</p>
        </div>
      )}
    </div>
  );
}

function Topbar({ onMenu }: { onMenu: () => void }) {
  const { connectionState, lastSuccessfulHealthAt, lastSuccessfulMetricsAt, refresh, isRefreshing, deployment } = useGateway();
  const { reducedMotion } = usePreferences();
  const location = useLocation();
  const current = navigation.find((item) => (item.end ? location.pathname === item.to : location.pathname.startsWith(item.to)));
  const descriptor = describeConnection(connectionState);
  const environment = deployment.status === "available" ? deployment.metadata.environment : undefined;
  const lastRefresh = lastSuccessfulMetricsAt ?? lastSuccessfulHealthAt;

  return (
    <header className="sticky top-0 z-30 flex h-14 items-center gap-3 border-b border-line-soft bg-ink-950/80 px-4 backdrop-blur-md sm:px-6">
      <button type="button" onClick={onMenu} aria-label="Open navigation"
        className="-ml-1.5 grid size-9 place-items-center rounded-lg text-fg-2 hover:bg-panel-2 hover:text-fg-1 md:hidden">
        <Menu size={20} />
      </button>
      <div className="flex min-w-0 items-center gap-2 md:hidden"><LogoMark size={24} /></div>
      <p className="hidden truncate text-[13.5px] text-fg-3 md:block">
        CloudShield <span className="px-1.5 text-line">/</span> <span className="text-fg-1">{current?.title ?? "Not found"}</span>
      </p>

      <div className="ml-auto flex min-w-0 items-center gap-2.5">
        {environment && <Chip tone="cyan" className="hidden sm:inline-flex" title="Environment label from operator-supplied deployment metadata">{environment}</Chip>}
        <Chip tone={descriptor.tone} dot title={descriptor.detail}>
          <span className="max-sm:hidden">{descriptor.label}</span>
          <span className="sm:hidden">{connectionState === "connected" ? "Reachable" : descriptor.label.split(" ")[0]}</span>
        </Chip>
        <p className="mono hidden text-xs text-fg-3 lg:block" title="Last successful refresh">
          {lastRefresh ? `Updated ${fmtClock(lastRefresh)}` : "No successful refresh"}
        </p>
        <button type="button" onClick={() => void refresh()} disabled={isRefreshing}
          className="inline-flex h-8 items-center gap-2 rounded-lg border border-line bg-panel-2/60 px-3 text-[13px] font-medium text-fg-1 transition-colors hover:border-blue-400/60 hover:bg-panel-3 disabled:opacity-70">
          <RefreshCw size={15} className={cn(isRefreshing && !reducedMotion && "animate-spin")} />
          <span className="max-sm:sr-only">Refresh</span>
        </button>
      </div>
    </header>
  );
}

export function AppShell() {
  const location = useLocation();
  const { preferences, reducedMotion } = usePreferences();
  const [collapsed, setCollapsed] = useState(() => typeof window !== "undefined" && window.innerWidth < 1280);
  const [drawer, setDrawer] = useState(false);
  const mainRef = useRef<HTMLElement>(null);
  const menuReturn = useRef<HTMLElement | null>(null);

  useEffect(() => { setDrawer(false); mainRef.current?.focus({ preventScroll: true }); window.scrollTo(0, 0); }, [location.pathname]);
  useEffect(() => {
    if (!drawer) return;
    const onKey = (event: KeyboardEvent) => { if (event.key === "Escape") setDrawer(false); };
    window.addEventListener("keydown", onKey);
    const previous = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    return () => { window.removeEventListener("keydown", onKey); document.body.style.overflow = previous; };
  }, [drawer]);

  const openDrawer = () => { menuReturn.current = document.activeElement as HTMLElement; setDrawer(true); };
  const closeDrawer = () => { setDrawer(false); menuReturn.current?.focus(); };

  return (
    <div className="flex min-h-full">
      <div className="app-bg" aria-hidden>
        <div className={cn("app-grid", preferences.ambientGrid && !reducedMotion && "drift")} />
      </div>
      <a href="#main" className="sr-only focus:not-sr-only focus:fixed focus:left-3 focus:top-3 focus:z-50 focus:rounded-md focus:bg-blue-500 focus:px-3 focus:py-2">Skip to content</a>

      <motion.aside
        initial={false}
        animate={{ width: collapsed ? 68 : 252 }}
        transition={{ duration: reducedMotion ? 0 : 0.32, ease: EASE }}
        className="sticky top-0 z-20 hidden h-screen shrink-0 flex-col border-r border-line-soft bg-ink-900/70 px-3 py-4 backdrop-blur-md md:flex"
      >
        <div className={cn("mb-6 flex h-9 items-center", collapsed ? "justify-center" : "px-1.5")}><Brand collapsed={collapsed} /></div>
        <NavList collapsed={collapsed} />
        <div className="mt-auto">
          <button type="button" onClick={() => setCollapsed((v) => !v)} aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
            className="flex h-9 w-full items-center gap-3 rounded-lg px-3 text-[13px] text-fg-3 hover:bg-panel-2/70 hover:text-fg-1">
            {collapsed ? <ChevronsRight size={18} /> : <><ChevronsLeft size={18} /><span>Collapse</span></>}
          </button>
        </div>
      </motion.aside>

      <AnimatePresence>
        {drawer && (
          <>
            <motion.div key="scrim" className="fixed inset-0 z-40 bg-ink-950/70 backdrop-blur-sm md:hidden"
              initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} onClick={closeDrawer} aria-hidden />
            <motion.aside key="drawer" role="dialog" aria-modal="true" aria-label="Navigation"
              className="fixed inset-y-0 left-0 z-50 flex w-[min(84vw,300px)] flex-col border-r border-line bg-ink-900 px-3 py-4 md:hidden"
              initial={{ x: "-100%" }} animate={{ x: 0 }} exit={{ x: "-100%" }} transition={{ duration: reducedMotion ? 0 : 0.3, ease: EASE }}>
              <div className="mb-5 flex items-center justify-between px-1.5">
                <Brand />
                <button type="button" onClick={closeDrawer} aria-label="Close navigation" autoFocus
                  className="grid size-9 place-items-center rounded-lg text-fg-2 hover:bg-panel-2"><X size={20} /></button>
              </div>
              <NavList collapsed={false} onNavigate={() => setDrawer(false)} />
            </motion.aside>
          </>
        )}
      </AnimatePresence>

      <div className="flex min-w-0 flex-1 flex-col">
        <Topbar onMenu={openDrawer} />
        <main id="main" ref={mainRef} tabIndex={-1} className="mx-auto w-full max-w-[1680px] flex-1 px-4 pb-14 pt-6 outline-none sm:px-6 lg:px-8">
          <AnimatePresence mode="wait" initial={false}>
            <motion.div key={location.pathname}
              initial={reducedMotion ? false : { opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }}
              exit={reducedMotion ? undefined : { opacity: 0 }} transition={{ duration: reducedMotion ? 0 : 0.28, ease: EASE }}>
              <Suspense fallback={<div className="space-y-4"><Skeleton className="h-9 w-64" /><Skeleton className="h-72 w-full" /></div>}>
                <Outlet />
              </Suspense>
            </motion.div>
          </AnimatePresence>
        </main>
      </div>
    </div>
  );
}
