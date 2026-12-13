import { Activity, Cable, Gauge, Route, Settings2, ShieldCheck } from "lucide-react";
import type { LucideIcon } from "lucide-react";

export interface NavItem {
  to: string;
  label: string;
  title: string;
  icon: LucideIcon;
  end?: boolean;
}

export const navigation: readonly NavItem[] = [
  { to: "/", label: "Command Center", title: "Command Center", icon: Activity, end: true },
  { to: "/security", label: "Security Operations", title: "Security Operations", icon: ShieldCheck },
  { to: "/routes", label: "Gateway Routes", title: "Gateway Routes", icon: Route },
  { to: "/performance", label: "Performance & Analytics", title: "Performance & Analytics", icon: Gauge },
  { to: "/infrastructure", label: "Infrastructure", title: "Infrastructure & Connection", icon: Cable },
  { to: "/settings", label: "Settings", title: "Settings", icon: Settings2 },
];
