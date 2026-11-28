// The shell: grouped left sidebar with the pages this role can use, and the page itself.

import type { ComponentChildren } from "preact";
import { useEffect, useState } from "preact/hooks";
import type { Can, Session } from "./api";
import { Activity } from "./pages/activity";
import { Approvals } from "./pages/approvals";
import { Connections } from "./pages/connections";
import { People } from "./pages/people";
import { Rules } from "./pages/rules";
import { Server } from "./pages/server";
import { Servers } from "./pages/servers";
import { Start } from "./pages/start";
import { Teams } from "./pages/teams";
import { OAuthClients } from "./pages/oauth";
import { Tokens } from "./pages/tokens";
import { Link, beforeNavigate, match, navigate, useLocation } from "./router";
import { FlashBar, clearFlash } from "./ui";
import { roleText } from "./roles";

export type NavGroup = "Workspace" | "Gateway" | "Observe";

type IconName =
  | "start"
  | "approvals"
  | "connections"
  | "tokens"
  | "servers"
  | "rules"
  | "teams"
  | "people"
  | "clients"
  | "activity";

type NavItem = { href: string; label: string; group: NavGroup; icon: IconName; show: (c: Can) => boolean };

const navGroupOrder: NavGroup[] = ["Workspace", "Gateway", "Observe"];

export const navItems: NavItem[] = [
  { href: "/admin/start", label: "Start", group: "Workspace", icon: "start", show: (c) => c.use_gateway },
  { href: "/admin/approvals", label: "Approvals", group: "Workspace", icon: "approvals", show: (c) => c.decide },
  { href: "/admin/connections", label: "Connections", group: "Workspace", icon: "connections", show: (c) => c.connections },
  { href: "/admin/tokens", label: "Tokens", group: "Workspace", icon: "tokens", show: (c) => c.use_gateway || c.manage_tokens },
  { href: "/admin/servers", label: "Servers", group: "Gateway", icon: "servers", show: (c) => c.servers },
  { href: "/admin/rules", label: "Rules", group: "Gateway", icon: "rules", show: (c) => c.rules },
  { href: "/admin/teams", label: "Teams", group: "Gateway", icon: "teams", show: (c) => c.teams },
  { href: "/admin/people", label: "People", group: "Gateway", icon: "people", show: (c) => c.people },
  { href: "/admin/clients", label: "Clients", group: "Gateway", icon: "clients", show: (c) => c.manage_tokens },
  { href: "/admin/activity", label: "Activity", group: "Observe", icon: "activity", show: (c) => c.activity },
];

function BrandMark() {
  return (
    <svg class="brand-mark" viewBox="0 0 64 64" width="24" height="24" aria-hidden="true">
      <defs>
        <linearGradient id="privo-mark-g" x1="0" y1="0" x2="1" y2="1">
          <stop offset="0" stop-color="#ff7a59" />
          <stop offset=".55" stop-color="#ffa94d" />
          <stop offset="1" stop-color="#ffc145" />
        </linearGradient>
      </defs>
      <rect width="64" height="64" rx="16" fill="url(#privo-mark-g)" />
      <path d="M24 46V18h10a9 9 0 010 18H24" fill="none" stroke="#fff" stroke-width="6" stroke-linecap="round" stroke-linejoin="round" />
    </svg>
  );
}

function NavIcon({ name }: { name: IconName }) {
  switch (name) {
    case "start":
      return (
        <svg class="nav-ic" viewBox="0 0 24 24" aria-hidden="true">
          <path d="M13 2L4 14h7l-1 8 9-12h-7l1-8z" />
        </svg>
      );
    case "approvals":
      return (
        <svg class="nav-ic" viewBox="0 0 24 24" aria-hidden="true">
          <path d="M12 3l7 3v5c0 5-3 8.5-7 10-4-1.5-7-5-7-10V6l7-3z" />
          <path d="M9 12l2 2 4-4" />
        </svg>
      );
    case "connections":
      return (
        <svg class="nav-ic" viewBox="0 0 24 24" aria-hidden="true">
          <path d="M10 14a4 4 0 005.6 0l2.8-2.8a4 4 0 00-5.6-5.6L11.2 7" />
          <path d="M14 10a4 4 0 00-5.6 0l-2.8 2.8a4 4 0 005.6 5.6L12.8 17" />
        </svg>
      );
    case "tokens":
      return (
        <svg class="nav-ic" viewBox="0 0 24 24" aria-hidden="true">
          <circle cx="8" cy="15" r="4" />
          <path d="M10.8 12.2L20 3M16 7l3 3M13.5 9.5l2.5 2.5" />
        </svg>
      );
    case "servers":
      return (
        <svg class="nav-ic" viewBox="0 0 24 24" aria-hidden="true">
          <rect x="3" y="4" width="18" height="7" rx="2" />
          <rect x="3" y="13" width="18" height="7" rx="2" />
          <path d="M7 7.5h.01M7 16.5h.01" />
        </svg>
      );
    case "rules":
      return (
        <svg class="nav-ic" viewBox="0 0 24 24" aria-hidden="true">
          <path d="M4 6h16M4 12h16M4 18h16" />
          <circle cx="9" cy="6" r="2" />
          <circle cx="15" cy="12" r="2" />
          <circle cx="11" cy="18" r="2" />
        </svg>
      );
    case "teams":
      return (
        <svg class="nav-ic" viewBox="0 0 24 24" aria-hidden="true">
          <rect x="3" y="3" width="7" height="7" rx="1.5" />
          <rect x="14" y="3" width="7" height="7" rx="1.5" />
          <rect x="3" y="14" width="7" height="7" rx="1.5" />
          <rect x="14" y="14" width="7" height="7" rx="1.5" />
        </svg>
      );
    case "people":
      return (
        <svg class="nav-ic" viewBox="0 0 24 24" aria-hidden="true">
          <circle cx="9" cy="8" r="3.5" />
          <path d="M3 19.5c0-3 2.7-5 6-5s6 2 6 5" />
          <path d="M16 5.5a3 3 0 010 5.5M18 14.8c2 .6 3.5 2.2 3.5 4.7" />
        </svg>
      );
    case "clients":
      return (
        <svg class="nav-ic" viewBox="0 0 24 24" aria-hidden="true">
          <rect x="3" y="4" width="18" height="16" rx="2" />
          <path d="M7 9l3 3-3 3M13 15h4" />
        </svg>
      );
    case "activity":
      return (
        <svg class="nav-ic" viewBox="0 0 24 24" aria-hidden="true">
          <path d="M3 12h4l2.5-6 4 12 2.5-6H21" />
        </svg>
      );
  }
}

export type PageProps = { session: Session; loc: string };

type Route = { pattern: string; allowed: (c: Can) => boolean; render: (p: PageProps, params: Record<string, string>) => ComponentChildren };

const routes: Route[] = [
  { pattern: "/admin/start", allowed: (c) => c.use_gateway, render: (p) => <Start {...p} /> },
  { pattern: "/admin/teams", allowed: (c) => c.teams, render: (p) => <Teams {...p} /> },
  { pattern: "/admin/servers", allowed: (c) => c.servers, render: (p) => <Servers {...p} /> },
  { pattern: "/admin/servers/:alias", allowed: (c) => c.servers, render: (p, m) => <Server {...p} alias={m.alias ?? ""} /> },
  { pattern: "/admin/rules", allowed: (c) => c.rules, render: (p) => <Rules {...p} /> },
  { pattern: "/admin/people", allowed: (c) => c.people, render: (p) => <People {...p} /> },
  { pattern: "/admin/tokens", allowed: (c) => c.use_gateway || c.manage_tokens, render: (p) => <Tokens {...p} /> },
  { pattern: "/admin/clients", allowed: (c) => c.manage_tokens, render: (p) => <OAuthClients {...p} /> },
  { pattern: "/admin/activity", allowed: (c) => c.activity, render: (p) => <Activity {...p} /> },
  { pattern: "/admin/approvals", allowed: (c) => c.decide, render: (p) => <Approvals {...p} /> },
  { pattern: "/admin/connections", allowed: (c) => c.connections, render: (p) => <Connections {...p} /> },
];

function currentPage(session: Session, loc: string): ComponentChildren {
  for (const r of routes) {
    const m = match(r.pattern, loc);
    if (!m) continue;
    if (!r.allowed(session.can)) {
      return (
        <>
          <h1>Not allowed</h1>
          <p>Your role cannot use this page.</p>
        </>
      );
    }
    return r.render({ session, loc }, m);
  }
  return (
    <>
      <h1>Not found</h1>
      <p>
        There is no such page. <Link href={session.landing}>Go to the start</Link>.
      </p>
    </>
  );
}

export function App({ session }: { session: Session }) {
  const loc = useLocation();
  const path = loc.split("?")[0] ?? "";
  const [menuOpen, setMenuOpen] = useState(false);

  useEffect(() => {
    beforeNavigate.add(clearFlash);
    return () => {
      beforeNavigate.delete(clearFlash);
    };
  }, []);

  useEffect(() => {
    setMenuOpen(false);
  }, [path]);

  useEffect(() => {
    if (!menuOpen) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setMenuOpen(false);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [menuOpen]);

  useEffect(() => {
    if (path === "/admin" || path === "/admin/") navigate(session.landing, { replace: true });
  }, [path, session.landing]);

  const activeItem = navItems.find((n) => path === n.href || path.startsWith(n.href + "/"));

  useEffect(() => {
    document.title = (activeItem ? activeItem.label + " · " : "") + "Privo";
  }, [activeItem]);

  const visibleItems = navItems.filter((n) => n.show(session.can));
  const groups = navGroupOrder
    .map((group) => ({ group, items: visibleItems.filter((n) => n.group === group) }))
    .filter((g) => g.items.length > 0);

  const u = session.user;
  return (
    <div class={menuOpen ? "shell menu-open" : "shell"}>
      <header class="mobile-bar">
        <button
          type="button"
          class="menu-toggle"
          aria-expanded={menuOpen}
          aria-controls="sidebar"
          aria-label="Toggle navigation"
          onClick={() => setMenuOpen((o) => !o)}
        >
          <svg class="nav-ic" viewBox="0 0 24 24" aria-hidden="true">
            <path d="M4 7h16M4 12h16M4 17h16" />
          </svg>
        </button>
        <Link class="brand" href={session.landing}>
          <BrandMark />
          <span>Privo</span>
        </Link>
        {activeItem && <span class="mobile-crumb">{activeItem.label}</span>}
      </header>

      <div class="sidebar-backdrop" aria-hidden="true" onClick={() => setMenuOpen(false)} />

      <aside id="sidebar" class="sidebar">
        <div class="sidebar-head">
          <Link class="brand" href={session.landing}>
            <BrandMark />
            <span>Privo</span>
          </Link>
          <span class="brand-tag">GATEWAY</span>
        </div>

        <nav class="sidebar-nav" aria-label="Pages">
          {groups.map(({ group, items }) => (
            <div class="nav-group" key={group}>
              <p class="nav-group-label">{group}</p>
              <div class="nav-group-list">
                {items.map((n) => {
                  const isCurrent = path === n.href || path.startsWith(n.href + "/");
                  return (
                    <Link
                      key={n.href}
                      href={n.href}
                      class={isCurrent ? "nav-link current" : "nav-link"}
                      aria-current={path === n.href ? "page" : undefined}
                    >
                      <NavIcon name={n.icon} />
                      <span>{n.label}</span>
                    </Link>
                  );
                })}
              </div>
            </div>
          ))}
        </nav>

        <div class="sidebar-foot">
          <div class="user-card">
            <div class="user-name">
              <strong>{u.name}</strong>
              {u.name !== u.person && <span class="user-handle">{u.person}</span>}
            </div>
            <span class="user-role">{roleText(u.roles)}</span>
          </div>
          <form class="who signout-form" method="post" action="/admin/signout">
            <input type="hidden" name="csrf" value={session.csrf} />
            <button type="submit" class="signout-btn">
              Sign out
            </button>
          </form>
        </div>
      </aside>

      <main class="shell-main">
        <FlashBar />
        {currentPage(session, loc)}
      </main>
    </div>
  );
}
