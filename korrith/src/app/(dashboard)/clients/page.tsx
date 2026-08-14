import { Users, Plus, ArrowUpRight } from "lucide-react";

import { requireOperator } from "@/lib/tenant";
import { prisma } from "@/lib/prisma";
import { Panel } from "@/components/instrument/instrument";
import { NavLink } from "@/components/loader/nav-link";
import { statusTone } from "@/components/instrument/forms";
import { NewClientForm } from "@/components/clients/new-client-form";

export default async function ClientsPage() {
  const t = await requireOperator();
  const clients = await prisma.client.findMany({
    where: { orgId: t.orgId },
    include: { _count: { select: { sites: true, contacts: true } } },
    orderBy: { createdAt: "desc" },
  });

  return (
    <>
      <Panel
        icon={Users}
        title="Clients"
        right={
          <span className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)" }}>
            {clients.length} records
          </span>
        }
      >
        {clients.length === 0 ? (
          <div className="px-5 py-10 text-center font-mono" style={{ fontSize: 12, color: "var(--k-faint)" }}>
            No clients yet. Add the first one below.
          </div>
        ) : (
          <div>
            {clients.map((c, i) => (
              <NavLink
                key={c.id}
                href={`/clients/${c.id}`}
                className="flex items-center gap-3 px-5 py-3"
                style={{ borderTop: i > 0 ? "1px solid var(--k-line)" : "none" }}
              >
                <span style={{ width: 7, height: 7, borderRadius: 9, background: statusTone(c.status) }} />
                <span style={{ fontSize: 14, flex: 1, color: "var(--k-text)" }}>{c.name}</span>
                <span className="font-mono" style={{ fontSize: 11, color: "var(--k-sub)" }}>
                  {c._count.sites} sites · {c._count.contacts} contacts
                </span>
                <span className="font-mono capitalize" style={{ fontSize: 11, color: statusTone(c.status), width: 70, textAlign: "right" }}>
                  {c.status}
                </span>
                <ArrowUpRight size={14} color="var(--k-faint)" />
              </NavLink>
            ))}
          </div>
        )}
      </Panel>

      <Panel icon={Plus} title="New client">
        <NewClientForm />
      </Panel>
    </>
  );
}
