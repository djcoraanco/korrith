import type { AssetType } from "@prisma/client";

// The full AssetType set with human labels, shared by the page, the register form and the action schema.
// Kept out of the "use server" actions module (which may only export async functions).
export const ASSET_TYPES: { value: AssetType; label: string }[] = [
  { value: "website", label: "Website" },
  { value: "webapp", label: "Web app" },
  { value: "software", label: "Software" },
  { value: "system", label: "System" },
  { value: "host", label: "Host" },
  { value: "database", label: "Database" },
  { value: "data_store", label: "Data store" },
  { value: "cloud_account", label: "Cloud account" },
  { value: "network_device", label: "Network device" },
  { value: "api", label: "API" },
  { value: "other", label: "Other" },
];

export const ASSET_TYPE_VALUES = ASSET_TYPES.map((t) => t.value) as [AssetType, ...AssetType[]];
