/*
 * Layer 3 Phase 5b: a curated, PUBLIC, DEFENSIVE actor-to-ATT&CK mapping. This file is REFERENCES
 * ONLY: for each named threat actor it lists the documented ATT&CK technique IDs that public threat
 * intelligence attributes to it, the sectors it is documented to target, a short defensive note, and
 * a public source. There is NO implementation here: no technique, no exploit, no payload, no how-to.
 * Argus uses this to reason about WHICH already-gated benign emulations are relevant; it adds no
 * offensive capability. Every technique id is a reference into the existing defensive ATT&CK catalog.
 *
 * The technique ids are restricted to the ids the Phase 5 emulation engine already references
 * (T1190, T1110, T1078, T1212, T1210), so an actor's documented techniques can be intersected with a
 * real confirmed exposure in the estate. Sources are public ATT&CK Groups / CISA advisories.
 */

export type ThreatActor = {
  id: string;
  name: string;
  aliases: string[];
  sectors: string[]; // documented target sectors (lowercase tokens)
  techniqueIds: string[]; // ATT&CK technique ID REFERENCES only (no implementation)
  note: string; // a short DEFENSIVE summary (what they are known for), never an attack method
  source: string; // the public reference this mapping is drawn from
};

// The ATT&CK technique IDs this phase reasons over (the same defensive references the Phase 5 engine
// already maps confirmed exposures to). An actor's techniqueIds are validated against this set.
export const MAPPED_TECHNIQUE_IDS = ["T1190", "T1110", "T1078", "T1212", "T1210"] as const;

export const THREAT_ACTORS: ThreatActor[] = [
  { id: "apt28", name: "APT28", aliases: ["Fancy Bear", "Sofacy", "Forest Blizzard"], sectors: ["government", "defense", "energy", "media"], techniqueIds: ["T1190", "T1078", "T1110"], note: "State-linked espionage group documented to exploit public-facing applications and abuse valid accounts.", source: "MITRE ATT&CK Groups G0007" },
  { id: "apt29", name: "APT29", aliases: ["Cozy Bear", "Nobelium", "Midnight Blizzard"], sectors: ["government", "technology", "healthcare", "think-tank"], techniqueIds: ["T1078", "T1190"], note: "State-linked espionage group documented for valid-account abuse and edge-service exploitation.", source: "MITRE ATT&CK Groups G0016" },
  { id: "fin7", name: "FIN7", aliases: ["Carbanak", "Carbon Spider"], sectors: ["retail", "hospitality", "finance", "ecommerce"], techniqueIds: ["T1190", "T1078"], note: "Financially motivated group documented to target retail and hospitality via exposed services and stolen accounts.", source: "MITRE ATT&CK Groups G0046" },
  { id: "lazarus", name: "Lazarus Group", aliases: ["Hidden Cobra", "Diamond Sleet"], sectors: ["finance", "defense", "cryptocurrency", "energy"], techniqueIds: ["T1190", "T1110", "T1078"], note: "State-linked group documented for public-facing exploitation, brute force and valid-account use.", source: "MITRE ATT&CK Groups G0032" },
  { id: "lockbit", name: "LockBit", aliases: ["LockBit affiliates"], sectors: ["manufacturing", "healthcare", "retail", "finance", "professional-services"], techniqueIds: ["T1190", "T1078", "T1210"], note: "Ransomware operation documented to gain entry via exposed services and valid accounts, then move laterally.", source: "CISA advisory AA23-325A" },
  { id: "clop", name: "Cl0p", aliases: ["TA505", "Cl0p affiliates"], sectors: ["finance", "healthcare", "retail", "education"], techniqueIds: ["T1190"], note: "Extortion group documented for mass exploitation of public-facing file-transfer and edge applications.", source: "CISA advisory AA23-158A" },
  { id: "scattered-spider", name: "Scattered Spider", aliases: ["Octo Tempest", "UNC3944"], sectors: ["telecom", "retail", "technology", "hospitality"], techniqueIds: ["T1078", "T1110", "T1212"], note: "Group documented for social-engineered valid-account access and authentication-control bypass.", source: "CISA advisory AA23-320A" },
  { id: "volt-typhoon", name: "Volt Typhoon", aliases: ["Vanguard Panda"], sectors: ["critical-infrastructure", "energy", "communications", "water"], techniqueIds: ["T1190", "T1078", "T1210"], note: "State-linked group documented for living-off-the-land entry via exposed edge devices and valid accounts.", source: "CISA advisory AA24-038A" },
];

// A coarse, GROUNDED sector signal from the real client attributes (there is no free-text sector
// field): a commerce client is relevant to actors documented to target retail / finance / ecommerce.
// Never fabricated: it reads only the real commerce flag.
export function sectorsForClient(flags: { commerce: boolean }): string[] {
  return flags.commerce ? ["retail", "finance", "ecommerce", "hospitality"] : [];
}
