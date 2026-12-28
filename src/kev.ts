// Curated offline subset of the CISA Known Exploited Vulnerabilities catalog.
export const OFFLINE_KEV_CATALOG: ReadonlySet<string> = new Set([
  "CVE-2014-0160",
  "CVE-2017-5638",
  "CVE-2019-11043",
  "CVE-2020-1938",
  "CVE-2021-26084",
  "CVE-2021-31207",
  "CVE-2021-34473",
  "CVE-2021-34523",
  "CVE-2021-41773",
  "CVE-2021-42013",
  "CVE-2021-44228",
  "CVE-2021-45046",
  "CVE-2022-22954",
  "CVE-2022-22963",
  "CVE-2022-22965",
  "CVE-2022-26134",
  "CVE-2023-34362",
  "CVE-2023-38545",
  "CVE-2023-46604",
  "CVE-2024-1709",
  "CVE-2024-21626",
  "CVE-2024-3094",
  "CVE-2024-3400",
  "CVE-2024-6387",
  "CVE-2025-0282",
  "CVE-2025-29927",
  "CVE-2025-31324",
  "CVE-2025-55182",
]);

export function isKevCve(cveIds: readonly string[], extraKevSet?: ReadonlySet<string>): boolean {
  return cveIds.some((id) => {
    const canonicalId = id.trim().toUpperCase();
    return OFFLINE_KEV_CATALOG.has(canonicalId) || !!extraKevSet?.has(canonicalId) || !!extraKevSet?.has(id);
  });
}
