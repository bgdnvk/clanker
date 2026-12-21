/** Operator-facing names for scanner stages shared by scan progress and job history. */
export function stageLabel(name?: string): string {
  switch (name) {
    case "discovery":
      return "Discovering asset and operating system";
    case "inventory":
      return "Collecting installed software";
    case "intelligence":
      return "Querying vulnerability intelligence";
    case "matching":
      return "Matching advisories and deciding applicability";
    case "enrichment":
      return "Checking which vulnerabilities are known to be exploited, and scoring risk";
    case "report":
      return "Preparing report";
    case "feeds":
      return "Refreshing vulnerability intelligence";
    case "queued":
      return "Queued";
    case "endpoint":
      return "Endpoint scan";
    case "failed":
      return "Failed";
    case "cancelled":
    case "canceled":
      return "Cancelled";
    default:
      return name || "—";
  }
}
