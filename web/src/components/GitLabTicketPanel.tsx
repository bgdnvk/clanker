/**
 * Compatibility entry point for the finding ticketing panel.
 * New code uses TicketPanel from ./TicketPanel; the exports remain so existing
 * imports (and tests) keep working while the UI is provider-neutral.
 */
export {
  TicketPanel as GitLabTicketPanel,
  TicketPanel,
  ProviderChecks,
  ProviderChecks as GitLabChecks,
} from "./TicketPanel";
