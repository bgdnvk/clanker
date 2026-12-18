/**
 * Compatibility wrapper: the settings form is provider-neutral now.
 * New code imports TicketingSettings; GitLabSettings keeps the dedicated GitLab
 * view for existing callers/tests.
 */
import { TicketingSettings } from "./TicketingSettings";

export function GitLabSettings() {
  return <TicketingSettings initialProvider="gitlab" />;
}
