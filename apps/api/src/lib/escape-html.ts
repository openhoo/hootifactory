/**
 * Canonical HTML escaping for server-rendered fragments. Escapes &, <, >,
 * double quotes, and apostrophes so interpolated values cannot break out of
 * attribute values or text content.
 */
export function escapeHtml(text: string): string {
  return text
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#x27;");
}
