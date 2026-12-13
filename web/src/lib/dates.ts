/** Today's date in the browser's time zone as YYYY-MM-DD (the format of <input type="date">). */
export function localDateIso(date: Date = new Date()): string {
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}`;
}

/** An ISO time as Japan time "YYYY-MM-DD HH:MM" (Japan has no daylight saving, so UTC+9 always holds). */
export function japanTimeMinutes(iso: string): string {
  const ms = Date.parse(iso);
  if (!Number.isFinite(ms)) return iso;
  return new Date(ms + 9 * 60 * 60 * 1000).toISOString().slice(0, 16).replace("T", " ");
}
