/** Today's date in the browser's time zone as YYYY-MM-DD (the format of <input type="date">). */
export function localDateIso(date: Date = new Date()): string {
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}`;
}
