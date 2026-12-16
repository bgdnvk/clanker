import { useId } from "react";

/** Decorative only. Keep the beam static and use gradients instead of full-panel blur. */
export function RadarArt({ className }: { className?: string }) {
  const id = useId();
  return (
    <svg viewBox="0 0 300 240" className={className} fill="none" aria-hidden="true" focusable="false">
      <defs>
        <radialGradient id={`${id}-halo`}>
          <stop stopColor="#47e8ff" stopOpacity=".48" />
          <stop offset=".25" stopColor="#15cfea" stopOpacity=".21" />
          <stop offset="1" stopColor="#0baff6" stopOpacity="0" />
        </radialGradient>
        <radialGradient id={`${id}-point`}>
          <stop stopColor="white" />
          <stop offset=".14" stopColor="#92fffe" />
          <stop offset=".23" stopColor="#32ffe8" stopOpacity=".66" />
          <stop offset=".54" stopColor="#16f3ff" stopOpacity=".24" />
          <stop offset="1" stopColor="#0ce7ff" stopOpacity="0" />
        </radialGradient>
        <linearGradient id={`${id}-beam`} gradientUnits="userSpaceOnUse" x1="237" y1="66" x2="295" y2="124">
          <stop stopColor="#59fff2" stopOpacity=".74" />
          <stop offset=".24" stopColor="#11efee" stopOpacity=".36" />
          <stop offset="1" stopColor="#43afff" stopOpacity="0" />
        </linearGradient>
      </defs>
      <circle cx="178" cy="125" r="140" fill={`url(#${id}-halo)`} />
      <g stroke="#85dfff">
        <g opacity=".28" strokeWidth=".7">
          {[26, 50, 76, 102, 128, 154, 180, 206].map((r) => (
            <circle key={r} cx="178" cy="125" r={r} />
          ))}
          <path d="M178 0v240M0 125h300M39-14l258 258M45 258 308-5" />
          <circle cx="178" cy="125" r="92" strokeWidth="4" strokeDasharray="1 5.02" />
          <circle cx="178" cy="125" r="144" strokeDasharray="2 5" />
        </g>
        <circle cx="178" cy="125" r="77" strokeOpacity=".62" strokeDasharray="1 11.1" strokeWidth="2" />
        <path d="M84 85a102 102 0 0 1 64-57M250 197a102 102 0 0 1-58 29" strokeWidth="1.4" />
      </g>
      <path d="M178 125 303 0v140Z" fill={`url(#${id}-beam)`} />
      <path d="M178 125 303 0" stroke="#97fff7" strokeWidth="1.2" />
      {[[178, 125, 19], [111, 89, 12], [145, 163, 16], [235, 68, 17], [274, 160, 10], [94, 182, 7]].map(([cx, cy, r]) => (
        <g key={cx}>
          <circle cx={cx} cy={cy} r={r} fill={`url(#${id}-point)`} />
          <circle cx={cx} cy={cy} r={r / 5} fill="#c0fffc" />
        </g>
      ))}
    </svg>
  );
}
