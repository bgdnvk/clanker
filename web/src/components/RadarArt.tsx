/** Static line art. The marks are decorative and do not represent scan data. */
export function RadarArt({ className }: { className?: string }) {
  return (
    <svg viewBox="0 0 300 240" className={className} fill="none" aria-hidden="true" focusable="false">
      <g stroke="#7bd5ff" strokeOpacity=".28" strokeWidth=".85">
        {[28, 53, 78, 104, 130, 156, 182, 208].map((r) => (
          <circle key={r} cx="178" cy="125" r={r} />
        ))}
        <path d="M178 0v240M0 125h300M39-14l258 258M45 258 308-5" />
        <circle cx="178" cy="125" r="93" strokeWidth="4" strokeDasharray="1 6.3" />
        <circle cx="178" cy="125" r="140" strokeDasharray="3 6" />
      </g>
      <path d="M178 125 284 19A150 150 0 0 1 328 125Z" fill="#42b9f8" opacity=".12" />
      <path d="M178 125 284 19A150 150 0 0 1 317 69Z" fill="#40eddf" opacity=".14" />
      <path d="M178 125 284 19" stroke="#67eee7" strokeWidth="1.5" />
      <path d="M82 85a104 104 0 0 1 69-60M251 199a104 104 0 0 1-63 30" stroke="#5bb6ff" strokeWidth="2" opacity=".65" />
      {[[178, 125], [109, 90], [147, 168], [245, 58], [274, 165]].map(([cx, cy]) => (
        <g key={cx} fill="#6bfff2">
          <circle cx={cx} cy={cy} r="8" opacity=".14" />
          <circle cx={cx} cy={cy} r="3.1" />
        </g>
      ))}
    </svg>
  );
}
