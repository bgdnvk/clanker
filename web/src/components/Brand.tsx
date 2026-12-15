/** Shared inline mark for the sidebar, compact header and sign-in panel. */
export function Brand() {
  return (
    <span className="brand-mark inline-flex shrink-0 items-center gap-2.5">
      <svg viewBox="0 0 40 40" className="size-9" aria-hidden="true">
        <path fill="#58dbec" d="M20 1.8 36 8v12.3C36 28.5 28.6 35 20 39c-8.6-4-16-10.5-16-18.7V8L20 1.8Z"/>
        <path fill="#4483ff" d="M20 1.8 36 8v12.3C36 28.5 28.6 35 20 39Z"/>
        <path fill="#102449" d="M20 7 31.5 11.5v8.4c0 6.4-5.3 11-11.5 14.2-6.2-3.2-11.5-7.8-11.5-14.2v-8.4L20 7Z"/>
        <path fill="none" stroke="white" strokeLinecap="round" strokeLinejoin="round" strokeWidth="3.2" d="m14.5 20.3 3.7 3.8 7.7-8.5"/>
      </svg>
      <span className="text-[1.125rem] font-bold tracking-[-0.035em]">Clanker Guard</span>
    </span>
  );
}
